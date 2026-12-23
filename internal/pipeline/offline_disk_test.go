package pipeline

// Tests for the disk assembly and qcow2 conversion in offline_disk.go.

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/diskfs/go-diskfs/partition/gpt"

	"github.com/alebcay/naedoko/internal/disk"
	"github.com/alebcay/naedoko/internal/testutil/imagefixtures"
)

// TestConvertToQCOW2FailureLeavesOutputUntouched: a failed conversion
// must leave a pre-existing output file exactly as it was. Pre-fix, the
// output was opened with O_TRUNC before the conversion ran, so a failure
// destroyed the previous file and left a truncated qcow2 at the final
// path.
func TestConvertToQCOW2FailureLeavesOutputUntouched(t *testing.T) {
	dir := t.TempDir()
	// os.Open succeeds on a directory; the reads inside the converter
	// fail with EISDIR after the pre-fix code had already truncated the
	// output.
	rawDir := filepath.Join(dir, "raw.d")
	if err := os.Mkdir(rawDir, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.qcow2")
	const existing = "PRE-EXISTING OUTPUT"
	if err := os.WriteFile(out, []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := convertToQCOW2(rawDir, out, 1024*1024, false, io.Discard); err == nil {
		t.Fatal("converting a directory must fail")
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("output missing after failed conversion: %v", err)
	}
	if string(data) != existing {
		t.Fatalf("output was modified by a failed conversion: %q", data)
	}
	assertNoTempLeftovers(t, dir)
}

// TestConvertToQCOW2FailureDoesNotCreateOutput: when no output exists, a
// failed conversion must not create one (pre-fix it left an empty or
// header-only file at the destination).
func TestConvertToQCOW2FailureDoesNotCreateOutput(t *testing.T) {
	dir := t.TempDir()
	rawDir := filepath.Join(dir, "raw.d")
	if err := os.Mkdir(rawDir, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.qcow2")

	if err := convertToQCOW2(rawDir, out, 1024*1024, false, io.Discard); err == nil {
		t.Fatal("converting a directory must fail")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("output exists after failed conversion (stat err=%v)", err)
	}
	assertNoTempLeftovers(t, dir)
}

// TestConvertToQCOW2SuccessLandsFileWithMode0644: the happy path still
// puts the converted image at the user's path, world-readable like the
// previous in-place writer did.
func TestConvertToQCOW2SuccessLandsFileWithMode0644(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "raw.img")
	rawData := make([]byte, 1024*1024)
	copy(rawData[4096:], "NONZERO-CONTENT")
	if err := os.WriteFile(raw, rawData, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.qcow2")

	if err := convertToQCOW2(raw, out, 1024*1024, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("output mode = %o, want 644", fi.Mode().Perm())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:4]) != "QFI\xfb" {
		t.Errorf("output magic = %q, want QFI\\xfb", data[:4])
	}
	assertNoTempLeftovers(t, dir)
}

// assertNoTempLeftovers fails the test when the output directory holds a
// partial temporary file from the conversion.
func assertNoTempLeftovers(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".bootc-") {
			t.Fatalf("leftover temporary file: %s", e.Name())
		}
	}
}

// gptPartitionTypeGUIDs parses the GPT of a raw disk image — any
// io.ReaderAt of size bytes — and returns the first little-endian
// uint32 of every partition's type GUID.
func gptPartitionTypeGUIDs(t *testing.T, src io.ReaderAt, size int64) []uint32 {
	t.Helper()
	if size < 1024*1024 {
		t.Fatalf("raw image too small: %d", size)
	}
	hdr := make([]byte, 512)
	mustReadAt(t, src, hdr, 512)
	if string(hdr[:8]) != "EFI PART" {
		t.Fatalf("no GPT header at sector 1: %q", hdr[:8])
	}
	entryLBA := binary.LittleEndian.Uint64(hdr[72:80])
	numEntries := binary.LittleEndian.Uint32(hdr[80:84])
	entrySize := binary.LittleEndian.Uint32(hdr[84:88])
	if numEntries > 1024 || entrySize < 128 || uint64(numEntries)*uint64(entrySize) > 1<<20 {
		t.Fatalf("implausible GPT: %d entries of %d bytes", numEntries, entrySize)
	}
	entries := make([]byte, int64(numEntries)*int64(entrySize))
	mustReadAt(t, src, entries, int64(entryLBA)*512)
	var types []uint32
	for i := uint32(0); i < numEntries; i++ {
		e := entries[int64(i)*int64(entrySize):]
		if binary.LittleEndian.Uint32(e[0:4]) == 0 {
			continue
		}
		types = append(types, binary.LittleEndian.Uint32(e[0:4]))
	}
	return types
}

// TestRootPartitionType locks the type-GUID selection: the config
// architecture is authoritative; the kernel version suffix is only a
// fallback; unknown architectures keep the generic Linux filesystem
// type.
func TestRootPartitionType(t *testing.T) {
	cases := []struct {
		name string
		arch string
		kver string
		want gpt.Type
	}{
		{"amd64 config", "amd64", "6.12.0-1.fc45.x86_64", gpt.LinuxRootX86_64},
		{"amd64 kernel only", "", "6.12.0-1.fc45.x86_64", gpt.LinuxRootX86_64},
		{"arm64 config", "arm64", "7.3.9-300.fc45.aarch64", gpt.LinuxRootArm64},
		{"arm64 kernel only", "", "7.3.9-300.fc45.aarch64", gpt.LinuxRootArm64},
		{"aarch64 config spelling", "aarch64", "7.3.9-300.fc45.aarch64", gpt.LinuxRootArm64},
		{"unknown arch", "riscv64", "6.6.0", gpt.LinuxFilesystem},
		{"no signal at all", "", "6.1.0", gpt.LinuxFilesystem},
		{"config wins over kernel suffix", "arm64", "6.12.0-1.fc45.x86_64", gpt.LinuxRootArm64},
	}
	for _, c := range cases {
		if got := rootPartitionType(c.arch, c.kver); got != c.want {
			t.Errorf("%s: rootPartitionType(%q, %q) = %s, want %s", c.name, c.arch, c.kver, got, c.want)
		}
	}
}

// TestOfflineBuildRootPartitionTypeFollowsImageArchitecture: the root
// partition type GUID must describe the IMAGE architecture, never the
// build host. Pre-fix it was chosen with runtime.GOARCH, so this amd64
// fixture built on an arm64 host got the ARM64 root GUID (and on an
// amd64 host, the generic Linux filesystem GUID instead of the x86-64
// root GUID).
func TestOfflineBuildRootPartitionTypeFollowsImageArchitecture(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	// Turn the fixture into an x86_64 image: an x86_64 module directory
	// plus matching labels; the config below declares architecture amd64.
	const kver = "6.12.0-1.fc45.x86_64"
	img.ConfigLabels["ostree.linux"] = kver
	img.Files = append(img.Files,
		imagefixtures.SyntheticFile{Path: "/usr/lib/modules/" + kver + "/vmlinuz", Content: []byte("x64-vmlinuz"), Mode: 0o644},
		imagefixtures.SyntheticFile{Path: "/usr/lib/modules/" + kver + "/initramfs.img", Content: []byte("x64-initramfs"), Mode: 0o644},
	)
	layer := imagefixtures.BuildLayer(t, img)
	config := fmt.Sprintf(`{"created":"2026-12-19T00:00:00Z","architecture":"amd64","os":"linux","config":{"Labels":{"ostree.linux":%q,"ostree.commit":%q}}}`,
		kver, img.CommitHash)

	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer, []byte(config))

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := buildOfflineBootableImage(imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("buildOfflineBootableImage: %v", err)
	}
	r, err := disk.OpenQCOW2(out)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	types := gptPartitionTypeGUIDs(t, r, r.Size())
	const (
		gptEFISystem   = 0xc12a7328
		linuxFS        = 0x0fc63daf
		linuxRootX86   = 0x4f68bce3
		linuxRootArm64 = 0xb921b045
	)
	var rootType uint32
	seenEFI := false
	for _, ty := range types {
		switch ty {
		case gptEFISystem:
			seenEFI = true
		case linuxFS, linuxRootX86, linuxRootArm64:
			if rootType != 0 {
				t.Fatalf("two root-like partitions: types %v", types)
			}
			rootType = ty
		}
	}
	if !seenEFI || rootType == 0 {
		t.Fatalf("GPT misses the ESP or the root partition: types %v", types)
	}
	if rootType != linuxRootX86 {
		t.Fatalf("root partition type = %#x, want %#x (LinuxRootX86_64 for an amd64 image); all types %v",
			rootType, linuxRootX86, types)
	}
}

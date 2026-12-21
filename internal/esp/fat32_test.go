package esp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFAT32ImageRoundTrip(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "esp.img")
	grub := bytes.Repeat([]byte("GRUB-CONTENT-"), 70000) // ~910 KB, multi-cluster
	files := map[string][]byte{
		"EFI/BOOT/BOOTAA64.EFI":   bytes.Repeat([]byte{0xAA}, 1048576), // 1 MiB shim
		"EFI/BOOT/fbaa64.efi":     bytes.Repeat([]byte{0xBB}, 120688),
		"EFI/fedora/grubaa64.efi": grub,
		"EFI/fedora/shimaa64.efi": bytes.Repeat([]byte{0xCC}, 912240),
		"EFI/fedora/mmaa64.efi":   bytes.Repeat([]byte{0xDD}, 1045768),
		"EFI/fedora/grub.cfg":     []byte("search --fs-uuid --set=root deadbeef\n"),
		"EFI/fedora/BOOTAA64.CSV": []byte("shimaa64.efi,Fedora,,This is the boot entry for Fedora\n"),
	}
	if err := WriteFAT32Image(img, 512*1024*1024, 2048, files); err != nil {
		t.Fatal(err)
	}

	// Parse the image back.
	r, err := newFAT32Reader(img)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range files {
		got, err := r.readFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: got %d bytes, want %d", path, len(got), len(want))
		}
	}

	// fsck_msdos validates the whole filesystem if present.
	if fsck, err := exec.LookPath("fsck_msdos"); err == nil {
		out, err := exec.Command(fsck, "-n", img).CombinedOutput()
		if err != nil {
			t.Fatalf("fsck_msdos failed: %v\n%s", err, out)
		}
		t.Logf("fsck_msdos: %s", out)
	} else {
		t.Log("fsck_msdos not present, skipping OS-level validation")
	}
}

// TestFAT32OverCapacityFailsCleanly: a payload that does not fit the
// partition's data area must fail with a clear error. Pre-fix,
// allocate() handed out cluster numbers beyond the FAT and writeFATs
// panicked on a slice out of range, after writeFileData had already
// written past the image size.
func TestFAT32OverCapacityFailsCleanly(t *testing.T) {
	dir := t.TempDir()
	// A 512 KiB image holds 123 usable clusters of 4096 bytes (~492 KiB
	// net). Three directories (root, EFI, BOOT) plus a 600000-byte file
	// need 150 clusters.
	files := map[string][]byte{
		"EFI/BOOT/BIG.BIN": bytes.Repeat([]byte{0x01}, 600000),
	}
	err := WriteFAT32Image(filepath.Join(dir, "esp.img"), 512*1024, 0, files)
	if err == nil {
		t.Fatal("expected a capacity error, got nil")
	}
	for _, want := range []string{"exceeds partition capacity", "need 150 clusters, have 123"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("capacity error %q does not contain %q", err, want)
		}
	}
}

// TestFAT32FSInfoFreeCount: the FSInfo free-cluster count must never
// underflow; after a valid build it is exactly capacity minus used
// (512 KiB image: 123 clusters, 2 used for the root directory and one
// single-cluster file).
func TestFAT32FSInfoFreeCount(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "esp.img")
	files := map[string][]byte{"A.TXT": []byte("hello")}
	if err := WriteFAT32Image(img, 512*1024, 0, files); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	free := binary.LittleEndian.Uint32(data[512+488 : 512+492])
	if free != 121 {
		t.Fatalf("FSInfo free clusters = %d, want 121", free)
	}
}

// TestFAT32RejectsFileBeyondSizeField: a single file larger than the
// FAT32 32-bit directory size field must fail loudly. Pre-fix, the
// cluster count wrapped around uint32, the file was silently truncated
// to a few kilobytes and the size field wrapped to a bogus value.
func TestFAT32RejectsFileBeyondSizeField(t *testing.T) {
	// 0xFFFFFFF1 bytes: one past the FAT32 size-field limit
	// (0xFFFFFFF0). make() gives lazily-backed zero pages; the rejected
	// file is never read.
	big := make([]byte, 0xFFFFFFF1)
	files := map[string][]byte{"EFI/BOOT/BIG.BIN": big}
	err := WriteFAT32Image(filepath.Join(t.TempDir(), "esp.img"), 512*1024, 0, files)
	if err == nil {
		t.Fatal("expected a size error, got nil")
	}
	if !strings.Contains(err.Error(), "size field") {
		t.Fatalf("size error %q does not mention the size field", err)
	}
}

// TestFAT32RejectsCaseInsensitiveNameCollisions: two files whose 8.3
// names collide after uppercasing would end up as two identical
// directory entries; the writer must reject them instead. The same
// applies to a file colliding with a directory name.
func TestFAT32RejectsCaseInsensitiveNameCollisions(t *testing.T) {
	t.Run("file vs file", func(t *testing.T) {
		files := map[string][]byte{
			"EFI/BOOT/BOOTX64.EFI": []byte("A"),
			"EFI/boot/bootx64.efi": []byte("B"),
		}
		err := WriteFAT32Image(filepath.Join(t.TempDir(), "a.img"), 512*1024, 0, files)
		if err == nil {
			t.Fatal("expected a collision error, got nil")
		}
		if !strings.Contains(err.Error(), "collides") {
			t.Fatalf("collision error %q does not contain %q", err, "collides")
		}
	})
	t.Run("file vs directory", func(t *testing.T) {
		files := map[string][]byte{
			"EFI":                   []byte("X"),
			"EFI/BOOT/BOOTAA64.EFI": []byte("Y"),
		}
		err := WriteFAT32Image(filepath.Join(t.TempDir(), "b.img"), 512*1024, 0, files)
		if err == nil {
			t.Fatal("expected a collision error, got nil")
		}
		if !strings.Contains(err.Error(), "collides") {
			t.Fatalf("collision error %q does not contain %q", err, "collides")
		}
	})
}

func TestTo83(t *testing.T) {
	for _, ok := range []string{"grubaa64.efi", "BOOTAA64.EFI", "BOOTAA64.CSV", "bootuuid.cfg", "grub.cfg", "fbaa64.efi", "shim.efi", "mmaa64.efi"} {
		if _, err := to83(ok); err != nil {
			t.Errorf("to83(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "abcdefghi.txt", "name.long_ext", "white space.efi", "uniçode.txt"} {
		if _, err := to83(bad); err == nil {
			t.Errorf("to83(%q): expected error", bad)
		}
	}
}

// fat32Reader is a minimal read-only FAT32 parser used by the tests.
type fat32Reader struct {
	data []byte
	bpb  struct {
		bytesPerSector    uint16
		sectorsPerCluster uint8
		reserved          uint16
		numFATs           uint8
		hidden            uint32
		totalSectors      uint32
		fatSize           uint32
		rootCluster       uint32
	}
}

func newFAT32Reader(path string) (*fat32Reader, error) {
	d, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := &fat32Reader{data: d}
	r.bpb.bytesPerSector = binary.LittleEndian.Uint16(d[11:13])
	r.bpb.sectorsPerCluster = d[13]
	r.bpb.reserved = binary.LittleEndian.Uint16(d[14:16])
	r.bpb.numFATs = d[16]
	r.bpb.hidden = binary.LittleEndian.Uint32(d[28:32])
	r.bpb.totalSectors = binary.LittleEndian.Uint32(d[32:36])
	r.bpb.fatSize = binary.LittleEndian.Uint32(d[36:40])
	r.bpb.rootCluster = binary.LittleEndian.Uint32(d[44:48])
	return r, nil
}

func (r *fat32Reader) fatEntry(cluster uint32) uint32 {
	off := uint32(r.bpb.reserved)*uint32(r.bpb.bytesPerSector) + cluster*4
	return binary.LittleEndian.Uint32(r.data[off:]) & 0x0FFFFFFF
}

func (r *fat32Reader) clusterOffset(cluster uint32) uint32 {
	dataStart := uint32(r.bpb.reserved) + uint32(r.bpb.numFATs)*r.bpb.fatSize
	return (dataStart + (cluster-2)*uint32(r.bpb.sectorsPerCluster)) * uint32(r.bpb.bytesPerSector)
}

func (r *fat32Reader) readClusterChain(cluster uint32) []byte {
	var out []byte
	for cluster < 0x0FFFFFF8 {
		off := r.clusterOffset(cluster)
		out = append(out, r.data[off:off+uint32(r.bpb.sectorsPerCluster)*uint32(r.bpb.bytesPerSector)]...)
		cluster = r.fatEntry(cluster)
	}
	return out
}

func parseDirEntries(buf []byte) map[string]struct {
	cluster, size uint32
	isDir         bool
} {
	out := map[string]struct {
		cluster, size uint32
		isDir         bool
	}{}
	for i := 0; i+32 <= len(buf); i += 32 {
		e := buf[i : i+32]
		if e[0] == 0x00 {
			break
		}
		if e[0] == 0xE5 {
			continue
		}
		attr := e[11]
		if attr == 0x0F { // long file name
			continue
		}
		name := string(bytes.TrimRight(e[:8], " "))
		ext := string(bytes.TrimRight(e[8:11], " "))
		if ext != "" {
			name += "." + ext
		}
		cluster := uint32(binary.LittleEndian.Uint16(e[20:22]))<<16 | uint32(binary.LittleEndian.Uint16(e[26:28]))
		size := binary.LittleEndian.Uint32(e[28:32])
		isDir := attr&0x10 != 0
		out[name] = struct {
			cluster, size uint32
			isDir         bool
		}{cluster, size, isDir}
	}
	return out
}

func (r *fat32Reader) readFile(path string) ([]byte, error) {
	parts := bytes.Split([]byte(path), []byte("/"))
	for i := range parts {
		parts[i] = bytes.ToUpper(parts[i])
	}
	cluster := r.bpb.rootCluster
	for i, part := range parts {
		dir := parseDirEntries(r.readClusterChain(cluster))
		e, ok := dir[string(part)]
		if !ok {
			return nil, fmt.Errorf("%q not found in directory", part)
		}
		if i == len(parts)-1 {
			if e.isDir {
				return nil, fmt.Errorf("%q is a directory", part)
			}
			data := r.readClusterChain(e.cluster)
			return data[:e.size], nil
		}
		if !e.isDir {
			return nil, fmt.Errorf("%q is not a directory", part)
		}
		cluster = e.cluster
	}
	return nil, fmt.Errorf("unreachable")
}

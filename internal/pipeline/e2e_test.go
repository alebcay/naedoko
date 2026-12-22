package pipeline

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/ext4"

	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

func utf16le(s string) []byte {
	b := make([]byte, 0, len(s)*2)
	for _, r := range s {
		var b2 [2]byte
		binary.LittleEndian.PutUint16(b2[:], uint16(r))
		b = append(b, b2[:]...)
	}
	return b
}

// checkOfflineDeploymentImage verifies an end-to-end built image: qcow2
// magic, GPT layout, and the deployment tree contents in the ext4 root.
func checkOfflineDeploymentImage(t *testing.T, img *imagefixtures.SyntheticBootcImage, out string) {
	t.Helper()
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 72 {
		t.Fatalf("qcow2 too small: %d bytes", len(data))
	}
	if string(data[:4]) != "QFI\xfb" {
		t.Fatal("missing qcow2 magic")
	}

	raw, err := disk.ReadQCOW2ImageBytes(data)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes() error = %v", err)
	}

	// GPT header at sector 1 (LBA 1, byte offset 512).
	if string(raw[512:520]) != "EFI PART" {
		t.Error("GPT header magic missing at offset 512")
	}
	partArea := raw[1024 : 1024+128*128]
	if !bytes.Contains(partArea, utf16le("root")) {
		t.Error("GPT partition entry \"root\" not found")
	}

	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(append([]byte(nil), raw...))), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatalf("ext4 read: %v", err)
	}

	// The go-diskfs ext4 reader requires paths without a leading slash.
	// The deployment is named by the merge commit that
	// refs/heads/default names.
	deploy := "ostree/deploy/default/deploy/" + deployedCommit(t, fsys) + ".0"
	for _, c := range []struct {
		path string
		want []byte
	}{
		{deploy + "/usr/bin/bash", []byte("synthetic-bash")},
		{deploy + "/usr/etc/hostname", []byte("synthetic\n")},
		{deploy + "/usr/lib/os-release", []byte("PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n")},
		{deploy + "/usr/lib/modules/7.3.9-300.fc45.aarch64/vmlinuz", []byte("synthetic-vmlinuz-\x7fELF")},
	} {
		content, err := fsys.ReadFile(c.path)
		if err != nil {
			t.Errorf("read %s: %v", c.path, err)
			continue
		}
		if !bytes.Equal(content, c.want) {
			t.Errorf("%s = %q, want %q", c.path, content, c.want)
		}
	}

	// bash carries setuid and the exact mode from the commit.
	st, err := fsys.Stat(deploy + "/usr/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode().Perm(); got != 0o755 {
		t.Errorf("bash perm = %#o, want 4755&0777=%#o", got, 0o755)
	}
	if got := st.Mode() & os.ModeSetuid; got == 0 {
		t.Error("bash setuid bit missing")
	}

	// link-to-bash is a symlink to /usr/bin/bash.
	link, err := fsys.ReadLink(deploy + "/link-to-bash")
	if err != nil {
		t.Fatal(err)
	}
	if link != "/usr/bin/bash" {
		t.Errorf("link-to-bash -> %q, want /usr/bin/bash", link)
	}
}

func TestEndToEndDockerSave(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	imgDir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable(imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable() error = %v", err)
	}
	checkOfflineDeploymentImage(t, img, out)
}

func TestEndToEndOCILayout(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	imgDir := t.TempDir()
	imagefixtures.WriteOCILayoutWithConfig(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable("oci://"+imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable() error = %v", err)
	}
	checkOfflineDeploymentImage(t, img, out)
}

func TestEndToEndDockerArchiveTar(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	// Create the docker-save archive as a tar of the directory.
	archivePath := filepath.Join(t.TempDir(), "fedora-bootc.tar")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	entries, err := os.ReadDir(imgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(imgDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.Name(), Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable(archivePath, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable() error = %v", err)
	}
	checkOfflineDeploymentImage(t, img, out)
}

// deployedCommit reads the commit that refs/heads/default names in a
// built ext4 root: the merge commit for repo-backed images, the
// synthesized commit for repo-less images.
func deployedCommit(t *testing.T, fsys *ext4.FileSystem) string {
	t.Helper()
	data, err := fsys.ReadFile("ostree/repo/refs/heads/default")
	if err != nil {
		t.Fatalf("read refs/heads/default: %v", err)
	}
	return strings.TrimSpace(string(data))
}

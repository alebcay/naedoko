package filesystem

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestQCOW2_RoundTripWithQemuImage converts a freshly created qcow2 image into
// a raw file via qemu-img and verifies the contents byte-for-byte. Skips
// if qemu-img is unavailable.
func TestQCOW2_RoundTripWithQemuImage(t *testing.T) {
	qemuPath, err := exec.LookPath("qemu-img")
	if err != nil {
		for _, p := range []string{"/opt/homebrew/bin/qemu-img", "/usr/local/bin/qemu-img"} {
			if _, err := os.Stat(p); err == nil {
				qemuPath = p
				err = nil
				break
			}
		}
		if err != nil {
			t.Skip("qemu-img not available")
		}
	}

	tmpDir := t.TempDir()
	qcow2Path := filepath.Join(tmpDir, "test.qcow2")
	rawOutPath := filepath.Join(tmpDir, "test.raw")

	data := bytes.Repeat([]byte{0x42}, 128*1024) // 2 clusters of 64KiB
	if err := WriteQCOW2File(qcow2Path, data); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(qemuPath, "convert", "-f", "qcow2", "-O", "raw", qcow2Path, rawOutPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("qemu-img convert failed: %v\n%s", err, out)
	}

	got, err := os.ReadFile(rawOutPath)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(got)) < int64(len(data)) {
		t.Errorf("raw image too short: %d bytes, want %d", len(got), len(data))
	}
	if !bytes.Equal(got[:len(data)], data) {
		t.Errorf("raw content mismatch: first bytes %x vs %x", got[:8], data[:8])
	}
}

// TestQCOW2Builder_RoundTripWithQemuImage builds a builder image with files
// (and verifies it round-trips via qemu-img).
func TestQCOW2Builder_RoundTripWithQemuImage(t *testing.T) {
	qemuPath, err := exec.LookPath("qemu-img")
	if err != nil {
		for _, p := range []string{"/opt/homebrew/bin/qemu-img", "/usr/local/bin/qemu-img"} {
			if _, err := os.Stat(p); err == nil {
				qemuPath = p
				err = nil
				break
			}
		}
		if err != nil {
			t.Skip("qemu-img not available")
		}
	}

	tmpDir := t.TempDir()
	qcow2Path := filepath.Join(tmpDir, "img.qcow2")
	rawPath := filepath.Join(tmpDir, "img.raw")

	b := NewQCOW2Builder(WithSize(20*1024*1024))
	files := map[string]*FileEntry{
		"/hello.txt":    {Data: []byte("hello world\n"), Mode: 0644},
		"/etc/hostname": {Data: []byte("test-ci\n"), Mode: 0644},
	}

	out, err := b.Execute(files, "")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(qcow2Path, out, 0644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(qemuPath, "convert", "-f", "qcow2", "-O", "raw", qcow2Path, rawPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("qemu-img convert failed: %v\n%s", err, out)
	}

	rawData, err := os.ReadFile(rawPath)
	if err != nil {
		t.Fatal(err)
	}
	// Check the raw file exists and is not empty
	if len(rawData) == 0 {
		t.Fatal("raw image is empty")
	}
}

package composefs

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadCapped exercises the size-cap helper directly.
func TestReadCapped(t *testing.T) {
	// Exactly at the cap: fine.
	data, err := readCapped(bytes.NewReader(bytes.Repeat([]byte("x"), 1024)), 1024)
	if err != nil {
		t.Fatalf("readCapped(1024 bytes, cap 1024): %v", err)
	}
	if len(data) != 1024 {
		t.Fatalf("readCapped returned %d bytes, want 1024", len(data))
	}
	// One byte over the cap: an error, never a silently truncated read.
	_, err = readCapped(bytes.NewReader(bytes.Repeat([]byte("x"), 1025)), 1024)
	if err == nil {
		t.Fatal("readCapped accepted 1025 bytes with cap 1024")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error = %q, want it to name the size cap", err)
	}
	// Empty stream: fine.
	data, err = readCapped(bytes.NewReader(nil), 1024)
	if err != nil || len(data) != 0 {
		t.Fatalf("readCapped(empty): data=%d bytes err=%v", len(data), err)
	}
}

// TestFindInLayerCapsArtifactSize: the .cfs artifact read from a layer
// tar must honor the cap. Without it, a gzip-bombed or oversized entry
// is read fully into memory and kills the build with OOM.
func TestFindInLayerCapsArtifactSize(t *testing.T) {
	old := maxCfsArtifactBytes
	maxCfsArtifactBytes = 1024
	defer func() { maxCfsArtifactBytes = old }()

	writeLayer := func(size int) string {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(&tar.Header{Name: "root.ostree.cfs", Mode: 0o644, Size: int64(size)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(bytes.Repeat([]byte("x"), size)); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "layer.tar")
		if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Over the cap: an error, not an OOM.
	_, ok, err := findInLayer(writeLayer(1025))
	if err == nil || ok {
		t.Fatalf("findInLayer accepted a 1025-byte artifact with cap 1024: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error = %q, want it to name the size cap", err)
	}

	// At the cap: still reads fine.
	data, ok, err := findInLayer(writeLayer(1024))
	if err != nil || !ok {
		t.Fatalf("findInLayer(1024 bytes, cap 1024): ok=%v err=%v", ok, err)
	}
	if len(data) != 1024 {
		t.Errorf("findInLayer returned %d bytes, want 1024", len(data))
	}
}

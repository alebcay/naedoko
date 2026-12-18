package backend

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// writeLayerTar renders a layer tar (optionally gzipped) from the given
// entries and returns its path.
func writeLayerTar(t *testing.T, name string, entries map[string][]byte, gz bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var w io.Writer = f
	var gzr *gzip.Writer
	if gz {
		gzr = gzip.NewWriter(f)
		w = gzr
	}
	tw := tar.NewWriter(w)
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(entries[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entries[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gzr != nil {
		if err := gzr.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDetectOSTree(t *testing.T) {
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"sysroot/ostree/repo/config": []byte("[core]\nrepo_version=1\nmode=bare-split-xattrs\n"),
		"sysroot/ostree/repo/objects/00/caf2905aa77c97399208d47e5fd17b6c82ff55ef09075a3de8038ac050aef0.dirtree": []byte("fake-dirtree"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != OSTree {
		t.Errorf("Detect() = %v, want OSTree", got)
	}
}

func TestDetectOSTreeGzip(t *testing.T) {
	layer := writeLayerTar(t, "layer.tar.gz", map[string][]byte{
		"sysroot/ostree/repo/config": []byte("[core]\nrepo_version=1\nmode=bare\n"),
	}, true)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != OSTree {
		t.Errorf("Detect() = %v, want OSTree", got)
	}
}

func TestDetectComposefs(t *testing.T) {
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"sysroot/ostree/repo/config": []byte("[core]\nrepo_version=1\nmode=bare\nreadonly=true\n"),
		"sysroot/ostree/deploy/default/deploy/1124e81aed33e8fc438d4ded1ff84dad915f2cd9d382d0a749778c047b08e8b4.0/.ostree.cfs": []byte("fake-erofs-image"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != Composefs {
		t.Errorf("Detect() = %v, want Composefs", got)
	}
}

func TestDetectComposefsRootfsComposefs(t *testing.T) {
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"sysroot/ostree/repo/config": []byte("[core]\nrepo_version=1\nmode=bare\n"),
		"sysroot/ostree/deploy/default/deploy/1124e81aed33e8fc438d4ded1ff84dad915f2cd9d382d0a749778c047b08e8b4.0/rootfs.composefs": []byte("fake-erofs-image"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != Composefs {
		t.Errorf("Detect() = %v, want Composefs", got)
	}
}

func TestDetectComposefsWithoutRepoIsError(t *testing.T) {
	// A composefs artifact without an OSTree repository cannot be used:
	// the backing store is missing.
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"sysroot/ostree/deploy/default/deploy/1124e81aed33e8fc438d4ded1ff84dad915f2cd9d382d0a749778c047b08e8b4.0/.ostree.cfs": []byte("fake-erofs-image"),
	}, false)

	_, err := Detect([]string{layer})
	if err == nil {
		t.Fatal("Detect() expected error for composefs artifact without repo, got nil")
	}
}

func TestDetectUnknownImageIsError(t *testing.T) {
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"usr/lib/os-release": []byte("PRETTY_NAME=\"not an ostree image\"\n"),
	}, false)

	_, err := Detect([]string{layer})
	if err == nil {
		t.Fatal("Detect() expected error for non-ostree image, got nil")
	}
}

func TestDetectMultipleLayers(t *testing.T) {
	layer1 := writeLayerTar(t, "layer1.tar", map[string][]byte{
		"usr/lib/os-release": []byte("PRETTY_NAME=\"x\"\n"),
	}, false)
	layer2 := writeLayerTar(t, "layer2.tar", map[string][]byte{
		"sysroot/ostree/repo/config": []byte("[core]\nrepo_version=1\nmode=bare\n"),
	}, false)

	got, err := Detect([]string{layer1, layer2})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != OSTree {
		t.Errorf("Detect() = %v, want OSTree", got)
	}
}

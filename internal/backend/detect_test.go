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

func TestDetectComposefsToolBinariesAreNotArtifacts(t *testing.T) {
	// ucore and other CoreOS-derived images ship the composefs TOOLS
	// (mkcomposefs, mount.composefs, composefs-info). They must not be
	// mistaken for composefs artifacts: with the repository present the
	// image is a plain OSTree image.
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"sysroot/ostree/repo/config":      []byte("[core]\nrepo_version=1\nmode=bare\n"),
		"usr/bin/mount.composefs":         []byte("ELF-binary"),
		"usr/bin/mkcomposefs":             []byte("ELF-binary"),
		"usr/bin/composefs-info":          []byte("ELF-binary"),
		"usr/lib64/libcomposefs.so.1.4.0": []byte("ELF-binary"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != OSTree {
		t.Errorf("Detect() = %v, want OSTree (composefs tools are not artifacts)", got)
	}
}

func TestDetectComposefsArtifactAtImageRoot(t *testing.T) {
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"sysroot/ostree/repo/config": []byte("[core]\nrepo_version=1\nmode=bare\n"),
		"rootfs.composefs":           []byte("fake-erofs-image"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != Composefs {
		t.Errorf("Detect() = %v, want Composefs", got)
	}
}

func TestDetectRepolessBootcImage(t *testing.T) {
	// A bootc image that does not ship its OSTree repository (ucore and
	// other layered CoreOS derivatives) is detected as the repo-less
	// backend: the pipeline synthesizes the repository from the
	// flattened container filesystem (Phase 8).
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"usr/bin/bootc": []byte("ELF-binary"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != Repoless {
		t.Errorf("Detect() = %v, want Repoless", got)
	}
	if got.String() != "repoless" {
		t.Errorf("Repoless.String() = %q, want %q", got.String(), "repoless")
	}
}

func TestDetectRepolessBootcImageWithBootcLibDir(t *testing.T) {
	// usr/lib/bootc/install/ is also a bootc marker.
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"usr/lib/bootc/install/README.md": []byte("doc"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != Repoless {
		t.Errorf("Detect() = %v, want Repoless", got)
	}
}

func TestDetectRepoTakesPrecedenceOverBootcMarker(t *testing.T) {
	// An image that ships both the repository and the bootc marker is
	// repo-backed: the repository is the payload source.
	layer := writeLayerTar(t, "layer.tar", map[string][]byte{
		"sysroot/ostree/repo/config": []byte("[core]\nrepo_version=1\nmode=bare-split-xattrs\n"),
		"usr/bin/bootc":              []byte("ELF-binary"),
	}, false)

	got, err := Detect([]string{layer})
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != OSTree {
		t.Errorf("Detect() = %v, want OSTree", got)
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

package image

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

func tarOf(t *testing.T, entries map[string][]byte) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	tw := tar.NewWriter(buf)
	for name, content := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf
}

func TestExtractTarRejectsUnsafePaths(t *testing.T) {
	for _, name := range []string{"../evil", "foo/../../evil", "/absolute/evil", "/etc/passwd"} {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			r := bytes.NewReader(tarOf(t, map[string][]byte{name: []byte("x")}).Bytes())
			if err := extractTar(dst, r); err == nil {
				t.Fatalf("extractTar(%q) succeeded, want error", name)
			}
		})
	}
}

func TestExtractTarExtractsRegularFiles(t *testing.T) {
	dst := t.TempDir()
	content := []byte("manifest contents")
	r := bytes.NewReader(tarOf(t, map[string][]byte{"manifest.json": content, "sub/dir/file.txt": []byte("nested")}).Bytes())
	if err := extractTar(dst, r); err != nil {
		t.Fatalf("extractTar() error = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "manifest.json"))
	if err != nil || string(got) != string(content) {
		t.Errorf("manifest.json = %q, err = %v", got, err)
	}
	got, err = os.ReadFile(filepath.Join(dst, "sub", "dir", "file.txt"))
	if err != nil || string(got) != "nested" {
		t.Errorf("nested = %q, err = %v", got, err)
	}
}

func TestResolveImageExtractedDir(t *testing.T) {
	dir := t.TempDir()
	layer := []byte("not really a tar, but ParseManifest does not check")
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"),
		[]byte(`[{"Config":"config.json","RepoTags":[],"Layers":["layer1.tar"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "layer1.tar"), layer, 0o644); err != nil {
		t.Fatal(err)
	}

	ext, err := ResolveImage(dir)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if len(ext.LayerPaths) != 1 {
		t.Fatalf("got %d layers, want 1", len(ext.LayerPaths))
	}
	if !filepath.IsAbs(ext.LayerPaths[0]) {
		t.Errorf("layer path %q is not absolute", ext.LayerPaths[0])
	}
}

func TestResolveImageMissingManifest(t *testing.T) {
	if _, err := ResolveImage(t.TempDir()); err == nil {
		t.Fatal("expected error for directory without manifest.json/index.json")
	}
}

func TestResolveImageOCILayoutDetection(t *testing.T) {
	layer := imagefixtures.BuildLayerTar(t)
	dir := t.TempDir()
	imagefixtures.WriteOCILayout(t, dir, layer)

	// No oci:// prefix: detection by index.json marker.
	ext, err := ResolveImage(dir)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if len(ext.LayerPaths) != 1 {
		t.Fatalf("got %d layers, want 1", len(ext.LayerPaths))
	}
}

func TestResolveArchiveViaPrefix(t *testing.T) {
	layer := imagefixtures.BuildLayerTar(t)
	srcDir := t.TempDir()
	imagefixtures.WriteDockerSaveDir(t, srcDir, layer)
	archivePath := filepath.Join(t.TempDir(), "image.tar")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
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

	ext, err := ResolveImage("docker-archive:" + archivePath)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if len(ext.LayerPaths) != 1 {
		t.Fatalf("got %d layers, want 1", len(ext.LayerPaths))
	}
}

package image

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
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
		[]byte(`[{"Config":"config.json","RepoTags":["dir-image:tag"],"Layers":["layer1.tar"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{}`), 0o644); err != nil {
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
	if ext.CanonicalRef != "dir-image:tag" {
		t.Errorf("CanonicalRef = %q, want dir-image:tag", ext.CanonicalRef)
	}
}

// TestResolveImageArchiveCanonicalRef: a docker-save archive (the most
// common input form) yields the canonical registry reference from its
// RepoTags and stashes the image config JSON, which the pipeline needs
// for the commit timestamp and version metadata.
func TestResolveImageArchiveCanonicalRef(t *testing.T) {
	dir := t.TempDir()
	entries := map[string][]byte{
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["archive-image:tag"],"Layers":["layer1.tar"]}]`),
		"config.json":   []byte(`{"created":"2026-12-19T05:18:17.6078647Z"}`),
		"layer1.tar":    []byte("not really a tar, but ParseManifest does not check"),
	}
	archive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(archive, tarOf(t, entries).Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	ext, err := ResolveImage(archive)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if ext.CanonicalRef != "archive-image:tag" {
		t.Errorf("CanonicalRef = %q, want archive-image:tag", ext.CanonicalRef)
	}
	if len(ext.ConfigJSON) == 0 {
		t.Error("ConfigJSON is empty; the archive's config must be stashed")
	}
}

// TestResolveImageNoRepoTag: an image without a repository tag fails the
// build loudly. The deployment origin must hold a parseable
// OstreeImageReference (bootc status/upgrade fail with "Missing ':'"
// otherwise), so shipping an unmanageable disk silently is worse.
func TestResolveImageNoRepoTag(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"),
		[]byte(`[{"Config":"config.json","RepoTags":null,"Layers":["layer1.tar"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "layer1.tar"), []byte("layer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveImage(dir); err == nil {
		t.Fatal("ResolveImage() succeeded for an image without RepoTags, want error")
	} else if !strings.Contains(err.Error(), "no repository tag") {
		t.Errorf("error = %v, want it to mention the missing repository tag", err)
	}
}

// TestResolveImageArchiveCloseRemovesTempDir: the extraction temp dir
// is removed on Close (it is registered with internal/cleanup for the
// signal path; Close unregisters it again).
func TestResolveImageArchiveCloseRemovesTempDir(t *testing.T) {
	dir := t.TempDir()
	entries := map[string][]byte{
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["a:b"],"Layers":["layer1.tar"]}]`),
		"config.json":   []byte(`{}`),
		"layer1.tar":    []byte("layer"),
	}
	archive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(archive, tarOf(t, entries).Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	ext, err := ResolveImage(archive)
	if err != nil {
		t.Fatal(err)
	}
	tmp := ext.dir
	if tmp == "" {
		t.Fatal("archive extraction has no temp dir")
	}
	ext.Close()
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("temp dir not removed on Close: %v", err)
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

package image

// Docker/podman save manifest parsing tests.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseManifestLayers(t *testing.T) {
	dir := t.TempDir()
	manifest := `[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["a.tar","b.tar"]}]`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatalf("ParseManifest() error = %v", err)
	}
	if len(m.Layers) != 2 {
		t.Fatalf("got %d layers, want 2", len(m.Layers))
	}
	for _, l := range m.Layers {
		if !filepath.IsAbs(l) {
			t.Errorf("layer path %q is not absolute", l)
		}
	}
	if m.RepoTags[0] != "test:latest" {
		t.Errorf("RepoTags = %v", m.RepoTags)
	}
}

func TestParseManifestEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseManifest(filepath.Join(dir, "manifest.json")); err == nil {
		t.Fatal("expected error for empty manifest")
	}
}

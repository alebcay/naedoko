package image

// Docker/podman save manifest parsing tests.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

// TestParseManifestRejectsUnsafePaths: manifest.json contents are
// attacker-controlled (a crafted docker-save archive). Config and Layers
// paths must stay confined to the directory holding the manifest: absolute
// values and relative values that escape after Join are rejected, and the
// error must name the offending path.
func TestParseManifestRejectsUnsafePaths(t *testing.T) {
	tests := []struct {
		name   string
		config string
		layers []string
		bad    string // the path the error message must name
	}{
		{name: "escaping layer", config: "config.json", layers: []string{"../../outside.tar"}, bad: "../../outside.tar"},
		{name: "deep escaping layer", config: "config.json", layers: []string{"a/b/../../../outside.tar"}, bad: "a/b/../../../outside.tar"},
		{name: "absolute layer", config: "config.json", layers: []string{"/etc/passwd"}, bad: "/etc/passwd"},
		{name: "escaping config", config: "../../etc/passwd", layers: []string{"a.tar"}, bad: "../../etc/passwd"},
		{name: "absolute config", config: "/etc/passwd", layers: []string{"a.tar"}, bad: "/etc/passwd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			raw := struct {
				Config string   `json:"Config"`
				Layers []string `json:"Layers"`
			}{Config: tt.config, Layers: tt.layers}
			data, err := json.Marshal([]interface{}{raw})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o644); err != nil {
				t.Fatal(err)
			}
			m, err := ParseManifest(filepath.Join(dir, "manifest.json"))
			if err == nil {
				t.Fatalf("ParseManifest() accepted unsafe %s path; got manifest %+v", tt.name, m)
			}
			if !strings.Contains(err.Error(), tt.bad) {
				t.Errorf("error = %q, want it to name the offending path %q", err.Error(), tt.bad)
			}
		})
	}
}

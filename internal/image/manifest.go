package image

// Docker/podman save manifest handling.
//
// A docker-save archive contains manifest.json at its top level; it lists
// the config blob and the layer tarballs (in order). This is the only
// docker-save-specific structure in the image resolver; it has nothing to
// do with OSTree.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Manifest is the top-level docker/podman save manifest.
type Manifest struct {
	Config   string
	RepoTags []string
	Layers   []string // absolute paths to layer tarballs, in order
}

// ParseManifest parses a docker-save archive's manifest.json.
func ParseManifest(manifestPath string) (*Manifest, error) {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	var raw []struct {
		Config   string   `json:"Config"`
		RepoTags []string `json:"RepoTags"`
		Layers   []string `json:"Layers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("manifest is empty")
	}
	first := raw[0]
	if len(first.Layers) == 0 {
		return nil, fmt.Errorf("manifest has no layers")
	}
	dir := filepath.Dir(manifestPath)
	layers := make([]string, len(first.Layers))
	for i, l := range first.Layers {
		if filepath.IsAbs(l) {
			layers[i] = l
			continue
		}
		layers[i] = filepath.Join(dir, l)
	}
	return &Manifest{
		Config:   filepath.Join(dir, first.Config),
		RepoTags: first.RepoTags,
		Layers:   layers,
	}, nil
}

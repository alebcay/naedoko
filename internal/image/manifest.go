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
	"strings"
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
	// resolveInDir turns a manifest Config/Layers entry into an absolute
	// path confined to dir. The manifest contents are attacker-controlled
	// (a crafted docker-save archive): extractTar sanitizes the tar ENTRY
	// names, but nothing else validates what manifest.json itself says, so
	// an absolute path or one that escapes after Join must be rejected
	// here — belt and braces, like extractTar's containment check.
	resolveInDir := func(p, what string) (string, error) {
		// filepath.IsAbs alone is not enough on Windows: "/etc/passwd"
		// is rooted but not absolute there. Docker-save paths must be
		// relative everywhere, so reject the slash form explicitly.
		if filepath.IsAbs(p) || strings.HasPrefix(p, "/") {
			return "", fmt.Errorf("unsafe %s path in manifest: %q is absolute", what, p)
		}
		joined := filepath.Join(dir, p)
		if !strings.HasPrefix(joined, filepath.Clean(dir)+string(os.PathSeparator)) {
			return "", fmt.Errorf("unsafe %s path in manifest: %q escapes %s", what, p, dir)
		}
		return joined, nil
	}
	layers := make([]string, len(first.Layers))
	for i, l := range first.Layers {
		resolved, err := resolveInDir(l, fmt.Sprintf("layer %d", i))
		if err != nil {
			return nil, err
		}
		layers[i] = resolved
	}
	config, err := resolveInDir(first.Config, "config")
	if err != nil {
		return nil, err
	}
	return &Manifest{
		Config:   config,
		RepoTags: first.RepoTags,
		Layers:   layers,
	}, nil
}

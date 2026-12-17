package main

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ObjectStore is an in-memory map of OSTree objects extracted from all
// layers of a docker-save image. Files/symlinks/etc are keyed by hash.
//
// Note: this is a skeleton — the CLI does not yet walk the tree from it.
type ObjectStore struct {
	Files     map[string]*FileEntry
	XattrsMap map[string]*FileEntry
	DirTrees  map[string]*FileEntry
	DirMetas  map[string]*FileEntry
	Commits   map[string]*FileEntry
}

// FileEntry is one OSTree object loaded from a layer tar.
type FileEntry struct {
	Content       []byte // raw content (may be LZMA/zlib compressed)
	Mode          uint32 // mode from tar entry (lower 12 bits)
	UID           int
	GID           int
	SymlinkTarget string // for symlink tar entries: the link target recorded in the tar
	IsSymlink     bool
}

func newObjectStore() *ObjectStore {
	return &ObjectStore{
		Files:     map[string]*FileEntry{},
		XattrsMap: map[string]*FileEntry{},
		DirTrees:  map[string]*FileEntry{},
		DirMetas:  map[string]*FileEntry{},
		Commits:   map[string]*FileEntry{},
	}
}

func (s *ObjectStore) File(hash string) *FileEntry { return s.Files[hash] }

func (s *ObjectStore) Xattrs(hash string) *FileEntry { return s.XattrsMap[hash] }

func (s *ObjectStore) DirTree(hash string) *FileEntry { return s.DirTrees[hash] }

func (s *ObjectStore) DirMeta(hash string) *FileEntry { return s.DirMetas[hash] }

func (s *ObjectStore) Commit(hash string) *FileEntry { return s.Commits[hash] }

// LoadObjectStore loads every layer tar in the manifest and fills the store.
func LoadObjectStore(layerPaths []string) (*ObjectStore, error) {
	store := newObjectStore()
	for i, layerPath := range layerPaths {
		if err := loadLayerInto(layerPath, store); err != nil {
			return nil, fmt.Errorf("layer %d (%s): %w", i, layerPath, err)
		}
	}
	return store, nil
}

func loadLayerInto(path string, obj *ObjectStore) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr == nil {
			continue
		}
		base := filepath.Base(hdr.Name)
		dot := strings.LastIndex(base, ".")
		if dot <= 0 {
			continue
		}
		suffix := base[dot:]
		switch suffix {
		case ".file", ".file-xattrs-link", ".dirtree", ".dirmeta", ".commit":
		default:
			continue
		}
		hash := base[:dot]
		if len(hash) != 64 {
			continue
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return fmt.Errorf("read %s: %w", hdr.Name, err)
		}
		entry := &FileEntry{
			Content:       content,
			Mode:          uint32(hdr.Mode & 0o7777),
			UID:           int(hdr.Uid),
			GID:           int(hdr.Gid),
			SymlinkTarget: hdr.Linkname,
			IsSymlink:     hdr.Typeflag == tar.TypeSymlink,
		}
		switch suffix {
		case ".file":
			obj.Files[hash] = entry
		case ".file-xattrs-link":
			obj.XattrsMap[hash] = entry
		case ".dirtree":
			obj.DirTrees[hash] = entry
		case ".dirmeta":
			obj.DirMetas[hash] = entry
		case ".commit":
			obj.Commits[hash] = entry
		}
	}
}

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
		Config  string   `json:"Config"`
		RepoTags []string `json:"RepoTags"`
		Layers  []string `json:"Layers"`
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
		layers[i] = filepath.Join(dir, l)
	}
	return &Manifest{
		Config:   filepath.Join(dir, first.Config),
		RepoTags: first.RepoTags,
		Layers:   layers,
	}, nil
}

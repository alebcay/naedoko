package pipeline

// OSTree-to-tree materialization.
//
// This file implements building a stage.Tree from an OSTree commit:
// files, directories and symlinks with modes, ownership and xattrs taken
// from the commit objects. It used to live in internal/stage, which made
// the generic in-memory tree depend on the OSTree parser; the tree code
// is now OSTree-independent and this build-orchestration logic lives here.

import (
	"fmt"
	"strings"

	"github.com/bootc-qcow2-builder/internal/ostree"
	"github.com/bootc-qcow2-builder/internal/stage"
)

// normalizePrefix validates an absolute, segment-clean prefix path.
// Kept local to the materializer (stage.normalize is private by design).
func normalizePrefix(path string) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("path must be absolute: %q", path)
	}
	if path == "/" {
		return "/", nil
	}
	parts := strings.Split(path, "/")[1:]
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", fmt.Errorf("invalid path %q: bad segment %q", path, p)
		}
		out = append(out, p)
	}
	return "/" + strings.Join(out, "/"), nil
}

func joinTree(prefix, absPath string) string {
	if absPath == "/" {
		return prefix
	}
	if prefix == "/" {
		return absPath
	}
	return prefix + absPath
}

// xattrsCache caches parsed .file-xattrs-link objects by object hash.
type xattrsCache map[string]map[string][]byte

func (c xattrsCache) of(store *ostree.ObjectStore, hash string) (map[string][]byte, error) {
	if xa, ok := c[hash]; ok {
		return xa, nil
	}
	link := store.XattrsMap[hash]
	if link == nil {
		c[hash] = nil
		return nil, nil
	}
	raw := link.Content
	if !strings.HasPrefix(store.Compression, "bare") {
		var err error
		raw, err = ostree.DecompressObject(raw)
		if err != nil {
			return nil, fmt.Errorf("decompress xattrs-link %s: %w", hash, err)
		}
	}
	xa, err := ostree.ParseXattrsLink(raw)
	if err != nil {
		return nil, fmt.Errorf("parse xattrs-link %s: %w", hash, err)
	}
	c[hash] = xa
	return xa, nil
}

// BuildFromCommit walks the given OSTree commit and returns a tree rooted
// at prefix ("/"-separated, e.g. "/ostree/deploy/default/deploy/<commit>.0")
// containing every file, symlink and directory in the commit, with modes,
// ownership and xattrs taken from the commit objects. The root directory
// of the commit maps to prefix itself.
func buildFromCommit(store *ostree.ObjectStore, commit string, prefix string) (*stage.Tree, error) {
	if prefix == "" {
		prefix = "/"
	}
	if _, err := normalizePrefix(prefix); err != nil {
		return nil, err
	}
	tree := stage.New()
	cache := xattrsCache{}

	lookupMetadata := func(hash, suffix string) *ostree.FileEntry {
		switch suffix {
		case ".commit":
			return store.Commits[hash]
		case ".dirtree":
			return store.DirTrees[hash]
		case ".dirmeta":
			return store.DirMetas[hash]
		case ".file":
			return store.Files[hash]
		case ".file-xattrs-link":
			return store.XattrsMap[hash]
		}
		return nil
	}

	walker := &ostree.TreeWalker{
		ObjectLoader: func(hash, suffix string) ([]byte, error) {
			entry := lookupMetadata(hash, suffix)
			if entry == nil {
				return nil, fmt.Errorf("missing %s object %s", suffix, hash)
			}
			if suffix == ".file" || strings.HasPrefix(store.Compression, "bare") {
				return entry.Content, nil
			}
			out, err := ostree.DecompressObject(entry.Content)
			if err != nil {
				return nil, fmt.Errorf("decompress %s %s: %w", suffix, hash, err)
			}
			return out, nil
		},
		FileResolver: func(hash string) ([]byte, uint32, int, int, string, bool, error) {
			e := store.Files[hash]
			if e == nil {
				return nil, 0, 0, 0, "", false, fmt.Errorf("missing .file object %s", hash)
			}
			return e.Content, e.Mode, e.UID, e.GID, e.SymlinkTarget, e.IsSymlink, nil
		},
		OnDir: func(absPath string, meta *ostree.DirMetaInfo) error {
			p := joinTree(prefix, absPath)
			if p == "/" {
				// Re-apply the commit root dirmeta onto the fresh root.
				tree.SetRootAttributes(meta.Mode, int(meta.UID), int(meta.GID), meta.Xattrs)
				return nil
			}
			return tree.AddDirectory(p, meta.Mode, int(meta.UID), int(meta.GID), meta.Xattrs)
		},
		OnEntry: func(e ostree.WalkerEntry) error {
			p := joinTree(prefix, e.Path)
			xa, err := cache.of(store, e.ObjectHash)
			if err != nil {
				return err
			}
			if e.IsSymlink {
				return tree.AddSymlink(p, e.LinkTarget, e.UID, e.GID, xa, e.ObjectHash)
			}
			return tree.AddFile(p, e.Data, e.Mode, e.UID, e.GID, xa, e.ObjectHash)
		},
	}
	if err := ostree.WalkCommit(walker, commit); err != nil {
		return nil, err
	}
	return tree, nil
}

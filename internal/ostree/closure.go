package ostree

import (
	"fmt"
	"strings"
)

// CollectClosure walks the given commits and returns the set of object
// hashes reachable from them — the transitive closure over
// commit → dirtree → dirmeta → file. The hashes are recorded as keys of the
// returned map (without any file extension).
//
// The keys cover the .file-xattrs-link objects of every kept .file
// object: in the bare-split-xattrs layout a link object carries the
// same name as its .file object, and the staging code keeps a link when
// its hash is in the set. Walking with the stock walker records every
// object file the walk touches, which is exactly the set a deployed
// system needs.
//
// If roots is empty, every commit present in the store is used as a root,
// which keeps both the container wrapper commit and the payload commit in
// multi-commit images.
func storeEntry(store *ObjectStore, hash, suffix string) *FileEntry {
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

func CollectClosure(store *ObjectStore, roots []string) (map[string]bool, error) {
	if len(roots) == 0 {
		roots = make([]string, 0, len(store.Commits))
		for h := range store.Commits {
			roots = append(roots, h)
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("no commits in the object store")
	}
	keep := make(map[string]bool)
	for _, root := range roots {
		w := &TreeWalker{
			ObjectLoader: func(hash, suffix string) ([]byte, error) {
				entry := storeEntry(store, hash, suffix)
				if entry == nil {
					return nil, fmt.Errorf("missing %s object %s", suffix, hash)
				}
				keep[hash] = true
				if suffix == ".file" || strings.HasPrefix(store.Compression, "bare") {
					return entry.Content, nil
				}
				return DecompressObject(entry.Content)
			},
			FileResolver: func(hash string) ([]byte, uint32, int, int, string, bool, error) {
				e := store.Files[hash]
				if e == nil {
					return nil, 0, 0, 0, "", false, fmt.Errorf("missing .file object %s", hash)
				}
				keep[hash] = true
				return e.Content, e.Mode, e.UID, e.GID, e.SymlinkTarget, e.IsSymlink, nil
			},
			OnEntry: func(WalkerEntry) error { return nil },
			OnDir:   func(string, *DirMetaInfo) error { return nil },
		}
		if err := WalkCommit(w, root); err != nil {
			return nil, fmt.Errorf("walk commit %s: %w", root, err)
		}
	}
	return keep, nil
}

package ostree

import (
	"fmt"
	"strings"
)

// TreeWalker walks a commit's root tree recursively, delivering every entry
// to a TreeCallback. It does NOT write anything to disk — the caller
// (the image builder) decides what to do with each entry.
type TreeWalker struct {
	// ObjectLoader returns the decompressed content for an object hash + suffix.
	// The suffix is one of ".commit", ".dirtree", ".dirmeta", ".file",
	// ".file-xattrs-link".
	ObjectLoader func(hash, suffix string) ([]byte, error)
	// FileResolver returns the raw content of a .file object along with the
	// tar metadata (mode/uid/gid) of its tar entry and the tar's symlink linkname.
	FileResolver func(hash string) (content []byte, mode uint32, uid int, gid int, symlinkTarget string, isSymlink bool, err error)
	// OnEntry is called once per file or symlink entry.
	OnEntry func(entry WalkerEntry) error
	// OnDir is called once per directory, before its children are walked.
	// The path is absolute ("/" for the root).
	OnDir func(absPath string, meta *DirMetaInfo) error
	// Logger is optional progress reporter.
	Logger func(format string, args ...interface{})
}

// WalkerEntry is a single entry walked by TreeWalker.
type WalkerEntry struct {
	// Full path within the root ("/usr/bin/bash") — leading slash, no trailing.
	Path string
	// Filename portion ("bash").
	Name string
	// For files: content and metadata
	// For symlinks: LinkTarget
	Data        []byte
	Mode        uint32
	UID         int
	GID         int
	LinkTarget  string
	IsSymlink   bool
	IsDir       bool
	DirMetaHash string
	TreeHash    string
	DirMode     uint32
	DirUID      uint32
	DirGID      uint32
	// ObjectHash is the .file object name referenced by the parent dirtree.
	// For regular files and symlinks it equals the hash of the xattrs-link
	// object carrying this entry's extended attributes.
	ObjectHash string
}

// WalkCommit parses the commit, then walks the root tree.
func WalkCommit(walker *TreeWalker, commitHash string) error {
	commitContent, err := walker.ObjectLoader(commitHash, ".commit")
	if err != nil {
		return fmt.Errorf("load commit %s: %w", commitHash, err)
	}
	c, err := ParseCommitReal(commitContent)
	if err != nil {
		return fmt.Errorf("parse commit %s: %w", commitHash, err)
	}
	if c.TreeHash == "" {
		return fmt.Errorf("commit has no root tree")
	}
	if c.DirMetaHash == "" {
		return fmt.Errorf("commit has no root dirmeta")
	}
	if walker.Logger != nil {
		walker.Logger("root tree=%s dirmeta=%s", c.TreeHash, c.DirMetaHash)
	}
	return walkDirTree(walker, c.TreeHash, c.DirMetaHash, "/", nil)
}

// hashStack is an immutable stack of dirtree hashes on the current
// root-to-leaf path. Each recursion level pushes its own tree hash onto a
// fresh head, so sibling branches never see each other's hashes: a
// dirtree reachable through two parents is a legal DAG and keeps walking.
type hashStack struct {
	hash   string
	parent *hashStack
}

// contains reports whether h is on the stack.
func (s *hashStack) contains(h string) bool {
	for n := s; n != nil; n = n.parent {
		if n.hash == h {
			return true
		}
	}
	return false
}

// walkDirTree walks one directory and all of its subdirectories.
// dirPath is absolute without a trailing slash; the root is "/".
// ancestors holds the dirtree hashes of the current root-to-leaf path.
func walkDirTree(walker *TreeWalker, treeHash, dirMetaHash, dirPath string, ancestors *hashStack) error {
	// A dirtree that points back at a tree already on the current path
	// is a cycle: recursing would walk it forever, because every level
	// gets a new path. The loader keys objects by name and never checks
	// the content against that name, so such repositories exist.
	if ancestors.contains(treeHash) {
		return fmt.Errorf("dirtree %s forms a cycle at %s", treeHash, dirPath)
	}
	ancestors = &hashStack{hash: treeHash, parent: ancestors}

	// Load dirmeta
	dmeta, err := loadDirMeta(walker, dirMetaHash)
	if err != nil {
		return fmt.Errorf("load dirmeta %s: %w", dirMetaHash, err)
	}

	// Load dirtree
	treeContent, err := walker.ObjectLoader(treeHash, ".dirtree")
	if err != nil {
		return fmt.Errorf("load dirtree %s: %w", treeHash, err)
	}
	entries, err := ParseDirTree(treeContent)
	if err != nil {
		return fmt.Errorf("parse dirtree %s: %w", treeHash, err)
	}

	if walker.Logger != nil {
		walker.Logger("dir %s (%d entries)", dirPath, len(entries))
	}

	// Notify OnDir with the directory's own metadata
	if walker.OnDir != nil {
		if err := walker.OnDir(dirPath, dmeta); err != nil {
			return fmt.Errorf("mkdir %s: %w", dirPath, err)
		}
	}

	for _, entry := range entries {
		fullPath := joinPath(dirPath, entry.Name)

		if entry.IsDir {
			// Need child dirmeta (already in MetaHash) and dirtree
			if err := walkDirTree(walker, entry.TreeHash, entry.MetaHash, fullPath, ancestors); err != nil {
				return fmt.Errorf("walk dir %s: %w", fullPath, err)
			}
			continue
		}

		// File: resolve content + metadata from tar
		content, mode, uid, gid, symlinkTarget, isSymlink, err := walker.FileResolver(entry.Hash)
		if err != nil {
			return fmt.Errorf("file %s (hash %s): %w", fullPath, entry.Hash, err)
		}

		entry_ := WalkerEntry{
			Path:        fullPath,
			Name:        entry.Name,
			Data:        content,
			Mode:        mode,
			UID:         uid,
			GID:         gid,
			IsSymlink:   isSymlink,
			LinkTarget:  symlinkTarget,
			DirMode:     dmeta.Mode,
			DirUID:      dmeta.UID,
			DirGID:      dmeta.GID,
			TreeHash:    entry.TreeHash,
			ObjectHash:  entry.Hash,
			DirMetaHash: entry.MetaHash,
		}
		if isSymlink {
			// Symlink target comes from the tar entry's linkname
			entry_.Data = nil
		}
		if walker.OnEntry != nil {
			if err := walker.OnEntry(entry_); err != nil {
				return fmt.Errorf("write %s: %w", fullPath, err)
			}
		}
	}
	return nil
}

// loadDirMeta loads + parses the dirmeta for a directory.
func loadDirMeta(walker *TreeWalker, hash string) (*DirMetaInfo, error) {
	if hash == "" {
		return &DirMetaInfo{Mode: 0o755, UID: 0, GID: 0}, nil
	}
	content, err := walker.ObjectLoader(hash, ".dirmeta")
	if err != nil {
		return nil, err
	}
	return ParseDirMeta(content)
}

func joinPath(dirPath, name string) string {
	if dirPath == "/" || dirPath == "" {
		return "/" + name
	}
	trimmed := strings.TrimSuffix(dirPath, "/")
	return trimmed + "/" + name
}

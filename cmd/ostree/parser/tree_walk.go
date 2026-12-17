package parser

import (
	"fmt"
	"io"
	"strings"
)

// TreeWalker walks a commit's root tree recursively, delivering every entry
// to a TreeCallback. It does NOT write anything to disk — the caller
// (diskfs wrapper) decides what to do.
type TreeWalker struct {
	// ObjectLoader returns the decompressed content for an object hash + suffix.
	ObjectLoader func(hash, suffix string) ([]byte, error)
	// FileResolver returns the raw content of a .file object along with the
	// tar metadata (mode/uid/gid) of its tar entry and the tar's symlink linkname.
	FileResolver func(hash string) (content []byte, mode uint32, uid int, gid int, symlinkTarget string, isSymlink bool, err error)
	// OnEntry is called once per file or symlink entry.
	OnEntry func(entry WalkerEntry) error
	// OnDir is called once per directory.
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
	Data          []byte
	Mode          uint32
	UID           int
	GID           int
	LinkTarget    string
	IsSymlink     bool
	IsDir         bool
	DirMetaHash   string
	TreeHash      string
	DirMode       uint32
	DirUID        uint32
	DirGID        uint32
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
	return walkDirTree(walker, c.TreeHash, c.DirMetaHash, "")
}

// walkDirTree walks one directory and all of its subdirectories.
func walkDirTree(walker *TreeWalker, treeHash, dirMetaHash, dirPath string) error {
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
			if err := walkDirTree(walker, entry.TreeHash, entry.MetaHash, fullPath+"/"); err != nil {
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
			Path:       fullPath,
			Name:       entry.Name,
			Data:          content,
			Mode:          mode,
			UID:           uid,
			GID:           gid,
			IsSymlink:     isSymlink,
			LinkTarget:    symlinkTarget,
			DirMode:       dmeta.Mode,
			DirUID:        dmeta.UID,
			DirGID:        dmeta.GID,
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
		return &DirMetaInfo{Mode: 0755, UID: 0, GID: 0}, nil
	}
	content, err := walker.ObjectLoader(hash, ".dirmeta")
	if err != nil {
		return nil, err
	}
	return ParseDirMeta(content)
}

func joinPath(dirPath, name string) string {
	if dirPath == "" || dirPath == "/" {
		return "/" + name
	}
	// Remove trailing slash for joining, then re-add if present
	trimmed := strings.TrimSuffix(dirPath, "/")
	return trimmed + "/" + name
}

// Decompress helper used by the loader to decompress .file/.dirtree/.dirmeta/.commit content.
// The loader wires this to the DecompressObject function.
func DecompressObjectLoader(loaded []byte) []byte {
	if len(loaded) == 0 {
		return loaded
	}
	// .file objects are raw (no compression)
	if loaded[0] == 0x5d || loaded[0] == 0x78 {
		// LZMA or zlib — decompress
		out, err := DecompressObject(loaded)
		if err != nil {
			// Decompression failed; return raw bytes (caller handles)
			return loaded
		}
		return out
	}
	return loaded
}

// FilterSymlink walks files only.
// Symlink objects in OSTree (bare-split-xattrs mode) store their target
// inside the tar entry's linkname; the .file content is the raw file body.
// For symlink tar entries, content is always empty.
func FilterFileContent(walker *TreeWalker, hash string) ([]byte, error) {
	content, _, _, _, _, _, err := walker.FileResolver(hash)
	return content, err
}

var _ = io.EOF

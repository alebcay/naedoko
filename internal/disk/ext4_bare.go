package disk

import (
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/alebcay/naedoko/internal/ext4"
	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/google/uuid"
)

// FileEXT4Image builds a bare ext4 filesystem at path (no partition table),
// sized size bytes, with the filesystem UUID uuid (RFC 4122 string form).
// files maps absolute paths to entries; directory, file and symlink nodes
// are written in bytewise-sorted order (parents before children).
// hardlinks lists groups of paths that share a single inode; every member
// after the first in each group is created with Link() instead of as a
// separate file.
//
// The file at path must not exist; it is created sparsely at exactly size
// bytes.
func FileEXT4Image(path string, files map[string]*FileEntry, size int64, uuidStr string, hardlinks [][]string) (int, error) {
	if size <= 0 {
		return 0, fmt.Errorf("size must be positive")
	}
	fsuuid, err := uuid.Parse(uuidStr)
	if err != nil {
		return 0, fmt.Errorf("parse uuid %q: %w", uuidStr, err)
	}

	b, err := file.CreateFromPath(path, size)
	if err != nil {
		return 0, fmt.Errorf("create sparse image %s: %w", path, err)
	}
	// fs.Close flushes but does not close the backend; the handle must
	// go too, or the image file stays locked on Windows.
	defer func() {
		if c, ok := b.(io.Closer); ok {
			_ = c.Close()
		}
	}()

	fs, err := ext4.Create(b, size, 0, 512, &ext4.Params{UUID: &fsuuid, VolumeName: "root"})
	if err != nil {
		return 0, fmt.Errorf("create ext4: %w", err)
	}

	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	// Hard link groups: validate before writing anything. Each group lists
	// paths sharing a single inode (same object hash, same metadata); all
	// members are regular files or all are symlinks, and directories may
	// not be linked. The first member is the representative inode.
	hardlinkOf := map[string]string{} // member -> representative
	for _, group := range hardlinks {
		if len(group) < 2 {
			continue
		}
		rep := group[0]
		repEntry, ok := files[rep]
		if !ok {
			return 0, fmt.Errorf("hardlink group representative %q is not in the file map", rep)
		}
		if repEntry.IsDir {
			return 0, fmt.Errorf("hardlink group representative %q is a directory", rep)
		}
		for _, m := range group[1:] {
			entry, ok := files[m]
			if !ok {
				return 0, fmt.Errorf("hardlink group member %q is not in the file map", m)
			}
			if entry.IsDir {
				return 0, fmt.Errorf("hardlink group member %q is a directory", m)
			}
			if (entry.SymlinkTarget != "") != (repEntry.SymlinkTarget != "") {
				return 0, fmt.Errorf("hardlink group mixes regular files and symlinks (%q and %q)", rep, m)
			}
			hardlinkOf[m] = rep
		}
	}

	// Create directories first (paths are sorted, so parents come before
	// children); then everything else in the same order.
	xattrCount := 0
	writeDir := func(p string, e *FileEntry) error {
		fsPath := normalizeDiskFSPath(p)
		if fsPath == "" {
			return nil // root already exists
		}
		if err := fs.Mkdir(fsPath); err != nil {
			return fmt.Errorf("mkdir %s: %w", p, err)
		}
		if err := fs.Chmod(fsPath, unixFileMode(e.Mode)); err != nil {
			return fmt.Errorf("chmod dir %s: %w", p, err)
		}
		if err := fs.Chown(fsPath, e.UID, e.GID); err != nil {
			return fmt.Errorf("chown dir %s: %w", p, err)
		}
		if len(e.Xattrs) > 0 {
			if err := fs.SetXattrs(fsPath, e.Xattrs); err != nil {
				return fmt.Errorf("set xattrs on dir %s: %w", p, err)
			}
		}
		xattrCount += len(e.Xattrs)
		return nil
	}
	for _, p := range paths {
		e := files[p]
		if e == nil || !e.IsDir {
			continue
		}
		if err := writeDir(p, e); err != nil {
			return xattrCount, err
		}
	}
	for _, p := range paths {
		e := files[p]
		if e == nil || e.IsDir {
			continue
		}
		if _, isLinked := hardlinkOf[p]; isLinked {
			// Written as a hard link to the representative below; the
			// inode is shared, including its xattrs.
			xattrCount += len(e.Xattrs)
			continue
		}
		fsPath := normalizeDiskFSPath(p)
		switch {
		case e.SymlinkTarget != "":
			if err := fs.Symlink(e.SymlinkTarget, fsPath); err != nil {
				return xattrCount, fmt.Errorf("symlink %s: %w", p, err)
			}
			if len(e.Xattrs) > 0 {
				if err := fs.SetXattrs(fsPath, e.Xattrs); err != nil {
					return xattrCount, fmt.Errorf("set xattrs on %s: %w", p, err)
				}
			}
		default:
			f, err := fs.OpenFile(fsPath, os.O_CREATE|os.O_RDWR)
			if err != nil {
				return xattrCount, fmt.Errorf("open %s: %w", p, err)
			}
			if _, err := f.Write(e.Data); err != nil {
				f.Close()
				return xattrCount, fmt.Errorf("write %s: %w", p, err)
			}
			if err := f.Close(); err != nil {
				return xattrCount, fmt.Errorf("close %s: %w", p, err)
			}
			if err := fs.Chmod(fsPath, unixFileMode(e.Mode)); err != nil {
				return xattrCount, fmt.Errorf("chmod %s: %w", p, err)
			}
			if e.UID >= 0 || e.GID >= 0 {
				if err := fs.Chown(fsPath, e.UID, e.GID); err != nil {
					return xattrCount, fmt.Errorf("chown %s: %w", p, err)
				}
			}
			if len(e.Xattrs) > 0 {
				if err := fs.SetXattrs(fsPath, e.Xattrs); err != nil {
					return xattrCount, fmt.Errorf("set xattrs on %s: %w", p, err)
				}
			}
		}
		xattrCount += len(e.Xattrs)
	}

	// Hard link pass: grouped members become links to their representative's inode.
	for member, rep := range hardlinkOf {
		fsPath := normalizeDiskFSPath(member)
		if err := fs.Link(normalizeDiskFSPath(rep), fsPath); err != nil {
			return xattrCount, fmt.Errorf("hard link %s -> %s: %w", member, rep, err)
		}
	}

	// Root directory xattrs.
	if root := files["/"]; root != nil && len(root.Xattrs) > 0 {
		if err := fs.SetXattrs("/", root.Xattrs); err != nil {
			return xattrCount, fmt.Errorf("set xattrs on /: %w", err)
		}
		xattrCount += len(root.Xattrs)
	}

	if err := fs.Close(); err != nil {
		return xattrCount, fmt.Errorf("close ext4: %w", err)
	}
	return xattrCount, nil
}

// normalizeDiskFSPath converts a filesystem path to a valid diskfs path.
// diskfs requires paths without leading slashes (io/fs.ValidPath).
// It uses path, not filepath: image-internal paths are always
// slash-separated, and filepath.Clean would turn them into backslashes
// on Windows.
func normalizeDiskFSPath(p string) string {
	p = strings.TrimPrefix(p, "/")
	p = path.Clean(p)
	if p == "." {
		return ""
	}
	return p
}

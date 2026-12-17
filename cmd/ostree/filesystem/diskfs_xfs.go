package filesystem

import (
	"bytes"
	"fmt"
	"io"
	"sync"
)

// XFSFilesystem implements Filesystem interface for XFS.
// NOTE: XFS support is currently a placeholder. Implementation requires
// XFS-specific library support which may not be available in pure Go.
type XFSFilesystem struct {
	root  *Directory
	mode  uint32
	mu    sync.Mutex
	size  int64
	buf   *bytes.Buffer
}

// NewXFSFilesystem creates a new XFS filesystem manager.
func NewXFSFilesystem() *XFSFilesystem {
	return &XFSFilesystem{
		root: &Directory{
			name:    "/",
			entries: make(map[string]Entry),
		},
		mode: 0755,
	}
}

// Type returns the filesystem type.
func (fs *XFSFilesystem) Type() FilesystemType {
	return FilesystemTypeXFS
}

// Create creates a new XFS filesystem.
// NOTE: This is a placeholder implementation. Full XFS support requires
// XFS-specific tooling or kernel support.
func (fs *XFSFilesystem) Create(backing io.WriterAt, size int64) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	// Minimum size for XFS is about 250MB for reliable operation
	// but we'll allow smaller sizes for testing
	minSize := int64(512 * 1024)
	if size < minSize {
		fs.size = minSize
	} else {
		fs.size = size
	}

	fs.buf = bytes.NewBuffer(make([]byte, fs.size))

	// TODO: Implement actual XFS creation using go-diskfs if XFS support exists
	// For now, we store metadata in memory and write later
	// xfs-go or similar library would be needed for real XFS

	return fmt.Errorf("XFS filesystem creation is not yet implemented - requires XFS-specific library support")
}

// Root returns the root directory.
func (fs *XFSFilesystem) Root() *Directory {
	return fs.root
}

// MountPoint returns the mount point path (placeholder).
func (fs *XFSFilesystem) MountPoint() string {
	return ""
}

// Unmount is a no-op.
func (fs *XFSFilesystem) Unmount() error {
	return nil
}

// WriteToFile writes a file to the in-memory XFS structure.
// This is a placeholder that tracks files but doesn't persist to disk.
func (fs *XFSFilesystem) WriteToFile(path string, data []byte, mode uint32) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	// Track the file in memory
	dirtyFS.mu.Lock()
	dirtyFS.files[path] = &dirtyFile{
		data: data,
		mode: mode,
	}
	dirtyFS.mu.Unlock()

	return nil
}

// CreateSymlink creates a symbolic link.
// This is a placeholder that tracks symlinks but doesn't persist to disk.
func (fs *XFSFilesystem) CreateSymlink(path string, target string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	// Track the symlink in memory
	dirtyFS.mu.Lock()
	dirtyFS.files[path] = &dirtyFile{
		symlinkTarget: target,
		mode:          0777, // Symlinks have mode 0777
	}
	dirtyFS.mu.Unlock()

	return nil
}

// WriteBacking writes the XFS image to the backing store.
func (fs *XFSFilesystem) WriteBacking(w io.WriterAt) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	return fmt.Errorf("XFS filesystem creation is not yet implemented - requires XFS-specific library support")
}

// dirtyFS and dirtyFile are placeholders for tracking in-memory changes
var dirtyFS = struct {
	mu    sync.Mutex
	files map[string]*dirtyFile
}{
	files: make(map[string]*dirtyFile),
}

type dirtyFile struct {
	data          []byte
	mode          uint32
	symlinkTarget string
}

// XFSFeatureCheck contains information about XFS capabilities needed
type XFSFeatureCheck struct {
	// Supports large file support
	LargeFiles bool
	// Supports reflink (copy-on-write)
	Reflink bool
	// Supports reflink copies
	ReflinkCopies bool
}
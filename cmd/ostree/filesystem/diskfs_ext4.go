package filesystem

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/diskfs/go-diskfs"
	"github.com/diskfs/go-diskfs/disk"
	"github.com/diskfs/go-diskfs/filesystem"
	"github.com/diskfs/go-diskfs/partition/gpt"
)

// EXT4Filesystem implements Filesystem interface for ext4.
type EXT4Filesystem struct {
	disk     *disk.Disk
	fs       filesystem.FileSystem
	root     *Directory
	mu       sync.Mutex
	mountDir string
	backend  *memoryBackend
}

// NewEXT4Filesystem creates a new ext4 filesystem manager.
func NewEXT4Filesystem() *EXT4Filesystem {
	return &EXT4Filesystem{
		root: &Directory{
			name:    "/",
			entries: make(map[string]Entry),
		},
	}
}

// Type returns the filesystem type.
func (fs *EXT4Filesystem) Type() FilesystemType {
	return FilesystemTypeEXT4
}

// Create creates a new ext4 filesystem in the provided backing store.
func (fs *EXT4Filesystem) Create(backing io.WriterAt, size int64) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	// Minimum size for ext4 is about 20MB (journal + inode table + resize inode needs space)
	if size < 20*1024*1024 {
		size = 20 * 1024 * 1024
	}

	// Create in-memory backend
	fs.backend = NewMemoryBackend(size)

	// Create disk from backend
	d, err := diskfs.OpenBackend(fs.backend)
	if err != nil {
		return fmt.Errorf("failed to create disk: %w", err)
	}
	fs.disk = d

	// Create GPT partition table with a single partition
	// GPT uses 512-byte sectors, reserve 34 sectors for GPT header (1 at start, 33 at end)
	// Partition size in sectors = (total size in bytes / 512) - 34
	partSizeSectors := uint64(size/512 - 34)
	table := &gpt.Table{
		LogicalSectorSize:  512,
		PhysicalSectorSize: 512,
		Partitions: []*gpt.Partition{
			{
				Index:      1,                       // Partition index (1-based)
				Start:      34,                      // First available sector after GPT header
				Size:       partSizeSectors * 512,   // Size in bytes
				Type:       gpt.LinuxFilesystem,
				GUID:       "",                      // Auto-generate
				Name:       "root",
				Attributes: 0,
			},
		},
	}

	if err := fs.disk.Partition(table); err != nil {
		return fmt.Errorf("failed to partition disk: %w", err)
	}

	// Create ext4 filesystem on partition 1
	filesys, err := fs.disk.CreateFilesystem(disk.FilesystemSpec{
		Partition: 1,
		FSType:    filesystem.TypeExt4,
	})
	if err != nil {
		return fmt.Errorf("failed to create ext4 filesystem: %w", err)
	}

	fs.fs = filesys

	// Create root directory structure
	if err := fs.fs.Mkdir("/"); err != nil {
		// Might already exist
	}

	return nil
}

// Root returns the root directory.
func (fs *EXT4Filesystem) Root() *Directory {
	return fs.root
}

// MountPoint returns the mount point path (placeholder for future use).
func (fs *EXT4Filesystem) MountPoint() string {
	return fs.mountDir
}

// Unmount is a no-op for in-memory filesystems.
func (fs *EXT4Filesystem) Unmount() error {
	return nil
}

// WriteToFile writes a file to the filesystem.
func (fs *EXT4Filesystem) WriteToFile(path string, data []byte, mode uint32) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if fs.fs == nil {
		return fmt.Errorf("filesystem not initialized")
	}

	// Validate path
	if err := ValidatePath(path); err != nil {
		return err
	}

	// Normalize path for diskfs (strip leading slash, go-diskfs requires io/fs valid paths)
	fsPath := normalizeDiskFSPath(path)

	dir := filepath.Dir(fsPath)

	// Create parent directories if needed
	if dir != "." && dir != "" {
		if err := fs.createPath(dir); err != nil {
			return fmt.Errorf("failed to create path %s: %w", dir, err)
		}
	}

	// Open file for writing
	file, err := fs.fs.OpenFile(fsPath, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", path, err)
	}

	// Write data
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("failed to write file data: %w", err)
	}

	// Close file before setting mode (some filesystems require it)
	if err := file.Close(); err != nil {
		return fmt.Errorf("failed to close file: %w", err)
	}

	// Set mode using filesystem's Chmod
	if err := fs.fs.Chmod(fsPath, os.FileMode(mode)); err != nil {
		return fmt.Errorf("failed to set file mode: %w", err)
	}

	return nil
}

// CreateSymlink creates a symbolic link.
func (fs *EXT4Filesystem) CreateSymlink(path string, target string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if fs.fs == nil {
		return fmt.Errorf("filesystem not initialized")
	}

	// Validate path
	if err := ValidatePath(path); err != nil {
		return err
	}

	// Normalize path for diskfs (strip leading slash, go-diskfs requires io/fs valid paths)
	fsPath := normalizeDiskFSPath(path)

	dir := filepath.Dir(fsPath)

	// Create parent directories if needed
	if dir != "." && dir != "" {
		if err := fs.createPath(dir); err != nil {
			return fmt.Errorf("failed to create path %s: %w", dir, err)
		}
	}

	// Create symlink
	if err := fs.fs.Symlink(target, fsPath); err != nil {
		return fmt.Errorf("failed to create symlink %s: %w", path, err)
	}

	return nil
}

// createPath creates all directories in the path.
// The path must be a valid diskfs path (no leading slash, no trailing slash).
func (fs *EXT4Filesystem) createPath(path string) error {
	// Normalize the path for diskfs
	cleanPath := normalizeDiskFSPath(path)
	if cleanPath == "" || cleanPath == "." {
		return nil
	}

	// Iterate through path components and create directories
	current := ""
	for _, part := range strings.Split(cleanPath, "/") {
		if part == "" {
			continue
		}
		if current == "" {
			current = part
		} else {
			current = current + "/" + part
		}
		// Try to stat - if it exists and is a directory, continue
		_, err := fs.fs.Stat(current)
		if err != nil {
			// Directory doesn't exist, create it
			if err := fs.fs.Mkdir(current); err != nil {
				return fmt.Errorf("failed to create directory %s: %w", current, err)
			}
		}
	}

	return nil
}

// normalizeDiskFSPath converts a filesystem path to a valid diskfs path.
// diskfs requires paths without leading slashes (io/fs.ValidPath).
func normalizeDiskFSPath(path string) string {
	p := strings.TrimPrefix(path, "/")
	p = filepath.Clean(p)
	if p == "." {
		return ""
	}
	return p
}

// WriteBacking writes the filesystem to the provided backing store.
func (fs *EXT4Filesystem) WriteBacking(w io.WriterAt) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if fs.backend == nil {
		return fmt.Errorf("backend not available")
	}

	// Close filesystem to flush any pending writes
	if fs.fs != nil {
		if err := fs.fs.Close(); err != nil {
			return fmt.Errorf("failed to close filesystem: %w", err)
		}
		fs.fs = nil
	}

	// Write the raw disk image using the backend directly
	return fs.backend.writeTo(w)
}

// CreateFromBuffer creates a filesystem from an existing buffer (for testing).
func (fs *EXT4Filesystem) CreateFromBuffer(buf *bytes.Buffer, size int64) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	// Minimum size for ext4 is about 20MB (journal + inode table + resize inode needs space)
	if size < 20*1024*1024 {
		size = 20 * 1024 * 1024
	}

	// Create in-memory backend from existing buffer
	fs.backend = NewMemoryBackendFromBuffer(buf)

	// Create disk from backend
	d, err := diskfs.OpenBackend(fs.backend)
	if err != nil {
		return fmt.Errorf("failed to create disk: %w", err)
	}
	fs.disk = d

	// Create GPT partition table with a single partition
	// GPT uses 512-byte sectors, reserve 34 sectors for GPT header (1 at start, 33 at end)
	// Partition size in sectors = (total size in bytes / 512) - 34
	partSizeSectors := uint64(size/512 - 34)
	table := &gpt.Table{
		LogicalSectorSize:  512,
		PhysicalSectorSize: 512,
		Partitions: []*gpt.Partition{
			{
				Index:      1,                       // Partition index (1-based)
				Start:      34,                      // First available sector after GPT header
				Size:       partSizeSectors * 512,   // Size in bytes
				Type:       gpt.LinuxFilesystem,
				GUID:       "",                      // Auto-generate
				Name:       "root",
				Attributes: 0,
			},
		},
	}

	if err := fs.disk.Partition(table); err != nil {
		return fmt.Errorf("failed to partition disk: %w", err)
	}

	// Create ext4 filesystem on partition 1
	filesys, err := fs.disk.CreateFilesystem(disk.FilesystemSpec{
		Partition: 1,
		FSType:    filesystem.TypeExt4,
	})
	if err != nil {
		return fmt.Errorf("failed to create ext4 filesystem: %w", err)
	}

	fs.fs = filesys

	// Create root directory structure
	if err := fs.fs.Mkdir("/"); err != nil {
		// Might already exist
	}

	return nil
}

// writeTo copies the backend buffer to the writer
func (m *memoryBackend) writeTo(w io.WriterAt) error {
	data := m.buf.Bytes()
	_, err := w.WriteAt(data, 0)
	return err
}

// RawImage returns a copy of the full raw disk image (GPT + ext4).
// It closes the filesystem first (flushes metadata) and reads bytes from
// the internal memory backend. Must be called after WriteToFile/CreateSymlink
// writes and flushes complete. Calling it is idempotent.
func (fs *EXT4Filesystem) RawImage() ([]byte, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.backend == nil {
		return nil, fmt.Errorf("backend not available")
	}
	if fs.fs != nil {
		if err := fs.fs.Close(); err != nil {
			return nil, fmt.Errorf("failed to close filesystem: %w", err)
		}
		fs.fs = nil
	}
	data := fs.backend.Bytes()
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}

// WriteToFileWithOwnership writes a file with explicit uid/gid/mode
func (fs *EXT4Filesystem) WriteToFileWithOwnership(path string, data []byte, mode uint32, uid, gid int) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if fs.fs == nil {
		return fmt.Errorf("filesystem not initialized")
	}

	// Validate path
	if err := ValidatePath(path); err != nil {
		return err
	}

	fsPath := normalizeDiskFSPath(path)

	dir := filepath.Dir(fsPath)
	if dir != "." && dir != "" {
		if err := fs.createPath(dir); err != nil {
			return fmt.Errorf("failed to create path %s: %w", dir, err)
		}
	}

	file, err := fs.fs.OpenFile(fsPath, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", path, err)
	}

	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("failed to write file data: %w", err)
	}

	if err := file.Close(); err != nil {
		return err
	}

	if err := fs.fs.Chmod(fsPath, os.FileMode(mode)); err != nil {
		return fmt.Errorf("failed to set file mode: %w", err)
	}
	// Apply ownership after file creation. Chown on a symlink follows the
	// target, but files are regular, so this is correct.
	if uid >= 0 || gid >= 0 {
		if err := fs.fs.Chown(fsPath, uid, gid); err != nil {
			return fmt.Errorf("failed to set ownership: %w", err)
		}
	}

	return nil
}

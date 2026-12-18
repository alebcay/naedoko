// Package disk provides disk image assembly: GPT partitioning, ext4
// image writing (via the vendored go-diskfs fork), sparse qcow2
// conversion, and memory backends for tests.
package disk

import (
	"io"
	"time"
)

// FilesystemType represents the type of filesystem to create.
type FilesystemType string

const (
	// FilesystemTypeEXT4 creates an ext4 filesystem
	FilesystemTypeEXT4 FilesystemType = "ext4"
	// FilesystemTypeXFS creates an XFS filesystem (planned)
	FilesystemTypeXFS FilesystemType = "xfs"
	// FilesystemTypeBTRFS creates a Btrfs filesystem (planned)
	FilesystemTypeBTRFS FilesystemType = "btrfs"
)

// Filesystem represents a disk filesystem interface.
// Implementations handle different filesystem types (ext4, xfs, btrfs).
type Filesystem interface {
	// Type returns the filesystem type
	Type() FilesystemType

	// Create creates a new filesystem in the provided backing store.
	// size is the size in bytes. If 0, auto-sizing will be attempted.
	Create(backing io.WriterAt, size int64) error

	// Root returns the root directory entry
	Root() *Directory

	// MountPoint returns the path where the filesystem is mounted for file operations
	MountPoint() string

	// Unmount unmounts the filesystem if needed
	Unmount() error

	// WriteBacking writes the filesystem to the provided backing store
	WriteBacking(backing io.WriterAt) error
}

// File represents a file in the filesystem.
type File struct {
	Name    string
	Mode    uint32
	Data    []byte
	ModTime time.Time
}

// Directory represents a directory in the filesystem.
type Directory struct {
	name    string
	entries map[string]Entry
}

// Entry represents either a file or subdirectory.
type Entry interface {
	Name() string
	Type() EntryType
}

// EntryType represents the type of a filesystem entry.
type EntryType int

const (
	EntryTypeDirectory EntryType = iota
	EntryTypeFile
	EntryTypeSymlink
	EntryTypeHardlink
)

// DirEntry represents a directory entry with its metadata.
type DirEntry struct {
	entryName string // internal field for name
	Mode      uint32
	entryType EntryType // internal field for type
	Link      string    // For symlinks: the target path
	Data      []byte    // For files: the content
	ModTime   time.Time
	Inode     uint64 // For hardlinks: reference to another inode
}

// Name returns the name of the entry.
func (d *DirEntry) Name() string {
	return d.entryName
}

// SetName sets the name of the entry.
func (d *DirEntry) SetName(name string) {
	d.entryName = name
}

// Type returns the type of the entry.
func (d *DirEntry) Type() EntryType {
	return d.entryType
}

// SetType sets the type of the entry.
func (d *DirEntry) SetType(t EntryType) {
	d.entryType = t
}

// IsSymlink returns true if the entry is a symlink.
func (d *DirEntry) IsSymlink() bool {
	return d.entryType == EntryTypeSymlink
}

// IsFile returns true if the entry is a regular file.
func (d *DirEntry) IsFile() bool {
	return d.entryType == EntryTypeFile
}

// IsDirectory returns true if the entry is a directory.
func (d *DirEntry) IsDirectory() bool {
	return d.entryType == EntryTypeDirectory
}

// IsHardlink returns true if the entry is a hardlink.
func (d *DirEntry) IsHardlink() bool {
	return d.entryType == EntryTypeHardlink
}

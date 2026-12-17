package filesystem

import (
	"bytes"
	"fmt"
	"sync"
)

// QCOW2Builder creates QCOW2 disk images for CI environments.
type QCOW2Builder struct {
	fs       Filesystem
	size     int64
	format   string
	autoSize bool
	mu       sync.Mutex
}

// QCOW2Option configures the QCOW2 builder.
type QCOW2Option func(*QCOW2Builder)

// WithFilesystem sets the filesystem type to create.
func WithFilesystem(fsType FilesystemType) QCOW2Option {
	return func(b *QCOW2Builder) {
		switch fsType {
		case FilesystemTypeEXT4:
			b.fs = NewEXT4Filesystem()
		case FilesystemTypeXFS:
			b.fs = NewXFSFilesystem()
		case FilesystemTypeBTRFS:
			b.fs = NewBtrfsFilesystem()
		default:
			b.fs = NewEXT4Filesystem()
		}
	}
}

// WithSize sets the image size in bytes.
func WithSize(size int64) QCOW2Option {
	return func(b *QCOW2Builder) {
		b.size = size
	}
}

// WithAutoSize enables automatic sizing based on content.
func WithAutoSize(enable bool) QCOW2Option {
	return func(b *QCOW2Builder) {
		b.autoSize = enable
	}
}

// WithFormat sets the backing file format (qcow2, raw, vmdk, etc.).
func WithFormat(format string) QCOW2Option {
	return func(b *QCOW2Builder) {
		b.format = format
	}
}

// NewQCOW2Builder creates a new QCOW2 builder with the given options.
func NewQCOW2Builder(opts ...QCOW2Option) *QCOW2Builder {
	b := &QCOW2Builder{
		autoSize: true,
		size:     20 * 1024 * 1024, // Default 20MB (ext4 minimum)
		format:   "qcow2",
		fs:       NewEXT4Filesystem(),
	}

	for _, opt := range opts {
		opt(b)
	}

	return b
}

// Execute builds the filesystem, writes files, wraps the raw disk image in a
// qcow2 container, and returns the qcow2 bytes.
//
// backingFile is accepted for interface compatibility but ignored; the image
// is always written as a fresh qcow2 container.
func (b *QCOW2Builder) Execute(files map[string]*FileEntry, backingFile string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.autoSize || b.size == 0 {
		b.size = b.calculateSize(files)
		if b.size < 20*1024*1024 {
			b.size = 20 * 1024 * 1024
		}
	}

	// Create the filesystem in memory
	if err := b.fs.Create(nil, b.size); err != nil {
		return nil, fmt.Errorf("failed to create filesystem: %w", err)
	}

	// Write files to the filesystem
	for path, entry := range files {
		if err := b.writeEntry(path, entry); err != nil {
			return nil, fmt.Errorf("failed to write %s: %w", path, err)
		}
	}

	// Materialize the raw disk image
	rawBytes, err := b.rawImage()
	if err != nil {
		return nil, fmt.Errorf("failed to materialize raw disk image: %w", err)
	}

	// Wrap in qcow2
	out, err := WriteQCOW2ImageBytes(rawBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap in qcow2: %w", err)
	}

	return out, nil
}

// BuildImage is kept for compatibility with the pre-existing builder
// callers; it is an alias for Execute.
func (b *QCOW2Builder) BuildImage(files map[string]*FileEntry, backingFile string) ([]byte, error) {
	return b.Execute(files, backingFile)
}

// rawImage materializes the raw disk image bytes from the backing filesystem.
func (b *QCOW2Builder) rawImage() ([]byte, error) {
	if fs, ok := b.fs.(*EXT4Filesystem); ok {
		return fs.RawImage()
	}
	var buf bytes.Buffer
	if err := b.fs.WriteBacking(newTestWriterAtFromBuffer(&buf)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FileEntry represents a file to be added to the image.
type FileEntry struct {
	Data          []byte
	Mode          uint32
	SymlinkTarget string // If non-empty, creates a symlink
	UID           int
	GID           int
}

func (b *QCOW2Builder) writeEntry(path string, entry *FileEntry) error {
	switch {
	case entry.SymlinkTarget != "":
		if fs, ok := b.fs.(*EXT4Filesystem); ok {
			return fs.CreateSymlink(path, entry.SymlinkTarget)
		}
		return fmt.Errorf("symlinks not supported for filesystem type %v", b.fs.Type())
	default:
		if fs, ok := b.fs.(*EXT4Filesystem); ok {
			return fs.WriteToFile(path, entry.Data, entry.Mode)
		}
		return fmt.Errorf("files not supported for filesystem type %v", b.fs.Type())
	}
}

// calculateSize estimates the required disk size.
func (b *QCOW2Builder) calculateSize(files map[string]*FileEntry) int64 {
	var totalSize int64
	for _, entry := range files {
		if entry.SymlinkTarget == "" {
			totalSize += int64(len(entry.Data))
		}
	}
	// Add 10% overhead for filesystem metadata
	estimated := (totalSize * 11) / 10
	const minSize = 20 * 1024 * 1024
	if estimated < minSize {
		return minSize
	}
	return estimated
}

// WriteQCOW2ImageBytes wraps a raw disk image (GPT + ext4) in a qcow2 container.
func WriteQCOW2ImageBytes(rawImage []byte) ([]byte, error) {
	if len(rawImage) == 0 {
		return nil, fmt.Errorf("empty raw image")
	}
	return WriteQCOW2Bytes(rawImage)
}

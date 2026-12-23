package disk

import (
	"io"
	"io/fs"
	"os"
	"path"
	"time"

	"github.com/diskfs/go-diskfs/backend"
)

// readerAtBackend implements backend.Storage over a read-only
// io.ReaderAt (for example a QCOW2Reader), so filesystem readers can
// consume a lazy source directly. Writes are refused.
type readerAtBackend struct {
	src    io.ReaderAt
	size   int64
	path   string
	offset int64
}

// NewReaderAtBackend wraps src (size bytes, read from path) as a
// read-only backend.Storage.
func NewReaderAtBackend(src io.ReaderAt, size int64, path string) *readerAtBackend {
	return &readerAtBackend{src: src, size: size, path: path}
}

// backend.Storage interface guard
var _ backend.Storage = (*readerAtBackend)(nil)

// Sys returns an error: a lazy reader has no OS file for ioctls.
func (b *readerAtBackend) Sys() (*os.File, error) {
	return nil, backend.ErrNotSuitable
}

// Writable returns an error: the backend is read-only.
func (b *readerAtBackend) Writable() (backend.WritableFile, error) {
	return nil, backend.ErrIncorrectOpenMode
}

// Write returns an error: the backend is read-only.
func (b *readerAtBackend) Write(p []byte) (int, error) {
	return 0, backend.ErrIncorrectOpenMode
}

// WriteAt returns an error: the backend is read-only.
func (b *readerAtBackend) WriteAt(p []byte, off int64) (int, error) {
	return 0, backend.ErrIncorrectOpenMode
}

// Stat returns file info describing the source.
func (b *readerAtBackend) Stat() (fs.FileInfo, error) {
	return &readerAtFileInfo{size: b.size, name: path.Base(b.path)}, nil
}

// Read reads sequentially from the tracked offset. It never returns a
// non-nil error together with n > 0: a read that reaches the end
// returns the remaining bytes, and the next read returns io.EOF.
func (b *readerAtBackend) Read(p []byte) (int, error) {
	if b.offset >= b.size {
		return 0, io.EOF
	}
	if int64(len(p)) > b.size-b.offset {
		p = p[:b.size-b.offset]
	}
	n, err := b.src.ReadAt(p, b.offset)
	b.offset += int64(n)
	return n, err
}

// ReadAt delegates to the wrapped source.
func (b *readerAtBackend) ReadAt(p []byte, off int64) (int, error) {
	return b.src.ReadAt(p, off)
}

// Seek sets the offset for the next Read.
func (b *readerAtBackend) Seek(offset int64, whence int) (int64, error) {
	var newOffset int64
	switch whence {
	case io.SeekStart:
		newOffset = offset
	case io.SeekCurrent:
		newOffset = b.offset + offset
	case io.SeekEnd:
		newOffset = b.size + offset
	}
	if newOffset < 0 {
		return b.offset, nil
	}
	b.offset = newOffset
	return b.offset, nil
}

// Close does nothing: the backend does not own the source.
func (b *readerAtBackend) Close() error {
	return nil
}

// Path returns the source path.
func (b *readerAtBackend) Path() string {
	return b.path
}

// readerAtFileInfo implements fs.FileInfo for the read-only backend
type readerAtFileInfo struct {
	size int64
	name string
}

func (m *readerAtFileInfo) Name() string       { return m.name }
func (m *readerAtFileInfo) Size() int64        { return m.size }
func (m *readerAtFileInfo) Mode() fs.FileMode  { return 0444 }
func (m *readerAtFileInfo) ModTime() time.Time { return time.Time{} }
func (m *readerAtFileInfo) IsDir() bool        { return false }
func (m *readerAtFileInfo) Sys() interface{}   { return nil }

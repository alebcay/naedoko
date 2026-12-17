package filesystem

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/diskfs/go-diskfs/backend"
)

// memoryBackend implements backend.Storage using an in-memory bytes.Buffer
type memoryBackend struct {
	buf      *bytes.Buffer
	offset   int64
	readOnly bool
}

// NewMemoryBackend creates a new in-memory backend with the given size.
func NewMemoryBackend(size int64) *memoryBackend {
	return &memoryBackend{
		buf:    bytes.NewBuffer(make([]byte, size)),
		offset: 0,
	}
}

// NewMemoryBackendFromBuffer creates a new in-memory backend from an existing buffer.
func NewMemoryBackendFromBuffer(buf *bytes.Buffer) *memoryBackend {
	return &memoryBackend{
		buf:    buf,
		offset: 0,
	}
}

// backend.Storage interface guard
var _ backend.Storage = (*memoryBackend)(nil)

// Sys returns nil since this is an in-memory backend
func (m *memoryBackend) Sys() (*os.File, error) {
	return nil, backend.ErrNotSuitable
}

// Writable returns a writable file interface
func (m *memoryBackend) Writable() (backend.WritableFile, error) {
	if m.readOnly {
		return nil, backend.ErrIncorrectOpenMode
	}
	return m, nil
}

// Stat returns file info
func (m *memoryBackend) Stat() (fs.FileInfo, error) {
	return &memoryFileInfo{size: int64(m.buf.Len())}, nil
}

// Read reads from the buffer
func (m *memoryBackend) Read(p []byte) (n int, err error) {
	if m.offset >= int64(m.buf.Len()) {
		return 0, io.EOF
	}
	n = copy(p, m.buf.Bytes()[m.offset:])
	m.offset += int64(n)
	return n, nil
}

// ReadAt reads from the buffer at offset
func (m *memoryBackend) ReadAt(p []byte, off int64) (n int, err error) {
	if off >= int64(m.buf.Len()) {
		return 0, io.EOF
	}
	n = copy(p, m.buf.Bytes()[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Write writes to the buffer
func (m *memoryBackend) Write(p []byte) (n int, err error) {
	if m.readOnly {
		return 0, backend.ErrIncorrectOpenMode
	}
	// Expand buffer if needed
	end := m.offset + int64(len(p))
	if end > int64(m.buf.Len()) {
		m.buf.Grow(int(end - int64(m.buf.Len())))
		// Extend the buffer with zeros
		for m.buf.Len() < int(end) {
			m.buf.WriteByte(0)
		}
	}
	n = copy(m.buf.Bytes()[m.offset:], p)
	m.offset += int64(n)
	return n, nil
}

// WriteAt writes to the buffer at offset
func (m *memoryBackend) WriteAt(p []byte, off int64) (n int, err error) {
	if m.readOnly {
		return 0, backend.ErrIncorrectOpenMode
	}
	// Expand buffer if needed
	end := off + int64(len(p))
	if end > int64(m.buf.Len()) {
		m.buf.Grow(int(end - int64(m.buf.Len())))
		for m.buf.Len() < int(end) {
			m.buf.WriteByte(0)
		}
	}
	n = copy(m.buf.Bytes()[off:], p)
	return n, nil
}

// Seek sets the offset
func (m *memoryBackend) Seek(offset int64, whence int) (int64, error) {
	var newOffset int64
	switch whence {
	case io.SeekStart:
		newOffset = offset
	case io.SeekCurrent:
		newOffset = m.offset + offset
	case io.SeekEnd:
		newOffset = int64(m.buf.Len()) + offset
	}
	if newOffset < 0 {
		return m.offset, nil
	}
	m.offset = newOffset
	return m.offset, nil
}

// Close does nothing for in-memory backend
func (m *memoryBackend) Close() error {
	return nil
}

// Path returns empty string for in-memory backend
func (m *memoryBackend) Path() string {
	return ""
}

// memoryFileInfo implements fs.FileInfo for the memory backend
type memoryFileInfo struct {
	size int64
}

func (m *memoryFileInfo) Name() string       { return "memory.img" }
func (m *memoryFileInfo) Size() int64        { return m.size }
func (m *memoryFileInfo) Mode() fs.FileMode  { return 0644 }
func (m *memoryFileInfo) ModTime() time.Time { return time.Time{} }
func (m *memoryFileInfo) IsDir() bool        { return false }
func (m *memoryFileInfo) Sys() interface{}   { return nil }
// Bytes returns a copy of the raw buffer contents.
func (m *memoryBackend) Bytes() []byte {
	return append([]byte(nil), m.buf.Bytes()...)
}

// Len returns the length of the internal buffer.
func (m *memoryBackend) Len() int {
	return m.buf.Len()
}

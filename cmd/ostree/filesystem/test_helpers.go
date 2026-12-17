package filesystem

import (
	"bytes"
	"io"
)

// testWriterAt wraps a bytes.Buffer to implement io.WriterAt
type testWriterAt struct {
	buf *bytes.Buffer
}

// WriteAt implements io.WriterAt
func (w *testWriterAt) WriteAt(p []byte, off int64) (n int, err error) {
	// Expand buffer if needed
	end := off + int64(len(p))
	if end > int64(w.buf.Len()) {
		w.buf.Grow(int(end - int64(w.buf.Len())))
		for w.buf.Len() < int(end) {
			w.buf.WriteByte(0)
		}
	}
	n = copy(w.buf.Bytes()[off:], p)
	return n, nil
}

// newTestWriterAt creates a new test writer at
func newTestWriterAt() *testWriterAt {
	return &testWriterAt{buf: bytes.NewBuffer(nil)}
}

// newTestWriterAtFromBuffer creates a new test writer at from existing buffer
func newTestWriterAtFromBuffer(buf *bytes.Buffer) *testWriterAt {
	return &testWriterAt{buf: buf}
}

// buffer implements both io.WriterAt and io.Reader for tests
type buffer struct {
	buf *bytes.Buffer
}

// newBuffer creates a new buffer for testing
func newBuffer() *buffer {
	return &buffer{buf: bytes.NewBuffer(nil)}
}

func (b *buffer) WriteAt(p []byte, off int64) (n int, err error) {
	return (&testWriterAt{buf: b.buf}).WriteAt(p, off)
}

func (b *buffer) Read(p []byte) (n int, err error) {
	return b.buf.Read(p)
}

func (b *buffer) ReadAt(p []byte, off int64) (n int, err error) {
	data := b.buf.Bytes()
	if off >= int64(len(data)) {
		return 0, io.EOF
	}
	n = copy(p, data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (b *buffer) Bytes() []byte {
	return b.buf.Bytes()
}

func (b *buffer) Len() int {
	return b.buf.Len()
}
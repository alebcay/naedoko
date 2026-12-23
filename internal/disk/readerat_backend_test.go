package disk

import (
	"bytes"
	"io"
	"testing"

	"github.com/diskfs/go-diskfs/backend"
)

// TestReaderAtBackend checks the read-only storage adapter: reads
// delegate to the wrapped source, and every write path is refused.
func TestReaderAtBackend(t *testing.T) {
	src := bytes.NewReader([]byte("0123456789"))
	const sourcePath = "source.qcow2"
	b := NewReaderAtBackend(src, int64(src.Len()), sourcePath)

	p := make([]byte, 4)
	if _, err := b.ReadAt(p, 2); err != nil || string(p) != "2345" {
		t.Fatalf("ReadAt(2) = %q, %v; want \"2345\", nil", p, err)
	}
	n, err := b.ReadAt(p, 8)
	if n != 2 || err != io.EOF || string(p[:2]) != "89" {
		t.Fatalf("ReadAt(8) = (%d, %q); want (2, io.EOF) with \"89\"", n, p[:n])
	}

	if _, err := b.Seek(4, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	n, err = b.Read(p)
	if n != 4 || err != nil || string(p) != "4567" {
		t.Fatalf("Read after Seek = (%d, %q, %v); want (4, \"4567\", nil)", n, p, err)
	}
	// A read that reaches the end returns the remaining bytes; the next
	// read returns io.EOF.
	if _, err := b.Seek(8, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	n, err = b.Read(p)
	if n != 2 || err != nil || string(p[:2]) != "89" {
		t.Fatalf("Read to the end = (%d, %q, %v); want (2, \"89\", nil)", n, p[:n], err)
	}
	n, err = b.Read(p)
	if n != 0 || err != io.EOF {
		t.Fatalf("Read at the end = (%d, %v); want (0, io.EOF)", n, err)
	}

	if _, err := b.Write(p); err != backend.ErrIncorrectOpenMode {
		t.Errorf("Write error = %v, want %v", err, backend.ErrIncorrectOpenMode)
	}
	if _, err := b.WriteAt(p, 0); err != backend.ErrIncorrectOpenMode {
		t.Errorf("WriteAt error = %v, want %v", err, backend.ErrIncorrectOpenMode)
	}
	if _, err := b.Writable(); err != backend.ErrIncorrectOpenMode {
		t.Errorf("Writable error = %v, want %v", err, backend.ErrIncorrectOpenMode)
	}
	if _, err := b.Sys(); err != backend.ErrNotSuitable {
		t.Errorf("Sys error = %v, want %v", err, backend.ErrNotSuitable)
	}
	if got := b.Path(); got != sourcePath {
		t.Errorf("Path() = %q, want %q", got, sourcePath)
	}
	st, err := b.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != int64(src.Len()) {
		t.Errorf("Stat().Size() = %d, want %d", st.Size(), src.Len())
	}
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

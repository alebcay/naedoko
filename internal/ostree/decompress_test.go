// Package ostree tests object decompression.
package ostree

import (
	"bytes"
	"compress/zlib"
	"testing"

	"github.com/ulikunitz/xz/lzma"
)

func TestDecompressObject(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected []byte
		wantErr  bool
	}{
		{
			name:     "raw/uncompressed",
			input:    []byte("hello world"),
			expected: []byte("hello world"),
		},
		{
			name:     "empty",
			input:    []byte{},
			expected: []byte{},
		},
		{
			name:     "zlib compressed",
			input:    compressZlib([]byte("hello zlib")),
			expected: []byte("hello zlib"),
		},
		{
			name:    "LZMA invalid data",
			input:   []byte{0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecompressObject(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("DecompressObject() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && !bytes.Equal(got, tt.expected) {
				t.Errorf("DecompressObject() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestDecompressObjectZlib(t *testing.T) {
	original := []byte("test content for zlib compression")
	compressed := compressZlib(original)

	got, err := DecompressObject(compressed)
	if err != nil {
		t.Fatalf("DecompressObject() error = %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("DecompressObject() = %q, want %q", got, original)
	}
}

func TestDecompressObjectLZMA(t *testing.T) {
	original := []byte("test content for LZMA compression")

	var buf bytes.Buffer
	w, err := lzma.NewWriter(&buf)
	if err != nil {
		t.Fatalf("failed to create LZMA writer: %v", err)
	}
	if _, err := w.Write(original); err != nil {
		t.Fatalf("failed to compress: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("failed to close writer: %v", err)
	}
	compressed := buf.Bytes()

	if len(compressed) < 2 || compressed[0] != 0x5d {
		t.Fatalf("LZMA test data has wrong magic byte: %x", compressed[0])
	}

	got, err := DecompressObject(compressed)
	if err != nil {
		t.Fatalf("DecompressObject() error = %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("DecompressObject() = %q, want %q", got, original)
	}
}

// compressZlib compresses data using zlib (for test fixtures)
func compressZlib(data []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write(data)
	w.Close()
	return buf.Bytes()
}

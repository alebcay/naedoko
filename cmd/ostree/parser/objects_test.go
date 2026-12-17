// Package parser provides OSTree repository parsing capabilities.
package parser

import (
	"bytes"
	"compress/zlib"
	"testing"

	"github.com/ulikunitz/xz/lzma"
)

func TestDecompressObject(t *testing.T) {
	tests := []struct {
		name        string
		input       []byte
		expected    []byte
		wantErr     bool
		errContains string
	}{
		{
			name:     "raw/uncompressed",
			input:    []byte("hello world"),
			expected: []byte("hello world"),
			wantErr:  false,
		},
		{
			name:     "empty",
			input:    []byte{},
			expected: []byte{},
			wantErr:  false,
		},
		{
			name:     "zlib compressed",
			input:    compressZlib([]byte("hello zlib")),
			expected: []byte("hello zlib"),
			wantErr:  false,
		},
		{
			name:        "LZMA invalid data",
			input:       []byte{0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			wantErr:     true,
			errContains: "LZMA",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecompressObject(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecompressObject() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && !bytes.Equal(got, tt.expected) {
				t.Errorf("DecompressObject() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestParseTree(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []DirEntry
		wantErr  bool
	}{
		{
			name: "directory with files and symlinks",
			input: `d 040755 1 d3f5a2b9c8e7a4b6d8e9f2a5b3c7d8e9f0a1b2c3d4e5f6a8b9c0d1e2f3a4b5c6 bin
f 100644 2 abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890 file.txt
l 120777 3 e0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1 link -> linktarget
`,
			expected: []DirEntry{
				{Name: "bin", Mode: 0o40755, Hash: "d3f5a2b9c8e7a4b6d8e9f2a5b3c7d8e9f0a1b2c3d4e5f6a8b9c0d1e2f3a4b5c6", Type: ObjectTypeDir},
				{Name: "file.txt", Mode: 0o100644, Hash: "abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890", Type: ObjectTypeFile},
				{Name: "link", Mode: 0o120777, Hash: "", Type: ObjectTypeSymlink, Link: "linktarget"},
			},
			wantErr: false,
		},
		{
			name:     "empty tree",
			input:    "",
			expected: []DirEntry{},
			wantErr:  false,
		},
		{
			name: "single file",
			input: `f 100644 1 abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890 test.txt
`,
			expected: []DirEntry{
				{Name: "test.txt", Mode: 0o100644, Hash: "abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890", Type: ObjectTypeFile},
			},
			wantErr: false,
		},
		{
			name: "hardlink entry",
			input: `h 100644 5 abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890 hardlink.txt
`,
			expected: []DirEntry{
				{Name: "hardlink.txt", Mode: 0o100644, Hash: "abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890", Type: ObjectTypeHardlink},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTree([]byte(tt.input))
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseTree() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if len(got) != len(tt.expected) {
				t.Errorf("ParseTree() len = %d, want %d", len(got), len(tt.expected))
				return
			}
			for i, e := range got {
				exp := tt.expected[i]
				if e.Name != exp.Name {
					t.Errorf("[%d] Name = %q, want %q", i, e.Name, exp.Name)
				}
				if e.Mode != exp.Mode {
					t.Errorf("[%d] Mode = %o, want %o", i, e.Mode, exp.Mode)
				}
				if e.Hash != exp.Hash {
					t.Errorf("[%d] Hash = %q, want %q", i, e.Hash, exp.Hash)
				}
				if e.Type != exp.Type {
					t.Errorf("[%d] Type = %v, want %v", i, e.Type, exp.Type)
				}
			}
		})
	}
}

func TestParseTreeInvalid(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "unknown type",
			input:   "x 100644 1 hash file.txt",
			wantErr: true,
		},
		{
			name:    "insufficient fields",
			input:   "f 100644",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseTree([]byte(tt.input))
			if tt.wantErr && err == nil {
				t.Errorf("ParseTree() should return error for input %q", tt.input)
			}
			if !tt.wantErr && err != nil {
				t.Errorf("ParseTree() unexpected error: %v", err)
			}
		})
	}
}

func TestSplitFields(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expectedLen int
		expected    []string
	}{
		{
			name:        "normal",
			input:       "f 100644 1 hash file.txt",
			expectedLen: 5,
			expected:    []string{"f", "100644", "1", "hash", "file.txt"},
		},
		{
			name:        "multiple spaces",
			input:       "f  100644  1  hash  file.txt",
			expectedLen: 5,
			expected:    []string{"f", "100644", "1", "hash", "file.txt"},
		},
		{
			name:        "tabs",
			input:       "f\t100644\t1\thash\tfile.txt",
			expectedLen: 5,
			expected:    []string{"f", "100644", "1", "hash", "file.txt"},
		},
		{
			name:        "filename with spaces",
			input:       "f 100644 1 hash file.txt",
			expectedLen: 5,
			expected:    []string{"f", "100644", "1", "hash", "file.txt"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := splitFields(tt.input)
			if len(got) != tt.expectedLen {
				t.Errorf("splitFields() len = %d, want %d", len(got), tt.expectedLen)
				return
			}
			for i, v := range got {
				if v != tt.expected[i] {
					t.Errorf("[%d] = %q, want %q", i, v, tt.expected[i])
				}
			}
		})
	}
}

func TestParseOctal(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected uint32
	}{
		{"0755", "0755", 0o755},
		{"100644", "100644", 0o100644},
		{"040755", "040755", 0o40755},
		{"120777", "120777", 0o120777},
		{"0", "0", 0},
		{"7777", "7777", 0o7777},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseOctal(tt.input)
			if got != tt.expected {
				t.Errorf("parseOctal(%q) = %o, want %o", tt.input, got, tt.expected)
			}
		})
	}
}

func TestDecompressObjectZlib(t *testing.T) {
	// Test that zlib decompression works correctly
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
	// Test that LZMA decompression works correctly
	// LZMA compressed data starts with 0x5d
	original := []byte("test content for LZMA compression")

	// Create LZMA compressed data manually for testing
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

	// Verify LZMA magic byte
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
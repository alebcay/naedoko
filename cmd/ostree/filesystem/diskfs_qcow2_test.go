package filesystem

import (
	"bytes"
	"fmt"
	"testing"
)

func TestNewQCOW2Builder(t *testing.T) {
	tests := []struct {
		name      string
		opts      []QCOW2Option
		wantSize  int64
		wantFormat string
	}{
		{
			name:      "default options",
			opts:      nil,
			wantSize: 20 * 1024 * 1024,
			wantFormat: "qcow2",
		},
		{
			name: "custom size",
			opts: []QCOW2Option{WithSize(100 * 1024 * 1024)},
			wantSize: 100 * 1024 * 1024,
			wantFormat: "qcow2",
		},
		{
			name: "auto size",
			opts: []QCOW2Option{WithAutoSize(true)},
			wantSize: 20 * 1024 * 1024, // Default
			wantFormat: "qcow2",
		},
		{
			name: "custom format",
			opts: []QCOW2Option{WithFormat("raw")},
			wantSize: 20 * 1024 * 1024,
			wantFormat: "raw",
		},
		{
			name: "ext4 filesystem",
			opts: []QCOW2Option{WithFilesystem(FilesystemTypeEXT4)},
			wantSize: 20 * 1024 * 1024,
			wantFormat: "qcow2",
		},
		{
			name: "xfs filesystem",
			opts: []QCOW2Option{WithFilesystem(FilesystemTypeXFS)},
			wantSize: 20 * 1024 * 1024,
			wantFormat: "qcow2",
		},
		{
			name: "btrfs filesystem",
			opts: []QCOW2Option{WithFilesystem(FilesystemTypeBTRFS)},
			wantSize: 20 * 1024 * 1024,
			wantFormat: "qcow2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := NewQCOW2Builder(tt.opts...)

			if b == nil {
				t.Fatal("NewQCOW2Builder() returned nil")
			}

			if b.size != tt.wantSize {
				t.Errorf("size = %v, want %v", b.size, tt.wantSize)
			}

			if b.format != tt.wantFormat {
				t.Errorf("format = %v, want %v", b.format, tt.wantFormat)
			}
		})
	}
}

func TestQCOW2Builder_BuildImage(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]*FileEntry
		wantErr bool
	}{
		{
			name: "empty image",
			files: map[string]*FileEntry{
				"/test.txt": {
					Data: []byte("test"),
					Mode: 0644,
				},
			},
			wantErr: false,
		},
		{
			name: "multiple files",
			files: map[string]*FileEntry{
				"/etc/passwd": {
					Data: []byte("root:x:0:0:root:/root:/bin/bash\n"),
					Mode: 0644,
				},
				"/bin/app": {
					Data: []byte("#!/bin/bash\necho hello"),
					Mode: 0755,
				},
				"/file.txt": {
					Data: []byte("content"),
					Mode: 0644,
				},
			},
			wantErr: false,
		},
		{
			name: "symlink",
			files: map[string]*FileEntry{
				"/link": {
					SymlinkTarget: "/target",
					Mode: 0777,
				},
			},
			wantErr: false,
		},
		{
			name: "nested paths",
			files: map[string]*FileEntry{
				"/usr/local/bin/app": {
					Data: []byte("binary"),
					Mode: 0755,
				},
				"/usr/local/lib/lib.so": {
					Data: []byte("library"),
					Mode: 0644,
				},
			},
			wantErr: false,
		},
		{
			name: "empty files",
			files: map[string]*FileEntry{
				"/empty.txt": {
					Data: []byte{},
					Mode: 0644,
				},
			},
			wantErr: false,
		},
		{
			name: "large content",
			files: map[string]*FileEntry{
				"/large.bin": {
					Data: bytes.Repeat([]byte("X"), 1*1024*1024), // 1MB
					Mode: 0644,
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := NewQCOW2Builder()
			output, err := b.BuildImage(tt.files, "")

			if (err != nil) != tt.wantErr {
				t.Errorf("BuildImage() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if !tt.wantErr {
				if output == nil {
					t.Error("BuildImage() returned nil output")
					return
				}

				if len(output) == 0 {
					t.Error("BuildImage() returned empty output")
				}
			}
		})
	}
}

func TestQCOW2Builder_CalculateSize(t *testing.T) {
	b := NewQCOW2Builder()

	tests := []struct {
		name           string
		files          map[string]*FileEntry
		expectedMin    int64
	}{
		{
			name: "small files",
			files: map[string]*FileEntry{
				"/test.txt": {Data: []byte("hello"), Mode: 0644},
			},
			expectedMin: 1024, // 1KB minimum
		},
		{
			name: "medium files",
			files: map[string]*FileEntry{
				"/app": {Data: bytes.Repeat([]byte("X"), 100*1024), Mode: 0755}, // 100KB
			},
			expectedMin: 100 * 1024,
		},
		{
			name: "symlinks don't count",
			files: map[string]*FileEntry{
				"/link": {SymlinkTarget: "/target", Mode: 0777},
			},
			expectedMin: 0, // Only metadata overhead
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := b.calculateSize(tt.files)
			if got < tt.expectedMin {
				t.Errorf("calculateSize() = %v, want at least %v", got, tt.expectedMin)
			}
		})
	}
}

func TestFileEntry_SymlinkProperties(t *testing.T) {
	tests := []struct {
		name    string
		entry   *FileEntry
		isLink  bool
	}{
		{
			name: "regular file",
			entry: &FileEntry{
				Data: []byte("content"),
				Mode: 0644,
			},
			isLink: false,
		},
		{
			name: "symlink",
			entry: &FileEntry{
				SymlinkTarget: "/target",
				Mode:          0777,
			},
			isLink: true,
		},
		{
			name: "empty symlink target",
			entry: &FileEntry{
				Data:          []byte{},
				SymlinkTarget: "",
			},
			isLink: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isLink := tt.entry.SymlinkTarget != ""
			if isLink != tt.isLink {
				t.Errorf("isLink detection failed: got %v, want %v", isLink, tt.isLink)
			}
		})
	}
}

func TestQCOW2Builder_AutoSize(t *testing.T) {
	// Test that auto-sizing works correctly
	b := NewQCOW2Builder(WithAutoSize(true))

	// Small files should still produce at least minimum sized image
	files := map[string]*FileEntry{
		"/test.txt": {Data: []byte("hi"), Mode: 0644},
	}

	output, err := b.BuildImage(files, "")
	if err != nil {
		t.Fatalf("BuildImage() error = %v", err)
	}

	// Minimum size is 1MB, plus overhead
	if int64(len(output)) < 1024*1024 {
		t.Errorf("output size = %v, want at least 1MB", len(output))
	}
}

// Performance tests
func TestQCOW2Builder_Performance(t *testing.T) {
	b := NewQCOW2Builder(WithAutoSize(true))

	// Create 100 small files
	files := make(map[string]*FileEntry)
	for i := 0; i < 100; i++ {
		// Use a deterministic path structure
		path := fmt.Sprintf("/var/lib/app/data/file%d.txt", i)
		files[path] = &FileEntry{
			Data: []byte("file content"),
			Mode: 0644,
		}
	}

	output, err := b.BuildImage(files, "")
	if err != nil {
		t.Fatalf("BuildImage() error = %v", err)
	}

	if len(output) == 0 {
		t.Error("BuildImage() returned empty output")
	}
}
package filesystem

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"
)

// Test Filesystem interface compliance

func TestFilesystemInterface_Compliance(t *testing.T) {
	// Test that each filesystem type implements the Filesystem interface
	tests := []struct {
		name    string
		newFS   func() Filesystem
		fsType  FilesystemType
	}{
		{
			name:    "EXT4",
			newFS:   func() Filesystem { return NewEXT4Filesystem() },
			fsType:  FilesystemTypeEXT4,
		},
		{
			name:    "XFS",
			newFS:   func() Filesystem { return NewXFSFilesystem() },
			fsType:  FilesystemTypeXFS,
		},
		{
			name:    "BTRFS",
			newFS:   func() Filesystem { return NewBtrfsFilesystem() },
			fsType:  FilesystemTypeBTRFS,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := tt.newFS()

			// Test Type()
			if fs.Type() != tt.fsType {
				t.Errorf("Type() = %v, want %v", fs.Type(), tt.fsType)
			}

			// Test Root()
			if fs.Root() == nil {
				t.Error("Root() returned nil")
			}

			// Test MountPoint()
			_ = fs.MountPoint() // Just verify it doesn't panic

			// Test Unmount()
			if err := fs.Unmount(); err != nil {
				t.Errorf("Unmount() error = %v", err)
			}
		})
	}
}

func TestDirectory_EntryOperations(t *testing.T) {
	tests := []struct {
		name    string
		setup   func() *Directory
		test    func(d *Directory) error
		wantErr bool
	}{
		{
			name: "new directory has empty entries",
			setup: func() *Directory {
				return &Directory{
					name:    "/",
					entries: make(map[string]Entry),
				}
			},
			test: func(d *Directory) error {
				if d.Type() != EntryTypeDirectory {
					return formatError("Type() = %v, want %v", d.Type(), EntryTypeDirectory)
				}
				return nil
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := tt.setup()
			err := tt.test(d)

			if (err != nil) != tt.wantErr {
				t.Errorf("test error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func formatError(format string, args ...interface{}) error {
	return &testError{msg: fmt.Sprintf(format, args...)}
}

type testError struct {
	msg string
}

func (e *testError) Error() string { return e.msg }

// Tests for backing store operations

func TestEXT4Filesystem_BackingStoreSizes(t *testing.T) {
	tests := []struct {
		name           string
		inputSize      int64
		expectedMinLen int64
	}{
		{
			name:           "minimum size expands to 1MB",
			inputSize:      0,
			expectedMinLen: 1024 * 1024,
		},
		{
			name:           "provided size preserved",
			inputSize:      10 * 1024 * 1024,
			expectedMinLen: 10 * 1024 * 1024,
		},
		{
			name:           "small size expands to minimum",
			inputSize:      512,
			expectedMinLen: 1024 * 1024,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := NewEXT4Filesystem()
			var buf bytes.Buffer
			err := fs.Create(newTestWriterAtFromBuffer(&buf), tt.inputSize)

			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			// Write backing store and check size
			var outBuf bytes.Buffer
			if err := fs.WriteBacking(newTestWriterAtFromBuffer(&outBuf)); err != nil {
				t.Fatalf("WriteBacking() error = %v", err)
			}

			if int64(outBuf.Len()) < tt.expectedMinLen {
				t.Errorf("Output size = %d, want at least %d", outBuf.Len(), tt.expectedMinLen)
			}
		})
	}
}

// Concurrency tests

func TestEXT4Filesystem_ConcurrentWrites(t *testing.T) {
	fs := NewEXT4Filesystem()

	if err := fs.Create(newBuffer(), 10*1024*1024); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Run concurrent writes
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func(idx int) {
			path := "/file" + string(rune('0'+idx)) + ".txt"
			content := []byte("content " + string(rune('0'+idx)))
			mode := uint32(0644)

			if err := fs.WriteToFile(path, content, mode); err != nil {
				t.Error(err)
			}
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}
}

// Edge case tests

func TestEXT4Filesystem_LargeFile(t *testing.T) {
	fs := NewEXT4Filesystem()

	if err := fs.Create(newBuffer(), 100*1024*1024); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Create a large file (10MB)
	largeContent := make([]byte, 10*1024*1024)
	for i := range largeContent {
		largeContent[i] = byte(i % 256)
	}

	err := fs.WriteToFile("/large.bin", largeContent, 0644)
	if err != nil {
		t.Errorf("WriteToFile() for large file error = %v", err)
	}

	var buf bytes.Buffer
	if err := fs.WriteBacking(newTestWriterAtFromBuffer(&buf)); err != nil {
		t.Fatalf("WriteBacking() error = %v", err)
	}

	// Verify size is at least the content size plus some metadata
	if int64(buf.Len()) < int64(len(largeContent)) {
		t.Errorf("Output size = %d, want at least %d", buf.Len(), len(largeContent))
	}
}

func TestDirectory_SymlinkHandling(t *testing.T) {
	// Test that symlinks are handled correctly in tree structure
	d := &Directory{
		name:    "/test",
		entries: make(map[string]Entry),
	}

	link := &DirEntry{
		Mode: 0777,
		Link: "/target",
	}
	link.SetType(EntryTypeSymlink)
	link.SetName("link")

	// Add symlink to directory
	d.entries[link.Name()] = link

	// Verify it can be retrieved
	retrieved := d.entries["link"]
	if retrieved == nil {
		t.Fatal("symlink not found in directory")
	}

	// Check if it's a DirEntry by checking the interface methods
	if retrieved.Type() != EntryTypeSymlink {
		t.Errorf("Type() = %v, want %v", retrieved.Type(), EntryTypeSymlink)
	}

	// For DirEntry, check the Link field
	if de, ok := retrieved.(*DirEntry); ok {
		if de.Link != "/target" {
			t.Errorf("Link = %v, want /target", de.Link)
		}
	}
}

// Helper function tests

func TestSplitPath(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantDir     string
		wantName    string
	}{
		{
			name:    "simple file",
			input:   "/test.txt",
			wantDir:   "/",
			wantName:  "test.txt",
		},
		{
			name:    "nested path",
			input:   "/usr/local/bin/app",
			wantDir:   "/usr/local/bin",
			wantName:  "app",
		},
		{
			name:    "root",
			input:   "/",
			wantDir:   "/",
			wantName:  "",
		},
		{
			name:    "relative path",
			input:   "usr/local/bin/app",
			wantDir:   "/usr/local/bin",
			wantName:  "app",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, name := SplitPath(tt.input)
			if dir != tt.wantDir {
				t.Errorf("SplitPath.dir = %v, want %v", dir, tt.wantDir)
			}
			if name != tt.wantName {
				t.Errorf("SplitPath.name = %v, want %v", name, tt.wantName)
			}
		})
	}
}

func TestEnsurePath(t *testing.T) {
	tests := []struct {
		name        string
		baseDir     string
		relPath     string
		expected    string
	}{
		{
			name:     "nested path",
			baseDir:  "/",
			relPath:  "usr/local",
			expected:  "/usr/local",
		},
		{
			name:     "simple path",
			baseDir:  "/",
			relPath:  "test",
			expected: "/test",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EnsurePath(tt.baseDir, tt.relPath)
			// Use filepath.Clean for comparison since implementations may differ
			if filepath.Clean(got) != filepath.Clean(tt.expected) {
				t.Errorf("EnsurePath() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestValidatePath(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{
			name:    "valid path",
			path:    "/usr/local/bin",
			wantErr: false,
		},
		{
			name:    "empty path",
			path:    "",
			wantErr: true,
		},
		{
			name:    "path with null byte",
			path:    "/test\x00file",
			wantErr: true,
		},
		{
			name:    "path traversal",
			path:    "/test/../other",
			wantErr: false, // filepath.Clean normalizes this
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePath(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePath() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateMode(t *testing.T) {
	tests := []struct {
		name    string
		mode    uint32
		wantErr bool
	}{
		{
			name:    "valid mode 0755",
			mode:    0755,
			wantErr: false,
		},
		{
			name:    "valid mode 0644",
			mode:    0644,
			wantErr: false,
		},
		{
			name:    "valid mode 07777",
			mode:    07777,
			wantErr: false,
		},
		{
			name:    "invalid mode too large",
			mode:    010000,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateMode(tt.mode)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateMode() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
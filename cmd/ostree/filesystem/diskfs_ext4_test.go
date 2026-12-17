package filesystem

import (
	"bytes"
	"testing"
)

func TestNewEXT4Filesystem(t *testing.T) {
	fs := NewEXT4Filesystem()

	if fs == nil {
		t.Fatal("NewEXT4Filesystem() returned nil")
	}

	if fs.Type() != FilesystemTypeEXT4 {
		t.Errorf("Type() = %v, want %v", fs.Type(), FilesystemTypeEXT4)
	}

	if fs.Root() == nil {
		t.Error("Root() returned nil")
	}
}

func TestEXT4Filesystem_Create(t *testing.T) {
	tests := []struct {
		name        string
		size        int64
		wantErr     bool
		errContains string
	}{
		{
			name:    "minimum size",
			size:    20 * 1024 * 1024, // 20MB (ext4 minimum)
			wantErr: false,
		},
		{
			name:    "larger size",
			size:    100 * 1024 * 1024, // 100MB
			wantErr: false,
		},
		{
			name:    "zero size uses minimum",
			size:    0,
			wantErr: false,
		},
		{
			name:        "tiny size uses minimum",
			size:        1024,
			wantErr:     false,
			errContains: "", // Should auto-size to minimum
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := NewEXT4Filesystem()

			// Create accepts an io.WriterAt for the backing store
			// Use a buffer to capture the output
			var buf bytes.Buffer
			err := fs.Create(newTestWriterAtFromBuffer(&buf), tt.size)

			if (err != nil) != tt.wantErr {
				t.Errorf("Create() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.errContains != "" && err != nil {
				if !bytes.Contains([]byte(err.Error()), []byte(tt.errContains)) {
					t.Errorf("Create() error = %v, want error containing %v", err, tt.errContains)
				}
			}

			// Note: Create() initializes the filesystem in memory
			// The backing store is written via WriteBacking(), not during Create()
			// This is because diskfs needs to write GPT headers and filesystem metadata
			// which we do in memory, then export via WriteBacking()
		})
	}
}

func TestEXT4Filesystem_WriteToFile(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		content     []byte
		mode        uint32
		setupFS     bool
		wantErr     bool
		errContains string
	}{
		{
			name:    "write file to root",
			path:    "/test.txt",
			content: []byte("hello world"),
			mode:    0644,
			setupFS: true,
			wantErr: false,
		},
		{
			name:    "write file to subdirectory",
			path:    "/usr/local/bin/test.txt",
			content: []byte("binary content"),
			mode:    0755,
			setupFS: true,
			wantErr: false,
		},
		{
			name:    "write empty file",
			path:    "/empty.txt",
			content: []byte{},
			mode:    0644,
			setupFS: true,
			wantErr: false,
		},
		{
			name:        "write to path with null bytes fails",
			path:        "/test\x00.txt",
			content:     []byte("test"),
			mode:        0644,
			setupFS:     true,
			wantErr:     true,
			errContains: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := NewEXT4Filesystem()

			// Create the filesystem first
			if tt.setupFS {
				if err := fs.Create(newBuffer(), 10*1024*1024); err != nil {
					t.Fatalf("Create() error = %v", err)
				}
			}

			err := fs.WriteToFile(tt.path, tt.content, tt.mode)

			if (err != nil) != tt.wantErr {
				t.Errorf("WriteToFile() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.errContains != "" && err != nil {
				if !bytes.Contains([]byte(err.Error()), []byte(tt.errContains)) {
					t.Errorf("WriteToFile() error = %v, want error containing %v", err, tt.errContains)
				}
			}
		})
	}
}

func TestEXT4Filesystem_CreateSymlink(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		target      string
		setupFS     bool
		wantErr     bool
		errContains string
	}{
		{
			name:    "create simple symlink",
			path:    "/link1",
			target:  "/target1",
			setupFS: true,
			wantErr: false,
		},
		{
			name:    "create symlink to relative path",
			path:    "/usr/bin/python",
			target:  "../python3",
			setupFS: true,
			wantErr: false,
		},
		{
			name:    "create symlink to complex target",
			path:    "/etc/alternatives/editor",
			target:  "/usr/bin/vim.basic",
			setupFS: true,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := NewEXT4Filesystem()

			// Create the filesystem first
			if tt.setupFS {
				if err := fs.Create(newBuffer(), 10*1024*1024); err != nil {
					t.Fatalf("Create() error = %v", err)
				}
			}

			err := fs.CreateSymlink(tt.path, tt.target)

			if (err != nil) != tt.wantErr {
				t.Errorf("CreateSymlink() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.errContains != "" && err != nil {
				if !bytes.Contains([]byte(err.Error()), []byte(tt.errContains)) {
					t.Errorf("CreateSymlink() error = %v, want error containing %v", err, tt.errContains)
				}
			}
		})
	}
}

func TestEXT4Filesystem_WriteBacking(t *testing.T) {
	fs := NewEXT4Filesystem()

	// Create filesystem
	if err := fs.Create(newBuffer(), 5*1024*1024); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Add a file
	if err := fs.WriteToFile("/test.txt", []byte("test content"), 0644); err != nil {
		t.Fatalf("WriteToFile() error = %v", err)
	}

	// Write to backing store
	var buf bytes.Buffer
	if err := fs.WriteBacking(newTestWriterAtFromBuffer(&buf)); err != nil {
		t.Fatalf("WriteBacking() error = %v", err)
	}

	if buf.Len() == 0 {
		t.Error("WriteBacking() did not write any data")
	}
}

func TestEXT4Filesystem_MultipleFiles(t *testing.T) {
	fs := NewEXT4Filesystem()

	if err := fs.Create(newBuffer(), 5*1024*1024); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Create a directory structure
	files := []struct {
		path string
		data []byte
		mode uint32
	}{
		{"/etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\n"), 0644},
		{"/etc/group", []byte("root:x:0:\n"), 0644},
		{"/bin/sh", []byte("#!/bin/sh\necho hello\n"), 0755},
		{"/usr/bin/env", []byte("binary"), 0755},
	}

	for _, f := range files {
		if err := fs.WriteToFile(f.path, f.data, f.mode); err != nil {
			t.Errorf("WriteToFile(%s) error = %v", f.path, err)
		}
	}

	// Verify backing store
	var buf bytes.Buffer
	if err := fs.WriteBacking(newTestWriterAtFromBuffer(&buf)); err != nil {
		t.Fatalf("WriteBacking() error = %v", err)
	}

	if buf.Len() == 0 {
		t.Error("WriteBacking() produced empty output")
	}
}

// TODO: Tests for XFS filesystem (Phase 2)
// These tests will be enabled when XFS support is implemented
/*
func TestXFSFilesystem(t *testing.T) {
	// Placeholder for XFS tests
}
*/

// TODO: Tests for Btrfs filesystem (Phase 3)
// These tests will be enabled when Btrfs support is implemented
/*
func TestBtrfsFilesystem(t *testing.T) {
	// Placeholder for Btrfs tests
}
*/

// TODO: Fuzz tests for security validation
func FuzzWriteToFile(f *testing.F) {
	// Seed corpus with valid examples
	f.Add("/test.txt", "test content", uint32(0644))
	f.Add("/usr/local/bin/app", "#!/bin/bash\necho hello", uint32(0755))

	f.Fuzz(func(t *testing.T, path, content string, mode uint32) {
		fs := NewEXT4Filesystem()
		if err := fs.Create(newBuffer(), 5*1024*1024); err != nil {
			t.Skip()
		}

		err := fs.WriteToFile(path, []byte(content), mode)
		// We don't fail on errors - fuzz testing is about finding crashes
		_ = err
	})
}
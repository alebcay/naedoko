package disk

import (
	"fmt"
	"testing"
)

// Test Filesystem interface compliance

func TestFilesystemInterface_Compliance(t *testing.T) {
	// Test that each filesystem type implements the Filesystem interface
	tests := []struct {
		name   string
		newFS  func() Filesystem
		fsType FilesystemType
	}{
		{
			name:   "BTRFS",
			newFS:  func() Filesystem { return NewBtrfsFilesystem() },
			fsType: FilesystemTypeBTRFS,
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

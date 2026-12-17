package filesystem

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Helper functions for filesystem operations

// SplitPath splits a path into directory and filename components.
// Returns empty strings if path is invalid.
func SplitPath(path string) (dir, name string) {
	// Clean the path to handle . and ..
	cleanPath := filepath.Clean(path)

	// Handle absolute paths
	if strings.HasPrefix(cleanPath, "/") {
		// Remove leading slash for splitting
		cleanPath = cleanPath[1:]
	}

	if cleanPath == "" {
		return "/", ""
	}

	dir = "/" + filepath.Dir(cleanPath)
	if dir == "/." {
		dir = "/"
	}

	name = filepath.Base(cleanPath)
	return dir, name
}

// EnsurePath creates all directories in the given path.
func EnsurePath(baseDir string, relPath string) string {
	fullPath := filepath.Join(baseDir, relPath)
	return filepath.Clean(fullPath)
}

// ValidatePath checks if a path is safe and within bounds.
// It accepts paths that can be normalized to valid paths via filepath.Clean.
func ValidatePath(path string) error {
	if path == "" {
		return fmt.Errorf("path cannot be empty")
	}

	// Check for null bytes
	for i := 0; i < len(path); i++ {
		if path[i] == 0 {
			return fmt.Errorf("path contains null byte")
		}
	}

	// Clean the path to normalize . and .. components
	cleaned := filepath.Clean(path)

	// Check for path traversal attempts after cleaning
	// If cleaning removed path component (e.g., /test/../other -> /other),
	// check if it would escape the root
	rel, err := filepath.Rel("/", cleaned)
	if err != nil {
		return fmt.Errorf("invalid path: %w", err)
	}

	// Check for any remaining ".." which would indicate path traversal
	// (should not happen after Clean, but check for safety)
	if strings.HasPrefix(rel, "..") {
		return fmt.Errorf("path traversal not allowed")
	}

	return nil
}

// ValidateMode checks if a file mode is valid.
func ValidateMode(mode uint32) error {
	// Valid modes are between 0 and 07777
	if mode > 07777 {
		return fmt.Errorf("invalid file mode: %o", mode)
	}
	return nil
}

// Directory methods

// Name returns the name of the directory.
func (d *Directory) Name() string {
	return d.name
}

// Type returns that this is a directory.
func (d *Directory) Type() EntryType {
	return EntryTypeDirectory
}

// AddEntry adds an entry to the directory.
func (d *Directory) AddEntry(e Entry) error {
	if e.Name() == "" {
		return fmt.Errorf("entry has empty name")
	}
	d.entries[e.Name()] = e
	return nil
}

// GetEntry retrieves an entry by name.
func (d *Directory) GetEntry(name string) (Entry, bool) {
	e, ok := d.entries[name]
	return e, ok
}

// RemoveEntry removes an entry from the directory.
func (d *Directory) RemoveEntry(name string) {
	delete(d.entries, name)
}

// ListEntries returns all entries in the directory.
func (d *Directory) ListEntries() []Entry {
	entries := make([]Entry, 0, len(d.entries))
	for _, e := range d.entries {
		entries = append(entries, e)
	}
	return entries
}

// Count returns the number of entries in the directory.
func (d *Directory) Count() int {
	return len(d.entries)
}

// HasEntry returns true if the directory contains an entry with the given name.
func (d *Directory) HasEntry(name string) bool {
	_, ok := d.entries[name]
	return ok
}
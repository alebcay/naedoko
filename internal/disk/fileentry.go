package disk

// FileEntry represents a file to be added to the image.
// UID and GID are the numeric owner; use -1 for "do not change".
type FileEntry struct {
	Data          []byte
	Mode          uint32
	SymlinkTarget string // If non-empty, creates a symlink
	UID           int
	GID           int
	// Xattrs carries extended attributes to apply to the entry (only
	// supported by the bare ext4 builder; other paths ignore them).
	Xattrs map[string][]byte
	// IsDir marks an entry as a directory. When set, Data is ignored and
	// the directory is created with Mode/UID/GID.
	IsDir bool
}

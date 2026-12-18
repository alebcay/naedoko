package ostree

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ObjectStore is an in-memory map of OSTree objects extracted from all
// layers of a docker-save image. Files/symlinks/etc are keyed by the
// 64-character SHA256 hex hash of the object content.
type ObjectStore struct {
	Files     map[string]*FileEntry
	XattrsMap map[string]*FileEntry
	DirTrees  map[string]*FileEntry
	DirMetas  map[string]*FileEntry
	Commits   map[string]*FileEntry
	// Compression is the repo's object compression mode from the repo
	// config, e.g. "bare" / "zlib" / "lzma" (bare = objects stored raw).
	// Empty means unknown — callers should fall back to magic-byte detection.
	Compression string
}

// FileEntry is one OSTree object loaded from a layer tar.
type FileEntry struct {
	Content       []byte // raw content (may be LZMA/zlib compressed for metadata objects)
	Mode          uint32 // mode from tar entry (lower 12 bits)
	UID           int
	GID           int
	SymlinkTarget string // for symlink tar entries: the link target recorded in the tar
	IsSymlink     bool
}

func newObjectStore() *ObjectStore {
	return &ObjectStore{
		Files:     map[string]*FileEntry{},
		XattrsMap: map[string]*FileEntry{},
		DirTrees:  map[string]*FileEntry{},
		DirMetas:  map[string]*FileEntry{},
		Commits:   map[string]*FileEntry{},
	}
}

func (s *ObjectStore) File(hash string) *FileEntry { return s.Files[hash] }

func (s *ObjectStore) Xattrs(hash string) *FileEntry { return s.XattrsMap[hash] }

func (s *ObjectStore) DirTree(hash string) *FileEntry { return s.DirTrees[hash] }

func (s *ObjectStore) DirMeta(hash string) *FileEntry { return s.DirMetas[hash] }

func (s *ObjectStore) Commit(hash string) *FileEntry { return s.Commits[hash] }

// objectExts are the object extensions this tool reads.
var objectExts = map[string]bool{
	".file":             true,
	".file-xattrs-link": true,
	".dirtree":          true,
	".dirmeta":          true,
	".commit":           true,
}

// parseObjectPath extracts the 64-character hash and the object extension
// from a tar entry name. It returns ok=false for paths that are not OSTree
// objects (including files outside the objects/ directory).
//
// Expected layout: .../objects/<2 hex chars>/<62 hex chars>.<extension>
func parseObjectPath(name string) (hash, ext string, ok bool) {
	clean := filepath.ToSlash(filepath.Clean(name))
	parts := strings.Split(clean, "/")
	if len(parts) < 3 {
		return "", "", false
	}
	// The last three components must be "objects/<dir>/<file>".
	if parts[len(parts)-3] != "objects" {
		return "", "", false
	}
	dir, file := parts[len(parts)-2], parts[len(parts)-1]
	dot := strings.LastIndex(file, ".")
	if dot <= 0 {
		return "", "", false
	}
	ext = file[dot:]
	if !objectExts[ext] {
		return "", "", false
	}
	hash = dir + file[:dot]
	if len(hash) != 64 || !isHex(hash) {
		return "", "", false
	}
	return hash, ext, true
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// LoadObjectStore loads every layer tar in the manifest and fills the store.
// File contents (.file objects) are loaded too — callers that only need
// metadata should use LoadObjectStoreSkipFiles to save time and memory.
func LoadObjectStore(layerPaths []string) (*ObjectStore, error) {
	return loadObjectStore(layerPaths, false)
}

// LoadObjectStoreSkipFiles loads everything except .file object contents.
func LoadObjectStoreSkipFiles(layerPaths []string) (*ObjectStore, error) {
	return loadObjectStore(layerPaths, true)
}

func loadObjectStore(layerPaths []string, skipFiles bool) (*ObjectStore, error) {
	store := newObjectStore()
	for i, layerPath := range layerPaths {
		if err := loadLayerInto(layerPath, store, skipFiles); err != nil {
			return nil, fmt.Errorf("layer %d (%s): %w", i, layerPath, err)
		}
	}
	return store, nil
}

func loadLayerInto(path string, obj *ObjectStore, skipFiles bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// Docker-save layers are plain tars; OCI layers are often gzip compressed.
	// Sniff the gzip magic (0x1f 0x8b); otherwise read plain.
	r := io.Reader(f)
	var gz *gzip.Reader
	var magic [2]byte
	if n, err := io.ReadFull(f, magic[:]); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		_ = n
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("seek %s: %w", path, err)
		}
		gzr, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("open gzip layer %s: %w", path, err)
		}
		gz = gzr
		r = gzr
	} else {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("seek %s: %w", path, err)
		}
	}
	if gz != nil {
		defer gz.Close()
	}

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr == nil {
			continue
		}
		// The repo config tells us whether objects are compressed.
		if base := filepath.Base(hdr.Name); base == "config" {
			if content, err := io.ReadAll(tr); err == nil {
				for _, line := range strings.Split(string(content), "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, "mode=") {
						obj.Compression = strings.TrimPrefix(line, "mode=")
					}
				}
			}
			continue
		}
		hash, ext, ok := parseObjectPath(hdr.Name)
		if !ok {
			continue
		}
		if skipFiles && ext == ".file" {
			// Skip the file content: the caller only needs metadata.
			// Record the name so existence checks keep working.
			obj.Files[hash] = &FileEntry{}
			continue
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return fmt.Errorf("read %s: %w", hdr.Name, err)
		}
		entry := &FileEntry{
			Content:       content,
			Mode:          uint32(hdr.Mode & 0o7777),
			UID:           int(hdr.Uid),
			GID:           int(hdr.Gid),
			SymlinkTarget: hdr.Linkname,
			IsSymlink:     hdr.Typeflag == tar.TypeSymlink,
		}
		switch ext {
		case ".file":
			obj.Files[hash] = entry
		case ".file-xattrs-link":
			obj.XattrsMap[hash] = entry
		case ".dirtree":
			obj.DirTrees[hash] = entry
		case ".dirmeta":
			obj.DirMetas[hash] = entry
		case ".commit":
			obj.Commits[hash] = entry
		}
	}
}

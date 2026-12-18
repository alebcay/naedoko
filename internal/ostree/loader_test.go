package ostree

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func objectPath(hash, ext string) string {
	return "sysroot/ostree/repo/objects/" + hash[:2] + "/" + hash[2:] + ext
}

// writeLayerTar writes a layer tar with the given entries.
// entries maps tar path -> content; special handling for symlinks via
// tar.TypeSymlink when content is nil and path ends with a "/symlink" marker
// is not needed — use writeLayerTarFull for full control.
func writeLayerTar(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	for name, content := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
			Uid:      0,
			Gid:      0,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestParseObjectPath(t *testing.T) {
	sha := "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495"
	tests := []struct {
		name string
		path string
		hash string
		ext  string
		ok   bool
	}{
		{name: "bare object", path: "objects/" + sha[:2] + "/" + sha[2:] + ".file", hash: sha, ext: ".file", ok: true},
		{name: "nested sysroot", path: "sysroot/ostree/repo/objects/" + sha[:2] + "/" + sha[2:] + ".dirtree", hash: sha, ext: ".dirtree", ok: true},
		{name: "commit", path: "objects/" + sha[:2] + "/" + sha[2:] + ".commit", hash: sha, ext: ".commit", ok: true},
		{name: "xattrs link", path: "objects/" + sha[:2] + "/" + sha[2:] + ".file-xattrs-link", hash: sha, ext: ".file-xattrs-link", ok: true},
		{name: "dirmeta", path: "objects/" + sha[:2] + "/" + sha[2:] + ".dirmeta", hash: sha, ext: ".dirmeta", ok: true},
		{name: "not an object (wrong ext)", path: "objects/" + sha[:2] + "/" + sha[2:] + ".blob", ok: false},
		{name: "outside objects dir", path: "usr/share/docs/" + sha[:2] + "/" + sha[2:] + ".file", ok: false},
		{name: "hash too short", path: "objects/ab/cd.file", ok: false},
		{name: "invalid hex", path: "objects/zz/" + sha[2:] + ".file", ok: false},
		{name: "trailing junk", path: "objects/" + sha[:2] + "/" + sha[2:] + ".file/extra", ok: false},
		{name: "dotfile dir", path: "./objects/" + sha[:2] + "/" + sha[2:] + ".file", hash: sha, ext: ".file", ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash, ext, ok := parseObjectPath(tt.path)
			if ok != tt.ok {
				t.Fatalf("parseObjectPath(%q) ok = %v, want %v", tt.path, ok, tt.ok)
			}
			if !ok {
				return
			}
			if hash != tt.hash {
				t.Errorf("hash = %s, want %s", hash, tt.hash)
			}
			if ext != tt.ext {
				t.Errorf("ext = %s, want %s", ext, tt.ext)
			}
		})
	}
}

func TestLoadObjectStoreFromLayer(t *testing.T) {
	shaA := "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495"
	shaB := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	layer := filepath.Join(t.TempDir(), "layer.tar")

	writeLayerTar(t, layer, map[string][]byte{
		objectPath(shaA, ".file"):             []byte("file A content"),
		objectPath(shaB, ".commit"):           []byte("fake commit bytes"),
		"usr/share/doc/readme.txt":            []byte("not an object"), // must be skipped
		"objects/" + shaA[:2] + "/short.file": []byte("bad hash"),      // must be skipped
	})

	store, err := LoadObjectStore([]string{layer})
	if err != nil {
		t.Fatalf("LoadObjectStore() error = %v", err)
	}
	if got := store.Files[shaA]; got == nil || string(got.Content) != "file A content" {
		t.Errorf("Files[%s] = %+v, want content", shaA, got)
	}
	if got := store.Commits[shaB]; got == nil || string(got.Content) != "fake commit bytes" {
		t.Errorf("Commits[%s] = %+v, want content", shaB, got)
	}
	if len(store.Files) != 1 || len(store.Commits) != 1 {
		t.Errorf("store sizes = files:%d commits:%d, want 1/1", len(store.Files), len(store.Commits))
	}
}

func TestLoadObjectStoreGzipLayer(t *testing.T) {
	shaA := "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495"
	layer := filepath.Join(t.TempDir(), "layer.tar.gz")

	// Write a plain tar to a buffer, then gzip it.
	buf := &bytes.Buffer{}
	tw := tar.NewWriter(buf)
	content := []byte("gzipped file A content")
	if err := tw.WriteHeader(&tar.Header{Name: objectPath(shaA, ".file"), Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(layer)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	if _, err := gz.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := LoadObjectStore([]string{layer})
	if err != nil {
		t.Fatalf("LoadObjectStore() error = %v", err)
	}
	if got := store.Files[shaA]; got == nil || string(got.Content) != string(content) {
		t.Errorf("Files[%s] = %+v, want gzipped content", shaA, got)
	}
}

func TestLoadObjectStoreLastWriterWins(t *testing.T) {
	shaA := "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495"
	dir := t.TempDir()
	layer1 := filepath.Join(dir, "layer1.tar")
	layer2 := filepath.Join(dir, "layer2.tar")
	writeLayerTar(t, layer1, map[string][]byte{objectPath(shaA, ".file"): []byte("first")})
	writeLayerTar(t, layer2, map[string][]byte{objectPath(shaA, ".file"): []byte("second")})

	store, err := LoadObjectStore([]string{layer1, layer2})
	if err != nil {
		t.Fatalf("LoadObjectStore() error = %v", err)
	}
	if got := string(store.Files[shaA].Content); got != "second" {
		t.Errorf("content = %q, want %q (last layer wins)", got, "second")
	}
}

func TestLoadObjectStoreSymlinkFile(t *testing.T) {
	shaA := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // sha256 of empty
	layer := filepath.Join(t.TempDir(), "layer.tar")

	f, err := os.Create(layer)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	if err := tw.WriteHeader(&tar.Header{
		Name:     objectPath(shaA, ".file"),
		Mode:     0o777,
		Typeflag: tar.TypeSymlink,
		Linkname: "/a.txt",
		Size:     0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := LoadObjectStore([]string{layer})
	if err != nil {
		t.Fatalf("LoadObjectStore() error = %v", err)
	}
	got := store.Files[shaA]
	if got == nil {
		t.Fatal("symlink object missing")
	}
	if !got.IsSymlink {
		t.Error("IsSymlink = false, want true")
	}
	if got.SymlinkTarget != "/a.txt" {
		t.Errorf("SymlinkTarget = %q, want /a.txt", got.SymlinkTarget)
	}
}

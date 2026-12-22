package disk

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/alebcay/go-diskfs/filesystem/ext4"
)

// statT returns the ext4 stat info for a path inside the image.
func statT(t *testing.T, fsys *ext4.FileSystem, path string) *ext4.StatT {
	t.Helper()
	fi, err := fsys.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := fi.Sys().(*ext4.StatT)
	if !ok {
		t.Fatalf("stat sys is %T, want *ext4.StatT", fi.Sys())
	}
	return st
}

func buildImageWithHardlinks(t *testing.T, files map[string]*FileEntry, hardlinks [][]string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "root.img")
	const size = 64 * 1024 * 1024
	if _, err := FileEXT4Image(out, files, size, "2072a727-9a3f-4cd8-a7ba-50837b076245", hardlinks); err != nil {
		t.Fatalf("FileEXT4Image: %v", err)
	}
	return out
}

func TestFileEXT4ImageHardlinkedPayloadSharesInodeAndNlink(t *testing.T) {
	content := []byte("synthetic payload content\n")
	files := map[string]*FileEntry{
		"/a":             {IsDir: true, Mode: 0o755, UID: 1000, GID: 1000},
		"/b":             {IsDir: true, Mode: 0o755, UID: 1000, GID: 1000},
		"/c":             {IsDir: true, Mode: 0o755, UID: 0, GID: 0},
		"/a/payload":     {Data: content, Mode: 0o644, UID: 1000, GID: 1000},
		"/b/payload":     {Data: content, Mode: 0o644, UID: 1000, GID: 1000},
		"/c/independent": {Data: []byte("other"), Mode: 0o644, UID: 0, GID: 0},
	}
	// Group members need not be in sorted order; the writer picks a
	// deterministic representative.
	hardlinks := [][]string{{"/b/payload", "/a/payload"}}

	out := buildImageWithHardlinks(t, files, hardlinks)
	fsys := openEXT4(t, out)

	a := statT(t, fsys, "a/payload")
	b := statT(t, fsys, "b/payload")
	c := statT(t, fsys, "c/independent")

	if a.Ino != b.Ino {
		t.Errorf("a.ino = %d, b.ino = %d, want equal (hardlinked)", a.Ino, b.Ino)
	}
	if a.Ino == c.Ino {
		t.Errorf("a.ino = %d, c.ino = %d, want different inodes", a.Ino, c.Ino)
	}
	if a.Nlink < 2 {
		t.Errorf("a.nlink = %d, want >= 2", a.Nlink)
	}
	if b.Nlink < 2 {
		t.Errorf("b.nlink = %d, want >= 2", b.Nlink)
	}
	// Contents are identical either way; just confirm readability.
	gotA, err := fsys.ReadFile("a/payload")
	if err != nil {
		t.Fatal(err)
	}
	gotB, err := fsys.ReadFile("b/payload")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotA, gotB) || !bytes.Equal(gotA, content) {
		t.Errorf("payload contents differ: a=%q b=%q want %q", gotA, gotB, content)
	}
}

func TestFileEXT4ImageHardlinkGroupsRespected(t *testing.T) {
	content := []byte("shared bytes\n")
	files := map[string]*FileEntry{
		"/x": {Data: content, Mode: 0o644, UID: 0, GID: 0},
		"/y": {Data: content, Mode: 0o644, UID: 0, GID: 0},
		"/z": {Data: content, Mode: 0o644, UID: 0, GID: 0},
	}
	// Only /x and /y are grouped; /z must remain an independent inode.
	hardlinks := [][]string{{"/x", "/y"}}

	out := buildImageWithHardlinks(t, files, hardlinks)
	fsys := openEXT4(t, out)

	x := statT(t, fsys, "x")
	y := statT(t, fsys, "y")
	z := statT(t, fsys, "z")

	if x.Ino != y.Ino {
		t.Errorf("x.ino = %d, y.ino = %d, want equal", x.Ino, y.Ino)
	}
	if z.Ino == x.Ino {
		t.Error("z was grouped with x and y, want independent inode")
	}
	if x.Nlink < 2 {
		t.Errorf("x.nlink = %d, want >= 2", x.Nlink)
	}
	if z.Nlink != 1 {
		t.Errorf("z.nlink = %d, want 1", z.Nlink)
	}
}

func TestFileEXT4ImageHardlinkMixedTypesFail(t *testing.T) {
	files := map[string]*FileEntry{
		"/file":    {Data: []byte("target"), Mode: 0o644, UID: 0, GID: 0},
		"/symlink": {SymlinkTarget: "/file", UID: 0, GID: 0},
	}
	// A group must never mix regular files and symlinks.
	hardlinks := [][]string{{"/file", "/symlink"}}

	out := filepath.Join(t.TempDir(), "root.img")
	const size = 64 * 1024 * 1024
	_, err := FileEXT4Image(out, files, size, "2072a727-9a3f-4cd8-a7ba-50837b076245", hardlinks)
	if err == nil {
		t.Fatal("expected build error for mixed-type hardlink group")
	}
}

func TestFileEXT4ImageHardlinkMemberMissingFail(t *testing.T) {
	files := map[string]*FileEntry{
		"/only": {Data: []byte("x"), Mode: 0o644, UID: 0, GID: 0},
	}
	hardlinks := [][]string{{"/only", "/missing"}}

	out := filepath.Join(t.TempDir(), "root.img")
	const size = 64 * 1024 * 1024
	_, err := FileEXT4Image(out, files, size, "2072a727-9a3f-4cd8-a7ba-50837b076245", hardlinks)
	if err == nil {
		t.Fatal("expected build error for hardlink group with missing member")
	}
}

func TestFileEXT4ImageLostFoundPresent(t *testing.T) {
	files := map[string]*FileEntry{
		"/only-file": {Data: []byte("x"), Mode: 0o644, UID: 0, GID: 0},
	}
	out := buildImage(t, files)
	fsys := openEXT4(t, out)

	fi, err := fsys.Stat("lost+found")
	if err != nil {
		t.Fatalf("lost+found missing: %v", err)
	}
	if !fi.IsDir() {
		t.Error("lost+found is not a directory")
	}
	if got := fi.Mode().Perm(); got != 0o700 {
		t.Errorf("lost+found mode = %#o, want 0700", got)
	}
	st := statT(t, fsys, "lost+found")
	if st.UID != 0 || st.GID != 0 {
		t.Errorf("lost+found owner = %d:%d, want 0:0", st.UID, st.GID)
	}
}

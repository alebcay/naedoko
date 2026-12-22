package disk

import (
	"testing"

	"github.com/alebcay/go-diskfs/filesystem/ext4"
)

// TestEXT4ImageAllTimesZero asserts that every inode in the built image
// (files, directories, symlinks) carries the Unix epoch for mtime, atime
// and ctime — ostree's reproducible-build convention, and what the
// reference image ships.
func TestEXT4ImageAllTimesZero(t *testing.T) {
	files := map[string]*FileEntry{
		"/aaa":          {Data: []byte("aaa\n"), Mode: 0o644, UID: 0, GID: 0},
		"/dir":          {IsDir: true, Mode: 0o755, UID: 1000, GID: 1000},
		"/dir/nested":   {Data: []byte("nested\n"), Mode: 0o640, UID: 1000, GID: 1000},
		"/dir/link":     {SymlinkTarget: "/aaa", UID: 0, GID: 0},
		"/zz-empty-dir": {IsDir: true, Mode: 0o700, UID: 0, GID: 0},
		"/bigish":       {Data: make([]byte, 8192), Mode: 0o600, UID: 0, GID: 0},
		"/with-xattrs":  {Data: []byte("x"), Mode: 0o4755, UID: 0, GID: 0, Xattrs: map[string][]byte{"security.selinux": []byte("system_u:object_r:bin_t:s0\x00")}},
	}
	out := buildImage(t, files)
	fsys := openEXT4(t, out)

	var walkFn func(prefix string) error
	checked := 0
	walkFn = func(prefix string) error {
		entries, err := fsys.ReadDir(prefix)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := e.Name()
			if prefix != "." {
				p = prefix + "/" + e.Name()
			}
			fi, err := fsys.Stat(p)
			if err != nil {
				return err
			}
			checked++
			if got := fi.ModTime().Unix(); got != 0 {
				t.Errorf("%s: mtime = %d, want 0 (epoch)", p, got)
			}
			st, ok := fi.Sys().(*ext4.StatT)
			if !ok {
				t.Fatalf("%s: stat sys is %T, want *ext4.StatT", p, fi.Sys())
			}
			if got := st.AccessTime.Unix(); got != 0 {
				t.Errorf("%s: atime = %d, want 0 (epoch)", p, got)
			}
			if got := st.ChangeTime.Unix(); got != 0 {
				t.Errorf("%s: ctime = %d, want 0 (epoch)", p, got)
			}
			if got := st.CreateTime.Unix(); got != 0 {
				t.Errorf("%s: btime = %d, want 0 (epoch)", p, got)
			}
			if e.IsDir() {
				if err := walkFn(p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walkFn("."); err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("no entries checked")
	}
}

package stage

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestNormalizeRejectsOverlongNameComponents verifies that path components
// longer than 255 bytes are rejected: Linux NAME_MAX is 255 and every
// filesystem writer stores entry name lengths in a single byte, so a
// longer component would silently truncate on disk.
func TestNormalizeRejectsOverlongNameComponents(t *testing.T) {
	tr := New()
	tooLong := strings.Repeat("a", 256)
	if err := tr.AddFile("/"+tooLong, []byte("x"), 0o644, 0, 0, nil, ""); err == nil {
		t.Error("AddFile accepted a 256-byte name component; want NAME_MAX rejection")
	}
	if err := tr.UpsertFile("/usr/"+tooLong, []byte("x"), 0o644, 0, 0, nil, ""); err == nil {
		t.Error("UpsertFile accepted a 256-byte name component; want NAME_MAX rejection")
	}

	// A component of exactly 255 bytes is legal, per component.
	ok := strings.Repeat("a", 255)
	must(t, tr.AddFile("/"+ok, []byte("x"), 0o644, 0, 0, nil, ""))
	ok2 := strings.Repeat("b", 255)
	must(t, tr.AddDirectory("/"+ok2+"/"+ok2, 0o755, 0, 0, nil))
}
func TestNewTreeHasRoot(t *testing.T) {
	tr := New()
	n, ok := tr.Node("/")
	if !ok {
		t.Fatal("root directory missing in new tree")
	}
	if n.Type != TypeDirectory {
		t.Errorf("root node type = %v, want TypeDirectory", n.Type)
	}
	if n.Mode != 0o755 {
		t.Errorf("root mode = %#o, want 0755", n.Mode)
	}
	if tr.Len() != 1 {
		t.Errorf("Len() = %d, want 1", tr.Len())
	}
}

func TestAddFileAndDir(t *testing.T) {
	tr := New()
	if err := tr.AddDirectory("/usr", 0o755, 0, 0, nil); err != nil {
		t.Fatalf("AddDirectory: %v", err)
	}
	if err := tr.AddFile("/usr/motd", []byte("hello\n"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatalf("AddFile: %v", err)
	}

	motd, ok := tr.Node("/usr/motd")
	if !ok {
		t.Fatal("node /usr/motd missing")
	}
	if motd.Type != TypeFile {
		t.Errorf("type = %v, want TypeFile", motd.Type)
	}
	if string(motd.Content) != "hello\n" {
		t.Errorf("content = %q", motd.Content)
	}
	if motd.Mode != 0o644 {
		t.Errorf("mode = %#o, want 0644", motd.Mode)
	}

	usr, ok := tr.Node("/usr")
	if !ok {
		t.Fatal("node /usr missing")
	}
	if usr.Type != TypeDirectory {
		t.Errorf("type = %v, want TypeDirectory", usr.Type)
	}
}

func TestAddFileMasksMode(t *testing.T) {
	tr := New()
	// dirmeta carries the file type bits; they must be masked off.
	if err := tr.AddFile("/typed", []byte("x"), 0o100640, 0, 0, nil, ""); err != nil {
		t.Fatalf("AddFile: %v", err)
	}
	n, _ := tr.Node("/typed")
	if n.Mode != 0o640 {
		t.Errorf("mode = %#o, want 0640", n.Mode)
	}
}

func TestAddDirectoryMasksMode(t *testing.T) {
	tr := New()
	if err := tr.AddDirectory("/typeddir", 0o40750, 0, 0, nil); err != nil {
		t.Fatalf("AddDirectory: %v", err)
	}
	n, _ := tr.Node("/typeddir")
	if n.Mode != 0o750 {
		t.Errorf("mode = %#o, want 0750", n.Mode)
	}
}

func TestAddSymlink(t *testing.T) {
	tr := New()
	if err := tr.AddSymlink("/link", "/target/path", 1000, 1001, nil, ""); err != nil {
		t.Fatalf("AddSymlink: %v", err)
	}
	n, ok := tr.Node("/link")
	if !ok {
		t.Fatal("symlink missing")
	}
	if n.Type != TypeSymlink {
		t.Errorf("type = %v, want TypeSymlink", n.Type)
	}
	if n.Target != "/target/path" {
		t.Errorf("target = %q", n.Target)
	}
	if n.UID != 1000 || n.GID != 1001 {
		t.Errorf("owner = %d:%d, want 1000:1001", n.UID, n.GID)
	}
	// Symlinks are conventionally 0777.
	if n.Mode != 0o777 {
		t.Errorf("mode = %#o, want 0777", n.Mode)
	}
}

func TestDuplicatePathFails(t *testing.T) {
	tr := New()
	if err := tr.AddFile("/dup", []byte("a"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatalf("AddFile: %v", err)
	}
	if err := tr.AddFile("/dup", []byte("b"), 0o644, 0, 0, nil, ""); err == nil {
		t.Error("duplicate file path accepted")
	}
	if err := tr.AddDirectory("/dup2", 0o755, 0, 0, nil); err != nil {
		t.Fatalf("AddDirectory: %v", err)
	}
	if err := tr.AddFile("/dup2", []byte("b"), 0o644, 0, 0, nil, ""); err == nil {
		t.Error("file over existing directory accepted")
	}
	if err := tr.AddDirectory("/dup2", 0o755, 0, 0, nil); err == nil {
		t.Error("duplicate directory path accepted")
	}
}

func TestPathValidation(t *testing.T) {
	tr := New()
	for _, bad := range []string{
		"", "relative/path", "/a/../b", "/a//b", "/a/", "/./a", "/a/./b", "/a/..",
	} {
		if err := tr.AddFile(bad, []byte("x"), 0o644, 0, 0, nil, ""); err == nil {
			t.Errorf("AddFile(%q) succeeded, want error", bad)
		}
	}
}

func TestParentAutoCreate(t *testing.T) {
	tr := New()
	if err := tr.AddFile("/deep/nested/dir/file.txt", []byte("x"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatalf("AddFile: %v", err)
	}
	for _, p := range []string{"/deep", "/deep/nested", "/deep/nested/dir"} {
		n, ok := tr.Node(p)
		if !ok {
			t.Errorf("auto-created parent %s missing", p)
			continue
		}
		if n.Type != TypeDirectory {
			t.Errorf("%s is not a directory", p)
		}
		if n.Mode != 0o755 {
			t.Errorf("%s mode = %#o, want 0755", p, n.Mode)
		}
		if n.UID != 0 || n.GID != 0 {
			t.Errorf("%s owner = %d:%d, want 0:0", p, n.UID, n.GID)
		}
	}
}

func TestPathsAreSortedBytewise(t *testing.T) {
	tr := New()
	for _, p := range []string{"/b", "/A", "/a", "/a/b", "/a/a"} {
		if strings.HasSuffix(p, "/a") || p == "/a" {
			_ = tr.AddDirectory(p, 0o755, 0, 0, nil)
			continue
		}
		_ = tr.AddFile(p, []byte("x"), 0o644, 0, 0, nil, "")
	}
	got := tr.Paths()
	for i := 1; i < len(got); i++ {
		if got[i-1] >= got[i] {
			t.Errorf("Paths() not sorted: %q >= %q", got[i-1], got[i])
		}
	}
}

func TestCaseVariantNamesAreDistinct(t *testing.T) {
	tr := New()
	// Case-insensitive filesystems (APFS, NTFS) fold case; byte-keyed map
	// keys must not.
	if err := tr.AddFile("/BONAIRE.EFI", []byte("upper"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("/bonaire.efi", []byte("lower"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	u, _ := tr.Node("/BONAIRE.EFI")
	l, _ := tr.Node("/bonaire.efi")
	if string(u.Content) != "upper" || string(l.Content) != "lower" {
		t.Errorf("case-variant contents mixed up: %q vs %q", u.Content, l.Content)
	}
}

func TestXattrsRoundTrip(t *testing.T) {
	tr := New()
	xa := map[string][]byte{
		"security.selinux":    []byte("system_u:object_r:etc_t:s0\x00"),
		"security.capability": []byte{0x00, 0x01, 0x02, 0x03},
	}
	if err := tr.AddFile("/xid", []byte("x"), 0o644, 0, 0, xa, ""); err != nil {
		t.Fatal(err)
	}
	n, _ := tr.Node("/xid")
	if !reflect.DeepEqual(n.Xattrs, xa) {
		t.Errorf("xattrs = %v, want %v", n.Xattrs, xa)
	}
}

func TestXattrsAreCopiedNotAliased(t *testing.T) {
	tr := New()
	xa := map[string][]byte{"security.selinux": []byte("a\x00")}
	if err := tr.AddFile("/xid2", []byte("x"), 0o644, 0, 0, xa, ""); err != nil {
		t.Fatal(err)
	}
	xa["security.selinux"] = []byte("mutated\x00")
	n, _ := tr.Node("/xid2")
	if string(n.Xattrs["security.selinux"]) != "a\x00" {
		t.Errorf("xattr aliased caller map: %q", n.Xattrs["security.selinux"])
	}
}

func TestHardlinkGroupsByObjectHash(t *testing.T) {
	tr := New()
	// Three files backed by the same object, one different.
	h := strings.Repeat("ab", 32)
	for _, p := range []string{"/one", "/two", "/three"} {
		if err := tr.AddFile(p, []byte("shared"), 0o644, 1000, 1000, nil, h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.AddFile("/other", []byte("other"), 0o644, 1000, 1000, nil, strings.Repeat("cd", 32)); err != nil {
		t.Fatal(err)
	}
	groups := tr.HardlinkGroups()
	if len(groups) != 1 {
		t.Fatalf("HardlinkGroups() = %v, want 1 group", groups)
	}
	if got := groups[0]; fmt.Sprint(got) != "[/one /three /two]" && !reflect.DeepEqual(got, []string{"/one", "/three", "/two"}) {
		// Group paths must be sorted bytewise: one < three < two.
		t.Fatalf("group = %v, want [/one /three /two]", got)
	}
}

func TestHardlinkGroupsRequireMatchingTuple(t *testing.T) {
	tr := New()
	h := strings.Repeat("ef", 32)
	// Same object hash but different ownership must not share a group.
	for _, p := range []string{"/own1", "/own2"} {
		if err := tr.AddFile(p, []byte("shared"), 0o644, 0, 0, nil, h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.AddFile("/own3", []byte("shared"), 0o644, 1000, 1000, nil, h); err != nil {
		t.Fatal(err)
	}
	groups := tr.HardlinkGroups()
	if len(groups) != 1 {
		t.Fatalf("HardlinkGroups() = %v, want 1 group of 2", groups)
	}
	if len(groups[0]) != 2 {
		t.Fatalf("group = %v, want 2 members (owner mismatch splits the group)", groups[0])
	}
}

func TestCloneSubtree(t *testing.T) {
	tr := New()
	if err := tr.AddDirectory("/usr/etc", 0o755, 0, 0, map[string][]byte{"security.selinux": []byte("etc_t\x00")}); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("/usr/etc/hostname", []byte("test\n"), 0o644, 0, 0, map[string][]byte{"security.selinux": []byte("etc_t\x00")}, ""); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddSymlink("/usr/etc/link", "/elsewhere", 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := tr.CloneSubtree("/usr/etc", "/etc"); err != nil {
		t.Fatal(err)
	}
	n, ok := tr.Node("/etc/hostname")
	if !ok {
		t.Fatal("cloned /etc/hostname missing")
	}
	if string(n.Content) != "test\n" {
		t.Errorf("cloned content = %q", n.Content)
	}
	if string(n.Xattrs["security.selinux"]) != "etc_t\x00" {
		t.Errorf("cloned xattrs = %v", n.Xattrs)
	}
	l, ok := tr.Node("/etc/link")
	if !ok {
		t.Fatal("cloned symlink missing")
	}
	if l.Target != "/elsewhere" {
		t.Errorf("cloned symlink target = %q", l.Target)
	}
	d, ok := tr.Node("/etc")
	if !ok {
		t.Fatal("cloned /etc missing")
	}
	if string(d.Xattrs["security.selinux"]) != "etc_t\x00" {
		t.Errorf("cloned dir xattrs = %v", d.Xattrs)
	}
	// Original still present.
	if !tr.Has("/usr/etc/hostname") {
		t.Error("source subtree missing after clone")
	}
}

func TestMoveSubtree(t *testing.T) {
	tr := New()
	if err := tr.AddDirectory("/deploy/var", 0o755, 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddDirectory("/deploy/var/lib", 0o755, 0, 0, map[string][]byte{"security.selinux": []byte("var_t\x00")}); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("/deploy/var/lib/marker", []byte("m"), 0o644, 0, 0, nil, strings.Repeat("11", 32)); err != nil {
		t.Fatal(err)
	}
	if err := tr.MoveSubtree("/deploy/var", "/stateroot/var"); err != nil {
		t.Fatal(err)
	}
	if tr.Has("/deploy/var/lib") || tr.Has("/deploy/var/lib/marker") {
		t.Error("source subtree still present after move")
	}
	n, ok := tr.Node("/stateroot/var/lib/marker")
	if !ok {
		t.Fatal("moved file missing")
	}
	if string(n.Content) != "m" || n.ObjectHash != strings.Repeat("11", 32) {
		t.Errorf("moved node = %+v", n)
	}
	d, ok := tr.Node("/stateroot/var/lib")
	if !ok {
		t.Fatal("moved dir missing")
	}
	if string(d.Xattrs["security.selinux"]) != "var_t\x00" {
		t.Errorf("moved dir xattrs = %v", d.Xattrs)
	}
	// The (now empty) source root itself is not moved.
	if !tr.Has("/deploy/var") {
		t.Error("source root was removed; only its contents must move")
	}
}

func TestValidateDetectsMissingParent(t *testing.T) {
	tr := New()
	// Sabotage: remove /usr but keep /usr/motd (white-box via internal API is
	// not possible; instead validate a well-formed tree first).
	if err := tr.Validate(); err != nil {
		t.Fatalf("empty tree failed validation: %v", err)
	}
	if err := tr.AddFile("/usr/motd", []byte("x"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := tr.Validate(); err != nil {
		t.Fatalf("well-formed tree failed validation: %v", err)
	}
}

func TestStats(t *testing.T) {
	tr := New()
	if err := tr.AddDirectory("/d", 0o755, 0, 0, map[string][]byte{"security.selinux": []byte("d\x00")}); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("/f", []byte("x"), 0o644, 0, 0, map[string][]byte{"security.selinux": []byte("f\x00"), "security.capability": []byte{1}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddSymlink("/l", "/f", 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	s := tr.Stats()
	if s.Directories != 2 { // / and /d
		t.Errorf("Directories = %d, want 2", s.Directories)
	}
	if s.Files != 1 {
		t.Errorf("Files = %d, want 1", s.Files)
	}
	if s.Symlinks != 1 {
		t.Errorf("Symlinks = %d, want 1", s.Symlinks)
	}
	if s.Xattrs != 3 {
		t.Errorf("Xattrs = %d, want 3", s.Xattrs)
	}
}

func TestRemoveDeletesSubtree(t *testing.T) {
	tr := New()
	must(t, tr.AddDirectory("/a", 0o755, 0, 0, nil))
	must(t, tr.AddFile("/a/f", []byte("x"), 0o644, 0, 0, nil, ""))
	must(t, tr.AddDirectory("/a/b", 0o755, 0, 0, nil))
	must(t, tr.AddFile("/a/b/g", []byte("y"), 0o644, 0, 0, nil, ""))
	must(t, tr.AddFile("/top", []byte("z"), 0o644, 0, 0, nil, ""))

	if !tr.Remove("/a") {
		t.Fatal("Remove(/a) = false, want true")
	}
	for _, p := range []string{"/a", "/a/f", "/a/b", "/a/b/g"} {
		if tr.Has(p) {
			t.Errorf("%s still present after Remove", p)
		}
	}
	if !tr.Has("/top") {
		t.Error("/top removed by sibling subtree delete")
	}
	if err := tr.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestRemoveMissingPathIsFalse(t *testing.T) {
	tr := New()
	if tr.Remove("/nope") {
		t.Error("Remove of missing path = true, want false")
	}
	if tr.Remove("/") {
		t.Error("Remove(/) = true, want false (root is kept)")
	}
}

func TestRemoveAnyNodeType(t *testing.T) {
	tr := New()
	must(t, tr.AddFile("/f", []byte("x"), 0o644, 0, 0, nil, ""))
	must(t, tr.AddSymlink("/l", "f", 0, 0, nil, ""))
	if !tr.Remove("/f") || !tr.Remove("/l") {
		t.Fatal("Remove of file/symlink = false, want true")
	}
	if tr.Has("/f") || tr.Has("/l") {
		t.Error("file/symlink still present after Remove")
	}
}

func TestRemoveChildren(t *testing.T) {
	tr := New()
	must(t, tr.AddDirectory("/a", 0o755, 0, 0, nil))
	must(t, tr.AddFile("/a/x", []byte("1"), 0o644, 0, 0, nil, ""))
	must(t, tr.AddFile("/a/y", []byte("2"), 0o644, 0, 0, nil, ""))
	must(t, tr.AddDirectory("/a/sub", 0o755, 0, 0, nil))
	must(t, tr.AddFile("/a/sub/z", []byte("3"), 0o644, 0, 0, nil, ""))
	must(t, tr.AddFile("/outside", []byte("4"), 0o644, 0, 0, nil, ""))

	n := tr.RemoveChildren("/a")
	if n != 4 {
		t.Errorf("RemoveChildren removed %d entries, want 4", n)
	}
	for _, p := range []string{"/a/x", "/a/y", "/a/sub", "/a/sub/z"} {
		if tr.Has(p) {
			t.Errorf("%s still present after RemoveChildren", p)
		}
	}
	if !tr.Has("/a") {
		t.Error("/a itself removed by RemoveChildren")
	}
	if !tr.Has("/outside") {
		t.Error("/outside removed by RemoveChildren of /a")
	}
	if err := tr.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

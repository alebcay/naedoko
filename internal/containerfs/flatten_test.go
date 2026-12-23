package containerfs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/alebcay/naedoko/internal/stage"
)

// entry describes one tar member for the test layer builder.
type entry struct {
	name     string
	typeflag byte // tar.TypeReg, tar.TypeDir, ...; 0 defaults to TypeReg
	mode     int64
	uid, gid int
	data     []byte
	link     string
	devmajor int64
	devminor int64
	pax      map[string]string
}

func writeLayer(t *testing.T, name string, entries []entry, gz bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var w io.Writer = f
	var gzr *gzip.Writer
	if gz {
		gzr = gzip.NewWriter(f)
		w = gzr
	}
	tw := tar.NewWriter(w)
	for _, e := range entries {
		typeflag := e.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:       e.name,
			Typeflag:   typeflag,
			Mode:       mode,
			Uid:        e.uid,
			Gid:        e.gid,
			Size:       int64(len(e.data)),
			Linkname:   e.link,
			Devmajor:   e.devmajor,
			Devminor:   e.devminor,
			PAXRecords: e.pax,
		}
		if typeflag == tar.TypeDir || typeflag == tar.TypeSymlink || typeflag == tar.TypeLink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.data) > 0 && typeflag == tar.TypeReg {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gzr != nil {
		if err := gzr.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func reg(name string, data []byte) entry { return entry{name: name, data: data} }
func dir(name string, mode int64) entry  { return entry{name: name, typeflag: tar.TypeDir, mode: mode} }
func sym(name, target string) entry {
	return entry{name: name, typeflag: tar.TypeSymlink, link: target}
}
func hard(name, target string) entry { return entry{name: name, typeflag: tar.TypeLink, link: target} }
func wht(name string) entry          { return entry{name: name} } // .wh. files are regular (empty) files
func chr(name string, maj, min int64) entry {
	return entry{name: name, typeflag: tar.TypeChar, devmajor: maj, devminor: min}
}

func TestFlattenSingleLayer(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		dir("usr/", 0o755),
		dir("usr/bin/", 0o755),
		{name: "usr/bin/tool", data: []byte("tool-bytes"), mode: 0o755},
		{name: "etc/motd", data: []byte("hello\n"), mode: 0o644, uid: 3, gid: 4},
		sym("bin", "usr/bin"),
	}, false)

	tree, stats, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if err := tree.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	n, ok := tree.Node("/etc/motd")
	if !ok || n.Type != stage.TypeFile {
		t.Fatalf("/etc/motd missing or wrong type: %+v", n)
	}
	if string(n.Content) != "hello\n" || n.Mode != 0o644 || n.UID != 3 || n.GID != 4 {
		t.Errorf("/etc/motd = %+v", n)
	}
	l, _ := tree.Node("/bin")
	if l == nil || l.Type != stage.TypeSymlink || l.Target != "usr/bin" {
		t.Errorf("/bin = %+v", l)
	}
	if stats.Files != 2 || stats.Directories != 4 || stats.Symlinks != 1 {
		t.Errorf("stats = %+v", stats)
	}
}

func TestFlattenLaterLayerOverrides(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		{name: "etc/config", data: []byte("old")},
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		{name: "etc/config", data: []byte("new"), mode: 0o600, uid: 7},
	}, false)

	tree, _, err := FlattenWithStats([]string{base, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	n, _ := tree.Node("/etc/config")
	if string(n.Content) != "new" || n.Mode != 0o600 || n.UID != 7 {
		t.Errorf("/etc/config = %+v, want new content, mode 0600, uid 7", n)
	}
}

func TestFlattenWhiteoutDeletes(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		dir("var/lib/", 0o755),
		{name: "var/lib/keep", data: []byte("k")},
		{name: "var/lib/gone", data: []byte("g")},
		dir("var/lib/sub/", 0o755),
		{name: "var/lib/sub/deep", data: []byte("d")},
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		wht("var/lib/.wh.gone"),
		wht("var/lib/.wh.sub"),
		wht("var/lib/.wh.never-existed"), // missing target is not an error
	}, false)

	tree, _, err := FlattenWithStats([]string{base, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if !tree.Has("/var/lib/keep") {
		t.Error("/var/lib/keep deleted by whiteout")
	}
	for _, p := range []string{"/var/lib/gone", "/var/lib/sub", "/var/lib/sub/deep"} {
		if tree.Has(p) {
			t.Errorf("%s survived its whiteout", p)
		}
	}
	if tree.Has("/var/lib/.wh.never-existed") || tree.Has("/var/lib/.wh.gone") {
		t.Error("whiteout marker files leaked into the tree")
	}
}

func TestFlattenOpaqueDir(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		dir("opt/app/", 0o755),
		{name: "opt/app/lower1", data: []byte("1")},
		{name: "opt/app/lower2", data: []byte("2")},
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		dir("opt/app/", 0o755),
		wht("opt/app/.wh..wh..opq"),
		{name: "opt/app/upper", data: []byte("3")},
	}, false)

	tree, _, err := FlattenWithStats([]string{base, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	for _, p := range []string{"/opt/app/lower1", "/opt/app/lower2"} {
		if tree.Has(p) {
			t.Errorf("%s survived the opaque marker", p)
		}
	}
	if !tree.Has("/opt/app/upper") {
		t.Error("/opt/app/upper missing (same-layer entry after opaque marker)")
	}
	if !tree.Has("/opt/app") {
		t.Error("opaque directory itself missing")
	}
}

func TestFlattenHardlink(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		dir("usr/share/doc/", 0o755),
		{name: "usr/share/doc/copying", data: []byte("license-text")},
		hard("usr/share/doc/pkg/COPYING", "usr/share/doc/copying"),
	}, false)

	tree, stats, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	a, _ := tree.Node("/usr/share/doc/copying")
	b, _ := tree.Node("/usr/share/doc/pkg/COPYING")
	if a == nil || b == nil {
		t.Fatal("hardlink endpoints missing")
	}
	if !bytes.Equal(a.Content, b.Content) {
		t.Error("hardlink content differs")
	}
	if len(a.Content) > 0 && unsafe.SliceData(a.Content) != unsafe.SliceData(b.Content) {
		t.Error("hardlink content is not shared")
	}
	if stats.Hardlinks != 1 {
		t.Errorf("stats.Hardlinks = %d, want 1", stats.Hardlinks)
	}
}

func TestFlattenDanglingHardlinkIsError(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		hard("a", "missing-target"),
	}, false)
	if _, _, err := FlattenWithStats([]string{layer}); err == nil {
		t.Fatal("dangling hardlink accepted")
	}
}

func TestFlattenLegacyCharDeviceWhiteout(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		{name: "etc/old", data: []byte("x")},
	}, false)
	// overlayfs upperdir style: char device 0/0 named like the deleted file.
	top := writeLayer(t, "top.tar", []entry{
		chr("etc/old", 0, 0),
	}, false)
	tree, _, err := FlattenWithStats([]string{base, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if tree.Has("/etc/old") {
		t.Error("legacy char-device whiteout did not delete /etc/old")
	}
}

func TestFlattenDevicesAreErrors(t *testing.T) {
	for _, e := range []entry{
		chr("dev/node", 1, 3),
		{name: "dev/blk", typeflag: tar.TypeBlock, devmajor: 8, devminor: 0},
		{name: "dev/fifo", typeflag: tar.TypeFifo},
	} {
		layer := writeLayer(t, "l.tar", []entry{e}, false)
		if _, _, err := FlattenWithStats([]string{layer}); err == nil {
			t.Errorf("device entry %q accepted", e.name)
		}
	}
}

func TestFlattenDotSlashPrefix(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		{name: "./usr/./x", data: []byte("y")},
	}, false)
	tree, _, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if !tree.Has("/usr/x") {
		t.Error("./-prefixed entry not normalized to /usr/x")
	}
}

func TestFlattenDirMetadataLastLayerWins(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		dir("srv/", 0o755),
		dir("srv/data/", 0o700),
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		dir("srv/data/", 0o755),
	}, false)
	tree, _, err := FlattenWithStats([]string{base, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	n, _ := tree.Node("/srv/data")
	if n.Mode != 0o755 {
		t.Errorf("/srv/data mode = %#o, want 0755 (last layer wins)", n.Mode)
	}
}

func TestFlattenTypeTransitions(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		dir("a/", 0o755),
		{name: "a/child", data: []byte("c")},
		{name: "b", data: []byte("file-b")},
		sym("c", "b"),
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		{name: "a", data: []byte("a-is-now-a-file")}, // dir -> file
		dir("b/", 0o755), // file -> dir
		{name: "b/inner", data: []byte("i")},
		{name: "c", data: []byte("c-is-now-a-file")}, // symlink -> file
		sym("d", "b"),                                // new symlink
		{name: "d", data: []byte("d-is-now-a-file")}, // symlink -> file within one layer
	}, false)
	tree, _, err := FlattenWithStats([]string{base, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if err := tree.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	n, _ := tree.Node("/a")
	if n == nil || n.Type != stage.TypeFile || string(n.Content) != "a-is-now-a-file" {
		t.Errorf("/a = %+v, want a file", n)
	}
	if tree.Has("/a/child") {
		t.Error("/a/child survived the dir->file replacement")
	}
	n, _ = tree.Node("/b")
	if n == nil || n.Type != stage.TypeDirectory {
		t.Errorf("/b = %+v, want a directory", n)
	}
	if !tree.Has("/b/inner") {
		t.Error("/b/inner missing after file->dir replacement")
	}
	n, _ = tree.Node("/c")
	if n == nil || n.Type != stage.TypeFile {
		t.Errorf("/c = %+v, want a file", n)
	}
	n, _ = tree.Node("/d")
	if n == nil || n.Type != stage.TypeFile {
		t.Errorf("/d = %+v, want a file (last entry in same layer wins)", n)
	}
}

func TestFlattenPAXXattrs(t *testing.T) {
	capability := "\x01\x00\x00\x02\x00\x14\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	layer := writeLayer(t, "l.tar", []entry{
		{name: "usr/bin/ping", data: []byte("x"), pax: map[string]string{
			"SCHILY.xattr.security.capability": capability,
		}},
	}, false)
	tree, _, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	n, _ := tree.Node("/usr/bin/ping")
	if got := string(n.Xattrs["security.capability"]); got != capability {
		t.Errorf("security.capability = %q, want the PAX value verbatim", got)
	}
}

func TestFlattenGzipLayer(t *testing.T) {
	layer := writeLayer(t, "l.tar.gz", []entry{
		{name: "etc/hostname", data: []byte("host\n")},
	}, true)
	tree, _, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	n, _ := tree.Node("/etc/hostname")
	if n == nil || string(n.Content) != "host\n" {
		t.Errorf("/etc/hostname = %+v", n)
	}
}

func TestFlattenRejectsUnsafePaths(t *testing.T) {
	for _, name := range []string{"../escape", "/absolute", "a/../../b"} {
		layer := writeLayer(t, "l.tar", []entry{{name: name, data: []byte("x")}}, false)
		if _, _, err := FlattenWithStats([]string{layer}); err == nil {
			t.Errorf("unsafe path %q accepted", name)
		}
	}
}

func TestFlattenEmptyNameSkipped(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		{name: "./", typeflag: tar.TypeDir},
		{name: "usr/", typeflag: tar.TypeDir},
		{name: "usr/x", data: []byte("x")},
	}, false)
	tree, _, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if !tree.Has("/usr/x") {
		t.Error("/usr/x missing despite './' root entry")
	}
}

func TestFlattenLayerNotFound(t *testing.T) {
	if _, _, err := FlattenWithStats([]string{filepath.Join(t.TempDir(), "missing.tar")}); err == nil {
		t.Fatal("missing layer accepted")
	}
}

func TestFlattenWhiteoutDeletesSymlink(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		sym("usr/bin/python", "python3"),
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		wht("usr/bin/.wh.python"),
	}, false)
	tree, _, err := FlattenWithStats([]string{base, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if tree.Has("/usr/bin/python") {
		t.Error("symlink survived its whiteout")
	}
	if !tree.Has("/usr/bin") {
		t.Error("parent directory removed by the whiteout")
	}
}

func TestFlattenHardlinkChain(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		dir("usr/share/", 0o755),
		{name: "usr/share/a", data: []byte("shared")},
		hard("usr/share/b", "usr/share/a"),
		hard("usr/share/c", "usr/share/b"), // links to a hardlink entry
	}, false)
	tree, stats, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	a, _ := tree.Node("/usr/share/a")
	b, _ := tree.Node("/usr/share/b")
	c, _ := tree.Node("/usr/share/c")
	if a == nil || b == nil || c == nil {
		t.Fatal("hardlink chain endpoints missing")
	}
	if unsafe.SliceData(a.Content) != unsafe.SliceData(b.Content) ||
		unsafe.SliceData(b.Content) != unsafe.SliceData(c.Content) {
		t.Error("hardlink chain does not share one backing array")
	}
	if stats.Hardlinks != 2 {
		t.Errorf("stats.Hardlinks = %d, want 2", stats.Hardlinks)
	}
}

func TestFlattenHardlinkDotSlashLinkname(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		{name: "usr/x", data: []byte("v")},
		hard("usr/y", "./usr/x"),
	}, false)
	tree, _, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	y, ok := tree.Node("/usr/y")
	if !ok || y.Type != stage.TypeFile || string(y.Content) != "v" {
		t.Errorf("/usr/y = %+v, want a file sharing /usr/x content", y)
	}
}

func TestFlattenHardlinkToSymlink(t *testing.T) {
	// bootc image layers hardlink /usr paths onto the repository's
	// symlink .file objects; every name of the inode is a symlink with
	// the same target string.
	layer := writeLayer(t, "l.tar", []entry{
		dir("usr/bin/", 0o755),
		sym("sysroot/ostree/repo/objects/e4/obj.file", "xtables-nft-multi"),
		hard("usr/bin/ip6tables-nft-save", "sysroot/ostree/repo/objects/e4/obj.file"),
	}, false)
	tree, stats, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	s, ok := tree.Node("/usr/bin/ip6tables-nft-save")
	if !ok || s.Type != stage.TypeSymlink || s.Target != "xtables-nft-multi" {
		t.Errorf("/usr/bin/ip6tables-nft-save = %+v, want a symlink to xtables-nft-multi", s)
	}
	if stats.Hardlinks != 1 {
		t.Errorf("stats.Hardlinks = %d, want 1", stats.Hardlinks)
	}
}

func TestFlattenHardlinkToDirectoryIsError(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		dir("usr/share/", 0o755),
		hard("usr/alias", "usr/share"),
	}, false)
	if _, _, err := FlattenWithStats([]string{layer}); err == nil {
		t.Fatal("hardlink to a directory accepted")
	}
}

func TestFlattenOpaqueMarkerOnMissingDir(t *testing.T) {
	// The marker may precede the directory entry in its own layer; a
	// missing directory is a no-op, and the later entries survive.
	top := writeLayer(t, "top.tar", []entry{
		wht("opt/new/.wh..wh..opq"),
		dir("opt/new/", 0o755),
		{name: "opt/new/file", data: []byte("x")},
	}, false)
	tree, _, err := FlattenWithStats([]string{top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if !tree.Has("/opt/new") || !tree.Has("/opt/new/file") {
		t.Error("directory or file lost to an opaque marker on a missing directory")
	}
}

func TestFlattenStatsCounters(t *testing.T) {
	base := writeLayer(t, "base.tar", []entry{
		dir("a/", 0o755),
		{name: "a/one", data: []byte("1")},
		{name: "a/two", data: []byte("22")},
		{name: "gone", data: []byte("333")},
	}, false)
	mid := writeLayer(t, "mid.tar", []entry{
		wht("a/.wh.one"),
		wht(".wh.gone"),
		wht("a/.wh..wh..opq"),
		{name: "a/three", data: []byte("4444")},
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		{name: "b", data: []byte("55555")},
		hard("b-link", "b"),
	}, false)
	_, stats, err := FlattenWithStats([]string{base, mid, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if stats.Layers != 3 {
		t.Errorf("stats.Layers = %d, want 3", stats.Layers)
	}
	if stats.Whiteouts != 2 {
		t.Errorf("stats.Whiteouts = %d, want 2", stats.Whiteouts)
	}
	if stats.OpaqueDirs != 1 {
		t.Errorf("stats.OpaqueDirs = %d, want 1", stats.OpaqueDirs)
	}
	if stats.Hardlinks != 1 {
		t.Errorf("stats.Hardlinks = %d, want 1", stats.Hardlinks)
	}
	// Surviving files: a/three (4), b (5), b-link (5) => 14 bytes.
	if stats.ContentBytes != 14 {
		t.Errorf("stats.ContentBytes = %d, want 14", stats.ContentBytes)
	}
	if stats.Files != 3 {
		t.Errorf("stats.Files = %d, want 3", stats.Files)
	}
}

func TestFlattenPAXXattrsOnDirAndSymlink(t *testing.T) {
	layer := writeLayer(t, "l.tar", []entry{
		{name: "srv/", typeflag: tar.TypeDir, mode: 0o755,
			pax: map[string]string{"SCHILY.xattr.user.marker": "dir"}},
		{name: "srv/link", typeflag: tar.TypeSymlink, link: "target",
			pax: map[string]string{"SCHILY.xattr.user.marker": "sym"}},
	}, false)
	tree, _, err := FlattenWithStats([]string{layer})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	d, _ := tree.Node("/srv")
	if got := string(d.Xattrs["user.marker"]); got != "dir" {
		t.Errorf("dir xattr = %q, want dir", got)
	}
	s, _ := tree.Node("/srv/link")
	if got := string(s.Xattrs["user.marker"]); got != "sym" {
		t.Errorf("symlink xattr = %q, want sym", got)
	}
}

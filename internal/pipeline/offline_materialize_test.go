package pipeline

// Materialization tests (OSTree commit -> stage.Tree), moved out of
// internal/stage when the tree code was decoupled from OSTree.

import (
	"os"
	"testing"

	"github.com/bootc-qcow2-builder/internal/ostree"
	"github.com/bootc-qcow2-builder/internal/stage"
	"github.com/bootc-qcow2-builder/internal/testutil/golden"
	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

func writeLayerTar(t *testing.T, layer []byte) string {
	t.Helper()
	p := t.TempDir() + "/layer.tar"
	if err := os.WriteFile(p, layer, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildFromCommit(t *testing.T) {
	layer := imagefixtures.BuildLayerTar(t)
	store, err := ostree.LoadObjectStore([]string{writeLayerTar(t, layer)})
	if err != nil {
		t.Fatalf("load store: %v", err)
	}
	tr, err := buildFromCommit(store, golden.CommitHash, "/prefix")
	if err != nil {
		t.Fatalf("BuildFromCommit: %v", err)
	}

	// Root dir of the commit carries the commit's root dirmeta.
	root, ok := tr.Node("/prefix")
	if !ok {
		t.Fatal("deploy prefix missing from tree")
	}
	if root.Type != stage.TypeDirectory {
		t.Errorf("prefix node type = %v", root.Type)
	}

	// /etc has mode 0750 (dirmeta 0o40750) and the etc_t xattr.
	etc, ok := tr.Node("/prefix/etc")
	if !ok {
		t.Fatal("/prefix/etc missing")
	}
	if etc.Mode != 0o750 {
		t.Errorf("/etc mode = %#o, want 0750", etc.Mode)
	}
	if got := string(etc.Xattrs["security.selinux"]); got != "system_u:object_r:etc_t:s0\x00" {
		t.Errorf("/etc xattr = %q, want etc_t", got)
	}

	// a.txt: 1000:1000, 0644, content, xattrs from .file-xattrs-link.
	a, ok := tr.Node("/prefix/a.txt")
	if !ok {
		t.Fatal("/prefix/a.txt missing")
	}
	if a.UID != 1000 || a.GID != 1000 {
		t.Errorf("a.txt owner = %d:%d, want 1000:1000", a.UID, a.GID)
	}
	if a.Mode != 0o644 {
		t.Errorf("a.txt mode = %#o, want 0644", a.Mode)
	}
	if string(a.Content) != "hello from a.txt\n" {
		t.Errorf("a.txt content = %q", a.Content)
	}
	if a.ObjectHash != golden.FileHashATxt {
		t.Errorf("a.txt ObjectHash = %q, want %q", a.ObjectHash, golden.FileHashATxt)
	}
	if len(a.Xattrs) == 0 {
		t.Error("a.txt has no xattrs; expected data from .file-xattrs-link")
	}

	// passwd: root-owned 0640.
	pw, ok := tr.Node("/prefix/etc/passwd")
	if !ok {
		t.Fatal("/prefix/etc/passwd missing")
	}
	if pw.UID != 0 || pw.GID != 0 {
		t.Errorf("passwd owner = %d:%d, want 0:0", pw.UID, pw.GID)
	}
	if pw.Mode != 0o640 {
		t.Errorf("passwd mode = %#o, want 0640", pw.Mode)
	}

	// link.txt: symlink to /a.txt.
	lnk, ok := tr.Node("/prefix/link.txt")
	if !ok {
		t.Fatal("/prefix/link.txt missing")
	}
	if lnk.Type != stage.TypeSymlink || lnk.Target != "/a.txt" {
		t.Errorf("link.txt = type %v target %q", lnk.Type, lnk.Target)
	}

	// The empty directory is present.
	if !tr.Has("/prefix/empty") {
		t.Error("/prefix/empty directory missing")
	}

	// Every node has a parent directory.
	if err := tr.Validate(); err != nil {
		t.Fatalf("tree invalid: %v", err)
	}
}

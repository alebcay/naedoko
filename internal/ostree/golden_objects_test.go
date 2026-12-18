// Golden fixture tests for the real OSTree object parsers.
//
// The byte fixtures in internal/golden/golden.go were produced by
// GLib 2.90.2 (the reference GVariant implementation) via
// tests/fixtures/gen_golden.c. They are the ground truth for the format,
// including OSTree's big-endian integer payloads.
//
// Regenerate with:
//
//   cc -o gen_golden tests/fixtures/gen_golden.c $(pkg-config --cflags --libs glib-2.0)
//   ./gen_golden > internal/testutil/golden/golden.go

package ostree

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/bootc-qcow2-builder/internal/testutil/golden"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func TestParseDirMetaRoot(t *testing.T) {
	m, err := ParseDirMeta(mustHex(t, golden.DirMetaRoot))
	if err != nil {
		t.Fatalf("ParseDirMeta() error = %v", err)
	}
	if m.UID != 0 || m.GID != 0 {
		t.Errorf("uid/gid = %d/%d, want 0/0", m.UID, m.GID)
	}
	if m.Mode != 0o40755 {
		t.Errorf("mode = %#o, want 0o40755", m.Mode)
	}
	if len(m.Xattrs) != 0 {
		t.Errorf("xattrs = %v, want none", m.Xattrs)
	}
}

func TestParseDirMetaWithXattr(t *testing.T) {
	m, err := ParseDirMeta(mustHex(t, golden.DirMetaEtc))
	if err != nil {
		t.Fatalf("ParseDirMeta() error = %v", err)
	}
	if m.Mode != 0o40750 {
		t.Errorf("mode = %#o, want 0o40750", m.Mode)
	}
	got, ok := m.Xattrs["security.selinux"]
	if !ok {
		t.Fatalf("xattrs = %v, want security.selinux", m.Xattrs)
	}
	if string(got) != "system_u:object_r:etc_t:s0\x00" {
		t.Errorf("security.selinux = %q, want %q", got, "system_u:object_r:etc_t:s0\x00")
	}
}

func TestParseDirTreeRoot(t *testing.T) {
	entries, err := ParseDirTree(mustHex(t, golden.DirTreeRoot))
	if err != nil {
		t.Fatalf("ParseDirTree() error = %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4", len(entries))
	}
	byName := map[string]TreeEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}

	a := byName["a.txt"]
	if a.IsDir {
		t.Error("a.txt parsed as directory")
	}
	if a.Hash != golden.FileHashATxt {
		t.Errorf("a.txt hash = %s, want %s", a.Hash, golden.FileHashATxt)
	}

	l := byName["link.txt"]
	if l.Hash != golden.FileHashEmpty {
		t.Errorf("link.txt hash = %s, want %s", l.Hash, golden.FileHashEmpty)
	}

	etc := byName["etc"]
	if !etc.IsDir {
		t.Fatal("etc should be a directory")
	}
	if etc.TreeHash != golden.DirTreeEtcHash {
		t.Errorf("etc tree hash = %s, want %s", etc.TreeHash, golden.DirTreeEtcHash)
	}
	if etc.MetaHash != golden.DirMetaEtcHash {
		t.Errorf("etc meta hash = %s, want %s", etc.MetaHash, golden.DirMetaEtcHash)
	}

	empty := byName["empty"]
	if !empty.IsDir {
		t.Fatal("empty should be a directory")
	}
	if empty.TreeHash != golden.DirTreeEmptyHash {
		t.Errorf("empty tree hash = %s, want %s", empty.TreeHash, golden.DirTreeEmptyHash)
	}
	if empty.MetaHash != golden.DirMetaEmptyHash {
		t.Errorf("empty meta hash = %s, want %s", empty.MetaHash, golden.DirMetaEmptyHash)
	}
}

func TestParseDirTreeEtc(t *testing.T) {
	entries, err := ParseDirTree(mustHex(t, golden.DirTreeEtc))
	if err != nil {
		t.Fatalf("ParseDirTree() error = %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	if entries[0].Name != "passwd" || entries[0].Hash != golden.FileHashPasswd {
		t.Errorf("entry = %+v, want passwd -> %s", entries[0], golden.FileHashPasswd)
	}
}

func TestParseDirTreeEmpty(t *testing.T) {
	entries, err := ParseDirTree(mustHex(t, golden.DirTreeEmpty))
	if err != nil {
		t.Fatalf("ParseDirTree() error = %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("got %d entries, want 0", len(entries))
	}
}

func TestParseCommitReal(t *testing.T) {
	c, err := ParseCommitReal(mustHex(t, golden.Commit))
	if err != nil {
		t.Fatalf("ParseCommitReal() error = %v", err)
	}
	if c.Subject != "Test commit" {
		t.Errorf("subject = %q, want %q", c.Subject, "Test commit")
	}
	if c.Body != "Body line one\nBody line two" {
		t.Errorf("body = %q, want two lines", c.Body)
	}
	wantTime := time.Unix(int64(0x1122334455667788), 0).UTC()
	if !c.Timestamp.Equal(wantTime) {
		t.Errorf("timestamp = %v, want %v", c.Timestamp, wantTime)
	}
	if c.TreeHash != golden.DirTreeRootHash {
		t.Errorf("tree hash = %s, want %s", c.TreeHash, golden.DirTreeRootHash)
	}
	if c.DirMetaHash != golden.DirMetaRootHash {
		t.Errorf("dirmeta hash = %s, want %s", c.DirMetaHash, golden.DirMetaRootHash)
	}
	if c.Parent != "" {
		t.Errorf("parent = %q, want empty (initial commit)", c.Parent)
	}
	if len(c.Related) != 1 || c.Related[0].Key != "example.related" || c.Related[0].Hash != golden.RelatedHash {
		t.Errorf("related = %+v, want [{example.related %s}]", c.Related, golden.RelatedHash)
	}

	// Metadata dictionary decodes.
	version, ok := c.Metadata["version"]
	if !ok {
		t.Fatalf("metadata keys = %v, want version", c.Metadata)
	}
	if version.Inner == nil || version.Inner.Str != "45.20261216.1" {
		t.Errorf("version = %+v, want 45.20261216.1", version)
	}
	bootable, ok := c.Metadata["ostree.bootable"]
	if !ok {
		t.Fatalf("metadata keys = %v, want ostree.bootable", c.Metadata)
	}
	if bootable.Inner == nil || !bootable.Inner.Bool {
		t.Errorf("ostree.bootable = %+v, want true", bootable)
	}
}

func TestParseXattrsLink(t *testing.T) {
	xattrs, err := ParseXattrsLink(mustHex(t, golden.XattrsLinkATxt))
	if err != nil {
		t.Fatalf("ParseXattrsLink() error = %v", err)
	}
	got, ok := xattrs["security.selinux"]
	if !ok {
		t.Fatalf("xattrs = %v, want security.selinux", xattrs)
	}
	if string(got) != "system_u:object_r:usr_t:s0\x00" {
		t.Errorf("security.selinux = %q, want %q", got, "system_u:object_r:usr_t:s0\x00")
	}
}

package ostree

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/golden"
)

// syntheticRepo holds an in-memory OSTree object store built from the
// GLib golden fixtures and synthetic file contents.
type syntheticFile struct {
	content       []byte
	mode          uint32
	uid, gid      int
	symlinkTarget string
	isSymlink     bool
}

type syntheticRepo struct {
	commit  string
	objects map[string][]byte // hash -> decompressed object bytes (commit/dirtree/dirmeta)
	files   map[string]syntheticFile
}

func buildSyntheticRepo(t *testing.T) *syntheticRepo {
	t.Helper()
	mustDecode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("bad hex fixture: %v", err)
		}
		return b
	}

	return &syntheticRepo{
		commit: golden.CommitHash,
		objects: map[string][]byte{
			golden.CommitHash:       mustDecode(golden.Commit),
			golden.DirTreeRootHash:  mustDecode(golden.DirTreeRoot),
			golden.DirTreeEtcHash:   mustDecode(golden.DirTreeEtc),
			golden.DirTreeEmptyHash: mustDecode(golden.DirTreeEmpty),
			golden.DirMetaRootHash:  mustDecode(golden.DirMetaRoot),
			golden.DirMetaEtcHash:   mustDecode(golden.DirMetaEtc),
			// Note: the root and empty dirmetas are byte-identical, so they
			// share one object hash.
		},
		files: map[string]syntheticFile{
			golden.FileHashATxt: {
				content: []byte("hello from a.txt\n"),
				mode:    0o644,
			},
			golden.FileHashEmpty: {
				mode:          0o777,
				isSymlink:     true,
				symlinkTarget: "/a.txt",
			},
			golden.FileHashPasswd: {
				content: []byte("root:x:0:0:root:/root:/bin/bash\n"),
				mode:    0o640,
			},
		},
	}
}

func (r *syntheticRepo) walker() *TreeWalker {
	return &TreeWalker{
		ObjectLoader: func(hash, suffix string) ([]byte, error) {
			b, ok := r.objects[hash]
			if !ok {
				return nil, fmt.Errorf("missing %s object %s", suffix, hash)
			}
			return b, nil
		},
		FileResolver: func(hash string) ([]byte, uint32, int, int, string, bool, error) {
			f, ok := r.files[hash]
			if !ok {
				return nil, 0, 0, 0, "", false, fmt.Errorf("missing .file object %s", hash)
			}
			return f.content, f.mode, f.uid, f.gid, f.symlinkTarget, f.isSymlink, nil
		},
	}
}

type walkResult struct {
	dirs    []string
	metas   map[string]*DirMetaInfo
	entries []WalkerEntry
}

func walkRepo(t *testing.T, r *syntheticRepo) walkResult {
	t.Helper()
	var res walkResult
	res.metas = map[string]*DirMetaInfo{}
	w := r.walker()
	w.OnDir = func(absPath string, meta *DirMetaInfo) error {
		res.dirs = append(res.dirs, absPath)
		res.metas[absPath] = meta
		return nil
	}
	w.OnEntry = func(e WalkerEntry) error {
		res.entries = append(res.entries, e)
		return nil
	}
	if err := WalkCommit(w, r.commit); err != nil {
		t.Fatalf("WalkCommit() error = %v", err)
	}
	return res
}

func TestWalkCommitGolden(t *testing.T) {
	r := buildSyntheticRepo(t)
	res := walkRepo(t, r)

	// Directory creation order: root, then children in dirtree order.
	wantDirs := []string{"/", "/etc", "/empty"}
	if strings.Join(res.dirs, ",") != strings.Join(wantDirs, ",") {
		t.Errorf("dirs = %v, want %v", res.dirs, wantDirs)
	}

	// etc directory metadata comes from its dirmeta object.
	etcMeta := res.metas["/etc"]
	if etcMeta == nil {
		t.Fatal("no dirmeta for /etc")
	}
	if etcMeta.Mode != 0o40750 {
		t.Errorf("/etc mode = %#o, want 0o40750", etcMeta.Mode)
	}
	if got := etcMeta.Xattrs["security.selinux"]; string(got) != "system_u:object_r:etc_t:s0\x00" {
		t.Errorf("/etc xattr security.selinux = %q, want etc_t", got)
	}

	// Empty directory is reported (and would be created by the caller).
	if res.metas["/empty"] == nil {
		t.Error("empty directory was not walked")
	}

	// File entries.
	byPath := map[string]WalkerEntry{}
	for _, e := range res.entries {
		byPath[e.Path] = e
	}
	aTxt, ok := byPath["/a.txt"]
	if !ok {
		t.Fatal("no entry for /a.txt")
	}
	if string(aTxt.Data) != "hello from a.txt\n" {
		t.Errorf("a.txt data = %q", aTxt.Data)
	}
	if aTxt.Mode != 0o644 || aTxt.IsSymlink {
		t.Errorf("a.txt mode/isSymlink = %#o/%v", aTxt.Mode, aTxt.IsSymlink)
	}

	link, ok := byPath["/link.txt"]
	if !ok {
		t.Fatal("no entry for /link.txt")
	}
	if !link.IsSymlink {
		t.Error("link.txt should be a symlink")
	}
	if link.LinkTarget != "/a.txt" {
		t.Errorf("link.txt target = %q, want /a.txt", link.LinkTarget)
	}
	if link.Data != nil {
		t.Errorf("link.txt data = %q, want nil", link.Data)
	}

	passwd, ok := byPath["/etc/passwd"]
	if !ok {
		t.Fatal("no entry for /etc/passwd")
	}
	if string(passwd.Data) != "root:x:0:0:root:/root:/bin/bash\n" {
		t.Errorf("passwd data = %q", passwd.Data)
	}
	if passwd.Mode != 0o640 {
		t.Errorf("passwd mode = %#o, want 0o640", passwd.Mode)
	}
}

func TestWalkCommitMissingCommit(t *testing.T) {
	r := buildSyntheticRepo(t)
	w := r.walker()
	w.OnEntry = func(e WalkerEntry) error { return nil }
	err := WalkCommit(w, "deadbeef")
	if err == nil || !strings.Contains(err.Error(), "load commit") {
		t.Fatalf("error = %v, want load commit failure", err)
	}
}

func TestWalkCommitMissingDirMeta(t *testing.T) {
	r := buildSyntheticRepo(t)
	delete(r.objects, golden.DirMetaEtcHash)
	w := r.walker()
	err := WalkCommit(w, r.commit)
	if err == nil || !strings.Contains(err.Error(), "dirmeta") {
		t.Fatalf("error = %v, want dirmeta failure", err)
	}
}

func TestWalkCommitCorruptDirTree(t *testing.T) {
	r := buildSyntheticRepo(t)
	r.objects[golden.DirTreeEtcHash] = []byte{0xde, 0xad, 0xbe, 0xef}
	w := r.walker()
	err := WalkCommit(w, r.commit)
	if err == nil || !strings.Contains(err.Error(), "dirtree") {
		t.Fatalf("error = %v, want dirtree failure", err)
	}
}

func TestWalkCommitMissingFile(t *testing.T) {
	r := buildSyntheticRepo(t)
	delete(r.files, golden.FileHashATxt)
	w := r.walker()
	err := WalkCommit(w, r.commit)
	if err == nil || !strings.Contains(err.Error(), "file") {
		t.Fatalf("error = %v, want file failure", err)
	}
}

package ostree

import (
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/golden"
	"github.com/bootc-qcow2-builder/internal/testutil/gvfixtures"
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

// newStoreWalker returns a TreeWalker backed by an ObjectStore, with the
// same loader callbacks CollectClosure uses. dirs and entries (when
// non-nil) record the visited paths in walk order.
func newStoreWalker(store *ObjectStore, dirs *[]string, entries *[]string) *TreeWalker {
	return &TreeWalker{
		ObjectLoader: func(hash, suffix string) ([]byte, error) {
			entry := storeEntry(store, hash, suffix)
			if entry == nil {
				return nil, fmt.Errorf("missing %s object %s", suffix, hash)
			}
			if suffix == ".file" || strings.HasPrefix(store.Compression, "bare") {
				return entry.Content, nil
			}
			return DecompressObject(entry.Content)
		},
		FileResolver: func(hash string) ([]byte, uint32, int, int, string, bool, error) {
			e := store.Files[hash]
			if e == nil {
				return nil, 0, 0, 0, "", false, fmt.Errorf("missing .file object %s", hash)
			}
			return e.Content, e.Mode, e.UID, e.GID, e.SymlinkTarget, e.IsSymlink, nil
		},
		OnDir: func(absPath string, meta *DirMetaInfo) error {
			if dirs != nil {
				*dirs = append(*dirs, absPath)
			}
			return nil
		},
		OnEntry: func(e WalkerEntry) error {
			if entries != nil {
				*entries = append(*entries, e.Path)
			}
			return nil
		},
	}
}

// cycleTestHash builds a 64-character hex object name from a hex prefix,
// padded with zeros. The loader keys objects by name only, so test
// fixtures may pick any valid name.
func cycleTestHash(prefix string) string {
	return prefix + strings.Repeat("0", 64-len(prefix))
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

// TestWalkCommitDirtreeCycleIsRejected: the loader keys objects by their
// tar path name and never checks the content against that name. A
// dirtree that references its own object name is therefore easy to
// build. Without a cycle guard the walk recurses forever: every level
// gets a new path, so no "path already exists" check fires, and the
// process dies with a fatal stack overflow. The guard must turn this
// into a clear error instead.
func TestWalkCommitDirtreeCycleIsRejected(t *testing.T) {
	treeHash := cycleTestHash("c0ffee")
	metaHash := cycleTestHash("dada")
	commitHash := cycleTestHash("ce")

	dirtree := gvfixtures.DirTree(nil, []gvfixtures.TreeDirEntry{{
		Name:     "loop",
		TreeHash: mustHex(t, treeHash),
		MetaHash: mustHex(t, metaHash),
	}})
	dirmeta := gvfixtures.DirMeta(0, 0, 0o40755, nil)
	commit := gvfixtures.Commit(mustHex(t, treeHash), mustHex(t, metaHash), 0)

	layer := filepath.Join(t.TempDir(), "layer.tar")
	writeLayerTar(t, layer, map[string][]byte{
		objectPath(treeHash, ".dirtree"):  dirtree,
		objectPath(metaHash, ".dirmeta"):  dirmeta,
		objectPath(commitHash, ".commit"): commit,
	})
	store, err := LoadObjectStore([]string{layer})
	if err != nil {
		t.Fatalf("LoadObjectStore() error = %v", err)
	}

	err = WalkCommit(newStoreWalker(store, nil, nil), commitHash)
	if err == nil {
		t.Fatal("WalkCommit() succeeded on a self-referential dirtree, want a cycle error")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Errorf("WalkCommit() error = %v, want it to report the cycle", err)
	}
	if !strings.Contains(err.Error(), treeHash) {
		t.Errorf("WalkCommit() error = %v, want it to name dirtree %s", err, treeHash)
	}

	// The closure walk must fail the same way, not hang.
	if _, err := CollectClosure(store, []string{commitHash}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("CollectClosure() error = %v, want a cycle error", err)
	}
}

// TestWalkCommitDiamondDAGStillWalks: the cycle guard must not block
// legal sharing. The same subtree under two parents is a DAG, not a
// cycle. Both paths must walk, and the closure must keep every object.
func TestWalkCommitDiamondDAGStillWalks(t *testing.T) {
	rootTree := cycleTestHash("11")
	rootMeta := cycleTestHash("22")
	sharedTree := cycleTestHash("33")
	sharedMeta := cycleTestHash("44")
	fileHash := cycleTestHash("55")
	commitHash := cycleTestHash("66")

	shared := gvfixtures.DirTree([]gvfixtures.TreeFileEntry{{
		Name: "leaf",
		Hash: mustHex(t, fileHash),
	}}, nil)
	root := gvfixtures.DirTree(nil, []gvfixtures.TreeDirEntry{
		{Name: "a", TreeHash: mustHex(t, sharedTree), MetaHash: mustHex(t, sharedMeta)},
		{Name: "b", TreeHash: mustHex(t, sharedTree), MetaHash: mustHex(t, sharedMeta)},
	})

	layer := filepath.Join(t.TempDir(), "layer.tar")
	writeLayerTar(t, layer, map[string][]byte{
		objectPath(rootTree, ".dirtree"):   root,
		objectPath(sharedTree, ".dirtree"): shared,
		objectPath(rootMeta, ".dirmeta"):   gvfixtures.DirMeta(0, 0, 0o40755, nil),
		objectPath(sharedMeta, ".dirmeta"): gvfixtures.DirMeta(0, 0, 0o700, nil),
		objectPath(fileHash, ".file"):      []byte("leaf-content\n"),
		objectPath(commitHash, ".commit"):  gvfixtures.Commit(mustHex(t, rootTree), mustHex(t, rootMeta), 0),
	})
	store, err := LoadObjectStore([]string{layer})
	if err != nil {
		t.Fatalf("LoadObjectStore() error = %v", err)
	}

	var dirs, entries []string
	if err := WalkCommit(newStoreWalker(store, &dirs, &entries), commitHash); err != nil {
		t.Fatalf("WalkCommit() error = %v", err)
	}
	for _, want := range []string{"/", "/a", "/b"} {
		if !containsPath(dirs, want) {
			t.Errorf("walked dirs %v, want %s among them", dirs, want)
		}
	}
	for _, want := range []string{"/a/leaf", "/b/leaf"} {
		if !containsPath(entries, want) {
			t.Errorf("walked entries %v, want %s among them", entries, want)
		}
	}

	closure, err := CollectClosure(store, []string{commitHash})
	if err != nil {
		t.Fatalf("CollectClosure() error = %v", err)
	}
	for _, h := range []string{rootTree, sharedTree, rootMeta, sharedMeta, fileHash, commitHash} {
		if !closure[h] {
			t.Errorf("closure missing %s", h)
		}
	}
}

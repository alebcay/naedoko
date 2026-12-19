package ostree

// Phase 8c: whole-tree synthesis tests. A stage.Tree goes in; a
// complete bare-split-xattrs repository (objects, refs, config) comes
// out, is read back through the existing ObjectStore loader and the
// commit is walked to verify the tree survived.

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/bootc-qcow2-builder/internal/stage"
	"github.com/bootc-qcow2-builder/internal/testutil/golden"
)

func buildSynthTree(t *testing.T) *stage.Tree {
	t.Helper()
	tree := stage.New()
	selinux := func(v string) map[string][]byte {
		return map[string][]byte{"security.selinux": []byte(v)}
	}
	mustT := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mustT(tree.AddDirectory("/etc", 0o750, 0, 0, selinux("system_u:object_r:etc_t:s0\x00")))
	mustT(tree.AddFile("/etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644, 0, 0, nil, ""))
	mustT(tree.AddDirectory("/empty", 0o755, 0, 0, nil))
	mustT(tree.AddFile("/a.txt", []byte("hello from a.txt\n"), 0o644, 0, 0, selinux("system_u:object_r:usr_t:s0\x00"), ""))
	mustT(tree.AddSymlink("/link.txt", "a.txt", 0, 0, nil, ""))
	return tree
}

func synthObjectMap(r *SynthRepo) map[string]*SynthObject {
	m := map[string]*SynthObject{}
	for _, o := range r.Objects {
		m[o.Name+"|"+o.Type] = o
	}
	return m
}

func TestSynthesizeRepoObjects(t *testing.T) {
	tree := buildSynthTree(t)
	repo, err := SynthesizeRepo(tree, SynthOptions{Subject: "synth test", Timestamp: 0})
	if err != nil {
		t.Fatalf("SynthesizeRepo: %v", err)
	}
	if repo.Commit == "" {
		t.Fatal("empty commit checksum")
	}

	// Deterministic: a second run reproduces every checksum.
	repo2, err := SynthesizeRepo(tree, SynthOptions{Subject: "synth test", Timestamp: 0})
	if err != nil {
		t.Fatalf("SynthesizeRepo(2): %v", err)
	}
	if repo2.Commit != repo.Commit {
		t.Errorf("commit not deterministic: %s vs %s", repo.Commit, repo2.Commit)
	}
	if len(repo2.Objects) != len(repo.Objects) {
		t.Fatalf("object count not deterministic: %d vs %d", len(repo2.Objects), len(repo.Objects))
	}

	// /a.txt carries the golden file checksum: uid 0, gid 0, mode 0644,
	// selinux usr_t, content "hello from a.txt\n".
	aChecksum := SynthFileChecksum(0, 0, 0o100644, "", map[string][]byte{
		"security.selinux": []byte("system_u:object_r:usr_t:s0\x00"),
	}, []byte("hello from a.txt\n"))
	if aChecksum != golden.FileHeaderRegChecksum {
		t.Errorf("/a.txt checksum %s != golden %s", aChecksum, golden.FileHeaderRegChecksum)
	}

	m := synthObjectMap(repo)
	if o := m[aChecksum+"|.file"]; o == nil {
		t.Fatalf("/a.txt .file object missing (checksum %s)", aChecksum)
	} else if string(o.Data) != "hello from a.txt\n" || o.Mode != 0o644 {
		t.Errorf("/a.txt .file = %+v", o)
	}
	// Every file gets an xattrs-link under its own checksum, even when
	// it has no xattrs (the reference repository has one link per file).
	if o := m[aChecksum+"|.file-xattrs-link"]; o == nil {
		t.Fatal("/a.txt xattrs-link missing")
	} else if hexStr := fmt.Sprintf("%x", o.Data); hexStr != golden.XattrsLinkATxt {
		t.Errorf("/a.txt link = %s, want golden %s", hexStr, golden.XattrsLinkATxt)
	}

	// Symlink object: checksum over header only; stored with its target.
	symChecksum := SynthFileChecksum(0, 0, 0o120777, "a.txt", nil, nil)
	o := m[symChecksum+"|.file"]
	if o == nil {
		t.Fatalf("symlink .file object missing (checksum %s)", symChecksum)
	}
	if !o.IsSymlink || o.SymlinkTarget != "a.txt" {
		t.Errorf("symlink object = %+v", o)
	}

	// Metadata objects: the /etc dirmeta matches the golden bytes.
	// (The /etc dirtree cannot match the golden DirTreeEtc: the golden
	// references a plain content hash, while the synthesis references
	// the OSTree file checksum. Byte-exact dirtree encoding is covered
	// by TestSynthDirTreeGolden.)
	if m[golden.DirMetaEtcHash+"|.dirmeta"] == nil {
		t.Fatal("/etc dirmeta missing (golden hash)")
	}

	// Object counts: 3 directories (/, /etc, /empty), 3 files, 1 commit.
	// / and /empty share one dirmeta object (identical metadata —
	// content-addressed dedup, exactly like libostree).
	kinds := map[string]int{}
	for _, obj := range repo.Objects {
		kinds[obj.Type]++
	}
	if kinds[".commit"] != 1 {
		t.Errorf(".commit count = %d, want 1", kinds[".commit"])
	}
	if kinds[".dirmeta"] != 2 {
		t.Errorf(".dirmeta count = %d, want 2 (dedup)", kinds[".dirmeta"])
	}
	if kinds[".dirtree"] != 3 {
		t.Errorf(".dirtree count = %d, want 3", kinds[".dirtree"])
	}
	if kinds[".file"] != 3 { // /a.txt, /etc/passwd, /link.txt
		t.Errorf(".file count = %d, want 3", kinds[".file"])
	}
	if kinds[".file-xattrs-link"] != 3 {
		t.Errorf(".file-xattrs-link count = %d, want 3", kinds[".file-xattrs-link"])
	}
}

// tarRepo packs a written repository into a layer tar, carrying each
// object's recorded mode/uid/gid in the tar headers (the host files
// themselves are owned by the build user; the deployment inherits
// ownership from these headers, like podman save does).
func tarRepo(t *testing.T, dir string, repo *SynthRepo) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	config := "[core]\nrepo_version=1\nmode=bare-split-xattrs\n"
	if err := tw.WriteHeader(&tar.Header{Name: "repo/config", Mode: 0o644, Size: int64(len(config))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(config)); err != nil {
		t.Fatal(err)
	}
	for _, o := range repo.Objects {
		name := "repo/objects/" + o.Name[:2] + "/" + o.Name[2:] + o.Type
		if o.IsSymlink {
			if err := tw.WriteHeader(&tar.Header{
				Name: name, Mode: 0o777, Typeflag: tar.TypeSymlink,
				Linkname: o.SymlinkTarget, Uid: o.UID, Gid: o.GID,
			}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: int64(o.Mode), Size: int64(len(o.Data)),
			Uid: o.UID, Gid: o.GID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(o.Data); err != nil {
			t.Fatal(err)
		}
	}
	ref := repo.Commit + "\n"
	if err := tw.WriteHeader(&tar.Header{Name: "repo/refs/heads/default", Mode: 0o644, Size: int64(len(ref))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(ref)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "repo-layer.tar")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSynthesizeRepoRoundTrip(t *testing.T) {
	tree := buildSynthTree(t)
	repo, err := SynthesizeRepo(tree, SynthOptions{Subject: "synth test", Timestamp: 0})
	if err != nil {
		t.Fatalf("SynthesizeRepo: %v", err)
	}
	dir := t.TempDir()
	if err := repo.WriteRepo(dir); err != nil {
		t.Fatalf("WriteRepo: %v", err)
	}
	layer := tarRepo(t, dir, repo)

	store, err := LoadObjectStore([]string{layer})
	if err != nil {
		t.Fatalf("LoadObjectStore: %v", err)
	}
	if store.Compression != "bare-split-xattrs" {
		t.Fatalf("repo mode = %q", store.Compression)
	}
	commitEntry, ok := store.Commits[repo.Commit]
	if !ok {
		t.Fatalf("commit %s not readable after round-trip", repo.Commit)
	}
	commit, err := ParseCommitReal(commitEntry.Content)
	if err != nil {
		t.Fatalf("ParseCommitReal: %v", err)
	}
	if commit.Subject != "synth test" {
		t.Errorf("subject = %q", commit.Subject)
	}

	// Walk the commit tree, rebuild the nodes, compare with the input.
	seen := map[string]*stage.Node{}
	var walk func(treeHash, prefix string) error
	walk = func(treeHash, prefix string) error {
		raw := store.DirTrees[treeHash]
		if raw == nil {
			return fmt.Errorf("missing dirtree %s", treeHash)
		}
		entries, err := ParseDirTree(raw.Content)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := prefix + "/" + e.Name
			if e.IsDir {
				meta := store.DirMetas[e.MetaHash]
				if meta == nil {
					return fmt.Errorf("missing dirmeta %s for %s", e.MetaHash, p)
				}
				m, err := ParseDirMeta(meta.Content)
				if err != nil {
					return err
				}
				seen[p] = &stage.Node{Type: stage.TypeDirectory, Mode: m.Mode & 0o7777, UID: int(m.UID), GID: int(m.GID), Xattrs: m.Xattrs}
				if err := walk(e.TreeHash, p); err != nil {
					return err
				}
			} else {
				fe := store.Files[e.Hash]
				if fe == nil {
					return fmt.Errorf("missing file object %s for %s", e.Hash, p)
				}
				n := &stage.Node{Mode: fe.Mode, UID: fe.UID, GID: fe.GID}
				if fe.IsSymlink {
					n.Type = stage.TypeSymlink
					n.Target = fe.SymlinkTarget
				} else {
					n.Type = stage.TypeFile
					n.Content = fe.Content
				}
				if link := store.XattrsMap[e.Hash]; link != nil {
					xa, err := ParseXattrsLink(link.Content)
					if err != nil {
						return err
					}
					n.Xattrs = xa
				}
				seen[p] = n
			}
		}
		return nil
	}
	if err := walk(commit.TreeHash, ""); err != nil {
		t.Fatalf("walk: %v", err)
	}

	var paths []string
	for _, p := range tree.Paths() {
		if p == "/" {
			continue
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		want, _ := tree.Node(p)
		got := seen[p]
		if got == nil {
			t.Errorf("%s missing after round-trip", p)
			continue
		}
		if got.Type != want.Type {
			t.Errorf("%s type = %v, want %v", p, got.Type, want.Type)
		}
		if got.Mode != want.Mode && got.Type != stage.TypeSymlink {
			t.Errorf("%s mode = %#o, want %#o", p, got.Mode, want.Mode)
		}
		if got.UID != want.UID || got.GID != want.GID {
			t.Errorf("%s uid/gid = %d/%d, want %d/%d", p, got.UID, got.GID, want.UID, want.GID)
		}
		switch want.Type {
		case stage.TypeFile:
			if !bytes.Equal(got.Content, want.Content) {
				t.Errorf("%s content differs", p)
			}
		case stage.TypeSymlink:
			if got.Target != want.Target {
				t.Errorf("%s target = %q, want %q", p, got.Target, want.Target)
			}
		}
		if len(got.Xattrs) != len(want.Xattrs) {
			t.Errorf("%s xattrs = %v, want %v", p, got.Xattrs, want.Xattrs)
		} else {
			for k, v := range want.Xattrs {
				if !bytes.Equal(got.Xattrs[k], v) {
					t.Errorf("%s xattr %s differs", p, k)
				}
			}
		}
	}
	for p := range seen {
		if p != "" && !tree.Has(p) {
			t.Errorf("extra node %s after round-trip", p)
		}
	}
}

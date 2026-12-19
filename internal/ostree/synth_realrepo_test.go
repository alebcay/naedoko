package ostree

// Phase 8c env-gated gate: every encoder must reproduce every object
// of the real Fedora bootc reference repository byte-for-byte, and
// every .file checksum must match its object name.
//
// Set OSTREE_REF_TAR to a docker-save archive of an image that carries
// an OSTree repository (the development oracle is the Fedora bootc 45
// image used throughout the project):
//
//	OSTREE_REF_TAR=fedora-bootc-45.tar \
//	  go test ./internal/ostree/ -run TestSynthMatchesReferenceRepo -v -timeout 1h
import (
	"bytes"
	"os"
	"testing"

	"github.com/bootc-qcow2-builder/internal/image"
)

func TestSynthMatchesReferenceRepo(t *testing.T) {
	tarPath := os.Getenv("OSTREE_REF_TAR")
	if tarPath == "" {
		t.Skip("set OSTREE_REF_TAR=<docker-save archive of a repo-backed image>")
	}
	e, err := image.ResolveImage(tarPath)
	if err != nil {
		t.Fatalf("ResolveImage: %v", err)
	}
	defer e.Close()
	store, err := LoadObjectStore(e.LayerPaths)
	if err != nil {
		t.Fatalf("LoadObjectStore: %v", err)
	}

	// dirmetas: decode, re-encode, byte-compare.
	dirmetaChecked, dirmetaBad := 0, 0
	for h, fe := range store.DirMetas {
		m, err := ParseDirMeta(fe.Content)
		if err != nil {
			t.Errorf("dirmeta %s: parse: %v", h[:12], err)
			dirmetaBad++
			continue
		}
		got := SynthDirMeta(m.UID, m.GID, m.Mode, m.Xattrs)
		if !bytes.Equal(got, fe.Content) {
			t.Errorf("dirmeta %s: re-encode differs\n got %x\nwant %x", h[:12], got, fe.Content)
			dirmetaBad++
			if dirmetaBad > 5 {
				t.Fatal("too many dirmeta mismatches")
			}
		}
		dirmetaChecked++
	}

	// dirtrees: decode, re-encode (entry order preserved), byte-compare.
	dirtreeChecked, dirtreeBad := 0, 0
	for h, fe := range store.DirTrees {
		entries, err := ParseDirTree(fe.Content)
		if err != nil {
			t.Errorf("dirtree %s: parse: %v", h[:12], err)
			dirtreeBad++
			continue
		}
		var files []SynthFileEntry
		var dirs []SynthDirEntry
		for _, e := range entries {
			if e.IsDir {
				dirs = append(dirs, SynthDirEntry{Name: e.Name, TreeChecksum: e.TreeHash, MetaChecksum: e.MetaHash})
			} else {
				files = append(files, SynthFileEntry{Name: e.Name, Checksum: e.Hash})
			}
		}
		got := SynthDirTree(files, dirs)
		if !bytes.Equal(got, fe.Content) {
			t.Errorf("dirtree %s: re-encode differs\n got %x\nwant %x", h[:12], got, fe.Content)
			dirtreeBad++
			if dirtreeBad > 5 {
				t.Fatal("too many dirtree mismatches")
			}
		}
		dirtreeChecked++
	}

	// xattrs links: decode, re-encode, byte-compare.
	linkChecked, linkBad := 0, 0
	for h, fe := range store.XattrsMap {
		xa, err := ParseXattrsLink(fe.Content)
		if err != nil {
			t.Errorf("xattrs-link %s: parse: %v", h[:12], err)
			linkBad++
			continue
		}
		got := SynthXattrsLink(xa)
		if !bytes.Equal(got, fe.Content) {
			t.Errorf("xattrs-link %s: re-encode differs\n got %x\nwant %x", h[:12], got, fe.Content)
			linkBad++
			if linkBad > 5 {
				t.Fatal("too many link mismatches")
			}
		}
		linkChecked++
	}

	// files: recompute every checksum and compare with the object name.
	fileChecked, fileBad := 0, 0
	for h, fe := range store.Files {
		var xa map[string][]byte
		if link := store.XattrsMap[h]; link != nil {
			parsed, err := ParseXattrsLink(link.Content)
			if err != nil {
				t.Errorf("file %s: link parse: %v", h[:12], err)
				fileBad++
				continue
			}
			xa = parsed
		}
		var got string
		if fe.IsSymlink {
			got = SynthFileChecksum(uint32(fe.UID), uint32(fe.GID), 0o120000|0o777, fe.SymlinkTarget, xa, nil)
		} else {
			got = SynthFileChecksum(uint32(fe.UID), uint32(fe.GID), 0o100000|fe.Mode, "", xa, fe.Content)
		}
		if got != h {
			t.Errorf("file %s: recomputed checksum %s", h[:12], got[:12])
			fileBad++
			if fileBad > 5 {
				t.Fatal("too many file checksum mismatches")
			}
		}
		fileChecked++
	}

	// The commit is parsed (its rpmostree metadata carries arbitrary
	// variant shapes the encoder does not model); object-level
	// correctness is covered by the checks above.
	for h, fe := range store.Commits {
		if _, err := ParseCommitReal(fe.Content); err != nil {
			t.Errorf("commit %s: parse: %v", h[:12], err)
		}
	}

	t.Logf("reference repo: %d dirmetas, %d dirtrees, %d xattrs-links, %d files checked; %d mismatches",
		dirmetaChecked, dirtreeChecked, linkChecked, fileChecked,
		dirmetaBad+dirtreeBad+linkBad+fileBad)
	if dirmetaBad+dirtreeBad+linkBad+fileBad != 0 {
		t.Fatal("encoders do not reproduce the reference repository")
	}
	if len(store.DirMetas) == 0 || len(store.DirTrees) == 0 || len(store.Files) == 0 {
		t.Fatal("reference repository looked empty")
	}
}

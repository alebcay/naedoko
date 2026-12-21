package pipeline

// The repository in the built image is mode=bare. In a bare repository
// the xattrs of a file live on the .file object itself, as real
// filesystem extended attributes. The .file-xattrs-link objects are the
// container-embedded format (bare-split-xattrs) and must NOT ship: a
// booted system repository never reads them, and each one costs an
// inode. The builder attaches the committed xattrs to the object files
// at staging time, so the objects are valid bare objects.
//
// These tests build both paths — repo-backed (the layers carry the
// repository) and repoless (the repository is synthesized) — and read
// the repository back through the ext4 reader.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/diskfs/go-diskfs/filesystem/ext4"

	"github.com/bootc-qcow2-builder/internal/ostree"
	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

// repoObject is one entry under ostree/repo/objects in a built image.
type repoObject struct {
	path  string // relative to the ext4 root, no leading slash
	isDir bool
}

// listRepoObjects walks ostree/repo/objects and returns every non-shard
// entry (shard directories are the two-hex-char directories).
func listRepoObjects(t *testing.T, fsys *ext4.FileSystem) []repoObject {
	t.Helper()
	var out []repoObject
	var walk func(prefix string)
	walk = func(prefix string) {
		entries, err := fsys.ReadDir(prefix)
		if err != nil {
			t.Fatalf("ReadDir %s: %v", prefix, err)
		}
		for _, e := range entries {
			p := prefix + "/" + e.Name()
			if e.IsDir() {
				walk(p)
				continue
			}
			out = append(out, repoObject{path: p})
		}
	}
	walk("ostree/repo/objects")
	return out
}

// assertNoShippedLinks fails when the repository holds any
// .file-xattrs-link object, and reports the .file object count.
func assertNoShippedLinks(t *testing.T, fsys *ext4.FileSystem) {
	t.Helper()
	objects := listRepoObjects(t, fsys)
	files := 0
	for _, o := range objects {
		switch {
		case strings.HasSuffix(o.path, ".file"):
			files++
		case strings.HasSuffix(o.path, ".file-xattrs-link"):
			t.Errorf("bare repository must not ship .file-xattrs-link objects: %s", o.path)
		}
	}
	if files == 0 {
		t.Fatal("no .file objects found in the repository")
	}
	t.Logf("repository: %d .file objects, 0 links", files)
}

// TestOfflineBuildBareRepoCarriesObjectXattrs builds the repo-backed
// fixture (its files carry SELinux xattrs and one capability) and
// asserts, in the built ext4 root: the repository is mode=bare, no
// .file-xattrs-link object ships, and the bash .file object carries its
// committed xattrs as real filesystem xattrs.
func TestOfflineBuildBareRepoCarriesObjectXattrs(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	imgDir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable(imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable: %v", err)
	}
	fsys := openRootExt4(t, out)

	config, err := fsys.ReadFile("ostree/repo/config")
	if err != nil {
		t.Fatalf("read repo config: %v", err)
	}
	if !bytes.Contains(config, []byte("mode=bare")) || bytes.Contains(config, []byte("bare-split-xattrs")) {
		t.Errorf("repo config = %q, want mode=bare", config)
	}

	assertNoShippedLinks(t, fsys)

	// bash: content, xattrs and therefore object name are fixture-fixed.
	bashSum := sha256.Sum256([]byte("synthetic-bash"))
	bashHash := fmt.Sprintf("%x", bashSum)
	bashFile := fmt.Sprintf("ostree/repo/objects/%s/%s.file", bashHash[:2], bashHash[2:])
	xa, err := fsys.GetXattr(bashFile)
	if err != nil {
		t.Fatalf("GetXattr %s: %v", bashFile, err)
	}
	want := map[string][]byte{
		"security.selinux":    []byte("system_u:object_r:bin_t:s0\x00"),
		"security.capability": {0x04, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	}
	if !xattrsEqual(xa, want) {
		t.Errorf("bash .file object xattrs = %v, want %v (attached inline for bare mode)", xa, want)
	}
}

// TestRepolessBuildBareRepoCarriesObjectXattrs builds the repoless
// fixture (the ucore path: the repository is synthesized) and asserts
// the same invariants.
func TestRepolessBuildBareRepoCarriesObjectXattrs(t *testing.T) {
	imgDir := renderRepolessImage(t)
	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable(imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable: %v", err)
	}
	fsys := openRootExt4(t, out)

	assertNoShippedLinks(t, fsys)

	// bash: its checksum is the synthesized file checksum of the
	// fixture content plus its label (see repoless_test.go).
	bashCsum := ostree.SynthFileChecksum(0, 0, 0o104755, "", map[string][]byte{
		"security.selinux": []byte("system_u:object_r:bin_t:s0\x00"),
	}, []byte("synthetic-bash"))
	bashFile := fmt.Sprintf("ostree/repo/objects/%s/%s.file", bashCsum[:2], bashCsum[2:])
	xa, err := fsys.GetXattr(bashFile)
	if err != nil {
		t.Fatalf("GetXattr %s: %v", bashFile, err)
	}
	want := map[string][]byte{"security.selinux": []byte("system_u:object_r:bin_t:s0\x00")}
	if !xattrsEqual(xa, want) {
		t.Errorf("bash .file object xattrs = %v, want %v (attached inline for bare mode)", xa, want)
	}
}

// xattrsEqual compares two xattr sets byte-exactly.
func xattrsEqual(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || !bytes.Equal(v, w) {
			return false
		}
	}
	return true
}

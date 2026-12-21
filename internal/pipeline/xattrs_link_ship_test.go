package pipeline

// The repository in the built image must ship the .file-xattrs-link
// objects. The repo is mode=bare-split-xattrs; bootc switch imports the
// container layers into that repo at runtime and opens the
// .file-xattrs-link object of every reused .file object. A repository
// without the links fails the import with "Opening content object
// ...file-xattrs-link: No such file or directory".
//
// In bare-split-xattrs the link object name equals its .file object
// name, so the commit closure (keyed by hash) covers the links of every
// kept .file object. These tests build both paths — repo-backed (the
// layers carry the repository) and repoless (the repository is
// synthesized) — and read the repository back through the ext4 reader.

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

// linkPathForFile returns the same-named .file-xattrs-link path of a
// .file object path.
func linkPathForFile(fileObj string) string {
	return strings.TrimSuffix(fileObj, ".file") + ".file-xattrs-link"
}

// parseShippedLink reads a .file-xattrs-link object from the image and
// parses it with the OSTree parser.
func parseShippedLink(t *testing.T, fsys *ext4.FileSystem, path string) map[string][]byte {
	t.Helper()
	data, err := fsys.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	xa, err := ostree.ParseXattrsLink(data)
	if err != nil {
		t.Fatalf("parse %s as a(ayay): %v", path, err)
	}
	return xa
}

// TestOfflineBuildShipsXattrsLinkObjects builds the repo-backed fixture
// (its files carry SELinux xattrs and one capability) and asserts, in the
// built ext4 root: every .file object that carries xattrs has a
// same-named .file-xattrs-link sibling whose parsed content equals the
// object's xattr set; every shipped link has a .file sibling; the link is
// its own inode (never hardlinked onto the .file object); and the links
// carry the static repository label.
func TestOfflineBuildShipsXattrsLinkObjects(t *testing.T) {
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

	objects := listRepoObjects(t, fsys)
	byPath := map[string]repoObject{}
	for _, o := range objects {
		byPath[o.path] = o
	}

	// bash: content, xattrs and therefore object name are fixture-fixed.
	bashSum := sha256.Sum256([]byte("synthetic-bash"))
	bashHash := fmt.Sprintf("%x", bashSum)
	bashFile := fmt.Sprintf("ostree/repo/objects/%s/%s.file", bashHash[:2], bashHash[2:])
	bashLink := linkPathForFile(bashFile)
	if _, ok := byPath[bashLink]; !ok {
		t.Errorf("bash .file-xattrs-link missing: %s", bashLink)
	} else {
		want := map[string][]byte{
			"security.selinux":    []byte("system_u:object_r:bin_t:s0\x00"),
			"security.capability": {0x04, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		}
		if got := parseShippedLink(t, fsys, bashLink); !xattrsEqual(got, want) {
			t.Errorf("bash link = %v, want %v", got, want)
		}
		// The link is its own inode: its content is the GVariant
		// serialization, not the file payload, so it must never be a
		// hardlink of the .file object.
		fileIno := inodeOf(t, fsys, bashFile)
		linkIno := inodeOf(t, fsys, bashLink)
		if fileIno == linkIno {
			t.Errorf("bash link shares inode %d with the .file object; the link must be its own file", fileIno)
		}
		// The static repository label, like the other metadata objects.
		if got := xattrOf(t, fsys, bashLink, "security.selinux"); string(got) != "system_u:object_r:system_conf_t:s0\x00" {
			t.Errorf("bash link selinux = %q, want system_conf_t", got)
		}
	}

	// Every .file object with xattrs has a link with the same content.
	shippedLinks, files := 0, 0
	for _, o := range objects {
		switch {
		case strings.HasSuffix(o.path, ".file"):
			files++
			xa, err := fsys.GetXattr(o.path)
			if err != nil {
				t.Fatalf("GetXattr %s: %v", o.path, err)
			}
			if len(xa) == 0 {
				continue // the fixture stages no link for xattr-less files
			}
			link := linkPathForFile(o.path)
			if _, ok := byPath[link]; !ok {
				t.Errorf(".file object with xattrs has no link: %s", o.path)
				continue
			}
			if got := parseShippedLink(t, fsys, link); !xattrsEqual(got, xa) {
				t.Errorf("link %s = %v, want the .file object's xattrs %v", link, got, xa)
			}
		case strings.HasSuffix(o.path, ".file-xattrs-link"):
			shippedLinks++
			file := strings.TrimSuffix(o.path, ".file-xattrs-link") + ".file"
			if _, ok := byPath[file]; !ok {
				t.Errorf("shipped link has no .file sibling: %s", o.path)
			}
		}
	}
	if files == 0 {
		t.Fatal("no .file objects found in the repository")
	}
	if shippedLinks == 0 {
		t.Fatal("no .file-xattrs-link objects found in the repository")
	}
	t.Logf("repository: %d .file objects, %d links", files, shippedLinks)
}

// TestRepolessBuildShipsXattrsLinkObjects builds the repoless fixture
// (the ucore path: the repository is synthesized) and asserts the same
// invariants. The synthesized repository carries one link per file, so
// every .file object must have a link.
func TestRepolessBuildShipsXattrsLinkObjects(t *testing.T) {
	imgDir := renderRepolessImage(t)
	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable(imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable: %v", err)
	}
	fsys := openRootExt4(t, out)

	objects := listRepoObjects(t, fsys)
	byPath := map[string]repoObject{}
	for _, o := range objects {
		byPath[o.path] = o
	}

	// bash: its checksum is the synthesized file checksum of the
	// fixture content plus its label (see repoless_test.go).
	bashCsum := ostree.SynthFileChecksum(0, 0, 0o104755, "", map[string][]byte{
		"security.selinux": []byte("system_u:object_r:bin_t:s0\x00"),
	}, []byte("synthetic-bash"))
	bashFile := fmt.Sprintf("ostree/repo/objects/%s/%s.file", bashCsum[:2], bashCsum[2:])
	bashLink := linkPathForFile(bashFile)
	if _, ok := byPath[bashLink]; !ok {
		t.Fatalf("bash .file-xattrs-link missing: %s", bashLink)
	}
	want := map[string][]byte{"security.selinux": []byte("system_u:object_r:bin_t:s0\x00")}
	if got := parseShippedLink(t, fsys, bashLink); !xattrsEqual(got, want) {
		t.Errorf("bash link = %v, want %v", got, want)
	}
	// The link is its own inode and carries the static repository label.
	if fileIno, linkIno := inodeOf(t, fsys, bashFile), inodeOf(t, fsys, bashLink); fileIno == linkIno {
		t.Errorf("bash link shares inode %d with the .file object; the link must be its own file", fileIno)
	}
	if got := xattrOf(t, fsys, bashLink, "security.selinux"); string(got) != "system_u:object_r:system_conf_t:s0\x00" {
		t.Errorf("bash link selinux = %q, want system_conf_t", got)
	}

	// One link per .file object: the synthesized repository creates a
	// link for every file and symlink, even an empty one.
	files, links := 0, 0
	for _, o := range objects {
		switch {
		case strings.HasSuffix(o.path, ".file"):
			files++
			if _, ok := byPath[linkPathForFile(o.path)]; !ok {
				t.Errorf(".file object without link: %s", o.path)
			}
		case strings.HasSuffix(o.path, ".file-xattrs-link"):
			links++
			if _, ok := byPath[strings.TrimSuffix(o.path, ".file-xattrs-link") + ".file"]; !ok {
				t.Errorf("shipped link has no .file sibling: %s", o.path)
			}
		}
	}
	if files == 0 {
		t.Fatal("no .file objects found in the repository")
	}
	if links != files {
		t.Errorf("repository has %d .file objects but %d links; the synthesized repository writes one link per file", files, links)
	}
	t.Logf("repository: %d .file objects, %d links", files, links)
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

// inodeOf returns the inode number of a path in the ext4 image.
func inodeOf(t *testing.T, fsys *ext4.FileSystem, path string) uint32 {
	t.Helper()
	fi, err := fsys.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := fi.Sys().(*ext4.StatT)
	if !ok {
		t.Fatalf("stat %s is %T, want *ext4.StatT", path, fi.Sys())
	}
	return st.Ino
}

// xattrOf reads one xattr value from the ext4 image.
func xattrOf(t *testing.T, fsys *ext4.FileSystem, path, name string) []byte {
	t.Helper()
	xa, err := fsys.GetXattr(path)
	if err != nil {
		t.Fatalf("GetXattr %s: %v", path, err)
	}
	return xa[name]
}

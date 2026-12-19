package imagefixtures

// Synthetic bootc image fixtures: a complete OSTree-based bootc container
// image rendered as a docker-save layer tar, with real GVariant-encoded
// commit/dirtree/dirmeta/xattrs-link objects. Used by tests that need the
// full offline pipeline (kernel sync, BLS entries, stateroot var split,
// .bootc-aleph.json, ESP payloads) without a network pull.
//
// The fixture is deliberately small but schema-complete: its directory tree
// exercises regular files, symlinks, directories with xattrs, empty
// directories, a kernel module tree with dtb, EFI shim/GRUB2 payloads and
// /usr/etc content.

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/gvfixtures"
)

// SyntheticFile is one entry in the synthetic image's / filesystem.
type SyntheticFile struct {
	// Path is the absolute commit path (e.g. "/etc/hostname").
	Path string
	// Content is the file payload; ignored for symlinks.
	Content []byte
	// Symlink target; if non-empty this entry is a symlink.
	Symlink string
	// Mode and ownership (mode is masked to 0o7777).
	Mode     uint32
	UID, GID int
	// Xattrs in name/value pairs (names may carry a trailing NUL; values
	// are verbatim).
	Xattrs [][2][]byte
}

// SyntheticBootcImage describes a synthetic OSTree-based bootc image.
type SyntheticBootcImage struct {
	// Files is the virtual filesystem content.
	Files []SyntheticFile
	// ConfigLabels are the image config's labels (e.g. ostree.linux).
	ConfigLabels map[string]string
	// CommitHash is filled in by BuildLayer.
	CommitHash string
	// ExtraObjects are written into the repository under sha256-derived
	// names, in addition to the object graph reachable from the commit.
	ExtraObjects []ExtraObject

	files   map[string]*SyntheticFile
	dirs    map[string]bool
	objects []syntheticObject
}

type syntheticObject struct {
	name       string // path inside objects/, e.g. "ab/cdef....file"
	data       []byte
	linkTarget string // non-empty for symlink objects
	mode       int64  // 0 means default 0444
	uid, gid   int
}

// ExtraObject is a synthetic object written verbatim into the repository
// in addition to the object graph reachable from the commit. It is used to
// plant objects that must be pruned from the output image.
type ExtraObject struct {
	Ext     string // ".file", ".dirtree", ".dirmeta", ".file-xattrs-link", ".commit"
	Content []byte
}

// DefaultSyntheticBootcImage returns the standard fixture: a synthetic
// Fedora-45-like image with kernel 7.3.9-300.fc45.aarch64.
func DefaultSyntheticBootcImage() *SyntheticBootcImage {
	kver := "7.3.9-300.fc45.aarch64"
	asselinux := func(t string) [][2][]byte {
		return [][2][]byte{gvfixtures.XattrPair("security.selinux", t)}
	}
	img := &SyntheticBootcImage{
		ConfigLabels: map[string]string{
			"ostree.linux": kver,
			// ostree.commit is filled in by BuildLayer with the commit hash.
		},
	}
	add := func(f SyntheticFile) { img.Files = append(img.Files, f) }
	vmlinuz := []byte("synthetic-vmlinuz-\x7fELF")
	initramfs := []byte("synthetic-initramfs-0123456789abcdef")
	hmac := []byte("hmac-synthetic")
	dtb := []byte("dtb-synthetic")

	add(SyntheticFile{Path: "/usr/lib/modules/" + kver + "/vmlinuz", Content: vmlinuz, Mode: 0o644, Xattrs: asselinux("system_u:object_r:lib_t:s0")})
	add(SyntheticFile{Path: "/usr/lib/modules/" + kver + "/initramfs.img", Content: initramfs, Mode: 0o644, Xattrs: asselinux("system_u:object_r:lib_t:s0")})
	add(SyntheticFile{Path: "/usr/lib/modules/" + kver + "/.vmlinuz.hmac", Content: hmac, Mode: 0o644, Xattrs: asselinux("system_u:object_r:lib_t:s0")})
	add(SyntheticFile{Path: "/usr/lib/modules/" + kver + "/dtb/soc/bcm2712-rpi-5-b.dtb", Content: dtb, Mode: 0o644, Xattrs: asselinux("system_u:object_r:lib_t:s0")})
	add(SyntheticFile{Path: "/usr/etc/hostname", Content: []byte("synthetic\n"), Mode: 0o644, Xattrs: asselinux("system_u:object_r:etc_t:s0")})
	add(SyntheticFile{Path: "/usr/lib/efi/shim/15.7/EFI/BOOT/BOOTAA64.EFI", Content: []byte("synthetic-shim-efi"), Mode: 0o644})
	add(SyntheticFile{Path: "/usr/lib/efi/grub2/2.12/EFI/fedora/grubaa64.efi", Content: []byte("synthetic-grub-efi"), Mode: 0o644})
	add(SyntheticFile{Path: "/usr/lib/os-release", Content: []byte("PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n"), Mode: 0o644, Xattrs: asselinux("system_u:object_r:lib_t:s0")})
	add(SyntheticFile{Path: "/usr/bin/bash", Content: []byte("synthetic-bash"), Mode: 0o4755, UID: 0, GID: 0,
		Xattrs: [][2][]byte{
			gvfixtures.XattrPair("security.selinux", "system_u:object_r:bin_t:s0"),
			{[]byte("security.capability\x00"), {0x04, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		}})
	add(SyntheticFile{Path: "/var/lib/dummy", Content: []byte("stateroot-marker\n"), Mode: 0o644, Xattrs: asselinux("system_u:object_r:var_t:s0")})
	// The deployment's /etc starts empty; the build seeds it from /usr/etc.
	add(SyntheticFile{Path: "/link-to-bash", Symlink: "/usr/bin/bash", Mode: 0o777,
		Xattrs: [][2][]byte{gvfixtures.XattrPair("security.selinux", "system_u:object_r:bin_t:s0")}})
	return img
}

// BuildLayer computes the OSTree object graph and renders a docker-save
// layer tar containing the repository subtree. The commit hash is recorded
// in img.CommitHash and img.ConfigLabels["ostree.commit"].
func BuildLayer(t *testing.T, img *SyntheticBootcImage) []byte {
	t.Helper()

	// Index the virtual filesystem.
	img.files = map[string]*SyntheticFile{}
	img.dirs = map[string]bool{"/": true}
	for i := range img.Files {
		f := &img.Files[i]
		f.Path = cleanPath(f.Path)
		if f.Symlink != "" {
			f.Mode = f.Mode & 0o7777
			if f.Mode == 0 {
				f.Mode = 0o777
			}
		} else {
			f.Mode = f.Mode & 0o7777
		}
		img.files[f.Path] = f
		for d := parentDir(f.Path); ; d = parentDir(d) {
			img.dirs[d] = true
			if d == "/" {
				break
			}
		}
	}

	// File objects and xattrs-link objects.
	fileHash := map[string][]byte{}
	var xattrLinks []syntheticObject
	for _, f := range sortedByPath(img.Files) {
		content := f.Content
		link := false
		if f.Symlink != "" {
			content = []byte(f.Symlink)
			link = true
		}
		sum := sha256.Sum256(content)
		fileHash[f.Path] = sum[:]
		if len(f.Xattrs) > 0 {
			xattrLinks = append(xattrLinks, syntheticObject{
				name: objectPath(sum[:], ".file-xattrs-link"),
				data: gvfixtures.XattrsLink(f.Xattrs),
			})
		}
		obj := syntheticObject{name: objectPath(sum[:], ".file"), data: content, mode: int64(f.Mode), uid: f.UID, gid: f.GID}
		if link {
			obj.linkTarget = f.Symlink
		}
		img.objects = append(img.objects, obj)
	}
	img.objects = append(img.objects, xattrLinks...)

	// Dirmeta objects (dedup by tuple).
	dirHashes := map[string][]byte{}
	dirMetas := map[string][]byte{}
	dirsSorted := sortedDirsByDepth(img.dirs)
	for _, d := range dirsSorted {
		var mode uint32 = 0o40755
		uid, gid := uint32(0), uint32(0)
		if d == "/etc" {
			mode = 0o40750
		}
		xa := dirXattrs(d)
		b := gvfixtures.DirMeta(uid, gid, mode, xa)
		sum := sha256.Sum256(b)
		dirMetas[d] = sum[:]
		img.objects = append(img.objects, syntheticObject{name: objectPath(sum[:], ".dirmeta"), data: b})
	}
	for _, d := range dirsSorted {
		var treeFiles []gvfixtures.TreeFileEntry
		var treeDirs []gvfixtures.TreeDirEntry
		for _, f := range sortedByPath(img.Files) {
			if parentDir(f.Path) == d {
				name := f.Path[len(d):]
				if d != "/" {
					name = strings.TrimPrefix(name, "/")
				}
				treeFiles = append(treeFiles, gvfixtures.TreeFileEntry{Name: name, Hash: fileHash[f.Path]})
			}
		}
		for _, sub := range sortedByPathDirNames(img.dirs, d) {
			treeDirs = append(treeDirs, gvfixtures.TreeDirEntry{Name: sub, TreeHash: dirHashes[childPath(d, sub)], MetaHash: dirMetas[childPath(d, sub)]})
		}
		b := gvfixtures.DirTree(treeFiles, treeDirs)
		sum := sha256.Sum256(b)
		dirHashes[d] = sum[:]
		img.objects = append(img.objects, syntheticObject{name: objectPath(sum[:], ".dirtree"), data: b})
	}

	// Extra (unreachable) objects, if any.
	for _, e := range img.ExtraObjects {
		sum := sha256.Sum256(e.Content)
		img.objects = append(img.objects, syntheticObject{name: objectPath(sum[:], e.Ext), data: e.Content, mode: 0o444})
	}

	// Commit object.
	commit := gvfixtures.Commit(dirHashes["/"], dirMetas["/"], 0x65a1b2c3)
	commitSum := sha256.Sum256(commit)
	img.CommitHash = fmt.Sprintf("%x", commitSum)
	if img.ConfigLabels == nil {
		img.ConfigLabels = map[string]string{}
	}
	img.ConfigLabels["ostree.commit"] = img.CommitHash
	img.objects = append(img.objects, syntheticObject{name: objectPath(commitSum[:], ".commit"), data: commit})

	// Render the layer tar.
	return renderRepoTar(t, img.objects)
}

// dirXattrs returns the xattrs for a directory in the fixture.
func dirXattrs(dir string) [][2][]byte {
	switch dir {
	case "/etc":
		return [][2][]byte{gvfixtures.XattrPair("security.selinux", "system_u:object_r:etc_t:s0")}
	default:
		return nil
	}
}

// RenderDockerSaveImage builds a docker-save image directory (manifest.json,
// config.json with labels, layer tar) for the given layer.
func RenderDockerSaveImage(t *testing.T, dir string, layer []byte, config []byte) string {
	t.Helper()

	os.MkdirAll(dir, 0o755)
	layerPath := filepath.Join(dir, "layer1.tar")
	if err := os.WriteFile(layerPath, layer, 0o644); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	if len(config) == 0 {
		config = []byte(`{}`)
	}
	if err := os.WriteFile(configPath, config, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf(`[{"Config":"config.json","RepoTags":["synthetic:latest"],"Layers":["layer1.tar"]}]`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// ConfigJSONForLabels builds the docker config JSON with labels, as docker
// save would produce. The created timestamp is fixed so that builds stay
// deterministic: the synthesized commit timestamp comes from it.
func ConfigJSONForLabels(labels map[string]string) []byte {
	q := `"`
	var b strings.Builder
	b.WriteString(`{"created":"2026-12-19T00:00:00Z","architecture":"arm64","os":"linux","config":{"Labels":{`)
	first := true
	for k, v := range labels {
		if !first {
			b.WriteString(",")
		}
		first = false
		fmt.Fprintf(&b, "%s%s%s:%s%s%s", q, k, q, q, v, q)
	}
	b.WriteString(`}}}`)
	return []byte(b.String())
}

// renderRepoTar writes the repository objects into a layer tar.
func renderRepoTar(t *testing.T, objects []syntheticObject) []byte {
	t.Helper()
	buf := &bytes.Buffer{}
	tw := tar.NewWriter(buf)

	// Repository config (compression mode).
	writeTarEntry(t, tw, "sysroot/ostree/repo/config", []byte("[core]\nrepo_version=1\nmode=bare-split-xattrs\n"), 0o644, 0, 0, tar.TypeReg, "")

	// Object shard directories.
	shards := map[string]bool{}
	for _, o := range objects {
		shards[o.name[:2]] = true
	}
	for shard := range shards {
		writeTarEntry(t, tw, "sysroot/ostree/repo/objects/"+shard, nil, 0o755, 0, 0, tar.TypeDir, "")
	}

	// Objects; symlink objects are stored as symlinks. Identical objects
	// (same name) are written once.
	seen := map[string]bool{}
	uniq := objects[:0]
	for _, o := range objects {
		if seen[o.name] {
			continue
		}
		seen[o.name] = true
		uniq = append(uniq, o)
	}
	objects = uniq
	sort.Slice(objects, func(i, j int) bool { return objects[i].name < objects[j].name })
	for _, o := range objects {
		name := "sysroot/ostree/repo/objects/" + o.name
		if o.linkTarget != "" {
			writeTarEntry(t, tw, name, nil, 0o777, o.uid, o.gid, tar.TypeSymlink, o.linkTarget)
			continue
		}
		mode := o.mode
		if mode == 0 {
			mode = 0o444
		}
		writeTarEntry(t, tw, name, o.data, mode, o.uid, o.gid, tar.TypeReg, "")
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeTarEntry(t *testing.T, tw *tar.Writer, name string, data []byte, mode int64, uid, gid int, typeflag byte, linkname string) {
	t.Helper()
	hdr := &tar.Header{
		Name:     name,
		Mode:     mode,
		Uid:      uid,
		Gid:      gid,
		Typeflag: typeflag,
		Linkname: linkname,
	}
	if typeflag == tar.TypeReg || typeflag == tar.TypeRegA {
		hdr.Size = int64(len(data))
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if len(data) > 0 && (typeflag == tar.TypeReg || typeflag == tar.TypeRegA) {
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
}

func objectPath(hash []byte, ext string) string {
	h := fmt.Sprintf("%x", hash)
	return h[:2] + "/" + h[2:] + ext
}

func parentDir(p string) string {
	if p == "/" {
		return ""
	}
	idx := strings.LastIndex(p, "/")
	if idx <= 0 {
		return "/"
	}
	return p[:idx]
}

func childPath(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

func cleanPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	parts := strings.Split(p, "/")
	var out []string
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			continue
		}
		out = append(out, part)
	}
	return "/" + strings.Join(out, "/")
}

func sortedByPath(files []SyntheticFile) []*SyntheticFile {
	fs := make([]*SyntheticFile, 0, len(files))
	for i := range files {
		fs = append(fs, &files[i])
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].Path < fs[j].Path })
	return fs
}

func sortedDirsByDepth(dirs map[string]bool) []string {
	out := make([]string, 0, len(dirs))
	for d := range dirs {
		out = append(out, d)
	}
	// Deepest directories first so their hashes are known when parents
	// are processed. The root "/" must sort last: it has the fewest slashes
	// after stripping its leading one.
	depth := func(d string) int {
		if d == "/" {
			return -1
		}
		return strings.Count(d, "/")
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := depth(out[i]), depth(out[j])
		if di != dj {
			return di > dj
		}
		return out[i] < out[j]
	})
	return out
}

func sortedByPathDirNames(dirs map[string]bool, parent string) []string {
	var names []string
	for d := range dirs {
		if d == parent {
			continue
		}
		if parentDir(d) != parent {
			continue
		}
		var n string
		if parent == "/" {
			n = strings.TrimPrefix(d, "/")
		} else {
			n = strings.TrimPrefix(d, parent+"/")
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

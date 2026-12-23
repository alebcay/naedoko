// Package containerfs flattens docker-save/OCI layer tars into a staged
// filesystem tree (Phase 8a: repository-less bootc images).
//
// The container filesystem is the deployment source for images that ship
// no OSTree repository: layers are applied in manifest order (base first)
// with OCI whiteout semantics. The result is a stage.Tree holding every
// surviving file, directory and symlink, ready for OSTree object
// synthesis (Phase 8c) and labeling (Phase 8b).
//
// The flattener never touches the host filesystem and keeps no global
// state; file contents are buffered in memory as stage.Node.Content
// (measured on the real ucore image: 3.34 GiB for the surviving tree —
// well inside the 16 GiB budget, so no lazy content handles are needed).
package containerfs

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/alebcay/naedoko/internal/stage"
)

// Stats summarizes a flatten run. Directories/Files/Symlinks count the
// SURVIVING tree entries; Hardlinks/Whiteouts/OpaqueDirs count the
// markers applied while replaying the layers.
type Stats struct {
	Layers       int
	Directories  int
	Files        int
	Symlinks     int
	Xattrs       int
	Hardlinks    int
	Whiteouts    int
	OpaqueDirs   int
	ContentBytes int64 // sum of surviving file contents (per path)
}

// FlattenWithStats applies the layer tars in order (base layer first)
// and returns the flattened tree plus a Stats report.
func FlattenWithStats(layerPaths []string) (*stage.Tree, Stats, error) {
	var st Stats
	st.Layers = len(layerPaths)
	tree := stage.New()
	for _, path := range layerPaths {
		if err := applyLayer(tree, path, &st); err != nil {
			return nil, st, fmt.Errorf("layer %s: %w", filepath.Base(path), err)
		}
	}
	if err := tree.Validate(); err != nil {
		return nil, st, fmt.Errorf("flattened tree: %w", err)
	}
	ts := tree.Stats()
	st.Directories = ts.Directories
	st.Files = ts.Files
	st.Symlinks = ts.Symlinks
	st.Xattrs = ts.Xattrs
	for _, p := range tree.Paths() {
		if n, ok := tree.Node(p); ok && n.Type == stage.TypeFile {
			st.ContentBytes += int64(len(n.Content))
		}
	}
	return tree, st, nil
}

// applyLayer replays one layer tar (optionally gzipped) onto the tree.
func applyLayer(tree *stage.Tree, path string, st *Stats) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	var gzr *gzip.Reader
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if magic[0] == 0x1f && magic[1] == 0x8b {
		gzr, err = gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gzr.Close()
		r = gzr
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := applyEntry(tree, hdr, tr, st); err != nil {
			return fmt.Errorf("%s: %w", hdr.Name, err)
		}
	}
}

// normalizeEntryName cleans a tar entry name into a relative path:
// "./" prefixes, trailing "/" and embedded "." segments are removed;
// "./" and "." become "".
func normalizeEntryName(name string) string {
	for strings.HasPrefix(name, "./") {
		name = name[2:]
	}
	name = strings.TrimSuffix(name, "/")
	if name == "." {
		return ""
	}
	if !strings.Contains(name, "/.") && !strings.Contains(name, "//") {
		return name
	}
	parts := strings.Split(name, "/")
	out := parts[:0]
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, seg)
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "/")
}

// validRelPath reports whether p is a clean relative path: no absolute
// path, no empty, "." or ".." segments.
func validRelPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// paxXattrs extracts extended attributes recorded in PAX headers.
// buildah writes SCHILY.xattr.<name> (value bytes verbatim); libarchive
// writes LIBARCHIVE.xattr.<name> (base64, optionally "b64:"-prefixed).
func paxXattrs(hdr *tar.Header) map[string][]byte {
	var out map[string][]byte
	for k, v := range hdr.PAXRecords {
		var name string
		var value []byte
		switch {
		case strings.HasPrefix(k, "SCHILY.xattr."):
			name = strings.TrimPrefix(k, "SCHILY.xattr.")
			value = []byte(v)
		case strings.HasPrefix(k, "LIBARCHIVE.xattr."):
			name = strings.TrimPrefix(k, "LIBARCHIVE.xattr.")
			enc := strings.TrimPrefix(v, "b64:")
			if dec, err := base64.StdEncoding.DecodeString(enc); err == nil {
				value = dec
			} else {
				value = []byte(v)
			}
		default:
			continue
		}
		if name == "" {
			continue
		}
		if out == nil {
			out = map[string][]byte{}
		}
		out[name] = value
	}
	return out
}

// replaceIfTypeDiffers removes an existing node whose type differs from
// the incoming one (docker layer semantics: the upper layer entry wins
// regardless of the lower type).
func replaceIfTypeDiffers(tree *stage.Tree, abs string, want stage.Type) {
	if n, ok := tree.Node(abs); ok && n.Type != want {
		tree.Remove(abs)
	}
}

// applyWhiteout applies a delete marker: an OCI `.wh.<name>` file, an
// OCI `.wh..wh..opq` opaque marker, or the legacy overlayfs-upperdir
// form (char device 0/0 named like the deleted path).
func applyWhiteout(tree *stage.Tree, name, base, parentRel string, st *Stats) error {
	if base == ".wh..wh..opq" {
		absDir := "/"
		if parentRel != "" {
			absDir = "/" + parentRel
		}
		tree.RemoveChildren(absDir)
		st.OpaqueDirs++
		return nil
	}
	if strings.HasPrefix(base, ".wh.") {
		target := base[len(".wh."):]
		if target == "" {
			return fmt.Errorf("whiteout %q has no target name", name)
		}
		abs := "/" + target
		if parentRel != "" {
			abs = "/" + parentRel + "/" + target
		}
		tree.Remove(abs)
		st.Whiteouts++
		return nil
	}
	// Legacy char-device whiteout: the entry name itself is deleted.
	tree.Remove("/" + name)
	st.Whiteouts++
	return nil
}

func applyEntry(tree *stage.Tree, hdr *tar.Header, tr *tar.Reader, st *Stats) error {
	name := normalizeEntryName(hdr.Name)
	if name == "" {
		return nil
	}
	if !validRelPath(name) {
		return fmt.Errorf("unsafe entry path")
	}
	base := name[strings.LastIndex(name, "/")+1:]
	parentRel := ""
	if i := strings.LastIndex(name, "/"); i >= 0 {
		parentRel = name[:i]
	}

	// Legacy whiteout form: char device 0/0.
	if hdr.Typeflag == tar.TypeChar && hdr.Devmajor == 0 && hdr.Devminor == 0 {
		return applyWhiteout(tree, name, base, parentRel, st)
	}
	// OCI whiteouts are regular empty files named `.wh.<x>`.
	if strings.HasPrefix(base, ".wh.") && (hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA) {
		return applyWhiteout(tree, name, base, parentRel, st)
	}

	abs := "/" + name
	switch hdr.Typeflag {
	case tar.TypeDir:
		replaceIfTypeDiffers(tree, abs, stage.TypeDirectory)
		return tree.UpsertDirectory(abs, uint32(hdr.Mode), hdr.Uid, hdr.Gid, paxXattrs(hdr))
	case tar.TypeReg, tar.TypeRegA:
		content, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		replaceIfTypeDiffers(tree, abs, stage.TypeFile)
		return tree.UpsertFile(abs, content, uint32(hdr.Mode), hdr.Uid, hdr.Gid, paxXattrs(hdr), "")
	case tar.TypeSymlink:
		replaceIfTypeDiffers(tree, abs, stage.TypeSymlink)
		// The target is kept verbatim: container symlinks may be
		// relative ("usr/bin") or absolute ("/usr/bin").
		return tree.UpsertSymlink(abs, hdr.Linkname, hdr.Uid, hdr.Gid, paxXattrs(hdr), "")
	case tar.TypeLink:
		target := normalizeEntryName(hdr.Linkname)
		if !validRelPath(target) {
			return fmt.Errorf("hardlink target %q is not a clean relative path", hdr.Linkname)
		}
		tn, ok := tree.Node("/" + target)
		if !ok {
			return fmt.Errorf("hardlink targets %q, which does not exist (tar order requires the data entry first)", hdr.Linkname)
		}
		switch tn.Type {
		case stage.TypeFile:
			replaceIfTypeDiffers(tree, abs, stage.TypeFile)
			if err := tree.UpsertFile(abs, tn.Content, uint32(hdr.Mode), hdr.Uid, hdr.Gid, paxXattrs(hdr), ""); err != nil {
				return err
			}
		case stage.TypeSymlink:
			// A hardlink whose target inode is a symlink is another
			// name for that symlink, not a regular file: bootc image
			// layers hardlink /usr paths onto the repository's symlink
			// .file objects, and every name materializes as a symlink
			// with the same target string.
			replaceIfTypeDiffers(tree, abs, stage.TypeSymlink)
			if err := tree.UpsertSymlink(abs, tn.Target, hdr.Uid, hdr.Gid, paxXattrs(hdr), ""); err != nil {
				return err
			}
		default:
			return fmt.Errorf("hardlink targets %q, which is neither a regular file nor a symlink", hdr.Linkname)
		}
		st.Hardlinks++
		return nil
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return fmt.Errorf("device or fifo entry (major %d minor %d); bootc images carry none", hdr.Devmajor, hdr.Devminor)
	default:
		return fmt.Errorf("unsupported tar entry type %q", string(hdr.Typeflag))
	}
}

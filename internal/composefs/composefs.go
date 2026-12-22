// Package composefs reads composefs/EROFS-backed OSTree deployments and
// materializes the deployment tree.
//
// A composefs-backed image carries an EROFS image (the ".ostree.cfs"
// artifact) describing the deployment metadata: directories, symlinks and
// regular files. Regular files contain no data; their content lives in
// the OSTree repository as file objects, referenced from the EROFS
// metadata by "trusted.overlay.redirect" xattrs (absolute, relative to
// the repository's objects directory) plus "trusted.overlay.metacopy".
package composefs

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/diskfs/go-diskfs/filesystem/erofs"

	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/stage"
)

// ObjectResolver resolves a repository object path (e.g.
// "/86/fcfdac2a...file") to the object's contents. Bare OSTree file
// objects are raw file contents.
type ObjectResolver func(path string) ([]byte, error)

// BuildTree constructs a *stage.Tree from a composefs (EROFS) image.
//
// image is the EROFS image bytes; resolve maps redirect targets (the
// "trusted.overlay.redirect" values) to the backing file contents. The
// returned tree mirrors the deployment root: files carry content from
// the backing store, directories/symlinks carry modes, ownership and
// xattrs from the EROFS metadata. Regular-file nodes carry ObjectHash so
// the downstream hardlink logic can share inodes with the repository.
//
// prefix is the absolute path the deployment root maps to in the tree
// (e.g. "/ostree/deploy/default/deploy/<commit>.0"); "" or "/" means the
// tree root.
// withoutComposefsXattrs drops the composefs-specific "trusted.overlay.*"
// xattrs (redirect, metacopy, opaque) from a node's xattrs. The EROFS
// artifact carries them for mounting as composefs; materializing a classic
// OSTree deployment must not inherit them.
func withoutComposefsXattrs(xa map[string][]byte) map[string][]byte {
	if len(xa) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(xa))
	for k, v := range xa {
		if strings.HasPrefix(k, "trusted.overlay.") {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func BuildTree(image []byte, resolve ObjectResolver, prefix string) (*stage.Tree, error) {
	if len(image) == 0 {
		return nil, errors.New("empty erofs image")
	}
	if prefix == "" {
		prefix = "/"
	}
	if err := validatePrefix(prefix); err != nil {
		return nil, err
	}
	sb, err := parseSuperblock(image)
	if err != nil {
		return nil, err
	}

	be := disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(image))
	fsys, err := erofs.Read(be, int64(len(image)), 0, 0)
	if err != nil {
		return nil, fmt.Errorf("read erofs image: %w", err)
	}

	tree := stage.New()
	if prefix != "/" {
		cur := ""
		for _, seg := range strings.Split(strings.TrimPrefix(prefix, "/"), "/") {
			cur += "/" + seg
			if err := tree.AddDirectory(cur, 0o755, 0, 0, nil); err != nil {
				return nil, err
			}
		}
	}
	if err := walkDir(image, sb, fsys, ".", uint64(sb.rootNID), tree, resolve, prefix, map[uint64]bool{}, 0, &walkBudget{limit: walkBudgetFor(sb.inos, len(image))}); err != nil {
		return nil, err
	}

	// Root attributes from the EROFS root inode (it carries the
	// deployment root's mode and selinux context). The filesystem root
	// is "." per io/fs path rules.
	st, err := fsys.Stat(".")
	if err == nil {
		rnid := uint64(sb.rootNID)
		rmode := modeFromFileMode(st.Mode())
		uid, gid := statOwner(st)
		if rxa, xerr := readInodeXattrs(image, sb, rnid); xerr == nil {
			rxa = withoutComposefsXattrs(rxa)
			if prefix == "/" {
				tree.SetRootAttributes(rmode, int(uid), int(gid), rxa)
			} else if n, ok := tree.Node(prefix); ok {
				n.Mode = rmode & 0o7777
				n.UID, n.GID = int(uid), int(gid)
				n.Xattrs = cloneXattrs(rxa)
			}
		}
	}
	return tree, nil
}

func validatePrefix(prefix string) error {
	if !strings.HasPrefix(prefix, "/") {
		return fmt.Errorf("prefix must be absolute: %q", prefix)
	}
	if prefix == "/" {
		return nil
	}
	for _, seg := range strings.Split(strings.TrimPrefix(prefix, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("prefix %q has invalid segment %q", prefix, seg)
		}
	}
	return nil
}

func cloneXattrs(xa map[string][]byte) map[string][]byte {
	if len(xa) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(xa))
	for k, v := range xa {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func statOwner(st fs.FileInfo) (uint32, uint32) {
	if s, ok := st.Sys().(*erofs.StatT); ok {
		return s.UID, s.GID
	}
	return 0, 0
}

func modeFromFileMode(fm fs.FileMode) uint32 {
	mode := uint32(fm.Perm())
	if fm&fs.ModeSetuid != 0 {
		mode |= 0o4000
	}
	if fm&fs.ModeSetgid != 0 {
		mode |= 0o2000
	}
	if fm&fs.ModeSticky != 0 {
		mode |= 0o1000
	}
	return mode
}

// maxWalkDepth caps directory recursion into a composefs image. A
// legal deployment tree is a few dozen levels deep; the cap backs up
// the cycle guard in walkDir.
const maxWalkDepth = 512

// maxWalkEntries is the FLOOR of the deployment-walk budget, not the
// budget itself: see walkBudgetFor. A variable so tests can lower it.
var maxWalkEntries int64 = 1 << 20

// maxWalkEntriesCeiling caps the budget even when an image declares
// huge inode counts: the walk must never allocate more than a bounded
// number of tree nodes.
const maxWalkEntriesCeiling int64 = 1 << 23

// walkBudgetFor returns the entry budget for an image. A legitimate
// walk charges at most a few entries per inode (BuildTree charges one
// per dirent plus one per directory; Parse also counts the "." and
// ".." dirents), so the budget is four entries per inode the image can
// hold, with the maxWalkEntries floor and a hard ceiling. The inode
// count is bounded by the image size (32 bytes per inode slot), so a
// small hostile artifact cannot declare its way past the budget: a
// diamond chain charges about three entries per declared inode per
// PATH, and its path count grows exponentially while its inode count
// grows linearly, so it stays rejected at any linear factor.
func walkBudgetFor(inos uint64, imageSize int) int64 {
	effective := inos
	if max := uint64(imageSize) / erofsCompactSize; effective > max {
		effective = max
	}
	limit := int64(4 * effective)
	if limit < maxWalkEntries {
		limit = maxWalkEntries
	}
	if limit > maxWalkEntriesCeiling {
		limit = maxWalkEntriesCeiling
	}
	return limit
}

// walkBudget counts the entries that a walk consumed. charge fails the
// walk when the count passes the limit.
type walkBudget struct {
	limit int64
	used  int64
}

func (b *walkBudget) charge(n int64) error {
	b.used += n
	if b.used > b.limit {
		return fmt.Errorf("walk budget of %d entries exceeded", b.limit)
	}
	return nil
}

// walkDir recursively adds the EROFS directory at dirPath (a
// filesystem-relative path, "." for the root) to the tree. dirNID is
// the directory's inode; ancestors holds the inode numbers on the path
// from the root, so a dirent that leads back to an ancestor fails fast
// instead of recursing forever (a hostile artifact can contain such
// cycles — nothing else in the EROFS reader rejects them). budget
// bounds the total walked entries, so a hostile artifact cannot chain
// diamond-shaped DAGs into exponential work.
func walkDir(image []byte, sb *superblockInfo, fsys *erofs.FileSystem, dirPath string, dirNID uint64, tree *stage.Tree, resolve ObjectResolver, prefix string, ancestors map[uint64]bool, depth int, budget *walkBudget) error {
	if depth > maxWalkDepth {
		return fmt.Errorf("composefs: directory nesting deeper than %d levels at %q", maxWalkDepth, dirPath)
	}
	if ancestors[dirNID] {
		return fmt.Errorf("composefs: directory cycle at %q (inode %d is already an ancestor on this path)", dirPath, dirNID)
	}
	entries, err := fsys.ReadDir(dirPath)
	if err != nil {
		return fmt.Errorf("read dir %s: %w", dirPath, err)
	}
	if err := budget.charge(int64(len(entries)) + 1); err != nil {
		return fmt.Errorf("composefs: %w (directory %q)", err, dirPath)
	}
	ancestors[dirNID] = true
	defer delete(ancestors, dirNID)
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." {
			continue
		}
		p := joinPath(dirPath, name)
		sp := joinStagePath(prefix, p)
		st, err := fsys.Stat(p)
		if err != nil {
			return fmt.Errorf("stat %s: %w", p, err)
		}
		sys, ok := st.Sys().(*erofs.StatT)
		if !ok {
			return fmt.Errorf("stat %s: missing erofs StatT", p)
		}
		uid, gid := sys.UID, sys.GID

		xattrs, err := readInodeXattrs(image, sb, sys.Inode)
		if err != nil {
			return fmt.Errorf("xattrs %s: %w", sp, err)
		}
		mode := modeFromFileMode(st.Mode())

		switch {
		case st.IsDir():
			if err := tree.AddDirectory(sp, mode, int(sys.UID), int(sys.GID), withoutComposefsXattrs(xattrs)); err != nil {
				return fmt.Errorf("mkdir %s: %w", sp, err)
			}
			if err := walkDir(image, sb, fsys, p, sys.Inode, tree, resolve, prefix, ancestors, depth+1, budget); err != nil {
				return err
			}

		case st.Mode()&fs.ModeSymlink != 0:
			target, err := fsys.ReadFile(p)
			if err != nil {
				return fmt.Errorf("readlink %s: %w", p, err)
			}
			if err := tree.AddSymlink(sp, string(target), int(uid), int(gid), withoutComposefsXattrs(xattrs), ""); err != nil {
				return fmt.Errorf("symlink %s: %w", sp, err)
			}

		default:
			// Composefs regular files carry no data; content comes from
			// the backing store via the redirect xattr.
			redirect, ok := xattrs["trusted.overlay.redirect"]
			if !ok {
				return fmt.Errorf("regular file %s has no trusted.overlay.redirect xattr", sp)
			}
			content, err := resolve(string(redirect))
			if err != nil {
				return fmt.Errorf("backing store for %s: %w", p, err)
			}
			_ = uid
			_ = gid
			hash := objectHashFromRedirect(string(redirect))
			if err := tree.AddFile(sp, content, mode, int(sys.UID), int(sys.GID), withoutComposefsXattrs(xattrs), hash); err != nil {
				return fmt.Errorf("add file %s: %w", sp, err)
			}
		}
	}
	return nil
}

func joinPath(parent, name string) string {
	if parent == "." {
		return name
	}
	return parent + "/" + name
}

func joinStagePath(prefix, p string) string {
	if prefix == "/" {
		return "/" + p
	}
	return prefix + "/" + p
}

// objectHashFromRedirect derives the repository object hash from a
// redirect path of the form "/<shard>/<hash>.file".
func objectHashFromRedirect(redirect string) string {
	p := redirect
	if len(p) > 0 && p[0] == '/' {
		p = p[1:]
	}
	slash := -1
	for i := range p {
		if p[i] == '/' {
			slash = i
			break
		}
	}
	if slash <= 0 || slash >= len(p)-1 {
		return ""
	}
	shard, rest := p[:slash], p[slash+1:]
	dot := -1
	for i := len(rest) - 1; i >= 0; i-- {
		if rest[i] == '.' {
			dot = i
			break
		}
	}
	if dot < 0 {
		return ""
	}
	hash := shard + rest[:dot]
	if len(hash) != 64 {
		return ""
	}
	return hash
}

// Package stage implements an in-memory filesystem tree used to assemble
// the bootc image sysroot without touching the host filesystem.
//
// The tree is the single source of truth for the image layout. It starts
// life as the OSTree commit walk (see offline_materialize.go in package
// pipeline), then is extended with the repository objects, the deployment
// bookkeeping, the stateroot split, the kernel sync and the sysroot
// skeleton. Everything downstream (ESP assembly, ext4 writer, qcow2
// conversion) reads from the tree.
//
// The package is deliberately independent of OSTree: it knows paths,
// modes, ownership, xattrs and hardlink groups, nothing else.
//
// Paths are canonical absolute slash-separated strings ("/usr/lib"); the
// root is "/". Go strings hold arbitrary bytes, so filenames with any byte
// content survive intact. Map keys are never tied to the host filesystem,
// so case-insensitive filesystems (macOS APFS, Windows NTFS) cannot cause
// collisions: BONAIRE.EFI and bonaire.efi are distinct entries.
package stage

import (
	"fmt"
	"sort"
	"strings"
)

// Type classifies a tree node.
type Type uint8

const (
	TypeDirectory Type = iota
	TypeFile
	TypeSymlink
)

// Node is one entry in the staged filesystem tree.
type Node struct {
	Type Type
	// Mode carries permission bits plus setuid/setgid/sticky (mode & 0o7777).
	Mode uint32
	UID  int
	GID  int
	// Xattrs carries the extended attributes to apply to the node (Phase 3
	// wires them into the ext4 image). Keys are raw names without trailing
	// NUL; values are verbatim bytes.
	Xattrs map[string][]byte
	// Content is the file payload for TypeFile nodes. Nodes sharing the same
	// backing .file object reference the same slice.
	Content []byte
	// Target is the symlink destination for TypeSymlink nodes.
	Target string
	// ObjectHash is the .file object hash from the OSTree repository, or ""
	// for synthesized content.
	ObjectHash string
}

// Stats reports aggregate counts for the tree.
type Stats struct {
	Directories int
	Files       int
	Symlinks    int
	Xattrs      int
}

// Tree is a staged filesystem tree. The zero value is not usable; call New.
type Tree struct {
	nodes map[string]*Node
}

// New returns an empty tree containing only the root directory.
func New() *Tree {
	t := &Tree{nodes: map[string]*Node{}}
	t.nodes["/"] = &Node{Type: TypeDirectory, Mode: 0o755, UID: 0, GID: 0}
	return t
}

// normalize validates and canonicalizes an absolute slash-separated path.
// The root is "/"; there is no trailing slash. Any segment that is empty,
// ".", or ".." is rejected.
func Normalize(path string) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("path must be absolute: %q", path)
	}
	if path == "/" {
		return "/", nil
	}
	parts := strings.Split(path, "/")[1:]
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", fmt.Errorf("invalid path %q: bad segment %q", path, p)
		}
		// Linux NAME_MAX: every filesystem writer stores entry name
		// lengths in a single byte, so a longer component would wrap
		// that byte and silently corrupt directory entries on disk.
		if len(p) > 255 {
			return "", fmt.Errorf("invalid path %q: segment %q is %d bytes; name components are limited to 255 bytes (NAME_MAX)", path, p, len(p))
		}
		out = append(out, p)
	}
	return "/" + strings.Join(out, "/"), nil
}

func parentOf(path string) (string, bool) {
	if path == "/" {
		return "", false
	}
	idx := strings.LastIndex(path, "/")
	if idx <= 0 {
		return "/", true
	}
	return path[:idx], true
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

// ensureParents creates any missing parent directories of path with mode
// 0755 and root ownership. It returns the error from the first failure.
func (t *Tree) ensureParents(path string) error {
	chain := []string{}
	cur := path
	for {
		parent, ok := parentOf(cur)
		if !ok {
			break
		}
		if t.Has(parent) {
			break
		}
		chain = append(chain, parent)
		cur = parent
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if err := t.addDirectoryEntry(chain[i], 0o755, 0, 0, nil); err != nil {
			return err
		}
	}
	return nil
}

// addDirectoryEntry inserts the directory entry; callers must have ensured
// the parent exists.
func (t *Tree) addDirectoryEntry(path string, mode uint32, uid, gid int, xattrs map[string][]byte) error {
	if _, ok := t.nodes[path]; ok {
		return fmt.Errorf("path already exists: %s", path)
	}
	t.nodes[path] = &Node{Type: TypeDirectory, Mode: mode & 0o7777, UID: uid, GID: gid, Xattrs: cloneXattrs(xattrs)}
	return nil
}

// upsertEntry inserts or replaces the node at path. Used to apply docker
// image layers with last-writer-wins semantics.
func (t *Tree) upsertEntry(path string, n *Node) error {
	t.nodes[path] = n
	return nil
}

// AddDirectory creates a directory at path with the given ownership and
// mode (masked to 0o7777). Missing parents are created with mode 0755 and
// root ownership; an existing directory is an error.
func (t *Tree) AddDirectory(path string, mode uint32, uid, gid int, xattrs map[string][]byte) error {
	p, err := Normalize(path)
	if err != nil {
		return err
	}
	if p == "/" {
		// The root already exists; re-applying attributes to it is an error
		// (the caller built the tree from New or Merge).
		return fmt.Errorf("path already exists: /")
	}
	if _, ok := t.nodes[p]; ok {
		return fmt.Errorf("path already exists: %s", p)
	}
	if err := t.ensureParents(p); err != nil {
		return err
	}
	parent, ok := parentOf(p)
	if ok {
		if n, ok := t.nodes[parent]; ok && n.Type != TypeDirectory {
			return fmt.Errorf("parent of %s is not a directory", p)
		}
	}
	t.nodes[p] = &Node{Type: TypeDirectory, Mode: mode & 0o7777, UID: uid, GID: gid, Xattrs: cloneXattrs(xattrs)}
	return nil
}

// AddFile creates a regular file at path. ObjectHash identifies the backing
// .file object in the OSTree repository ("" for synthesized content); two
// files with the same ObjectHash share the content slice.
func (t *Tree) AddFile(path string, content []byte, mode uint32, uid, gid int, xattrs map[string][]byte, objectHash string) error {
	p, err := Normalize(path)
	if err != nil {
		return err
	}
	if p == "/" {
		return fmt.Errorf("cannot create a file at the root")
	}
	if _, ok := t.nodes[p]; ok {
		return fmt.Errorf("path already exists: %s", p)
	}
	if err := t.ensureParents(p); err != nil {
		return err
	}
	parent, _ := parentOf(p)
	if n, ok := t.nodes[parent]; ok && n.Type != TypeDirectory {
		return fmt.Errorf("parent of %s is not a directory", p)
	}
	t.nodes[p] = &Node{Type: TypeFile, Mode: mode & 0o7777, UID: uid, GID: gid, Xattrs: cloneXattrs(xattrs), Content: content, ObjectHash: objectHash}
	return nil
}

// AddSymlink creates a symbolic link at path.
func (t *Tree) AddSymlink(path string, target string, uid, gid int, xattrs map[string][]byte, objectHash string) error {
	p, err := Normalize(path)
	if err != nil {
		return err
	}
	if p == "/" {
		return fmt.Errorf("cannot create a symlink at the root")
	}
	if _, ok := t.nodes[p]; ok {
		return fmt.Errorf("path already exists: %s", p)
	}
	if err := t.ensureParents(p); err != nil {
		return err
	}
	parent, _ := parentOf(p)
	if n, ok := t.nodes[parent]; ok && n.Type != TypeDirectory {
		return fmt.Errorf("parent of %s is not a directory", p)
	}
	t.nodes[p] = &Node{Type: TypeSymlink, Mode: 0o777, UID: uid, GID: gid, Xattrs: cloneXattrs(xattrs), Target: target, ObjectHash: objectHash}
	return nil
}

// UpsertDirectory creates a directory at path, or replaces the metadata of
// an existing directory (docker layer semantics: last writer wins). Missing
// parents are created with mode 0755 and root ownership. It is an error to
// replace a non-directory node.
func (t *Tree) UpsertDirectory(path string, mode uint32, uid, gid int, xattrs map[string][]byte) error {
	p, err := Normalize(path)
	if err != nil {
		return err
	}
	if p == "/" {
		return fmt.Errorf("path already exists: /")
	}
	if existing, ok := t.nodes[p]; ok {
		if existing.Type != TypeDirectory {
			return fmt.Errorf("path exists and is not a directory: %s", p)
		}
		existing.Mode = mode & 0o7777
		existing.UID, existing.GID = uid, gid
		existing.Xattrs = cloneXattrs(xattrs)
		return nil
	}
	if err := t.ensureParents(p); err != nil {
		return err
	}
	parent, _ := parentOf(p)
	if n, ok := t.nodes[parent]; ok && n.Type != TypeDirectory {
		return fmt.Errorf("parent of %s is not a directory", p)
	}
	t.nodes[p] = &Node{Type: TypeDirectory, Mode: mode & 0o7777, UID: uid, GID: gid, Xattrs: cloneXattrs(xattrs)}
	return nil
}

// UpsertFile creates a regular file at path, or replaces an existing file
// (docker layer semantics). Replacing a non-file node is an error.
func (t *Tree) UpsertFile(path string, content []byte, mode uint32, uid, gid int, xattrs map[string][]byte, objectHash string) error {
	p, err := Normalize(path)
	if err != nil {
		return err
	}
	if p == "/" {
		return fmt.Errorf("path already exists: /")
	}
	if existing, ok := t.nodes[p]; ok {
		if existing.Type != TypeFile {
			return fmt.Errorf("path exists and is not a file: %s", p)
		}
		existing.Content = content
		existing.Mode = mode & 0o7777
		existing.UID, existing.GID = uid, gid
		existing.Xattrs = cloneXattrs(xattrs)
		existing.ObjectHash = objectHash
		return nil
	}
	if err := t.ensureParents(p); err != nil {
		return err
	}
	parent, _ := parentOf(p)
	if n, ok := t.nodes[parent]; ok && n.Type != TypeDirectory {
		return fmt.Errorf("parent of %s is not a directory", p)
	}
	t.nodes[p] = &Node{Type: TypeFile, Mode: mode & 0o7777, UID: uid, GID: gid, Xattrs: cloneXattrs(xattrs), Content: content, ObjectHash: objectHash}
	return nil
}

// UpsertSymlink creates a symbolic link at path, or replaces an existing
// symlink (docker layer semantics). Replacing a non-symlink node is an
// error.
func (t *Tree) UpsertSymlink(path string, target string, uid, gid int, xattrs map[string][]byte, objectHash string) error {
	p, err := Normalize(path)
	if err != nil {
		return err
	}
	if p == "/" {
		return fmt.Errorf("path already exists: /")
	}
	if existing, ok := t.nodes[p]; ok {
		if existing.Type != TypeSymlink {
			return fmt.Errorf("path exists and is not a symlink: %s", p)
		}
		existing.Target = target
		existing.UID, existing.GID = uid, gid
		existing.Xattrs = cloneXattrs(xattrs)
		existing.ObjectHash = objectHash
		return nil
	}
	if err := t.ensureParents(p); err != nil {
		return err
	}
	parent, _ := parentOf(p)
	if n, ok := t.nodes[parent]; ok && n.Type != TypeDirectory {
		return fmt.Errorf("parent of %s is not a directory", p)
	}
	t.nodes[p] = &Node{Type: TypeSymlink, Mode: 0o777, UID: uid, GID: gid, Xattrs: cloneXattrs(xattrs), Target: target, ObjectHash: objectHash}
	return nil
}

// Delete removes the directory at path. It is an error to delete a
// non-directory node or a directory that still has children.
func (t *Tree) Delete(path string) error {
	p, err := Normalize(path)
	if err != nil {
		return err
	}
	n, ok := t.nodes[p]
	if !ok {
		return fmt.Errorf("path not found: %s", p)
	}
	if n.Type != TypeDirectory {
		return fmt.Errorf("not a directory: %s", p)
	}
	prefix := p + "/"
	for child := range t.nodes {
		if strings.HasPrefix(child, prefix) {
			return fmt.Errorf("directory %s is not empty", p)
		}
	}
	delete(t.nodes, p)
	return nil
}

// Remove deletes the node at path together with everything below it,
// whatever its type. A missing path is not an error: docker whiteouts
// may name paths that no lower layer provided. The root cannot be
// removed. It reports whether a node was removed.
func (t *Tree) Remove(path string) bool {
	p, err := Normalize(path)
	if err != nil || p == "/" {
		return false
	}
	if _, ok := t.nodes[p]; !ok {
		return false
	}
	prefix := p + "/"
	for child := range t.nodes {
		if strings.HasPrefix(child, prefix) {
			delete(t.nodes, child)
		}
	}
	delete(t.nodes, p)
	return true
}

// RemoveChildren deletes every entry below the directory at path in one
// pass and returns how many were removed. The directory itself stays.
// A missing path is not an error (0 removed); it mirrors the docker
// opaque-directory marker, which may precede the directory entry.
func (t *Tree) RemoveChildren(path string) int {
	p, err := Normalize(path)
	if err != nil || p == "/" {
		return 0
	}
	if _, ok := t.nodes[p]; !ok {
		return 0
	}
	prefix := p + "/"
	n := 0
	for child := range t.nodes {
		if strings.HasPrefix(child, prefix) {
			delete(t.nodes, child)
			n++
		}
	}
	return n
}

// Node looks up the node at path.
func (t *Tree) Node(path string) (*Node, bool) {
	p, err := Normalize(path)
	if err != nil {
		return nil, false
	}
	n, ok := t.nodes[p]
	return n, ok
}

// Has reports whether path exists in the tree.
func (t *Tree) Has(path string) bool {
	p, err := Normalize(path)
	if err != nil {
		return false
	}
	_, ok := t.nodes[p]
	return ok
}

// Paths returns all paths in the tree, sorted bytewise.
func (t *Tree) Paths() []string {
	paths := make([]string, 0, len(t.nodes))
	for p := range t.nodes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

// Len returns the number of nodes in the tree.
func (t *Tree) Len() int { return len(t.nodes) }

// Stats reports aggregate counts for the tree.
func (t *Tree) Stats() Stats {
	var s Stats
	for _, n := range t.nodes {
		s.Xattrs += len(n.Xattrs)
		switch n.Type {
		case TypeDirectory:
			s.Directories++
		case TypeFile:
			s.Files++
		case TypeSymlink:
			s.Symlinks++
		}
	}
	return s
}

// SetRootAttributes replaces the root directory's mode, ownership and
// xattrs. It exists for tree materializers that apply the commit's root
// dirmeta onto the fresh root; the root entry is otherwise immutable.
func (t *Tree) SetRootAttributes(mode uint32, uid, gid int, xattrs map[string][]byte) {
	n, ok := t.nodes["/"]
	if !ok || n.Type != TypeDirectory {
		return
	}
	n.Mode = mode & 0o7777
	n.UID, n.GID = uid, gid
	n.Xattrs = cloneXattrs(xattrs)
}

// xattrsKey canonicalizes the xattrs of a node for equivalence comparison.
func xattrsKey(xa map[string][]byte) string {
	if len(xa) == 0 {
		return ""
	}
	names := make([]string, 0, len(xa))
	for k := range xa {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, k := range names {
		b.WriteString(k)
		b.WriteByte(0)
		b.Write(xa[k])
		b.WriteByte(0xff)
	}
	return b.String()
}

// HardlinkGroups returns groups of file paths that reference the same
// backing .file object AND have identical mode/ownership/xattrs (the tuple
// stored in one shared inode). Groups are sorted by their first path;
// paths inside a group are sorted bytewise.
func (t *Tree) HardlinkGroups() [][]string {
	byKey := map[string][]string{}
	for p, n := range t.nodes {
		if n.Type != TypeFile || n.ObjectHash == "" {
			continue
		}
		key := fmt.Sprintf("%s|%d|%d|%d|%s", n.ObjectHash, n.Mode, n.UID, n.GID, xattrsKey(n.Xattrs))
		byKey[key] = append(byKey[key], p)
	}
	var groups [][]string
	for _, paths := range byKey {
		if len(paths) < 2 {
			continue
		}
		sort.Strings(paths)
		groups = append(groups, paths)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i][0] < groups[j][0] })
	return groups
}

// Validate checks tree invariants: the root exists and is a directory, and
// every node's parent exists and is a directory.
func (t *Tree) Validate() error {
	for p, n := range t.nodes {
		parent, ok := parentOf(p)
		if !ok {
			if n.Type != TypeDirectory {
				return fmt.Errorf("root is not a directory")
			}
			continue
		}
		pn, ok := t.nodes[parent]
		if !ok {
			return fmt.Errorf("%s: missing parent %s", p, parent)
		}
		if pn.Type != TypeDirectory {
			return fmt.Errorf("%s: parent %s is not a directory", p, parent)
		}
	}
	return nil
}

// CloneSubtree re-creates every node under srcPrefix at dstPrefix with its
// current content and metadata (content slices are shared, not copied).
// Missing destination parents are created with mode 0755 and root
// ownership. If the destination root already exists as a directory, its
// entry is kept (children are merged into it, matching the behavior of
// copying onto an existing tree); any other conflict is an error.
func (t *Tree) CloneSubtree(srcPrefix, dstPrefix string) error {
	srcPrefix, err := Normalize(srcPrefix)
	if err != nil {
		return err
	}
	dstPrefix, err = Normalize(dstPrefix)
	if err != nil {
		return err
	}
	src, ok := t.nodes[srcPrefix]
	if !ok {
		return fmt.Errorf("source subtree not found: %s", srcPrefix)
	}
	if src.Type != TypeDirectory {
		return fmt.Errorf("source subtree %s is not a directory", srcPrefix)
	}
	paths := t.Paths()
	for _, p := range paths {
		if p != srcPrefix && !strings.HasPrefix(p, srcPrefix+"/") {
			continue
		}
		rel := strings.TrimPrefix(p, srcPrefix)
		dst := dstPrefix + rel
		node := t.nodes[p]
		if existing, ok := t.nodes[dst]; ok {
			if node.Type == TypeDirectory && existing.Type == TypeDirectory {
				continue // merge into existing directory; keep its metadata
			}
			if existing.Type != TypeDirectory || node.Type != TypeDirectory {
				// Files and symlinks overwrite by replacement (copyTree parity).
				t.nodes[dst] = &Node{
					Type:       node.Type,
					Mode:       node.Mode,
					UID:        node.UID,
					GID:        node.GID,
					Xattrs:     cloneXattrs(node.Xattrs),
					Content:    node.Content,
					Target:     node.Target,
					ObjectHash: node.ObjectHash,
				}
				continue
			}
			continue
		}
		dstNorm, err := Normalize(dst)
		if err != nil {
			return err
		}
		dst = dstNorm
		if err := t.ensureParents(dst); err != nil {
			return err
		}
		t.nodes[dst] = &Node{
			Type:       node.Type,
			Mode:       node.Mode,
			UID:        node.UID,
			GID:        node.GID,
			Xattrs:     cloneXattrs(node.Xattrs),
			Content:    node.Content,
			Target:     node.Target,
			ObjectHash: node.ObjectHash,
		}
	}
	return nil
}

// MoveSubtree re-keys every node under srcPrefix to the matching path under
// dstPrefix. The source root itself is not moved: it is re-created at
// dstPrefix from the source's attributes, and its contents are re-keyed.
// Missing destination parents are created with mode 0755 and root
// ownership. It is an error for a destination path to already exist.
func (t *Tree) MoveSubtree(srcPrefix, dstPrefix string) error {
	srcPrefix, err := Normalize(srcPrefix)
	if err != nil {
		return err
	}
	dstPrefix, err = Normalize(dstPrefix)
	if err != nil {
		return err
	}
	src, ok := t.nodes[srcPrefix]
	if !ok {
		return fmt.Errorf("source subtree not found: %s", srcPrefix)
	}
	paths := t.Paths()
	deletes := []string{}
	for _, p := range paths {
		if p == srcPrefix || !strings.HasPrefix(p, srcPrefix+"/") {
			continue
		}
		deletes = append(deletes, p)
	}
	// Create (or reuse) the destination root.
	if _, ok := t.nodes[dstPrefix]; !ok {
		if err := t.ensureParents(dstPrefix); err != nil {
			return err
		}
		t.nodes[dstPrefix] = &Node{
			Type: TypeDirectory, Mode: src.Mode, UID: src.UID, GID: src.GID, Xattrs: cloneXattrs(src.Xattrs),
		}
	}
	for _, p := range deletes {
		rel := strings.TrimPrefix(p, srcPrefix)
		dst := dstPrefix + rel
		dstNorm, err := Normalize(dst)
		if err != nil {
			return err
		}
		if _, ok := t.nodes[dstNorm]; ok {
			return fmt.Errorf("destination path already exists: %s", dstNorm)
		}
		node := t.nodes[p]
		t.nodes[dstNorm] = node
		delete(t.nodes, p)
	}
	return nil
}

// Merge inserts every node of other into the receiver. Directory entries
// present in both are kept from the receiver (the child nodes are still
// merged in); any other collision is an error. other's root is skipped.
func (t *Tree) Merge(other *Tree) error {
	for _, p := range other.Paths() {
		if p == "/" {
			continue
		}
		on := other.nodes[p]
		if existing, ok := t.nodes[p]; ok {
			if existing.Type == TypeDirectory && on.Type == TypeDirectory {
				continue
			}
			return fmt.Errorf("path already exists: %s", p)
		}
		if err := t.ensureParents(p); err != nil {
			return err
		}
		t.nodes[p] = &Node{
			Type:       on.Type,
			Mode:       on.Mode,
			UID:        on.UID,
			GID:        on.GID,
			Xattrs:     cloneXattrs(on.Xattrs),
			Content:    on.Content,
			Target:     on.Target,
			ObjectHash: on.ObjectHash,
		}
	}
	return nil
}

// StripObjectHash clears the backing object hash of every node under
// prefix, so the writer gives each file its own inode instead of
// sharing the repository object's content slice. The deployment /etc
// needs this: the booted system writes to /etc, and a hardlink would
// carry the write into the repository object.
func (t *Tree) StripObjectHash(prefix string) error {
	prefix, err := Normalize(prefix)
	if err != nil {
		return err
	}
	for _, p := range t.Paths() {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			if n, ok := t.nodes[p]; ok {
				n.ObjectHash = ""
			}
		}
	}
	return nil
}

package composefs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/bootc-qcow2-builder/internal/stage"
)

// EmitImage builds an EROFS image of the deployment subtree rooted at
// prefix in tree and returns the image bytes. The result is a
// composefs/.ostree.cfs-compatible image:
//
//   - regular files are EROFS_INODE_CHUNK_BASED with a 4-byte chunk
//     array whose every entry is EROFS_NULL_ADDR (0xffffffff): the file
//     carries no data, its content lives in the OSTree repository and
//     is referenced by "trusted.overlay.redirect" (path of the repo
//     object, relative to the repository's objects directory) plus an
//     empty "trusted.overlay.metacopy".
//   - directories are FLAT_INLINE when their dirent block fits in one
//     block alongside the inode, otherwise FLAT_PLAIN with a separate
//     dirent block (multi-block allowed). Entries are bytewise sorted;
//     "." and ".." are present.
//   - symlinks are FLAT_INLINE.
//   - the image carries the overlayfs whiteouts — 256 char devices
//     (rdev 0/0, mode 020644, selinux root_t) named "00".."ff" at its
//     root — so the repository's objects directory can serve as the
//     overlayfs backing lower layer without its shard directories
//     leaking into the root filesystem, and "trusted.overlay.opaque"
//     on the root directory.
//   - extended attributes are inline (ibody) only; the shared xattr
//     area is unused (xattr_blkaddr = 0). No xattr name filter bitmap
//     is emitted and the XATTR_FILTER feature is not set.
//   - uid/gid are 16-bit (compact inodes); values above 65535 are
//     rejected. All mtimes are the epoch (all-zero), matching the
//     repository's reproducible-build convention.
//
// The emitted image is verified with Validate before returning; an
// invalid image is an error, never a silently broken artifact.
func EmitImage(tree *stage.Tree, prefix string) ([]byte, error) {
	if prefix == "" {
		prefix = "/"
	}
	if err := validatePrefix(prefix); err != nil {
		return nil, err
	}
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		prefix = "/"
	}
	if _, ok := tree.Node(joinPrefix(prefix, "/.ostree.cfs")); ok {
		return nil, fmt.Errorf("deployment already contains %s/.ostree.cfs (refusing to nest the composefs image)", prefix)
	}
	root, ok := tree.Node(prefix)
	if !ok {
		return nil, fmt.Errorf("deployment root %q not found", prefix)
	}
	if root.Type != stage.TypeDirectory {
		return nil, fmt.Errorf("deployment root %q is not a directory", prefix)
	}

	nodes, err := collectEmitNodes(tree, prefix)
	if err != nil {
		return nil, err
	}
	nodes, err = appendWhiteouts(nodes)
	if err != nil {
		return nil, err
	}
	if err := checkXattrSchemes(nodes); err != nil {
		return nil, err
	}

	l, err := layoutNodes(nodes)
	if err != nil {
		return nil, err
	}
	img := renderImage(l)
	if err := Validate(img); err != nil {
		return nil, fmt.Errorf("emitted image failed self-check: %w", err)
	}
	return img, nil
}

func joinPrefix(prefix, rel string) string {
	if prefix == "/" {
		return rel
	}
	return prefix + rel
}

// emitNode is one node to write, with emission parameters resolved.
type emitNode struct {
	rel        string // path inside the image ("/" for the root)
	typ        emitNodeType
	mode       uint16 // perm + special bits; file type bits come from typ
	uid, gid   int
	xattrs     map[string][]byte // input xattrs (synthesized ones added later)
	link       string            // symlink target
	content    []byte            // regular file content (hashing only)
	objectHash string            // repo object hash (regular files only)

	// resolved by layoutNodes
	nid        uint64
	pos        int64
	layout     uint8
	size       uint64
	ichunks    uint64
	inlineData []byte
	dirBlocks  [][]byte
	dirBase    uint64
	ibody      []byte
	icount     uint16
	nlink      uint16
	children   []*emitNode
}

type emitNodeType uint8

const (
	nodeDir emitNodeType = iota
	nodeFile
	nodeSymlink
	nodeWhiteout
)

func ftOfNode(n *emitNode) uint8 {
	switch n.typ {
	case nodeDir:
		return ftDir
	case nodeFile:
		return ftRegular
	case nodeSymlink:
		return ftSymlink
	case nodeWhiteout:
		return ftCharDevice
	}
	return 0
}

func fileTypeBits(t emitNodeType) uint16 {
	switch t {
	case nodeDir:
		return 0x4000
	case nodeFile:
		return 0x8000
	case nodeSymlink:
		return 0xa000
	case nodeWhiteout:
		return 0x2000
	}
	return 0
}

func permBits(m uint32) uint16 { return uint16(m & 0o7777) }

func xattrIndexFor(name string) (uint8, string, error) {
	switch {
	case strings.HasPrefix(name, "user."):
		return 1, name[len("user."):], nil
	case name == "system.posix_acl_access":
		return 2, "", nil
	case name == "system.posix_acl_default":
		return 3, "", nil
	case strings.HasPrefix(name, "trusted."):
		return 4, name[len("trusted."):], nil
	case strings.HasPrefix(name, "security."):
		return 6, name[len("security."):], nil
	case strings.HasPrefix(name, "system."):
		return 7, name[len("system."):], nil
	}
	return 0, "", fmt.Errorf("unsupported xattr scheme for name %q", name)
}

type xattrRec struct {
	index uint8
	name  string
	value []byte
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ibodyEntries renders a sorted inline xattr ibody: a 12-byte header
// with h_name_filter = 0 (no XATTR_FILTER feature) and h_shared_count =
// 0 (inline only), followed by 4-aligned entries.
func ibodyEntries(entries []xattrRec) ([]byte, uint16, error) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].index == entries[j].index {
			return entries[i].name < entries[j].name
		}
		return entries[i].index < entries[j].index
	})
	align4 := func(n int) int { return (n + 3) &^ 3 }
	total := 12
	for _, e := range entries {
		total += align4(4 + len(e.name) + len(e.value))
	}
	if total > erofsBlockSize-erofsCompactSize {
		return nil, 0, fmt.Errorf("inline xattr ibody too large (%d bytes)", total)
	}
	buf := make([]byte, 12)
	words := 0
	for _, e := range entries {
		rec := make([]byte, align4(4+len(e.name)+len(e.value)))
		rec[0] = byte(len(e.name))
		rec[1] = e.index
		binary.LittleEndian.PutUint16(rec[2:4], uint16(len(e.value)))
		copy(rec[4:], e.name)
		copy(rec[4+len(e.name):], e.value)
		buf = append(buf, rec...)
		words += len(rec) / 4
	}
	return buf, uint16(1 + words), nil
}

func collectEmitNodes(tree *stage.Tree, prefix string) ([]*emitNode, error) {
	prefixSlash := prefix
	if prefixSlash != "/" {
		prefixSlash += "/"
	}
	var nodes []*emitNode
	for _, full := range tree.Paths() {
		var rel string
		switch {
		case full == prefix:
			rel = "/"
		case strings.HasPrefix(full, prefixSlash):
			rel = "/" + strings.TrimPrefix(full, prefixSlash)
		default:
			continue
		}
		n, ok := tree.Node(full)
		if !ok {
			continue
		}
		en := &emitNode{rel: rel, mode: permBits(n.Mode), uid: n.UID, gid: n.GID}
		if en.uid > 0xffff || en.gid > 0xffff {
			return nil, fmt.Errorf("node %s: uid/gid %d/%d exceeds 65535 (compact inodes)", full, n.UID, n.GID)
		}
		switch n.Type {
		case stage.TypeDirectory:
			en.typ = nodeDir
		case stage.TypeFile:
			en.typ = nodeFile
			en.content = n.Content
			en.objectHash = n.ObjectHash
			en.size = uint64(len(n.Content))
		case stage.TypeSymlink:
			en.typ = nodeSymlink
			en.link = n.Target
			en.size = uint64(len(n.Target))
		default:
			return nil, fmt.Errorf("node %s: unsupported type %v (only regular files, directories and symlinks)", full, n.Type)
		}
		for name := range n.Xattrs {
			if strings.HasPrefix(name, "trusted.overlay.") {
				return nil, fmt.Errorf("node %s carries composefs xattr %q; refusing to emit", full, name)
			}
		}
		en.xattrs = cloneXattrs(n.Xattrs)
		nodes = append(nodes, en)
	}
	return nodes, nil
}

func appendWhiteouts(nodes []*emitNode) ([]*emitNode, error) {
	for _, n := range nodes {
		if n.rel == "/" || n.rel == "" {
			continue
		}
		head, rest, _ := strings.Cut(strings.TrimPrefix(n.rel, "/"), "/")
		if rest == "" && isHex2(head) {
			return nil, fmt.Errorf("deployment contains %q, which collides with the composefs whiteout set", n.rel)
		}
	}
	for i := 0; i < 256; i++ {
		nodes = append(nodes, &emitNode{
			rel:    fmt.Sprintf("/%02x", i),
			typ:    nodeWhiteout,
			mode:   0o644,
			uid:    0,
			gid:    0,
			xattrs: map[string][]byte{"security.selinux": []byte("system_u:object_r:root_t:s0\x00")},
		})
	}
	return nodes, nil
}

func checkXattrSchemes(nodes []*emitNode) error {
	for _, n := range nodes {
		for name := range n.xattrs {
			if _, _, err := xattrIndexFor(name); err != nil {
				return fmt.Errorf("node %s: %w", n.rel, err)
			}
		}
	}
	return nil
}

// synthesizeXattrs computes the full entry list for a node: synthesized
// composefs xattrs plus its own attributes.
func synthesizeXattrs(n *emitNode) ([]xattrRec, error) {
	var entries []xattrRec
	switch n.typ {
	case nodeFile:
		hash := n.objectHash
		if hash == "" {
			sum := sha256.Sum256(n.content)
			hash = hex.EncodeToString(sum[:])
		}
		if !isHex64(hash) {
			return nil, fmt.Errorf("node %s: malformed object hash %q", n.rel, n.objectHash)
		}
		redirect := "/" + hash[:2] + "/" + hash[2:] + ".file"
		entries = append(entries,
			xattrRec{4, "overlay.metacopy", []byte{}},
			xattrRec{4, "overlay.redirect", []byte(redirect)})
	case nodeDir:
		if n.rel == "/" {
			entries = append(entries, xattrRec{4, "overlay.opaque", []byte("y")})
		}
	}
	for name, value := range n.xattrs {
		idx, short, err := xattrIndexFor(name)
		if err != nil {
			return nil, fmt.Errorf("node %s: %w", n.rel, err)
		}
		entries = append(entries, xattrRec{idx, short, value})
	}
	return entries, nil
}

// layout is the fully resolved emission plan.
type layout struct {
	order       []*emitNode
	dirBase     uint64
	totalBlocks uint64
}

func parentRelOf(rel string) string {
	if rel == "/" {
		return ""
	}
	i := strings.LastIndexByte(rel, '/')
	if i <= 0 {
		return "/"
	}
	return rel[:i]
}

func baseNameOf(rel string) string {
	i := strings.LastIndexByte(rel, '/')
	return rel[i+1:]
}

// layoutNodes resolves emission parameters for every node: xattr ibodies,
// layouts, directory blocks, nids and block placement. Deterministic.
func layoutNodes(nodes []*emitNode) (*layout, error) {
	byRel := map[string]*emitNode{}
	for _, n := range nodes {
		byRel[n.rel] = n
	}
	root, ok := byRel["/"]
	if !ok {
		return nil, fmt.Errorf("deployment root %q not found", "/")
	}
	for _, n := range nodes {
		if n.rel == "/" {
			continue // the root has no parent
		}
		pr := parentRelOf(n.rel)
		if pr == "" {
			continue
		}
		p, ok := byRel[pr]
		if !ok {
			return nil, fmt.Errorf("node %s: parent %s not found", n.rel, pr)
		}
		if p.typ != nodeDir {
			return nil, fmt.Errorf("node %s: parent %s is not a directory", n.rel, pr)
		}
		p.children = append(p.children, n)
	}
	for _, n := range nodes {
		sort.Slice(n.children, func(i, j int) bool { return baseNameOf(n.children[i].rel) < baseNameOf(n.children[j].rel) })
	}
	var order []*emitNode
	queue := []*emitNode{root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		order = append(order, n)
		queue = append(queue, n.children...)
	}
	for _, n := range order {
		entries, err := synthesizeXattrs(n)
		if err != nil {
			return nil, err
		}
		ibody, icount, err := ibodyEntries(entries)
		if err != nil {
			return nil, fmt.Errorf("node %s: %w", n.rel, err)
		}
		n.ibody, n.icount = ibody, icount

		subdirs := 0
		for _, c := range n.children {
			if c.typ == nodeDir {
				subdirs++
			}
		}
		switch n.typ {
		case nodeDir:
			n.nlink = uint16(2 + subdirs)
		case nodeFile:
			if n.size > 0xffffffff {
				return nil, fmt.Errorf("node %s: size %d exceeds 32-bit inode size", n.rel, n.size)
			}
			if n.size == 0 {
				n.layout = 2 // FLAT_INLINE, no payload
			} else {
				n.layout = 4 // CHUNK_BASED
				n.ichunks = (n.size + erofsBlockSize - 1) / erofsBlockSize
			}
			n.nlink = 1
		case nodeSymlink:
			n.layout = 2
			if uint64(len(n.link)) > uint64(erofsBlockSize-erofsCompactSize-len(n.ibody)) {
				return nil, fmt.Errorf("node %s: symlink too long for inline storage (%d bytes)", n.rel, len(n.link))
			}
			n.inlineData = []byte(n.link)
			n.nlink = 1
		case nodeWhiteout:
			n.layout = 0
			n.size = 0
			n.nlink = 1
		}

		if n.typ == nodeDir {
			entries := make([]dirent, 0, len(n.children)+2)
			entries = append(entries,
				dirent{nid: 0, ftype: ftDir, name: "."},
				dirent{nid: 0, ftype: ftDir, name: ".."})
			for _, c := range n.children {
				entries = append(entries, dirent{nid: 0, ftype: ftOfNode(c), name: baseNameOf(c.rel)})
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
			blocks := planDirentBlocks(entries)
			total := uint64(0)
			for _, b := range blocks {
				total += uint64(len(b))
			}
			if uint64(erofsCompactSize)+uint64(len(n.ibody))+total <= erofsBlockSize {
				n.layout = 2
				n.size = total
				n.inlineData = joinBlocks(blocks)
			} else {
				n.layout = 0
				n.size = total
				n.dirBlocks = blocks
			}
		}
	}
	// assign nids and positions (BFS keeps inodes parent-first)
	pos := int64(36 * erofsCompactSize)
	for _, n := range order {
		inlinePayload := uint64(0)
		if n.layout == 2 {
			inlinePayload = uint64(len(n.inlineData))
		}
		chunkLen := uint64(0)
		if n.ichunks > 0 {
			chunkLen = n.ichunks * 4
		}
		core := uint64(erofsCompactSize) + uint64(len(n.ibody)) + inlinePayload
		if pos%erofsBlockSize != 0 && pos%erofsBlockSize+int64(core) > erofsBlockSize {
			pad := erofsBlockSize - pos%erofsBlockSize
			pos += pad
		}
		n.nid = uint64(pos) / erofsCompactSize
		n.pos = pos
		pos += int64(align32(uint64(erofsCompactSize) + uint64(len(n.ibody)) + inlinePayload + chunkLen))
	}
	// patch directory entries with final nids and re-plan blocks
	for _, n := range order {
		if n.typ != nodeDir {
			continue
		}
		// The root's ".." is the root itself; every other directory
		// points at its parent's real nid. Never use a positional
		// constant here: the root's nid is 36 only while its
		// inode+ibody fits the rest of block 0 — a large root ibody
		// block-pads the root to a later nid.
		parent := n.nid
		if pr := parentRelOf(n.rel); pr != "" {
			p, ok := byRel[pr]
			if !ok {
				return nil, fmt.Errorf("node %s: parent %s not found", n.rel, pr)
			}
			parent = p.nid
		}
		entries := make([]dirent, 0, len(n.children)+2)
		entries = append(entries,
			dirent{nid: n.nid, ftype: ftDir, name: "."},
			dirent{nid: parent, ftype: ftDir, name: ".."})
		for _, c := range n.children {
			entries = append(entries, dirent{nid: c.nid, ftype: ftOfNode(c), name: baseNameOf(c.rel)})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
		if n.layout == 2 {
			n.inlineData = joinBlocks(planDirentBlocks(entries))
			continue
		}
		n.dirBlocks = planDirentBlocks(entries)
	}
	dirBase := uint64((pos + erofsBlockSize - 1) / erofsBlockSize)
	cursor := dirBase
	for _, n := range order {
		if n.typ == nodeDir && n.layout == 0 {
			n.dirBase = cursor
			cursor += uint64(len(n.dirBlocks))
		}
	}
	return &layout{order: order, dirBase: dirBase, totalBlocks: cursor}, nil
}

func align32(n uint64) uint64 { return (n + 31) &^ 31 }

func planDirentBlocks(entries []dirent) [][]byte {
	var blocks [][]byte
	i := 0
	for i < len(entries) {
		k, namesLen := 0, 0
		for j := i; j < len(entries); j++ {
			nl := len(entries[j].name)
			if erofsDirentSize*(k+1)+namesLen+nl > erofsBlockSize {
				break
			}
			k++
			namesLen += nl
		}
		// k >= 1 always (a single entry never exceeds a block)
		block := make([]byte, erofsDirentSize*k+namesLen)
		nameoff := uint16(erofsDirentSize * k)
		namesAt := erofsDirentSize * k
		for j := 0; j < k; j++ {
			e := entries[i+j]
			binary.LittleEndian.PutUint64(block[j*erofsDirentSize:], e.nid)
			binary.LittleEndian.PutUint16(block[j*erofsDirentSize+8:], nameoff)
			block[j*erofsDirentSize+10] = e.ftype
			copy(block[namesAt:], e.name)
			namesAt += len(e.name)
			nameoff += uint16(len(e.name))
		}
		blocks = append(blocks, block)
		i += k
	}
	// Non-final blocks are padded to a full block.
	for j := 0; j+1 < len(blocks); j++ {
		padded := make([]byte, erofsBlockSize)
		copy(padded, blocks[j])
		blocks[j] = padded
	}
	return blocks
}

func joinBlocks(blocks [][]byte) []byte {
	var out []byte
	for _, b := range blocks {
		out = append(out, b...)
	}
	return out
}

func renderImage(l *layout) []byte {
	img := make([]byte, l.totalBlocks*erofsBlockSize)
	put := func(off uint64, b []byte) { copy(img[off:], b) }
	// composefs header (offset 0..31): required by libcomposefs, which
	// refuses to mount an image without it. Lives in the 1024 bytes of
	// boot-sector space that EROFS reserves before the superblock.
	hasACL := false
	for _, n := range l.order {
		if _, ok := n.xattrs["system.posix_acl_access"]; ok {
			hasACL = true
		}
		if _, ok := n.xattrs["system.posix_acl_default"]; ok {
			hasACL = true
		}
	}
	hdr := img[:32]
	binary.LittleEndian.PutUint32(hdr[0x00:], 0xd078629a) // LCFS_EROFS_MAGIC
	binary.LittleEndian.PutUint32(hdr[0x04:], 1)          // LCFS_EROFS_VERSION
	var flags uint32
	if hasACL {
		flags |= 1 << 0 // LCFS_EROFS_FLAGS_HAS_ACL
	}
	binary.LittleEndian.PutUint32(hdr[0x08:], flags)
	binary.LittleEndian.PutUint32(hdr[0x0c:], 1) // composefs_version = 1 (whiteouts present)
	// unused[4] = 0

	// superblock
	var rootNID uint64
	for _, n := range l.order {
		if n.rel == "/" {
			rootNID = n.nid
		}
	}
	sb := img[superOffset:]
	binary.LittleEndian.PutUint32(sb[0x00:], 0xe0f5e1e2)
	binary.LittleEndian.PutUint32(sb[0x04:], 0)               // checksum (unused)
	binary.LittleEndian.PutUint32(sb[0x08:], 0x2)             // feature_compat: MTIME
	sb[0x0c] = 12                                             // blkszbits
	sb[0x0d] = 0                                              // sb_extslots
	binary.LittleEndian.PutUint16(sb[0x0e:], uint16(rootNID)) // rootnid_2b
	os := buf8(len(l.order))
	copy(sb[0x10:], os) // inos
	// epoch 0, fixed_nsec 0
	binary.LittleEndian.PutUint32(sb[0x24:], uint32(l.totalBlocks))
	binary.LittleEndian.PutUint32(sb[0x28:], 0) // meta_blkaddr
	binary.LittleEndian.PutUint32(sb[0x2c:], 0) // xattr_blkaddr
	// uuid, volume_name: zeros
	// feature_incompat at 0x50: 0

	for _, n := range l.order {
		pos := uint64(n.pos)
		format := uint16(n.layout << 1) // version 0
		binary.LittleEndian.PutUint16(img[pos:], format)
		binary.LittleEndian.PutUint16(img[pos+2:], n.icount)
		binary.LittleEndian.PutUint16(img[pos+4:], fileTypeBits(n.typ)|n.mode)
		binary.LittleEndian.PutUint16(img[pos+6:], n.nlink)
		binary.LittleEndian.PutUint32(img[pos+8:], uint32(n.size))
		binary.LittleEndian.PutUint32(img[pos+12:], 0) // mtime offset in epoch units
		switch n.typ {
		case nodeDir:
			if n.layout == 0 {
				// i_u: first dir block (32-bit)
				binary.LittleEndian.PutUint32(img[pos+0x10:], uint32(n.dirBase))
			}
		case nodeWhiteout:
			// i_u = 0 (rdev 0/0)
		}
		binary.LittleEndian.PutUint32(img[pos+0x14:], uint32(n.nid)) // i_ino
		binary.LittleEndian.PutUint16(img[pos+0x18:], uint16(n.uid))
		binary.LittleEndian.PutUint16(img[pos+0x1a:], uint16(n.gid))
		// ibody
		put(pos+erofsCompactSize, n.ibody)
		// inline payload (symlink target, inline dir data)
		if n.layout == 2 && len(n.inlineData) > 0 {
			put(pos+erofsCompactSize+uint64(len(n.ibody)), n.inlineData)
		}
		// chunk array (CHUNK_BASED files)
		if n.ichunks > 0 {
			base := pos + erofsCompactSize + uint64(len(n.ibody))
			if rem := base % 4; rem != 0 {
				base += 4 - rem
			}
			chunk := []byte{0xff, 0xff, 0xff, 0xff}
			for i := uint64(0); i < n.ichunks; i++ {
				put(base+i*4, chunk)
			}
		}
	}
	// FLAT_PLAIN dir blocks
	cursor := l.dirBase
	for _, n := range l.order {
		if n.typ == nodeDir && n.layout == 0 {
			for i, b := range n.dirBlocks {
				put((cursor+uint64(i))*erofsBlockSize, b)
			}
			cursor += uint64(len(n.dirBlocks))
		}
	}
	return img
}

func buf8(n int) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(n))
	return b
}

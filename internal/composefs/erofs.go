package composefs

import (
	"fmt"
	"strings"
)

// erofs.go decodes an emitted EROFS/composefs image using the kernel's
// on-disk rules and verifies its structural invariants. It is used by
// EmitImage as a self-check (a broken image fails the build instead of
// producing an unbootable disk) and by tests as the image verifier.

const (
	erofsBlockSize   = 4096
	erofsCompactSize = 32
	erofsDirentSize  = 12
)

const (
	ftRegular    = 1
	ftDir        = 2
	ftCharDevice = 3
	ftSymlink    = 7
)

// Node is a decoded inode of an emitted image.
type Node struct {
	Path       string
	NID        uint64
	Layout     uint8
	Mode       uint16
	Nlink      uint16
	UID        uint16
	GID        uint16
	Size       uint64
	Xattrs     map[string][]byte
	LinkTarget string // symlink target (empty otherwise)
	Chunks     int    // chunk entries for CHUNK_BASED files
	IsWhiteout bool   // overlayfs whiteout (char device rdev 0/0)
}

type dirent struct {
	nid   uint64
	ftype uint8
	name  string
}

// Parse decodes img with the kernel's on-disk rules and returns all
// nodes keyed by absolute path. Any format violation is an error. The
// "." and ".." dirents are validated, not skipped: "." must point at
// the directory's own inode and ".." at the parent's (the root's ".."
// is the root itself); both must be present in every directory.
func Parse(img []byte) (map[string]*Node, error) {
	// composefs header at offset 0 — required by libcomposefs, which
	// refuses to mount an image without it.
	if uint64(len(img)) < 1024 {
		return nil, fmt.Errorf("erofs image too small for the composefs header (%d bytes)", len(img))
	}
	u32h := func(off uint64) uint32 {
		return uint32(img[off]) | uint32(img[off+1])<<8 | uint32(img[off+2])<<16 | uint32(img[off+3])<<24
	}
	if magic := u32h(0); magic != 0xd078629a {
		return nil, fmt.Errorf("composefs header magic = %#010x, want 0xd078629a (libcomposefs will refuse to mount the image)", magic)
	}
	if v := u32h(4); v != 1 {
		return nil, fmt.Errorf("composefs header version = %d, want 1", v)
	}
	switch cv := u32h(0xc); cv {
	case 0, 1: // V0 (no whiteouts) / V1 (whiteouts present)
	default:
		return nil, fmt.Errorf("composefs header composefs_version = %d, want 0 or 1", cv)
	}

	sb, err := parseSuperblock(img)
	if err != nil {
		return nil, err
	}
	if uint64(len(img))%erofsBlockSize != 0 {
		return nil, fmt.Errorf("erofs image size %d is not a multiple of %d", len(img), erofsBlockSize)
	}
	if uint64(sb.blocksLo)*erofsBlockSize != uint64(len(img)) {
		return nil, fmt.Errorf("erofs blocks_lo %d does not match image size %d", sb.blocksLo, len(img))
	}
	nodes := map[string]*Node{}
	// The root directory's ".." is the root itself. The budget bounds
	// the walk: see walkDir.
	if err := parseWalk(img, sb, "/", uint64(sb.rootNID), uint64(sb.rootNID), nodes, 0, &walkBudget{limit: walkBudgetFor(sb.inos, len(img))}); err != nil {
		return nil, err
	}
	if uint64(len(nodes)) != sb.inos {
		return nil, fmt.Errorf("superblock inos %d does not match walked inode count %d", sb.inos, len(nodes))
	}
	// Whiteouts are only allowed at the root.
	for _, n := range nodes {
		if n.IsWhiteout {
			dir, base, ok := splitLast(n.Path)
			if !ok || dir != "/" || !isHex2(base) {
				return nil, fmt.Errorf("whiteout at unexpected path %q (only root-level 00..ff are allowed)", n.Path)
			}
		}
		// The overlay.opaque marker is only allowed on the root directory.
		if _, ok := n.Xattrs["trusted.overlay.opaque"]; ok {
			if n.Mode&0xf000 != 0x4000 || n.Path != "/" {
				return nil, fmt.Errorf("overlay.opaque on non-root node %q", n.Path)
			}
		}
	}
	return nodes, nil
}

func isHex2(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Validate verifies an image emitted by EmitImage and returns nil if it
// is structurally sound.
func Validate(img []byte) error {
	_, err := Parse(img)
	return err
}

func joinEROFSPath(parent, name string) string {
	if parent == "/" {
		return "/" + name
	}
	return parent + "/" + name
}

func splitLast(p string) (dir, base string, ok bool) {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return "", p, false
	}
	dir = p[:i]
	if dir == "" {
		dir = "/"
	}
	return dir, p[i+1:], true
}

func modeToFT(mode uint16) uint8 {
	switch mode & 0xf000 {
	case 0x8000:
		return ftRegular
	case 0x4000:
		return ftDir
	case 0xa000:
		return ftSymlink
	case 0x2000:
		return ftCharDevice
	}
	return 0
}

// parseWalk walks one inode and all of its children, recording every
// node under its absolute path. parentNID backs the ".." validation.
//
// depth caps the recursion: the bytewise dirent order guarantees that
// "." and ".." are read before any child, and the ".." check therefore
// rejects a non-root cycle at its first step — but a hostile artifact
// can still build simple paths that span every inode of a 1 GiB image
// (tens of millions of levels), which would exhaust the goroutine
// stack. A root dirent that loops to the root passes every ".." check
// (the root's ".." is the root), so the cap must stop that too. budget
// bounds the total walked entries, so diamond-shaped DAGs cannot turn
// a small artifact into exponential work.
func parseWalk(img []byte, sb *superblockInfo, path string, nid uint64, parentNID uint64, nodes map[string]*Node, depth int, budget *walkBudget) error {
	if depth > maxWalkDepth {
		return fmt.Errorf("erofs: directory nesting deeper than %d levels at %q", maxWalkDepth, path)
	}
	if err := budget.charge(1); err != nil {
		return fmt.Errorf("erofs: %w (inode %d at %q)", err, nid, path)
	}
	u16 := func(off uint64) uint16 { return uint16(img[off]) | uint16(img[off+1])<<8 }
	u32 := func(off uint64) uint32 {
		return uint32(img[off]) | uint32(img[off+1])<<8 | uint32(img[off+2])<<16 | uint32(img[off+3])<<24
	}

	pos := nid * erofsCompactSize
	if pos+erofsCompactSize > uint64(len(img)) {
		return fmt.Errorf("inode %d (path %s) out of bounds", nid, path)
	}
	format := u16(pos)
	if format&0xffe0 != 0 {
		return fmt.Errorf("inode %d (path %s): reserved i_format bits set (%#06x)", nid, path, format)
	}
	if format&1 != 0 {
		return fmt.Errorf("inode %d (path %s): extended inode emitted", nid, path)
	}
	layout := uint8((format >> 1) & 0x7)
	icount := uint64(u16(pos + 2))
	mode := u16(pos + 4)
	nlink := u16(pos + 6)
	size := uint64(u32(pos + 8))
	uid := u16(pos + 0x18)
	gid := u16(pos + 0x1a)
	ibodyLen := uint64(0)
	if icount != 0 {
		ibodyLen = 12 + 4*(icount-1)
	}
	iboff := pos + erofsCompactSize

	// mkfs invariant: inode + ibody + inline payload (FLAT_INLINE data)
	// must not cross a block boundary. The chunk array of CHUNK_BASED
	// files may cross blocks (the kernel reads each entry with an
	// independent block probe).
	switch layout {
	case 2: // FLAT_INLINE
		if pos/erofsBlockSize != (pos+erofsCompactSize+ibodyLen+size)/erofsBlockSize &&
			(pos+erofsCompactSize+ibodyLen+size-1)/erofsBlockSize != pos/erofsBlockSize {
			return fmt.Errorf("inode %d (path %s): inline payload crosses a block boundary", nid, path)
		}
	case 4: // CHUNK_BASED
		if pos/erofsBlockSize != (pos+erofsCompactSize+ibodyLen-1)/erofsBlockSize &&
			(pos+erofsCompactSize+ibodyLen) > 0 &&
			(pos+erofsCompactSize+ibodyLen-1)/erofsBlockSize > pos/erofsBlockSize {
			return fmt.Errorf("inode %d (path %s): ibody crosses a block boundary", nid, path)
		}
	}

	xattrs, err := readInodeXattrs(img, sb, nid)
	if err != nil {
		return fmt.Errorf("xattrs of %s (nid %d): %w", path, nid, err)
	}
	n := &Node{
		Path: path, NID: nid, Layout: layout, Mode: mode,
		Nlink: nlink, UID: uid, GID: gid, Size: size, Xattrs: xattrs,
	}
	if _, dup := nodes[path]; dup {
		return fmt.Errorf("duplicate node for path %q", path)
	}
	nodes[path] = n

	dataOff := iboff + ibodyLen
	switch mode & 0xf000 {
	case 0x4000: // directory
		var dirBlocks [][]byte
		switch layout {
		case 2: // FLAT_INLINE: the directory block follows the inode
			dirBlocks = [][]byte{img[dataOff : dataOff+size]}
		case 0: // FLAT_PLAIN: separate blocks at i_u
			base := uint64(u32(pos + 0x10))
			nblocks := (size + erofsBlockSize - 1) / erofsBlockSize
			for b := uint64(0); b < nblocks; b++ {
				off := (base + b) * erofsBlockSize
				end := off + erofsBlockSize
				if b+1 == nblocks {
					if rem := size - b*erofsBlockSize; rem < erofsBlockSize {
						end = off + rem
					}
				}
				if end > uint64(len(img)) {
					return fmt.Errorf("dir %s (nid %d): block %d out of image", path, nid, b)
				}
				dirBlocks = append(dirBlocks, img[off:end])
			}
		default:
			return fmt.Errorf("dir %s (nid %d): unexpected layout %d", path, nid, layout)
		}
		dotSeen, dotDotSeen := false, false
		for bi, block := range dirBlocks {
			entries, err := parseDirentBlock(block, fmt.Sprintf("%s[%d]", path, bi))
			if err != nil {
				return err
			}
			if err := budget.charge(int64(len(entries))); err != nil {
				return fmt.Errorf("erofs: %w (directory %q)", err, path)
			}
			for _, e := range entries {
				switch e.name {
				case ".":
					dotSeen = true
					if e.nid != nid {
						return fmt.Errorf("dir %s: '.' points at nid %d, want the directory's own nid %d", path, e.nid, nid)
					}
				case "..":
					dotDotSeen = true
					if e.nid != parentNID {
						return fmt.Errorf("dir %s: '..' points at nid %d, want the parent nid %d", path, e.nid, parentNID)
					}
				default:
					child := joinEROFSPath(path, e.name)
					if err := parseWalk(img, sb, child, e.nid, nid, nodes, depth+1, budget); err != nil {
						return err
					}
					if got, want := modeToFT(nodes[child].Mode), e.ftype; got != want {
						return fmt.Errorf("dir %s: dirent %q file_type %d, but child inode has file type %d", path, e.name, want, got)
					}
				}
			}
		}
		if !dotSeen || !dotDotSeen {
			return fmt.Errorf("dir %s: missing '.' or '..' dirent", path)
		}
	case 0xa000: // symlink
		if layout != 2 {
			return fmt.Errorf("symlink %s (nid %d): layout %d, want FLAT_INLINE", path, nid, layout)
		}
		n.LinkTarget = string(img[dataOff : dataOff+size])
		if strings.IndexByte(n.LinkTarget, 0) != -1 {
			return fmt.Errorf("symlink %s: target contains NUL", path)
		}
	case 0x8000: // regular file
		switch layout {
		case 4: // CHUNK_BASED, 4-byte chunk entries
			start := dataOff
			if rem := start % 4; rem != 0 {
				start += 4 - rem
			}
			chunks := (size + erofsBlockSize - 1) / erofsBlockSize
			if start+chunks*4 > uint64(len(img)) {
				return fmt.Errorf("file %s (nid %d): chunk array out of image", path, nid)
			}
			for i := uint64(0); i < chunks; i++ {
				if got := u32(start + i*4); got != 0xffffffff {
					return fmt.Errorf("file %s chunk %d = %#010x, want 0xffffffff (EROFS_NULL_ADDR)", path, i, got)
				}
			}
			n.Chunks = int(chunks)
		case 2: // FLAT_INLINE (only for empty files)
			if size != 0 {
				return fmt.Errorf("file %s (nid %d): FLAT_INLINE with size %d", path, nid, size)
			}
		default:
			return fmt.Errorf("file %s (nid %d): unexpected layout %d", path, nid, layout)
		}
	case 0x2000: // char device: overlayfs whiteout
		n.IsWhiteout = true
		if u32(pos+0x10) != 0 {
			return fmt.Errorf("whiteout %s (nid %d): rdev != 0", path, nid)
		}
	default:
		return fmt.Errorf("path %s (nid %d): unexpected file type %#o", path, nid, mode&0xf000)
	}
	if err := checkWhiteoutNode(n); err != nil {
		return err
	}
	return nil
}

func checkWhiteoutNode(n *Node) error {
	if !n.IsWhiteout {
		return nil
	}
	dir, base, ok := splitLast(n.Path)
	if !ok || dir != "/" || !isHex2(base) {
		return fmt.Errorf("whiteout at unexpected path %q (only root-level 00..ff are allowed)", n.Path)
	}
	if n.Mode != 0o20644 {
		return fmt.Errorf("whiteout %s: mode %#06o, want 020644", n.Path, n.Mode)
	}
	if got := string(n.Xattrs["security.selinux"]); got != "system_u:object_r:root_t:s0\x00" {
		return fmt.Errorf("whiteout %s: selinux %q, want root_t", n.Path, got)
	}
	if _, ok := n.Xattrs["trusted.overlay.redirect"]; ok {
		return fmt.Errorf("whiteout %s must not carry a redirect", n.Path)
	}
	return nil
}

// parseDirentBlock parses one directory block and enforces the
// invariants the kernel's binary search relies on.
func parseDirentBlock(block []byte, where string) ([]dirent, error) {
	if uint64(len(block)) < erofsDirentSize {
		return nil, fmt.Errorf("dir %s: block too small (%d bytes)", where, len(block))
	}
	u16 := func(off uint64) uint16 { return uint16(block[off]) | uint16(block[off+1])<<8 }
	u64v := func(off uint64) uint64 {
		return uint64(block[off]) | uint64(block[off+1])<<8 | uint64(block[off+2])<<16 | uint64(block[off+3])<<24 |
			uint64(block[off+4])<<32 | uint64(block[off+5])<<40 | uint64(block[off+6])<<48 | uint64(block[off+7])<<56
	}
	firstNameoff := u16(8)
	if firstNameoff == 0 || uint64(firstNameoff)%erofsDirentSize != 0 || uint64(firstNameoff) >= uint64(len(block)) {
		return nil, fmt.Errorf("dir %s: bad first nameoff %d in block", where, firstNameoff)
	}
	ndirents := int(firstNameoff) / erofsDirentSize
	out := make([]dirent, 0, ndirents)
	prevName := ""
	for i := 0; i < ndirents; i++ {
		eoff := uint64(i * erofsDirentSize)
		nid := u64v(eoff)
		nameoff := u16(eoff + 8)
		ftype := block[eoff+10]
		poff := uint64(nameoff)
		var pend uint64
		if i+1 < ndirents {
			pend = uint64(u16(eoff + erofsDirentSize + 8))
		} else {
			// The kernel finds the last name with strnlen against
			// the block: names are packed without NULs and the
			// remainder of a padded block is zeroed.
			pend = uint64(len(block))
			for p := poff; p < pend; p++ {
				if block[p] == 0 {
					pend = p
					break
				}
			}
		}
		if poff >= pend || pend > uint64(len(block)) {
			return nil, fmt.Errorf("dir %s: dirent %d name out of bounds", where, i)
		}
		name := string(block[poff:pend])
		if len(name) == 0 || len(name) > 255 {
			return nil, fmt.Errorf("dir %s: dirent %d bad name length %d", where, i, len(name))
		}
		if strings.IndexByte(name, 0) != -1 {
			return nil, fmt.Errorf("dir %s: dirent %d name contains NUL", where, i)
		}
		if strings.ContainsRune(name, '/') {
			return nil, fmt.Errorf("dir %s: dirent %d name contains '/'", where, i)
		}
		if i > 0 && name <= prevName {
			return nil, fmt.Errorf("dir %s: dirent %d (%q) not bytewise sorted after %q", where, i, name, prevName)
		}
		prevName = name
		out = append(out, dirent{nid: nid, ftype: ftype, name: name})
	}
	return out, nil
}

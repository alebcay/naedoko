package composefs

import (
	"bytes"
	"encoding/binary"
	"sort"
	"testing"
)

const (
	erofsMagic    uint32 = 0xE0F5E1E2
	blockSize            = 4096
	blockSizeBits        = 12
)

type xattrEntry struct {
	name  string
	index uint8
	value []byte
}

type testNode struct {
	path     string
	mode     uint16 // perm bits only; file type bits are set from kind
	uid, gid uint32

	kind       nodeKind
	linkTarget string // symlinks
	fileSize   uint32 // regular files (cosmetic; content comes from backing)
	xattrs     []xattrEntry

	// assigned
	nid    uint64
	blocks uint64 // dirs
}

type nodeKind uint8

const (
	kindDir nodeKind = iota
	kindFile
	kindSymlink
)

func u16le(b []byte, off int, v uint16) { binary.LittleEndian.PutUint16(b[off:], v) }
func u32le(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
func u64le(b []byte, off int, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }

func align4(n int) int { return (n + 3) &^ 3 }

func modeOf(n *testNode) uint16 {
	switch n.kind {
	case kindDir:
		return 0x4000 | n.mode
	case kindSymlink:
		return 0xa000 | n.mode
	default:
		return 0x8000 | n.mode
	}
}

// xattrsInline serializes xattrs as an inline ibody (no shared area, no
// offsets): a 12-byte zero header followed by 4-aligned records of
// (name_len, name_index, value_size, name, value).
func xattrsInline(xattrs []xattrEntry) []byte {
	if len(xattrs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.Write(make([]byte, 12))
	for _, xa := range xattrs {
		rec := make([]byte, 4+len(xa.name)+len(xa.value))
		rec[0] = byte(len(xa.name))
		rec[1] = xa.index
		binary.LittleEndian.PutUint16(rec[2:4], uint16(len(xa.value)))
		copy(rec[4:], xa.name)
		copy(rec[4+len(xa.name):], xa.value)
		buf.Write(rec)
		if rem := buf.Len() % 4; rem != 0 {
			buf.Write(make([]byte, 4-rem))
		}
	}
	return buf.Bytes()
}

func xattrSize(xattrs []xattrEntry) int { return len(xattrsInline(xattrs)) }

func inlineDataSize(n *testNode) int {
	if n.kind == kindSymlink {
		return len(n.linkTarget)
	}
	return 0
}

func parentOf(path string) string {
	idx := -1
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return "/"
	}
	return path[:idx]
}

func baseName(path string) string {
	idx := 0
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			idx = i + 1
			break
		}
	}
	return path[idx:]
}

func nlinkOf(n *testNode, children map[string][]*testNode) uint16 {
	if n.kind != kindDir {
		return 1
	}
	count := uint16(2)
	for _, c := range children[n.path] {
		if c.kind == kindDir {
			count++
		}
	}
	return count
}

// buildTestComposefs renders a minimal EROFS image. Files are FLAT_INLINE
// with i_size set (their data is never read by this tool — content comes
// from the backing store); directories have one flat block each.
func buildTestComposefs(t *testing.T, nodes []testNode) []byte {
	t.Helper()

	children := map[string][]*testNode{}
	for i := range nodes {
		n := &nodes[i]
		if n.path == "/" {
			continue
		}
		parent := parentOf(n.path)
		children[parent] = append(children[parent], n)
	}

	// Assign nids sequentially; 32-byte slots per inode (ibody/inline data
	// extend the slot, rounded up to 32). The inode zone starts at
	// 32*rootnid so the kernel's meta_blkaddr + 32*nid addressing holds.
	pos := int64(36 * 32)
	nid := uint64(36)
	for i := range nodes {
		n := &nodes[i]
		n.nid = nid
		slot := 32 + xattrSize(n.xattrs) + inlineDataSize(n)
		slots := (slot + 31) / 32
		pos += int64(slots * 32)
		nid += uint64(slots)
	}
	metaBlocks := (pos + blockSize - 1) / blockSize

	// Assign directory blocks after the metadata zone.
	blockAddr := uint64(metaBlocks)
	for i := range nodes {
		if nodes[i].kind == kindDir {
			nodes[i].blocks = blockAddr
			blockAddr++
		}
	}

	totalBlocks := blockAddr
	buf := make([]byte, int64(totalBlocks)*blockSize)

	// Superblock.
	sb := buf[superOffset:]
	u32le(sb, 0x00, erofsMagic)
	u32le(sb, 0x08, 0) // feature_compat = 0 (no checksum, no xattr filter)
	sb[0x0c] = blockSizeBits
	sb[0x0e] = 0
	u16le(sb, 0x0e, 36)                 // rootnid_2b
	u64le(sb, 0x10, uint64(len(nodes))) // inos
	u64le(sb, 0x18, 0)                  // epoch
	u32le(sb, 0x24, uint32(totalBlocks))
	u32le(sb, 0x28, 0) // meta_blkaddr
	u32le(sb, 0x2c, 0) // xattr_blkaddr = 0 (all inline)
	copy(sb[0x30:0x40], bytes.Repeat([]byte{0x01}, 16))

	// Inodes.
	pos = int64(36 * 32)
	for i := range nodes {
		n := &nodes[i]
		off := pos
		ib := xattrsInline(n.xattrs)
		iformat := uint16(0) // FLAT_PLAIN
		if n.kind != kindDir {
			iformat = 0x4 // FLAT_INLINE
		}
		u16le(buf, int(off)+0x00, iformat)
		// i_xattr_icount is written after ib is computed
		_ = 0
		u16le(buf, int(off)+0x04, modeOf(n))
		u16le(buf, int(off)+0x06, nlinkOf(n, children))
		switch n.kind {
		case kindSymlink:
			u32le(buf, int(off)+0x08, uint32(len(n.linkTarget)))
		case kindDir:
			u32le(buf, int(off)+0x08, blockSize)
		default:
			u32le(buf, int(off)+0x08, n.fileSize)
		}
		u32le(buf, int(off)+0x0c, 0) // reserved
		u32le(buf, int(off)+0x10, dirStartOrZero(n, metaBlocks))
		u32le(buf, int(off)+0x14, uint32(n.nid))
		u16le(buf, int(off)+0x18, uint16(n.uid))
		u16le(buf, int(off)+0x1a, uint16(n.gid))
		u32le(buf, int(off)+0x1c, 0)
		// ibody
		if len(ib) > 0 {
			copy(buf[off+32:], ib)
			u16le(buf, int(off)+0x02, uint16(1+(len(ib)-12)/4))
		} else {
			u16le(buf, int(off)+0x02, 0)
		}
		// inline data (symlinks)
		if n.kind == kindSymlink {
			copy(buf[off+32+int64(len(ib)):], n.linkTarget)
		}

		slot := 32 + len(ib) + inlineDataSize(n)
		pos += int64((slot + 31) / 32 * 32)
	}

	// Directory blocks.
	for i := range nodes {
		n := &nodes[i]
		if n.kind != kindDir {
			continue
		}
		kids := append([]*testNode{}, children[n.path]...)
		sort.Slice(kids, func(a, b int) bool { return baseName(kids[a].path) < baseName(kids[b].path) })
		names := []string{".", ".."}
		for _, k := range kids {
			names = append(names, baseName(k.path))
		}
		off := int64(n.blocks) * blockSize
		nameoff := len(names) * 12
		for j, name := range names {
			rec := make([]byte, 12)
			var target uint64
			var ft uint8
			switch name {
			case ".":
				target, ft = n.nid, 2
			case "..":
				target, ft = 36, 2
			default:
				for _, k := range kids {
					if baseName(k.path) == name {
						target = k.nid
						switch k.kind {
						case kindDir:
							ft = 2
						case kindSymlink:
							ft = 7
						default:
							ft = 1
						}
					}
				}
			}
			u64le(rec, 0, target)
			u16le(rec, 8, uint16(nameoff))
			rec[10] = ft
			copy(buf[off+int64(j*12):], rec)
			nameoff += len(name)
		}
		// names are packed without NULs; the parser tolerates trailing
		// NULs only after the last name
		offNames := int64(len(names) * 12)
		for _, name := range names {
			copy(buf[off+offNames:], name)
			offNames += int64(len(name))
		}
	}

	return buf
}

func dirStartOrZero(n *testNode, metaBlocks int64) uint32 {
	if n.kind == kindDir {
		return uint32(n.blocks)
	}
	return 0
}

// Package composefsfx builds synthetic composefs EROFS images for tests.
// It is test-only tooling: production code never imports this package.
package composefsfx

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

const (
	blockSize     = 4096
	blockSizeBits = 12
	erofsMagic    = 0xE0F5E1E2
	superOffset   = 1024
)

type xattrEntry struct {
	Name  string
	Index uint8
	Value []byte
}

// NodeSpec describes one entry in a synthetic EROFS image.
type NodeSpec struct {
	Path       string // absolute, e.g. "/usr/bin/bash"
	Kind       NodeKind
	Mode       uint16 // perm bits only; file type bits are set from Kind
	UID, GID   uint32
	LinkTarget string // symlinks
	FileSize   uint32 // regular files (cosmetic)
	Xattrs     []xattrEntry

	nid    uint64
	blocks uint64 // dirs
}

type NodeKind uint8

const (
	Dir NodeKind = iota
	File
	Symlink
)

func u16le(b []byte, off int, v uint16) { binary.LittleEndian.PutUint16(b[off:], v) }
func u32le(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
func u64le(b []byte, off int, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }

func align4(n int) int { return (n + 3) &^ 3 }

func modeOf(n *NodeSpec) uint16 {
	switch n.Kind {
	case Dir:
		return 0x4000 | n.Mode
	case Symlink:
		return 0xa000 | n.Mode
	default:
		return 0x8000 | n.Mode
	}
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

func nlinkOf(n *NodeSpec, children map[string][]*NodeSpec) uint16 {
	if n.Kind != Dir {
		return 1
	}
	count := uint16(2)
	for _, c := range children[n.Path] {
		if c.Kind == Dir {
			count++
		}
	}
	return count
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
		rec := make([]byte, 4+len(xa.Name)+len(xa.Value))
		rec[0] = byte(len(xa.Name))
		rec[1] = xa.Index
		binary.LittleEndian.PutUint16(rec[2:4], uint16(len(xa.Value)))
		copy(rec[4:], xa.Name)
		copy(rec[4+len(xa.Name):], xa.Value)
		buf.Write(rec)
		if rem := buf.Len() % 4; rem != 0 {
			buf.Write(make([]byte, 4-rem))
		}
	}
	return buf.Bytes()
}

func inlineDataSize(n *NodeSpec) int {
	if n.Kind == Symlink {
		return len(n.LinkTarget)
	}
	return 0
}

// BuildTestEROFS renders a minimal EROFS image from a node list.
// Regular files are FLAT_INLINE with i_size set; directories have one
// flat block each.
func BuildTestEROFS(t *testing.T, nodes []NodeSpec) []byte {
	t.Helper()

	children := map[string][]*NodeSpec{}
	for i := range nodes {
		n := &nodes[i]
		if n.Path == "/" {
			continue
		}
		parent := parentOf(n.Path)
		children[parent] = append(children[parent], n)
	}

	// Assign nids sequentially; the inode zone starts at 32*rootnid.
	// A slot (inode + xattrs + inline data) may not cross a block boundary;
	// pad to the next block like mkfs does.
	pos := int64(36 * 32)
	nid := uint64(36)
	for i := range nodes {
		n := &nodes[i]
		slot := 32 + len(xattrsInline(n.Xattrs)) + inlineDataSize(n)
		slots := (slot + 31) / 32
		advance := slots * 32
		if off := pos % blockSize; off+int64(advance) > blockSize {
			pad := blockSize - off
			pos += pad
			nid += uint64(pad / 32)
		}
		n.nid = nid
		pos += int64(advance)
		nid += uint64(slots)
	}
	metaBlocks := (pos + blockSize - 1) / blockSize

	blockAddr := uint64(metaBlocks)
	for i := range nodes {
		if nodes[i].Kind == Dir {
			nodes[i].blocks = blockAddr
			blockAddr++
		}
	}

	totalBlocks := blockAddr
	buf := make([]byte, int64(totalBlocks)*blockSize)

	// Superblock.
	sb := buf[superOffset:]
	u32le(sb, 0x00, erofsMagic)
	u32le(sb, 0x08, 0) // feature_compat = 0
	sb[0x0c] = blockSizeBits
	sb[0x0e] = 0
	u16le(sb, 0x0e, 36) // rootnid_2b
	u64le(sb, 0x10, uint64(len(nodes)))
	u64le(sb, 0x18, 0) // epoch
	u32le(sb, 0x24, uint32(totalBlocks))
	u32le(sb, 0x28, 0) // meta_blkaddr
	u32le(sb, 0x2c, 0) // xattr_blkaddr = 0 (all inline)
	copy(sb[0x30:0x40], bytes.Repeat([]byte{0x01}, 16))

	// Inodes.
	pos = int64(36 * 32)
	for i := range nodes {
		n := &nodes[i]
		// Match the assignment loop: skip to a block boundary if the
		// slot would cross it.
		slot := 32 + len(xattrsInline(n.Xattrs)) + inlineDataSize(n)
		slots := (slot + 31) / 32
		advance := slots * 32
		if rem := pos % blockSize; rem+int64(advance) > blockSize {
			pos += blockSize - rem
		}
		off := pos
		ib := xattrsInline(n.Xattrs)
		iformat := uint16(0)
		if n.Kind != Dir {
			iformat = 0x4 // FLAT_INLINE
		}
		u16le(buf, int(off)+0x00, iformat)
		u16le(buf, int(off)+0x04, modeOf(n))
		u16le(buf, int(off)+0x06, nlinkOf(n, children))
		switch n.Kind {
		case Symlink:
			u32le(buf, int(off)+0x08, uint32(len(n.LinkTarget)))
		case Dir:
			u32le(buf, int(off)+0x08, blockSize)
		default:
			u32le(buf, int(off)+0x08, n.FileSize)
		}
		u32le(buf, int(off)+0x0c, 0) // reserved
		u32le(buf, int(off)+0x10, dirStart(n))
		u32le(buf, int(off)+0x14, uint32(n.nid))
		u16le(buf, int(off)+0x18, uint16(n.UID))
		u16le(buf, int(off)+0x1a, uint16(n.GID))
		u32le(buf, int(off)+0x1c, 0)
		if len(ib) > 0 {
			copy(buf[off+32:], ib)
			u16le(buf, int(off)+0x02, uint16(1+(len(ib)-12)/4))
		} else {
			u16le(buf, int(off)+0x02, 0)
		}
		if n.Kind == Symlink {
			copy(buf[off+32+int64(len(ib)):], n.LinkTarget)
		}
		pos += int64(advance)
	}

	// Directory blocks.
	for i := range nodes {
		n := &nodes[i]
		if n.Kind != Dir {
			continue
		}
		kids := append([]*NodeSpec{}, children[n.Path]...)
		sort.Slice(kids, func(a, b int) bool { return baseName(kids[a].Path) < baseName(kids[b].Path) })
		names := []string{".", ".."}
		for _, k := range kids {
			names = append(names, baseName(k.Path))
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
					if baseName(k.Path) == name {
						target = k.nid
						switch k.Kind {
						case Dir:
							ft = 2
						case Symlink:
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
		offNames := int64(len(names) * 12)
		for _, name := range names {
			copy(buf[off+offNames:], name)
			offNames += int64(len(name))
		}
	}

	return buf
}

func dirStart(n *NodeSpec) uint32 {
	if n.Kind == Dir {
		return uint32(n.blocks)
	}
	return 0
}

// XattrFromPair converts a gvfixtures-style xattr pair (name, value, both
// NUL-terminated) into an EROFS xattr entry.
func XattrFromPair(name, value []byte) xattrEntry {
	prefix := ""
	switch {
	case bytes.HasPrefix(name, []byte("security.")):
		prefix = "security"
	case bytes.HasPrefix(name, []byte("trusted.")):
		prefix = "trusted"
	case bytes.HasPrefix(name, []byte("user.")):
		prefix = "user"
	case bytes.HasPrefix(name, []byte("system.")):
		prefix = "system"
	}
	var index uint8
	var short string
	switch prefix {
	case "security":
		index = 6
		short = string(name[len("security."):])
	case "trusted":
		index = 4
		short = string(name[len("trusted."):])
	case "user":
		index = 1
		short = string(name[len("user."):])
	case "system":
		index = 7
		short = string(name[len("system."):])
	default:
		short = string(name)
	}
	// Strip trailing NULs from the short name (EROFS stores the short
	// name raw).
	for len(short) > 0 && short[len(short)-1] == 0 {
		short = short[:len(short)-1]
	}
	return xattrEntry{Name: short, Index: index, Value: append([]byte(nil), value...)}
}

func xattrIndexFor(name string) uint8 {
	switch name {
	case "selinux":
		return 6
	case "overlay.redirect":
		return 4
	case "overlay.metacopy":
		return 4
	default:
		return 4
	}
}

// BuildMirrorEROFS builds a ".ostree.cfs"-style EROFS image mirroring the
// file set of a synthetic bootc image, with redirect xattrs naming repo
// objects by sha256(content) — mirroring imagefixtures' object naming.
func BuildMirrorEROFS(t *testing.T, img *imagefixtures.SyntheticBootcImage) []byte {
	t.Helper()

	// Directory set: parents of every file path.
	dirs := map[string]bool{"/": true}
	for _, f := range img.Files {
		for d := parentOf(f.Path); ; d = parentOf(d) {
			dirs[d] = true
			if d == "/" {
				break
			}
		}
	}
	dirList := make([]string, 0, len(dirs))
	for d := range dirs {
		dirList = append(dirList, d)
	}
	sort.Slice(dirList, func(a, b int) bool {
		return len(dirList[a]) < len(dirList[b]) || (len(dirList[a]) == len(dirList[b]) && dirList[a] < dirList[b])
	})

	nodes := make([]NodeSpec, 0, len(dirList)+len(img.Files))

	// Root first (nid 36). The mirror is exactly faithful to the
	// source commit tree: the commit's root dirmeta carries no xattrs,
	// so neither does the mirror.
	nodes = append(nodes, NodeSpec{Path: "/", Kind: Dir, Mode: 0o755})

	for _, d := range dirList {
		if d == "/" {
			continue
		}
		n := NodeSpec{Path: d, Kind: Dir, Mode: 0o755}
		if d == "/etc" {
			n.Mode = 0o750
			n.Xattrs = []xattrEntry{{Name: "selinux", Index: 6, Value: []byte("system_u:object_r:etc_t:s0\x00")}}
		}
		nodes = append(nodes, n)
	}

	for _, f := range img.Files {
		content := f.Content
		isSymlink := f.Symlink != ""
		if isSymlink {
			content = []byte(f.Symlink)
		}
		hash := sha256Sum(content)
		sumHex := fmt.Sprintf("%x", hash)
		shard, rest := sumHex[:2], sumHex[2:]
		redirect := fmt.Sprintf("/%s/%s.file", shard, rest)

		xattrs := make([]xattrEntry, 0, len(f.Xattrs)+2)
		for _, xa := range f.Xattrs {
			xattrs = append(xattrs, XattrFromPair(xa[0], xa[1]))
		}
		if !isSymlink {
			xattrs = append(xattrs,
				xattrEntry{Name: "overlay.metacopy", Index: 4, Value: []byte{}},
				xattrEntry{Name: "overlay.redirect", Index: 4, Value: []byte(redirect)})
		}
		n := NodeSpec{
			Path:     f.Path,
			Mode:     uint16(f.Mode) & 0o7777,
			UID:      uint32(f.UID),
			GID:      uint32(f.GID),
			FileSize: uint32(len(content)),
			Xattrs:   xattrs,
		}
		if isSymlink {
			n.Kind = Symlink
			n.LinkTarget = f.Symlink
			n.FileSize = uint32(len(f.Symlink))
		} else {
			n.Kind = File
		}
		nodes = append(nodes, n)
	}

	return BuildTestEROFS(t, nodes)
}

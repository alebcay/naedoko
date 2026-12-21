package disk

import (
	"fmt"
	"sort"
	"strings"
)

// XFS v3 inode encoding. The core is 176 bytes; timestamps are
// big-endian 64-bit values (legacy {sec, nsec} packed, or nanoseconds
// since the bigtime epoch when DIFLAG2_BIGTIME is set — we emit legacy
// zero timestamps). di_crc is a little-endian CRC-32C of the whole
// 512-byte inode with the field zeroed.
//
// Layout (verified against a real mkfs.xfs image):
//
//	0x00 magic BE16 'IN'    0x02 mode BE16
//	0x04 di_version u8      0x05 di_format u8    0x06 di_metatype BE16
//	0x08 di_uid BE32        0x0c di_gid BE32    0x10 di_nlink BE32
//	0x14 di_projid_lo/hi BE16 (0)
//	0x18 di_v3_pad (8 bytes, 0)
//	0x20 di_atime BE64      0x28 di_mtime BE64  0x30 di_ctime BE64
//	0x38 di_size BE64       0x40 di_nblocks BE64
//	0x48 di_extsize BE32    0x4c di_nextents BE32  0x50 di_anextents BE16
//	0x52 di_forkoff u8      0x53 di_aformat u8
//	0x54 di_dmevmask BE32   0x58 di_dmstate BE16  0x5a di_flags BE16
//	0x5c di_gen BE32        0x60 di_next_unlinked BE32 (0xffffffff)
//	0x64 di_crc LE32
//	0x68 di_changecount BE64  0x70 di_lsn BE64   0x78 di_flags2 BE64
//	0x80 di_cowextsize BE32   0x84 di_pad2[12]
//	0x90 di_crtime BE64     0x98 di_ino BE64    0xa0 di_uuid[16]  -> 0xb0

const (
	xfsInodeCoreSize  = 176
	xfsInodeSize      = 512
	xfsDataForkOffset = xfsInodeCoreSize

	xfsAttrLocal  = 1 << 0
	xfsAttrRoot   = 1 << 1
	xfsAttrSecure = 1 << 2
	xfsAttrParent = 1 << 3
)

// xfsAttr is one local (shortform) attribute.
type xfsAttr struct {
	Name  string
	Value []byte
	Flags uint8
}

func xattrFlagsFor(name string) (uint8, error) {
	switch {
	case strings.HasPrefix(name, "security."):
		return xfsAttrSecure, nil
	case strings.HasPrefix(name, "trusted."):
		return xfsAttrRoot, nil
	case strings.HasPrefix(name, "user."):
		return 0, nil
	case strings.HasPrefix(name, "system."):
		// Fail loud rather than mis-namespace: the kernel reads POSIX
		// ACLs from trusted-namespace attributes named SGI_ACL_FILE /
		// SGI_ACL_DEFAULT with the XFS on-disk ACL value format
		// (fs/xfs/xfs_acl.c: attr_filter = XFS_ATTR_ROOT, name =
		// SGI_ACL_FILE). Storing system.posix_acl_access as a
		// secure-namespace attribute would make the kernel's ACL
		// lookup miss it, silently dropping the access rules. The
		// correct mapping needs a value-format converter; until one
		// exists, reject.
		return 0, fmt.Errorf("xattr %q: the xfs writer does not support system.* extended attributes; the kernel would silently ignore them (POSIX ACLs are stored as trusted.SGI_ACL_FILE/SGI_ACL_DEFAULT)", name)
	}
	return 0, fmt.Errorf("unsupported xattr name %q", name)
}

func xattrShortName(name string) (string, error) {
	for _, p := range []string{"security.", "trusted.", "user.", "system."} {
		if strings.HasPrefix(name, p) {
			return name[len(p):], nil
		}
	}
	return "", fmt.Errorf("unsupported xattr name %q", name)
}

// buildXattrList converts a file's xattrs into the on-disk list,
// sorted by name for determinism.
func buildXattrList(xattrs map[string][]byte) ([]xfsAttr, error) {
	if len(xattrs) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(xattrs))
	for n := range xattrs {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]xfsAttr, 0, len(names))
	for _, full := range names {
		flags, err := xattrFlagsFor(full)
		if err != nil {
			return nil, err
		}
		short, err := xattrShortName(full)
		if err != nil {
			return nil, err
		}
		// Shortform entries store the name and value lengths in single
		// bytes (xfs_attr_sf_entry: __u8 namelen, __u8 valuelen).
		// Longer values would wrap those bytes and corrupt the fork.
		if len(short) > 255 {
			return nil, fmt.Errorf("xattr %q: name is %d bytes after the namespace prefix; shortform attribute names are limited to 255 bytes", full, len(short))
		}
		v := xattrs[full]
		if len(v) > 255 {
			return nil, fmt.Errorf("xattr %q: value is %d bytes; shortform attribute values are limited to 255 bytes", full, len(v))
		}
		// On-disk shortform entries carry namespace flags only;
		// LOCAL is an in-memory concept (see xfs_attr_shortform_verify).
		out = append(out, xfsAttr{Name: short, Value: v, Flags: flags})
	}
	return out, nil
}

// serializeSfattr renders the local attribute fork.
func serializeSfattr(attrs []xfsAttr) []byte {
	totsize := 4
	for _, a := range attrs {
		totsize += 3 + len(a.Name) + len(a.Value)
	}
	buf := make([]byte, 0, totsize)
	var tmp [4]byte
	putBE16(tmp[:], 0, uint16(totsize))
	tmp[2] = byte(len(attrs))
	tmp[3] = 0
	buf = append(buf, tmp[:]...)
	for _, a := range attrs {
		buf = append(buf, byte(len(a.Name)), byte(len(a.Value)), a.Flags)
		buf = append(buf, a.Name...)
		buf = append(buf, a.Value...)
	}
	return buf
}

func decodeSfattr(b []byte) ([]xfsAttr, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("attr fork truncated")
	}
	totsize := u16be(b, 0)
	count := int(b[2])
	if int(totsize) > len(b) {
		return nil, fmt.Errorf("attr totsize %d exceeds fork (%d bytes)", totsize, len(b))
	}
	off := 4
	var out []xfsAttr
	for i := 0; i < count; i++ {
		if off+3 > len(b) {
			return nil, fmt.Errorf("attr entry %d truncated", i)
		}
		nameLen, valueLen, flags := int(b[off]), int(b[off+1]), b[off+2]
		off += 3
		if off+nameLen+valueLen > len(b) {
			return nil, fmt.Errorf("attr entry %d name/value truncated", i)
		}
		name := string(b[off : off+nameLen])
		off += nameLen
		value := append([]byte(nil), b[off:off+valueLen]...)
		off += valueLen
		out = append(out, xfsAttr{Name: name, Value: value, Flags: flags})
	}
	return out, nil
}

// xfsExtent is one bmbt extent record.
type xfsExtent struct {
	StartOff   uint64 // file offset in blocks
	StartBlock uint64 // absolute fsblock
	BlockCount uint64
	Unwritten  bool
}

func encodeExtent(e xfsExtent) [16]byte {
	var rec [16]byte
	l0 := uint64(0)
	if e.Unwritten {
		l0 |= 1 << 63
	}
	l0 |= (e.StartOff & ((1 << 54) - 1)) << 9
	l0 |= e.StartBlock >> 43
	l1 := (e.StartBlock & ((1 << 43) - 1)) << 21
	l1 |= e.BlockCount & ((1 << 21) - 1)
	putBE64(rec[:], 0, l0)
	putBE64(rec[:], 8, l1)
	return rec
}

func decodeExtent(rec []byte) xfsExtent {
	l0 := u64be(rec, 0)
	l1 := u64be(rec, 8)
	return xfsExtent{
		Unwritten:  l0>>63 == 1,
		StartOff:   (l0 >> 9) & ((1 << 54) - 1),
		StartBlock: ((l0 & 0x1ff) << 43) | (l1 >> 21),
		BlockCount: l1 & ((1 << 21) - 1),
	}
}

// xfsInode is the emission plan for one inode.
type xfsInode struct {
	path       string // absolute path ("" for root)
	ino        uint64
	mode       uint16 // full st_mode (type bits included)
	nlink      uint32
	uid, gid   uint32
	isDir      bool
	isSymlink  bool
	linkTarget string
	fileSize   uint64
	nblocks    uint64
	extents    []xfsExtent
	format     uint8
	forkoff    int
	// attr fork
	attrs []xfsAttr
	// literal-area payload for format=LOCAL entries (symlinks, SF dirs)
	localData []byte
}

// encodeXFSIno renders the inode and computes its CRC.
func encodeXFSIno(n *xfsInode, uuid [16]byte) ([]byte, error) {
	buf := make([]byte, xfsInodeSize)
	putBE16(buf, 0x00, xfsDinodeMagic)
	putBE16(buf, 0x02, n.mode)
	buf[0x04] = 3 // di_version
	buf[0x05] = n.format
	putBE32(buf, 0x08, n.uid)
	putBE32(buf, 0x0c, n.gid)
	putBE32(buf, 0x10, n.nlink)
	// di_projid_lo/hi, di_v3_pad, timestamps: all zero (1970)
	putBE64(buf, 0x38, n.fileSize)
	putBE64(buf, 0x40, n.nblocks)
	// di_extsize = 0
	putBE32(buf, 0x4c, uint32(len(n.extents)))
	putBE16(buf, 0x50, 0) // di_anextents (no attrs in extents)
	// Fork geometry: the data fork takes the literal area minus the
	// 8-aligned attr fork at its tail. di_forkoff = data-fork byte size / 8
	// (0 when there is no attr fork). di_size must fit the data fork for
	// format=LOCAL; extents live in the data fork too.
	forkoff := 0
	// No attribute fork: mkfs.xfs still marks the attr fork as EXTENTS;
	// 0 (dev) triggers "bad attribute format" warnings in xfs_repair.
	aformat := uint8(xfsFmtExtents)
	if len(n.attrs) > 0 {
		attrSF := serializeSfattr(n.attrs)
		aAligned := (len(attrSF) + 7) &^ 7
		dataSize := xfsInodeSize - xfsInodeCoreSize - aAligned
		// The attr fork lives in the tail of the literal area:
		// forkoff*8 bytes of data fork before it. A fork that leaves
		// less than one 8-byte slot would make forkoff wrap to 0 (or
		// negative), marking the inode bad for the kernel and repair.
		if dataSize < 8 {
			return nil, fmt.Errorf("inode %d (%s): shortform attribute fork of %d bytes does not fit the %d-byte inode literal area", n.ino, n.path, aAligned, xfsInodeSize-xfsInodeCoreSize)
		}
		// data payload that must fit the data fork
		var pAligned int
		if n.format == xfsFmtLocal {
			pAligned = (len(n.localData) + 7) &^ 7
		} else {
			pAligned = (len(n.extents) * 16)
		}
		if pAligned > dataSize {
			return nil, fmt.Errorf("inode %d: data fork payload %d bytes exceeds available %d (attrs occupy %d)", n.ino, pAligned, dataSize, aAligned)
		}
		forkoff = dataSize / 8
		aformat = xfsFmtLocal
		// attr fork occupies the tail of the literal area
		copy(buf[xfsInodeSize-aAligned:], attrSF)
	}
	n.forkoff = forkoff
	buf[0x52] = uint8(forkoff)
	buf[0x53] = aformat
	// di_dmevmask, di_dmstate, di_flags: 0
	// di_gen = 0
	putBE32(buf, 0x60, 0xffffffff) // di_next_unlinked = NULLAGINO
	// di_changecount, di_lsn, di_flags2, di_cowextsize, di_pad2,
	// di_crtime: 0
	putBE64(buf, 0x98, n.ino)
	copy(buf[0xa0:0xb0], uuid[:])

	// Data fork.
	switch n.format {
	case xfsFmtLocal:
		copy(buf[xfsDataForkOffset:], n.localData)
	case xfsFmtExtents:
		for i, e := range n.extents {
			rec := encodeExtent(e)
			off := xfsDataForkOffset + i*16
			copy(buf[off:], rec[:])
		}
	}

	crc := crc32c(zeroInodeCRC(buf))
	putLE32(buf, 0x64, crc)
	return buf, nil
}

func zeroInodeCRC(b []byte) []byte {
	z := append([]byte(nil), b...)
	for i := 0; i < 4; i++ {
		z[0x64+i] = 0
	}
	return z
}

// decodeXFSIno parses and CRC-verifies a 512-byte inode.
func decodeXFSIno(buf []byte) (*xfsInode, error) {
	if len(buf) < xfsInodeSize {
		return nil, fmt.Errorf("inode truncated: %d bytes", len(buf))
	}
	if u16be(buf, 0) != xfsDinodeMagic {
		return nil, fmt.Errorf("not an inode (magic %#06x)", u16be(buf, 0))
	}
	stored := u32le(buf, 0x64)
	if got := crc32c(zeroInodeCRC(buf)); got != stored {
		return nil, fmt.Errorf("inode crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	n := &xfsInode{}
	n.mode = u16be(buf, 0x02)
	n.format = buf[0x05]
	n.uid = u32be(buf, 0x08)
	n.gid = u32be(buf, 0x0c)
	n.nlink = u32be(buf, 0x10)
	n.fileSize = u64be(buf, 0x38)
	n.nblocks = u64be(buf, 0x40)
	nextents := u32be(buf, 0x4c)
	n.forkoff = int(buf[0x52])
	dataForkSize := xfsInodeSize - xfsDataForkOffset
	if n.forkoff > 0 {
		dataForkSize = n.forkoff * 8
	}
	switch n.format {
	case xfsFmtLocal:
		if n.fileSize > uint64(dataForkSize) {
			return nil, fmt.Errorf("inode %d: local data size %d exceeds data fork (%d bytes)", u64be(buf, 0x98), n.fileSize, dataForkSize)
		}
		n.localData = append([]byte(nil), buf[xfsDataForkOffset:xfsDataForkOffset+n.fileSize]...)
	case xfsFmtExtents:
		for i := 0; i < int(nextents); i++ {
			off := xfsDataForkOffset + i*16
			if off+16 > xfsInodeSize {
				return nil, fmt.Errorf("extent %d out of literal area", i)
			}
			n.extents = append(n.extents, decodeExtent(buf[off:]))
		}
	case 0:
		// free inode slot in an allocated chunk (kernel only requires
		// magic/version/next_unlinked from the cluster verify)
	default:
		return nil, fmt.Errorf("inode %d: unsupported format %d", u64be(buf, 0x98), n.format)
	}
	if n.forkoff > 0 {
		attrStart := xfsDataForkOffset + n.forkoff*8
		attrs, err := decodeSfattr(buf[attrStart:])
		if err != nil {
			return nil, fmt.Errorf("inode %d: %w", u64be(buf, 0x98), err)
		}
		n.attrs = attrs
	}
	n.ino = u64be(buf, 0x98)
	return n, nil
}

func (n *xfsInode) isDirInode() bool     { return n.mode&0xf000 == 0o040000 }
func (n *xfsInode) isSymlinkInode() bool { return n.mode&0xf000 == 0o120000 }

// attrFullName maps a short-form attr back to its full xattr name.
func attrFullName(a xfsAttr) (string, error) {
	switch {
	case a.Flags&xfsAttrParent != 0:
		return "", fmt.Errorf("unexpected parent-pointer xattr %q", a.Name)
	case a.Flags&xfsAttrRoot != 0:
		return "trusted." + a.Name, nil
	case a.Flags&xfsAttrSecure != 0:
		return "security." + a.Name, nil
	default:
		return "user." + a.Name, nil
	}
}

// extent data fork capacity, in extents, for a 512-byte inode with no
// attr fork.
const xfsDataForkExtentCapacity = (xfsInodeSize - xfsDataForkOffset) / 16

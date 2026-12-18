package composefs

import (
	"encoding/binary"
	"fmt"
)

// Minimal EROFS xattr reader.
//
// EROFS stores extended attributes inline in the inode body (ibody) and/or
// in a shared xattr area. The on-disk formats (from the kernel's
// erofs_fs.h) are:
//
//	ibody header (12 bytes): h_name_filter(4), h_shared_count(1), reserved2(7),
//	                         h_shared_xattrs[] (4 bytes each)
//	inline entries after the shared id array, 4-aligned:
//	                         e_name_len(1), e_name_index(1), e_value_size(2),
//	                         e_name[], e_value[]
//	shared entries at xattr_blkaddr*blocksize + id*4, same entry layout.
//
// h_name_filter bit *set* means the attribute is NOT present; we do not
// emit filter bitmaps (no XATTR_FILTER feature), so a zero filter means
// everything present.

const (
	superOffset = 1024
)

const (
	xattrIndexUser            = 1
	xattrIndexPosixACLAccess  = 2
	xattrIndexPosixACLDefault = 3
	xattrIndexTrusted         = 4
	xattrIndexLustre          = 5
	xattrIndexSecurity        = 6
	xattrIndexSystem          = 7

	xattrLongPrefixMask = 0x7f
	xattrLongPrefix     = 0x80
)

var xattrIndexPrefix = map[uint8]string{
	xattrIndexUser:     "user.",
	xattrIndexTrusted:  "trusted.",
	xattrIndexLustre:   "lustre.",
	xattrIndexSecurity: "security.",
	xattrIndexSystem:   "system.",
}

type superblockInfo struct {
	magic         uint32
	featureCompat uint32
	blkszbits     uint8
	rootNID       uint16
	isizeBits     uint8
	blocksLo      uint32
	metaBlkaddr   uint32
	xattrBlkaddr  uint32
	inos          uint64
	epoch         uint64
}

func parseSuperblock(image []byte) (*superblockInfo, error) {
	if uint64(len(image)) < superOffset+144 {
		return nil, fmt.Errorf("erofs image too small: %d bytes", len(image))
	}
	sb := image[superOffset:]
	s := &superblockInfo{
		magic:         binary.LittleEndian.Uint32(sb[0x00:]),
		featureCompat: binary.LittleEndian.Uint32(sb[0x08:]),
		blkszbits:     sb[0x0c],
		rootNID:       binary.LittleEndian.Uint16(sb[0x0e:]),
		blocksLo:      binary.LittleEndian.Uint32(sb[0x24:]),
		metaBlkaddr:   binary.LittleEndian.Uint32(sb[0x28:]),
		xattrBlkaddr:  binary.LittleEndian.Uint32(sb[0x2c:]),
		inos:          binary.LittleEndian.Uint64(sb[0x10:]),
		epoch:         binary.LittleEndian.Uint64(sb[0x18:]),
	}
	if s.magic != 0xE0F5E1E2 {
		return nil, fmt.Errorf("not an erofs image (magic %#010x)", s.magic)
	}
	if s.blkszbits < 9 || s.blkszbits > 16 {
		return nil, fmt.Errorf("implausible blkszbits %d", s.blkszbits)
	}
	return s, nil
}

func (s *superblockInfo) blockSize() int64 { return int64(1) << s.blkszbits }

// xattrName reconstructs the full attribute name from an index + short name.
func xattrName(index uint8, short []byte) string {
	if index == xattrIndexPosixACLAccess {
		return "system.posix_acl_access"
	}
	if index == xattrIndexPosixACLDefault {
		return "system.posix_acl_default"
	}
	base := index & xattrLongPrefixMask
	if p, ok := xattrIndexPrefix[base]; ok {
		return p + string(short)
	}
	return fmt.Sprintf("index.%d.%s", index, short)
}

// parseXattrEntry parses one EROFS xattr entry at buf[pos]. Returns the
// full name, value, the offset of the next entry, and whether the entry
// parsed successfully.
func parseXattrEntry(buf []byte, pos int) (name string, value []byte, next int, ok bool) {
	end := len(buf)
	if pos+4 > end {
		return "", nil, pos, false
	}
	nameLen := int(buf[pos])
	index := buf[pos+1]
	valueSize := int(binary.LittleEndian.Uint16(buf[pos+2:]))
	p := pos + 4
	if p+nameLen+valueSize > end {
		return "", nil, pos, false
	}
	name = xattrName(index, buf[p:p+nameLen])
	p += nameLen
	value = append([]byte(nil), buf[p:p+valueSize]...)
	p += valueSize
	// entries are 4-aligned relative to the start of the entries area;
	// caller passes buf already positioned at the entries area, so align
	// relative to buf... but we don't know buf's base offset here. Align
	// relative to zero for inline (buf starts at entries) — for shared
	// xattrs the alignment is relative to the shared area start, which is
	// also 4-aligned in practice.
	if rem := p % 4; rem != 0 {
		p += 4 - rem
	}
	return name, value, p, true
}

// readInodeXattrs parses the inline and shared xattrs of the inode at
// nid. image must contain the full EROFS image.
func readInodeXattrs(image []byte, sb *superblockInfo, nid uint64) (map[string][]byte, error) {
	off := uint64(sb.metaBlkaddr)*uint64(sb.blockSize()) + nid*32
	if off+32 > uint64(len(image)) {
		return nil, fmt.Errorf("inode %d out of image bounds", nid)
	}
	iformat := binary.LittleEndian.Uint16(image[off:])
	isize := uint64(32)
	if iformat&1 == 1 {
		isize = 64
	}
	icount := binary.LittleEndian.Uint16(image[off+2:])
	if icount == 0 {
		return nil, nil
	}
	ib := off + isize
	// ibody size = 12 + 4*(icount-1)
	ibSize := uint64(12 + 4*uint64(icount-1))
	if ib+ibSize > uint64(len(image)) {
		return nil, fmt.Errorf("inode %d xattr ibody out of bounds", nid)
	}
	sharedCount := int(image[ib+4])
	if sharedCount > int(icount) || 12+uint64(sharedCount)*4 > ibSize {
		return nil, fmt.Errorf("inode %d: implausible shared xattr count %d", nid, sharedCount)
	}
	sharedIDs := make([]uint32, 0, sharedCount)
	for i := 0; i < sharedCount; i++ {
		sharedIDs = append(sharedIDs, binary.LittleEndian.Uint32(image[ib+12+uint64(i)*4:]))
	}

	out := map[string][]byte{}
	// inline entries follow the shared id array
	inlineStart := ib + 12 + uint64(sharedCount)*4
	inlineEnd := ib + ibSize
	pos := int(inlineStart)
	for pos < int(inlineEnd) {
		name, value, next, ok := parseXattrEntry(image, pos)
		if !ok {
			return nil, fmt.Errorf("inode %d: corrupt inline xattr at %d", nid, pos)
		}
		if name == "" {
			return nil, fmt.Errorf("inode %d: empty xattr entry at %d", nid, pos)
		}
		out[name] = value
		pos = next
	}
	// shared entries live at xattr_blkaddr*blocksize + id*4
	for _, id := range sharedIDs {
		spos := uint64(sb.xattrBlkaddr)*uint64(sb.blockSize()) + uint64(id)*4
		if spos >= uint64(len(image)) {
			return nil, fmt.Errorf("inode %d: shared xattr id %d out of bounds", nid, id)
		}
		name, value, _, ok := parseXattrEntry(image, int(spos))
		if !ok || name == "" {
			return nil, fmt.Errorf("inode %d: corrupt shared xattr id %d", nid, id)
		}
		out[name] = value
	}
	return out, nil
}

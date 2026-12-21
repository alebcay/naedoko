package disk

import (
	"fmt"
	"math/bits"
	"sort"
)

// XFS directory encoding: shortform (inline in the inode), single
// block (XDB3), leaf (XDD3 data blocks + one LEAF1 block) and node
// (XDD3 data blocks + LEAFN blocks + a node btree root block). All
// v3 (CRC) structures; names carry a filetype byte; directory
// addresses are stored in units of 8 bytes.

// xfsDirHash computes the XFS directory hash (rolling hash, 7-bit
// rotate per byte), verified against the reference image.
func xfsDirHash(name string) uint32 {
	var h uint32
	for i := 0; i < len(name); i++ {
		h = bits.RotateLeft32(h, 7)
		h ^= uint32(name[i])
	}
	return h
}

// xfsDirEntry is one directory entry for encoding.
type xfsDirEntry struct {
	Name  string
	Ino   uint64
	Ftype uint8
}

// dirDataEntsize is the on-disk size of a data-block entry:
// round_up(ino(8) + namelen(1) + name + ftype(1) + tag(2), 8).
func dirDataEntsize(nameLen int) int {
	return int((uint64(nameLen) + 12 + 7) &^ 7)
}

// sfEntsize is the on-disk size of a shortform entry:
// namelen(1) + offset(2) + name + ftype(1) + ino(4 or 8).
func sfEntsize(nameLen int, i8 bool) int {
	n := nameLen + 4
	if i8 {
		n += 8
	} else {
		n += 4
	}
	return n
}

// sfSize is the total size of a shortform directory.
func sfSize(entries []xfsDirEntry, i8 bool) int {
	size := 2 // count + i8count
	if i8 {
		size += 8
	} else {
		size += 4
	}
	for _, e := range entries {
		size += sfEntsize(len(e.Name), i8)
	}
	return size
}

// sfOffsetBase is the first entry offset in a shortform directory
// (past the implicit "." and ".." data entries).
const sfOffsetBase = 96

// encodeShortformDir renders a shortform directory. i8count is
// selected automatically from the inode numbers.
func encodeShortformDir(entries []xfsDirEntry, parent uint64) []byte {
	i8 := parent > 0xffffffff
	for _, e := range entries {
		if e.Ino > 0xffffffff {
			i8 = true
		}
	}
	sf := make([]byte, 0, sfSize(entries, i8))
	sf = append(sf, byte(len(entries)), boolByte(i8))
	var tmp [8]byte
	if i8 {
		putBE64(tmp[:], 0, parent)
		sf = append(sf, tmp[:]...)
	} else {
		putBE32(tmp[:], 0, uint32(parent))
		sf = append(sf, tmp[:4]...)
	}
	offset := uint64(sfOffsetBase)
	for _, e := range entries {
		sf = append(sf, byte(len(e.Name)))
		var off2 [2]byte
		putBE16(off2[:], 0, uint16(offset))
		sf = append(sf, off2[:]...)
		sf = append(sf, e.Name...)
		sf = append(sf, e.Ftype)
		if i8 {
			var ino [8]byte
			putBE64(ino[:], 0, e.Ino)
			sf = append(sf, ino[:]...)
		} else {
			var ino [4]byte
			putBE32(ino[:], 0, uint32(e.Ino))
			sf = append(sf, ino[:]...)
		}
		offset += uint64(dirDataEntsize(len(e.Name)))
	}
	return sf
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// decodeShortformDir parses a shortform directory (used by VerifyXFSImage).
func decodeShortformDir(b []byte) (parent uint64, entries []xfsDirEntry, err error) {
	if len(b) < 3 {
		return 0, nil, fmt.Errorf("shortform dir too small")
	}
	count := int(b[0])
	i8 := b[1] != 0
	off := 2
	if i8 {
		if len(b) < off+8 {
			return 0, nil, fmt.Errorf("shortform dir truncated at parent")
		}
		parent = u64be(b, off)
		off += 8
	} else {
		if len(b) < off+4 {
			return 0, nil, fmt.Errorf("shortform dir truncated at parent")
		}
		parent = uint64(u32be(b, off))
		off += 4
	}
	for i := 0; i < count; i++ {
		if off+3 > len(b) {
			return 0, nil, fmt.Errorf("shortform entry %d truncated", i)
		}
		nameLen := int(b[off])
		_ = u16be(b, off+1) // offset, checked monotonic by caller if needed
		off += 3
		if off+nameLen > len(b) {
			return 0, nil, fmt.Errorf("shortform entry %d name truncated", i)
		}
		name := string(b[off : off+nameLen])
		off += nameLen
		if off+1 > len(b) {
			return 0, nil, fmt.Errorf("shortform entry %d ftype truncated", i)
		}
		ftype := b[off]
		off++
		var ino uint64
		if i8 {
			if off+8 > len(b) {
				return 0, nil, fmt.Errorf("shortform entry %d ino truncated", i)
			}
			ino = u64be(b, off)
			off += 8
		} else {
			if off+4 > len(b) {
				return 0, nil, fmt.Errorf("shortform entry %d ino truncated", i)
			}
			ino = uint64(u32be(b, off))
			off += 4
		}
		entries = append(entries, xfsDirEntry{Name: name, Ino: ino, Ftype: ftype})
	}
	return parent, entries, nil
}

// --- data blocks (XDD3 / XDB3) ---

// dir3BlkHdr renders the shared v3 directory block header.
func encodeDir3BlkHdr(magic uint32, blknoBytes uint64, owner uint64, uuid [16]byte) []byte {
	b := make([]byte, 48)
	putBE32(b, 0x00, magic)
	// crc at 0x04, finalized by the caller
	putBE64(b, 0x08, blknoBytes)
	// lsn at 0x10 = 0
	copy(b[0x18:0x28], uuid[:])
	putBE64(b, 0x28, owner)
	return b
}

func finalizeDir3Block(block []byte) {
	putLE32(block, 4, crc32c(block)) // crc field is already zeroed
}

// dir3DataHdr renders the XDD3/XDB3 header: 48-byte block header +
// bestfree[3] + pad.
func encodeDir3DataHdr(magic uint32, blknoBytes uint64, owner uint64, uuid [16]byte, bestfree [3][2]uint16) []byte {
	b := make([]byte, 64)
	copy(b, encodeDir3BlkHdr(magic, blknoBytes, owner, uuid))
	for i, bf := range bestfree {
		putBE16(b, 0x30+i*4, bf[0])
		putBE16(b, 0x32+i*4, bf[1])
	}
	// pad at 0x3c = 0
	return b
}

// encodeDirDataEntry renders one active entry at the given block
// offset; the tag goes at the very end of the 8-aligned slot.
func encodeDirDataEntry(e xfsDirEntry, offset int) []byte {
	size := dirDataEntsize(len(e.Name))
	b := make([]byte, size)
	putBE64(b, 0, e.Ino)
	b[8] = byte(len(e.Name))
	copy(b[9:], e.Name)
	b[9+len(e.Name)] = e.Ftype
	putBE16(b, size-2, uint16(offset))
	return b
}

// encodeDirDataUnused renders the free-space marker for a data block.
func encodeDirDataUnused(offset, length int) []byte {
	b := make([]byte, length)
	putBE16(b, 0, 0xffff) // XFS_DIR2_DATA_FREE_TAG
	putBE16(b, 2, uint16(length))
	putBE16(b, length-2, uint16(offset))
	return b
}

func hashSortedEntries(entries []xfsDirEntry) []xfsDirEntry {
	out := append([]xfsDirEntry(nil), entries...)
	sort.SliceStable(out, func(i, j int) bool {
		hi, hj := xfsDirHash(out[i].Name), xfsDirHash(out[j].Name)
		if hi == hj {
			return out[i].Name < out[j].Name
		}
		return hi < hj
	})
	return out
}

// dirDataBlock is a packed XDD3 data block.
type dirDataBlock struct {
	data     []byte // 4 KiB, CRC finalized
	bestfree [3][2]uint16
	firstdb  uint64 // dblock index (0-based) of this block within the dir
}

// packDirDataBlocks packs entries (in the order given) into XDD3 data
// blocks. absBlockBase is the absolute filesystem block of the first
// data block, used only for the blkno header fields; pass 0 for a
// size-count pass.
func packDirDataBlocks(entries []xfsDirEntry, owner uint64, uuid [16]byte, absBlockBase uint64) ([]*dirDataBlock, []dirPlacement, error) {
	var blocks []*dirDataBlock
	placements := make([]dirPlacement, len(entries))
	cur := &dirDataBlock{data: make([]byte, 4096)}
	curIndex := 0
	off := 64
	for i, e := range entries {
		size := dirDataEntsize(len(e.Name))
		// A single entry must fit one block; copy() would otherwise
		// silently truncate it and desynchronize the block parser.
		if 64+size > 4096 {
			return nil, nil, fmt.Errorf("directory entry %q does not fit a data block: encoded size %d bytes", e.Name, size)
		}
		if off+size > 4096 {
			blocks = append(blocks, finishDirDataBlock(cur, curIndex, off, owner, uuid, absBlockBase, xfsDir3DataMagic))
			cur = &dirDataBlock{data: make([]byte, 4096)}
			curIndex++
			off = 64
		}
		copy(cur.data[off:], encodeDirDataEntry(e, off))
		placements[i] = dirPlacement{db: uint64(curIndex), offset: uint64(off)}
		off += size
	}
	return append(blocks, finishDirDataBlock(cur, curIndex, off, owner, uuid, absBlockBase, xfsDir3DataMagic)), placements, nil
}

func finishDirDataBlock(b *dirDataBlock, index, endOff int, owner uint64, uuid [16]byte, absBlockBase uint64, magic uint32) *dirDataBlock {
	b.firstdb = uint64(index)
	b.bestfree = [3][2]uint16{}
	if free := 4096 - endOff; free >= 8 {
		copy(b.data[endOff:], encodeDirDataUnused(endOff, free))
		b.bestfree[0] = [2]uint16{uint16(endOff), uint16(free)}
	}
	hdr := encodeDir3DataHdr(magic, (absBlockBase+uint64(index))*8, owner, uuid, b.bestfree)
	copy(b.data, hdr)
	finalizeDir3Block(b.data)
	return b
}

// dirPlacement records where an entry landed.
type dirPlacement struct {
	db     uint64
	offset uint64
}

type dirLeafEntry struct {
	hash uint32
	addr uint32
}

// leafEntriesFor maps each entry to its hash and dataptr and returns
// them sorted by hash (ties broken by name for determinism).
func leafEntriesFor(entries []xfsDirEntry, placements []dirPlacement) []dirLeafEntry {
	out := make([]dirLeafEntry, len(entries))
	for i, e := range entries {
		out[i] = dirLeafEntry{
			hash: xfsDirHash(e.Name),
			addr: uint32((placements[i].db*4096 + placements[i].offset) >> 3),
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].hash == out[j].hash {
			return false
		}
		return out[i].hash < out[j].hash
	})
	return out
}

const dirLeafNMax = (4096 - 64) / 8 // 504 entries per LEAFN block

// dirFreeBestsMax is the number of bests entries one XDF3 free-index
// block holds: (blocksize - sizeof(xfs_dir3_free_hdr)) / 2 = 2016 for a
// 4096-byte block. The kernel derives the same value (xfs_da_mount:
// geo->free_max_bests) and maps data block db to free block
// XFS_DIR2_FREE_OFFSET + db/dirFreeBestsMax at index db%dirFreeBestsMax
// (xfs_dir2_db_to_fdb / xfs_dir2_db_to_fdindex), requiring
// hdr.firstdb == k*dirFreeBestsMax for free block k
// (xfs_dir3_free_header_check).
const dirFreeBestsMax = (xfsBlockSize - 64) / 2

const dirLeaf1TailReserve = 4 // bestcount BE32 at the very end

func leaf1Capacity(ndata int) int {
	return (4096 - 64 - dirLeaf1TailReserve - 2*ndata) / 8
}

func finalizeDa3Block(b []byte) {
	putLE32(b, 12, crc32c(b)) // crc field (bytes 12..16) is zero on fresh blocks
}

// errorDirTooBig signals that the directory does not fit the requested format.
var errorDirTooBig = fmt.Errorf("directory too big for shortform/block format")

// encodeDirBlockFormat renders a complete single-block directory
// (XDB3): data entries followed by the hash-sorted embedded leaf
// entries and the block tail. Returns errorDirTooBig if it does not fit.
func encodeDirBlockFormat(entries []xfsDirEntry, owner uint64, uuid [16]byte, absBlock uint64) ([]byte, error) {
	b := make([]byte, 4096)
	place := make([]int, len(entries))
	off := 64
	for i, e := range entries {
		pace := dirDataEntsize(len(e.Name))
		if off+pace > 4096 {
			return nil, errorDirTooBig
		}
		copy(b[off:], encodeDirDataEntry(e, off))
		place[i] = off
		off += pace
	}
	dataEnd := off
	type idxHash struct {
		idx  int
		hash uint32
	}
	sorted := make([]idxHash, len(entries))
	for i, e := range entries {
		sorted[i] = idxHash{i, xfsDirHash(e.Name)}
	}
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].hash < sorted[j].hash })
	leafBytes := 8 * len(sorted)
	leafStart := 4096 - 8 - leafBytes
	if leafStart < dataEnd {
		return nil, errorDirTooBig
	}
	bestfree := [3][2]uint16{}
	if leafStart-dataEnd >= 8 {
		copy(b[dataEnd:], encodeDirDataUnused(dataEnd, leafStart-dataEnd))
		bestfree[0] = [2]uint16{uint16(dataEnd), uint16(leafStart - dataEnd)}
	}
	for i, s := range sorted {
		putBE32(b, leafStart+i*8, s.hash)
		putBE32(b, leafStart+i*8+4, uint32(place[s.idx]>>3))
	}
	hdr := encodeDir3DataHdr(xfsDir3BlockMagic, absBlock*8, owner, uuid, bestfree)
	copy(b, hdr)
	putBE32(b, 4096-8, uint32(len(entries))) // count
	putBE32(b, 4096-4, 0)                    // stale
	finalizeDir3Block(b)
	return b, nil
}

// encodeDirLeafBlock renders a DA3 leaf block (LEAF1 or LEAFN).
// entries must already be hash-sorted. bests is non-nil iff isLeaf1.
func encodeDirLeafBlock(entries []dirLeafEntry, blknoBytes uint64, owner uint64, uuid [16]byte, forw, back uint32, isLeaf1 bool, bests []uint16) ([]byte, error) {
	// Belt and braces: entries start at 64 and, for LEAF1, the bests
	// tail (2 bytes per data block) plus bestcount end the block.
	tail := 0
	if isLeaf1 {
		tail = 4 + 2*len(bests)
	}
	if 64+len(entries)*8+tail > 4096 {
		return nil, fmt.Errorf("directory leaf block overflow: %d entries plus a %d-byte tail need %d bytes of one block", len(entries), tail, 64+len(entries)*8+tail)
	}
	b := make([]byte, 4096)
	putBE32(b, 0, forw)
	putBE32(b, 4, back)
	if isLeaf1 {
		putBE16(b, 8, xfsDir3Leaf1Magic)
	} else {
		putBE16(b, 8, xfsDir3LeafNMagic)
	}
	putBE16(b, 10, 0) // pad
	putBE64(b, 16, blknoBytes)
	// lsn at 24 = 0
	copy(b[32:48], uuid[:])
	putBE64(b, 48, owner)
	putBE16(b, 56, uint16(len(entries)))
	putBE16(b, 58, 0) // stale
	putBE32(b, 60, 0) // pad
	for i, e := range entries {
		putBE32(b, 64+i*8, e.hash)
		putBE32(b, 64+i*8+4, e.addr)
	}
	if isLeaf1 {
		// tail: bests (one BE16 per data block) + bestcount BE32
		base := 4096 - 4 - 2*len(bests)
		for i, v := range bests {
			putBE16(b, base+i*2, v)
		}
		putBE32(b, 4096-4, uint32(len(bests)))
	}
	finalizeDa3Block(b)
	return b, nil
}

// encodeDirNodeBlock renders a DA3 node block (the btree root).
// keys[i] is the lowest hash in child i; befores[i] is the child's
// dblock. level is 1 for the root above leaves.
func encodeDirNodeBlock(keys []dirLeafEntry, befores []uint32, blknoBytes uint64, owner uint64, uuid [16]byte, level uint16) ([]byte, error) {
	if 64+len(keys)*8 > 4096 {
		return nil, fmt.Errorf("directory node block overflow: %d keys exceed one block", len(keys))
	}
	b := make([]byte, 4096)
	// forw/back at 0/4 = 0: the root has no siblings
	putBE16(b, 8, xfsDir3NodeMagic)
	putBE16(b, 10, 0) // pad
	putBE64(b, 16, blknoBytes)
	// lsn at 24 = 0
	copy(b[32:48], uuid[:])
	putBE64(b, 48, owner)
	putBE16(b, 56, uint16(len(keys)))
	putBE16(b, 58, level)
	putBE32(b, 60, 0) // pad
	for i := range keys {
		putBE32(b, 64+i*8, keys[i].hash)
		putBE32(b, 64+i*8+4, befores[i])
	}
	finalizeDa3Block(b)
	return b, nil
}

// encodeDirFreeBlock renders an XDF3 free index block. firstdb is the
// data-block number of bests[0]; the kernel requires firstdb == k*
// dirFreeBestsMax for the k-th free block (xfs_dir3_free_header_check),
// and nvalid (== nused here) must not exceed dirFreeBestsMax.
func encodeDirFreeBlock(firstdb uint32, bests []uint16, blknoBytes uint64, owner uint64, uuid [16]byte) ([]byte, error) {
	if len(bests) > dirFreeBestsMax {
		return nil, fmt.Errorf("free index block overflow: %d bests exceed the %d-entry block", len(bests), dirFreeBestsMax)
	}
	b := make([]byte, 4096)
	putBE32(b, 0, xfsDir3FreeMagic)
	putBE64(b, 8, blknoBytes)
	// lsn at 16 = 0
	copy(b[24:40], uuid[:])
	putBE64(b, 40, owner)
	putBE32(b, 48, firstdb)
	putBE32(b, 52, uint32(len(bests))) // nvalid
	putBE32(b, 56, uint32(len(bests))) // nused
	putBE32(b, 60, 0)                  // pad
	for i, v := range bests {
		putBE16(b, 64+i*2, v)
	}
	finalizeDir3Block(b)
	return b, nil
}

// dirBestfrees extracts bestfree lengths from packed data blocks.
func dirBestfrees(blocks []*dirDataBlock) []uint16 {
	bests := make([]uint16, len(blocks))
	for i, b := range blocks {
		bests[i] = b.bestfree[0][1]
	}
	return bests
}

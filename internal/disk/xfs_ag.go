package disk

import (
	"fmt"
)

// XFS v5 allocation group headers. Each allocation group starts with a
// superblock copy in sector 0, the allocation group free space header
// (AGF) in sector 1, the allocation group inode header (AGI) in sector
// 2 and the AGFL in sector 3. All carry CRCs over the 512-byte sector
// with the crc field zeroed.

// xfsAGF is the allocation group free space header (sector 1).
type xfsAGF struct {
	Magicnum       uint32
	Versionnum     uint32
	Seqno          uint32
	Length         uint32
	BnoRoot        uint32
	CntRoot        uint32
	RmapRoot       uint32
	BnoLevel       uint32
	CntLevel       uint32
	RmapLevel      uint32
	FlFirst        uint32
	FlLast         uint32
	FlCount        uint32
	Freeblks       uint32
	Longest        uint32
	Btreeblks      uint32
	UUID           [16]byte
	RmapBlocks     uint32
	RefCountBlocks uint32
	RefCountRoot   uint32
	RefCountLevel  uint32
	LSN            uint64
	CRC            uint32
}

func (a *xfsAGF) encode() []byte {
	b := make([]byte, 512)
	putBE32(b, 0x00, a.Magicnum)
	putBE32(b, 0x04, a.Versionnum)
	putBE32(b, 0x08, a.Seqno)
	putBE32(b, 0x0c, a.Length)
	putBE32(b, 0x10, a.BnoRoot)
	putBE32(b, 0x14, a.CntRoot)
	putBE32(b, 0x18, a.RmapRoot)
	putBE32(b, 0x1c, a.BnoLevel)
	putBE32(b, 0x20, a.CntLevel)
	putBE32(b, 0x24, a.RmapLevel)
	putBE32(b, 0x28, a.FlFirst)
	putBE32(b, 0x2c, a.FlLast)
	putBE32(b, 0x30, a.FlCount)
	putBE32(b, 0x34, a.Freeblks)
	putBE32(b, 0x38, a.Longest)
	putBE32(b, 0x3c, a.Btreeblks)
	copy(b[0x40:0x50], a.UUID[:])
	putBE32(b, 0x50, a.RmapBlocks)
	putBE32(b, 0x54, a.RefCountBlocks)
	putBE32(b, 0x58, a.RefCountRoot)
	putBE32(b, 0x5c, a.RefCountLevel)
	putBE64(b, 0xd0, a.LSN)
	crc := crc32c(b)
	putLE32(b, 0xd8, crc)
	a.CRC = crc
	return b
}

func decodeXFSAGF(b []byte) (*xfsAGF, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("agf truncated: %d bytes", len(b))
	}
	if u32be(b, 0) != xfsAGFmagic {
		return nil, fmt.Errorf("not an agf (magic %#08x)", u32be(b, 0))
	}
	stored := u32le(b, 0xd8)
	zeroed := append([]byte(nil), b...)
	zeroed[0xd8], zeroed[0xd9], zeroed[0xda], zeroed[0xdb] = 0, 0, 0, 0
	if got := crc32c(zeroed); got != stored {
		return nil, fmt.Errorf("agf crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	a := &xfsAGF{}
	a.Magicnum = u32be(b, 0)
	a.Versionnum = u32be(b, 4)
	a.Seqno = u32be(b, 8)
	a.Length = u32be(b, 0x0c)
	a.BnoRoot = u32be(b, 0x10)
	a.CntRoot = u32be(b, 0x14)
	a.RmapRoot = u32be(b, 0x18)
	a.BnoLevel = u32be(b, 0x1c)
	a.CntLevel = u32be(b, 0x20)
	a.RmapLevel = u32be(b, 0x24)
	a.FlFirst = u32be(b, 0x28)
	a.FlLast = u32be(b, 0x2c)
	a.FlCount = u32be(b, 0x30)
	a.Freeblks = u32be(b, 0x34)
	a.Longest = u32be(b, 0x38)
	a.Btreeblks = u32be(b, 0x3c)
	copy(a.UUID[:], b[0x40:0x50])
	a.RmapBlocks = u32be(b, 0x50)
	a.RefCountBlocks = u32be(b, 0x54)
	a.RefCountRoot = u32be(b, 0x58)
	a.RefCountLevel = u32be(b, 0x5c)
	a.LSN = u64be(b, 0xd0)
	a.CRC = stored
	return a, nil
}

// xfsAGI is the allocation group inode header (sector 2).
type xfsAGI struct {
	Magicnum   uint32
	Versionnum uint32
	Seqno      uint32
	Length     uint32
	Count      uint32
	Root       uint32
	Level      uint32
	Freecount  uint32
	Newino     uint32
	Dirino     uint32
	Unlinked   [64]uint32
	UUID       [16]byte
	CRC        uint32
	Lsn        uint64
	FreeRoot   uint32
	FreeLevel  uint32
	Iblocks    uint32
	Fblocks    uint32
}

func (a *xfsAGI) encode() []byte {
	b := make([]byte, 512)
	putBE32(b, 0x00, a.Magicnum)
	putBE32(b, 0x04, a.Versionnum)
	putBE32(b, 0x08, a.Seqno)
	putBE32(b, 0x0c, a.Length)
	putBE32(b, 0x10, a.Count)
	putBE32(b, 0x14, a.Root)
	putBE32(b, 0x18, a.Level)
	putBE32(b, 0x1c, a.Freecount)
	putBE32(b, 0x20, a.Newino)
	putBE32(b, 0x24, a.Dirino)
	for i, v := range a.Unlinked {
		putBE32(b, 0x28+i*4, v)
	}
	copy(b[0x128:0x138], a.UUID[:])
	putBE64(b, 0x140, a.Lsn)
	putBE32(b, 0x148, a.FreeRoot)
	putBE32(b, 0x14c, a.FreeLevel)
	putBE32(b, 0x150, a.Iblocks)
	putBE32(b, 0x154, a.Fblocks)
	crc := crc32c(b)
	putLE32(b, 0x138, crc)
	a.CRC = crc
	return b
}

func decodeXFSAGI(b []byte) (*xfsAGI, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("agi truncated: %d bytes", len(b))
	}
	if u32be(b, 0) != xfsAGImagic {
		return nil, fmt.Errorf("not an agi (magic %#08x)", u32be(b, 0))
	}
	stored := u32le(b, 0x138)
	zeroed := append([]byte(nil), b...)
	zeroed[0x138], zeroed[0x139], zeroed[0x13a], zeroed[0x13b] = 0, 0, 0, 0
	if got := crc32c(zeroed); got != stored {
		return nil, fmt.Errorf("agi crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	a := &xfsAGI{}
	a.Magicnum = u32be(b, 0)
	a.Versionnum = u32be(b, 4)
	a.Seqno = u32be(b, 8)
	a.Length = u32be(b, 0x0c)
	a.Count = u32be(b, 0x10)
	a.Root = u32be(b, 0x14)
	a.Level = u32be(b, 0x18)
	a.Freecount = u32be(b, 0x1c)
	a.Newino = u32be(b, 0x20)
	a.Dirino = u32be(b, 0x24)
	for i := range a.Unlinked {
		a.Unlinked[i] = u32be(b, 0x28+i*4)
	}
	copy(a.UUID[:], b[0x128:0x138])
	a.CRC = stored
	a.Lsn = u64be(b, 0x140)
	a.FreeRoot = u32be(b, 0x148)
	a.FreeLevel = u32be(b, 0x14c)
	a.Iblocks = u32be(b, 0x150)
	a.Fblocks = u32be(b, 0x154)
	return a, nil
}

// xfsAGFL is the allocation group freelist (sector 3).
type xfsAGFL struct {
	Magicnum uint32
	Seqno    uint32
	UUID     [16]byte
	LSN      uint64
	CRC      uint32
	Blocks   [119]uint32
}

func (a *xfsAGFL) encode() []byte {
	b := make([]byte, 512)
	putBE32(b, 0x00, a.Magicnum)
	putBE32(b, 0x04, a.Seqno)
	copy(b[0x08:0x18], a.UUID[:])
	putBE64(b, 0x18, a.LSN)
	for i, v := range a.Blocks {
		putBE32(b, 0x24+i*4, v)
	}
	crc := crc32c(b)
	putLE32(b, 0x20, crc)
	a.CRC = crc
	return b
}

func decodeXFSAGFL(b []byte) (*xfsAGFL, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("agfl truncated: %d bytes", len(b))
	}
	if u32be(b, 0) != xfsAGFLmagic {
		return nil, fmt.Errorf("not an agfl (magic %#08x)", u32be(b, 0))
	}
	stored := u32le(b, 0x20)
	zeroed := append([]byte(nil), b...)
	zeroed[0x20], zeroed[0x21], zeroed[0x22], zeroed[0x23] = 0, 0, 0, 0
	if got := crc32c(zeroed); got != stored {
		return nil, fmt.Errorf("agfl crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	a := &xfsAGFL{}
	a.Magicnum = u32be(b, 0)
	a.Seqno = u32be(b, 4)
	copy(a.UUID[:], b[0x08:0x18])
	a.LSN = u64be(b, 0x18)
	a.CRC = stored
	for i := range a.Blocks {
		a.Blocks[i] = u32be(b, 0x24+i*4)
	}
	return a, nil
}

// xfsBtreeBlockV5 is the on-disk v5 short-form btree block header.
// Records follow the 56-byte header; the block CRC covers the full
// 4 KiB block with the crc field zeroed.
type xfsBtreeBlockV5 struct {
	Magic    uint32
	Level    uint16
	Numrecs  uint16
	Leftsib  uint32
	Rightsib uint32
	Block    uint64 // blkno, in 512-byte sectors
	LSN      uint64
	UUID     [16]byte
	Owner    uint32 // AG number (for AG btrees)
	CRC      uint32
}

const xfsBtreeV5HeaderLen = 56

// encodeBtreeBlockV5 renders a 4 KiB short-form btree block: the v5
// header, then records written by recWrite, then the CRC.
func encodeBtreeBlockV5(h xfsBtreeBlockV5, nrecs int, recWrite func(dst []byte)) []byte {
	b := make([]byte, xfsBlockSize)
	putBE32(b, 0x00, h.Magic)
	putBE16(b, 0x04, h.Level)
	putBE16(b, 0x06, uint16(nrecs))
	putBE32(b, 0x08, h.Leftsib)
	putBE32(b, 0x0c, h.Rightsib)
	putBE64(b, 0x10, h.Block)
	putBE64(b, 0x18, h.LSN)
	copy(b[0x20:0x30], h.UUID[:])
	putBE32(b, 0x30, h.Owner)
	// crc at 0x34, filled in below
	recWrite(b[xfsBtreeV5HeaderLen:])
	// The CRC covers the whole block with the crc field zeroed.
	putLE32(b, 0x34, crc32c(b))
	return b
}

// encodeInodeBtreeRoot renders a level-1 inobt root block in the
// short-form layout: the v5 header, then ALL keys (maxrecs x BE32),
// then ALL pointers (maxrecs x BE32). maxrecs for a 4 KiB v5 block is
// (4096-56)/(4+4) = 505.
func encodeInodeBtreeRoot(h xfsBtreeBlockV5, keys, ptrs []uint32) []byte {
	const maxrecs = (xfsBlockSize - xfsBtreeV5HeaderLen) / 8
	b := make([]byte, xfsBlockSize)
	putBE32(b, 0x00, h.Magic)
	putBE16(b, 0x04, h.Level)
	putBE16(b, 0x06, uint16(len(keys)))
	putBE32(b, 0x08, h.Leftsib)
	putBE32(b, 0x0c, h.Rightsib)
	putBE64(b, 0x10, h.Block)
	putBE64(b, 0x18, h.LSN)
	copy(b[0x20:0x30], h.UUID[:])
	putBE32(b, 0x30, h.Owner)
	base := xfsBtreeV5HeaderLen
	for i, k := range keys {
		putBE32(b, base+i*4, k)
	}
	ptrBase := base + maxrecs*4
	for i, p := range ptrs {
		putBE32(b, ptrBase+i*4, p)
	}
	putLE32(b, 0x34, crc32c(b))
	return b
}

func decodeBtreeBlockV5(b []byte) (xfsBtreeBlockV5, []byte, error) {
	var h xfsBtreeBlockV5
	if len(b) < xfsBlockSize {
		return h, nil, fmt.Errorf("btree block truncated: %d bytes", len(b))
	}
	stored := u32le(b, 0x34)
	zeroed := append([]byte(nil), b...)
	for i := 0; i < 4; i++ {
		zeroed[0x34+i] = 0
	}
	if got := crc32c(zeroed); got != stored {
		return h, nil, fmt.Errorf("btree block crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	h.Magic = u32be(b, 0x00)
	h.Level = u16be(b, 0x04)
	h.Numrecs = u16be(b, 0x06)
	h.Leftsib = u32be(b, 0x08)
	h.Rightsib = u32be(b, 0x0c)
	h.Block = u64be(b, 0x10)
	h.LSN = u64be(b, 0x18)
	copy(h.UUID[:], b[0x20:0x30])
	h.Owner = u32be(b, 0x30)
	h.CRC = stored
	return h, b[xfsBtreeV5HeaderLen:], nil
}

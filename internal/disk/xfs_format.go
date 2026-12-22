package disk

import (
	"encoding/binary"
	"fmt"
)

// CRC-32C (Castagnoli), as used by XFS v5 metadata CRCs. The on-disk
// convention is a little-endian field inside the block, zeroed before
// hashing (see XFS documentation "Metadata CRCs").
var crc32cTable [256]uint32

func init() {
	const poly = 0x82F63B78
	for i := 0; i < 256; i++ {
		c := uint32(i)
		for j := 0; j < 8; j++ {
			if c&1 != 0 {
				c = (c >> 1) ^ poly
			} else {
				c >>= 1
			}
		}
		crc32cTable[i] = c
	}
}

// verifyCRC checks the v5 CRC of an xfs block: the stored crc32c at
// off, computed over the block with those four bytes zeroed. what
// names the block in the error.
func verifyCRC(b []byte, off int, what string) error {
	stored := u32le(b, off)
	zeroed := append([]byte(nil), b...)
	zeroed[off], zeroed[off+1], zeroed[off+2], zeroed[off+3] = 0, 0, 0, 0
	if got := crc32c(zeroed); got != stored {
		return fmt.Errorf("%s crc mismatch: stored %#010x computed %#010x", what, stored, got)
	}
	return nil
}

func crc32c(data []byte) uint32 {
	crc := uint32(0xFFFFFFFF)
	for _, b := range data {
		crc = crc32cTable[(crc^uint32(b))&0xFF] ^ (crc >> 8)
	}
	return crc ^ 0xFFFFFFFF
}

func putLE32(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
func putBE16(b []byte, off int, v uint16) { binary.BigEndian.PutUint16(b[off:], v) }
func putBE32(b []byte, off int, v uint32) { binary.BigEndian.PutUint32(b[off:], v) }
func putBE64(b []byte, off int, v uint64) { binary.BigEndian.PutUint64(b[off:], v) }

func u16be(b []byte, off int) uint16 { return binary.BigEndian.Uint16(b[off:]) }
func u32be(b []byte, off int) uint32 { return binary.BigEndian.Uint32(b[off:]) }
func u64be(b []byte, off int) uint64 { return binary.BigEndian.Uint64(b[off:]) }
func u32le(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }

const (
	xfsBlockSize      = 4096
	xfsInodesPerBlock = 8  // 512-byte inodes
	xfsInodesPerChunk = 64 // XFS inode allocation chunk

	// xfsAGCount is 1: the filesystem declares a single allocation
	// group that spans the whole disk. The kernel decodes a
	// filesystem block as (agno << sb_agblklog) | agbno and rejects
	// any block whose agbno reaches sb_agblocks, so one AG makes the
	// writer's linear block numbering valid for every block. mkfs.xfs
	// uses the same geometry for small filesystems.
	xfsAGCount = 1

	xfsLogBlocks = 1024 // 4 MiB internal log, all zeros (mounts fine)

	xfsSBMagic   = 0x58465342 // 'XFSB'
	xfsAGFmagic  = 0x58414746 // 'XAGF'
	xfsAGImagic  = 0x58414749 // 'XAGI'
	xfsAGFLmagic = 0x5841464c // 'XAFL'

	xfsABTBMagic = 0x41423342 // 'AB3B' bnobt (v5)
	xfsABTCMagic = 0x41423343 // 'AB3C' cntbt (v5)
	xfsIBTMagic  = 0x49414233 // 'IAB3' inobt (v5)

	xfsDinodeMagic = 0x494e // 'IN'

	xfsFmtLocal   = 1
	xfsFmtExtents = 2

	xfsFtRegFile = 1
	xfsFtDir     = 2
	xfsFtSymlink = 7

	// Superblock feature bits. META_UUID moves the metadata UUID into
	// sb_meta_uuid; without it, sb_meta_uuid is unused and must stay
	// zero. Rmapbt and reflink live in features_ro_compat and decide
	// whether agf_btreeblks counts any blocks.
	xfsFeatIncompatMetaUUID = 0x4
	xfsFeatRORmapbt         = 0x2
	xfsFeatROReflink        = 0x4

	xfsNullAgBlock = 0xffffffff

	// xfsDirNodeDBlock is the dblock (in filesystem blocks) at which a
	// node-format directory's btree root lives, and xfsDirFreeDBlock is
	// where its free index blocks live (XFS_DIR2_LEAF_OFFSET and
	// XFS_DIR2_FREE_OFFSET for 4 KiB blocks).
	xfsDirLeafDBlock = 8388608
	xfsDirFreeDBlock = 16777216

	xfsDir3BlockMagic = 0x58444233 // XDB3: single-block directory
	xfsDir3DataMagic  = 0x58444433 // XDD3: data block (multiblock dirs)
	xfsDir3FreeMagic  = 0x58444633 // XDF3: free index block
	xfsDir3NodeMagic  = 0x3ebe     // DA3 node block
	xfsDir3Leaf1Magic = 0x3df1     // DA3 single leaf block
	xfsDir3LeafNMagic = 0x3dff     // DA3 multi leaf block

	// Directory addresses are stored in units of 8 bytes.
	xfsDirAddrShift = 3
)

// xfsSuperBlock is the on-disk representation of the superblock. All
// integers are big-endian on disk except sb_crc, which is
// little-endian. The layout matches the struct the reference mkfs.xfs
// produces; verified field-by-field against a real filesystem image.
type xfsSuperBlock struct {
	Magicnum            uint32
	Blocksize           uint32
	Dblocks             uint64
	Rblocks             uint64
	Rextents            uint64
	UUID                [16]byte
	Logstart            uint64
	Rootino             uint64
	Rbmino              uint64
	Rsumino             uint64
	Rextsize            uint32
	Agblocks            uint32
	Agcount             uint32
	Rbmblocks           uint32
	Logblocks           uint32
	Versionnum          uint16
	Sectsize            uint16
	Inodesize           uint16
	Inopb               uint16
	Fname               [12]byte
	Blocklog            uint8
	Sectlog             uint8
	Inodelog            uint8
	InopbLog            uint8
	Agblklog            uint8
	Rextslog            uint8
	Inprogress          uint8
	ImaxPct             uint8
	Icount              uint64
	Ifree               uint64
	Fdblocks            uint64
	Frextents           uint64
	Uquotino            uint64
	Gquotino            uint64
	Qflags              uint16
	Flags               uint8
	SharedVn            uint8
	InoAlign            uint32
	Unit                uint32
	Width               uint32
	DirBlkLog           uint8
	LogSectLog          uint8
	LogSectSize         uint16
	Logsunit            uint32
	Features2           uint32
	BadFeatures2        uint32
	FeaturesCompat      uint32
	FeaturesROCompat    uint32
	FeaturesIncompat    uint32
	FeaturesLogIncompat uint32
	CRC                 uint32
	SpinoAlign          uint32
	Pquotino            uint64
	LSN                 uint64
	MetaUUID            [16]byte
}

func (sb *xfsSuperBlock) encode() []byte {
	b := make([]byte, 512)
	putBE32(b, 0x00, sb.Magicnum)
	putBE32(b, 0x04, sb.Blocksize)
	putBE64(b, 0x08, sb.Dblocks)
	putBE64(b, 0x10, sb.Rblocks)
	putBE64(b, 0x18, sb.Rextents)
	copy(b[0x20:0x30], sb.UUID[:])
	putBE64(b, 0x30, sb.Logstart)
	putBE64(b, 0x38, sb.Rootino)
	putBE64(b, 0x40, sb.Rbmino)
	putBE64(b, 0x48, sb.Rsumino)
	putBE32(b, 0x50, sb.Rextsize)
	putBE32(b, 0x54, sb.Agblocks)
	putBE32(b, 0x58, sb.Agcount)
	putBE32(b, 0x5c, sb.Rbmblocks)
	putBE32(b, 0x60, sb.Logblocks)
	putBE16(b, 0x64, sb.Versionnum)
	putBE16(b, 0x66, sb.Sectsize)
	putBE16(b, 0x68, sb.Inodesize)
	putBE16(b, 0x6a, sb.Inopb)
	copy(b[0x6c:0x78], sb.Fname[:])
	b[0x78] = sb.Blocklog
	b[0x79] = sb.Sectlog
	b[0x7a] = sb.Inodelog
	b[0x7b] = sb.InopbLog
	b[0x7c] = sb.Agblklog
	b[0x7d] = sb.Rextslog
	b[0x7e] = sb.Inprogress
	b[0x7f] = sb.ImaxPct
	putBE64(b, 0x80, sb.Icount)
	putBE64(b, 0x88, sb.Ifree)
	putBE64(b, 0x90, sb.Fdblocks)
	putBE64(b, 0x98, sb.Frextents)
	putBE64(b, 0xa0, sb.Uquotino)
	putBE64(b, 0xa8, sb.Gquotino)
	putBE16(b, 0xb0, sb.Qflags)
	b[0xb2] = sb.Flags
	b[0xb3] = sb.SharedVn
	putBE32(b, 0xb4, sb.InoAlign)
	putBE32(b, 0xb8, sb.Unit)
	putBE32(b, 0xbc, sb.Width)
	b[0xc0] = sb.DirBlkLog
	b[0xc1] = sb.LogSectLog
	putBE16(b, 0xc2, sb.LogSectSize)
	putBE32(b, 0xc4, sb.Logsunit)
	putBE32(b, 0xc8, sb.Features2)
	putBE32(b, 0xcc, sb.BadFeatures2)
	putBE32(b, 0xd0, sb.FeaturesCompat)
	putBE32(b, 0xd4, sb.FeaturesROCompat)
	putBE32(b, 0xd8, sb.FeaturesIncompat)
	putBE32(b, 0xdc, sb.FeaturesLogIncompat)
	putBE32(b, 0xe4, sb.SpinoAlign)
	putBE64(b, 0xe8, sb.Pquotino)
	putBE64(b, 0xf0, sb.LSN)
	copy(b[0xf8:0x108], sb.MetaUUID[:])
	putBE64(b, 0x108, 0) // metadirino
	putBE32(b, 0x110, 0) // rgcount
	putBE32(b, 0x114, 0) // rgextents
	b[0x118] = 0         // rgblklog
	putBE64(b, 0x120, 0) // rtstart
	putBE64(b, 0x128, 0) // rtreserved
	sb.CRC = crc32c(b)
	putLE32(b, 0xe0, sb.CRC)
	return b
}

func decodeXFSSuperBlock(b []byte) (*xfsSuperBlock, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("xfs superblock truncated: %d bytes", len(b))
	}
	if u32be(b, 0x00) != xfsSBMagic {
		return nil, fmt.Errorf("not an xfs superblock (magic %#010x)", u32be(b, 0x00))
	}
	if err := verifyCRC(b, 0xe0, "superblock"); err != nil {
		return nil, err
	}
	sb := &xfsSuperBlock{}
	sb.Magicnum = u32be(b, 0x00)
	sb.Blocksize = u32be(b, 0x04)
	sb.Dblocks = u64be(b, 0x08)
	sb.Rblocks = u64be(b, 0x10)
	sb.Rextents = u64be(b, 0x18)
	copy(sb.UUID[:], b[0x20:0x30])
	sb.Logstart = u64be(b, 0x30)
	sb.Rootino = u64be(b, 0x38)
	sb.Rbmino = u64be(b, 0x40)
	sb.Rsumino = u64be(b, 0x48)
	sb.Rextsize = u32be(b, 0x50)
	sb.Agblocks = u32be(b, 0x54)
	sb.Agcount = u32be(b, 0x58)
	sb.Rbmblocks = u32be(b, 0x5c)
	sb.Logblocks = u32be(b, 0x60)
	sb.Versionnum = u16be(b, 0x64)
	sb.Sectsize = u16be(b, 0x66)
	sb.Inodesize = u16be(b, 0x68)
	sb.Inopb = u16be(b, 0x6a)
	copy(sb.Fname[:], b[0x6c:0x78])
	sb.Blocklog = b[0x78]
	sb.Sectlog = b[0x79]
	sb.Inodelog = b[0x7a]
	sb.InopbLog = b[0x7b]
	sb.Agblklog = b[0x7c]
	sb.Rextslog = b[0x7d]
	sb.Inprogress = b[0x7e]
	sb.ImaxPct = b[0x7f]
	sb.Icount = u64be(b, 0x80)
	sb.Ifree = u64be(b, 0x88)
	sb.Fdblocks = u64be(b, 0x90)
	sb.Frextents = u64be(b, 0x98)
	sb.Uquotino = u64be(b, 0xa0)
	sb.Gquotino = u64be(b, 0xa8)
	sb.Qflags = u16be(b, 0xb0)
	sb.Flags = b[0xb2]
	sb.SharedVn = b[0xb3]
	sb.InoAlign = u32be(b, 0xb4)
	sb.Unit = u32be(b, 0xb8)
	sb.Width = u32be(b, 0xbc)
	sb.DirBlkLog = b[0xc0]
	sb.LogSectLog = b[0xc1]
	sb.LogSectSize = u16be(b, 0xc2)
	sb.Logsunit = u32be(b, 0xc4)
	sb.Features2 = u32be(b, 0xc8)
	sb.BadFeatures2 = u32be(b, 0xcc)
	sb.FeaturesCompat = u32be(b, 0xd0)
	sb.FeaturesROCompat = u32be(b, 0xd4)
	sb.FeaturesIncompat = u32be(b, 0xd8)
	sb.FeaturesLogIncompat = u32be(b, 0xdc)
	sb.CRC = u32le(b, 0xe0)
	sb.SpinoAlign = u32be(b, 0xe4)
	sb.Pquotino = u64be(b, 0xe8)
	sb.LSN = u64be(b, 0xf0)
	copy(sb.MetaUUID[:], b[0xf8:0x108])
	return sb, nil
}

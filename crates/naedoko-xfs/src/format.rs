//! On-disk XFS v5 types and constants.
//!
//! Every struct reproduces the Go layout at `internal/disk/xfs_format.go:120-180`
//! (superblock) and `xfs_ag.go:13-236` (AG headers and btree header), with
//! explicit padding fields and big-endian wrappers except the CRC fields
//! which are little-endian per `xfs_format.go:121-122` and the per-AG CRC
//! comments at `xfs_ag.go:8-11`. The dinode core reproduces
//! `xfs_inode.go:9-34`. The const size assertions pin the struct sizes
//! that the Go `encode` methods assume (512-byte sectors and 56-byte btree header).
//! Line citations refer to the Go first-party writer; kernel citations
//! refer to `fs/xfs/libxfs/xfs_format.h` as a facts-only reference.
#![allow(dead_code)] // demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant

use crc::Crc;
use zerocopy::byteorder::big_endian::{U16 as BeU16, U32 as BeU32, U64 as BeU64};
use zerocopy::byteorder::little_endian::U32 as LeU32;
use zerocopy::{FromBytes, Immutable, IntoBytes};

// ---------------------------------------------------------------------------
// Constants — pinned writer geometry from `xfs_format.go:60-118`
// ---------------------------------------------------------------------------

/// Filesystem block size in bytes.
///
/// Pinned geometry (`xfs_format.go:60`); single geometry the writer emits.
pub const BLOCK_SIZE: usize = 4096;

/// Block size as a log2.
pub const BLOCK_SIZE_BITS: u8 = 12;

/// Number of 512-byte inodes per block.
///
/// `xfs_format.go:61` (`xfsInodesPerBlock = 8`).
pub const INODES_PER_BLOCK: usize = 8;

/// Inode size in bytes.
///
/// 4096 / 8 = 512 (`xfs_format.go:61` comment "512-byte inodes").
pub const INODE_SIZE: usize = 512;

/// Number of inodes per allocation chunk.
///
/// `xfs_format.go:62` (`xfsInodesPerChunk = 64`).
pub const INODES_PER_CHUNK: usize = 64;

/// Number of allocation groups.
///
/// `xfs_format.go:70` (`xfsAGCount = 1`): the filesystem declares a
/// single AG that spans the whole disk so linear block numbering is
/// valid.
#[allow(dead_code)] // documents single-AG invariant asserted with literal in ag.rs:941
pub(crate) const AG_COUNT: u32 = 1;

/// Number of blocks in the internal log.
///
/// `xfs_format.go:72` (`xfsLogBlocks = 1024`): 4 MiB, all zeros.
pub const LOG_BLOCKS: u32 = 1024;

/// Superblock magic `XFSB` (`xfs_format.go:74`).
pub const SUPER_MAGIC: u32 = 0x5846_5342;

/// AGF magic `XAGF` (`xfs_format.go:75`).
pub(crate) const AGF_MAGIC: u32 = 0x5841_4746;

/// AGI magic `XAGI` (`xfs_format.go:76`).
pub(crate) const AGI_MAGIC: u32 = 0x5841_4749;

/// AGFL magic `XAFL` (`xfs_format.go:77`).
pub(crate) const AGFL_MAGIC: u32 = 0x5841_464c;

/// Bno-btree magic `AB3B` (`xfs_format.go:79`).
pub(crate) const ABTB_MAGIC: u32 = 0x4142_3342;

/// Cnt-btree magic `AB3C` (`xfs_format.go:80`).
pub(crate) const ABTC_MAGIC: u32 = 0x4142_3343;

/// Inode-btree magic `IAB3` (`xfs_format.go:81`).
pub(crate) const IABT_MAGIC: u32 = 0x4941_4233;

/// Dinode magic `IN` (`xfs_format.go:83`).
pub(crate) const DINODE_MAGIC: u16 = 0x494e;

/// Null AG block (`xfs_format.go:100`).
pub(crate) const NULL_AGBLOCK: u32 = 0xffff_ffff;

/// Directory leaf dblock (`xfs_format.go:106`).
pub(crate) const DIR_LEAF_DBLK: u64 = 8_388_608;

/// Directory free-index dblock (`xfs_format.go:107`).
pub(crate) const DIR_FREE_DBLK: u64 = 16_777_216;

/// Directory single-block magic `XDB3` (`xfs_format.go:109`).
pub(crate) const DIR3_BLOCK_MAGIC: u32 = 0x5844_4233;

/// Directory data-block magic `XDD3` (`xfs_format.go:110`).
pub(crate) const DIR3_DATA_MAGIC: u32 = 0x5844_4433;

/// Directory free-index magic `XDF3` (`xfs_format.go:111`).
pub(crate) const DIR3_FREE_MAGIC: u32 = 0x5844_4633;

/// Directory DA3 node magic (`xfs_format.go:112`).
pub(crate) const DIR3_NODE_MAGIC: u16 = 0x3ebe;

/// Directory DA3 leaf1 magic (`xfs_format.go:113`).
pub(crate) const DIR3_LEAF1_MAGIC: u16 = 0x3df1;

/// Directory DA3 leafn magic (`xfs_format.go:114`).
pub(crate) const DIR3_LEAFN_MAGIC: u16 = 0x3dff;

/// Directory address shift (`xfs_format.go:117`).
pub const DIR_ADDR_SHIFT: u8 = 3;

/// Inode format local (`xfs_format.go:85`).
pub(crate) const FMT_LOCAL: u8 = 1;

/// Inode format extents (`xfs_format.go:86`).
pub const FMT_EXTENTS: u8 = 2;

/// Inode format btree (`xfs_format.go:87`).
pub const FMT_BTREE: u8 = 3;

/// XFS_MAX_BMBT_EXTLEN: the largest block count one bmbt extent
/// record can describe. The record stores `blockcount` in the low 21
/// bits of its second 64-bit word (kernel
/// `fs/xfs/libxfs/xfs_format.h`, `xfs_bmbt_rec_64_t`).
pub(crate) const MAX_BMBT_EXTLEN: u64 = (1 << 21) - 1;

/// XFS_ATTR_ROOT: the attribute belongs to the `trusted.` namespace
/// (kernel `fs/xfs/libxfs/xfs_da_format.h`).
pub(crate) const ATTR_ROOT: u8 = 1 << 1;

/// XFS_ATTR_SECURE: the attribute belongs to the `security.`
/// namespace (kernel `fs/xfs/libxfs/xfs_da_format.h`).
pub const ATTR_SECURE: u8 = 1 << 2;

/// XFS_ATTR_PARENT: the attribute belongs to the parent-pointer
/// namespace, part of the kernel's `XFS_ATTR_NSP_ONDISK_MASK`
/// (kernel `fs/xfs/libxfs/xfs_da_format.h`).
pub const ATTR_PARENT: u8 = 1 << 3;

/// XFS_SYMLINK_MAXLEN: the largest target the kernel reads from a
/// symlink inode; `xfs_readlink` also rejects a target of 0 bytes
/// (kernel `fs/xfs/libxfs/xfs_format.h`, `fs/xfs/xfs_symlink.c`).
pub const SYMLINK_MAXLEN: u64 = 1024;

/// Filetype regular (`xfs_format.go:88`).
pub const FT_REG_FILE: u8 = 1;

/// Filetype directory (`xfs_format.go:89`).
pub const FT_DIR: u8 = 2;

/// Filetype symlink (`xfs_format.go:90`).
pub(crate) const FT_SYMLINK: u8 = 7;

/// Feature incompat META_UUID (`xfs_format.go:96`).
#[allow(dead_code)] // referenced only by cfg(test) in ag.rs:954
pub(crate) const FEAT_INCOMPAT_META_UUID: u32 = 0x4;

/// Feature ro-compat rmapbt (`xfs_format.go:97`).
pub(crate) const FEAT_RO_RMAPBT: u32 = 0x2;

/// Feature ro-compat reflink (`xfs_format.go:98`).
pub(crate) const FEAT_RO_REFLINK: u32 = 0x4;

/// Inode core size in bytes (`xfs_inode.go:33`).
pub(crate) const INODE_CORE_SIZE: usize = 176;

/// Data fork offset inside a 512-byte inode (`xfs_inode.go:36`).
pub(crate) const DATA_FORK_OFFSET: usize = 176;

/// Literal area size in a 512-byte inode (`xfs_inode.go:36`, 512 − 176 = 336).
pub(crate) const INODE_LITERAL_SIZE: usize = INODE_SIZE - INODE_CORE_SIZE;

// ---------------------------------------------------------------------------
// CRC helper
// ---------------------------------------------------------------------------

/// CRC-32C (Castagnoli) algorithm, the XFS v5 metadata CRC.
///
/// The Go code at `xfs_format.go:13-26` builds the table with polynomial
/// `0x82F63B78` (reflected Castagnoli) and computes the checksum with
/// initial `0xFFFFFFFF` and final XOR `0xFFFFFFFF` (`xfs_format.go:41-47`).
/// That is the standard CRC-32C/ISCSI definition, which the workspace
/// `crc` crate exposes as `CRC_32_ISCSI`.
const CRC32C_ALG: Crc<u32> = Crc::<u32>::new(&crc::CRC_32_ISCSI);

/// Computes the XFS v5 CRC-32C over `data`.
///
/// The Go helper `crc32c` at `xfs_format.go:41-47` uses seed `0xFFFFFFFF`
/// (`~0`) and final XOR `~0`. The standard `CRC_32_ISCSI` checksum is that
/// value. The caller must zero the four CRC bytes before hashing, as
/// `verifyCRC` at `xfs_format.go:31-38` does.
///
/// Matches the exact byte order: little-endian stored field, big-endian
/// elsewhere.
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    CRC32C_ALG.checksum(data)
}

// ---------------------------------------------------------------------------
// Low-level endian put helpers
// ---------------------------------------------------------------------------

// Shared by every writer module; the caller guarantees `off` is in bounds
// for the width, same contract as the former per-module copies.

pub(crate) fn put_be16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_be32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_be64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_le32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Low-level endian read helpers
// ---------------------------------------------------------------------------

// Shared by every reader; the caller guarantees `off` is in bounds for
// the width, same contract as the inline byte lists they replace.

pub(crate) fn be16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}
pub(crate) fn be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
pub(crate) fn be64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Stores the v5 CRC-32C of `buf` at `crc_offset`, little-endian.
///
/// The caller guarantees the four bytes at `crc_offset` are zero when
/// this runs: every writer builds its block from a zeroed buffer and
/// leaves the CRC window untouched until this call, so the hash covers
/// the zeroed window without re-zeroing or copying.
pub(crate) fn seal(buf: &mut [u8], crc_offset: usize) {
    let crc = crc32c(buf);
    put_le32(buf, crc_offset, crc);
}

// ---------------------------------------------------------------------------
// On-disk structs
// ---------------------------------------------------------------------------

/// XFS superblock, 512 bytes at filesystem block 0.
///
/// Layout follows `xfsSuperBlock` at `xfs_format.go:124-180` and its
/// `encode` at `xfs_format.go:182-247`. All integers are big-endian
/// except `crc` which is little-endian per the comment at
/// `xfs_format.go:120-123`. Kernel reference:
/// `fs/xfs/libxfs/xfs_format.h` `struct xfs_dsb`.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Superblock {
    /// Magic `XFSB` at offset 0x00 (`xfs_format.go:184`).
    pub magic: BeU32,
    /// Block size at offset 0x04 (`xfs_format.go:185`).
    pub blocksize: BeU32,
    /// Data blocks at offset 0x08 (`xfs_format.go:186`).
    pub dblocks: BeU64,
    /// Realtime blocks at offset 0x10 (`xfs_format.go:187`).
    pub rblocks: BeU64,
    /// Realtime extents at offset 0x18 (`xfs_format.go:188`).
    pub rextents: BeU64,
    /// Filesystem UUID at offset 0x20 (`xfs_format.go:189`).
    pub uuid: [u8; 16],
    /// Log start at offset 0x30 (`xfs_format.go:190`).
    pub logstart: BeU64,
    /// Root inode at offset 0x38 (`xfs_format.go:191`).
    pub rootino: BeU64,
    /// Realtime bitmap inode at offset 0x40 (`xfs_format.go:192`).
    pub rbmino: BeU64,
    /// Realtime summary inode at offset 0x48 (`xfs_format.go:193`).
    pub rsumino: BeU64,
    /// Realtime extent size at offset 0x50 (`xfs_format.go:194`).
    pub rextsize: BeU32,
    /// AG blocks at offset 0x54 (`xfs_format.go:195`).
    pub agblocks: BeU32,
    /// AG count at offset 0x58 (`xfs_format.go:196`).
    pub agcount: BeU32,
    /// Realtime bitmap blocks at offset 0x5c (`xfs_format.go:197`).
    pub rbmblocks: BeU32,
    /// Log blocks at offset 0x60 (`xfs_format.go:198`).
    pub logblocks: BeU32,
    /// Version at offset 0x64 (`xfs_format.go:199`).
    pub versionnum: BeU16,
    /// Sector size at offset 0x66 (`xfs_format.go:200`).
    pub sectsize: BeU16,
    /// Inode size at offset 0x68 (`xfs_format.go:201`).
    pub inodesize: BeU16,
    /// Inodes per block at offset 0x6a (`xfs_format.go:202`).
    pub inopb: BeU16,
    /// Volume name at offset 0x6c (`xfs_format.go:203`).
    pub fname: [u8; 12],
    /// Block log at offset 0x78 (`xfs_format.go:204`).
    pub blocklog: u8,
    /// Sector log at offset 0x79 (`xfs_format.go:205`).
    pub sectlog: u8,
    /// Inode log at offset 0x7a (`xfs_format.go:206`).
    pub inodelog: u8,
    /// Inodes-per-block log at offset 0x7b (`xfs_format.go:207`).
    pub inopblog: u8,
    /// AG blocks log at offset 0x7c (`xfs_format.go:208`).
    pub agblklog: u8,
    /// Realtime extents log at offset 0x7d (`xfs_format.go:209`).
    pub rextslog: u8,
    /// In-progress at offset 0x7e (`xfs_format.go:210`).
    pub inprogress: u8,
    /// Max inode percentage at offset 0x7f (`xfs_format.go:211`).
    pub imaxpct: u8,
    /// Inode count at offset 0x80 (`xfs_format.go:212`).
    pub icount: BeU64,
    /// Free inode count at offset 0x88 (`xfs_format.go:213`).
    pub ifree: BeU64,
    /// Free blocks at offset 0x90 (`xfs_format.go:214`).
    pub fdblocks: BeU64,
    /// Free realtime extents at offset 0x98 (`xfs_format.go:215`).
    pub frextents: BeU64,
    /// User quota inode at offset 0xa0 (`xfs_format.go:216`).
    pub uquotino: BeU64,
    /// Group quota inode at offset 0xa8 (`xfs_format.go:217`).
    pub gquotino: BeU64,
    /// Quota flags at offset 0xb0 (`xfs_format.go:218`).
    pub qflags: BeU16,
    /// Flags at offset 0xb2 (`xfs_format.go:219`).
    pub flags: u8,
    /// Shared version at offset 0xb3 (`xfs_format.go:220`).
    pub shared_vn: u8,
    /// Inode alignment at offset 0xb4 (`xfs_format.go:221`).
    pub inoalign: BeU32,
    /// Stripe unit at offset 0xb8 (`xfs_format.go:222`).
    pub unit: BeU32,
    /// Stripe width at offset 0xbc (`xfs_format.go:223`).
    pub width: BeU32,
    /// Dir block log at offset 0xc0 (`xfs_format.go:224`).
    pub dirblklog: u8,
    /// Log sector log at offset 0xc1 (`xfs_format.go:225`).
    pub logsectlog: u8,
    /// Log sector size at offset 0xc2 (`xfs_format.go:226`).
    pub logsectsize: BeU16,
    /// Log stripe unit at offset 0xc4 (`xfs_format.go:227`).
    pub logsunit: BeU32,
    /// Features2 at offset 0xc8 (`xfs_format.go:228`).
    pub features2: BeU32,
    /// Bad features2 at offset 0xcc (`xfs_format.go:229`).
    pub badfeatures2: BeU32,
    /// Compatible features at offset 0xd0 (`xfs_format.go:230`).
    pub features_compat: BeU32,
    /// Read-only compatible features at offset 0xd4 (`xfs_format.go:231`).
    pub features_rocompat: BeU32,
    /// Incompatible features at offset 0xd8 (`xfs_format.go:232`).
    pub features_incompat: BeU32,
    /// Log incompatible features at offset 0xdc (`xfs_format.go:233`).
    pub features_logincompat: BeU32,
    /// CRC at offset 0xe0, little-endian (`xfs_format.go:245`).
    pub crc: LeU32,
    /// Sparse inode alignment at offset 0xe4 (`xfs_format.go:234`).
    pub spinoalign: BeU32,
    /// Project quota inode at offset 0xe8 (`xfs_format.go:235`).
    pub pquotino: BeU64,
    /// LSN at offset 0xf0 (`xfs_format.go:236`).
    pub lsn: BeU64,
    /// Metadata UUID at offset 0xf8 (`xfs_format.go:237`).
    pub metauuid: [u8; 16],
    /// Metadir inode at offset 0x108 (`xfs_format.go:238`).
    pub metadirino: BeU64,
    /// Realtime group count at offset 0x110 (`xfs_format.go:239`).
    pub rgcount: BeU32,
    /// Realtime group extents at offset 0x114 (`xfs_format.go:240`).
    pub rgextents: BeU32,
    /// Realtime group block log at offset 0x118 (`xfs_format.go:241`).
    pub rgblklog: u8,
    /// Padding to reach rtstart at 0x120.
    pub _pad_0x119: [u8; 7],
    /// Realtime start at offset 0x120 (`xfs_format.go:242`).
    pub rtstart: BeU64,
    /// Realtime reserved at offset 0x128 (`xfs_format.go:243`).
    pub rtreserved: BeU64,
    /// Padding to 512 bytes.
    pub _pad_tail: [u8; 208],
}

/// AGF — allocation group free-space header, 512 bytes at AG sector 1.
///
/// Layout follows `xfsAGF` at `xfs_ag.go:14-38` and its `encode` at
/// `xfs_ag.go:40-68`. All integers big-endian except `crc` little-endian
/// at `xfs_ag.go:65`. Kernel: `fs/xfs/libxfs/xfs_format.h` `struct xfs_agf`.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Agf {
    /// Magic `XAGF` at offset 0x00 (`xfs_ag.go:42`).
    pub magic: BeU32,
    /// Version at offset 0x04 (`xfs_ag.go:43`).
    pub versionnum: BeU32,
    /// Seqno at offset 0x08 (`xfs_ag.go:44`).
    pub seqno: BeU32,
    /// Length at offset 0x0c (`xfs_ag.go:45`).
    pub length: BeU32,
    /// Bno root at offset 0x10 (`xfs_ag.go:46`).
    pub bno_root: BeU32,
    /// Cnt root at offset 0x14 (`xfs_ag.go:47`).
    pub cnt_root: BeU32,
    /// Rmap root at offset 0x18 (`xfs_ag.go:48`).
    pub rmap_root: BeU32,
    /// Bno level at offset 0x1c (`xfs_ag.go:49`).
    pub bno_level: BeU32,
    /// Cnt level at offset 0x20 (`xfs_ag.go:50`).
    pub cnt_level: BeU32,
    /// Rmap level at offset 0x24 (`xfs_ag.go:51`).
    pub rmap_level: BeU32,
    /// Flfirst at offset 0x28 (`xfs_ag.go:52`).
    pub flfirst: BeU32,
    /// Fllast at offset 0x2c (`xfs_ag.go:53`).
    pub fllast: BeU32,
    /// Flcount at offset 0x30 (`xfs_ag.go:54`).
    pub flcount: BeU32,
    /// Free blocks at offset 0x34 (`xfs_ag.go:55`).
    pub freeblks: BeU32,
    /// Longest at offset 0x38 (`xfs_ag.go:56`).
    pub longest: BeU32,
    /// Btree blocks at offset 0x3c (`xfs_ag.go:57`).
    pub btreeblks: BeU32,
    /// UUID at offset 0x40 (`xfs_ag.go:58`).
    pub uuid: [u8; 16],
    /// Rmap blocks at offset 0x50 (`xfs_ag.go:59`).
    pub rmap_blocks: BeU32,
    /// Refcount blocks at offset 0x54 (`xfs_ag.go:60`).
    pub refcount_blocks: BeU32,
    /// Refcount root at offset 0x58 (`xfs_ag.go:61`).
    pub refcount_root: BeU32,
    /// Refcount level at offset 0x5c (`xfs_ag.go:62`).
    pub refcount_level: BeU32,
    /// Padding to reach LSN at 0xd0.
    pub _pad_0x60: [u8; 112],
    /// LSN at offset 0xd0 (`xfs_ag.go:63`).
    pub lsn: BeU64,
    /// CRC at offset 0xd8, little-endian (`xfs_ag.go:65`).
    pub crc: LeU32,
    /// Padding to 512 bytes.
    pub _pad_tail: [u8; 292],
}

/// AGI — allocation group inode header, 512 bytes at AG sector 2.
///
/// Layout follows `xfsAGI` at `xfs_ag.go:108-127` and its `encode` at
/// `xfs_ag.go:129-154`. CRC is little-endian at `xfs_ag.go:151`.
/// Kernel: `fs/xfs/libxfs/xfs_format.h` `struct xfs_agi`.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Agi {
    /// Magic `XAGI` at offset 0x00 (`xfs_ag.go:131`).
    pub magic: BeU32,
    /// Version at offset 0x04 (`xfs_ag.go:132`).
    pub versionnum: BeU32,
    /// Seqno at offset 0x08 (`xfs_ag.go:133`).
    pub seqno: BeU32,
    /// Length at offset 0x0c (`xfs_ag.go:134`).
    pub length: BeU32,
    /// Count at offset 0x10 (`xfs_ag.go:135`).
    pub count: BeU32,
    /// Root at offset 0x14 (`xfs_ag.go:136`).
    pub root: BeU32,
    /// Level at offset 0x18 (`xfs_ag.go:137`).
    pub level: BeU32,
    /// Freecount at offset 0x1c (`xfs_ag.go:138`).
    pub freecount: BeU32,
    /// Newino at offset 0x20 (`xfs_ag.go:139`).
    pub newino: BeU32,
    /// Dirino at offset 0x24 (`xfs_ag.go:140`).
    pub dirino: BeU32,
    /// Unlinked buckets at offset 0x28 (`xfs_ag.go:141-143`).
    pub unlinked: [BeU32; 64],
    /// UUID at offset 0x128 (`xfs_ag.go:144`).
    pub uuid: [u8; 16],
    /// CRC at offset 0x138, little-endian (`xfs_ag.go:151`).
    pub crc: LeU32,
    /// Padding to reach LSN at 0x140.
    pub _pad_0x13c: [u8; 4],
    /// LSN at offset 0x140 (`xfs_ag.go:145`).
    pub lsn: BeU64,
    /// Free root at offset 0x148 (`xfs_ag.go:146`).
    pub free_root: BeU32,
    /// Free level at offset 0x14c (`xfs_ag.go:147`).
    pub free_level: BeU32,
    /// Iblocks at offset 0x150 (`xfs_ag.go:148`).
    pub iblocks: BeU32,
    /// Fblocks at offset 0x154 (`xfs_ag.go:149`).
    pub fblocks: BeU32,
    /// Padding to 512 bytes.
    pub _pad_tail: [u8; 168],
}

/// AGFL — allocation group freelist, 512 bytes at AG sector 3.
///
/// Layout follows `xfsAGFL` at `xfs_ag.go:191-198` and its `encode` at
/// `xfs_ag.go:200-213`. CRC is little-endian at `xfs_ag.go:210`.
/// Kernel: `fs/xfs/libxfs/xfs_format.h` `struct xfs_agfl`.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Agfl {
    /// Magic `XAFL` at offset 0x00 (`xfs_ag.go:202`).
    pub magic: BeU32,
    /// Seqno at offset 0x04 (`xfs_ag.go:203`).
    pub seqno: BeU32,
    /// UUID at offset 0x08 (`xfs_ag.go:204`).
    pub uuid: [u8; 16],
    /// LSN at offset 0x18 (`xfs_ag.go:205`).
    pub lsn: BeU64,
    /// CRC at offset 0x20, little-endian (`xfs_ag.go:210`).
    pub crc: LeU32,
    /// Free blocks at offset 0x24 (`xfs_ag.go:206-208`).
    pub bno: [BeU32; 119],
}

/// Btree block header, 56 bytes, v5 short-form.
///
/// Layout follows `xfsBtreeBlockV5` at `xfs_ag.go:240-251` and its
/// `encode` at `xfs_ag.go:257-273`. CRC is little-endian at `xfs_ag.go:271`.
/// Kernel: `fs/xfs/libxfs/xfs_format.h` `struct xfs_btree_block`.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct BtreeHeader {
    /// Magic at offset 0x00 (`xfs_ag.go:259`).
    pub magic: BeU32,
    /// Level at offset 0x04 (`xfs_ag.go:260`).
    pub level: BeU16,
    /// Numrecs at offset 0x06 (`xfs_ag.go:261`).
    pub numrecs: BeU16,
    /// Left sibling at offset 0x08 (`xfs_ag.go:262`).
    pub leftsib: BeU32,
    /// Right sibling at offset 0x0c (`xfs_ag.go:263`).
    pub rightsib: BeU32,
    /// Block number in 512-byte sectors at offset 0x10 (`xfs_ag.go:264`).
    pub block: BeU64,
    /// LSN at offset 0x18 (`xfs_ag.go:265`).
    pub lsn: BeU64,
    /// UUID at offset 0x20 (`xfs_ag.go:266`).
    pub uuid: [u8; 16],
    /// Owner AG at offset 0x30 (`xfs_ag.go:267`).
    pub owner: BeU32,
    /// CRC at offset 0x34, little-endian (`xfs_ag.go:271`).
    pub crc: LeU32,
}

/// XFS v5 dinode, 512 bytes at inode chunk slots.
///
/// Layout follows `xfs_inode.go:9-34` (`xfsInodeCoreSize = 176`) and
/// `xfs_inode.go:224-300` (`encodeXFSIno`). All integers big-endian
/// except `crc` which is little-endian at `0x64` per the v5 rules.
/// Determinism: every timestamp is the epoch (zero), `projid` zero,
/// `lsn` zero. The literal area (data fork + attr fork) starts at
/// `0xb0` (`DATA_FORK_OFFSET`).
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Dinode {
    /// Magic `IN` at offset 0x00 (`xfs_inode.go:16`).
    pub magic: BeU16,
    /// Mode at offset 0x02 (`xfs_inode.go:16`).
    pub mode: BeU16,
    /// Version at offset 0x04 (`xfs_inode.go:17`).
    pub version: u8,
    /// Format at offset 0x05 (`xfs_inode.go:17`).
    pub format: u8,
    /// Metatype at offset 0x06 (`xfs_inode.go:17`).
    pub metatype: BeU16,
    /// UID at offset 0x08 (`xfs_inode.go:18`).
    pub uid: BeU32,
    /// GID at offset 0x0c (`xfs_inode.go:18`).
    pub gid: BeU32,
    /// Nlink at offset 0x10 (`xfs_inode.go:18`).
    pub nlink: BeU32,
    /// Projid lo at offset 0x14 (`xfs_inode.go:19`).
    pub projid_lo: BeU16,
    /// Projid hi at offset 0x16 (`xfs_inode.go:19`).
    pub projid_hi: BeU16,
    /// V3 pad at offset 0x18 (`xfs_inode.go:20`).
    pub _pad_0x18: [u8; 8],
    /// Atime at offset 0x20 (`xfs_inode.go:21`).
    pub atime: BeU64,
    /// Mtime at offset 0x28 (`xfs_inode.go:21`).
    pub mtime: BeU64,
    /// Ctime at offset 0x30 (`xfs_inode.go:21`).
    pub ctime: BeU64,
    /// Size at offset 0x38 (`xfs_inode.go:22`).
    pub size: BeU64,
    /// Nblocks at offset 0x40 (`xfs_inode.go:22`).
    pub nblocks: BeU64,
    /// Extsize at offset 0x48 (`xfs_inode.go:23`).
    pub extsize: BeU32,
    /// Nextents at offset 0x4c (`xfs_inode.go:23`).
    pub nextents: BeU32,
    /// Anextents at offset 0x50 (`xfs_inode.go:23`).
    pub anextents: BeU16,
    /// Forkoff at offset 0x52 (`xfs_inode.go:24`).
    pub forkoff: u8,
    /// Aformat at offset 0x53 (`xfs_inode.go:24`).
    pub aformat: u8,
    /// Dmevmask at offset 0x54 (`xfs_inode.go:25`).
    pub dmevmask: BeU32,
    /// Dmstate at offset 0x58 (`xfs_inode.go:25`).
    pub dmstate: BeU16,
    /// Flags at offset 0x5a (`xfs_inode.go:25`).
    pub flags: BeU16,
    /// Gen at offset 0x5c (`xfs_inode.go:26`).
    pub r#gen: BeU32,
    /// Next unlinked at offset 0x60 (`xfs_inode.go:27`).
    pub next_unlinked: BeU32,
    /// CRC at offset 0x64, little-endian (`xfs_inode.go:28`).
    pub crc: LeU32,
    /// Changecount at offset 0x68 (`xfs_inode.go:29`).
    pub changecount: BeU64,
    /// LSN at offset 0x70 (`xfs_inode.go:29`).
    pub lsn: BeU64,
    /// Flags2 at offset 0x78 (`xfs_inode.go:29`).
    pub flags2: BeU64,
    /// Cowextsize at offset 0x80 (`xfs_inode.go:30`).
    pub cowextsize: BeU32,
    /// Pad2 at offset 0x84 (`xfs_inode.go:30`).
    pub _pad_0x84: [u8; 12],
    /// Crtime at offset 0x90 (`xfs_inode.go:31`).
    pub crtime: BeU64,
    /// Ino at offset 0x98 (`xfs_inode.go:31`).
    pub ino: BeU64,
    /// UUID at offset 0xa0 (`xfs_inode.go:31`).
    pub uuid: [u8; 16],
    /// Literal area (data fork + attr fork) at offset 0xb0 (`xfs_inode.go:36`).
    pub literal: [u8; 336],
}

// ---------------------------------------------------------------------------
// Const size assertions
// ---------------------------------------------------------------------------

const _: () = assert!(core::mem::size_of::<Superblock>() == 512);
const _: () = assert!(core::mem::size_of::<Agf>() == 512);
const _: () = assert!(core::mem::size_of::<Agi>() == 512);
const _: () = assert!(core::mem::size_of::<Agfl>() == 512);
const _: () = assert!(core::mem::size_of::<BtreeHeader>() == 56);
const _: () = assert!(core::mem::size_of::<Dinode>() == 512);

// CRC field offsets — single owner for ag.rs. Derived from `offset_of!`
// so drift against the structs is impossible.
pub(crate) const SUPERBLOCK_CRC_OFFSET: usize = core::mem::offset_of!(Superblock, crc);
pub(crate) const AGF_CRC_OFFSET: usize = core::mem::offset_of!(Agf, crc);
pub(crate) const AGI_CRC_OFFSET: usize = core::mem::offset_of!(Agi, crc);
pub(crate) const AGFL_CRC_OFFSET: usize = core::mem::offset_of!(Agfl, crc);
pub(crate) const BTREE_CRC_OFFSET: usize = core::mem::offset_of!(BtreeHeader, crc);
pub(crate) const INODE_CRC_OFFSET: usize = core::mem::offset_of!(Dinode, crc);

// ---------------------------------------------------------------------------
// Offset-pinning tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    // ---- sizes -----------------------------------------------------------

    #[test]
    fn superblock_is_512() {
        assert_eq!(size_of::<Superblock>(), 512);
    }

    #[test]
    fn agf_is_512() {
        assert_eq!(size_of::<Agf>(), 512);
    }

    #[test]
    fn agi_is_512() {
        assert_eq!(size_of::<Agi>(), 512);
    }

    #[test]
    fn agfl_is_512() {
        assert_eq!(size_of::<Agfl>(), 512);
    }

    #[test]
    fn btree_header_is_56() {
        assert_eq!(size_of::<BtreeHeader>(), 56);
    }

    // ---- superblock offsets, pinned to `xfs_format.go:182-247` ---------

    /// Superblock field offsets pinned to `xfs_format.go:182-247`.
    ///
    /// Source: `xfs_format.go:182` (`func (sb *xfsSuperBlock) encode()`).
    /// Kernel: `fs/xfs/libxfs/xfs_format.h:44` (`struct xfs_dsb`).
    #[test]
    fn superblock_offsets() {
        assert_eq!(offset_of!(Superblock, magic), 0x00);
        assert_eq!(offset_of!(Superblock, blocksize), 0x04);
        assert_eq!(offset_of!(Superblock, dblocks), 0x08);
        assert_eq!(offset_of!(Superblock, rblocks), 0x10);
        assert_eq!(offset_of!(Superblock, rextents), 0x18);
        assert_eq!(offset_of!(Superblock, uuid), 0x20);
        assert_eq!(offset_of!(Superblock, logstart), 0x30);
        assert_eq!(offset_of!(Superblock, rootino), 0x38);
        assert_eq!(offset_of!(Superblock, rbmino), 0x40);
        assert_eq!(offset_of!(Superblock, rsumino), 0x48);
        assert_eq!(offset_of!(Superblock, rextsize), 0x50);
        assert_eq!(offset_of!(Superblock, agblocks), 0x54);
        assert_eq!(offset_of!(Superblock, agcount), 0x58);
        assert_eq!(offset_of!(Superblock, rbmblocks), 0x5c);
        assert_eq!(offset_of!(Superblock, logblocks), 0x60);
        assert_eq!(offset_of!(Superblock, versionnum), 0x64);
        assert_eq!(offset_of!(Superblock, sectsize), 0x66);
        assert_eq!(offset_of!(Superblock, inodesize), 0x68);
        assert_eq!(offset_of!(Superblock, inopb), 0x6a);
        assert_eq!(offset_of!(Superblock, fname), 0x6c);
        assert_eq!(offset_of!(Superblock, blocklog), 0x78);
        assert_eq!(offset_of!(Superblock, sectlog), 0x79);
        assert_eq!(offset_of!(Superblock, inodelog), 0x7a);
        assert_eq!(offset_of!(Superblock, inopblog), 0x7b);
        assert_eq!(offset_of!(Superblock, agblklog), 0x7c);
        assert_eq!(offset_of!(Superblock, rextslog), 0x7d);
        assert_eq!(offset_of!(Superblock, inprogress), 0x7e);
        assert_eq!(offset_of!(Superblock, imaxpct), 0x7f);
        assert_eq!(offset_of!(Superblock, icount), 0x80);
        assert_eq!(offset_of!(Superblock, ifree), 0x88);
        assert_eq!(offset_of!(Superblock, fdblocks), 0x90);
        assert_eq!(offset_of!(Superblock, frextents), 0x98);
        assert_eq!(offset_of!(Superblock, uquotino), 0xa0);
        assert_eq!(offset_of!(Superblock, gquotino), 0xa8);
        assert_eq!(offset_of!(Superblock, qflags), 0xb0);
        assert_eq!(offset_of!(Superblock, flags), 0xb2);
        assert_eq!(offset_of!(Superblock, shared_vn), 0xb3);
        assert_eq!(offset_of!(Superblock, inoalign), 0xb4);
        assert_eq!(offset_of!(Superblock, unit), 0xb8);
        assert_eq!(offset_of!(Superblock, width), 0xbc);
        assert_eq!(offset_of!(Superblock, dirblklog), 0xc0);
        assert_eq!(offset_of!(Superblock, logsectlog), 0xc1);
        assert_eq!(offset_of!(Superblock, logsectsize), 0xc2);
        assert_eq!(offset_of!(Superblock, logsunit), 0xc4);
        assert_eq!(offset_of!(Superblock, features2), 0xc8);
        assert_eq!(offset_of!(Superblock, badfeatures2), 0xcc);
        assert_eq!(offset_of!(Superblock, features_compat), 0xd0);
        assert_eq!(offset_of!(Superblock, features_rocompat), 0xd4);
        assert_eq!(offset_of!(Superblock, features_incompat), 0xd8);
        assert_eq!(offset_of!(Superblock, features_logincompat), 0xdc);
        assert_eq!(offset_of!(Superblock, crc), 0xe0);
        assert_eq!(offset_of!(Superblock, spinoalign), 0xe4);
        assert_eq!(offset_of!(Superblock, pquotino), 0xe8);
        assert_eq!(offset_of!(Superblock, lsn), 0xf0);
        assert_eq!(offset_of!(Superblock, metauuid), 0xf8);
        assert_eq!(offset_of!(Superblock, metadirino), 0x108);
        assert_eq!(offset_of!(Superblock, rgcount), 0x110);
        assert_eq!(offset_of!(Superblock, rgextents), 0x114);
        assert_eq!(offset_of!(Superblock, rgblklog), 0x118);
        assert_eq!(offset_of!(Superblock, rtstart), 0x120);
        assert_eq!(offset_of!(Superblock, rtreserved), 0x128);
    }

    /// Superblock big-endian field round-trip (`xfs_format.go:184-243`).
    ///
    /// Source: `xfs_format.go:184` (`putBE32` etc.) shows every field
    /// except `crc` at `0xe0` (`putLE32`) is big-endian. Kernel:
    /// `fs/xfs/libxfs/xfs_format.h` `__be32`/`__be64`.
    #[test]
    fn superblock_endianness() {
        let mut raw = [0u8; 512];
        raw[0x00..0x04].copy_from_slice(&0x5846_5342u32.to_be_bytes());
        raw[0x04..0x08].copy_from_slice(&4096u32.to_be_bytes());
        raw[0x08..0x10].copy_from_slice(&12345u64.to_be_bytes());
        raw[0x54..0x58].copy_from_slice(&999u32.to_be_bytes());
        raw[0x80..0x88].copy_from_slice(&42u64.to_be_bytes());
        raw[0xb4..0xb8].copy_from_slice(&7u32.to_be_bytes());
        raw[0xc8..0xcc].copy_from_slice(&0xfeed_faceu32.to_be_bytes());
        raw[0xe0..0xe4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        raw[0xe8..0xf0].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());

        let sb = Superblock::read_from_bytes(&raw).expect("superblock from bytes");
        assert_eq!(sb.magic.get(), 0x5846_5342);
        assert_eq!(sb.blocksize.get(), 4096);
        assert_eq!(sb.dblocks.get(), 12345);
        assert_eq!(sb.agblocks.get(), 999);
        assert_eq!(sb.icount.get(), 42);
        assert_eq!(sb.inoalign.get(), 7);
        assert_eq!(sb.features2.get(), 0xfeed_face);
        assert_eq!(sb.crc.get(), 0xdead_beef);
        assert_eq!(sb.pquotino.get(), 0x0102_0304_0506_0708);
    }

    // ---- AGF offsets, pinned to `xfs_ag.go:40-68` ----------------------

    /// AGF offsets pinned to `xfs_ag.go:40-68`.
    ///
    /// Source: `xfs_ag.go:40` (`func (a *xfsAGF) encode()`).
    /// Kernel: `fs/xfs/libxfs/xfs_format.h:344` (`struct xfs_agf`).
    #[test]
    fn agf_offsets() {
        assert_eq!(offset_of!(Agf, magic), 0x00);
        assert_eq!(offset_of!(Agf, versionnum), 0x04);
        assert_eq!(offset_of!(Agf, seqno), 0x08);
        assert_eq!(offset_of!(Agf, length), 0x0c);
        assert_eq!(offset_of!(Agf, bno_root), 0x10);
        assert_eq!(offset_of!(Agf, cnt_root), 0x14);
        assert_eq!(offset_of!(Agf, rmap_root), 0x18);
        assert_eq!(offset_of!(Agf, bno_level), 0x1c);
        assert_eq!(offset_of!(Agf, cnt_level), 0x20);
        assert_eq!(offset_of!(Agf, rmap_level), 0x24);
        assert_eq!(offset_of!(Agf, flfirst), 0x28);
        assert_eq!(offset_of!(Agf, fllast), 0x2c);
        assert_eq!(offset_of!(Agf, flcount), 0x30);
        assert_eq!(offset_of!(Agf, freeblks), 0x34);
        assert_eq!(offset_of!(Agf, longest), 0x38);
        assert_eq!(offset_of!(Agf, btreeblks), 0x3c);
        assert_eq!(offset_of!(Agf, uuid), 0x40);
        assert_eq!(offset_of!(Agf, rmap_blocks), 0x50);
        assert_eq!(offset_of!(Agf, refcount_blocks), 0x54);
        assert_eq!(offset_of!(Agf, refcount_root), 0x58);
        assert_eq!(offset_of!(Agf, refcount_level), 0x5c);
        assert_eq!(offset_of!(Agf, lsn), 0xd0);
        assert_eq!(offset_of!(Agf, crc), 0xd8);
    }

    /// AGF endianness: big-endian except CRC little-endian.
    ///
    /// Source: `xfs_ag.go:42-65` (`putBE32` vs `putLE32` at `0xd8`).
    #[test]
    fn agf_endianness() {
        let mut raw = [0u8; 512];
        raw[0x00..0x04].copy_from_slice(&0x5841_4746u32.to_be_bytes());
        raw[0x0c..0x10].copy_from_slice(&1234u32.to_be_bytes());
        raw[0x34..0x38].copy_from_slice(&5678u32.to_be_bytes());
        raw[0xd0..0xd8].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        raw[0xd8..0xdc].copy_from_slice(&0xaabb_ccddu32.to_le_bytes());

        let agf = Agf::read_from_bytes(&raw).expect("agf from bytes");
        assert_eq!(agf.magic.get(), 0x5841_4746);
        assert_eq!(agf.length.get(), 1234);
        assert_eq!(agf.freeblks.get(), 5678);
        assert_eq!(agf.lsn.get(), 0x1122_3344_5566_7788);
        assert_eq!(agf.crc.get(), 0xaabb_ccdd);
    }

    // ---- AGI offsets, pinned to `xfs_ag.go:129-154` --------------------

    /// AGI offsets pinned to `xfs_ag.go:129-154`.
    ///
    /// Source: `xfs_ag.go:129` (`func (a *xfsAGI) encode()`).
    /// Kernel: `fs/xfs/libxfs/xfs_format.h:381` (`struct xfs_agi`).
    #[test]
    fn agi_offsets() {
        assert_eq!(offset_of!(Agi, magic), 0x00);
        assert_eq!(offset_of!(Agi, versionnum), 0x04);
        assert_eq!(offset_of!(Agi, seqno), 0x08);
        assert_eq!(offset_of!(Agi, length), 0x0c);
        assert_eq!(offset_of!(Agi, count), 0x10);
        assert_eq!(offset_of!(Agi, root), 0x14);
        assert_eq!(offset_of!(Agi, level), 0x18);
        assert_eq!(offset_of!(Agi, freecount), 0x1c);
        assert_eq!(offset_of!(Agi, newino), 0x20);
        assert_eq!(offset_of!(Agi, dirino), 0x24);
        assert_eq!(offset_of!(Agi, unlinked), 0x28);
        assert_eq!(offset_of!(Agi, uuid), 0x128);
        assert_eq!(offset_of!(Agi, crc), 0x138);
        assert_eq!(offset_of!(Agi, lsn), 0x140);
        assert_eq!(offset_of!(Agi, free_root), 0x148);
        assert_eq!(offset_of!(Agi, free_level), 0x14c);
        assert_eq!(offset_of!(Agi, iblocks), 0x150);
        assert_eq!(offset_of!(Agi, fblocks), 0x154);
    }

    /// AGI endianness: big-endian except CRC little-endian.
    ///
    /// Source: `xfs_ag.go:131-151` (`putBE32` vs `putLE32` at `0x138`).
    #[test]
    fn agi_endianness() {
        let mut raw = [0u8; 512];
        raw[0x00..0x04].copy_from_slice(&0x5841_4749u32.to_be_bytes());
        raw[0x10..0x14].copy_from_slice(&64u32.to_be_bytes());
        raw[0x28..0x2c].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        raw[0x138..0x13c].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        raw[0x140..0x148].copy_from_slice(&0xdead_beef_dead_beefu64.to_be_bytes());
        raw[0x148..0x14c].copy_from_slice(&7u32.to_be_bytes());

        let agi = Agi::read_from_bytes(&raw).expect("agi from bytes");
        assert_eq!(agi.magic.get(), 0x5841_4749);
        assert_eq!(agi.count.get(), 64);
        assert_eq!(agi.unlinked[0].get(), 0xffff_ffff);
        assert_eq!(agi.crc.get(), 0x1234_5678);
        assert_eq!(agi.lsn.get(), 0xdead_beef_dead_beef);
        assert_eq!(agi.free_root.get(), 7);
    }

    // ---- AGFL offsets, pinned to `xfs_ag.go:200-213` -------------------

    /// AGFL offsets pinned to `xfs_ag.go:200-213`.
    ///
    /// Source: `xfs_ag.go:200` (`func (a *xfsAGFL) encode()`).
    /// Kernel: `fs/xfs/libxfs/xfs_format.h:412` (`struct xfs_agfl`).
    #[test]
    fn agfl_offsets() {
        assert_eq!(offset_of!(Agfl, magic), 0x00);
        assert_eq!(offset_of!(Agfl, seqno), 0x04);
        assert_eq!(offset_of!(Agfl, uuid), 0x08);
        assert_eq!(offset_of!(Agfl, lsn), 0x18);
        assert_eq!(offset_of!(Agfl, crc), 0x20);
        assert_eq!(offset_of!(Agfl, bno), 0x24);
    }

    /// AGFL endianness: big-endian except CRC little-endian.
    ///
    /// Source: `xfs_ag.go:202-210` (`putBE32` vs `putLE32` at `0x20`).
    #[test]
    fn agfl_endianness() {
        let mut raw = [0u8; 512];
        raw[0x00..0x04].copy_from_slice(&0x5841_464cu32.to_be_bytes());
        raw[0x04..0x08].copy_from_slice(&0u32.to_be_bytes());
        raw[0x18..0x20].copy_from_slice(&42u64.to_be_bytes());
        raw[0x20..0x24].copy_from_slice(&0xfeed_beefu32.to_le_bytes());
        raw[0x24..0x28].copy_from_slice(&99u32.to_be_bytes());

        let agfl = Agfl::read_from_bytes(&raw).expect("agfl from bytes");
        assert_eq!(agfl.magic.get(), 0x5841_464c);
        assert_eq!(agfl.seqno.get(), 0);
        assert_eq!(agfl.lsn.get(), 42);
        assert_eq!(agfl.crc.get(), 0xfeed_beef);
        assert_eq!(agfl.bno[0].get(), 99);
    }

    // ---- btree header offsets, pinned to `xfs_ag.go:257-273` -----------

    /// Btree header offsets pinned to `xfs_ag.go:257-273`.
    ///
    /// Source: `xfs_ag.go:257` (`func encodeBtreeBlockV5`).
    /// Kernel: `fs/xfs/libxfs/xfs_format.h:600` (`struct xfs_btree_block`).
    #[test]
    fn btree_header_offsets() {
        assert_eq!(offset_of!(BtreeHeader, magic), 0x00);
        assert_eq!(offset_of!(BtreeHeader, level), 0x04);
        assert_eq!(offset_of!(BtreeHeader, numrecs), 0x06);
        assert_eq!(offset_of!(BtreeHeader, leftsib), 0x08);
        assert_eq!(offset_of!(BtreeHeader, rightsib), 0x0c);
        assert_eq!(offset_of!(BtreeHeader, block), 0x10);
        assert_eq!(offset_of!(BtreeHeader, lsn), 0x18);
        assert_eq!(offset_of!(BtreeHeader, uuid), 0x20);
        assert_eq!(offset_of!(BtreeHeader, owner), 0x30);
        assert_eq!(offset_of!(BtreeHeader, crc), 0x34);
    }

    /// Btree header endianness: big-endian except CRC little-endian.
    ///
    /// Source: `xfs_ag.go:259-271` (`putBE32`/`putBE16`/`putBE64` vs
    /// `putLE32` at `0x34`).
    #[test]
    fn btree_header_endianness() {
        let mut raw = [0u8; 56];
        raw[0x00..0x04].copy_from_slice(&0x4941_4233u32.to_be_bytes());
        raw[0x04..0x06].copy_from_slice(&1u16.to_be_bytes());
        raw[0x06..0x08].copy_from_slice(&5u16.to_be_bytes());
        raw[0x08..0x0c].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        raw[0x10..0x18].copy_from_slice(&0x1234_5678_9abc_def0u64.to_be_bytes());
        raw[0x30..0x34].copy_from_slice(&0u32.to_be_bytes());
        raw[0x34..0x38].copy_from_slice(&0xcaf1_babeu32.to_le_bytes());

        let h = BtreeHeader::read_from_bytes(&raw).expect("btree header from bytes");
        assert_eq!(h.magic.get(), 0x4941_4233);
        assert_eq!(h.level.get(), 1);
        assert_eq!(h.numrecs.get(), 5);
        assert_eq!(h.leftsib.get(), 0xffff_ffff);
        assert_eq!(h.block.get(), 0x1234_5678_9abc_def0);
        assert_eq!(h.owner.get(), 0);
        assert_eq!(h.crc.get(), 0xcaf1_babe);
    }

    // ---- dinode offsets, pinned to `xfs_inode.go:9-34` -------------------

    #[test]
    fn dinode_is_512() {
        assert_eq!(size_of::<Dinode>(), 512);
    }

    /// Dinode field offsets pinned to `xfs_inode.go:9-34`.
    ///
    /// Source: `xfs_inode.go:16-31` (comment block listing offsets).
    /// Kernel: `fs/xfs/libxfs/xfs_format.h` `struct xfs_dinode`.
    #[test]
    fn dinode_offsets() {
        assert_eq!(offset_of!(Dinode, magic), 0x00);
        assert_eq!(offset_of!(Dinode, mode), 0x02);
        assert_eq!(offset_of!(Dinode, version), 0x04);
        assert_eq!(offset_of!(Dinode, format), 0x05);
        assert_eq!(offset_of!(Dinode, metatype), 0x06);
        assert_eq!(offset_of!(Dinode, uid), 0x08);
        assert_eq!(offset_of!(Dinode, gid), 0x0c);
        assert_eq!(offset_of!(Dinode, nlink), 0x10);
        assert_eq!(offset_of!(Dinode, projid_lo), 0x14);
        assert_eq!(offset_of!(Dinode, projid_hi), 0x16);
        assert_eq!(offset_of!(Dinode, _pad_0x18), 0x18);
        assert_eq!(offset_of!(Dinode, atime), 0x20);
        assert_eq!(offset_of!(Dinode, mtime), 0x28);
        assert_eq!(offset_of!(Dinode, ctime), 0x30);
        assert_eq!(offset_of!(Dinode, size), 0x38);
        assert_eq!(offset_of!(Dinode, nblocks), 0x40);
        assert_eq!(offset_of!(Dinode, extsize), 0x48);
        assert_eq!(offset_of!(Dinode, nextents), 0x4c);
        assert_eq!(offset_of!(Dinode, anextents), 0x50);
        assert_eq!(offset_of!(Dinode, forkoff), 0x52);
        assert_eq!(offset_of!(Dinode, aformat), 0x53);
        assert_eq!(offset_of!(Dinode, dmevmask), 0x54);
        assert_eq!(offset_of!(Dinode, dmstate), 0x58);
        assert_eq!(offset_of!(Dinode, flags), 0x5a);
        assert_eq!(offset_of!(Dinode, r#gen), 0x5c);
        assert_eq!(offset_of!(Dinode, next_unlinked), 0x60);
        assert_eq!(offset_of!(Dinode, crc), 0x64);
        assert_eq!(offset_of!(Dinode, changecount), 0x68);
        assert_eq!(offset_of!(Dinode, lsn), 0x70);
        assert_eq!(offset_of!(Dinode, flags2), 0x78);
        assert_eq!(offset_of!(Dinode, cowextsize), 0x80);
        assert_eq!(offset_of!(Dinode, _pad_0x84), 0x84);
        assert_eq!(offset_of!(Dinode, crtime), 0x90);
        assert_eq!(offset_of!(Dinode, ino), 0x98);
        assert_eq!(offset_of!(Dinode, uuid), 0xa0);
        assert_eq!(offset_of!(Dinode, literal), 0xb0);
    }

    /// Dinode endianness: big-endian except CRC little-endian.
    ///
    /// Source: `xfs_inode.go:227-298` (`putBE*` vs `putLE32` at `0x64`).
    #[test]
    fn dinode_endianness() {
        let mut raw = [0u8; 512];
        raw[0x00..0x02].copy_from_slice(&0x494eu16.to_be_bytes());
        raw[0x02..0x04].copy_from_slice(&0o100644u16.to_be_bytes());
        raw[0x04] = 3;
        raw[0x05] = 1;
        raw[0x08..0x0c].copy_from_slice(&1000u32.to_be_bytes());
        raw[0x38..0x40].copy_from_slice(&12345u64.to_be_bytes());
        raw[0x40..0x48].copy_from_slice(&2u64.to_be_bytes());
        raw[0x4c..0x50].copy_from_slice(&1u32.to_be_bytes());
        raw[0x52] = 5;
        raw[0x60..0x64].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        raw[0x64..0x68].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        raw[0x68..0x70].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        raw[0x98..0xa0].copy_from_slice(&128u64.to_be_bytes());
        let din = Dinode::read_from_bytes(&raw).expect("dinode from bytes");
        assert_eq!(din.magic.get(), 0x494e);
        assert_eq!(din.mode.get(), 0o100644);
        assert_eq!(din.version, 3);
        assert_eq!(din.format, 1);
        assert_eq!(din.uid.get(), 1000);
        assert_eq!(din.size.get(), 12345);
        assert_eq!(din.nblocks.get(), 2);
        assert_eq!(din.nextents.get(), 1);
        assert_eq!(din.forkoff, 5);
        assert_eq!(din.next_unlinked.get(), 0xffff_ffff);
        assert_eq!(din.crc.get(), 0xdead_beef);
        assert_eq!(din.changecount.get(), 0x1122_3344_5566_7788);
        assert_eq!(din.ino.get(), 128);
    }

    // ---- CRC helper ----------------------------------------------------

    /// CRC seed matches Go `crc32c` at `xfs_format.go:41-47`.
    ///
    /// Go seeds with `0xFFFFFFFF` and final-XORs with `0xFFFFFFFF`; the
    /// standard CRC-32C/ISCSI checksum is that value. The test vector is
    /// the empty slice (checksum `0x0000_0000`) and `b"123456789"`
    /// (Castagnoli test vector `0xE3069283`).
    #[test]
    fn crc32c_known_vectors() {
        assert_eq!(crate::format::crc32c(b""), 0x0000_0000);
        // Standard CRC-32C test vector for "123456789".
        assert_eq!(crate::format::crc32c(b"123456789"), 0xe306_9283);
    }

    /// The verifier recomputes `crc32c` over a block with the stored
    /// CRC field zeroed (`verifyCRC` at `xfs_format.go:31-37`) and
    /// compares it with the little-endian stored field. A block with
    /// the correct field passes that check, and one flipped payload
    /// byte fails it.
    #[test]
    fn crc32c_zeroed_field() {
        let mut block = [0xabu8; 512];
        block[0xe0..0xe4].copy_from_slice(&[0, 0, 0, 0]);
        // Pinned known answer for this exact zeroed block.
        assert_eq!(crate::format::crc32c(&block), 0x7fc4_369f);
        // Positive: the stored field round-trips the verifier's check.
        block[0xe0..0xe4].copy_from_slice(&0x7fc4_369fu32.to_le_bytes());
        let stored = u32::from_le_bytes(block[0xe0..0xe4].try_into().unwrap());
        let mut zeroed = block;
        zeroed[0xe0..0xe4].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(crate::format::crc32c(&zeroed), stored);
        // Negative: one flipped payload byte changes the checksum.
        zeroed[0] ^= 0x01;
        assert_ne!(crate::format::crc32c(&zeroed), stored);
    }
}

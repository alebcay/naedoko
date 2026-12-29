//! On-disk EROFS types and constants from `fs/erofs/erofs_fs.h`.
//!
//! Every struct reproduces the kernel layout with explicit padding
//! fields, little-endian wrappers and `#[repr(C)]` (or packed where the
//! header marks `__packed`). The const size assertions pin the struct
//! sizes that the header's BUILD_BUG_ON block enforces. Line citations
//! refer to torvalds/linux commit
//! `e87827da8c351db0de504534e6aa17be3014bc25` (2026-06-21); the block
//! drifts across kernel versions (see docs/erofs.md).

use zerocopy::byteorder::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Offset of the superblock in the image.
///
/// The header defines `EROFS_SUPER_OFFSET 1024` at
/// `fs/erofs/erofs_fs.h:13`.
pub(crate) const SUPERBLOCK_OFFSET: u64 = 1024;

/// Filesystem block size for composefs images.
///
/// The Go code records 4096 at `internal/composefs/erofs.go:15` and
/// `xattr.go:26`; the kernel header uses `blkszbits` with 12.
pub(crate) const BLOCK_SIZE: u64 = 4096;

/// Block-size shift for composefs images.
pub(crate) const BLOCK_SIZE_BITS: u8 = 12;

/// Size of a compact inode.
pub(crate) const COMPACT_INODE_SIZE: usize = 32;

/// Size of an extended inode.
pub(crate) const EXTENDED_INODE_SIZE: usize = 64;

/// Size of a directory entry.
pub(crate) const DIRENT_SIZE: usize = 12;

/// Size of the xattr ibody header.
pub(crate) const XATTR_IBODY_HEADER_SIZE: usize = 12;

/// EROFS superblock magic `0xE0F5E1E2` (`fs/erofs/erofs_fs.h:55`).
pub(crate) const EROFS_SUPER_MAGIC: u32 = 0xe0f5e1e2;

/// Composefs header magic `0xd078629a` (`erofs.go:61`).
pub(crate) const COMPOSEFS_MAGIC: u32 = 0xd078629a;

/// Null chunk address `EROFS_NULL_ADDR` (`fs/erofs/erofs_fs.h:265`).
pub(crate) const EROFS_NULL_ADDR: u32 = 0xffff_ffff;

/// Maximum name length (`fs/erofs/erofs_fs.h:294`).
pub(crate) const EROFS_NAME_LEN: usize = 255;

// xattr index constants (`fs/erofs/erofs_fs.h:212-218`)

/// Index for `system.posix_acl_access`.
pub(crate) const XATTR_INDEX_POSIX_ACL_ACCESS: u8 = 2;
/// Index for `system.posix_acl_default`.
pub(crate) const XATTR_INDEX_POSIX_ACL_DEFAULT: u8 = 3;
/// Long-name prefix mask (`fs/erofs/erofs_fs.h:225`).
pub(crate) const XATTR_LONG_PREFIX_MASK: u8 = 0x7f;

/// Prefix for index 1.
pub(crate) const XATTR_PREFIX_USER: &str = "user.";
/// Prefix for index 4.
pub(crate) const XATTR_PREFIX_TRUSTED: &str = "trusted.";
/// Prefix for index 5.
pub(crate) const XATTR_PREFIX_LUSTRE: &str = "lustre.";
/// Prefix for index 6.
pub const XATTR_PREFIX_SECURITY: &str = "security.";
/// Prefix for index 7.
pub const XATTR_PREFIX_SYSTEM: &str = "system.";

// ---------------------------------------------------------------------------
// Newtype wrappers with checked arithmetic
// ---------------------------------------------------------------------------

/// Node identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nid(pub u32);

impl Nid {
    /// Creates a new NID.
    #[must_use]
    pub const fn new(v: u32) -> Self {
        Self(v)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// Checked addition of a raw offset.
    #[must_use]
    pub fn checked_add_raw(self, rhs: u32) -> Option<Self> {
        self.0.checked_add(rhs).map(Self)
    }

    /// Checked subtraction.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Self)
    }

    /// Checked multiplication.
    #[must_use]
    pub fn checked_mul(self, rhs: u32) -> Option<Self> {
        self.0.checked_mul(rhs).map(Self)
    }
}

/// Block number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockNo(pub u32);

// demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant
#[allow(dead_code)]
impl BlockNo {
    /// Creates a new block number.
    #[must_use]
    pub const fn new(v: u32) -> Self {
        Self(v)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// Checked addition of a raw offset.
    #[must_use]
    pub fn checked_add_raw(self, rhs: u32) -> Option<Self> {
        self.0.checked_add(rhs).map(Self)
    }

    /// Checked multiplication.
    #[must_use]
    pub fn checked_mul(self, rhs: u32) -> Option<Self> {
        self.0.checked_mul(rhs).map(Self)
    }

    /// Checked byte offset of this block (`block * BLOCK_SIZE`).
    #[must_use]
    pub fn checked_byte_offset(self) -> Option<u64> {
        (self.0 as u64).checked_mul(BLOCK_SIZE)
    }
}

/// Chunk index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
// demoted item retained for documentation; unused after demotion but kept for invariant
#[allow(dead_code)]
pub struct ChunkIndex(pub u32);

// demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant
#[allow(dead_code)]
impl ChunkIndex {
    /// Creates a new chunk index.
    #[must_use]
    pub const fn new(v: u32) -> Self {
        Self(v)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// Checked multiplication.
    #[must_use]
    pub fn checked_mul(self, rhs: u32) -> Option<Self> {
        self.0.checked_mul(rhs).map(Self)
    }
}

// ---------------------------------------------------------------------------
// On-disk structs
// ---------------------------------------------------------------------------

/// EROFS superblock, 128 bytes at offset 1024.
///
/// Layout follows `struct erofs_super_block` at
/// `fs/erofs/erofs_fs.h:54-93`; the 128-byte base size is
/// `128 + sb_extslots * 16` with `sb_extslots == 0` (header line 59).
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Superblock {
    /// File system magic number at offset 0 (`fs/erofs/erofs_fs.h:55`).
    pub magic: U32,
    /// Checksum at offset 4 (header line 56).
    pub checksum: U32,
    /// Compatible feature flags at offset 8 (line 57).
    pub feature_compat: U32,
    /// Block size bits at offset 12 (line 58).
    pub blkszbits: u8,
    /// Superblock extension slots at offset 13 (line 59).
    pub sb_extslots: u8,
    /// Root NID or blocks high at offset 14 (lines 60-63).
    pub rootnid_2b: U16,
    /// Total inode count at offset 16 (line 64).
    pub inos: U64,
    /// Epoch at offset 24 (line 65).
    pub epoch: U64,
    /// Fixed nanoseconds at offset 32 (line 66).
    pub fixed_nsec: U32,
    /// Blocks count low at offset 36 (line 67).
    pub blocks_lo: U32,
    /// Metadata block address at offset 40 (line 68).
    pub meta_blkaddr: U32,
    /// Shared xattr block address at offset 44 (line 69).
    pub xattr_blkaddr: U32,
    /// Volume UUID at offset 48 (line 70).
    pub uuid: [u8; 16],
    /// Volume name at offset 64 (line 71).
    pub volume_name: [u8; 16],
    /// Incompatible feature flags at offset 80 (line 72).
    pub feature_incompat: U32,
    /// Available compression algorithms at offset 84 (lines 73-78).
    pub available_compr_algs: U16,
    /// Extra device count at offset 86 (line 79).
    pub extra_devices: U16,
    /// Device slot offset at offset 88 (line 80).
    pub devt_slotoff: U16,
    /// Directory block bits at offset 90 (line 81).
    pub dirblkbits: u8,
    /// Long xattr prefix count at offset 91 (line 82).
    pub xattr_prefix_count: u8,
    /// Long xattr prefix start at offset 92 (line 83).
    pub xattr_prefix_start: U32,
    /// Packed inode NID at offset 96 (line 84).
    pub packed_nid: U64,
    /// Xattr filter reserved at offset 104 (line 85).
    pub xattr_filter_reserved: u8,
    /// Ishare xattr prefix id at offset 105 (line 86).
    pub ishare_xattr_prefix_id: u8,
    /// Reserved at offset 106 (line 87).
    pub reserved: [u8; 2],
    /// Build time at offset 108 (line 88).
    pub build_time: U32,
    /// 48-bit root NID at offset 112 (line 89).
    pub rootnid_8b: U64,
    /// Reserved at offset 120 (line 90).
    pub reserved2: U64,
}

/// 32-byte compact inode.
///
/// Layout follows `struct erofs_inode_compact` at
/// `fs/erofs/erofs_fs.h:161-174` and its `BUILD_BUG_ON` at line 450.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct InodeCompact {
    /// Inode format hints at offset 0 (line 162).
    pub i_format: U16,
    /// Inline xattr count at offset 2 (line 163).
    pub i_xattr_icount: U16,
    /// File mode at offset 4 (line 164).
    pub i_mode: U16,
    /// Nlink or blocks/startblk high at offset 6 (line 165).
    pub i_nb: U16,
    /// File size at offset 8 (line 166).
    pub i_size: U32,
    /// Mtime at offset 12 (line 167).
    pub i_mtime: U32,
    /// Union i_u at offset 16 (line 168).
    pub i_u: U32,
    /// Inode number at offset 20 (line 170).
    pub i_ino: U32,
    /// UID at offset 24 (line 171).
    pub i_uid: U16,
    /// GID at offset 26 (line 172).
    pub i_gid: U16,
    /// Reserved at offset 28 (line 173).
    pub i_reserved: U32,
}

/// 64-byte extended inode.
///
/// Layout follows `struct erofs_inode_extended` at
/// `fs/erofs/erofs_fs.h:177-192` and its `BUILD_BUG_ON` at line 451.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct InodeExtended {
    /// Inode format hints at offset 0 (line 178).
    pub i_format: U16,
    /// Inline xattr count at offset 2 (line 179).
    pub i_xattr_icount: U16,
    /// File mode at offset 4 (line 180).
    pub i_mode: U16,
    /// Nlink or blocks/startblk high at offset 6 (line 181).
    pub i_nb: U16,
    /// File size at offset 8 (line 182).
    pub i_size: U64,
    /// Union i_u at offset 16 (line 183).
    pub i_u: U32,
    /// Inode number at offset 20 (line 185).
    pub i_ino: U32,
    /// UID at offset 24 (line 186).
    pub i_uid: U32,
    /// GID at offset 28 (line 187).
    pub i_gid: U32,
    /// Mtime seconds at offset 32 (line 188).
    pub i_mtime: U64,
    /// Mtime nanoseconds at offset 40 (line 189).
    pub i_mtime_nsec: U32,
    /// Link count at offset 44 (line 190).
    pub i_nlink: U32,
    /// Reserved at offset 48 (line 191).
    pub i_reserved2: [u8; 16],
}

/// Directory entry, 12 bytes.
///
/// Layout follows `struct erofs_dirent` at
/// `fs/erofs/erofs_fs.h:281-286` and its `BUILD_BUG_ON` at line 458.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
pub struct Dirent {
    /// Node number at offset 0 (line 282).
    pub nid: U64,
    /// Name offset at offset 8 (line 283).
    pub nameoff: U16,
    /// File type at offset 10 (line 284).
    pub file_type: u8,
    /// Reserved at offset 11 (line 285).
    pub reserved: u8,
}

/// Xattr ibody header, 12 bytes.
///
/// Layout follows `struct erofs_xattr_ibody_header` at
/// `fs/erofs/erofs_fs.h:205-210` and its `BUILD_BUG_ON` at line 452.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct XattrIbodyHeader {
    /// Name filter at offset 0 (line 206).
    pub h_name_filter: U32,
    /// Shared count at offset 4 (line 207).
    pub h_shared_count: u8,
    /// Reserved at offset 5 (line 208).
    pub h_reserved2: [u8; 7],
}

/// Xattr entry, 4 bytes.
///
/// Layout follows `struct erofs_xattr_entry` at
/// `fs/erofs/erofs_fs.h:232-238` and its `BUILD_BUG_ON` at line 453.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub(crate) struct XattrEntry {
    /// Name length at offset 0 (line 233).
    pub e_name_len: u8,
    /// Name index at offset 1 (line 234).
    pub e_name_index: u8,
    /// Value size at offset 2 (line 235).
    pub e_value_size: U16,
}

// ---------------------------------------------------------------------------
// Const size assertions
// ---------------------------------------------------------------------------

const _: () = assert!(core::mem::size_of::<Superblock>() == 128);
const _: () = assert!(core::mem::size_of::<InodeCompact>() == 32);
const _: () = assert!(core::mem::size_of::<InodeExtended>() == 64);
const _: () = assert!(core::mem::size_of::<Dirent>() == 12);
const _: () = assert!(core::mem::size_of::<XattrIbodyHeader>() == 12);
const _: () = assert!(core::mem::size_of::<XattrEntry>() == 4);

// ---------------------------------------------------------------------------
// Offset-pinning tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn superblock_is_128() {
        assert_eq!(size_of::<Superblock>(), 128);
    }

    #[test]
    fn compact_inode_is_32() {
        assert_eq!(size_of::<InodeCompact>(), 32);
    }

    #[test]
    fn extended_inode_is_64() {
        assert_eq!(size_of::<InodeExtended>(), 64);
    }

    #[test]
    fn dirent_is_12() {
        assert_eq!(size_of::<Dirent>(), 12);
    }

    #[test]
    fn ibody_header_is_12() {
        assert_eq!(size_of::<XattrIbodyHeader>(), 12);
    }

    #[test]
    fn xattr_entry_is_4() {
        assert_eq!(size_of::<XattrEntry>(), 4);
    }

    /// Superblock field offsets pinned to `fs/erofs/erofs_fs.h:54-93`.
    ///
    /// Source: `fs/erofs/erofs_fs.h:54` (`struct erofs_super_block`).
    #[test]
    fn superblock_offsets() {
        assert_eq!(offset_of!(Superblock, magic), 0);
        assert_eq!(offset_of!(Superblock, checksum), 4);
        assert_eq!(offset_of!(Superblock, feature_compat), 8);
        assert_eq!(offset_of!(Superblock, blkszbits), 12);
        assert_eq!(offset_of!(Superblock, sb_extslots), 13);
        assert_eq!(offset_of!(Superblock, rootnid_2b), 14);
        assert_eq!(offset_of!(Superblock, inos), 16);
        assert_eq!(offset_of!(Superblock, epoch), 24);
        assert_eq!(offset_of!(Superblock, fixed_nsec), 32);
        assert_eq!(offset_of!(Superblock, blocks_lo), 36);
        assert_eq!(offset_of!(Superblock, meta_blkaddr), 40);
        assert_eq!(offset_of!(Superblock, xattr_blkaddr), 44);
        assert_eq!(offset_of!(Superblock, uuid), 48);
        assert_eq!(offset_of!(Superblock, volume_name), 64);
        assert_eq!(offset_of!(Superblock, feature_incompat), 80);
        assert_eq!(offset_of!(Superblock, available_compr_algs), 84);
        assert_eq!(offset_of!(Superblock, extra_devices), 86);
        assert_eq!(offset_of!(Superblock, devt_slotoff), 88);
        assert_eq!(offset_of!(Superblock, dirblkbits), 90);
        assert_eq!(offset_of!(Superblock, xattr_prefix_count), 91);
        assert_eq!(offset_of!(Superblock, xattr_prefix_start), 92);
        assert_eq!(offset_of!(Superblock, packed_nid), 96);
        assert_eq!(offset_of!(Superblock, xattr_filter_reserved), 104);
        assert_eq!(offset_of!(Superblock, ishare_xattr_prefix_id), 105);
        assert_eq!(offset_of!(Superblock, reserved), 106);
        assert_eq!(offset_of!(Superblock, build_time), 108);
        assert_eq!(offset_of!(Superblock, rootnid_8b), 112);
        assert_eq!(offset_of!(Superblock, reserved2), 120);
    }

    /// Superblock little-endian round-trip (`fs/erofs/erofs_fs.h:55-68`).
    ///
    /// Source: `fs/erofs/erofs_fs.h:55` (`__le32 magic` etc.).
    #[test]
    fn superblock_endianness() {
        let mut raw = [0u8; 128];
        // magic 0xE0F5E1E2 LE at 0
        raw[0..4].copy_from_slice(&0xE0F5E1E2u32.to_le_bytes());
        // blkszbits 12 at 12
        raw[12] = 12;
        // inos 42 at 16 LE
        raw[16..24].copy_from_slice(&42u64.to_le_bytes());
        // blocks_lo 7 at 36 LE
        raw[36..40].copy_from_slice(&7u32.to_le_bytes());
        // meta_blkaddr 2 at 40 LE
        raw[40..44].copy_from_slice(&2u32.to_le_bytes());

        let sb = Superblock::read_from_bytes(&raw).expect("superblock from bytes");
        assert_eq!(sb.magic.get(), 0xE0F5E1E2);
        assert_eq!(sb.blkszbits, 12);
        assert_eq!(sb.inos.get(), 42);
        assert_eq!(sb.blocks_lo.get(), 7);
        assert_eq!(sb.meta_blkaddr.get(), 2);
    }

    /// Compact inode offsets pinned to `fs/erofs/erofs_fs.h:161-174`.
    ///
    /// Source: `fs/erofs/erofs_fs.h:161` (`struct erofs_inode_compact`).
    #[test]
    fn compact_inode_offsets() {
        assert_eq!(offset_of!(InodeCompact, i_format), 0);
        assert_eq!(offset_of!(InodeCompact, i_xattr_icount), 2);
        assert_eq!(offset_of!(InodeCompact, i_mode), 4);
        assert_eq!(offset_of!(InodeCompact, i_nb), 6);
        assert_eq!(offset_of!(InodeCompact, i_size), 8);
        assert_eq!(offset_of!(InodeCompact, i_mtime), 12);
        assert_eq!(offset_of!(InodeCompact, i_u), 16);
        assert_eq!(offset_of!(InodeCompact, i_ino), 20);
        assert_eq!(offset_of!(InodeCompact, i_uid), 24);
        assert_eq!(offset_of!(InodeCompact, i_gid), 26);
        assert_eq!(offset_of!(InodeCompact, i_reserved), 28);
    }

    /// Compact inode little-endian round-trip (`fs/erofs/erofs_fs.h:162-173`).
    ///
    /// Source: `fs/erofs/erofs_fs.h:162` (`__le16 i_format` etc.).
    #[test]
    fn compact_inode_endianness() {
        let mut raw = [0u8; 32];
        raw[0..2].copy_from_slice(&0x0002u16.to_le_bytes());
        raw[2..4].copy_from_slice(&1u16.to_le_bytes());
        raw[4..6].copy_from_slice(&0o040755u16.to_le_bytes());
        raw[6..8].copy_from_slice(&1u16.to_le_bytes());
        raw[8..12].copy_from_slice(&4096u32.to_le_bytes());
        raw[12..16].copy_from_slice(&0u32.to_le_bytes());
        raw[16..20].copy_from_slice(&5u32.to_le_bytes());
        raw[20..24].copy_from_slice(&1u32.to_le_bytes());
        raw[24..26].copy_from_slice(&1000u16.to_le_bytes());
        raw[26..28].copy_from_slice(&1000u16.to_le_bytes());

        let inode = InodeCompact::read_from_bytes(&raw).expect("inode from bytes");
        assert_eq!(inode.i_format.get(), 0x0002);
        assert_eq!(inode.i_xattr_icount.get(), 1);
        assert_eq!(inode.i_mode.get(), 0o040755);
        assert_eq!(inode.i_size.get(), 4096);
        assert_eq!(inode.i_uid.get(), 1000);
        assert_eq!(inode.i_gid.get(), 1000);
    }

    /// Extended inode offsets pinned to `fs/erofs/erofs_fs.h:177-192`.
    ///
    /// Source: `fs/erofs/erofs_fs.h:177` (`struct erofs_inode_extended`).
    #[test]
    fn extended_inode_offsets() {
        assert_eq!(offset_of!(InodeExtended, i_format), 0);
        assert_eq!(offset_of!(InodeExtended, i_xattr_icount), 2);
        assert_eq!(offset_of!(InodeExtended, i_mode), 4);
        assert_eq!(offset_of!(InodeExtended, i_nb), 6);
        assert_eq!(offset_of!(InodeExtended, i_size), 8);
        assert_eq!(offset_of!(InodeExtended, i_u), 16);
        assert_eq!(offset_of!(InodeExtended, i_ino), 20);
        assert_eq!(offset_of!(InodeExtended, i_uid), 24);
        assert_eq!(offset_of!(InodeExtended, i_gid), 28);
        assert_eq!(offset_of!(InodeExtended, i_mtime), 32);
        assert_eq!(offset_of!(InodeExtended, i_mtime_nsec), 40);
        assert_eq!(offset_of!(InodeExtended, i_nlink), 44);
        assert_eq!(offset_of!(InodeExtended, i_reserved2), 48);
    }

    /// Extended inode little-endian round-trip (`fs/erofs/erofs_fs.h:178-192`).
    ///
    /// Source: `fs/erofs/erofs_fs.h:178` (`__le16 i_format` etc.).
    #[test]
    fn extended_inode_endianness() {
        let mut raw = [0u8; 64];
        raw[0..2].copy_from_slice(&0x0001u16.to_le_bytes());
        raw[8..16].copy_from_slice(&0x1234_5678_9ABCu64.to_le_bytes());
        raw[24..28].copy_from_slice(&1000u32.to_le_bytes());
        raw[32..40].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());

        let inode = InodeExtended::read_from_bytes(&raw).expect("inode from bytes");
        assert_eq!(inode.i_format.get(), 0x0001);
        assert_eq!(inode.i_size.get(), 0x1234_5678_9ABC);
        assert_eq!(inode.i_uid.get(), 1000);
        assert_eq!(inode.i_mtime.get(), 0x1122_3344_5566_7788);
    }

    /// Dirent offsets pinned to `fs/erofs/erofs_fs.h:281-286`.
    ///
    /// Source: `fs/erofs/erofs_fs.h:281` (`struct erofs_dirent`).
    #[test]
    fn dirent_offsets() {
        assert_eq!(offset_of!(Dirent, nid), 0);
        assert_eq!(offset_of!(Dirent, nameoff), 8);
        assert_eq!(offset_of!(Dirent, file_type), 10);
        assert_eq!(offset_of!(Dirent, reserved), 11);
    }

    /// Dirent little-endian round-trip (`fs/erofs/erofs_fs.h:282-284`).
    ///
    /// Source: `fs/erofs/erofs_fs.h:282` (`__le64 nid` etc.).
    #[test]
    fn dirent_endianness() {
        let mut raw = [0u8; 12];
        raw[0..8].copy_from_slice(&42u64.to_le_bytes());
        raw[8..10].copy_from_slice(&12u16.to_le_bytes());
        raw[10] = 2;

        let d = Dirent::read_from_bytes(&raw).expect("dirent from bytes");
        assert_eq!(d.nid.get(), 42);
        assert_eq!(d.nameoff.get(), 12);
        assert_eq!(d.file_type, 2);
    }

    /// Xattr ibody header offsets pinned to `fs/erofs/erofs_fs.h:205-210`.
    ///
    /// Source: `fs/erofs/erofs_fs.h:205` (`struct erofs_xattr_ibody_header`).
    #[test]
    fn ibody_header_offsets() {
        assert_eq!(offset_of!(XattrIbodyHeader, h_name_filter), 0);
        assert_eq!(offset_of!(XattrIbodyHeader, h_shared_count), 4);
        assert_eq!(offset_of!(XattrIbodyHeader, h_reserved2), 5);
    }

    /// Xattr ibody header little-endian round-trip (`fs/erofs/erofs_fs.h:206-208`).
    ///
    /// Source: `fs/erofs/erofs_fs.h:206` (`__le32 h_name_filter` etc.).
    #[test]
    fn ibody_header_endianness() {
        let mut raw = [0u8; 12];
        raw[0..4].copy_from_slice(&0xA5A5_A5A5u32.to_le_bytes());
        raw[4] = 3;

        let h = XattrIbodyHeader::read_from_bytes(&raw).expect("header from bytes");
        assert_eq!(h.h_name_filter.get(), 0xA5A5_A5A5);
        assert_eq!(h.h_shared_count, 3);
    }

    /// Xattr entry offsets pinned to `fs/erofs/erofs_fs.h:232-238`.
    ///
    /// Source: `fs/erofs/erofs_fs.h:232` (`struct erofs_xattr_entry`).
    #[test]
    fn xattr_entry_offsets() {
        assert_eq!(offset_of!(XattrEntry, e_name_len), 0);
        assert_eq!(offset_of!(XattrEntry, e_name_index), 1);
        assert_eq!(offset_of!(XattrEntry, e_value_size), 2);
    }

    /// Xattr entry little-endian round-trip (`fs/erofs/erofs_fs.h:233-235`).
    ///
    /// Source: `fs/erofs/erofs_fs.h:233` (`__u8 e_name_len` etc.).
    #[test]
    fn xattr_entry_endianness() {
        let mut raw = [0u8; 4];
        raw[0] = 4;
        raw[1] = 4;
        raw[2..4].copy_from_slice(&0x0102u16.to_le_bytes());

        let e = XattrEntry::read_from_bytes(&raw).expect("entry from bytes");
        assert_eq!(e.e_name_len, 4);
        assert_eq!(e.e_name_index, 4);
        assert_eq!(e.e_value_size.get(), 0x0102);
    }
}

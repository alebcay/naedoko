//! The superblock: [`RawSuperblock`], the three feature masks and the
//! validated [`Superblock`].

use crate::Ext4Error;
use crate::csum;
use bitflags::bitflags;
use zerocopy::byteorder::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// The ext4 magic number, `s_magic`.
pub(crate) const EXT4_MAGIC: u16 = 0xEF53;

/// The largest `s_log_block_size` the parser accepts: `1024 << 53` is
/// `2 ^ 63`, the largest block size a `u64` holds.
const MAX_LOG_BLOCK_SIZE: u32 = 53;

/// The size of the base inode structure, in bytes
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>: the inode
/// fields up to `i_projid` end at 0x80).
pub(crate) const BASE_INODE_SIZE: u16 = 128;

/// The group-descriptor size without the 64bit feature, in bytes
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>: the
/// descriptor "was only 32 bytes long and therefore ends at
/// bg_checksum").
pub(crate) const BASE_DESC_SIZE: u16 = 32;

/// The group-descriptor size the 64bit feature requires at minimum
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>: with
/// the feature the descriptor "expands to at least the 64 bytes",
/// ending at `bg_reserved`).
pub(crate) const MIN_DESC_SIZE_64BIT: u16 = 64;

/// The largest group-descriptor size the kernel accepts
/// (kernel fs/ext4/ext4.h: EXT4_MAX_DESC_SIZE is EXT4_MIN_BLOCK_SIZE,
/// 1024).
pub(crate) const MAX_DESC_SIZE: u16 = 1024;

/// The metadata checksum algorithm the reader implements: crc32c
/// (<https://docs.kernel.org/filesystems/ext4/super.html>: of
/// s_checksum_type, "The only valid value is 1 (crc32c)").
const CRC32C_CHECKSUM_TYPE: u8 = 1;

/// The offset of `s_checksum`, and so the length the superblock
/// checksum covers: the field is the last one in the structure, so
/// the covered bytes are `sb[..0x3FC]` and the checksum itself closes
/// the 1024 (<https://docs.kernel.org/filesystems/ext4/super.html>).
const CHECKSUM_COVERAGE: usize = 0x3FC;

bitflags! {
    /// `s_feature_compat`, the compatible feature set at superblock
    /// offset 0x5C: a kernel that does not know a bit can still read
    /// and write the filesystem
    /// (<https://docs.kernel.org/filesystems/ext4/super.html>).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FeaturesCompat: u32 {
        /// 0x1: directory preallocation (COMPAT_DIR_PREALLOC).
        const DIR_PREALLOC = 0x1;
        /// 0x2: "imagic inodes" (COMPAT_IMAGIC_INODES).
        const IMAGIC_INODES = 0x2;
        /// 0x4: has a journal (COMPAT_HAS_JOURNAL).
        const HAS_JOURNAL = 0x4;
        /// 0x8: extended attributes (COMPAT_EXT_ATTR).
        const EXT_ATTR = 0x8;
        /// 0x10: reserved GDT blocks for filesystem expansion
        /// (COMPAT_RESIZE_INODE).
        const RESIZE_INODE = 0x10;
        /// 0x20: directory indices (COMPAT_DIR_INDEX).
        const DIR_INDEX = 0x20;
        /// 0x40: lazy block groups (COMPAT_LAZY_BG).
        const LAZY_BG = 0x40;
        /// 0x80: exclude inode (COMPAT_EXCLUDE_INODE).
        const EXCLUDE_INODE = 0x80;
        /// 0x100: exclude bitmap (COMPAT_EXCLUDE_BITMAP).
        const EXCLUDE_BITMAP = 0x100;
        /// 0x200: sparse super block, v2 (COMPAT_SPARSE_SUPER2).
        const SPARSE_SUPER2 = 0x200;
        /// 0x400: fast commits (COMPAT_FAST_COMMIT).
        const FAST_COMMIT = 0x400;
        /// 0x1000: orphan file allocated (COMPAT_ORPHAN_FILE).
        const ORPHAN_FILE = 0x1000;
    }
}

bitflags! {
    /// `s_feature_incompat`, the incompatible feature set at
    /// superblock offset 0x60: a kernel that does not know a bit must
    /// refuse the filesystem
    /// (<https://docs.kernel.org/filesystems/ext4/super.html>).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FeaturesIncompat: u32 {
        /// 0x1: compression (INCOMPAT_COMPRESSION).
        const COMPRESSION = 0x1;
        /// 0x2: directory entries record the file type
        /// (INCOMPAT_FILETYPE).
        const FILETYPE = 0x2;
        /// 0x4: the filesystem needs recovery (INCOMPAT_RECOVER).
        const RECOVER = 0x4;
        /// 0x8: the filesystem has a separate journal device
        /// (INCOMPAT_JOURNAL_DEV).
        const JOURNAL_DEV = 0x8;
        /// 0x10: meta block groups (INCOMPAT_META_BG).
        const META_BG = 0x10;
        /// 0x40: files use extents (INCOMPAT_EXTENTS).
        const EXTENTS = 0x40;
        /// 0x80: a filesystem size of 2^64 blocks (INCOMPAT_64BIT).
        const _64BIT = 0x80;
        /// 0x100: multiple mount protection (INCOMPAT_MMP).
        const MMP = 0x100;
        /// 0x200: flexible block groups (INCOMPAT_FLEX_BG).
        const FLEX_BG = 0x200;
        /// 0x400: inodes can store large extended attribute values
        /// (INCOMPAT_EA_INODE).
        const EA_INODE = 0x400;
        /// 0x1000: data in directory entries (INCOMPAT_DIRDATA).
        const DIRDATA = 0x1000;
        /// 0x2000: the metadata checksum seed is stored in the
        /// superblock (INCOMPAT_CSUM_SEED).
        const CSUM_SEED = 0x2000;
        /// 0x4000: directories larger than 2GB or a 3-level htree
        /// (INCOMPAT_LARGEDIR).
        const LARGEDIR = 0x4000;
        /// 0x8000: data in the inode (INCOMPAT_INLINE_DATA).
        const INLINE_DATA = 0x8000;
        /// 0x10000: encrypted inodes can be present
        /// (INCOMPAT_ENCRYPT).
        const ENCRYPT = 0x10000;
        /// 0x20000: case-insensitive directories
        /// (INCOMPAT_CASEFOLD).
        const CASEFOLD = 0x20000;
    }
}

bitflags! {
    /// `s_feature_ro_compat`, the read-only compatible feature set at
    /// superblock offset 0x64: a kernel that does not know a bit can
    /// still mount the filesystem read-only
    /// (<https://docs.kernel.org/filesystems/ext4/super.html>).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FeaturesRoCompat: u32 {
        /// 0x1: sparse superblocks (RO_COMPAT_SPARSE_SUPER).
        const SPARSE_SUPER = 0x1;
        /// 0x2: a file greater than 2GiB has been stored
        /// (RO_COMPAT_LARGE_FILE).
        const LARGE_FILE = 0x2;
        /// 0x4: not used (RO_COMPAT_BTREE_DIR).
        const BTREE_DIR = 0x4;
        /// 0x8: file sizes in units of logical blocks
        /// (RO_COMPAT_HUGE_FILE).
        const HUGE_FILE = 0x8;
        /// 0x10: group descriptors have checksums
        /// (RO_COMPAT_GDT_CSUM).
        const GDT_CSUM = 0x10;
        /// 0x20: the 32,000 subdirectory limit does not apply
        /// (RO_COMPAT_DIR_NLINK).
        const DIR_NLINK = 0x20;
        /// 0x40: large inodes exist (RO_COMPAT_EXTRA_ISIZE).
        const EXTRA_ISIZE = 0x40;
        /// 0x80: the filesystem has a snapshot
        /// (RO_COMPAT_HAS_SNAPSHOT).
        const HAS_SNAPSHOT = 0x80;
        /// 0x100: quota (RO_COMPAT_QUOTA).
        const QUOTA = 0x100;
        /// 0x200: extents are tracked in clusters
        /// (RO_COMPAT_BIGALLOC).
        const BIGALLOC = 0x200;
        /// 0x400: metadata checksums (RO_COMPAT_METADATA_CSUM).
        const METADATA_CSUM = 0x400;
        /// 0x800: replicas (RO_COMPAT_REPLICA).
        const REPLICA = 0x800;
        /// 0x1000: the filesystem is a read-only image
        /// (RO_COMPAT_READONLY).
        const READONLY = 0x1000;
        /// 0x2000: project quotas are tracked (RO_COMPAT_PROJECT).
        const PROJECT = 0x2000;
        /// 0x8000: verity inodes may be present (RO_COMPAT_VERITY).
        const VERITY = 0x8000;
        /// 0x10000: the orphan file may hold entries
        /// (RO_COMPAT_ORPHAN_PRESENT).
        const ORPHAN_PRESENT = 0x10000;
    }
}

impl FeaturesCompat {
    /// The compatible bits the reader accepts: the corpus and the
    /// writer name `has_journal`, `ext_attr`, `resize_inode`,
    /// `dir_index` and `orphan_file`, and nothing else.
    ///
    /// Any other bit, documented or not, fails
    /// [`Ext4Error::BadFeatureSet`]. The reader supports exactly what
    /// the corpus and the writer emit, and refuses a feature it cannot
    /// interpret instead of guessing at the bytes behind it.
    pub const SUPPORTED: Self = Self::from_bits_retain(
        Self::HAS_JOURNAL.bits()
            | Self::EXT_ATTR.bits()
            | Self::RESIZE_INODE.bits()
            | Self::DIR_INDEX.bits()
            | Self::ORPHAN_FILE.bits(),
    );
}

impl FeaturesIncompat {
    /// The incompatible bits the reader accepts: directory entry file
    /// types, extent trees, 64-bit counts, flexible block groups and a
    /// checksum seed stored in the superblock.
    ///
    /// Any other bit, documented or not, fails
    /// [`Ext4Error::BadFeatureSet`]: the reader implements nothing
    /// beyond the bits above, and refuses `meta_bg`, `inline_data` and
    /// `encrypt` outright. A filesystem that needs recovery is refused
    /// as well: the reader never replays the journal, so a dirty
    /// filesystem can only wrong-succeed.
    pub const SUPPORTED: Self = Self::from_bits_retain(
        Self::FILETYPE.bits()
            | Self::EXTENTS.bits()
            | Self::_64BIT.bits()
            | Self::FLEX_BG.bits()
            | Self::CSUM_SEED.bits(),
    );
}

impl FeaturesRoCompat {
    /// The read-only compatible bits the reader accepts: the corpus
    /// and the writer name `sparse_super`, `large_file`, `huge_file`,
    /// `dir_nlink`, `extra_isize` and `metadata_csum`, and the recorded
    /// semantics add the `verity` bit.
    ///
    /// Any other bit, documented or not, fails
    /// [`Ext4Error::BadFeatureSet`]. `bigalloc` is refused by name: it
    /// would count file extents in clusters, not blocks.
    pub const SUPPORTED: Self = Self::from_bits_retain(
        Self::SPARSE_SUPER.bits()
            | Self::LARGE_FILE.bits()
            | Self::HUGE_FILE.bits()
            | Self::DIR_NLINK.bits()
            | Self::EXTRA_ISIZE.bits()
            | Self::METADATA_CSUM.bits()
            | Self::VERITY.bits(),
    );
}

/// The three superblock feature masks
/// (<https://docs.kernel.org/filesystems/ext4/super.html>).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features {
    /// `s_feature_compat`, at superblock offset 0x5C.
    pub compat: FeaturesCompat,
    /// `s_feature_incompat`, at superblock offset 0x60.
    pub incompat: FeaturesIncompat,
    /// `s_feature_ro_compat`, at superblock offset 0x64.
    pub ro_compat: FeaturesRoCompat,
}

// The superblock is a zerocopy struct rather than a set of owned
// fields: one declaration per documented field fixes the layout at
// compile time, and the const size assertion below proves the layout
// is complete. Every documented field sits at an offset that matches
// its natural alignment (all __le64 fields start at 8-aligned offsets,
// all __le16 fields at even offsets), so #[repr(C)] reproduces the
// documented layout with no implicit padding, and no packed
// representation is needed. The field names and order follow
// https://docs.kernel.org/filesystems/ext4/super.html.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub(crate) struct RawSuperblock {
    pub(crate) s_inodes_count: U32,
    pub(crate) s_blocks_count_lo: U32,
    pub(crate) s_r_blocks_count_lo: U32,
    pub(crate) s_free_blocks_count_lo: U32,
    pub(crate) s_free_inodes_count: U32,
    pub(crate) s_first_data_block: U32,
    pub(crate) s_log_block_size: U32,
    pub(crate) s_log_cluster_size: U32,
    pub(crate) s_blocks_per_group: U32,
    pub(crate) s_clusters_per_group: U32,
    pub(crate) s_inodes_per_group: U32,
    pub(crate) s_mtime: U32,
    pub(crate) s_wtime: U32,
    pub(crate) s_mnt_count: U16,
    pub(crate) s_max_mnt_count: U16,
    pub(crate) s_magic: U16,
    pub(crate) s_state: U16,
    pub(crate) s_errors: U16,
    pub(crate) s_minor_rev_level: U16,
    pub(crate) s_lastcheck: U32,
    pub(crate) s_checkinterval: U32,
    pub(crate) s_creator_os: U32,
    pub(crate) s_rev_level: U32,
    pub(crate) s_def_resuid: U16,
    pub(crate) s_def_resgid: U16,
    pub(crate) s_first_ino: U32,
    pub(crate) s_inode_size: U16,
    pub(crate) s_block_group_nr: U16,
    pub(crate) s_feature_compat: U32,
    pub(crate) s_feature_incompat: U32,
    pub(crate) s_feature_ro_compat: U32,
    pub(crate) s_uuid: [u8; 16],
    pub(crate) s_volume_name: [u8; 16],
    pub(crate) s_last_mounted: [u8; 64],
    pub(crate) s_algorithm_usage_bitmap: U32,
    pub(crate) s_prealloc_blocks: u8,
    pub(crate) s_prealloc_dir_blocks: u8,
    pub(crate) s_reserved_gdt_blocks: U16,
    pub(crate) s_journal_uuid: [u8; 16],
    pub(crate) s_journal_inum: U32,
    pub(crate) s_journal_dev: U32,
    pub(crate) s_last_orphan: U32,
    pub(crate) s_hash_seed: [U32; 4],
    pub(crate) s_def_hash_version: u8,
    pub(crate) s_jnl_backup_type: u8,
    pub(crate) s_desc_size: U16,
    pub(crate) s_default_mount_opts: U32,
    pub(crate) s_first_meta_bg: U32,
    pub(crate) s_mkfs_time: U32,
    pub(crate) s_jnl_blocks: [U32; 17],
    pub(crate) s_blocks_count_hi: U32,
    pub(crate) s_r_blocks_count_hi: U32,
    pub(crate) s_free_blocks_count_hi: U32,
    pub(crate) s_min_extra_isize: U16,
    pub(crate) s_want_extra_isize: U16,
    pub(crate) s_flags: U32,
    pub(crate) s_raid_stride: U16,
    pub(crate) s_mmp_interval: U16,
    pub(crate) s_mmp_block: U64,
    pub(crate) s_raid_stripe_width: U32,
    pub(crate) s_log_groups_per_flex: u8,
    pub(crate) s_checksum_type: u8,
    pub(crate) s_encryption_level: u8,
    pub(crate) s_reserved_pad: u8,
    pub(crate) s_kbytes_written: U64,
    pub(crate) s_snapshot_inum: U32,
    pub(crate) s_snapshot_id: U32,
    pub(crate) s_snapshot_r_blocks_count: U64,
    pub(crate) s_snapshot_list: U32,
    pub(crate) s_error_count: U32,
    pub(crate) s_first_error_time: U32,
    pub(crate) s_first_error_ino: U32,
    pub(crate) s_first_error_block: U64,
    pub(crate) s_first_error_func: [u8; 32],
    pub(crate) s_first_error_line: U32,
    pub(crate) s_last_error_time: U32,
    pub(crate) s_last_error_ino: U32,
    pub(crate) s_last_error_line: U32,
    pub(crate) s_last_error_block: U64,
    pub(crate) s_last_error_func: [u8; 32],
    pub(crate) s_mount_opts: [u8; 64],
    pub(crate) s_usr_quota_inum: U32,
    pub(crate) s_grp_quota_inum: U32,
    pub(crate) s_overhead_blocks: U32,
    pub(crate) s_backup_bgs: [U32; 2],
    pub(crate) s_encrypt_algos: [u8; 4],
    pub(crate) s_encrypt_pw_salt: [u8; 16],
    pub(crate) s_lpf_ino: U32,
    pub(crate) s_prj_quota_inum: U32,
    pub(crate) s_checksum_seed: U32,
    pub(crate) s_wtime_hi: u8,
    pub(crate) s_mtime_hi: u8,
    pub(crate) s_mkfs_time_hi: u8,
    pub(crate) s_lastcheck_hi: u8,
    pub(crate) s_first_error_time_hi: u8,
    pub(crate) s_last_error_time_hi: u8,
    pub(crate) s_first_error_errcode: u8,
    pub(crate) s_last_error_errcode: u8,
    pub(crate) s_encoding: U16,
    pub(crate) s_encoding_flags: U16,
    pub(crate) s_orphan_file_inum: U32,
    pub(crate) s_reserved: [u8; 376],
    pub(crate) s_checksum: U32,
}

/// The superblock is exactly 1024 bytes
/// (<https://docs.kernel.org/filesystems/ext4/super.html>).
const _: () = assert!(core::mem::size_of::<RawSuperblock>() == 1024);

impl RawSuperblock {
    /// Returns `s_blocks_count`: the low half, plus the high half
    /// shifted up 32 bits when the 64bit feature is set.
    fn blocks_count(&self, wide: bool) -> u64 {
        let lo = u64::from(self.s_blocks_count_lo.get());
        if wide {
            lo | (u64::from(self.s_blocks_count_hi.get()) << 32)
        } else {
            lo
        }
    }
}

/// An ext4 superblock, parsed and validated.
///
/// [`Superblock::parse`] checks the magic, the feature sets and the
/// geometry, so every accessor below returns a value the reader can
/// rely on: the counts are nonzero, the block size holds in a `u64`,
/// and the group count holds in a `u32`.
#[derive(Clone, Copy, Debug)]
pub struct Superblock {
    /// The on-disk bytes.
    raw: RawSuperblock,
    /// The block-group count: the data blocks, from the first data
    /// block to the end of the filesystem, divided into groups of
    /// `s_blocks_per_group` blocks, rounded up.
    group_count: u32,
    /// The effective group-descriptor size in bytes.
    desc_size: u16,
}

impl Superblock {
    /// Parses and validates the 1024 superblock bytes.
    ///
    /// A magic other than 0xEF53 fails with [`Ext4Error::NotExt4`]. A
    /// bit outside the supported set in any of the three feature masks
    /// fails with [`Ext4Error::BadFeatureSet`], and so does a
    /// `metadata_csum` filesystem whose checksum algorithm is not
    /// crc32c. Geometry no filesystem can have fails with
    /// [`Ext4Error::BadGeometry`]: a zero count, a block size that
    /// does not hold in a `u64`, a first data block at or past the
    /// last block or left at zero on a 1024-byte-block filesystem, an
    /// inode size outside the 128-byte base structure and the block
    /// size, a group count that does not hold in a `u32`, or a
    /// descriptor size under the 64bit feature outside the 64 to 1024
    /// power-of-two range the kernel accepts. Under `metadata_csum`
    /// a superblock whose checksum does not match the 1020 bytes it
    /// covers fails with [`Ext4Error::ChecksumMismatch`]; the check
    /// runs last, so every other error keeps its precedence.
    pub fn parse(bytes: &[u8; 1024]) -> Result<Superblock, Ext4Error> {
        // read_from_bytes cannot fail here: the parameter is a
        // 1024-byte array and the const size assertion above pins the
        // struct to the same size. The impossible size error maps to
        // BadGeometry to keep the method panic-free.
        let raw = RawSuperblock::read_from_bytes(bytes).map_err(|_| Ext4Error::BadGeometry)?;
        if raw.s_magic.get() != EXT4_MAGIC {
            return Err(Ext4Error::NotExt4);
        }

        let features = Features {
            compat: FeaturesCompat::from_bits_retain(raw.s_feature_compat.get()),
            incompat: FeaturesIncompat::from_bits_retain(raw.s_feature_incompat.get()),
            ro_compat: FeaturesRoCompat::from_bits_retain(raw.s_feature_ro_compat.get()),
        };
        // A mask is acceptable when the supported set contains every
        // bit it names, known or unknown.
        if !(FeaturesCompat::SUPPORTED.contains(features.compat)
            && FeaturesIncompat::SUPPORTED.contains(features.incompat)
            && FeaturesRoCompat::SUPPORTED.contains(features.ro_compat))
        {
            return Err(Ext4Error::BadFeatureSet);
        }

        // Under metadata_csum the checksum algorithm is crc32c and
        // nothing else; without the feature the field names nothing
        // and the kernel ignores it.
        if features.ro_compat.contains(FeaturesRoCompat::METADATA_CSUM)
            && raw.s_checksum_type != CRC32C_CHECKSUM_TYPE
        {
            return Err(Ext4Error::BadFeatureSet);
        }

        // The block size is 2 ^ (10 + s_log_block_size); a shift past
        // 2 ^ 63 cannot hold in a u64.
        if raw.s_log_block_size.get() > MAX_LOG_BLOCK_SIZE {
            return Err(Ext4Error::BadGeometry);
        }
        let block_size = 1024u64 << raw.s_log_block_size.get();

        // A filesystem has blocks and inodes, and it spreads its
        // inodes over groups.
        if raw.s_blocks_per_group.get() == 0
            || raw.s_inodes_count.get() == 0
            || raw.s_inodes_per_group.get() == 0
        {
            return Err(Ext4Error::BadGeometry);
        }
        let blocks_count = raw.blocks_count(features.incompat.contains(FeaturesIncompat::_64BIT));
        if blocks_count == 0 {
            return Err(Ext4Error::BadGeometry);
        }
        let first_data_block = u64::from(raw.s_first_data_block.get());
        // The first data block sits inside the filesystem: at or past
        // the last block there is no data block to group, and the
        // subtraction below would wrap.
        if first_data_block >= blocks_count {
            return Err(Ext4Error::BadGeometry);
        }
        // A 1024-byte-block filesystem keeps block 0 in use for the
        // boot sector, so its data starts at block 1 at the earliest
        // (<https://docs.kernel.org/filesystems/ext4/super.html>:
        // s_first_data_block "must be at least 1 for 1k-block
        // filesystems").
        if block_size == 1024 && first_data_block == 0 {
            return Err(Ext4Error::BadGeometry);
        }
        // The groups cover the data blocks, from s_first_data_block
        // onward, so the boot block before them belongs to no group.
        // The rounded-up quotient; a count past u32::MAX cannot name a
        // group.
        let group_count =
            (blocks_count - first_data_block).div_ceil(u64::from(raw.s_blocks_per_group.get()));
        if group_count > u64::from(u32::MAX) {
            return Err(Ext4Error::BadGeometry);
        }

        let inode_size = raw.s_inode_size.get();
        if inode_size < BASE_INODE_SIZE || u64::from(inode_size) > block_size {
            return Err(Ext4Error::BadGeometry);
        }

        let desc_size = if features.incompat.contains(FeaturesIncompat::_64BIT) {
            // The kernel accepts sizes from the 64-byte minimum to
            // 1024 in powers of two, and rejects everything else as an
            // "unsupported descriptor size" (kernel fs/ext4/super.c).
            let size = raw.s_desc_size.get();
            if !(MIN_DESC_SIZE_64BIT..=MAX_DESC_SIZE).contains(&size) || !size.is_power_of_two() {
                return Err(Ext4Error::BadGeometry);
            }
            size
        } else {
            BASE_DESC_SIZE
        };

        // Under metadata_csum the kernel verifies the superblock's own
        // checksum at mount: crc32c(!0, sb[..offsetof(s_checksum)]),
        // seeded from !0 and not from the UUID-derived seed — the
        // writer writes the same value — and covering nothing past the
        // field (kernel ext4_superblock_csum_verify, fs/ext4/super.c).
        // The comparison runs last, after every other gate, so the
        // precedence of the errors above is unchanged.
        if features.ro_compat.contains(FeaturesRoCompat::METADATA_CSUM)
            && csum::crc32c(u32::MAX, &bytes[..CHECKSUM_COVERAGE]) != raw.s_checksum.get()
        {
            return Err(Ext4Error::ChecksumMismatch);
        }

        Ok(Superblock {
            raw,
            group_count: group_count as u32,
            desc_size,
        })
    }

    /// Returns the block size in bytes: `2 ^ (10 + s_log_block_size)`.
    pub fn block_size(&self) -> u64 {
        1024u64 << self.raw.s_log_block_size.get()
    }

    /// Returns the total block count: `s_blocks_count_lo`, plus
    /// `s_blocks_count_hi` shifted up 32 bits when the 64bit feature
    /// is set.
    pub fn blocks_count(&self) -> u64 {
        self.raw
            .blocks_count(self.features().incompat.contains(FeaturesIncompat::_64BIT))
    }

    /// Returns the total inode count: `s_inodes_count`.
    pub fn inodes_count(&self) -> u64 {
        u64::from(self.raw.s_inodes_count.get())
    }

    /// Returns the inode record size in bytes: `s_inode_size`.
    pub fn inode_size(&self) -> u16 {
        self.raw.s_inode_size.get()
    }

    /// Returns the blocks per group: `s_blocks_per_group`.
    pub fn blocks_per_group(&self) -> u32 {
        self.raw.s_blocks_per_group.get()
    }

    /// Returns the inodes per group: `s_inodes_per_group`.
    pub fn inodes_per_group(&self) -> u32 {
        self.raw.s_inodes_per_group.get()
    }

    /// Returns the block-group count: the data blocks, from the first
    /// data block to the end of the filesystem, divided into groups
    /// of `s_blocks_per_group` blocks, rounded up. The boot block
    /// that precedes the first data block on a 1024-byte-block
    /// filesystem belongs to no group
    /// (<https://docs.kernel.org/filesystems/ext4/super.html>:
    /// `s_first_data_block` is "First data block").
    pub fn group_count(&self) -> u32 {
        self.group_count
    }

    /// Returns the first data block: 1 for 1024-byte-block filesystems
    /// and typically 0 otherwise
    /// (<https://docs.kernel.org/filesystems/ext4/super.html>).
    pub fn first_data_block(&self) -> u32 {
        self.raw.s_first_data_block.get()
    }

    /// Returns the three feature masks.
    pub fn features(&self) -> Features {
        Features {
            compat: FeaturesCompat::from_bits_retain(self.raw.s_feature_compat.get()),
            incompat: FeaturesIncompat::from_bits_retain(self.raw.s_feature_incompat.get()),
            ro_compat: FeaturesRoCompat::from_bits_retain(self.raw.s_feature_ro_compat.get()),
        }
    }

    /// Returns the metadata checksum seed the kernel precomputes at
    /// mount (kernel fs/ext4/super.c): `s_checksum_seed` when the
    /// csum_seed feature stores it in the superblock, else
    /// crc32c(~0, `s_uuid`)
    /// (<https://docs.kernel.org/filesystems/ext4/super.html>: "This
    /// value is crc32c(~0, $orig_fs_uuid)"). Filesystems without
    /// `metadata_csum` never use the seed.
    pub fn checksum_seed(&self) -> u32 {
        if self
            .features()
            .incompat
            .contains(FeaturesIncompat::CSUM_SEED)
        {
            self.raw.s_checksum_seed.get()
        } else {
            crate::csum::crc32c(u32::MAX, &self.raw.s_uuid)
        }
    }

    /// Returns the group-descriptor size in bytes: `s_desc_size` when
    /// the 64bit feature is set, a power of two from 64 to 1024
    /// (kernel fs/ext4/super.c); otherwise the 32-byte base
    /// descriptor.
    pub fn desc_size(&self) -> u16 {
        self.desc_size
    }

    /// Returns the filesystem UUID: `s_uuid`.
    pub fn uuid(&self) -> uuid::Uuid {
        uuid::Uuid::from_bytes(self.raw.s_uuid)
    }

    /// Returns the htree hash seed: `s_hash_seed`, four little-endian
    /// u32 words.
    pub fn hash_seed(&self) -> [u32; 4] {
        let seed = self.raw.s_hash_seed;
        seed.map(|word| word.get())
    }

    /// Returns the flex-bg group-count exponent: a flexible block
    /// group spans `2 ^ s_log_groups_per_flex` groups.
    pub fn log_groups_per_flex(&self) -> u8 {
        self.raw.s_log_groups_per_flex
    }
}

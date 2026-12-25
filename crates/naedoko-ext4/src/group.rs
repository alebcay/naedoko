//! The block-group descriptors: [`GroupDesc`] and its crc32c checksum.

use crate::csum;
use crate::superblock::{BASE_DESC_SIZE, MIN_DESC_SIZE_64BIT, Superblock};
use crate::{Block, Ext4Error, FeaturesIncompat, FeaturesRoCompat, Group};
use zerocopy::FromBytes;
use zerocopy::byteorder::little_endian::{U16, U32};

/// The offset of `bg_checksum` within a group descriptor
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>: the
/// 32-byte descriptor "ends at bg_checksum", at 0x1E).
const BG_CHECKSUM_OFFSET: usize = 0x1E;

// The two descriptor forms are zerocopy structs for the same reason as
// the superblock: one declaration per documented field fixes the
// layout at compile time, and the const size assertions below prove
// each layout is complete. Every documented field sits at an offset
// that matches its natural alignment, so #[repr(C)] reproduces the
// documented layout with no implicit padding. The field names and
// offsets follow https://docs.kernel.org/filesystems/ext4/group_descr.html.

/// The group descriptor without the 64bit feature, 32 bytes: the
/// fields up to `bg_checksum`
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>).
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawGroupDesc32 {
    bg_block_bitmap_lo: U32,
    bg_inode_bitmap_lo: U32,
    bg_inode_table_lo: U32,
    bg_free_blocks_count_lo: U16,
    bg_free_inodes_count_lo: U16,
    bg_used_dirs_count_lo: U16,
    bg_flags: U16,
    bg_exclude_bitmap_lo: U32,
    bg_block_bitmap_csum_lo: U16,
    bg_inode_bitmap_csum_lo: U16,
    bg_itable_unused_lo: U16,
    bg_checksum: U16,
}

const _: () = assert!(core::mem::size_of::<RawGroupDesc32>() == 32);

/// The group descriptor under the 64bit feature, at least 64 bytes
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>): the
/// 32-byte base plus the high halves, ending at `bg_reserved`.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawGroupDesc64 {
    bg_block_bitmap_lo: U32,
    bg_inode_bitmap_lo: U32,
    bg_inode_table_lo: U32,
    bg_free_blocks_count_lo: U16,
    bg_free_inodes_count_lo: U16,
    bg_used_dirs_count_lo: U16,
    bg_flags: U16,
    bg_exclude_bitmap_lo: U32,
    bg_block_bitmap_csum_lo: U16,
    bg_inode_bitmap_csum_lo: U16,
    bg_itable_unused_lo: U16,
    bg_checksum: U16,
    bg_block_bitmap_hi: U32,
    bg_inode_bitmap_hi: U32,
    bg_inode_table_hi: U32,
    bg_free_blocks_count_hi: U16,
    bg_free_inodes_count_hi: U16,
    bg_used_dirs_count_hi: U16,
    bg_itable_unused_hi: U16,
    bg_exclude_bitmap_hi: U32,
    bg_block_bitmap_csum_hi: U16,
    bg_inode_bitmap_csum_hi: U16,
    bg_reserved: U32,
}

const _: () = assert!(core::mem::size_of::<RawGroupDesc64>() == 64);

/// A block-group descriptor, parsed and validated
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>).
///
/// The descriptor records where a group's bitmaps and inode table live
/// — they can float anywhere in the filesystem, and `flex_bg` moves
/// them across groups — plus the group's free counts. Under
/// `metadata_csum` [`FileSystem::group_descriptor`] verifies the
/// descriptor's crc32c checksum before it returns one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupDesc {
    block_bitmap: Block,
    inode_bitmap: Block,
    inode_table: Block,
    free_blocks: u32,
    free_inodes: u32,
    used_dirs: u32,
    checksum: u16,
}

impl GroupDesc {
    /// Parses and validates the `desc_size` descriptor bytes of
    /// `group`.
    ///
    /// Under `metadata_csum` the stored `bg_checksum` must match the
    /// crc32c the kernel's `ext4_group_desc_csum` computes, or the
    /// descriptor fails with [`Ext4Error::ChecksumMismatch`]. A bitmap
    /// or an inode table that reaches past the end of the filesystem
    /// fails with [`Ext4Error::BadGeometry`].
    pub(crate) fn parse(
        sb: &Superblock,
        group: Group,
        bytes: &[u8],
    ) -> Result<GroupDesc, Ext4Error> {
        // read_from_bytes cannot fail: the caller passes desc_size
        // bytes, the 64bit feature requires at least the 64 the wide
        // struct spans, and without it desc_size is the 32 the narrow
        // struct spans. The impossible size error maps to BadGeometry
        // to keep the method panic-free.
        let (raw, checksum) = if sb.features().incompat.contains(FeaturesIncompat::_64BIT) {
            let raw = RawGroupDesc64::read_from_bytes(&bytes[..MIN_DESC_SIZE_64BIT as usize])
                .map_err(|_| Ext4Error::BadGeometry)?;
            (
                DescFields {
                    block_bitmap: u64::from(raw.bg_block_bitmap_lo.get())
                        | (u64::from(raw.bg_block_bitmap_hi.get()) << 32),
                    inode_bitmap: u64::from(raw.bg_inode_bitmap_lo.get())
                        | (u64::from(raw.bg_inode_bitmap_hi.get()) << 32),
                    inode_table: u64::from(raw.bg_inode_table_lo.get())
                        | (u64::from(raw.bg_inode_table_hi.get()) << 32),
                    free_blocks: u32::from(raw.bg_free_blocks_count_lo.get())
                        | (u32::from(raw.bg_free_blocks_count_hi.get()) << 16),
                    free_inodes: u32::from(raw.bg_free_inodes_count_lo.get())
                        | (u32::from(raw.bg_free_inodes_count_hi.get()) << 16),
                    used_dirs: u32::from(raw.bg_used_dirs_count_lo.get())
                        | (u32::from(raw.bg_used_dirs_count_hi.get()) << 16),
                },
                raw.bg_checksum.get(),
            )
        } else {
            let raw = RawGroupDesc32::read_from_bytes(&bytes[..BASE_DESC_SIZE as usize])
                .map_err(|_| Ext4Error::BadGeometry)?;
            (
                DescFields {
                    block_bitmap: u64::from(raw.bg_block_bitmap_lo.get()),
                    inode_bitmap: u64::from(raw.bg_inode_bitmap_lo.get()),
                    inode_table: u64::from(raw.bg_inode_table_lo.get()),
                    free_blocks: u32::from(raw.bg_free_blocks_count_lo.get()),
                    free_inodes: u32::from(raw.bg_free_inodes_count_lo.get()),
                    used_dirs: u32::from(raw.bg_used_dirs_count_lo.get()),
                },
                raw.bg_checksum.get(),
            )
        };

        if sb
            .features()
            .ro_compat
            .contains(FeaturesRoCompat::METADATA_CSUM)
        {
            let computed = descriptor_checksum(sb.checksum_seed(), group.0, bytes);
            if u32::from(checksum) != computed & 0xFFFF {
                return Err(Ext4Error::ChecksumMismatch);
            }
        }

        // The descriptor's locations must lie inside the filesystem
        // the superblock describes. The bitmaps are single blocks; the
        // inode table spans enough blocks to hold
        // s_inodes_per_group * s_inode_size bytes
        // (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>).
        let blocks_count = sb.blocks_count();
        if raw.block_bitmap >= blocks_count || raw.inode_bitmap >= blocks_count {
            return Err(Ext4Error::BadGeometry);
        }
        let itable_bytes = u64::from(sb.inodes_per_group())
            .checked_mul(u64::from(sb.inode_size()))
            .ok_or(Ext4Error::BadGeometry)?;
        let itable_blocks = itable_bytes.div_ceil(sb.block_size());
        let itable_end = raw
            .inode_table
            .checked_add(itable_blocks)
            .ok_or(Ext4Error::BadGeometry)?;
        if itable_end > blocks_count {
            return Err(Ext4Error::BadGeometry);
        }

        Ok(GroupDesc {
            block_bitmap: Block(raw.block_bitmap),
            inode_bitmap: Block(raw.inode_bitmap),
            inode_table: Block(raw.inode_table),
            free_blocks: raw.free_blocks,
            free_inodes: raw.free_inodes,
            used_dirs: raw.used_dirs,
            checksum,
        })
    }

    /// Returns the block that holds the group's data block bitmap.
    pub fn block_bitmap(&self) -> Block {
        self.block_bitmap
    }

    /// Returns the block that holds the group's inode bitmap.
    pub fn inode_bitmap(&self) -> Block {
        self.inode_bitmap
    }

    /// Returns the first block of the group's inode table.
    pub fn inode_table(&self) -> Block {
        self.inode_table
    }

    /// Returns the group's free block count.
    pub fn free_blocks(&self) -> u32 {
        self.free_blocks
    }

    /// Returns the group's free inode count.
    pub fn free_inodes(&self) -> u32 {
        self.free_inodes
    }

    /// Returns the group's directory count.
    pub fn used_dirs(&self) -> u32 {
        self.used_dirs
    }

    /// Returns the stored `bg_checksum`: under `metadata_csum` the low
    /// 16 bits of the descriptor's crc32c, and a value the reader does
    /// not verify when the filesystem carries no descriptor
    /// checksums.
    pub fn checksum(&self) -> u16 {
        self.checksum
    }
}

/// The descriptor's location and count fields, widened from their
/// on-disk halves.
struct DescFields {
    block_bitmap: u64,
    inode_bitmap: u64,
    inode_table: u64,
    free_blocks: u32,
    free_inodes: u32,
    used_dirs: u32,
}

/// Computes a group descriptor's crc32c checksum under
/// `metadata_csum`, as the kernel's `ext4_group_desc_csum` does
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>:
/// "crc32c(sb_uuid+group_num+bg_desc) & 0xFFFF", with the uuid folded
/// in through the seed): the checksum seed, the group number as
/// little-endian bytes, the descriptor bytes before `bg_checksum`,
/// two zero bytes in place of `bg_checksum`, then the rest of the
/// descriptor. The stored field is the low 16 bits of the result.
pub(crate) fn descriptor_checksum(seed: u32, group: u32, desc: &[u8]) -> u32 {
    let csum = csum::crc32c(seed, &group.to_le_bytes());
    let csum = csum::crc32c(csum, &desc[..BG_CHECKSUM_OFFSET]);
    let csum = csum::crc32c(csum, &[0, 0]);
    csum::crc32c(csum, &desc[BASE_DESC_SIZE as usize..])
}

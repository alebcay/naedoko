//! The inode table: [`InodeData`] and its crc32c checksum.

use crate::csum;
use crate::superblock::{BASE_INODE_SIZE, Superblock};
use crate::{Ext4Error, FeaturesIncompat, FeaturesRoCompat, Inode};
use zerocopy::FromBytes;
use zerocopy::byteorder::little_endian::{U16, U32};

/// The offset of `i_extra_isize` within an inode: the extended fields
/// begin right past the 128-byte base structure
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
pub(crate) const I_EXTRA_ISIZE_OFFSET: usize = 0x80;

/// The offset of `i_checksum_lo` within an inode: the `i_osd2` Linux
/// layout puts it at 0x7C
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
pub(crate) const I_CHECKSUM_LO_OFFSET: usize = 0x7C;

/// The offset of `i_checksum_hi` within an inode, the second extended
/// field at 0x82
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
pub(crate) const I_CHECKSUM_HI_OFFSET: usize = 0x82;

/// The offset of `i_ctime_extra` within an inode, 0x84.
const I_CTIME_EXTRA_OFFSET: usize = 0x84;

/// The offset of `i_mtime_extra` within an inode, 0x88.
const I_MTIME_EXTRA_OFFSET: usize = 0x88;

/// The offset of `i_atime_extra` within an inode, 0x8C.
const I_ATIME_EXTRA_OFFSET: usize = 0x8C;

/// The offset of `i_crtime` within an inode, 0x90.
const I_CRTIME_OFFSET: usize = 0x90;

/// The offset of `i_crtime_extra` within an inode, 0x94.
const I_CRTIME_EXTRA_OFFSET: usize = 0x94;

/// The largest number of logical blocks a file spans: `ee_block` is a
/// 32-bit logical block number
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
const MAX_LOGICAL_BLOCKS: u64 = 1 << 32;

// The base inode is a zerocopy struct for the same reason as the
// superblock: one declaration per documented field fixes the layout at
// compile time, and the const size assertion below proves the layout
// is complete. Every documented field sits at an offset that matches
// its natural alignment, so #[repr(C)] reproduces the documented
// layout with no implicit padding. The i_osd2 subfields follow the
// Linux creator's layout, the only one the reader meets: the corpus
// and the writer format with mke2fs, which records s_creator_os Linux.
// The field names and offsets follow
// https://docs.kernel.org/filesystems/ext4/inodes.html.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawInode {
    i_mode: U16,
    i_uid: U16,
    i_size_lo: U32,
    i_atime: U32,
    i_ctime: U32,
    i_mtime: U32,
    i_dtime: U32,
    i_gid: U16,
    i_links_count: U16,
    i_blocks_lo: U32,
    i_flags: U32,
    i_osd1: U32,
    i_block: [u8; 60],
    i_generation: U32,
    i_file_acl_lo: U32,
    i_size_high: U32,
    i_obso_faddr: U32,
    l_i_blocks_high: U16,
    l_i_file_acl_high: U16,
    l_i_uid_high: U16,
    l_i_gid_high: U16,
    l_i_checksum_lo: U16,
    l_i_reserved: U16,
}

/// The base inode structure is 128 bytes
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>: the
/// extended fields begin at 0x80).
const _: () = assert!(core::mem::size_of::<RawInode>() == BASE_INODE_SIZE as usize);

/// An inode, parsed and verified
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
///
/// The widened fields combine their on-disk halves, and the times are
/// seconds since the epoch. Under `metadata_csum`
/// [`FileSystem::read_inode`] verifies the record's checksum before it
/// returns one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeData {
    /// `i_mode`: the file type and permission bits, for example
    /// `0o40755` for a `0755` directory.
    pub mode: u16,
    /// `i_uid` and `l_i_uid_high`: the owner id, widened from its
    /// on-disk halves.
    pub uid: u32,
    /// `i_gid` and `l_i_gid_high`: the group id, widened from its
    /// on-disk halves.
    pub gid: u32,
    /// `i_size_lo` and `i_size_high`: the file size in bytes.
    pub size: u64,
    /// `i_links_count`, widened from u16 on read: the hard link count.
    /// With the DIR_NLINK feature the format "supports more than
    /// 64,998 subdirectories by setting this field to 1 to indicate
    /// that the number of hard links is not known"
    /// (<https://docs.kernel.org/filesystems/ext4/inodes.html>), so a
    /// directory's count is exact only up to that boundary.
    pub links: u32,
    /// `i_flags`: the inode flags, such as the extents bit 0x80000.
    pub flags: u32,
    /// `i_blocks_lo` and `l_i_blocks_high`: the block count in
    /// 512-byte sectors — filesystem blocks instead when the
    /// `huge_file` feature and the inode's 0x40000 flag are both set
    /// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
    pub block_count: u64,
    /// `i_block`: the raw 60-byte block map area, an extent header
    /// when the inode carries the extents flag. The reader parses it
    /// no further here.
    pub block: [u8; 60],
    /// `i_atime`, widened by `i_atime_extra`'s epoch bits: last access
    /// time in seconds.
    pub atime: i64,
    /// `i_ctime`, widened by `i_ctime_extra`'s epoch bits: last inode
    /// change time in seconds.
    pub ctime: i64,
    /// `i_mtime`, widened by `i_mtime_extra`'s epoch bits: last data
    /// modification time in seconds.
    pub mtime: i64,
    /// `i_crtime` widened by `i_crtime_extra`'s epoch bits: creation
    /// time in seconds, and zero when the extended area holds no
    /// creation time.
    pub crtime: i64,
    /// `i_generation`: the file version, which the checksum folds in.
    pub generation: u32,
    /// `i_extra_isize`: the size of the extended fields past the
    /// 128-byte base structure, and zero on a record that holds none.
    pub extra_isize: u16,
    /// `i_file_acl_lo` and `l_i_file_acl_high`: the block that holds
    /// the inode's external extended attributes, zero when there is
    /// none (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
    /// The high half counts only under the 64bit feature, the rule
    /// both the kernel and e2fsprogs read by (kernel fs/ext4/inode.c;
    /// e2fsprogs lib/ext2fs/ext_attr.c, ext2fs_file_acl_block).
    pub file_acl: u64,
}

impl InodeData {
    /// Parses and verifies the `s_inode_size` record bytes of `ino`.
    ///
    /// An `i_extra_isize` that is not a multiple of four or that
    /// reaches past the record fails with [`Ext4Error::BadInode`], as
    /// the kernel refuses it. A size past the 2^32 logical blocks the
    /// extent format addresses fails with [`Ext4Error::BadInode`] as
    /// well. Under `metadata_csum` a checksum that does not match the
    /// record's bytes fails with [`Ext4Error::ChecksumMismatch`].
    pub(crate) fn parse(
        sb: &Superblock,
        ino: Inode,
        record: &[u8],
    ) -> Result<InodeData, Ext4Error> {
        // read_from_bytes cannot fail: the superblock validation
        // guarantees a record of at least the 128-byte base structure,
        // and the impossible errors map to BadInode to keep the method
        // panic-free.
        let base = record
            .get(..BASE_INODE_SIZE as usize)
            .ok_or(Ext4Error::BadInode)?;
        let raw = RawInode::read_from_bytes(base).map_err(|_| Ext4Error::BadInode)?;
        let size = u64::from(raw.i_size_lo.get()) | (u64::from(raw.i_size_high.get()) << 32);
        // A size past 2^32 logical blocks names blocks no block map
        // can address: `ee_block` is 32-bit, and so is the old
        // direct/indirect map
        // (<https://docs.kernel.org/filesystems/ext4/ifork.html>). A
        // block size so large that the bound does not fit a u64 passes
        // every possible size: nothing fails.
        if let Some(bound) = MAX_LOGICAL_BLOCKS.checked_mul(sb.block_size())
            && size > bound
        {
            return Err(Ext4Error::BadInode);
        }

        // The extended area begins at 0x80 with i_extra_isize. The
        // kernel refuses a value that is not a multiple of four or
        // that reaches past the record (fs/ext4/inode.c: "iget: bad
        // extra_isize"); a record too short to hold the field has no
        // extended area.
        let extra_isize = if record.len() >= I_EXTRA_ISIZE_OFFSET + 2 {
            let extra = le_u16(record, I_EXTRA_ISIZE_OFFSET);
            if !extra.is_multiple_of(4)
                || u64::from(BASE_INODE_SIZE) + u64::from(extra) > record.len() as u64
            {
                return Err(Ext4Error::BadInode);
            }
            extra
        } else {
            0
        };

        let has_hi = fits(extra_isize, I_CHECKSUM_HI_OFFSET, 2);
        if sb
            .features()
            .ro_compat
            .contains(FeaturesRoCompat::METADATA_CSUM)
        {
            let calculated = inode_checksum(
                sb.checksum_seed(),
                ino.0,
                raw.i_generation.get(),
                record,
                has_hi,
            );
            let mut provided = u32::from(raw.l_i_checksum_lo.get());
            let mut expected = calculated;
            if has_hi {
                provided |= u32::from(le_u16(record, I_CHECKSUM_HI_OFFSET)) << 16;
            } else {
                expected &= 0xFFFF;
            }
            if provided != expected {
                return Err(Ext4Error::ChecksumMismatch);
            }
        }

        Ok(InodeData {
            mode: raw.i_mode.get(),
            uid: u32::from(raw.i_uid.get()) | (u32::from(raw.l_i_uid_high.get()) << 16),
            gid: u32::from(raw.i_gid.get()) | (u32::from(raw.l_i_gid_high.get()) << 16),
            size,
            links: u32::from(raw.i_links_count.get()),
            flags: raw.i_flags.get(),
            block_count: u64::from(raw.i_blocks_lo.get())
                | (u64::from(raw.l_i_blocks_high.get()) << 32),
            block: raw.i_block,
            atime: timestamp(
                raw.i_atime.get(),
                extra_time(record, extra_isize, I_ATIME_EXTRA_OFFSET),
            ),
            ctime: timestamp(
                raw.i_ctime.get(),
                extra_time(record, extra_isize, I_CTIME_EXTRA_OFFSET),
            ),
            mtime: timestamp(
                raw.i_mtime.get(),
                extra_time(record, extra_isize, I_MTIME_EXTRA_OFFSET),
            ),
            crtime: if fits(extra_isize, I_CRTIME_OFFSET, 4) {
                timestamp(
                    le_u32(record, I_CRTIME_OFFSET),
                    extra_time(record, extra_isize, I_CRTIME_EXTRA_OFFSET),
                )
            } else {
                0
            },
            generation: raw.i_generation.get(),
            extra_isize,
            file_acl: if sb.features().incompat.contains(FeaturesIncompat::_64BIT) {
                u64::from(raw.i_file_acl_lo.get()) | (u64::from(raw.l_i_file_acl_high.get()) << 32)
            } else {
                u64::from(raw.i_file_acl_lo.get())
            },
        })
    }
}

/// Computes an inode's crc32c checksum under `metadata_csum`, as the
/// kernel's `ext4_inode_csum` does (fs/ext4/inode.c; the inode
/// documentation sums the rule up as "calculated against the FS UUID,
/// the inode number, and the inode structure itself",
/// <https://docs.kernel.org/filesystems/ext4/inodes.html>): crc32c
/// over the checksum seed, the inode number and the generation as
/// little-endian u32s — the uuid folded in through the seed — then the
/// record's bytes with `i_checksum_lo` zeroed, and `i_checksum_hi`
/// zeroed too when `has_hi` says the extended area holds it.
pub(crate) fn inode_checksum(
    seed: u32,
    ino: u32,
    generation: u32,
    record: &[u8],
    has_hi: bool,
) -> u32 {
    let csum = csum::crc32c(seed, &ino.to_le_bytes());
    let csum = csum::crc32c(csum, &generation.to_le_bytes());
    let csum = csum::crc32c(csum, &record[..I_CHECKSUM_LO_OFFSET]);
    let csum = csum::crc32c(csum, &[0, 0]);
    if record.len() < I_CHECKSUM_HI_OFFSET {
        // A record that holds no byte of i_checksum_hi covers its
        // remaining bytes as data.
        return csum::crc32c(csum, &record[I_CHECKSUM_LO_OFFSET + 2..]);
    }
    let csum = csum::crc32c(
        csum,
        &record[I_CHECKSUM_LO_OFFSET + 2..I_CHECKSUM_HI_OFFSET],
    );
    if has_hi {
        let csum = csum::crc32c(csum, &[0, 0]);
        csum::crc32c(csum, &record[I_CHECKSUM_HI_OFFSET + 2..])
    } else {
        csum::crc32c(csum, &record[I_CHECKSUM_HI_OFFSET..])
    }
}

/// Returns whether the inode's extended area holds the `size`-byte
/// field at `at`: the kernel's `EXT4_FITS_IN_INODE` (fs/ext4/ext4.h),
/// where a field fits when its end lies at or before `i_extra_isize`
/// bytes past the 128-byte base structure.
pub(crate) fn fits(extra_isize: u16, at: usize, size: usize) -> bool {
    BASE_INODE_SIZE as usize + usize::from(extra_isize) >= at + size
}

/// Returns the extended time word at `at`, or zero when the extended
/// area does not hold the field.
fn extra_time(record: &[u8], extra_isize: u16, at: usize) -> u32 {
    if fits(extra_isize, at, 4) {
        le_u32(record, at)
    } else {
        0
    }
}

/// Decodes an inode timestamp: "the 32-bit signed time value plus
/// (2^32 * (extra epoch bits))"
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>, Inode
/// Timestamps). The extra word's low two bits extend the seconds past
/// 2038; its upper thirty bits are nanoseconds, which the reader does
/// not keep.
fn timestamp(seconds: u32, extra: u32) -> i64 {
    i64::from(seconds as i32) + (i64::from(extra & 0x3) << 32)
}

/// Reads the little-endian u32 at `at`, or zero when the record does
/// not reach it.
fn le_u32(record: &[u8], at: usize) -> u32 {
    let mut bytes = [0u8; 4];
    if let Some(found) = record.get(at..at + 4) {
        bytes.copy_from_slice(found);
    }
    u32::from_le_bytes(bytes)
}

/// Reads the little-endian u16 at `at`, or zero when the record does
/// not reach it.
fn le_u16(record: &[u8], at: usize) -> u16 {
    let mut bytes = [0u8; 2];
    if let Some(found) = record.get(at..at + 2) {
        bytes.copy_from_slice(found);
    }
    u16::from_le_bytes(bytes)
}

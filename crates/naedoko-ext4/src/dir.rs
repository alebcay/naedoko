//! Linear directory entries: [`RawDirEntry`] and the per-block walk
//! over the `rec_len` chain.

use crate::csum;
use crate::superblock::{FeaturesRoCompat, Superblock};
use crate::{Ext4Error, Inode};
use zerocopy::FromBytes;
use zerocopy::byteorder::little_endian::{U16, U32};

/// The size of an `ext4_dir_entry_2` header: a 32-bit inode, a 16-bit
/// `rec_len`, an 8-bit `name_len` and an 8-bit `file_type`
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>). A
/// record shorter than its own header holds no entry, and the walk
/// rejects it.
const DIRENT_HEADER_SIZE: usize = 8;

/// The file-type code the checksum tail carries: 0xDE, "File type,
/// which must be 0xDE"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
const TAIL_FILE_TYPE: u8 = 0xDE;

/// The size of the checksum tail, `struct ext4_dir_entry_tail`: four
/// reserved bytes, a 16-bit `rec_len`, an 8-bit name length, an 8-bit
/// file type and a 32-bit checksum
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
const TAIL_SIZE: usize = 12;

/// The `rec_len` the checksum tail must carry: 12, the tail's own
/// size (<https://docs.kernel.org/filesystems/ext4/directory.html>).
const TAIL_REC_LEN: u16 = 12;

// The dirent and the tail are zerocopy structs for the same reason as
// the superblock: one declaration per documented field fixes the
// layout at compile time, and the const size assertions below prove
// both are complete. Every documented field sits at an offset that
// matches its natural alignment, so #[repr(C)] reproduces the
// documented layouts with no implicit padding. The field names and
// offsets follow https://docs.kernel.org/filesystems/ext4/directory.html.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDirent {
    inode: U32,
    rec_len: U16,
    // name_len and file_type are single bytes: no endianness to
    // choose, so plain u8 serves where the other fields wrap a
    // little-endian integer.
    name_len: u8,
    file_type: u8,
}

const _: () = assert!(core::mem::size_of::<RawDirent>() == DIRENT_HEADER_SIZE);

#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDirEntryTail {
    det_reserved_zero1: U32,
    det_rec_len: U16,
    det_reserved_zero2: u8,
    det_reserved_ft: u8,
    det_checksum: U32,
}

const _: () = assert!(core::mem::size_of::<RawDirEntryTail>() == TAIL_SIZE);

/// One entry of a linear directory, as the reader parsed it from a
/// data block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawDirEntry {
    /// The entry's name: "File name" of up to
    /// `EXT4_NAME_LEN` bytes
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>),
    /// at most 255.
    pub name: Vec<u8>,
    /// `inode`: "Number of the inode that this directory entry points
    /// to" (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    pub ino: Inode,
    /// `file_type`: the file type code of the entry, for example 1
    /// for a regular file and 2 for a directory
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    /// The code comes from the dirent, not the inode: the inode's
    /// `i_mode` stays the authority on the file's type.
    pub kind: u8,
}

/// Parses the entries of one directory data block into `entries`.
///
/// A directory is "a series of data blocks and each block contains a
/// linear array of directory entries"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>): the
/// walk advances by each record's `rec_len` and stops where the
/// entries end. Under `metadata_csum` a full block ends in a checksum
/// tail, "a phony `struct ext4_dir_entry` placed at the end of each
/// leaf block to hold the checksum": the tail is verified first and
/// the walk then stops 12 bytes before the block's end, so the tail
/// is never returned as an entry. A block that is not a whole
/// filesystem block carries no tail; its entries end where the
/// directory's bytes end.
///
/// The walk fails with [`Ext4Error::BadDirectory`] when a record is
/// shorter than the 8-byte entry minimum, when a record reaches past
/// the entries' end of the block, when a record's name does not fit
/// inside it, or when an entry names an inode the filesystem does not
/// have. An entry whose inode is zero is unused, "signified by
/// inode = 0", and the walk skips it without returning it. Under `metadata_csum` a tail whose marker fields do
/// not match fails with [`Ext4Error::BadDirectory`] and a checksum
/// that does not match the block's bytes fails with
/// [`Ext4Error::ChecksumMismatch`].
pub(crate) fn parse_block(
    sb: &Superblock,
    ino: Inode,
    generation: u32,
    block: &[u8],
    entries: &mut Vec<RawDirEntry>,
) -> Result<(), Ext4Error> {
    let block_size = usize::try_from(sb.block_size()).map_err(|_| Ext4Error::BadGeometry)?;
    // The entries end where the checksum tail begins on a full block,
    // and where the block itself ends otherwise.
    let walk_end = if sb
        .features()
        .ro_compat
        .contains(FeaturesRoCompat::METADATA_CSUM)
        && block.len() == block_size
    {
        verify_tail(sb, ino, generation, block)?;
        block.len() - TAIL_SIZE
    } else {
        block.len()
    };

    let mut offset = 0usize;
    while offset < walk_end {
        let Some(header) = block.get(offset..offset + DIRENT_HEADER_SIZE) else {
            // A block whose last record is cut short inside its
            // header names no entry the format can hold.
            return Err(Ext4Error::BadDirectory);
        };
        let raw = RawDirent::read_from_bytes(header).map_err(|_| Ext4Error::BadDirectory)?;
        let rec_len = usize::from(raw.rec_len.get());
        // A record shorter than its own header cannot hold the fields
        // the walk has just read.
        if rec_len < DIRENT_HEADER_SIZE {
            return Err(Ext4Error::BadDirectory);
        }
        let end = offset.checked_add(rec_len).ok_or(Ext4Error::BadDirectory)?;
        if end > walk_end {
            return Err(Ext4Error::BadDirectory);
        }
        let name_len = usize::from(raw.name_len);
        if DIRENT_HEADER_SIZE + name_len > rec_len {
            return Err(Ext4Error::BadDirectory);
        }
        let inode = raw.inode.get();
        if u64::from(inode) > sb.inodes_count() {
            return Err(Ext4Error::BadDirectory);
        }
        if inode != 0 {
            // The bounds checks above prove the name fits inside the
            // record and the record inside the block; get keeps the
            // slice panic-free all the same.
            let name = block
                .get(offset + DIRENT_HEADER_SIZE..offset + DIRENT_HEADER_SIZE + name_len)
                .ok_or(Ext4Error::BadDirectory)?
                .to_vec();
            entries.push(RawDirEntry {
                name,
                ino: Inode(inode),
                kind: raw.file_type,
            });
        }
        offset = end;
    }
    Ok(())
}

/// Verifies the checksum tail at the end of a full directory block
/// under `metadata_csum`.
///
/// The tail is the last 12 bytes of the block, and its marker fields
/// must name it: an inode of zero, a `rec_len` of 12, a name length of
/// zero and the file-type code 0xDE, "to fool old software into
/// ignoring an apparently empty directory entry"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>). The
/// checksum is "calculated against the FS UUID (or the checksum seed,
/// if that feature is enabled for the fs), the directory's inode
/// number, the directory's inode generation number, and the entire
/// directory entry block up to (but not including) the fake directory
/// entry": crc32c over the seed, the inode number and the generation
/// as little-endian u32s, then the block's bytes before the tail.
fn verify_tail(
    sb: &Superblock,
    ino: Inode,
    generation: u32,
    block: &[u8],
) -> Result<(), Ext4Error> {
    let tail_at = block
        .len()
        .checked_sub(TAIL_SIZE)
        .ok_or(Ext4Error::BadDirectory)?;
    let raw =
        RawDirEntryTail::read_from_bytes(block.get(tail_at..).ok_or(Ext4Error::BadDirectory)?)
            .map_err(|_| Ext4Error::BadDirectory)?;
    if raw.det_reserved_zero1.get() != 0
        || raw.det_rec_len.get() != TAIL_REC_LEN
        || raw.det_reserved_zero2 != 0
        || raw.det_reserved_ft != TAIL_FILE_TYPE
    {
        return Err(Ext4Error::BadDirectory);
    }
    let mut seed = csum::crc32c(sb.checksum_seed(), &ino.0.to_le_bytes());
    seed = csum::crc32c(seed, &generation.to_le_bytes());
    if csum::crc32c(seed, &block[..tail_at]) != raw.det_checksum.get() {
        return Err(Ext4Error::ChecksumMismatch);
    }
    Ok(())
}

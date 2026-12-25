//! Extended attributes: the inode-body area and the external block,
//! the two places the format holds them
//! (<https://docs.kernel.org/filesystems/ext4/attributes.html>).

use crate::csum;
use crate::superblock::{BASE_INODE_SIZE, FeaturesRoCompat, Superblock};
use crate::{Block, Ext4Error, InodeData, XattrList};
use naedoko_block::BlockDevice;
use zerocopy::FromBytes;
use zerocopy::byteorder::little_endian::{U16, U32};

/// The extended-attribute magic number, `h_magic`, in both the
/// 4-byte `ext4_xattr_ibody_header` and the 32-byte
/// `ext4_xattr_header`
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
pub(crate) const XATTR_MAGIC: u32 = 0xEA02_0000;

/// The size of the fixed part of an `ext4_xattr_entry`: the four
/// fields through `e_hash`, with the inline name at 0x10
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
pub(crate) const ENTRY_SIZE: usize = 16;

/// The size of an external block's `ext4_xattr_header`: five 32-bit
/// fields and three reserved ones
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
pub(crate) const BLOCK_HEADER_SIZE: usize = 32;

/// The offset of `h_checksum` within an external block's header
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
pub(crate) const H_CHECKSUM_OFFSET: usize = 0x10;

/// The room an ibody area needs before anything can live in it: the
/// 4-byte ibody header plus the 4-byte end-of-entries marker, the
/// kernel's `EXT4_INODE_HAS_XATTR_SPACE` pad (kernel fs/ext4/xattr.h).
pub(crate) const MIN_IBODY_SIZE: usize = 8;

/// The `h_blocks` an external block must carry: one block is all the
/// format allows — "it is not possible for this block to contain a
/// pointer to a second extended attribute block"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
const BLOCK_COUNT: u32 = 1;

/// The attribute-name prefixes the format defines: `e_name_index`
/// names the prefix the full name was split into at write time
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>,
/// Attribute Name Indices). The full name is the prefix plus the
/// stored name bytes, the rule the kernel's list applies to every
/// handler (kernel fs/ext4/xattr.c, `xattr_list_entries`). The table
/// is the single authority: the reader looks names up in it and the
/// writer splits names against it.
///
/// An index outside the table names a prefix no reader can
/// reconstruct: the listing refuses the area with
/// [`Ext4Error::BadXattr`] rather than return a guessed name. The
/// kernel's own list skips such entries, because its handler map
/// holds none (kernel fs/ext4/xattr.c, `ext4_xattr_handler`); this
/// reader refuses instead of silently dropping data.
pub(crate) const PREFIXES: [(u8, &[u8]); 8] = [
    (0, b""),
    (1, b"user."),
    (2, b"system.posix_acl_access"),
    (3, b"system.posix_acl_default"),
    (4, b"trusted."),
    (6, b"security."),
    (7, b"system."),
    (8, b"system.richacl"),
];

/// Returns the prefix the name index `index` names, or `None` for an
/// index outside [`PREFIXES`].
pub(crate) fn name_prefix(index: u8) -> Option<&'static [u8]> {
    PREFIXES
        .iter()
        .find(|(idx, _)| *idx == index)
        .map(|(_, prefix)| *prefix)
}

// The entry and the block header are zerocopy structs for the same
// reason as the superblock: one declaration per documented field fixes
// the layout at compile time, and the const size assertions below
// prove each is complete. Every documented field sits at an offset
// that matches its natural alignment, so #[repr(C)] reproduces the
// documented layouts with no implicit padding. The field names and
// offsets follow
// https://docs.kernel.org/filesystems/ext4/attributes.html.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawEntry {
    e_name_len: u8,
    e_name_index: u8,
    e_value_offs: U16,
    e_value_inum: U32,
    e_value_size: U32,
    e_hash: U32,
}

const _: () = assert!(core::mem::size_of::<RawEntry>() == ENTRY_SIZE);

#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawBlockHeader {
    h_magic: U32,
    h_refcount: U32,
    h_blocks: U32,
    h_hash: U32,
    h_checksum: U32,
    h_reserved: [u8; 12],
}

const _: () = assert!(core::mem::size_of::<RawBlockHeader>() == BLOCK_HEADER_SIZE);

/// One entry the walk collected: the fields the value pass reads.
struct Entry {
    /// `e_name_index`: which prefix the full name splits into.
    name_index: u8,
    /// The stored name bytes, without the NUL a C string would carry:
    /// the name "Does not include trailing NULL"
    /// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
    name: Vec<u8>,
    /// `e_value_offs`: where the value sits, relative to the area's
    /// value base — "For an inode attribute this value is relative to
    /// the start of the first entry; for a block this value is
    /// relative to the start of the block (i.e. the header)"
    /// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
    value_offs: u16,
    /// `e_value_inum`: "Zero indicates the value is in the same block
    /// as this entry"
    /// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
    value_inum: u32,
    /// `e_value_size`: the value's length in bytes.
    value_size: u32,
}

/// Lists the extended attributes an inode's body holds from its raw
/// `record` bytes into `out`.
///
/// The area sits "between the end of each inode entry and the
/// beginning of the next inode entry"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>): from
/// the 128-byte base structure plus `i_extra_isize` to the record's
/// end. It holds attributes only when `i_extra_isize` is nonzero and
/// the area leaves the kernel's pad room, and only when its first word
/// is the magic 0xEA020000: any other word names no attributes, the
/// rule the kernel's inode read applies (kernel fs/ext4/inode.c,
/// `ext4_iget_extra_inode` marks an inode xattr-bearing only on a
/// matching magic).
///
/// A malformed entry or value fails with [`Ext4Error::BadXattr`].
pub(crate) fn list_ibody(
    inode: &InodeData,
    record: &[u8],
    out: &mut XattrList,
) -> Result<(), Ext4Error> {
    // A record with no extended fields holds no ibody attributes:
    // the kernel never reads the magic when `i_extra_isize` is zero
    // (kernel fs/ext4/inode.c, ext4_iget_extra_inode).
    if inode.extra_isize == 0 {
        return Ok(());
    }
    let start = usize::from(BASE_INODE_SIZE) + usize::from(inode.extra_isize);
    // InodeData::parse proved the record reaches past the extended
    // fields, so the slicing cannot panic; an area too small for the
    // header and the marker holds nothing.
    let area = record.get(start..).ok_or(Ext4Error::BadInode)?;
    if area.len() < MIN_IBODY_SIZE {
        return Ok(());
    }
    // The area holds 8 bytes or more, so the magic's four bytes exist.
    let magic = u32::from_le_bytes([area[0], area[1], area[2], area[3]]);
    if magic != XATTR_MAGIC {
        return Ok(());
    }
    // The entries begin right after the 4-byte ibody header, and
    // e_value_offs counts from there: "For an inode attribute this
    // value is relative to the start of the first entry".
    let (entries, entries_end) = walk(area, 4)?;
    values(area, 4, entries_end, entries, out)
}

/// Lists the extended attributes the external block `file_acl` holds
/// into `out`.
///
/// The block is "the block pointed to by inode.i_file_acl"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>): a
/// whole filesystem block whose 32-byte header carries the magic, a
/// reference count, a block count of one, a hash the kernel never
/// validates, and under `metadata_csum` a crc32c tail.
///
/// A block number the filesystem does not hold fails with
/// [`Ext4Error::BadXattr`], the shape the kernel's inode read refuses
/// ("iget: bad extended attribute block", kernel fs/ext4/inode.c); a
/// device that ends inside the block fails with
/// [`Ext4Error::Truncated`]. A header whose magic or block count is
/// wrong, and any malformed entry or value, fail with
/// [`Ext4Error::BadXattr`], and under `metadata_csum` a checksum that
/// does not match the block's bytes fails with
/// [`Ext4Error::ChecksumMismatch`]. A device read failure fails with
/// [`Ext4Error::Io`].
pub(crate) fn list_block(
    sb: &Superblock,
    device: &dyn BlockDevice,
    file_acl: u64,
    out: &mut XattrList,
) -> Result<(), Ext4Error> {
    if file_acl == 0 {
        return Ok(());
    }
    if file_acl < u64::from(sb.first_data_block()) || file_acl >= sb.blocks_count() {
        return Err(Ext4Error::BadXattr);
    }
    let block_size = sb.block_size();
    let offset = Block(file_acl)
        .byte_offset(block_size)
        .ok_or(Ext4Error::BadGeometry)?;
    let end = offset
        .checked_add(block_size)
        .ok_or(Ext4Error::BadGeometry)?;
    if end > device.size() {
        return Err(Ext4Error::Truncated);
    }
    let mut block = vec![0u8; usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?];
    device.read_at(offset, &mut block)?;
    let header = RawBlockHeader::read_from_bytes(&block[..BLOCK_HEADER_SIZE])
        .map_err(|_| Ext4Error::BadXattr)?;
    if header.h_magic.get() != XATTR_MAGIC || header.h_blocks.get() != BLOCK_COUNT {
        return Err(Ext4Error::BadXattr);
    }
    if sb
        .features()
        .ro_compat
        .contains(FeaturesRoCompat::METADATA_CSUM)
    {
        // The checksum covers the seed, the block number as a
        // little-endian u64, and the whole block with h_checksum
        // zeroed: the bytes before the field, four zero bytes in its
        // place, and the rest (kernel fs/ext4/xattr.c,
        // ext4_xattr_block_csum). The checksums page leaves the block
        // number out of its ingredient list
        // (<https://docs.kernel.org/filesystems/ext4/checksums.html>);
        // the kernel and e2fsprogs both fold it in, and the committed
        // fixtures' bytes settle the question.
        let mut csum = csum::crc32c(sb.checksum_seed(), &file_acl.to_le_bytes());
        csum = csum::crc32c(csum, &block[..H_CHECKSUM_OFFSET]);
        csum = csum::crc32c(csum, &[0, 0, 0, 0]);
        csum = csum::crc32c(csum, &block[H_CHECKSUM_OFFSET + 4..]);
        if csum != header.h_checksum.get() {
            return Err(Ext4Error::ChecksumMismatch);
        }
    }
    // The entries begin right after the 32-byte header, and
    // e_value_offs counts from the block's first byte: "for a block
    // this value is relative to the start of the block (i.e. the
    // header)".
    let (entries, entries_end) = walk(&block, BLOCK_HEADER_SIZE)?;
    values(&block, 0, entries_end, entries, out)
}

/// Walks the entry array of one xattr area and returns the entries
/// with the offset the walk ended at.
///
/// `area` is the whole storage — the ibody slice or the external
/// block — and `entries_start` the offset the first entry sits at. The
/// walk stops at "the first four fields of the ext4_xattr_entry ...
/// set to zero to mark the end of the key list"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>): the
/// kernel's `IS_LAST_ENTRY` reads the first four bytes and nothing
/// more (kernel fs/ext4/xattr.h), so a marker four bytes wide ends the
/// walk even where the doc's looser "first four fields" wording would
/// also demand a zero `e_value_inum`.
///
/// Every bound follows the kernel's `check_xattrs` (kernel
/// fs/ext4/xattr.c): an entry's 4-rounded size must leave room for
/// the next marker, and a name must hold no NUL inside its
/// `e_name_len` bytes. A violation fails with [`Ext4Error::BadXattr`].
/// The kernel walks the entries first and checks the values after;
/// this reader interleaves the two, which no caller can tell apart:
/// both reject the same areas with the same error.
fn walk(area: &[u8], entries_start: usize) -> Result<(Vec<Entry>, usize), Ext4Error> {
    let mut at = entries_start;
    let mut entries = Vec::new();
    loop {
        // IS_LAST_ENTRY reads the first four bytes.
        let Some(first) = area.get(at..at + 4) else {
            return Err(Ext4Error::BadXattr);
        };
        if first == [0, 0, 0, 0] {
            break;
        }
        // A real entry: its fixed part must fit before anything else
        // is read from it.
        let Some(header) = area.get(at..at + ENTRY_SIZE) else {
            return Err(Ext4Error::BadXattr);
        };
        let raw = RawEntry::read_from_bytes(header).map_err(|_| Ext4Error::BadXattr)?;
        // EXT4_XATTR_LEN: "each of these entries is at least 16 bytes
        // long" and the name rounds the total up to four
        // (<https://docs.kernel.org/filesystems/ext4/attributes.html>;
        // kernel fs/ext4/xattr.h).
        let name_len = usize::from(raw.e_name_len);
        let len = (ENTRY_SIZE + name_len + 3) & !3;
        let next = at.checked_add(len).ok_or(Ext4Error::BadXattr)?;
        // The next entry's end-of-list marker must fit: the kernel
        // refuses an entry whose successor cannot exist ("e_name out
        // of bounds", kernel fs/ext4/xattr.c).
        let limit = next.checked_add(4).ok_or(Ext4Error::BadXattr)?;
        if limit > area.len() {
            return Err(Ext4Error::BadXattr);
        }
        // The name must hold no NUL inside its own bytes ("bad e_name
        // length", kernel fs/ext4/xattr.c). The bounds above prove the
        // name fits inside the area; get keeps the slice panic-free
        // all the same.
        let name = area
            .get(at + ENTRY_SIZE..at + ENTRY_SIZE + name_len)
            .ok_or(Ext4Error::BadXattr)?;
        if name.contains(&0) {
            return Err(Ext4Error::BadXattr);
        }
        entries.push(Entry {
            name_index: raw.e_name_index,
            name: name.to_vec(),
            value_offs: raw.e_value_offs.get(),
            value_inum: raw.e_value_inum.get(),
            value_size: raw.e_value_size.get(),
        });
        at = next;
    }
    Ok((entries, at))
}

/// Turns walked entries into name and value pairs in `out`.
///
/// The bounds follow the kernel's value pass (kernel fs/ext4/xattr.c,
/// `check_xattrs`): a nonzero `e_value_inum` needs the ea_inode
/// feature the reader refuses at open, an offset may name no point
/// past the area, a value may not overlap the entry array or its
/// marker, and both the value's size and its 4-rounded size must fit
/// the bytes left. A size the area cannot hold is caught by the fit
/// rules long before the kernel's own 16 MiB ceiling
/// (EXT4_XATTR_SIZE_MAX) could matter. Values are not required to sit
/// at a 4-aligned offset on read — the doc's "appears to be a
/// requirement that they be aligned to 4-byte boundaries"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>) is a
/// writer's rule, and the kernel's reader checks none.
fn values(
    area: &[u8],
    value_base: usize,
    entries_end: usize,
    entries: Vec<Entry>,
    out: &mut XattrList,
) -> Result<(), Ext4Error> {
    // value_base is 4 inside an ibody area and 0 inside a block, both
    // far below any area's length, so the subtraction cannot underflow.
    let past_base = area.len() - value_base;
    for entry in entries {
        if entry.value_inum != 0 {
            return Err(Ext4Error::BadXattr);
        }
        let size = usize::try_from(entry.value_size).map_err(|_| Ext4Error::BadXattr)?;
        let mut value = Vec::new();
        if size != 0 {
            let offs = usize::from(entry.value_offs);
            // "e_value out of bounds": the offset names a point past
            // the area (kernel fs/ext4/xattr.c).
            if offs > past_base {
                return Err(Ext4Error::BadXattr);
            }
            let value_at = value_base + offs;
            // "overlapping e_value": the value may not cover the entry
            // array or its marker — the kernel rejects a value that
            // starts below the marker's end (kernel fs/ext4/xattr.c) —
            // and it must fit the bytes left, raw and 4-rounded,
            // exactly as the kernel checks both.
            if value_at < entries_end + 4 || size > past_base - offs {
                return Err(Ext4Error::BadXattr);
            }
            let padded = (size + 3) & !3;
            if padded > past_base - offs {
                return Err(Ext4Error::BadXattr);
            }
            value = area
                .get(value_at..value_at + size)
                .ok_or(Ext4Error::BadXattr)?
                .to_vec();
        }
        let prefix = name_prefix(entry.name_index).ok_or(Ext4Error::BadXattr)?;
        let mut name = Vec::with_capacity(prefix.len() + entry.name.len());
        name.extend_from_slice(prefix);
        name.extend_from_slice(&entry.name);
        out.push((name, value));
    }
    Ok(())
}

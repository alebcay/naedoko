//! The extent tree: [`ExtentMap`], the map from a file's logical
//! blocks to the device's physical blocks.

use crate::{Block, Ext4Error, InodeData};
use zerocopy::FromBytes;
use zerocopy::byteorder::little_endian::{U16, U32};

/// The extent-tree magic number, `eh_magic`
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>: "Magic
/// number, 0xF30A").
const EXTENT_MAGIC: u16 = 0xF30A;

/// The extents flag in `i_flags`
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>: 0x80000,
/// "Inode uses extents").
const EXTENTS_FLAG: u32 = 0x80000;

/// The size of an extent header in bytes: four 16-bit fields and a
/// 32-bit generation
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
const HEADER_SIZE: usize = 12;

/// The size of one extent entry in bytes
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>: the leaf
/// entries "are 12 bytes long").
const ENTRY_SIZE: usize = 12;

/// The largest `eh_max` a root node in the inode's 60-byte `i_block`
/// names: (60 - 12) / 12 entries, the kernel's ext4_ext_space_root
/// (kernel fs/ext4/extents.c). The inode tree "allows for the first
/// four extents to be recorded without the use of extra metadata
/// blocks" (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
const ROOT_MAX_ENTRIES: u16 = 4;

/// The largest length an initialized extent covers: the kernel's
/// EXT_INIT_MAX_LEN, 2^15. An `ee_len` above it names an unwritten
/// extent of `ee_len` - 32768 blocks, and an `ee_len` of exactly 32768
/// is the special case of an initialized extent of 32768 blocks: an
/// unwritten extent cannot have zero length
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>; kernel
/// fs/ext4/ext4_extents.h).
const INIT_MAX_LEN: u16 = 0x8000;

// The header and the entry are zerocopy structs for the same reason as
// the superblock: one declaration per documented field fixes the layout
// at compile time, and the const size assertions below prove both are
// 12 bytes. The field names and offsets follow
// https://docs.kernel.org/filesystems/ext4/ifork.html.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawExtentHeader {
    eh_magic: U16,
    eh_entries: U16,
    eh_max: U16,
    eh_depth: U16,
    eh_generation: U32,
}

const _: () = assert!(core::mem::size_of::<RawExtentHeader>() == HEADER_SIZE);

#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawExtent {
    ee_block: U32,
    ee_len: U16,
    ee_start_hi: U16,
    ee_start_lo: U32,
}

const _: () = assert!(core::mem::size_of::<RawExtent>() == ENTRY_SIZE);

/// One resolved extent: a run of logical blocks mapped to a run of
/// physical blocks, written or unwritten.
#[derive(Clone, Copy, Debug)]
struct Extent {
    /// `ee_block`: the first logical block the extent covers.
    logical: u32,
    /// `ee_len` with the unwritten encoding resolved: the number of
    /// blocks the extent covers.
    len: u32,
    /// `ee_start_lo` and `ee_start_hi`: the first physical block.
    physical: Block,
    /// Whether the extent is unwritten: its blocks read as zeros.
    unwritten: bool,
}

/// The map from a file's logical blocks to the device's physical
/// blocks: the reader's core lookup.
///
/// [`ExtentMap::from_inode`] resolves the extent tree an inode stores
/// in its `i_block`. A logical block no extent covers is a hole in a
/// sparse file: [`ExtentMap::block_at`] maps it to nothing, and it
/// reads as zeros.
#[derive(Clone, Debug)]
pub struct ExtentMap {
    /// The resolved extents, ordered by logical block.
    extents: Vec<Extent>,
}

impl ExtentMap {
    /// Resolves the depth-0 extent tree `inode` stores in its
    /// `i_block`.
    ///
    /// The tree root holds a 12-byte `ext4_extent_header` followed by
    /// `ext4_extent` entries, the first four of which fit the inode
    /// (<https://docs.kernel.org/filesystems/ext4/ifork.html>). An
    /// inode without the extents flag (0x80000) in its `i_flags` uses
    /// the old direct/indirect block map, which the reader does not
    /// follow: it fails with [`Ext4Error::BadInode`]. A tree fails
    /// with [`Ext4Error::BadExtent`] when its `eh_magic` is not
    /// 0xF30A, when its `eh_depth` is not zero, when its `eh_max` is
    /// zero or names more entries than the inode tree holds, when its
    /// `eh_entries` count passes `eh_max`, or when an entry has a
    /// length of zero, ends past the 32-bit logical block space, or
    /// starts before the extent before it ends.
    pub fn from_inode(inode: &InodeData) -> Result<ExtentMap, Ext4Error> {
        if inode.flags & EXTENTS_FLAG == 0 {
            return Err(Ext4Error::BadInode);
        }
        let block = &inode.block;
        // The header reads as a prefix: the entries follow it in the
        // same 60 bytes.
        let (header, entry_bytes) =
            RawExtentHeader::read_from_prefix(block).map_err(|_| Ext4Error::BadExtent)?;
        if header.eh_magic.get() != EXTENT_MAGIC {
            return Err(Ext4Error::BadExtent);
        }
        // A leaf at depth zero; a node at any other depth holds index
        // entries, which this reader does not follow.
        if header.eh_depth.get() != 0 {
            return Err(Ext4Error::BadExtent);
        }
        // The kernel refuses the same counts (kernel
        // fs/ext4/extents.c, __ext4_ext_check: "invalid eh_max", "too
        // large eh_max", "invalid eh_entries").
        let max = header.eh_max.get();
        let entries = header.eh_entries.get();
        if max == 0 || max > ROOT_MAX_ENTRIES || entries > max {
            return Err(Ext4Error::BadExtent);
        }

        let mut extents = Vec::with_capacity(usize::from(entries));
        // The logical block one past the last extent: every later
        // extent must start at or after it, which rules out extents
        // that are out of order and extents that overlap.
        let mut end = 0u64;
        // The entry area holds whole 12-byte entries: the header
        // validation bounds entries at the four that fit.
        let (chunks, _) = entry_bytes.as_chunks::<ENTRY_SIZE>();
        for entry in &chunks[..usize::from(entries)] {
            let raw = RawExtent::read_from_bytes(entry).map_err(|_| Ext4Error::BadExtent)?;
            let ee_block = raw.ee_block.get();
            // An ee_len above INIT_MAX_LEN names an unwritten extent of
            // ee_len - INIT_MAX_LEN blocks; ee_len itself is the
            // initialized length otherwise.
            let (len, unwritten) = if raw.ee_len.get() > INIT_MAX_LEN {
                (raw.ee_len.get() - INIT_MAX_LEN, true)
            } else {
                (raw.ee_len.get(), false)
            };
            // "We allow neither: zero length, overflow/wrap-around"
            // (kernel fs/ext4/extents.c, ext4_valid_extent).
            if len == 0 || u64::from(ee_block) + u64::from(len) > u64::from(u32::MAX) {
                return Err(Ext4Error::BadExtent);
            }
            if u64::from(ee_block) < end {
                return Err(Ext4Error::BadExtent);
            }
            end = u64::from(ee_block) + u64::from(len);
            // The physical block widens from ee_start_lo and
            // ee_start_hi as the kernel's ext4_ext_pblock does.
            let physical =
                u64::from(raw.ee_start_lo.get()) | (u64::from(raw.ee_start_hi.get()) << 32);
            extents.push(Extent {
                logical: ee_block,
                len: u32::from(len),
                physical: Block(physical),
                unwritten,
            });
        }
        Ok(ExtentMap { extents })
    }

    /// Returns the physical block behind the logical block `logical`,
    /// and whether the extent that covers it is unwritten.
    ///
    /// A logical block no extent covers is a hole: it returns `None`.
    pub fn block_at(&self, logical: u64) -> Option<(Block, bool)> {
        self.extents.iter().find_map(|extent| {
            let within = logical.checked_sub(u64::from(extent.logical))?;
            if within < u64::from(extent.len) {
                extent
                    .physical
                    .checked_add(within)
                    .map(|physical| (physical, extent.unwritten))
            } else {
                None
            }
        })
    }
}

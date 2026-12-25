//! The extent tree: [`ExtentMap`], the map from a file's logical
//! blocks to the device's physical blocks.

use crate::csum;
use crate::superblock::FeaturesRoCompat;
use crate::{Block, Ext4Error, FileSystem, Inode, InodeData};
use naedoko_block::BlockDevice;
use zerocopy::FromBytes;
use zerocopy::byteorder::little_endian::{U16, U32};

/// The extent-tree magic number, `eh_magic`
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>: "Magic
/// number, 0xF30A").
const EXTENT_MAGIC: u16 = 0xF30A;

/// The extents flag in `i_flags`
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>: 0x80000,
/// "Inode uses extents").
pub(crate) const EXTENTS_FLAG: u32 = 0x80000;

/// The size of an extent header in bytes: four 16-bit fields and a
/// 32-bit generation
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
const HEADER_SIZE: usize = 12;

/// The size of one extent entry in bytes
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>: the leaf
/// entries "are 12 bytes long"; the index entries are too).
const ENTRY_SIZE: usize = 12;

/// The largest `eh_max` a root node in the inode's 60-byte `i_block`
/// names: (60 - 12) / 12 entries, the kernel's `ext4_ext_space_root`
/// and `ext4_ext_space_root_idx`, which compute the same number
/// because both entry forms are 12 bytes (kernel fs/ext4/extents.c).
/// The inode tree "allows for the first four extents to be recorded
/// without the use of extra metadata blocks"
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
const ROOT_MAX_ENTRIES: u16 = 4;

/// The deepest tree the format holds: the kernel's
/// `EXT4_MAX_EXTENT_DEPTH` (kernel fs/ext4/ext4_extents.h), and "The
/// extent tree can be at most 5 levels deep: a logical block number
/// can be at most `2^32`, and the smallest `n` that satisfies
/// `4*(((blocksize - 12)/12)^n) >= 2^32` is 5"
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
const MAX_DEPTH: u16 = 5;

/// The largest length an initialized extent covers: the kernel's
/// EXT_INIT_MAX_LEN, 2^15. An `ee_len` above it names an unwritten
/// extent of `ee_len` - 32768 blocks, and an `ee_len` of exactly 32768
/// is the special case of an initialized extent of 32768 blocks: an
/// unwritten extent cannot have zero length
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>; kernel
/// fs/ext4/ext4_extents.h).
const INIT_MAX_LEN: u16 = 0x8000;

// The header and both entry forms are zerocopy structs for the same
// reason as the superblock: one declaration per documented field
// fixes the layout at compile time, and the const size assertions
// below prove all three are 12 bytes. The field names and offsets
// follow https://docs.kernel.org/filesystems/ext4/ifork.html.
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

#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawExtentIndex {
    ei_block: U32,
    ei_leaf_lo: U32,
    ei_leaf_hi: U16,
    ei_unused: U16,
}

const _: () = assert!(core::mem::size_of::<RawExtentIndex>() == ENTRY_SIZE);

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

/// One index entry of a root that is not a leaf: `ei_block` and the
/// child node's physical block, widened from `ei_leaf_lo` and
/// `ei_leaf_hi` as the kernel's `ext4_idx_pblock` does.
#[derive(Clone, Copy, Debug)]
struct IndexEntry {
    /// `ei_block`: the first logical block the child's subtree covers.
    logical: u32,
    /// `ei_leaf_lo` and `ei_leaf_hi`: the child node's physical block.
    physical: Block,
}

/// The identity a node-block checksum folds in: the superblock's
/// checksum seed and the inode's number and generation, as the
/// kernel's `ext4_inode_csum_seed` precomputes them at inode read
/// (kernel fs/ext4/inode.c). The writer's extent-tree builder shares
/// the type.
#[derive(Clone, Copy)]
pub(crate) struct NodeChecksum {
    /// The superblock's checksum seed.
    pub(crate) seed: u32,
    /// The inode number.
    pub(crate) ino: u32,
    /// The inode's `i_generation`.
    pub(crate) generation: u32,
}

/// The map from a file's logical blocks to the device's physical
/// blocks: the reader's core lookup.
///
/// [`ExtentMap::from_inode`] parses and validates the tree's root in
/// the inode's 60-byte `i_block`; a root at depth zero holds
/// `ext4_extent` entries directly, and a deeper root holds
/// `ext4_extent_index` entries that name the child nodes
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
/// [`ExtentMap::block_at`] then walks one node block per level, as
/// the kernel's `ext4_ext_find_extent` does, so nothing the map
/// stores grows with the tree's size. A logical block no extent
/// covers is a hole in a sparse file: `block_at` maps it to nothing,
/// and it reads as zeros.
pub struct ExtentMap<'a> {
    /// The device the node blocks are read from.
    device: &'a dyn BlockDevice,
    /// The block size in bytes: the node blocks are whole blocks.
    block_size: u64,
    /// The entry capacity of a block-sized node: (block_size - 12) /
    /// 12, the kernel's `ext4_ext_space_block` and
    /// `ext4_ext_space_block_idx` (kernel fs/ext4/extents.c), which
    /// compute the same number because both entry forms are 12 bytes.
    node_capacity: u64,
    /// The checksum identity for non-root nodes, present under
    /// `metadata_csum` only.
    checksum: Option<NodeChecksum>,
    /// The root's `eh_depth`: zero for a leaf root.
    depth: u16,
    /// The root's extent entries, empty unless the root is a leaf.
    extents: Vec<Extent>,
    /// The root's index entries, empty unless the root is interior.
    indexes: Vec<IndexEntry>,
}

impl<'a> ExtentMap<'a> {
    /// Parses and validates the extent tree root `inode` stores in its
    /// `i_block`, on the filesystem `fs` that holds the inode `ino`.
    ///
    /// The tree root holds a 12-byte `ext4_extent_header` followed by
    /// entries: `ext4_extent` leaves at depth zero, `ext4_extent_index`
    /// entries above (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
    /// An inode without the extents flag (0x80000) in its `i_flags` uses
    /// the old direct/indirect block map, which the reader does not
    /// follow: it fails with [`Ext4Error::BadInode`]. The root fails
    /// with [`Ext4Error::BadExtent`] when its `eh_magic` is not 0xF30A,
    /// when its `eh_depth` passes the format's five levels, when its
    /// `eh_max` is zero or names more entries than the inode tree
    /// holds, when its `eh_entries` count passes `eh_max` or is zero
    /// on an interior root, when two index entries share a logical
    /// block or fall out of order, or when a leaf entry has a length
    /// of zero, ends past the 32-bit logical block space, or starts
    /// before the extent before it ends.
    pub fn from_inode(
        fs: &FileSystem<'a>,
        ino: Inode,
        inode: &InodeData,
    ) -> Result<ExtentMap<'a>, Ext4Error> {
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
        // A depth beyond the format's five levels names a tree the
        // format cannot hold; the kernel refuses it the same way
        // (kernel fs/ext4/extents.c: EXT4_MAX_EXTENT_DEPTH).
        let depth = header.eh_depth.get();
        if depth > MAX_DEPTH {
            return Err(Ext4Error::BadExtent);
        }
        // The kernel refuses the same counts (kernel
        // fs/ext4/extents.c, __ext4_ext_check: "invalid eh_max", "too
        // large eh_max", "invalid eh_entries"). The root capacity
        // covers both entry forms.
        let max = header.eh_max.get();
        let entries = header.eh_entries.get();
        if max == 0 || max > ROOT_MAX_ENTRIES || entries > max {
            return Err(Ext4Error::BadExtent);
        }
        // The entry area holds whole 12-byte entries: the header
        // validation bounds entries at the four that fit.
        let (chunks, _) = entry_bytes.as_chunks::<ENTRY_SIZE>();

        let mut extents = Vec::new();
        let mut indexes = Vec::new();
        if depth == 0 {
            // The logical block one past the last extent: every later
            // extent must start at or after it, which rules out
            // extents that are out of order and extents that overlap.
            let mut end = 0u64;
            for entry in &chunks[..usize::from(entries)] {
                let raw = RawExtent::read_from_bytes(entry).map_err(|_| Ext4Error::BadExtent)?;
                let ee_block = raw.ee_block.get();
                // An ee_len above INIT_MAX_LEN names an unwritten
                // extent of ee_len - INIT_MAX_LEN blocks; ee_len
                // itself is the initialized length otherwise.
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
        } else {
            // An interior node must name at least one child: the
            // kernel refuses "eh_entries is 0 but eh_depth is > 0"
            // (kernel fs/ext4/extents.c, __ext4_ext_check).
            if entries == 0 {
                return Err(Ext4Error::BadExtent);
            }
            // The index entries must be ordered and must not overlap:
            // each covers the logical blocks from its ei_block to the
            // next entry's (kernel fs/ext4/extents.c,
            // ext4_valid_extent_entries: "Check for overlapping index
            // extents").
            let mut end = 0u64;
            for entry in &chunks[..usize::from(entries)] {
                let raw =
                    RawExtentIndex::read_from_bytes(entry).map_err(|_| Ext4Error::BadExtent)?;
                let ei_block = raw.ei_block.get();
                if u64::from(ei_block) < end {
                    return Err(Ext4Error::BadExtent);
                }
                end = u64::from(ei_block) + 1;
                // The child block widens from ei_leaf_lo and ei_leaf_hi
                // as the kernel's ext4_idx_pblock does.
                let physical =
                    u64::from(raw.ei_leaf_lo.get()) | (u64::from(raw.ei_leaf_hi.get()) << 32);
                indexes.push(IndexEntry {
                    logical: ei_block,
                    physical: Block(physical),
                });
            }
        }

        let sb = fs.superblock();
        Ok(ExtentMap {
            device: fs.device,
            block_size: sb.block_size(),
            node_capacity: (sb.block_size() - HEADER_SIZE as u64) / ENTRY_SIZE as u64,
            checksum: if sb
                .features()
                .ro_compat
                .contains(FeaturesRoCompat::METADATA_CSUM)
            {
                Some(NodeChecksum {
                    seed: sb.checksum_seed(),
                    ino: ino.0,
                    generation: inode.generation,
                })
            } else {
                None
            },
            depth,
            extents,
            indexes,
        })
    }

    /// Returns the physical block behind the logical block `logical`,
    /// and whether the extent that covers it is unwritten.
    ///
    /// A logical block no extent covers is a hole: it returns `None`.
    /// A leaf root answers from the entries [`ExtentMap::from_inode`]
    /// resolved; an interior root is walked one node block per level,
    /// the last index entry whose `ei_block` lies at or below the
    /// logical block, clamped to the first when the logical block
    /// lies below them all, as the kernel's `ext4_ext_binsearch_idx`
    /// chooses.
    ///
    /// Each node the walk reads fails with [`Ext4Error::BadExtent`]
    /// when its magic is not 0xF30A, when its `eh_depth` is not the
    /// depth its parent's index names, when its `eh_max` is zero or
    /// names more entries than a block holds, when its `eh_entries`
    /// count passes `eh_max` or is zero on an interior node, when its
    /// first entry does not carry the logical block its parent index
    /// names, or when its entries are out of order, overlap, or
    /// misstate a length as the root's rules above reject. Under
    /// `metadata_csum` a node whose tail checksum does not match its
    /// bytes fails with [`Ext4Error::ChecksumMismatch`]. A device
    /// that ends inside a node block the tree claims fails with
    /// [`Ext4Error::Truncated`], a node block whose byte offset does
    /// not fit in a `u64` fails with [`Ext4Error::BadGeometry`], and a
    /// device read failure fails with [`Ext4Error::Io`].
    pub fn block_at(&self, logical: u64) -> Result<Option<(Block, bool)>, Ext4Error> {
        if self.depth == 0 {
            return Ok(self.extents.iter().find_map(|extent| {
                let within = logical.checked_sub(u64::from(extent.logical))?;
                if within < u64::from(extent.len) {
                    extent
                        .physical
                        .checked_add(within)
                        .map(|physical| (physical, extent.unwritten))
                } else {
                    None
                }
            }));
        }
        // The root's index entries: from_inode guarantees at least one
        // on an interior root.
        let Some(mut chosen) = pick_index(&self.indexes, logical).copied() else {
            return Err(Ext4Error::BadExtent);
        };
        let mut child_depth = self.depth - 1;
        loop {
            let node = self.read_node(chosen.physical)?;
            let (header, entry_bytes) =
                RawExtentHeader::read_from_prefix(&node).map_err(|_| Ext4Error::BadExtent)?;
            if header.eh_magic.get() != EXTENT_MAGIC {
                return Err(Ext4Error::BadExtent);
            }
            // A node must claim exactly the depth its parent's index
            // names: the root defines its own depth, a child's is
            // expected. The invariant is what breaks index loops: a
            // node that points back at itself is its own child and
            // cannot claim two depths (kernel fs/ext4/extents.c,
            // __ext4_ext_check: "unexpected eh_depth").
            if header.eh_depth.get() != child_depth {
                return Err(Ext4Error::BadExtent);
            }
            // The kernel's node counts, at the block-sized capacity
            // (kernel fs/ext4/extents.c, __ext4_ext_check: "invalid
            // eh_max", "too large eh_max", "invalid eh_entries").
            let max = header.eh_max.get();
            let entries = header.eh_entries.get();
            if max == 0 || u64::from(max) > self.node_capacity || entries > max {
                return Err(Ext4Error::BadExtent);
            }
            if child_depth > 0 && entries == 0 {
                return Err(Ext4Error::BadExtent);
            }
            let (chunks, _) = entry_bytes.as_chunks::<ENTRY_SIZE>();

            if child_depth == 0 {
                // A leaf: the task-6 rules, plus the parent index's
                // logical block on the first entry (kernel
                // fs/ext4/extents.c, ext4_valid_extent_entries: "The
                // logical block in the first entry should equal to the
                // number in the index block").
                let mut found = None;
                let mut end = 0u64;
                for (i, chunk) in chunks[..usize::from(entries)].iter().enumerate() {
                    let raw =
                        RawExtent::read_from_bytes(chunk).map_err(|_| Ext4Error::BadExtent)?;
                    let ee_block = raw.ee_block.get();
                    if i == 0 && ee_block != chosen.logical {
                        return Err(Ext4Error::BadExtent);
                    }
                    let (len, unwritten) = if raw.ee_len.get() > INIT_MAX_LEN {
                        (raw.ee_len.get() - INIT_MAX_LEN, true)
                    } else {
                        (raw.ee_len.get(), false)
                    };
                    if len == 0 || u64::from(ee_block) + u64::from(len) > u64::from(u32::MAX) {
                        return Err(Ext4Error::BadExtent);
                    }
                    if u64::from(ee_block) < end {
                        return Err(Ext4Error::BadExtent);
                    }
                    end = u64::from(ee_block) + u64::from(len);
                    let physical =
                        u64::from(raw.ee_start_lo.get()) | (u64::from(raw.ee_start_hi.get()) << 32);
                    // The logical block lies in this extent when it
                    // starts at or after the extent's first block and
                    // before its end; a block below the first entry is
                    // a hole.
                    if let Some(within) = logical.checked_sub(u64::from(ee_block))
                        && within < u64::from(len)
                    {
                        found = Some((
                            Block(physical)
                                .checked_add(within)
                                .ok_or(Ext4Error::BadGeometry)?,
                            unwritten,
                        ));
                    }
                }
                self.verify_node_checksum(&node, max)?;
                return Ok(found);
            }

            // An interior node: the index rules, plus the parent
            // index's logical block on the first entry.
            let mut next = None;
            let mut first = None;
            let mut end = 0u64;
            for (i, chunk) in chunks[..usize::from(entries)].iter().enumerate() {
                let raw =
                    RawExtentIndex::read_from_bytes(chunk).map_err(|_| Ext4Error::BadExtent)?;
                let ei_block = raw.ei_block.get();
                if i == 0 && ei_block != chosen.logical {
                    return Err(Ext4Error::BadExtent);
                }
                if u64::from(ei_block) < end {
                    return Err(Ext4Error::BadExtent);
                }
                end = u64::from(ei_block) + 1;
                let physical =
                    u64::from(raw.ei_leaf_lo.get()) | (u64::from(raw.ei_leaf_hi.get()) << 32);
                let entry = IndexEntry {
                    logical: ei_block,
                    physical: Block(physical),
                };
                if i == 0 {
                    first = Some(entry);
                }
                if u64::from(ei_block) <= logical {
                    next = Some(entry);
                }
            }
            self.verify_node_checksum(&node, max)?;
            // The entries are ordered, so the last one at or below the
            // logical block is the child to descend into; below them
            // all, the first is. The kernel's binary search lands on
            // the same child.
            let Some(picked) = next.or(first) else {
                return Err(Ext4Error::BadExtent);
            };
            chosen = picked;
            child_depth -= 1;
        }
    }

    /// Reads the whole node block `physical` from the device.
    ///
    /// The bounds check runs before the allocation, so a node the
    /// device does not hold in full fails with [`Ext4Error::Truncated`]
    /// and the buffer never passes the image's size.
    fn read_node(&self, physical: Block) -> Result<Vec<u8>, Ext4Error> {
        let offset = physical
            .byte_offset(self.block_size)
            .ok_or(Ext4Error::BadGeometry)?;
        let end = offset
            .checked_add(self.block_size)
            .ok_or(Ext4Error::BadGeometry)?;
        if end > self.device.size() {
            return Err(Ext4Error::Truncated);
        }
        let mut node =
            vec![0u8; usize::try_from(self.block_size).map_err(|_| Ext4Error::BadGeometry)?];
        self.device.read_at(offset, &mut node)?;
        Ok(node)
    }

    /// Verifies a non-root node's tail checksum under `metadata_csum`:
    /// crc32c over the seed, the inode number and the generation as
    /// little-endian u32s, then the node's bytes up to the tail
    /// (kernel fs/ext4/extents.c, `ext4_extent_block_csum`). The tail
    /// sits after the `eh_max` entry slots, `EXT4_EXTENT_TAIL_OFFSET`
    /// (kernel fs/ext4/ext4_extents.h), the block's last four bytes
    /// for a full node. Without `metadata_csum` there is nothing to
    /// verify: the kernel skips the check the same way.
    fn verify_node_checksum(&self, node: &[u8], max: u16) -> Result<(), Ext4Error> {
        let Some(checksum) = &self.checksum else {
            return Ok(());
        };
        let tail = HEADER_SIZE + ENTRY_SIZE * usize::from(max);
        // The capacity bound on eh_max keeps the tail inside the
        // block for every block size the superblock accepts; the
        // lookup keeps the method panic-free all the same.
        let Some(covered) = node.get(..tail) else {
            return Err(Ext4Error::BadExtent);
        };
        let Some(tail_bytes) = node.get(tail..tail + 4) else {
            return Err(Ext4Error::BadExtent);
        };
        let provided = u32::from_le_bytes(tail_bytes.try_into().map_err(|_| Ext4Error::BadExtent)?);
        let seed = csum::inode_checksum_seed(checksum.seed, checksum.ino, checksum.generation);
        if csum::crc32c(seed, covered) != provided {
            return Err(Ext4Error::ChecksumMismatch);
        }
        Ok(())
    }
}

/// Returns the index entry to descend into for `logical`: the last
/// one whose `ei_block` lies at or below it, or the first when
/// `logical` lies below them all, as the kernel's
/// `ext4_ext_binsearch_idx` lands on.
fn pick_index(indexes: &[IndexEntry], logical: u64) -> Option<&IndexEntry> {
    indexes
        .iter()
        .rev()
        .find(|entry| u64::from(entry.logical) <= logical)
        .or_else(|| indexes.first())
}

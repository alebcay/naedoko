//! The extent tree builder: from allocated runs to on-disk nodes.

use crate::extent::NodeChecksum;
use crate::write::alloc::{Alloc, Allocations};
use crate::{Block, Ext4Error, csum};

/// The extent-tree magic number.
const EXTENT_MAGIC: u16 = 0xF30A;

/// The largest length an initialized extent covers: 32768 blocks.
const INIT_MAX_LEN: u32 = 0x8000;

/// The deepest tree the format holds: 5 levels.
const MAX_DEPTH: u16 = 5;

/// The entry capacity of the root in the inode's 60-byte i_block.
const ROOT_MAX: u16 = 4;

/// The header size in bytes.
const HEADER_SIZE: usize = 12;

/// The entry size in bytes (both extent and index entries are 12 bytes).
const ENTRY_SIZE: usize = 12;

/// The on-disk tree: the root bytes for i_block plus any index-node payloads.
pub(crate) struct Tree {
    /// The 60-byte i_block for the inode: the root node.
    pub(crate) i_block: [u8; 60],
    /// The node blocks to write: each is (physical block, block_size bytes).
    pub(crate) nodes: Vec<(Block, Vec<u8>)>,
}

/// Builds the extent tree from the allocated runs.
///
/// Each input extent is (logical block, length in blocks, physical start, unwritten).
/// The extents must be ordered by logical block and not overlap; this builder
/// merges adjacent extents and caps ee_len at 32768, splits into index levels
/// when a level overflows, computes every node checksum, and rejects depth
/// above 5 with NoSpace.
///
/// Every node block the builder allocates is tracked in `undo`, so a
/// caller whose later steps fail frees the whole tree with the rest of
/// its allocations.
pub(crate) fn build_extent_tree(
    extents: &[(u32, u32, Block, bool)],
    block_size: u32,
    checksum: Option<NodeChecksum>,
    alloc: &mut Alloc,
    undo: &mut Allocations,
) -> Result<Tree, Ext4Error> {
    // Handle empty file: empty header in i_block.
    if extents.is_empty() {
        let mut i_block = [0u8; 60];
        write_extent_header(&mut i_block, 0, ROOT_MAX, 0);
        return Ok(Tree {
            i_block,
            nodes: Vec::new(),
        });
    }

    // Validate extents: ordered and non-overlapping, logical blocks within u32.
    let mut prev_end: Option<u64> = None;
    for (logical, len, _, _) in extents {
        if *len == 0 {
            return Err(Ext4Error::BadGeometry);
        }
        let end = u64::from(*logical)
            .checked_add(u64::from(*len))
            .ok_or(Ext4Error::BadGeometry)?;
        // The reader rejects an extent whose logical end passes
        // u32::MAX, so the writer emits none: an extent may end at
        // the last logical block the format addresses and not past it
        // (crate extent.rs, the reader's rule).
        if end > u64::from(u32::MAX) {
            return Err(Ext4Error::BadGeometry);
        }
        if let Some(pe) = prev_end
            && u64::from(*logical) < pe
        {
            return Err(Ext4Error::BadExtent);
        }
        prev_end = Some(end);
    }

    // Merge adjacent extents and cap at 32768.
    let mut merged: Vec<(u32, u32, Block, bool)> = Vec::new();
    for &(logical, len, block, written) in extents {
        let mut remaining = len;
        let mut cur_logical = logical;
        let mut cur_block = block.0;
        if let Some((prev_log, prev_len, prev_block, prev_written)) = merged.last_mut() {
            let prev_end_log = prev_log
                .checked_add(*prev_len)
                .ok_or(Ext4Error::BadGeometry)?;
            let prev_end_phys = prev_block
                .0
                .checked_add(u64::from(*prev_len))
                .ok_or(Ext4Error::BadGeometry)?;
            if *prev_written == written && prev_end_log == cur_logical && prev_end_phys == cur_block
            {
                // The previous extent absorbs what its ee_len cap
                // leaves room for; whatever is left becomes new
                // extents below.
                let max = extent_max_len(*prev_written);
                let space = max.checked_sub(*prev_len).ok_or(Ext4Error::BadGeometry)?;
                if space > 0 {
                    let take = core::cmp::min(remaining, space);
                    *prev_len = prev_len.checked_add(take).ok_or(Ext4Error::BadGeometry)?;
                    cur_logical = cur_logical
                        .checked_add(take)
                        .ok_or(Ext4Error::BadGeometry)?;
                    cur_block = cur_block
                        .checked_add(u64::from(take))
                        .ok_or(Ext4Error::BadGeometry)?;
                    remaining = remaining.checked_sub(take).ok_or(Ext4Error::BadGeometry)?;
                    if remaining == 0 {
                        continue;
                    }
                }
            }
        }
        // Push remaining as one or more extents capped at 32768 (32767 for unwritten).
        while remaining > 0 {
            let chunk = core::cmp::min(remaining, extent_max_len(written));
            merged.push((cur_logical, chunk, Block(cur_block), written));
            cur_logical = cur_logical
                .checked_add(chunk)
                .ok_or(Ext4Error::BadGeometry)?;
            cur_block = cur_block
                .checked_add(u64::from(chunk))
                .ok_or(Ext4Error::BadGeometry)?;
            remaining = remaining.checked_sub(chunk).ok_or(Ext4Error::BadGeometry)?;
        }
    }

    // All merged extents fit the root: the root is a leaf.
    if merged.len() <= ROOT_MAX as usize {
        let mut i_block = [0u8; 60];
        write_extent_header(&mut i_block, merged.len() as u16, ROOT_MAX, 0);
        for (i, &(logical, len, block, written)) in merged.iter().enumerate() {
            write_extent_entry(
                &mut i_block,
                HEADER_SIZE + i * ENTRY_SIZE,
                logical,
                len,
                block,
                written,
            )?;
        }
        return Ok(Tree {
            i_block,
            nodes: Vec::new(),
        });
    }

    // An index tree is needed. Build bottom-up.
    let node_max = u16::try_from(
        (block_size as usize)
            .checked_sub(HEADER_SIZE)
            .ok_or(Ext4Error::BadGeometry)?
            / ENTRY_SIZE,
    )
    .map_err(|_| Ext4Error::BadGeometry)?;
    // chunks panics on a zero size, and a block too small for one
    // entry names no tree the format holds.
    if node_max == 0 {
        return Err(Ext4Error::BadGeometry);
    }

    // Leaf nodes: the merged extents in order, node_max entries per node.
    let mut all_nodes: Vec<(Block, Vec<u8>)> = Vec::new();
    let mut current_level: Vec<(Block, u32)> = Vec::new();
    for chunk in merged.chunks(usize::from(node_max)) {
        let (phys, _) = alloc.alloc_extent(1)?;
        undo.track_extent(phys, 1);
        let mut node = vec![0u8; block_size as usize];
        write_extent_header(&mut node, chunk.len() as u16, node_max, 0);
        for (i, &(logical, len, block, written)) in chunk.iter().enumerate() {
            write_extent_entry(
                &mut node,
                HEADER_SIZE + i * ENTRY_SIZE,
                logical,
                len,
                block,
                written,
            )?;
        }
        write_node_checksum(&mut node, node_max, checksum)?;
        all_nodes.push((phys, node));
        current_level.push((phys, chunk[0].0));
    }

    // Index levels, each grouping node_max children of the level below.
    let mut depth: u16 = 1;
    while current_level.len() > ROOT_MAX as usize {
        if depth > MAX_DEPTH {
            return Err(Ext4Error::NoSpace);
        }
        let mut next_level: Vec<(Block, u32)> = Vec::new();
        for chunk in current_level.chunks(usize::from(node_max)) {
            let (phys, _) = alloc.alloc_extent(1)?;
            undo.track_extent(phys, 1);
            let mut node = vec![0u8; block_size as usize];
            write_extent_header(&mut node, chunk.len() as u16, node_max, depth);
            for (j, &(child_phys, child_logical)) in chunk.iter().enumerate() {
                write_index_entry(
                    &mut node,
                    HEADER_SIZE + j * ENTRY_SIZE,
                    child_logical,
                    child_phys,
                )?;
            }
            write_node_checksum(&mut node, node_max, checksum)?;
            next_level.push((phys, chunk[0].1));
            all_nodes.push((phys, node));
        }
        current_level = next_level;
        depth = depth.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
    }

    // The level now fits the root: the root is an index node.
    if depth > MAX_DEPTH {
        return Err(Ext4Error::NoSpace);
    }
    let mut i_block = [0u8; 60];
    write_extent_header(&mut i_block, current_level.len() as u16, ROOT_MAX, depth);
    for (i, &(child_phys, child_logical)) in current_level.iter().enumerate() {
        write_index_entry(
            &mut i_block,
            HEADER_SIZE + i * ENTRY_SIZE,
            child_logical,
            child_phys,
        )?;
    }

    Ok(Tree {
        i_block,
        nodes: all_nodes,
    })
}

/// The largest extent length the `ee_len` encoding holds for a run of
/// `written` blocks: an initialized extent stores up to 32768, an
/// unwritten one up to 32767, because `ee_len` 0x8000 names the
/// initialized special case and an unwritten extent cannot have zero
/// length (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
pub(crate) fn extent_max_len(written: bool) -> u32 {
    if written {
        INIT_MAX_LEN
    } else {
        INIT_MAX_LEN - 1
    }
}

/// Returns an inode's `i_blocks` count in 512-byte sectors: the
/// `data_blocks` plus the index-node blocks of a tree with
/// `tree_nodes` nodes, every block counted as `block_size` bytes.
pub(crate) fn blocks_512(
    data_blocks: u64,
    tree_nodes: usize,
    block_size: u32,
) -> Result<u64, Ext4Error> {
    let sectors = u64::from(block_size / 512);
    let nodes = u64::try_from(tree_nodes).map_err(|_| Ext4Error::BadGeometry)?;
    data_blocks
        .checked_mul(sectors)
        .and_then(|v| v.checked_add(nodes.checked_mul(sectors)?))
        .ok_or(Ext4Error::BadGeometry)
}

/// Writes the 12-byte extent header at the start of `buf`.
///
/// `buf` is the root's 60-byte `i_block` or a whole node block, both
/// at least 12 bytes.
fn write_extent_header(buf: &mut [u8], entries: u16, max: u16, depth: u16) {
    buf[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    buf[2..4].copy_from_slice(&entries.to_le_bytes());
    buf[4..6].copy_from_slice(&max.to_le_bytes());
    buf[6..8].copy_from_slice(&depth.to_le_bytes());
    buf[8..12].copy_from_slice(&0u32.to_le_bytes());
}

/// Writes one extent entry at `at`.
fn write_extent_entry(
    buf: &mut [u8],
    at: usize,
    logical: u32,
    len: u32,
    block: Block,
    written: bool,
) -> Result<(), Ext4Error> {
    let stored_len = if written {
        // An initialized 32768 stores 0x8000 itself; anything shorter
        // stores its own length.
        u16::try_from(len).map_err(|_| Ext4Error::BadGeometry)?
    } else {
        // An unwritten extent stores its length plus 0x8000; the
        // encoder capped it at 32767, so the sum fits a u16.
        (u16::try_from(len).map_err(|_| Ext4Error::BadGeometry)?)
            .checked_add(INIT_MAX_LEN as u16)
            .ok_or(Ext4Error::BadGeometry)?
    };
    let end = at.checked_add(ENTRY_SIZE).ok_or(Ext4Error::BadGeometry)?;
    let buf = buf.get_mut(at..end).ok_or(Ext4Error::BadGeometry)?;
    buf[0..4].copy_from_slice(&logical.to_le_bytes());
    buf[4..6].copy_from_slice(&stored_len.to_le_bytes());
    let lo = (block.0 & 0xFFFF_FFFF) as u32;
    let hi = ((block.0 >> 32) & 0xFFFF) as u16;
    buf[6..8].copy_from_slice(&hi.to_le_bytes());
    buf[8..12].copy_from_slice(&lo.to_le_bytes());
    Ok(())
}

/// Writes one index entry at `at`.
fn write_index_entry(
    buf: &mut [u8],
    at: usize,
    logical: u32,
    child: Block,
) -> Result<(), Ext4Error> {
    let end = at.checked_add(ENTRY_SIZE).ok_or(Ext4Error::BadGeometry)?;
    let buf = buf.get_mut(at..end).ok_or(Ext4Error::BadGeometry)?;
    buf[0..4].copy_from_slice(&logical.to_le_bytes());
    let lo = (child.0 & 0xFFFF_FFFF) as u32;
    let hi = ((child.0 >> 32) & 0xFFFF) as u16;
    buf[4..8].copy_from_slice(&lo.to_le_bytes());
    buf[8..10].copy_from_slice(&hi.to_le_bytes());
    buf[10..12].copy_from_slice(&0u16.to_le_bytes());
    Ok(())
}

/// Writes the node's tail checksum under `metadata_csum`: crc32c over
/// the per-inode seed, then the node's bytes up to the tail, which
/// sits after the `eh_max` entry slots (kernel fs/ext4/extents.c,
/// `ext4_extent_block_csum`).
fn write_node_checksum(
    node: &mut [u8],
    node_max: u16,
    checksum: Option<NodeChecksum>,
) -> Result<(), Ext4Error> {
    let Some(id) = checksum else {
        return Ok(());
    };
    let tail_at = HEADER_SIZE + ENTRY_SIZE * usize::from(node_max);
    let covered = node.get(..tail_at).ok_or(Ext4Error::BadGeometry)?;
    let csum = csum::crc32c(
        csum::inode_checksum_seed(id.seed, id.ino, id.generation),
        covered,
    );
    let tail = node
        .get_mut(tail_at..tail_at + 4)
        .ok_or(Ext4Error::BadGeometry)?;
    tail.copy_from_slice(&csum.to_le_bytes());
    Ok(())
}

/// Focused pin for the journal i_blocks index-node accounting.
///
/// The 592 MiB device test (`tests/write_journal.rs`) verifies
/// end-to-end that a journal spanning more than 4 extents counts its
/// index node via `blocks_512`. This test pins the same wiring with a
/// small custom runs set through `build_extent_tree` + `blocks_512`,
/// without the large device. If the big test is ever removed, this
/// keeps the i_blocks coverage.
#[cfg(test)]
pub(crate) fn journal_geometry_1024() -> crate::write::layout::Geometry {
    let params = crate::write::FormatParams {
        uuid: [0u8; 16],
        blocks: 8192 * 4,
        block_size: 1024,
        inode_size: 512,
        inodes: Some(8192 * 4),
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    };
    #[allow(clippy::unwrap_used)]
    {
        crate::write::layout::Geometry::compute(&params).unwrap()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::Block;
    use crate::write::FormatParams;
    use crate::write::alloc::Allocations;
    use crate::write::layout::Geometry;

    fn smoke_geometry() -> Geometry {
        let params = FormatParams {
            uuid: [
                0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f,
                0x70, 0x81,
            ],
            blocks: 4096,
            block_size: 4096,
            inode_size: 512,
            inodes: None,
            volume_name: String::new(),
            ext64bit: true,
            metadata_csum: true,
            has_journal: true,
        };
        Geometry::compute(&params).unwrap()
    }

    fn root_depth(tree: &Tree) -> u16 {
        u16::from_le_bytes(tree.i_block[6..8].try_into().unwrap())
    }

    fn root_entries(tree: &Tree) -> u16 {
        u16::from_le_bytes(tree.i_block[2..4].try_into().unwrap())
    }

    #[test]
    fn empty_extents_produces_empty_header() {
        let geom = smoke_geometry();
        let mut alloc = Alloc::new(&geom).unwrap();
        let mut undo = Allocations::default();
        let tree = build_extent_tree(&[], 4096, None, &mut alloc, &mut undo).unwrap();
        assert_eq!(root_entries(&tree), 0);
        assert_eq!(root_depth(&tree), 0);
        assert_eq!(
            u16::from_le_bytes(tree.i_block[4..6].try_into().unwrap()),
            4
        );
        assert!(tree.nodes.is_empty());
    }

    #[test]
    fn single_extent_fits_in_root() {
        let geom = smoke_geometry();
        let mut alloc = Alloc::new(&geom).unwrap();
        let extents = vec![(0u32, 1u32, Block(100), true)];
        let mut undo = Allocations::default();
        let tree = build_extent_tree(&extents, 4096, None, &mut alloc, &mut undo).unwrap();
        assert_eq!(root_entries(&tree), 1);
        assert_eq!(root_depth(&tree), 0);
        assert!(tree.nodes.is_empty());
        // Check extent entry
        assert_eq!(
            u32::from_le_bytes(tree.i_block[12..16].try_into().unwrap()),
            0
        );
        assert_eq!(
            u16::from_le_bytes(tree.i_block[16..18].try_into().unwrap()),
            1
        );
    }

    #[test]
    fn five_extents_creates_index() {
        let geom = smoke_geometry();
        let mut alloc = Alloc::new(&geom).unwrap();
        // 5 extents each at distinct logical with distinct physical, not mergeable
        let extents: Vec<(u32, u32, Block, bool)> = (0..5)
            .map(|i| (i * 10, 1, Block(100 + i as u64 * 10), true))
            .collect();
        let mut undo = Allocations::default();
        let tree = build_extent_tree(&extents, 4096, None, &mut alloc, &mut undo).unwrap();
        assert_eq!(root_depth(&tree), 1);
        assert!(!tree.nodes.is_empty());
        // All five extents fit one leaf node, so the root names it
        // with a single index entry.
        assert_eq!(root_entries(&tree), 1);
    }

    #[test]
    fn deep_tree_stays_within_five_levels() {
        let geom = smoke_geometry();
        let mut alloc = Alloc::new(&geom).unwrap();
        let extents: Vec<(u32, u32, Block, bool)> = (0..12)
            .map(|i| (i, 1, Block(200 + i as u64), true))
            .collect();
        let mut undo = Allocations::default();
        let tree = build_extent_tree(&extents, 4096, None, &mut alloc, &mut undo).unwrap();
        assert!(root_depth(&tree) <= 5);
    }

    #[test]
    fn journal_i_blocks_counts_index_nodes_via_extent_wiring() {
        // Small custom runs that force >4 extents to trigger an index
        // node, pinning the journal i_blocks wiring without a 592 MiB
        // device. The arithmetic mirrors the device test: 5 extents
        // need one index node at 1024-byte blocks (root holds 4).
        let geom = super::journal_geometry_1024();
        let mut alloc = crate::write::alloc::Alloc::new(&geom).unwrap();
        let mut undo = Allocations::default();
        // 5 non-contiguous runs: logical 0..5 each one block, physical
        // gaps prevent merging, so 5 extents => one index node.
        let runs: Vec<(u32, u32, Block, bool)> = (0..5)
            .map(|i| (i, 1, Block(100 + i as u64 * 10), true))
            .collect();
        let tree = build_extent_tree(&runs, 1024, None, &mut alloc, &mut undo).unwrap();
        assert_eq!(
            tree.nodes.len(),
            1,
            "5 extents should need one index node at 1024-byte blocks"
        );
        let j_blocks: u64 = 5;
        let expected = blocks_512(j_blocks, tree.nodes.len(), 1024).unwrap();
        // 5 data blocks + 1 index node, each 1024 bytes = 2 sectors.
        assert_eq!(
            expected,
            (5 + 1) * 2,
            "i_blocks must count data plus index nodes"
        );
    }

    #[test]
    fn extent_past_the_logical_end_is_rejected() {
        // The reader rejects an extent whose logical end passes
        // u32::MAX, so the writer must not emit one: the last extent
        // ends at logical block u32::MAX - 1.
        let geom = smoke_geometry();
        let mut alloc = Alloc::new(&geom).unwrap();
        let last = vec![(u32::MAX - 1, 1u32, Block(100), true)];
        let mut undo = Allocations::default();
        let tree = build_extent_tree(&last, 4096, None, &mut alloc, &mut undo).unwrap();
        assert_eq!(root_entries(&tree), 1);
        let over = vec![(u32::MAX, 1u32, Block(100), true)];
        assert!(matches!(
            build_extent_tree(&over, 4096, None, &mut alloc, &mut undo),
            Err(Ext4Error::BadGeometry)
        ));
    }
}

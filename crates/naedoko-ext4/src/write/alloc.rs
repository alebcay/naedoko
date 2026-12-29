//! The allocation bitmaps: block and inode bitmaps with first-fit cursors.

use crate::write::layout::{self, Geometry};
use crate::{Block, Ext4Error, Inode};

/// Per-group block and inode bitmaps, first-fit cursors.
///
/// The cursors are first-free hints: each per-group hint names the
/// first bit that may be free, so a scan can skip the prefix known
/// fully allocated. The hint only skips regions that are fully
/// allocated; after a free the hint is lowered to the freed start, so
/// the granted block for any request is identical to an unhinted scan.
/// This preserves byte-identical output while avoiding O(N^2) rescans.
pub(crate) struct Alloc {
    geometry: Geometry,
    block_bitmaps: Vec<Vec<u8>>,
    inode_bitmaps: Vec<Vec<u8>>,
    block_hint: Vec<u32>,
    inode_hint: Vec<u32>,
}

impl Alloc {
    /// Creates the bitmaps for `geometry`, marking the metadata blocks
    /// and the reserved inodes used.
    ///
    /// Geometry that overflows the block-bitmap indexes fails with
    /// [`Ext4Error::BadGeometry`].
    pub(crate) fn new(geometry: &Geometry) -> Result<Self, Ext4Error> {
        let block_size = geometry.block_size as usize;
        let groups = geometry.groups as usize;
        let mut block_bitmaps = vec![vec![0u8; block_size]; groups];
        let mut inode_bitmaps = vec![vec![0u8; block_size]; groups];

        let inode_table_blocks = u32::try_from(layout::inode_table_blocks(geometry)?)
            .map_err(|_| Ext4Error::BadGeometry)?;

        // Every bitmap spans one whole block; the bits past the
        // group's capacity stay marked used.
        let total_bits = u64::from(geometry.block_size)
            .checked_mul(8)
            .ok_or(Ext4Error::BadGeometry)?;
        for g in 0..geometry.groups {
            let g_idx = g as usize;

            // Tail bits beyond capacity.
            for bit in layout::blocks_in_group(geometry, g)?..total_bits {
                Self::set_bit(&mut block_bitmaps[g_idx], bit as u32);
            }
            // Inode tail beyond inodes_per_group.
            for bit in u64::from(geometry.inodes_per_group)..total_bits {
                Self::set_bit(&mut inode_bitmaps[g_idx], bit as u32);
            }

            // The group's metadata blocks, as group_layout places
            // them: the superblock and GDT blocks before the bitmaps,
            // then the block bitmap, the inode bitmap and the inode
            // table.
            let positions = layout::group_layout(geometry, g)?;
            let first = layout::group_first_block(geometry, g)?;
            let bitmap_rel = u32::try_from(
                positions
                    .block_bitmap
                    .0
                    .checked_sub(first)
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .map_err(|_| Ext4Error::BadGeometry)?;
            for b in 0..bitmap_rel {
                Self::set_bit(&mut block_bitmaps[g_idx], b);
            }
            Self::set_bit(&mut block_bitmaps[g_idx], bitmap_rel);
            Self::set_bit(
                &mut block_bitmaps[g_idx],
                bitmap_rel.checked_add(1).ok_or(Ext4Error::BadGeometry)?,
            );
            for t in 0..inode_table_blocks {
                Self::set_bit(
                    &mut block_bitmaps[g_idx],
                    bitmap_rel
                        .checked_add(2)
                        .and_then(|v| v.checked_add(t))
                        .ok_or(Ext4Error::BadGeometry)?,
                );
            }

            // Reserved inodes 1 through 11 in group 0.
            if g == 0 {
                for bit in 0..11 {
                    Self::set_bit(&mut inode_bitmaps[g_idx], bit);
                }
            }
        }

        let mut block_hint = vec![0u32; groups];
        let mut inode_hint = vec![0u32; groups];
        // Initialize hints to the first free bit per group.
        for g in 0..groups {
            let cap = u32::try_from(layout::blocks_in_group(&geometry, g as u32)?)
                .map_err(|_| Ext4Error::BadGeometry)?;
            for bit in 0..cap {
                if !Self::is_set(&block_bitmaps[g], bit) {
                    block_hint[g] = bit;
                    break;
                }
            }
            for bit in 0..geometry.inodes_per_group {
                if !Self::is_set(&inode_bitmaps[g], bit) {
                    inode_hint[g] = bit;
                    break;
                }
            }
            // If no free bit, hint stays 0 but the bitmap is full; the
            // allocator will scan and fail, which is fine.
            // Tail-marked groups may have no free bit; hint remains 0.
        }

        Ok(Self {
            geometry: geometry.clone(),
            block_bitmaps,
            inode_bitmaps,
            block_hint,
            inode_hint,
        })
    }

    fn bit_coords(bit: u32) -> (usize, u8) {
        ((bit >> 3) as usize, (bit & 7) as u8)
    }

    fn set_bit(bitmap: &mut [u8], bit: u32) {
        let (idx, off) = Self::bit_coords(bit);
        if idx < bitmap.len() {
            bitmap[idx] |= 1 << off;
        }
    }

    fn clear_bit(bitmap: &mut [u8], bit: u32) {
        let (idx, off) = Self::bit_coords(bit);
        if idx < bitmap.len() {
            bitmap[idx] &= !(1 << off);
        }
    }

    fn is_set(bitmap: &[u8], bit: u32) -> bool {
        let (idx, off) = Self::bit_coords(bit);
        if idx >= bitmap.len() {
            return true;
        }
        (bitmap[idx] >> off) & 1 == 1
    }

    /// Allocates `blocks` contiguous blocks, first-fit from group 0.
    pub(crate) fn alloc_extent(&mut self, blocks: u64) -> Result<(Block, u32), Ext4Error> {
        if blocks == 0 || blocks > u64::from(u32::MAX) {
            return Err(Ext4Error::NoSpace);
        }
        let need = u32::try_from(blocks).map_err(|_| Ext4Error::NoSpace)?;

        // Search first-fit, using the per-group hint to skip the prefix
        // known fully allocated. The hint only skips bits known set, so
        // the granted block is identical to an unhinted scan.
        for g in 0..self.geometry.groups {
            let capacity = u32::try_from(layout::blocks_in_group(&self.geometry, g)?)
                .map_err(|_| Ext4Error::NoSpace)?;
            // Try from hint to capacity, then wrap to 0..hint.
            let hint = self.block_hint[g as usize].min(capacity);
            for phase in 0..2 {
                let (start, end) = if phase == 0 {
                    (hint, capacity)
                } else {
                    (0, hint)
                };
                let mut run_len: u32 = 0;
                for bit in start..end {
                    if Self::is_set(&self.block_bitmaps[g as usize], bit) {
                        run_len = 0;
                    } else {
                        run_len = run_len.checked_add(1).ok_or(Ext4Error::NoSpace)?;
                        if run_len == need {
                            let start_bit =
                                bit.checked_sub(run_len - 1).ok_or(Ext4Error::NoSpace)?;
                            let group = &mut self.block_bitmaps[g as usize];
                            let end_bit = start_bit.checked_add(need).ok_or(Ext4Error::NoSpace)?;
                            for b in start_bit..end_bit {
                                Self::set_bit(group, b);
                            }
                            // Advance hint past the allocated run when it
                            // started at the hint; otherwise the hint
                            // stays at the first free bit.
                            if start_bit == hint {
                                self.advance_block_hint(g, end_bit, capacity);
                            }
                            let block_nr = u64::from(self.geometry.first_data_block)
                                .checked_add(
                                    u64::from(g)
                                        .checked_mul(u64::from(self.geometry.blocks_per_group))
                                        .ok_or(Ext4Error::NoSpace)?,
                                )
                                .and_then(|v| v.checked_add(u64::from(start_bit)))
                                .ok_or(Ext4Error::NoSpace)?;
                            return Ok((Block(block_nr), need));
                        }
                    }
                }
            }
        }
        Err(Ext4Error::NoSpace)
    }

    fn advance_block_hint(&mut self, g: u32, from: u32, capacity: u32) {
        let idx = g as usize;
        let mut h = from;
        while h < capacity && Self::is_set(&self.block_bitmaps[idx], h) {
            h = h.saturating_add(1);
        }
        self.block_hint[idx] = h.min(capacity);
    }

    fn advance_inode_hint(&mut self, g: u32) {
        let idx = g as usize;
        let mut h = self.inode_hint[idx];
        let cap = self.geometry.inodes_per_group;
        while h < cap && Self::is_set(&self.inode_bitmaps[idx], h) {
            h = h.saturating_add(1);
        }
        self.inode_hint[idx] = h.min(cap);
    }

    /// Allocates one inode, first-fit from group 0.
    pub(crate) fn alloc_inode(&mut self) -> Result<Inode, Ext4Error> {
        for g in 0..self.geometry.groups {
            let bits = self.geometry.inodes_per_group;
            let hint = self.inode_hint[g as usize].min(bits);
            for phase in 0..2 {
                let (start, end) = if phase == 0 { (hint, bits) } else { (0, hint) };
                for bit in start..end {
                    if !Self::is_set(&self.inode_bitmaps[g as usize], bit) {
                        Self::set_bit(&mut self.inode_bitmaps[g as usize], bit);
                        // Advance hint if we allocated at the hint.
                        if bit == hint {
                            self.inode_hint[g as usize] = bit.saturating_add(1).min(bits);
                            self.advance_inode_hint(g);
                        }
                        let ino = g
                            .checked_mul(self.geometry.inodes_per_group)
                            .and_then(|v| v.checked_add(bit))
                            .and_then(|v| v.checked_add(1))
                            .ok_or(Ext4Error::NoSpace)?;
                        return Ok(Inode(ino));
                    }
                }
            }
        }
        Err(Ext4Error::NoSpace)
    }

    /// Frees the extent `block..block + len` an earlier
    /// [`Alloc::alloc_extent`] granted.
    ///
    /// The bits the bitmap holds are cleared and the derived free
    /// counts recompute from them. Only ranges the allocator granted
    /// may be freed: a range outside the groups changes nothing, so
    /// the tail bits past a group's capacity stay marked.
    pub(crate) fn free_extent(&mut self, block: Block, len: u32) {
        let Some(rel) = block
            .0
            .checked_sub(u64::from(self.geometry.first_data_block))
        else {
            return;
        };
        let bpg = u64::from(self.geometry.blocks_per_group);
        let group = rel / bpg;
        let bit = rel % bpg;
        let Ok(group) = u32::try_from(group) else {
            return;
        };
        if group >= self.geometry.groups {
            return;
        }
        let Ok(bit) = u32::try_from(bit) else {
            return;
        };
        let Some(end) = bit.checked_add(len) else {
            return;
        };
        let bitmap = &mut self.block_bitmaps[group as usize];
        for b in bit..end {
            Self::clear_bit(bitmap, b);
        }
        // Lower the hint to the freed start so the next scan finds the
        // earliest free run again. This preserves first-fit after rollback.
        let idx = group as usize;
        if bit < self.block_hint[idx] {
            self.block_hint[idx] = bit;
        }
    }

    /// Frees the inode an earlier [`Alloc::alloc_inode`] granted.
    ///
    /// Only a granted inode may be freed: the reserved inodes 1
    /// through 11 stay marked, and a number no group holds changes
    /// nothing.
    pub(crate) fn free_inode(&mut self, ino: Inode) {
        let Some(idx) = ino.0.checked_sub(1) else {
            return;
        };
        let ipg = self.geometry.inodes_per_group;
        let group = idx / ipg;
        let bit = idx % ipg;
        if group >= self.geometry.groups {
            return;
        }
        let bitmap = &mut self.inode_bitmaps[group as usize];
        Self::clear_bit(bitmap, bit);
        let idx = group as usize;
        if bit < self.inode_hint[idx] {
            self.inode_hint[idx] = bit;
        }
    }

    /// Returns the free block count: sum over groups of
    /// `capacity - popcount`.
    ///
    /// A count that overflows fails with [`Ext4Error::BadGeometry`].
    pub(crate) fn free_blocks(&self) -> Result<u64, Ext4Error> {
        let mut total: u64 = 0;
        for g in 0..self.geometry.groups {
            let capacity = u32::try_from(layout::blocks_in_group(&self.geometry, g)?)
                .map_err(|_| Ext4Error::BadGeometry)?;
            let used = popcount_bits(&self.block_bitmaps[g as usize], capacity);
            let free = u64::from(capacity)
                .checked_sub(u64::from(used))
                .ok_or(Ext4Error::BadGeometry)?;
            total = total.checked_add(free).ok_or(Ext4Error::BadGeometry)?;
        }
        Ok(total)
    }

    /// Returns the free inode count.
    ///
    /// A count that overflows fails with [`Ext4Error::BadGeometry`].
    pub(crate) fn free_inodes(&self) -> Result<u64, Ext4Error> {
        let mut total: u64 = 0;
        for g in 0..self.geometry.groups {
            let used = popcount_bits(
                &self.inode_bitmaps[g as usize],
                self.geometry.inodes_per_group,
            );
            let free = u64::from(self.geometry.inodes_per_group)
                .checked_sub(u64::from(used))
                .ok_or(Ext4Error::BadGeometry)?;
            total = total.checked_add(free).ok_or(Ext4Error::BadGeometry)?;
        }
        Ok(total)
    }

    /// Returns the block bitmaps, one per group.
    pub(crate) fn block_bitmaps(&self) -> &[Vec<u8>] {
        &self.block_bitmaps
    }

    /// Returns the inode bitmaps, one per group.
    pub(crate) fn inode_bitmaps(&self) -> &[Vec<u8>] {
        &self.inode_bitmaps
    }
}

/// The blocks and inodes an in-flight operation allocated.
///
/// Every allocation an operation makes is tracked here as it happens;
/// when a later step fails, [`Allocations::rollback`] frees the whole
/// set, so the bitmaps return to the state before the operation and
/// `finish` serializes no orphaned counts. Only ranges the allocator
/// granted may be tracked.
#[derive(Default)]
pub(crate) struct Allocations {
    /// The granted extents, one `(start, length)` per allocation.
    blocks: Vec<(Block, u32)>,
    /// The granted inode numbers.
    inodes: Vec<Inode>,
}

impl Allocations {
    /// Tracks a granted extent.
    pub(crate) fn track_extent(&mut self, block: Block, len: u32) {
        self.blocks.push((block, len));
    }

    /// Tracks a granted inode.
    pub(crate) fn track_inode(&mut self, ino: Inode) {
        self.inodes.push(ino);
    }

    /// Frees every tracked allocation.
    pub(crate) fn rollback(&self, alloc: &mut Alloc) {
        for &(block, len) in &self.blocks {
            alloc.free_extent(block, len);
        }
        for &ino in &self.inodes {
            alloc.free_inode(ino);
        }
    }
}

/// Counts the set bits among the first `bits` of `bitmap`.
pub(crate) fn popcount_bits(bitmap: &[u8], bits: u32) -> u32 {
    if bits == 0 {
        return 0;
    }
    let full = (bits / 8) as usize;
    let rem = (bits % 8) as u8;
    let mut count: u32 = 0;
    for b in &bitmap[..full] {
        count += b.count_ones();
    }
    if rem > 0 && full < bitmap.len() {
        let mask = (1u8 << rem) - 1;
        count += (bitmap[full] & mask).count_ones();
    }
    count
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::write::FormatParams;
    use crate::write::layout::Geometry;

    fn smoke_params() -> FormatParams {
        FormatParams {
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
        }
    }

    #[test]
    fn allocation_is_first_fit() {
        let params = smoke_params();
        let geom = Geometry::compute(&params).unwrap();
        let mut alloc = Alloc::new(&geom).unwrap();
        let (b1, l1) = alloc.alloc_extent(1).unwrap();
        let (b2, l2) = alloc.alloc_extent(2).unwrap();
        assert_eq!(l1, 1);
        assert_eq!(l2, 2);
        assert!(b2.0 > b1.0);
        assert_ne!(b1, b2);
        assert!(b1.0 < b2.0);
        let mut alloc2 = Alloc::new(&geom).unwrap();
        let (b1b, _) = alloc2.alloc_extent(1).unwrap();
        let (b2b, _) = alloc2.alloc_extent(2).unwrap();
        assert_eq!(b1, b1b);
        assert_eq!(b2, b2b);
        assert_eq!(alloc.block_bitmaps(), alloc2.block_bitmaps());
        assert_eq!(alloc.inode_bitmaps(), alloc2.inode_bitmaps());
    }

    #[test]
    fn exhaustion_fails_cleanly() {
        let params = smoke_params();
        let geom = Geometry::compute(&params).unwrap();
        let mut alloc = Alloc::new(&geom).unwrap();
        let free_blocks_before = alloc.free_blocks().unwrap();
        let free_inodes_before = alloc.free_inodes().unwrap();
        let before_bm = alloc.block_bitmaps().to_vec();
        let before_im = alloc.inode_bitmaps().to_vec();
        let err = alloc.alloc_extent(free_blocks_before + 1).unwrap_err();
        assert!(matches!(err, crate::Ext4Error::NoSpace));
        assert_eq!(alloc.free_blocks().unwrap(), free_blocks_before);
        assert_eq!(alloc.block_bitmaps(), &before_bm[..]);
        assert_eq!(alloc.inode_bitmaps(), &before_im[..]);
        let mut alloc2 = Alloc::new(&geom).unwrap();
        let total_inodes_free = alloc2.free_inodes().unwrap();
        for _ in 0..total_inodes_free {
            alloc2.alloc_inode().unwrap();
        }
        assert_eq!(alloc2.free_inodes().unwrap(), 0);
        let err = alloc2.alloc_inode().unwrap_err();
        assert!(matches!(err, crate::Ext4Error::NoSpace));
        assert_eq!(alloc2.free_inodes().unwrap(), 0);
        assert_eq!(alloc2.free_blocks().unwrap(), free_blocks_before);
        assert_eq!(free_inodes_before, u64::from(geom.inodes_per_group) - 11);
    }

    #[test]
    fn allocation_spans_groups_and_tail_bits_stay_marked() {
        let mut params = smoke_params();
        params.blocks = 20000;
        params.block_size = 1024;
        params.inode_size = 512;
        let geom = Geometry::compute(&params).unwrap();
        assert!(geom.groups > 1);
        let mut alloc = Alloc::new(&geom).unwrap();
        let first_group_free = {
            let blocks_in_group = u64::from(geom.blocks_per_group);
            let gdt_blocks = u64::from(geom.gdt_blocks);
            let inode_table_blocks = (u64::from(geom.inodes_per_group)
                * u64::from(geom.inode_size)
                + u64::from(geom.block_size)
                - 1)
                / u64::from(geom.block_size);
            let has_sb = true; // group 0 always has sb
            let sb_gdt = if has_sb { 1 + gdt_blocks } else { 0 } as u32;
            let used = sb_gdt + 2 + inode_table_blocks as u32;
            u64::from(blocks_in_group as u32 - used)
        };
        // Fill first group's free space exactly.
        for _ in 0..first_group_free {
            let (blk, _) = alloc.alloc_extent(1).unwrap();
            // First group's blocks start at first_data_block (1 for 1k) and span blocks_per_group
            let first = u64::from(geom.first_data_block);
            let bpg = u64::from(geom.blocks_per_group);
            assert!(blk.0 >= first && blk.0 < first + bpg);
        }
        // Next allocation must go to group 1.
        let (next_blk, _) = alloc.alloc_extent(1).unwrap();
        let first = u64::from(geom.first_data_block);
        let bpg = u64::from(geom.blocks_per_group);
        let g1_start = first + bpg;
        assert!(
            next_blk.0 >= g1_start,
            "allocation should continue into next group, got {} expected >= {g1_start}",
            next_blk.0
        );
        // Last partial group's tail bits must stay marked.
        let last = geom.groups - 1;
        let last_start =
            u64::from(geom.first_data_block) + u64::from(last) * u64::from(geom.blocks_per_group);
        let last_capacity = geom.blocks.saturating_sub(last_start);
        let total_bits = u64::from(geom.block_size) * 8;
        assert!(last_capacity < total_bits);
        let bitmap = &alloc.block_bitmaps()[last as usize];
        for bit in last_capacity..total_bits {
            let idx = (bit / 8) as usize;
            let off = (bit % 8) as u8;
            assert_ne!(
                bitmap[idx] & (1 << off),
                0,
                "tail bit {bit} should stay marked"
            );
        }
    }

    #[test]
    fn hint_preserves_first_fit() {
        // The hint may only skip regions known fully allocated. Verify
        // that a hinted allocator grants the same blocks as a fresh
        // unhinted scan over a deterministic pseudo-random sequence.
        let params = smoke_params();
        let geom = Geometry::compute(&params).unwrap();
        let mut alloc = Alloc::new(&geom).unwrap();

        // Simple deterministic LCG: x = x * 1664525 + 1013904223
        let mut state: u64 = 0x1234_5678;
        let mut needs: Vec<u32> = Vec::new();
        for _ in 0..200 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let need = (state % 8 + 1) as u32; // 1..8 blocks
            needs.push(need);
        }

        for &need in &needs {
            // Compute expected first-fit by scanning from 0 without hint.
            let expected = {
                let mut found: Option<(u32, u32)> = None; // (group, start_bit)
                for g in 0..geom.groups {
                    let cap = u32::try_from(layout::blocks_in_group(&geom, g).unwrap()).unwrap();
                    let bm = &alloc.block_bitmaps[g as usize];
                    let mut run = 0u32;
                    for bit in 0..cap {
                        if Alloc::is_set(bm, bit) {
                            run = 0;
                        } else {
                            run += 1;
                            if run == need {
                                let start = bit - (need - 1);
                                found = Some((g, start));
                                break;
                            }
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
                found.map(|(g, start)| {
                    let blk = u64::from(geom.first_data_block)
                        + u64::from(g) * u64::from(geom.blocks_per_group)
                        + u64::from(start);
                    Block(blk)
                })
            };

            let result = alloc.alloc_extent(u64::from(need));
            match expected {
                Some(exp_blk) => {
                    let (got_blk, got_len) = result.expect("hinted alloc should succeed");
                    assert_eq!(
                        got_blk, exp_blk,
                        "hinted block must match unhinted for need {need}"
                    );
                    assert_eq!(got_len, need);
                }
                None => {
                    assert!(
                        result.is_err(),
                        "both hinted and unhinted should fail for need {need}"
                    );
                }
            }
        }
    }
}

//! The allocation bitmaps: block and inode bitmaps with first-fit cursors.

use crate::write::layout::{self, Geometry};
use crate::{Block, Ext4Error, Inode};

/// Per-group block and inode bitmaps, first-fit cursors.
#[allow(dead_code)]
pub(crate) struct Alloc {
    geometry: Geometry,
    block_bitmaps: Vec<Vec<u8>>,
    inode_bitmaps: Vec<Vec<u8>>,
}

#[allow(dead_code)]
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

        let inode_table_blocks = u64::from(geometry.inodes_per_group)
            .checked_mul(u64::from(geometry.inode_size))
            .ok_or(Ext4Error::BadGeometry)?
            .div_ceil(u64::from(geometry.block_size));

        for g in 0..geometry.groups {
            let g_idx = g as usize;

            // Capacity of this group's block bitmap: valid bits.
            let blocks_in_group = blocks_in_group(geometry, g)?;

            // Tail bits beyond capacity are marked used.
            let total_bits = u64::from(geometry.block_size)
                .checked_mul(8)
                .ok_or(Ext4Error::BadGeometry)?;
            for bit in blocks_in_group..total_bits {
                Self::set_bit(&mut block_bitmaps[g_idx], bit as u32);
            }

            // Inode tail beyond inodes_per_group.
            let inode_total_bits = u64::from(geometry.block_size)
                .checked_mul(8)
                .ok_or(Ext4Error::BadGeometry)?;
            for bit in u64::from(geometry.inodes_per_group)..inode_total_bits {
                Self::set_bit(&mut inode_bitmaps[g_idx], bit as u32);
            }

            // Per-group metadata placement.
            let has_sb = g == 0 || layout::is_backup_group(u64::from(g));
            let sb_gdt = if has_sb {
                1u32.checked_add(geometry.gdt_blocks)
                    .ok_or(Ext4Error::BadGeometry)?
            } else {
                0
            };

            // Superblock and GDT blocks.
            for b in 0..sb_gdt {
                Self::set_bit(&mut block_bitmaps[g_idx], b);
            }
            // Block bitmap block.
            Self::set_bit(&mut block_bitmaps[g_idx], sb_gdt);
            // Inode bitmap block.
            Self::set_bit(
                &mut block_bitmaps[g_idx],
                sb_gdt.checked_add(1).ok_or(Ext4Error::BadGeometry)?,
            );
            // Inode table blocks.
            let inode_table_blocks =
                u32::try_from(inode_table_blocks).map_err(|_| Ext4Error::BadGeometry)?;
            for t in 0..inode_table_blocks {
                Self::set_bit(
                    &mut block_bitmaps[g_idx],
                    sb_gdt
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

        Ok(Self {
            geometry: geometry.clone(),
            block_bitmaps,
            inode_bitmaps,
        })
    }

    fn set_bit(bitmap: &mut [u8], bit: u32) {
        let idx = (bit / 8) as usize;
        if idx < bitmap.len() {
            let off = (bit % 8) as u8;
            bitmap[idx] |= 1 << off;
        }
    }

    fn is_set(bitmap: &[u8], bit: u32) -> bool {
        let idx = (bit / 8) as usize;
        if idx >= bitmap.len() {
            return true;
        }
        let off = (bit % 8) as u8;
        (bitmap[idx] >> off) & 1 == 1
    }

    /// Marks `block` used.
    pub(crate) fn mark_block(&mut self, block: Block) {
        if block.0 < u64::from(self.geometry.first_data_block) {
            return;
        }
        let offset = match block
            .0
            .checked_sub(u64::from(self.geometry.first_data_block))
        {
            Some(v) => v,
            None => return,
        };
        let group = offset / u64::from(self.geometry.blocks_per_group);
        if group >= u64::from(self.geometry.groups) {
            return;
        }
        let bit = (offset % u64::from(self.geometry.blocks_per_group)) as u32;
        let g = group as usize;
        Self::set_bit(&mut self.block_bitmaps[g], bit);
    }

    /// Allocates `blocks` contiguous blocks, first-fit from group 0.
    pub(crate) fn alloc_extent(&mut self, blocks: u64) -> Result<(Block, u32), Ext4Error> {
        if blocks == 0 || blocks > u64::from(u32::MAX) {
            return Err(Ext4Error::NoSpace);
        }
        let need = blocks as u32;
        if need == 0 {
            return Err(Ext4Error::NoSpace);
        }

        // Search first-fit.
        for g in 0..self.geometry.groups {
            let blocks_in_group = blocks_in_group(&self.geometry, g)? as u32;

            let bitmap = &self.block_bitmaps[g as usize];
            let mut run_start: Option<u32> = None;
            let mut run_len: u32 = 0;
            for bit in 0..blocks_in_group {
                let used = Self::is_set(bitmap, bit);
                if !used {
                    if run_start.is_none() {
                        run_start = Some(bit);
                    }
                    run_len = run_len.checked_add(1).ok_or(Ext4Error::NoSpace)?;
                    if run_len == need {
                        let start_bit = match run_start {
                            Some(v) => v,
                            None => return Err(Ext4Error::NoSpace),
                        };
                        // Mark the run.
                        let g_mut = &mut self.block_bitmaps[g as usize];
                        let end_bit = start_bit.checked_add(need).ok_or(Ext4Error::NoSpace)?;
                        for b in start_bit..end_bit {
                            Self::set_bit(g_mut, b);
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
                } else {
                    run_start = None;
                    run_len = 0;
                }
            }
        }
        Err(Ext4Error::NoSpace)
    }

    /// Allocates one inode, first-fit from group 0.
    pub(crate) fn alloc_inode(&mut self) -> Result<Inode, Ext4Error> {
        for g in 0..self.geometry.groups {
            let bits = self.geometry.inodes_per_group;
            for bit in 0..bits {
                if !Self::is_set(&self.inode_bitmaps[g as usize], bit) {
                    Self::set_bit(&mut self.inode_bitmaps[g as usize], bit);
                    let ino = g
                        .checked_mul(self.geometry.inodes_per_group)
                        .and_then(|v| v.checked_add(bit))
                        .and_then(|v| v.checked_add(1))
                        .ok_or(Ext4Error::NoSpace)?;
                    return Ok(Inode(ino));
                }
            }
        }
        Err(Ext4Error::NoSpace)
    }

    /// Returns the free block count: sum over groups of
    /// `capacity - popcount`.
    ///
    /// A count that overflows fails with [`Ext4Error::BadGeometry`].
    pub(crate) fn free_blocks(&self) -> Result<u64, Ext4Error> {
        let mut total: u64 = 0;
        for g in 0..self.geometry.groups {
            let blocks_in_group = blocks_in_group(&self.geometry, g)? as u32;
            let used = popcount_bits(&self.block_bitmaps[g as usize], blocks_in_group);
            let free = u64::from(blocks_in_group)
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

    /// Returns a reference to the block bitmaps.
    pub(crate) fn block_bitmaps(&self) -> &Vec<Vec<u8>> {
        &self.block_bitmaps
    }

    /// Returns a reference to the inode bitmaps.
    pub(crate) fn inode_bitmaps(&self) -> &Vec<Vec<u8>> {
        &self.inode_bitmaps
    }
}

/// The number of usable blocks in group `g`; the last group may be
/// short.
///
/// Geometry whose last group starts past the block count fails with
/// [`Ext4Error::BadGeometry`].
pub(crate) fn blocks_in_group(geometry: &Geometry, g: u32) -> Result<u64, Ext4Error> {
    let is_last =
        u64::from(g).checked_add(1).ok_or(Ext4Error::BadGeometry)? == u64::from(geometry.groups);
    if !is_last {
        return Ok(u64::from(geometry.blocks_per_group));
    }
    let start = u64::from(geometry.first_data_block)
        .checked_add(
            u64::from(g)
                .checked_mul(u64::from(geometry.blocks_per_group))
                .ok_or(Ext4Error::BadGeometry)?,
        )
        .ok_or(Ext4Error::BadGeometry)?;
    geometry
        .blocks
        .checked_sub(start)
        .ok_or(Ext4Error::BadGeometry)
}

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
        let before_bm = alloc.block_bitmaps().clone();
        let before_im = alloc.inode_bitmaps().clone();
        let err = alloc.alloc_extent(free_blocks_before + 1).unwrap_err();
        assert!(matches!(err, crate::Ext4Error::NoSpace));
        assert_eq!(alloc.free_blocks().unwrap(), free_blocks_before);
        assert_eq!(alloc.block_bitmaps(), &before_bm);
        assert_eq!(alloc.inode_bitmaps(), &before_im);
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
}

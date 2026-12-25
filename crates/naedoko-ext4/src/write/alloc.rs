//! The allocation bitmaps: block and inode bitmaps with first-fit cursors.

use crate::write::layout::{self, Geometry};
use crate::{Block, Ext4Error, Inode};

/// Per-group block and inode bitmaps, first-fit cursors.
pub struct Alloc {
    geometry: Geometry,
    block_bitmaps: Vec<Vec<u8>>,
    inode_bitmaps: Vec<Vec<u8>>,
}

impl Alloc {
    /// Creates the bitmaps for `geometry`, marking the metadata blocks
    /// and the reserved inodes used.
    pub fn new(geometry: &Geometry) -> Self {
        let block_size = geometry.block_size as usize;
        let groups = geometry.groups as usize;
        let mut block_bitmaps = vec![vec![0u8; block_size]; groups];
        let mut inode_bitmaps = vec![vec![0u8; block_size]; groups];

        let gdt_blocks = u64::from(geometry.gdt_blocks);
        let inode_table_blocks = (u64::from(geometry.inodes_per_group)
            * u64::from(geometry.inode_size)
            + u64::from(geometry.block_size)
            - 1)
            / u64::from(geometry.block_size);

        for g in 0..geometry.groups {
            let g_idx = g as usize;

            // Capacity of this group's block bitmap: valid bits.
            let blocks_in_group = if g + 1 == geometry.groups {
                let start = u64::from(geometry.first_data_block)
                    + u64::from(g) * u64::from(geometry.blocks_per_group);
                geometry.blocks.saturating_sub(start)
            } else {
                u64::from(geometry.blocks_per_group)
            };

            // Tail bits beyond capacity are marked used.
            let total_bits = block_size as u64 * 8;
            for bit in blocks_in_group..total_bits {
                Self::set_bit(&mut block_bitmaps[g_idx], bit as u32);
            }

            // Inode tail beyond inodes_per_group.
            let inode_total_bits = block_size as u64 * 8;
            for bit in u64::from(geometry.inodes_per_group)..inode_total_bits {
                Self::set_bit(&mut inode_bitmaps[g_idx], bit as u32);
            }

            // Per-group metadata placement.
            let has_sb = g == 0 || layout::is_backup_group(u64::from(g));
            let sb_gdt = if has_sb { 1 + gdt_blocks } else { 0 } as u32;

            // Superblock and GDT blocks.
            for b in 0..sb_gdt {
                Self::set_bit(&mut block_bitmaps[g_idx], b);
            }
            // Block bitmap block.
            Self::set_bit(&mut block_bitmaps[g_idx], sb_gdt);
            // Inode bitmap block.
            Self::set_bit(&mut block_bitmaps[g_idx], sb_gdt + 1);
            // Inode table blocks.
            for t in 0..inode_table_blocks as u32 {
                Self::set_bit(&mut block_bitmaps[g_idx], sb_gdt + 2 + t);
            }

            // Reserved inodes 1 through 11 in group 0.
            if g == 0 {
                for bit in 0..11 {
                    Self::set_bit(&mut inode_bitmaps[g_idx], bit);
                }
            }
        }

        Self {
            geometry: Geometry {
                groups: geometry.groups,
                blocks_per_group: geometry.blocks_per_group,
                inodes_per_group: geometry.inodes_per_group,
                block_size: geometry.block_size,
                inode_size: geometry.inode_size,
                blocks: geometry.blocks,
                total_inodes: geometry.total_inodes,
                first_data_block: geometry.first_data_block,
                desc_size: geometry.desc_size,
                gdt_blocks: geometry.gdt_blocks,
            },
            block_bitmaps,
            inode_bitmaps,
        }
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
    pub fn mark_block(&mut self, block: Block) {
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
    pub fn alloc_extent(&mut self, blocks: u64) -> Result<(Block, u32), Ext4Error> {
        if blocks == 0 || blocks > u64::from(u32::MAX) {
            return Err(Ext4Error::NoSpace);
        }
        let need = blocks as u32;
        if need == 0 {
            return Err(Ext4Error::NoSpace);
        }

        // Search first-fit.
        for g in 0..self.geometry.groups {
            let blocks_in_group = if g + 1 == self.geometry.groups {
                let start = u64::from(self.geometry.first_data_block)
                    + u64::from(g) * u64::from(self.geometry.blocks_per_group);
                self.geometry.blocks.saturating_sub(start)
            } else {
                u64::from(self.geometry.blocks_per_group)
            } as u32;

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
                        for b in start_bit..start_bit + need {
                            Self::set_bit(g_mut, b);
                        }
                        let block_nr = u64::from(self.geometry.first_data_block)
                            + u64::from(g) * u64::from(self.geometry.blocks_per_group)
                            + u64::from(start_bit);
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
    pub fn alloc_inode(&mut self) -> Result<Inode, Ext4Error> {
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
    pub fn free_blocks(&self) -> u64 {
        let mut total: u64 = 0;
        for g in 0..self.geometry.groups {
            let blocks_in_group = if g + 1 == self.geometry.groups {
                let start = u64::from(self.geometry.first_data_block)
                    + u64::from(g) * u64::from(self.geometry.blocks_per_group);
                self.geometry.blocks.saturating_sub(start)
            } else {
                u64::from(self.geometry.blocks_per_group)
            } as u32;
            let used = Self::popcount(&self.block_bitmaps[g as usize], blocks_in_group);
            let free = u64::from(blocks_in_group) - u64::from(used);
            total += free;
        }
        total
    }

    /// Returns the free inode count.
    pub fn free_inodes(&self) -> u64 {
        let mut total: u64 = 0;
        for g in 0..self.geometry.groups {
            let used = Self::popcount(
                &self.inode_bitmaps[g as usize],
                self.geometry.inodes_per_group,
            );
            let free = u64::from(self.geometry.inodes_per_group) - u64::from(used);
            total += free;
        }
        total
    }

    fn popcount(bitmap: &[u8], bits: u32) -> u32 {
        if bits == 0 {
            return 0;
        }
        let full_bytes = (bits / 8) as usize;
        let rem = (bits % 8) as u8;
        let mut count: u32 = 0;
        for b in &bitmap[..full_bytes] {
            count += b.count_ones();
        }
        if rem > 0 && full_bytes < bitmap.len() {
            let mask = (1u8 << rem) - 1;
            count += (bitmap[full_bytes] & mask).count_ones();
        }
        count
    }

    /// Returns a reference to the block bitmaps.
    pub fn block_bitmaps(&self) -> &Vec<Vec<u8>> {
        &self.block_bitmaps
    }

    /// Returns a reference to the inode bitmaps.
    pub fn inode_bitmaps(&self) -> &Vec<Vec<u8>> {
        &self.inode_bitmaps
    }
}

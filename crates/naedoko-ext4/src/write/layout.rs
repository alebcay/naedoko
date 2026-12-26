//! The geometry: block groups, inodes and per-group metadata placement.

use crate::write::FormatParams;
use crate::{Block, Ext4Error};

/// The geometry the writer computes from the format parameters.
#[derive(Clone)]
pub(crate) struct Geometry {
    /// The block-group count.
    pub(crate) groups: u32,
    /// The blocks per group.
    pub(crate) blocks_per_group: u32,
    /// The inodes per group.
    pub(crate) inodes_per_group: u32,
    /// The block size in bytes.
    pub(crate) block_size: u32,
    /// The inode size in bytes.
    pub(crate) inode_size: u16,
    /// The total block count.
    pub(crate) blocks: u64,
    /// The total inode count.
    pub(crate) total_inodes: u32,
    /// The first data block.
    pub(crate) first_data_block: u32,
    /// The group-descriptor size.
    pub(crate) desc_size: u16,
    /// The GDT block count.
    pub(crate) gdt_blocks: u32,
}

impl Geometry {
    /// Computes the geometry from the parameters.
    pub(crate) fn compute(params: &FormatParams) -> Result<Geometry, Ext4Error> {
        params.validate()?;

        // Volume name length check: max 16 bytes.
        if params.volume_name.len() > 16 {
            return Err(Ext4Error::BadPath);
        }

        let block_size = params.block_size;
        let inode_size = params.inode_size;
        let blocks = params.blocks;

        // blocks_per_group = 8 * block_size.
        let blocks_per_group = block_size.checked_mul(8).ok_or(Ext4Error::BadGeometry)?;

        // groups = ceil(blocks / blocks_per_group).
        let groups_u64 = blocks.div_ceil(u64::from(blocks_per_group));
        if groups_u64 == 0 || groups_u64 > u64::from(u32::MAX) {
            return Err(Ext4Error::BadGeometry);
        }
        let groups = groups_u64 as u32;

        let first_data_block = if block_size == 1024 { 1 } else { 0 };

        // Total inodes.
        let total_inodes_u64 = if let Some(n) = params.inodes {
            if n == 0 {
                return Err(Ext4Error::BadGeometry);
            }
            u64::from(n)
        } else {
            // One inode per 16 KiB.
            let bytes = blocks
                .checked_mul(u64::from(block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            bytes / 16384
        };
        if total_inodes_u64 == 0 || total_inodes_u64 > u64::from(u32::MAX) {
            return Err(Ext4Error::BadGeometry);
        }
        let mut total_inodes = total_inodes_u64 as u32;

        // Inodes per group: even distribution, aligned to max(inodes_per_block, 8).
        let inodes_per_block = block_size / u32::from(inode_size);
        let align = inodes_per_block.max(8);
        let raw = total_inodes.div_ceil(groups);
        let inodes_per_group = raw.div_ceil(align) * align;
        if inodes_per_group == 0 {
            return Err(Ext4Error::BadGeometry);
        }
        // The inode bitmap is one block and holds one bit per inode:
        // `block_size * 8` is the kernel's own limit on
        // `s_inodes_per_group` (fs/ext4/super.c), and the writer's
        // one-block bitmaps enforce the same bound. Without it a
        // count past the capacity formats but panics at `finish`.
        if inodes_per_group > block_size.checked_mul(8).ok_or(Ext4Error::BadGeometry)? {
            return Err(Ext4Error::BadGeometry);
        }
        // Recompute total inodes to be multiple of groups.
        total_inodes = inodes_per_group
            .checked_mul(groups)
            .ok_or(Ext4Error::BadGeometry)?;

        // When 64bit is off, block counts must fit 32-bit fields.
        if !params.ext64bit && blocks > u64::from(u32::MAX) {
            return Err(Ext4Error::BadGeometry);
        }

        let desc_size = if params.ext64bit { 64 } else { 32 };
        let gdt_blocks =
            (u64::from(groups) * u64::from(desc_size)).div_ceil(u64::from(block_size)) as u32;

        let geometry = Geometry {
            groups,
            blocks_per_group,
            inodes_per_group,
            block_size,
            inode_size,
            blocks,
            total_inodes,
            first_data_block,
            desc_size,
            gdt_blocks,
        };

        // Every group must hold its own metadata: the superblock and
        // GDT blocks when it holds a backup, the two bitmaps and the
        // inode table.
        let inode_table_blocks =
            (u64::from(inodes_per_group) * u64::from(inode_size)).div_ceil(u64::from(block_size));
        for g in 0..groups {
            let has_sb = g == 0 || is_backup_group(u64::from(g));
            let meta = if has_sb {
                1u64.checked_add(u64::from(gdt_blocks))
                    .ok_or(Ext4Error::BadGeometry)?
            } else {
                0
            }
            .checked_add(2)
            .ok_or(Ext4Error::BadGeometry)?
            .checked_add(inode_table_blocks)
            .ok_or(Ext4Error::BadGeometry)?;
            if meta > blocks_in_group(&geometry, g)? {
                return Err(Ext4Error::BadGeometry);
            }
        }

        Ok(geometry)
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

/// The number of blocks the group's inode table spans.
pub(crate) fn inode_table_blocks(geometry: &Geometry) -> Result<u64, Ext4Error> {
    Ok(u64::from(geometry.inodes_per_group)
        .checked_mul(u64::from(geometry.inode_size))
        .ok_or(Ext4Error::BadGeometry)?
        .div_ceil(u64::from(geometry.block_size)))
}

/// The number of data blocks group `g` can hold: its capacity minus
/// the metadata the writer marks used at format time, the superblock
/// and GDT blocks of a backup group, the two bitmaps and the inode
/// table.
///
/// This is the largest run `alloc_extent` can grant in `g`: the
/// allocator never composes a run across a group boundary. Geometry
/// whose metadata does not leave a non-negative remainder fails with
/// [`Ext4Error::BadGeometry`], which `Geometry::compute` already
/// rejects.
pub(crate) fn usable_blocks(geometry: &Geometry, g: u32) -> Result<u64, Ext4Error> {
    let has_sb = g == 0 || is_backup_group(u64::from(g));
    let meta = if has_sb {
        1u64.checked_add(u64::from(geometry.gdt_blocks))
            .ok_or(Ext4Error::BadGeometry)?
    } else {
        0
    }
    .checked_add(2)
    .ok_or(Ext4Error::BadGeometry)?
    .checked_add(inode_table_blocks(geometry)?)
    .ok_or(Ext4Error::BadGeometry)?;
    blocks_in_group(geometry, g)?
        .checked_sub(meta)
        .ok_or(Ext4Error::BadGeometry)
}

/// The per-group metadata placement: the block numbers of the two
/// bitmaps and the inode table.
pub(crate) struct GroupLayout {
    /// The group's data block bitmap.
    pub(crate) block_bitmap: Block,
    /// The group's inode bitmap.
    pub(crate) inode_bitmap: Block,
    /// The first block of the group's inode table.
    pub(crate) inode_table: Block,
}

/// Returns the metadata placement of group `g`.
///
/// Within the group: the superblock and GDT blocks when it holds a
/// backup, then the block bitmap, the inode bitmap and the inode
/// table.
pub(crate) fn group_layout(geometry: &Geometry, g: u32) -> Result<GroupLayout, Ext4Error> {
    let first = u64::from(geometry.first_data_block)
        .checked_add(
            u64::from(g)
                .checked_mul(u64::from(geometry.blocks_per_group))
                .ok_or(Ext4Error::BadGeometry)?,
        )
        .ok_or(Ext4Error::BadGeometry)?;
    let has_sb = g == 0 || is_backup_group(u64::from(g));
    let meta = if has_sb {
        1u64.checked_add(u64::from(geometry.gdt_blocks))
            .ok_or(Ext4Error::BadGeometry)?
    } else {
        0
    };
    let block_bitmap = first.checked_add(meta).ok_or(Ext4Error::BadGeometry)?;
    let inode_bitmap = block_bitmap.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
    let inode_table = inode_bitmap.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
    Ok(GroupLayout {
        block_bitmap: Block(block_bitmap),
        inode_bitmap: Block(inode_bitmap),
        inode_table: Block(inode_table),
    })
}

/// Returns whether the block group `g` holds a superblock backup.
pub(crate) fn is_backup_group(g: u64) -> bool {
    if g == 0 {
        return false;
    }
    if g == 1 {
        return true;
    }
    for n in [3u64, 5, 7] {
        let mut x = n;
        while x <= g {
            if x == g {
                return true;
            }
            match x.checked_mul(n) {
                Some(next) => x = next,
                None => break,
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::is_backup_group;

    #[test]
    fn backup_group_zero_is_not_backup() {
        assert!(!is_backup_group(0));
    }

    #[test]
    fn backup_groups_match_sparse_super() {
        // Powers of 3, 5, 7: 1, 3, 5, 7, 9, 25, 27, 49, ...
        assert!(is_backup_group(1));
        assert!(!is_backup_group(2));
        assert!(is_backup_group(3));
        assert!(!is_backup_group(4));
        assert!(is_backup_group(5));
        assert!(!is_backup_group(6));
        assert!(is_backup_group(7));
        assert!(is_backup_group(9));
        assert!(is_backup_group(25));
        assert!(is_backup_group(27));
        assert!(is_backup_group(49));
        assert!(!is_backup_group(10));
    }
}

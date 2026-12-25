//! The geometry: block groups, inodes and per-group metadata placement.

use crate::Ext4Error;
use crate::write::FormatParams;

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

        // Validate that every group's metadata fits within that group's actual block count.
        let inode_table_blocks =
            (u64::from(inodes_per_group) * u64::from(inode_size)).div_ceil(u64::from(block_size));
        for g in 0..groups {
            let group_start =
                u64::from(first_data_block) + u64::from(g) * u64::from(blocks_per_group);
            // Blocks in this group: full groups have blocks_per_group, last may be partial.
            let blocks_in_group = if g + 1 == groups {
                // Last group: remaining blocks from group_start to end.
                if group_start > blocks {
                    return Err(Ext4Error::BadGeometry);
                }
                blocks - group_start
            } else {
                if group_start >= blocks {
                    return Err(Ext4Error::BadGeometry);
                }
                u64::from(blocks_per_group)
            };
            let has_sb = g == 0 || is_backup_group(u64::from(g));
            let gdt_for_group = if has_sb { u64::from(gdt_blocks) } else { 0 };
            let meta_in_group = if has_sb { 1 + gdt_for_group } else { 0 } + 2 + inode_table_blocks;
            if meta_in_group > blocks_in_group {
                return Err(Ext4Error::BadGeometry);
            }
        }

        Ok(Geometry {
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
        })
    }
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
        assert!(!is_backup_group(2));
        assert!(is_backup_group(9));
        assert!(is_backup_group(25));
        assert!(is_backup_group(27));
        assert!(is_backup_group(49));
        assert!(!is_backup_group(10));
    }
}

//! The on-disk scalar types: `Block`, `Inode` and `Group`.

/// A block number, 0-based: block 0 is the first block of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Block(
    /// The block index, counted from the start of the device.
    pub u64,
);

/// An inode number, 1-based, in ext4 numbering.
///
/// Inode 0 is not a number the format uses; the numbering starts at
/// inode 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Inode(
    /// The inode number, 1-based.
    pub u32,
);

/// A block-group number, 0-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group(
    /// The group index, 0-based.
    pub u32,
);

impl Block {
    /// Returns the block `rhs` blocks after this one.
    pub fn checked_add(self, rhs: u64) -> Option<Block> {
        self.0.checked_add(rhs).map(Block)
    }

    /// Returns the byte offset of this block's first byte, given the
    /// filesystem's block size.
    pub fn byte_offset(self, block_size: u64) -> Option<u64> {
        self.0.checked_mul(block_size)
    }
}

impl Inode {
    /// Returns the inode `rhs` numbers after this one.
    pub fn checked_add(self, rhs: u32) -> Option<Inode> {
        self.0.checked_add(rhs).map(Inode)
    }

    /// Returns the byte offset of this inode in an inode table that
    /// starts at byte offset `table_start`, where each inode occupies
    /// `inode_size` bytes.
    ///
    /// Inode numbers are 1-based, so inode 1 sits at `table_start`.
    /// Returns `None` for inode 0, whose number the format does not
    /// use, and when the offset overflows.
    pub fn offset_in(self, table_start: u64, inode_size: u64) -> Option<u64> {
        let index = u64::from(self.0.checked_sub(1)?);
        let within = index.checked_mul(inode_size)?;
        table_start.checked_add(within)
    }
}

impl Group {
    /// Returns the group `rhs` groups after this one.
    pub fn checked_add(self, rhs: u32) -> Option<Group> {
        self.0.checked_add(rhs).map(Group)
    }

    /// Returns the byte offset of this group's descriptor in a
    /// descriptor table that starts at byte offset `table_start`,
    /// where each descriptor occupies `desc_size` bytes.
    pub fn offset_in(self, table_start: u64, desc_size: u64) -> Option<u64> {
        let within = u64::from(self.0).checked_mul(desc_size)?;
        table_start.checked_add(within)
    }
}

//! The ext4 reader.
//!
//! The reader walks an ext4 filesystem on a
//! [`BlockDevice`](naedoko_block::BlockDevice) and rejects every
//! malformed structure it meets with [`Ext4Error`]: it never panics
//! and never guesses. The format reference is the kernel ext4
//! documentation at <https://docs.kernel.org/filesystems/ext4/>.

mod error;
mod ty;

pub use error::Ext4Error;
pub use ty::{Block, Group, Inode};

use naedoko_block::BlockDevice;

/// The byte offset of the superblock: the first 1024 bytes of the
/// device are reserved for boot sectors and partition tables, and the
/// superblock starts right after them.
const SUPERBLOCK_OFFSET: u64 = 1024;

/// The offset of `s_magic` within the superblock.
const S_MAGIC_OFFSET: u64 = 0x38;

/// The ext4 magic number, `s_magic`.
const EXT4_MAGIC: u16 = 0xEF53;

// The offsets below follow the kernel superblock documentation,
// https://docs.kernel.org/filesystems/ext4/super.html. The accessors
// reading them are task 3's to replace with a parsed Superblock; they
// read the fields the smoke fixture's geometry test asserts.

/// The offset of `s_inodes_count` within the superblock.
const S_INODES_COUNT_OFFSET: u64 = 0x0;
/// The offset of `s_blocks_count_lo` within the superblock.
const S_BLOCKS_COUNT_LO_OFFSET: u64 = 0x4;
/// The offset of `s_log_block_size` within the superblock.
const S_LOG_BLOCK_SIZE_OFFSET: u64 = 0x18;
/// The offset of `s_inode_size` within the superblock.
const S_INODE_SIZE_OFFSET: u64 = 0x58;
/// The offset of `s_feature_compat` within the superblock.
const S_FEATURE_COMPAT_OFFSET: u64 = 0x5C;
/// The offset of `s_feature_incompat` within the superblock.
const S_FEATURE_INCOMPAT_OFFSET: u64 = 0x60;
/// The offset of `s_feature_ro_compat` within the superblock.
const S_FEATURE_RO_COMPAT_OFFSET: u64 = 0x64;
/// The offset of `s_blocks_count_hi` within the superblock.
const S_BLOCKS_COUNT_HI_OFFSET: u64 = 0x150;

/// An ext4 filesystem open on a block device.
///
/// The filesystem borrows the device it reads, and every structure it
/// parses comes from that device.
pub struct FileSystem<'a> {
    device: &'a dyn BlockDevice,
}

impl<'a> FileSystem<'a> {
    /// Opens the ext4 filesystem on `device`.
    ///
    /// Reads `s_magic` from the superblock and checks it against the
    /// ext4 magic number 0xEF53. Fails with [`Ext4Error::NotExt4`]
    /// when the device is too short to hold a superblock or the magic
    /// does not match, [`Ext4Error::Truncated`] when the device ends
    /// inside the superblock before the magic, and
    /// [`Ext4Error::Io`] when the read fails.
    pub fn open(device: &'a dyn BlockDevice) -> Result<FileSystem<'a>, Ext4Error> {
        let fs = FileSystem { device };
        fs.check_magic()?;
        Ok(fs)
    }

    /// Reads `s_magic` and checks it against the ext4 magic number.
    fn check_magic(&self) -> Result<(), Ext4Error> {
        let offset = SUPERBLOCK_OFFSET + S_MAGIC_OFFSET;
        let mut raw = [0u8; 2];

        if self.device.size() < SUPERBLOCK_OFFSET {
            return Err(Ext4Error::NotExt4);
        }
        if self.device.size() < offset + raw.len() as u64 {
            return Err(Ext4Error::Truncated);
        }

        self.device.read_at(offset, &mut raw)?;
        if u16::from_le_bytes(raw) != EXT4_MAGIC {
            return Err(Ext4Error::NotExt4);
        }
        Ok(())
    }

    /// Reads a little-endian `u32` from the superblock at `offset`.
    ///
    /// Fails with [`Ext4Error::Truncated`] when the device ends
    /// inside the field.
    fn superblock_u32(&self, offset: u64) -> Result<u32, Ext4Error> {
        let start = SUPERBLOCK_OFFSET + offset;
        if self.device.size() < start + 4 {
            return Err(Ext4Error::Truncated);
        }
        let mut raw = [0u8; 4];
        self.device.read_at(start, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }

    /// Reads a little-endian `u16` from the superblock at `offset`.
    ///
    /// Fails with [`Ext4Error::Truncated`] when the device ends
    /// inside the field.
    fn superblock_u16(&self, offset: u64) -> Result<u16, Ext4Error> {
        let start = SUPERBLOCK_OFFSET + offset;
        if self.device.size() < start + 2 {
            return Err(Ext4Error::Truncated);
        }
        let mut raw = [0u8; 2];
        self.device.read_at(start, &mut raw)?;
        Ok(u16::from_le_bytes(raw))
    }

    /// Returns the block size in bytes: `2 ^ (10 + s_log_block_size)`.
    ///
    /// A logarithm that pushes the block size past the `u64` range is
    /// impossible geometry.
    pub fn block_size(&self) -> Result<u64, Ext4Error> {
        let log = self.superblock_u32(S_LOG_BLOCK_SIZE_OFFSET)?;
        if log > 53 {
            return Err(Ext4Error::BadGeometry);
        }
        Ok(1024u64 << log)
    }

    /// Returns the inode size in bytes: `s_inode_size`.
    pub fn inode_size(&self) -> Result<u16, Ext4Error> {
        self.superblock_u16(S_INODE_SIZE_OFFSET)
    }

    /// Returns the compatible feature set: `s_feature_compat`.
    pub fn feature_compat(&self) -> Result<u32, Ext4Error> {
        self.superblock_u32(S_FEATURE_COMPAT_OFFSET)
    }

    /// Returns the incompatible feature set: `s_feature_incompat`.
    pub fn feature_incompat(&self) -> Result<u32, Ext4Error> {
        self.superblock_u32(S_FEATURE_INCOMPAT_OFFSET)
    }

    /// Returns the read-only compatible feature set:
    /// `s_feature_ro_compat`.
    pub fn feature_ro_compat(&self) -> Result<u32, Ext4Error> {
        self.superblock_u32(S_FEATURE_RO_COMPAT_OFFSET)
    }

    /// Returns the total block count: `s_blocks_count_lo` plus
    /// `s_blocks_count_hi` shifted up 32 bits.
    pub fn blocks_count(&self) -> Result<u64, Ext4Error> {
        let lo = u64::from(self.superblock_u32(S_BLOCKS_COUNT_LO_OFFSET)?);
        let hi = u64::from(self.superblock_u32(S_BLOCKS_COUNT_HI_OFFSET)?);
        Ok(lo | (hi << 32))
    }

    /// Returns the total inode count: `s_inodes_count`.
    pub fn inodes_count(&self) -> Result<u64, Ext4Error> {
        Ok(u64::from(self.superblock_u32(S_INODES_COUNT_OFFSET)?))
    }
}

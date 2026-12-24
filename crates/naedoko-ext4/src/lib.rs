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
}

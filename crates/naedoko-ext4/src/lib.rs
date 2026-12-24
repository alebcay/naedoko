//! The ext4 reader.
//!
//! The reader walks an ext4 filesystem on a
//! [`BlockDevice`](naedoko_block::BlockDevice) and rejects every
//! malformed structure it meets with [`Ext4Error`]: it never panics
//! and never guesses. The format reference is the kernel ext4
//! documentation at <https://docs.kernel.org/filesystems/ext4/>.
//!
//! The kernel ignores unknown compat and ro_compat bits at mount; this
//! reader rejects any bit outside the `SUPPORTED` sets of
//! [`FeaturesCompat`], [`FeaturesIncompat`] and [`FeaturesRoCompat`],
//! and those three consts form the single change point.

mod error;
mod superblock;
mod ty;

pub use error::Ext4Error;
pub use superblock::{Features, FeaturesCompat, FeaturesIncompat, FeaturesRoCompat, Superblock};
pub use ty::{Block, Group, Inode};

use naedoko_block::BlockDevice;
use superblock::EXT4_MAGIC;

/// The byte offset of the superblock: the first 1024 bytes of the
/// device are reserved for boot sectors and partition tables, and the
/// superblock starts right after them.
const SUPERBLOCK_OFFSET: u64 = 1024;

/// The superblock's size in bytes
/// (<https://docs.kernel.org/filesystems/ext4/super.html>: "Total size
/// of the superblock is 1024 bytes").
const SUPERBLOCK_SIZE: u64 = 1024;

/// The offset of `s_magic` within the superblock.
const S_MAGIC_OFFSET: u64 = 0x38;

/// The size of `s_magic`: a little-endian 16-bit field.
const MAGIC_SIZE: usize = 2;

/// An ext4 filesystem open on a block device.
///
/// The filesystem borrows the device it reads, and every structure it
/// parses comes from that device.
pub struct FileSystem<'a> {
    // The device stays borrowed here for the structure readers that
    // follow the superblock: group descriptors, inodes, extents and
    // directories all read through it. No reader exists yet, so the
    // field is dead code; the expectation below fails the build once a
    // reader uses it, until the attribute is dropped.
    #[expect(dead_code)]
    device: &'a dyn BlockDevice,
    superblock: Superblock,
}

impl<'a> FileSystem<'a> {
    /// Opens the ext4 filesystem on `device`.
    ///
    /// The superblock starts at byte 1024 and spans 1024 bytes, and
    /// `s_magic` sits at superblock offset 0x38. A device of 1024
    /// bytes or less holds no superblock bytes and fails with
    /// [`Ext4Error::NotExt4`]; so does a device whose readable magic
    /// is not 0xEF53. A device that ends inside the superblock fails
    /// with [`Ext4Error::Truncated`]: after a valid magic, when the
    /// superblock's bytes do not fit, and before the magic whenever
    /// the device ends before it. A superblock that names an
    /// unsupported feature fails with [`Ext4Error::BadFeatureSet`],
    /// impossible geometry fails with [`Ext4Error::BadGeometry`], and
    /// a device read failure fails with [`Ext4Error::Io`].
    pub fn open(device: &'a dyn BlockDevice) -> Result<FileSystem<'a>, Ext4Error> {
        let size = device.size();
        if size <= SUPERBLOCK_OFFSET {
            return Err(Ext4Error::NotExt4);
        }
        // The magic decides whenever the device reaches it.
        if size >= SUPERBLOCK_OFFSET + S_MAGIC_OFFSET + MAGIC_SIZE as u64 {
            let mut raw = [0u8; MAGIC_SIZE];
            device.read_at(SUPERBLOCK_OFFSET + S_MAGIC_OFFSET, &mut raw)?;
            if u16::from_le_bytes(raw) != EXT4_MAGIC {
                return Err(Ext4Error::NotExt4);
            }
        }
        // The device ends inside the superblock: after a valid magic
        // the filesystem is cut short, and before the magic the
        // superblock is cut before it can be told apart from ext4.
        if size < SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE {
            return Err(Ext4Error::Truncated);
        }
        let mut bytes = [0u8; SUPERBLOCK_SIZE as usize];
        device.read_at(SUPERBLOCK_OFFSET, &mut bytes)?;
        let superblock = Superblock::parse(&bytes)?;
        Ok(FileSystem { device, superblock })
    }

    /// Returns the parsed superblock.
    pub fn superblock(&self) -> &Superblock {
        &self.superblock
    }
}

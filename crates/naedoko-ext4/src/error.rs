//! The error taxonomy of the ext4 reader: [`Ext4Error`].

use thiserror::Error;

/// An error from reading an ext4 filesystem.
///
/// Every malformed structure the reader meets fails with the variant
/// that names it; the reader never panics and never guesses.
#[derive(Debug, Error)]
pub enum Ext4Error {
    /// The device holds no ext4 filesystem: it holds no superblock
    /// bytes at all (its size is 1024 bytes or less), or the magic
    /// number at superblock offset 0x38 is not 0xEF53.
    #[error("the device holds no ext4 filesystem")]
    NotExt4,
    /// The superblock names a feature the reader does not support: a
    /// bit outside the supported set in any of the three feature
    /// masks, or a metadata checksum algorithm other than crc32c.
    #[error("the superblock names an unsupported feature")]
    BadFeatureSet,
    /// The superblock describes geometry no filesystem can have: a
    /// count of zero, a size or a shift out of range, an arithmetic
    /// overflow, or a table that reaches past the end of the device.
    #[error("the superblock describes impossible geometry")]
    BadGeometry,
    /// The image ends inside a structure the on-disk metadata claims:
    /// a superblock, a group descriptor, an inode, an extent node or
    /// a directory block is cut short.
    #[error("the image ends inside a structure the metadata claims")]
    Truncated,
    /// A metadata checksum does not match the bytes it covers.
    #[error("a metadata checksum does not match")]
    ChecksumMismatch,
    /// An inode is malformed: a size or flag combination the format
    /// does not allow.
    #[error("the inode is malformed")]
    BadInode,
    /// An extent tree is malformed: a depth beyond the format's five
    /// levels, an extent of zero length, or an index that loops.
    #[error("the extent tree is malformed")]
    BadExtent,
    /// A directory is malformed: a record shorter than the 8-byte
    /// entry minimum, a record reaching past the end of its block, a
    /// record whose name does not fit inside it, an entry that names
    /// an inode the filesystem does not have, a checksum tail whose
    /// marker does not match, a directory whose size ends inside its
    /// last block, a hashed-tree index whose root or node is
    /// malformed or names a block twice, an inode whose mode names no
    /// directory, or a filesystem without the `filetype` feature,
    /// whose entry format the reader does not parse.
    #[error("the directory is malformed")]
    BadDirectory,
    /// An extended attribute area is malformed.
    #[error("the extended attribute area is malformed")]
    BadXattr,
    /// The directory holds no entry with the name the caller asked
    /// for: the directory parsed and its checksums verified, but no
    /// record carries that name.
    #[error("the directory holds no entry with that name")]
    NotFound,
    /// The filesystem has no space left: no block, inode, bucket
    /// or extent level left.
    #[error("the filesystem has no space left")]
    NoSpace,
    /// The path is malformed: it is not absolute, is empty or `.` or
    /// `..`, holds an empty component, a NUL or a slash inside a name,
    /// a name over 255 bytes, or names a path that already exists.
    #[error("the path is malformed")]
    BadPath,
    /// The link target is a directory.
    #[error("the link target is a directory")]
    IsADirectory,
    /// The inode has too many hard links: its link count is above
    /// 65535.
    #[error("the inode has too many hard links")]
    TooManyLinks,
    /// The reader cannot allocate the memory a read must materialize.
    /// The reader returns whole structures in memory, and a size the
    /// inode names but the host cannot hold fails here instead of
    /// aborting the process, so a hostile `i_size` fails with a named
    /// error however large the claim.
    #[error("the reader cannot allocate the memory a read must materialize")]
    MaterializeFailed,
    /// The tree walk spent its entry budget. [`FileSystem::extract_tree`]
    /// charges one unit per entry it emits and grants four entries per
    /// inode the image can hold, with a floor and a ceiling, so an
    /// image whose dirents demand more work than its size can pay for
    /// fails with this variant instead of grinding without bound.
    #[error("the tree walk exceeded its entry budget")]
    BudgetExceeded,
    /// The device read failed.
    #[error("the device read failed: {0}")]
    Io(#[from] std::io::Error),
}

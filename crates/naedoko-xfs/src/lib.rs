//! The naedoko-xfs crate: the deterministic bare-filesystem XFS v5
//! writer.
//!
//! The on-disk types come from the first-party Go writer
//! (`internal/disk/xfs_format.go`, `xfs_ag.go`, `xfs_inode.go`) and
//! the kernel XFS headers. The entry point is [`write_image`].
#![allow(dead_code)]
// demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant
#![allow(unused_imports)] // demoted re-exports retained for internal use; unused after demotion but kept for documentation

pub mod ag;
pub mod dir;
pub mod format;
pub mod inode;
pub mod plan;
pub mod spec;
pub mod verify;
pub mod write;

/// Shared helpers for the crate's unit-test modules.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod test_support;

pub use format::{
    Agf, Agfl, Agi, BLOCK_SIZE, BLOCK_SIZE_BITS, BtreeHeader, DIR_ADDR_SHIFT, Dinode, INODE_SIZE,
    INODES_PER_BLOCK, INODES_PER_CHUNK, LOG_BLOCKS, Superblock, crc32c,
};
pub use write::write_image;

use thiserror::Error;

/// Errors that the XFS writer and verifier produce.
///
/// Every variant maps to a distinct failure mode the Go code reports
/// or to a format check the XFS on-disk specification requires.
#[derive(Debug, Error)]
pub enum XfsError {
    /// The magic number at a known on-disk location is wrong.
    #[error("bad magic for {what}: found {found:#010x}")]
    BadMagic {
        /// The value read from disk.
        found: u32,
        /// The structure that was being checked.
        what: &'static str,
    },

    /// A metadata block failed CRC-32C verification.
    ///
    /// Every metadata block class carries a CRC over the block with
    /// the CRC field zeroed; a mismatch means the block is corrupt.
    #[error("crc mismatch for {what}")]
    Crc {
        /// The structure whose CRC failed.
        what: &'static str,
    },

    /// The image is truncated.
    #[error("truncated: need {needed} bytes, have {have}")]
    Truncated {
        /// Required bytes.
        needed: u64,
        /// Available bytes.
        have: u64,
    },

    /// The superblock or AG header describes geometry no filesystem can have.
    #[error("invalid geometry: {detail}")]
    InvalidGeometry {
        /// Human-readable detail.
        detail: String,
    },

    /// An inode is malformed: its decode fails a kernel inode
    /// verification rule (`xfs_dinode_verify`,
    /// `xfs_attr_shortform_verify`, `xfs_readlink`).
    #[error("bad inode {ino}: {detail}")]
    BadInode {
        /// The inode number read from the slot.
        ino: u64,
        /// Human-readable detail.
        detail: String,
    },

    /// A directory is malformed.
    #[error("bad directory {path:?}")]
    BadDir {
        /// The directory path.
        path: String,
    },

    /// A name is too long for the on-disk format.
    #[error("name too long {name:?}")]
    NameTooLong {
        /// The offending name.
        name: String,
    },

    /// A name or symlink target is not valid UTF-8, or a name fails
    /// the kernel name checks.
    ///
    /// XFS stores names as raw bytes. This crate hands names to the
    /// caller as `String`, so a name outside UTF-8 fails with this
    /// error instead of being mangled. This is a recorded divergence
    /// from the Go reader, whose strings carry the raw bytes.
    #[error("bad name: {detail}")]
    BadName {
        /// Human-readable detail: the context, the lossy rendering of
        /// the bytes, and the offset and value of the first bad byte.
        detail: String,
    },

    /// The image uses a feature this implementation does not support.
    #[error("unsupported feature: {detail}")]
    UnsupportedFeature {
        /// Human-readable detail.
        detail: String,
    },

    /// The image, the device, or a fixed on-disk area has no room
    /// for what must be stored in it: allocator exhaustion and every
    /// does-not-fit condition of the writer.
    #[error("no space left on device: {detail}")]
    NoSpace {
        /// Human-readable detail, phrased like the Go writer's
        /// does-not-fit errors ("xfs image too small for the tree").
        detail: String,
    },

    /// A regular file exceeds what one bmbt extent can describe.
    ///
    /// The bmbt record stores `blockcount` in 21 bits
    /// (`XFS_MAX_BMBT_EXTLEN`), and the writer emits one extent per
    /// file. A file of `2^21` blocks or more cannot be represented, so
    /// the planner rejects it instead of silently wrapping the stored
    /// count. EROFS reports the same condition with a variant of this
    /// shape.
    #[error(
        "file too large for {path:?}: {size} bytes exceeds the {max}-byte maximum for one bmbt extent ({} blocks of {} bytes)",
        crate::format::MAX_BMBT_EXTLEN,
        crate::format::BLOCK_SIZE
    )]
    FileTooLarge {
        /// The path of the file.
        path: String,
        /// The file size in bytes.
        size: u64,
        /// The largest representable file size in bytes.
        max: u64,
    },

    /// The tree walk spent one of its budgets: entries, path bytes
    /// or device reads.
    #[error("budget of {budget} exceeded at {path:?}")]
    BudgetExceeded {
        /// The budget limit that was exceeded.
        budget: u64,
        /// The path where the budget was exceeded.
        path: String,
    },

    /// The directory nesting depth cap is exceeded.
    #[error("directory nesting deeper than the cap")]
    DepthCapExceeded,

    /// An I/O error from the underlying device.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

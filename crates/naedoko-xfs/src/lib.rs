//! The naedoko-xfs crate: the deterministic bare-filesystem XFS v5
//! writer.
//!
//! The on-disk types come from the first-party Go writer
//! (`internal/disk/xfs_format.go`, `xfs_ag.go`, `xfs_inode.go`) and
//! the kernel XFS headers. The entry point is [`write_image`].

pub mod ag;
pub mod dir;
pub mod format;
pub mod inode;
pub mod plan;
pub mod spec;
pub mod verify;
pub mod write;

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
        "file too large for {path:?}: {size} bytes exceeds the {max}-byte maximum for one bmbt extent ((2^21 - 1) blocks of 4096 bytes)"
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

// ---------------------------------------------------------------------------
// Newtypes with checked arithmetic
// ---------------------------------------------------------------------------

/// Allocation group number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgNo(pub u32);

impl AgNo {
    /// Creates a new AG number.
    #[must_use]
    pub const fn new(v: u32) -> Self {
        Self(v)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// Checked addition of a raw offset.
    #[must_use]
    pub fn checked_add_raw(self, rhs: u32) -> Option<Self> {
        self.0.checked_add(rhs).map(Self)
    }

    /// Checked subtraction.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Self)
    }
}

/// Block number within an allocation group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgBlock(pub u32);

impl AgBlock {
    /// Creates a new AG block number.
    #[must_use]
    pub const fn new(v: u32) -> Self {
        Self(v)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// Checked addition of a raw offset.
    #[must_use]
    pub fn checked_add_raw(self, rhs: u32) -> Option<Self> {
        self.0.checked_add(rhs).map(Self)
    }

    /// Checked subtraction.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Self)
    }

    /// Checked multiplication.
    #[must_use]
    pub fn checked_mul(self, rhs: u32) -> Option<Self> {
        self.0.checked_mul(rhs).map(Self)
    }
}

/// Filesystem inode number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ino(pub u64);

impl Ino {
    /// Creates a new inode number.
    #[must_use]
    pub const fn new(v: u64) -> Self {
        Self(v)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// Checked addition of a raw offset.
    #[must_use]
    pub fn checked_add_raw(self, rhs: u64) -> Option<Self> {
        self.0.checked_add(rhs).map(Self)
    }

    /// Checked subtraction.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Self)
    }
}

/// Filesystem block number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fsb(pub u64);

impl Fsb {
    /// Creates a new filesystem block number.
    #[must_use]
    pub const fn new(v: u64) -> Self {
        Self(v)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    /// Checked addition of a raw offset.
    #[must_use]
    pub fn checked_add_raw(self, rhs: u64) -> Option<Self> {
        self.0.checked_add(rhs).map(Self)
    }

    /// Checked subtraction.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Self)
    }

    /// Composes a filesystem block from an AG number, an AG block
    /// and the AG block log.
    ///
    /// The XFS format defines `fsb = (agno << agblklog) | agbno`
    /// (`internal/disk/xfs_format.go:65-68`; kernel
    /// `fs/xfs/libxfs/xfs_format.h` `XFS_FSB_TO_AGNO` and
    /// `XFS_FSB_TO_AGBNO`).
    ///
    /// The superblock validation is the first gate; the type is the second.
    #[must_use]
    pub fn from_ag(agno: AgNo, agbno: AgBlock, agblklog: u8) -> Option<Self> {
        if agblklog >= 32 {
            return None;
        }
        let shift = agblklog as u64;
        let agno64 = u64::from(agno.0);
        let agbno64 = u64::from(agbno.0);
        // Check that agbno fits in agblklog bits.
        if shift < 32 && agbno64 >= (1u64 << shift) {
            return None;
        }
        let shifted = agno64.checked_shl(shift as u32)?;
        Some(Self(shifted | agbno64))
    }

    /// Decomposes a filesystem block into its AG number and AG block.
    ///
    /// Inverse of [`Self::from_ag`].
    ///
    /// The superblock validation is the first gate; the type is the second.
    #[must_use]
    pub fn to_ag(self, agblklog: u8) -> Option<(AgNo, AgBlock)> {
        if agblklog >= 32 {
            return None;
        }
        let shift = agblklog as u64;
        let agno = (self.0 >> shift) as u32;
        let mask = if shift == 0 { 0 } else { (1u64 << shift) - 1 };
        let agbno = (self.0 & mask) as u32;
        Some((AgNo(agno), AgBlock(agbno)))
    }
}

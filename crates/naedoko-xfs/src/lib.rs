//! XFS v5 format foundation.
//!
//! This crate owns the on-disk types from the first-party Go writer
//! (`internal/disk/xfs_format.go`, `xfs_ag.go`, `xfs_inode.go`) and
//! the kernel XFS headers, the error taxonomy and the constants that
//! the later writer and verification reader share.

pub mod format;

pub use format::{
    Agf, Agfl, Agi, BLOCK_SIZE, BLOCK_SIZE_BITS, BtreeHeader, DIR_ADDR_SHIFT, INODE_SIZE,
    INODES_PER_BLOCK, INODES_PER_CHUNK, LOG_BLOCKS, Superblock, crc32c,
};

use thiserror::Error;

// Reference workspace dependencies so `cargo clippy` does not warn about
// unused `naedoko-block` and `uuid`; the writer will use them in later tasks.
const _: () = {
    let _ = core::mem::size_of::<naedoko_block::InMemory>();
    let _ = uuid::Uuid::nil();
};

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

    /// An inode is malformed.
    #[error("bad inode {ino}")]
    BadInode {
        /// The inode number.
        ino: u64,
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

    /// The image uses a feature this implementation does not support.
    #[error("unsupported feature: {detail}")]
    UnsupportedFeature {
        /// Human-readable detail.
        detail: String,
    },

    /// The filesystem has no space left.
    #[error("no space left on device")]
    NoSpace,

    /// The tree walk spent its entry budget.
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
    #[must_use]
    pub fn from_ag(agno: AgNo, agbno: AgBlock, agblklog: u8) -> Option<Self> {
        if agblklog >= 64 {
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
    #[must_use]
    pub fn to_ag(self, agblklog: u8) -> Option<(AgNo, AgBlock)> {
        if agblklog >= 64 {
            return None;
        }
        let shift = agblklog as u64;
        let agno = (self.0 >> shift) as u32;
        let mask = if shift == 64 {
            u64::MAX
        } else if shift == 0 {
            0
        } else {
            (1u64 << shift) - 1
        };
        let agbno = (self.0 & mask) as u32;
        // Verify round-trip would be exact (agbno must fit in shift bits).
        // Already masked, so always valid when agblklog < 64.
        Some((AgNo(agno), AgBlock(agbno)))
    }

    /// Checked byte offset of this block (`block * BLOCK_SIZE`).
    #[must_use]
    pub fn checked_byte_offset(self) -> Option<u64> {
        self.0.checked_mul(BLOCK_SIZE as u64)
    }
}

//! EROFS/composefs format foundation.
//!
//! This crate owns the on-disk types from `fs/erofs/erofs_fs.h`,
//! the error taxonomy and the constants that the emitter and the
//! readers share. No `naedoko-block` dependency is needed:
//! images are metadata-only buffers.

pub mod emit;
pub mod format;

pub use format::{BlockNo, ChunkIndex, Nid};

use thiserror::Error;

/// Errors that the EROFS emitter, verifier and reader produce.
///
/// Every variant maps to a distinct failure mode the Go code already
/// reports, or to a format check the `erofs_fs.h` facts require.
#[derive(Debug, Error)]
pub enum ErofsError {
    /// The EROFS superblock magic is wrong.
    #[error("bad EROFS magic")]
    BadMagic,

    /// The image is truncated.
    #[error("truncated: need {needed} bytes, have {have}")]
    Truncated {
        /// Required bytes.
        needed: u64,
        /// Available bytes.
        have: u64,
    },

    /// The walk budget is exhausted.
    #[error("budget of {budget} exceeded at {path:?}")]
    BudgetExceeded {
        /// The budget limit that was exceeded.
        budget: i64,
        /// The path where the budget was exceeded.
        path: String,
    },

    /// The directory nesting depth cap is exceeded.
    #[error("directory nesting deeper than {depth} levels")]
    DepthCapExceeded {
        /// The depth that exceeded the cap.
        depth: u32,
    },

    /// A directory cycle was detected.
    #[error("directory cycle at {path:?}")]
    DirentCycle {
        /// The path where the cycle was detected.
        path: String,
    },

    /// The image uses an unsupported compression algorithm.
    #[error("unsupported compression algorithm {algo}")]
    UnsupportedCompression {
        /// The algorithm identifier from the on-disk map header.
        algo: u8,
    },

    /// Decompression of a cluster failed.
    #[error("decompress failed for nid {nid:?}")]
    DecompressFailed {
        /// The inode whose payload failed to decompress.
        nid: Nid,
    },

    /// A name is invalid.
    #[error("bad name {name:?}")]
    BadName {
        /// The invalid name.
        name: String,
    },

    /// An object hash path is malformed.
    #[error("bad object hash {hash:?}")]
    BadObjectHash {
        /// The malformed hash.
        hash: String,
    },

    /// A backing file could not be resolved.
    #[error("missing backing file for {path:?}")]
    MissingBacking {
        /// The path that needs backing.
        path: String,
    },

    /// The leading composefs header is missing.
    #[error("missing composefs header")]
    MissingComposefsHeader,

    /// The inline xattr area would overflow the inode body.
    #[error("xattr ibody overflow for {name:?}")]
    IbodyOverflow {
        /// The attribute that would overflow.
        name: String,
    },

    /// An xattr name uses an unknown scheme.
    #[error("unknown xattr scheme for {name:?}")]
    UnknownXattrScheme {
        /// The full attribute name.
        name: String,
    },

    /// An I/O error from the underlying buffer.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

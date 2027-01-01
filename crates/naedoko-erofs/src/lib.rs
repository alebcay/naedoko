//! EROFS/composefs format foundation.
//!
//! This crate owns the on-disk types from `fs/erofs/erofs_fs.h`,
//! the error taxonomy and the constants that the emitter and the
//! readers share. No `naedoko-block` dependency is needed:
//! images are metadata-only buffers.

pub mod digest;
pub mod emit;
pub(crate) mod format;
pub mod fsverity;
pub mod metacopy;
pub mod reader;
pub mod repo;
pub mod verify;
mod xxh32;

pub use format::Nid;
#[allow(unused_imports)]
// re-export demoted to pub(crate), unused after demotion but kept for documentation
pub(crate) use format::{BlockNo, ChunkIndex};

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
    ///
    /// Constructed by the task-7 foreign-artifact reader for dirent cycles.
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

    /// The compressed inode uses an on-disk layout feature this reader
    /// does not decode.
    ///
    /// `UnsupportedCompression` names an unknown algorithm. This variant
    /// names a compressed-layout feature from the map header and its
    /// index area (`fs/erofs/erofs_fs.h`: the `Z_EROFS_ADVISE_*` bits at
    /// lines 347-354, the fragment-inode bit at line 359, and the
    /// compact-index bit widths) that the reader rejects instead of
    /// mis-decoding: fragment pclusters, big pclusters, interlaced
    /// placement, extent records, and index shapes outside the supported
    /// lcluster sizes.
    #[error("unsupported compressed layout {feature} for nid {nid:?}")]
    UnsupportedCompressedLayout {
        /// The layout feature name, for diagnostics.
        feature: &'static str,
        /// The inode that uses the feature.
        nid: Nid,
    },

    /// Decompression of a cluster failed.
    #[error("decompress failed for nid {nid:?}")]
    DecompressFailed {
        /// The inode whose payload failed to decompress.
        nid: Nid,
    },

    /// A name is invalid.
    ///
    /// Reserved for names and prefixes that are themselves invalid in the
    /// input model or in the redirect contract: spec names, the walk prefix
    /// and the missing-redirect walk failure. Structural violations of the
    /// on-disk rules report `InvalidStructure` instead.
    #[error("bad name {name:?}")]
    BadName {
        /// The invalid name.
        name: String,
    },

    /// A structural rule of the composefs/EROFS on-disk format is violated.
    ///
    /// The walk, the verifier and the emitter report this for structural
    /// violations: missing or misdirected `.` and `..` dirents, unexpected
    /// file types or layouts, duplicate paths, misplaced overlay xattrs,
    /// image-size and dirent-parse violations, and the checked-arithmetic
    /// guards that defend those rules when an on-disk field cannot carry
    /// the value it describes. Unreachable at sane sizes, these guards turn
    /// hostile arithmetic into a loud error instead of a wrong image.
    #[error("invalid structure: {detail}")]
    InvalidStructure {
        /// The violated rule, for diagnostics.
        detail: String,
    },

    /// An owner UID or GID is out of range for compact inodes.
    ///
    /// EROFS compact inodes store UID and GID as 16-bit fields (32-byte
    /// compact inode, `erofs_inode_compact` in `erofs_fs.h`; the pinned format
    /// fact that this emitter targets). Values above 65535 cannot be
    /// represented, so this distinct variant is used instead of `BadName` to
    /// keep the error honest.
    #[error("bad owner for {path:?}: uid {uid} gid {gid} exceeds 65535 (compact inode 16-bit)")]
    BadOwner {
        /// The path whose owner is out of range.
        path: String,
        /// The UID that exceeded the limit.
        uid: u32,
        /// The GID that exceeded the limit.
        gid: u32,
    },

    /// A file is too large for the compact inode.
    ///
    /// EROFS compact inodes store `i_size` as a 32-bit field (32-byte compact
    /// inode, `erofs_inode_compact` in `erofs_fs.h`; the pinned format fact
    /// that this emitter targets). Values above `u32::MAX` cannot be
    /// represented, so this distinct variant is used instead of `BadName` to
    /// keep the error honest.
    #[error(
        "file too large for {path:?}: size {size} exceeds u32::MAX (compact inode 32-bit i_size)"
    )]
    FileTooLarge {
        /// The path whose size is too large.
        path: String,
        /// The file size that exceeded the limit.
        size: u64,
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

    /// A dirent would overflow the dirent block.
    ///
    /// EROFS dirents are packed into fixed 4096-byte blocks (the pinned dirent
    /// block capacity); a single name that does not fit in a block cannot be
    /// represented, so this distinct variant is used instead of `BadName` to
    /// keep the error honest.
    #[error("dirent overflow for {name:?}")]
    DirentOverflow {
        /// The name that would overflow the block.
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

    /// The emitter's self-check rejected the image it just rendered.
    ///
    /// `emit` validates its own output before returning it. This variant
    /// preserves the verifier's error verbatim so callers can tell a defect
    /// in the rendered image apart from an invalid spec; flattening it into
    /// another variant would hide the underlying discriminant.
    #[error("emitted image failed self-check: {source}")]
    SelfCheckFailed {
        /// The verifier error for the rendered image.
        source: Box<ErofsError>,
    },
}

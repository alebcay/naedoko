//! The OSTree object-store reader.
//!
//! This crate ports the Go `internal/ostree` and `internal/containerfs`
//! behaviour to idiomatic Rust. The Go tree anchors observable behaviour;
//! data structures and algorithms follow Rust conventions: the store is one
//! `BTreeMap` keyed by object identity instead of five parallel maps, and
//! the GVariant decoder rejects non-UTF-8 names loudly where Go kept raw
//! bytes — rustdoc records the divergence.
//!
//! The crate is private but publish-ready: `missing_docs` is denied on
//! public items, and `clippy::unwrap_used`/`expect_used` are denied
//! outside tests.
//!
//! ## LZMA
//!
//! OSTree objects can be `lzma` compressed (magic `0x5d`). The decoder
//! choice is recorded here and in the roadmap: `lzma-rust2` was picked
//! over `lzma-rs` after the task 1 spike. Both decoded the two pinned
//! vectors and rejected the truncated header, and both are pure Rust with
//! no `-sys` crates. `lzma-rust2` won on maintenance (active, last
//! release 2026-12-20, versus `lzma-rs` 0.3.0 dormant since 2023-01-04)
//! and on API: it exposes a `Read` decoder (`LzmaReader`) that the
//! cap can wrap with a limited reader without buffering past the limit,
//! matching the Go `readCapped` pattern exactly. `lzma-rs` only offers
//! a `BufRead`→`Write` decompressor and would need a capped writer.
//! With default features `lzma-rust2` uses `unsafe` in its `optimization`
//! feature for speed; disabling that feature leaves 100% safe Rust, and
//! the crate still decodes the vectors. License `Apache-2.0` passes
//! `cargo deny`, as does `MIT` for `lzma-rs`.
//!
//! The pinned vectors were produced by the Go `ulikunitz/xz` writer, the
//! same library the Go tree uses, generated 2026-12-28.
// demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant
#![allow(dead_code)]
#![allow(unused_imports)] // demoted re-exports retained for internal use; unused after demotion but kept for documentation

use std::io;
use thiserror::Error;

/// Errors from OSTree operations.
#[derive(Debug, Error)]
pub enum OstreeError {
    /// Decompression failed.
    #[error("failed to decompress {what}: {source}")]
    Decompress {
        /// Which compressor failed.
        what: &'static str,
        /// Underlying error.
        source: io::Error,
    },
    /// Decompressed object is too large.
    #[error("{what} object expands past {limit} byte limit")]
    TooLarge {
        /// Which compressor overflowed.
        what: &'static str,
        /// Byte limit.
        limit: usize,
    },
    /// I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// UID value does not fit in `u32`.
    #[error("uid {value} too large for u32")]
    UidOverflow {
        /// The out-of-range value.
        value: u64,
    },
    /// GID value does not fit in `u32`.
    #[error("gid {value} too large for u32")]
    GidOverflow {
        /// The out-of-range value.
        value: u64,
    },
    /// Failed to open a layer file.
    #[error("open layer {path}: {source}")]
    OpenLayer {
        /// Layer path.
        path: String,
        /// Underlying error.
        source: io::Error,
    },
    /// Error while processing a layer.
    #[error("layer {name}: {source}")]
    Layer {
        /// Layer name.
        name: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Failed to parse an OSTree object.
    #[error("parse {kind}: {message}")]
    Parse {
        /// Object kind that failed to parse.
        kind: &'static str,
        /// Error message.
        message: String,
        /// Underlying GVariant decode error, when the failure came from
        /// the decoder; structural failures carry no source.
        #[source]
        source: Option<naedoko_gvariant::DecodeError>,
    },
    /// Missing object.
    #[error("missing {kind} object {hash}")]
    MissingObject {
        /// Object kind extension, including the dot.
        kind: String,
        /// Object hash.
        hash: String,
    },
    /// Commit has no root tree.
    #[error("commit has no root tree")]
    MissingRootTree,
    /// Commit has no root dirmeta.
    #[error("commit has no root dirmeta")]
    MissingRootDirMeta,
    /// Cycle detected.
    #[error("dirtree {hash} forms a cycle at {path}")]
    Cycle {
        /// Dirtree hash that forms the cycle.
        hash: String,
        /// Path where the cycle was detected.
        path: String,
    },
    /// The walk exceeded its dirtree visit budget.
    #[error("walk exceeded {limit} dirtree visits")]
    WalkBudgetExceeded {
        /// The visit limit that was exceeded.
        limit: usize,
    },
    /// The walk exceeded its decompressed-bytes budget.
    #[error("walk exceeded {limit} decompressed bytes")]
    WalkDecompressedBudgetExceeded {
        /// The decompressed-bytes limit that was exceeded.
        limit: usize,
    },
    /// No commits in the object store.
    #[error("no commits in the object store")]
    NoCommits,
    /// No commit objects for selection.
    #[error("no .commit objects found in image; is this a bootc/ostree image?")]
    NoCommitObjects,
    /// Load commit failed.
    #[error("load commit {hash}: {source}")]
    LoadCommit {
        /// Commit hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Decompress commit failed.
    #[error("decompress commit {hash}: {source}")]
    DecompressCommit {
        /// Commit hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Parse commit failed.
    #[error("parse commit {hash}: {source}")]
    ParseCommit {
        /// Commit hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Load dirmeta failed.
    #[error("load dirmeta {hash}: {source}")]
    LoadDirMeta {
        /// Dirmeta hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Load dirtree failed.
    #[error("load dirtree {hash}: {source}")]
    LoadDirTree {
        /// Dirtree hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Parse dirtree failed.
    #[error("parse dirtree {hash}: {source}")]
    ParseDirTree {
        /// Dirtree hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// File resolution failed.
    #[error("file {path} (hash {hash}): {source}")]
    File {
        /// File path.
        path: String,
        /// File hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Walk dir failed.
    #[error("walk dir {path}: {source}")]
    WalkDir {
        /// Directory path.
        path: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Walk commit failed.
    #[error("walk commit {hash}: {source}")]
    WalkCommit {
        /// Commit hash.
        hash: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Directory creation failed.
    #[error("mkdir {path}: {source}")]
    Mkdir {
        /// Directory path.
        path: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Entry write failed.
    #[error("write {path}: {source}")]
    WriteEntry {
        /// Entry path.
        path: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// The visitor's on_dir callback failed.
    #[error("visit dir {path}: {source}")]
    VisitDir {
        /// Directory path.
        path: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// The visitor's on_entry callback failed.
    #[error("visit entry {path}: {source}")]
    VisitEntry {
        /// Entry path.
        path: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
    /// Commit tree or meta checksum invalid.
    #[error("commit tree/meta checksums must be 64 hex chars")]
    InvalidCommitChecksums,
    /// Commit parent checksum invalid.
    #[error("commit parent must be 64 hex chars or empty")]
    InvalidCommitParent,
    /// A synth encoder checksum is not 64 hex characters.
    #[error("{what} must be 64 hex chars")]
    InvalidChecksum {
        /// Which checksum was malformed.
        what: &'static str,
    },
    /// Tree validation failed.
    #[error("tree: {reason}")]
    InvalidTree {
        /// Reason.
        reason: String,
    },
    /// Unsafe tar entry path.
    #[error("unsafe entry path {path:?}")]
    UnsafeEntryPath {
        /// The offending path.
        path: String,
    },
    /// Tar entry name is not valid UTF-8.
    #[error("entry name is not valid UTF-8: {name:02x?}")]
    NonUtf8EntryName {
        /// The raw name bytes.
        name: Vec<u8>,
    },
    /// Device or FIFO entry.
    #[error("device or fifo entry (major {major} minor {minor}); bootc images carry none")]
    DeviceEntry {
        /// Entry kind.
        kind: String,
        /// Major number.
        major: i64,
        /// Minor number.
        minor: i64,
    },
    /// Unsupported tar entry type.
    #[error("unsupported tar entry type {kind:?}")]
    UnsupportedEntryType {
        /// Entry kind.
        kind: String,
    },
    /// Error while processing a tar entry.
    #[error("entry {entry}: {source}")]
    Entry {
        /// Entry name.
        entry: String,
        /// Underlying error.
        source: Box<OstreeError>,
    },
}

mod closure;
mod decompress;
mod flatten;
mod load;
mod parse;
mod select;
mod store;
pub mod synth;
#[cfg(test)]
mod testutil;
mod walk;
mod write;

pub use closure::collect_closure;
pub use decompress::{MAX_METADATA_BYTES, decompress_object};
pub use flatten::{FlattenStats, flatten, flatten_paths, normalize_entry_name, valid_rel_path};
pub use load::{
    LayerInput, LayerSource, load_object_store, load_object_store_paths, parse_object_path,
};
pub use parse::{
    CommitInfo, DirMeta, RelatedRef, TreeEntry, TreeEntryChild, metadata_string, parse_commit,
    parse_dir_meta, parse_dir_tree, parse_xattrs_link,
};
pub use select::select_commit;
pub use store::{Object, ObjectId, ObjectKind, ObjectStore, RepoMode};
pub(crate) use walk::FileContents;
pub use walk::ObjectSource;
pub use walk::StoreSource;
pub use walk::Visitor;
pub use walk::WalkEntry;
pub use walk::walk_commit;
pub(crate) use walk::{MAX_WALK_DECOMPRESSED_BYTES, MAX_WALK_VISITS};
#[cfg(unix)]
#[doc(hidden)]
pub use write::UmaskHoldGuard;

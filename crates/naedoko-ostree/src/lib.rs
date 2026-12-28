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

mod closure;
mod decompress;
mod flatten;
mod load;
mod parse;
mod select;
mod store;
pub mod synth;
mod walk;
mod write;

pub use closure::collect_closure;
pub use decompress::{MAX_METADATA_BYTES, OstreeError, decompress_object};
pub use flatten::{FlattenStats, flatten, flatten_paths, normalize_entry_name, valid_rel_path};
pub use load::{LayerSource, load_object_store, load_object_store_paths, parse_object_path};
pub use parse::{
    CommitInfo, DirMeta, RelatedRef, TreeEntry, TreeEntryChild, metadata_string, parse_commit,
    parse_dir_meta, parse_dir_tree, parse_xattrs_link,
};
pub use select::select_commit;
pub use store::{Object, ObjectId, ObjectKind, ObjectStore, RepoMode};
pub use walk::{FileContents, ObjectSource, StoreSource, Visitor, WalkEntry, walk_commit};
#[cfg(unix)]
#[doc(hidden)]
pub use write::UmaskHoldGuard;

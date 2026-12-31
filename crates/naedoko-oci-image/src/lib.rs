//! Image input resolution for bootc container images: docker-save
//! directories and archives, OCI layouts and registry refs through the
//! container tool.
//!
//! Everything inside an image is attacker-controlled: tar entry names,
//! the docker-save `manifest.json` and the OCI index all come from an
//! untrusted archive. [`SafeEntry`] is the boundary: entry names are
//! validated before any downstream type sees them, and only directories
//! and regular files are extracted. Unsafe path shapes are rejected;
//! symlinks, hardlinks, devices and other special kinds are skipped.
// demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant
#![allow(dead_code)]
#![allow(unused_imports)] // demoted re-exports retained for internal use; unused after demotion but kept for documentation

mod composefs_digest;
mod detect;
mod extract;
mod manifest;
mod resolve;
mod safe_entry;

use thiserror::Error;

pub use composefs_digest::{COMPOSEFS_DIGEST_LABEL, ComposefsDigest, read_composefs_digest};
pub use detect::{Backend, Detection, NotBootcReason, detect};
pub(crate) use extract::extract_tar;
pub(crate) use extract::maybe_gzip;
/// Tar-entry validation surface for the fuzz target at `crates/naedoko-oci-image/fuzz/fuzz_targets/extract.rs`, which exercises the validator over arbitrary bytes.
pub use extract::validate_tar;
pub use manifest::DockerSaveManifest;
pub use manifest::canonical_ref_from_repo_tags;
pub use manifest::docker_save_manifest_json;
pub use manifest::hash_file;
pub use manifest::parse_manifest;
pub use manifest::resolve_in_dir;
pub use resolve::ChildHook;
pub use resolve::Extraction;
pub use resolve::resolve_archive;
pub use resolve::resolve_docker_save_dir;
pub use resolve::resolve_image;
pub use resolve::resolve_image_with_hook;
pub use resolve::resolve_oci_layout;
pub(crate) use safe_entry::{SafeEntry, SafeEntryKind};

/// Caps metadata blob reads (manifest.json, config, index.json, OCI manifest
/// blobs) to 64 MiB. Real blobs are a few kilobytes; the cap bounds a
/// gzip-bomb archive that expands to multi-GB on disk before parsing.
pub const MAX_METADATA_BLOB_BYTES: u64 = 64 << 20;

/// Reads `path` as bytes, rejecting files larger than [`MAX_METADATA_BLOB_BYTES`].
pub(crate) fn read_capped_file(
    path: &std::path::Path,
    what: &'static str,
) -> Result<Vec<u8>, ImageError> {
    let meta = std::fs::metadata(path).map_err(ImageError::Io)?;
    if meta.len() > MAX_METADATA_BLOB_BYTES {
        return Err(ImageError::TooLarge {
            what,
            limit: MAX_METADATA_BLOB_BYTES,
        });
    }
    std::fs::read(path).map_err(ImageError::Io)
}

/// Errors from image resolution and extraction.
#[derive(Debug, Error)]
pub enum ImageError {
    /// A tar entry name has an unsafe shape: `.`, an absolute path, a
    /// `..` prefix or a raw leading slash. Names that are not valid
    /// UTF-8 land here too, reported lossily.
    #[error("unsafe path in archive: {name:?}")]
    UnsafePath {
        /// The offending entry name.
        name: String,
    },
    /// A path escaped its allowed root: a tar entry escaped the
    /// extraction destination after the join, or a docker-save
    /// manifest `Config`/`Layers` entry was absolute within or
    /// escaped the directory being resolved.
    #[error("unsafe {what}: {path:?} escapes the allowed root")]
    Traversal {
        /// The offending entry name or path, verbatim.
        path: String,
        /// What was being resolved, e.g. "tar entry", "layer 0",
        /// "config".
        what: String,
    },
    /// The archive or blob uses a compression this tool does not support.
    #[error("unsupported compression")]
    UnsupportedCompression,
    /// A digest string is not a valid `sha256` digest.
    #[error("bad digest: {digest}")]
    BadDigest {
        /// The offending digest string.
        digest: String,
    },
    /// The image carries no repository tag.
    #[error(
        "image {image} carries no repository tag; pass the image by reference (e.g. \
         localhost/ucore:latest) or tag it before saving"
    )]
    MissingRefTag {
        /// The image reference or local path that carries no tag.
        image: String,
    },
    /// The docker-save manifest or the OCI manifest is malformed.
    #[error("bad manifest: {detail}")]
    BadManifest {
        /// What is wrong with the manifest.
        detail: String,
    },
    /// No container tool was available to fetch the image.
    #[error(
        "image {image:?} not found locally and neither podman nor docker is available to fetch it"
    )]
    ToolUnavailable {
        /// The image reference that needed a container tool.
        image: String,
    },
    /// The container tool failed during execution.
    #[error("{tool}: {detail}")]
    Tool {
        /// The container tool that failed.
        tool: String,
        /// What went wrong.
        detail: String,
    },
    /// A metadata blob is too large.
    #[error("{what} exceeds {limit} byte limit")]
    TooLarge {
        /// What was too large.
        what: &'static str,
        /// Byte limit.
        limit: u64,
    },
    /// An I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The image does not contain a recognizable OSTree or bootc payload.
    #[error("{reason}")]
    NotBootcImage {
        /// Why the image could not be classified.
        reason: NotBootcReason,
    },
}

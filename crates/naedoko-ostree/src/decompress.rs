//! Magic-sniffed OSTree object decompression.
//!
//! Empty input passes through; `0x5d` means LZMA1-alone; `0x78` means
//! zlib; anything else is raw. Output is capped at
//! [`MAX_METADATA_BYTES`] (64 MiB).
//!
//! The LZMA decoder was picked by the task 1 spike. Both `lzma-rs` and
//! `lzma-rust2` decoded the two pinned vectors and rejected the
//! truncated-header vector, and both are pure Rust with no `-sys` crates.
//! `lzma-rust2` won on maintenance (active, last release 2026-12-20,
//! versus `lzma-rs` 0.3.0 dormant since 2023-01-04) and on API: it
//! exposes a `Read` decoder that the cap can wrap with a limited reader,
//! matching the Go `readCapped` pattern. Record the vectors' provenance:
//! Go `ulikunitz/xz` output, generated 2026-12-28.

use std::io::{self, Read};
use thiserror::Error;

/// Caps the decompressed size of one OSTree metadata object (commit,
/// dirtree, dirmeta, xattrs-link). Real objects are a few kilobytes.
pub const MAX_METADATA_BYTES: usize = 64 << 20;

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
    /// Commit tree or meta checksum invalid.
    #[error("commit tree/meta checksums must be 64 hex chars")]
    InvalidCommitChecksums,
    /// Commit parent checksum invalid.
    #[error("commit parent must be 64 hex chars or empty")]
    InvalidCommitParent,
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

/// Magic-sniffed OSTree object decompression. Empty input passes
/// through; `0x5d` means LZMA1-alone; `0x78` means zlib; anything else is
/// raw. Output is capped at `MAX_METADATA_BYTES` (64 MiB).
pub fn decompress_object(data: &[u8]) -> Result<Vec<u8>, OstreeError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match data[0] {
        0x5d => decompress_lzma(data),
        0x78 => decompress_zlib(data),
        _ => Ok(data.to_vec()),
    }
}

fn decompress_lzma(data: &[u8]) -> Result<Vec<u8>, OstreeError> {
    let reader = lzma_rust2::LzmaReader::new_mem_limit(data, u32::MAX, None).map_err(|e| {
        OstreeError::Decompress {
            what: "LZMA",
            source: e,
        }
    })?;
    read_capped(reader, "LZMA")
}

fn decompress_zlib(data: &[u8]) -> Result<Vec<u8>, OstreeError> {
    let decoder = flate2::read::ZlibDecoder::new(data);
    read_capped(decoder, "zlib")
}

fn read_capped<R: Read>(mut reader: R, what: &'static str) -> Result<Vec<u8>, OstreeError> {
    let mut buf = Vec::new();
    let mut limited = (&mut reader).take(MAX_METADATA_BYTES as u64 + 1);
    let n = io::copy(&mut limited, &mut buf)
        .map_err(|e| OstreeError::Decompress { what, source: e })?;
    if n > MAX_METADATA_BYTES as u64 {
        return Err(OstreeError::TooLarge {
            what,
            limit: MAX_METADATA_BYTES,
        });
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::io::Write;

    // Pinned cross-implementation LZMA vectors (produced by the Go
    // `ulikunitz/xz` writer, the same library the Go tree uses, generated
    // 2026-12-28). Both decode in the Rust test.
    //
    // Vector 0 decodes to `test content for LZMA compression`
    const LZMA_VECTOR_0_HEX: &str = "5d00008000ffffffffffffffff003a194ace1cf6b7ffad14370ea246fb88acc4e13408b1fc37498d662b9bd56b448c56f7bda9ffe7dca000";
    // Vector 1 decodes to the golden DirMetaEtc object bytes
    // (00×10 41e8 security.selinux\0system_u:object_r:etc_t:s0\0 112d)
    const LZMA_VECTOR_1_HEX: &str = "5d00008000ffffffffffffffff00006b8eaec5bef37909237e5f63a27fb3319d0d19afbb7c4cabc37be7c8db343d1b3adac62317ddee6b2975fbd2700fa36d45e99da364fffff79c0000";
    // Truncated-header vector, must error (Go invalid-data case)
    const LZMA_TRUNCATED_HEX: &str = "5d00008000ffffffffffffffff";

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn compress_zlib(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn decompress_raw_uncompressed() {
        let input = b"hello world";
        let got = decompress_object(input).unwrap();
        assert_eq!(got, b"hello world");
    }

    #[test]
    fn decompress_empty() {
        let got = decompress_object(b"").unwrap();
        assert_eq!(got.len(), 0);
    }

    #[test]
    fn decompress_zlib_magic() {
        let original = b"hello zlib";
        let compressed = compress_zlib(original);
        assert_eq!(compressed[0], 0x78);
        let got = decompress_object(&compressed).unwrap();
        assert_eq!(got, original);
    }

    #[test]
    fn decompress_lzma_invalid_data() {
        let input = hex_to_bytes(LZMA_TRUNCATED_HEX);
        assert_eq!(input[0], 0x5d);
        let err = decompress_object(&input).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("LZMA") || msg.contains("lzma") || msg.contains("decompress"),
            "msg: {msg}"
        );
    }

    #[test]
    fn decompress_zlib_roundtrip() {
        let original = b"test content for zlib compression";
        let compressed = compress_zlib(original);
        let got = decompress_object(&compressed).unwrap();
        assert_eq!(got, original);
    }

    #[test]
    fn decompress_lzma_vector0() {
        let compressed = hex_to_bytes(LZMA_VECTOR_0_HEX);
        assert_eq!(compressed[0], 0x5d);
        let got = decompress_object(&compressed).unwrap();
        assert_eq!(got, b"test content for LZMA compression");
    }

    #[test]
    fn decompress_lzma_vector1() {
        let compressed = hex_to_bytes(LZMA_VECTOR_1_HEX);
        assert_eq!(compressed[0], 0x5d);
        let got = decompress_object(&compressed).unwrap();
        let mut expected = vec![0u8; 10];
        expected.extend_from_slice(&[0x41, 0xe8]);
        expected.extend_from_slice(b"security.selinux\0system_u:object_r:etc_t:s0\0");
        expected.extend_from_slice(&[0x11, 0x2d]);
        assert_eq!(got, expected);
    }

    #[test]
    fn decompress_lzma_truncated_must_error() {
        let input = hex_to_bytes(LZMA_TRUNCATED_HEX);
        let err = decompress_object(&input).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.is_empty());
    }

    #[test]
    fn decompress_rejects_zlib_bomb() {
        let payload = vec![0u8; MAX_METADATA_BYTES + 1];
        let compressed = compress_zlib(&payload);
        assert!(
            compressed.len() < MAX_METADATA_BYTES / 100,
            "bomb compressed to {} bytes; want small fraction of cap",
            compressed.len()
        );
        let err = decompress_object(&compressed).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("limit"), "error {msg:?} must name size limit");
    }

    #[test]
    fn decompress_allows_up_to_limit() {
        let payload = vec![0u8; MAX_METADATA_BYTES];
        let compressed = compress_zlib(&payload);
        let got = decompress_object(&compressed).unwrap();
        assert_eq!(got.len(), MAX_METADATA_BYTES);
    }
}

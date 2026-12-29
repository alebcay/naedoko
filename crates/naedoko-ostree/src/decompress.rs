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

use std::borrow::Cow;
use std::io::{self, Read};

use crate::OstreeError;

/// Caps the decompressed size of one OSTree metadata object (commit,
/// dirtree, dirmeta, xattrs-link). Real objects are a few kilobytes.
pub const MAX_METADATA_BYTES: usize = 64 << 20;

/// Memory limit for the LZMA decoder in KiB.
///
/// Dict + probability model, mirroring the `lzma-rust2` `mem_limit_kb`
/// parameter. Derived from [`MAX_METADATA_BYTES`] (64 MiB dict ceiling for an
/// honest 64 MiB-output object) plus the worst-case model (lc=8, lp=4 needs
/// ~6 MiB) and the 10 KiB fixed cost from `get_memory_usage`, rounded up to
/// 80 MiB for margin. A 4 GiB hostile dict header (0xFFFFFFF0) needs ~4 GiB and
/// fails at the header without allocating.
const MAX_LZMA_MEM_KIB: u32 = 80 * 1024;

/// Magic-sniffed OSTree object decompression. Empty input passes
/// through; `0x5d` means LZMA1-alone; `0x78` means zlib; anything else is
/// raw. Output is capped at `MAX_METADATA_BYTES` (64 MiB).
///
/// Raw input is borrowed, not copied: the raw branch returns
/// [`Cow::Borrowed`] over the caller's bytes like Go's slice return, so
/// peak memory stays at one copy of the object.
pub fn decompress_object(data: &[u8]) -> Result<Cow<'_, [u8]>, OstreeError> {
    if data.is_empty() {
        return Ok(Cow::Borrowed(data));
    }
    match data[0] {
        0x5d => decompress_lzma(data).map(Cow::Owned),
        0x78 => decompress_zlib(data).map(Cow::Owned),
        _ => Ok(Cow::Borrowed(data)),
    }
}

fn decompress_lzma(data: &[u8]) -> Result<Vec<u8>, OstreeError> {
    let reader =
        lzma_rust2::LzmaReader::new_mem_limit(data, MAX_LZMA_MEM_KIB, None).map_err(|e| {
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
        assert_eq!(&*got, b"hello world");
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
        assert_eq!(&*got, original);
    }

    #[test]
    fn decompress_lzma_invalid_data() {
        let input = hex_to_bytes(LZMA_TRUNCATED_HEX);
        assert_eq!(input[0], 0x5d);
        let err = decompress_object(&input).unwrap_err();
        assert!(
            matches!(&err, OstreeError::Decompress { what, .. } if *what == "LZMA"),
            "got {err:?}"
        );
    }

    #[test]
    fn decompress_zlib_roundtrip() {
        let original = b"test content for zlib compression";
        let compressed = compress_zlib(original);
        let got = decompress_object(&compressed).unwrap();
        assert_eq!(&*got, original);
    }

    #[test]
    fn decompress_lzma_vector0() {
        let compressed = hex_to_bytes(LZMA_VECTOR_0_HEX);
        assert_eq!(compressed[0], 0x5d);
        let got = decompress_object(&compressed).unwrap();
        assert_eq!(&*got, b"test content for LZMA compression");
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
    fn decompress_lzma_rejects_hostile_dict_header() {
        // Hostile LZMA header with maximal dict_size (0xFFFFFFF0 = ~4 GiB).
        // Must fail at the header with Decompress, not allocate 4 GiB.
        let mut hostile = vec![0x5d];
        hostile.extend_from_slice(&0xFFFFFFF0u32.to_le_bytes());
        hostile.extend_from_slice(&u64::MAX.to_le_bytes());
        // Minimal payload to make decoding attempt read past header.
        hostile.extend_from_slice(&[0u8; 4]);
        let err = decompress_object(&hostile).unwrap_err();
        assert!(
            matches!(&err, OstreeError::Decompress { what, .. } if *what == "LZMA"),
            "hostile dict header must fail with LZMA Decompress, got {err:?}"
        );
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
        assert!(
            matches!(&err, OstreeError::TooLarge { what, .. } if *what == "zlib"),
            "got {err:?}"
        );
    }

    #[test]
    fn decompress_allows_up_to_limit() {
        let payload = vec![0u8; MAX_METADATA_BYTES];
        let compressed = compress_zlib(&payload);
        let got = decompress_object(&compressed).unwrap();
        assert_eq!(got.len(), MAX_METADATA_BYTES);
    }
}

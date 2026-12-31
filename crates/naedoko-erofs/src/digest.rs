//! Digest forms for composefs-native images.
//!
//! Citations:
//! - Per-object / image digest: `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:1-200`
//!   (`FsVerityHashValue`, `Sha512HashValue`, `to_hex`, `to_object_pathname`).
//! - `Algorithm` string `fsverity-sha512-12`: `hashvalue.rs:202-364`
//!   (`Algorithm::SHA512`, `Display = "fsverity-sha512-12"`).
//! - Image naming `images/<128-hex>`: `cfsrs-src/crates/composefs/src/repository.rs:2965`
//!   (`images/{id.to_hex()}`).
//! - Karg forms `composefs.digest=v1-sha512-12:<hex>` and `composefs=<hex>`:
//!   `cfsrs-src/crates/composefs-boot/src/cmdline.rs:1-345`
//!   (`KARG_V2`, `KARG_COMPOSEFS_DIGEST`, `ComposefsCmdline::V1/V2`,
//!   `verity_suffix() = "sha512-12"`, `?` insecure prefix).
//! - `?` suffix rule: `cmdline.rs:148-198` (`?` before `v1-` or before hex).
//! - Truncation note: there is no 12-byte truncation in the image digest path.
//!   The `-12` in `sha512-12` is the log2 block size, not a truncation length.
//!   Image and object digests are full 64-byte SHA-512 (128 hex). The question's
//!   `fsverity-sha512-12` names the algorithm, not a truncation.

// Must not pull in std::os::unix.

use crate::fsverity::{FsVerityHasher, SHA512_DIGEST_SIZE, SHA512_HEX_LEN};

// ---------------------------------------------------------------------------
// Image digest (fs-verity of the EROFS bytes)
// ---------------------------------------------------------------------------

/// The fs-verity digest of an EROFS/composefs image (SHA-512 / 4096).
///
/// 64 raw bytes (128 hex). The repository stores the image at
/// `images/<hex>` per `cfsrs-src/crates/composefs/src/repository.rs:2965`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageDigest(pub [u8; SHA512_DIGEST_SIZE]);

impl ImageDigest {
    /// Computes the digest from the raw EROFS image bytes.
    #[must_use]
    pub fn of_image(image: &[u8]) -> Self {
        Self(FsVerityHasher::hash(image))
    }

    /// Hex encoding (128 lowercase chars).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Parses from a 128-char lowercase hex string.
    pub fn from_hex(s: &str) -> Result<Self, DigestError> {
        let bytes = hex_decode(s, SHA512_HEX_LEN)?;
        let mut arr = [0u8; SHA512_DIGEST_SIZE];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Repository path `images/<128-hex>`.
    ///
    /// From `cfsrs-src/crates/composefs/src/repository.rs:2965`
    /// (`format!("images/{}", id.to_hex())`).
    #[must_use]
    pub fn image_path(&self) -> String {
        format!("images/{}", self.to_hex())
    }

    /// Returns the raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHA512_DIGEST_SIZE] {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Per-object digest (fs-verity of file contents, stored in metacopy)
// ---------------------------------------------------------------------------

/// Per-object fs-verity digest carried in the metacopy xattr.
///
/// Full 64-byte SHA-512 of the file's content via the same Merkle as
/// the image digest. Stored in the `OverlayMetacopy` payload and referenced
/// via `trusted.overlay.redirect` as `/{2-hex}/{126-hex}`. The object store
/// naming is `objects/<2>/<126>` per composefs-rs (`repository.rs:2687`) and
/// the native writer emits the redirect bare (`erofs/writer.rs:1174`,
/// `format!("/{}", id.to_object_pathname())`) because the kernel lowerdir
/// is `objects/<2>/<126>` with no extension. The ostree-mode redirect
/// (`/<2>/<62>.file`, SHA-256 object store `objects/<2>/<62>.file`)
/// remains distinct and byte-identical.
///
/// Citations: `hashvalue.rs:104-117` (`to_object_pathname` = `{02x}/{hex[1..]}`),
/// `crates/composefs/src/erofs/composefs.rs:1-59` (metacopy payload).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectDigest(pub [u8; SHA512_DIGEST_SIZE]);

impl ObjectDigest {
    /// Computes the digest from raw file bytes via fs-verity.
    #[must_use]
    pub fn of_bytes(data: &[u8]) -> Self {
        Self(FsVerityHasher::hash(data))
    }

    /// Hex encoding (128 lowercase chars).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Parses from a 128-char lowercase hex string.
    pub fn from_hex(s: &str) -> Result<Self, DigestError> {
        let bytes = hex_decode(s, SHA512_HEX_LEN)?;
        let mut arr = [0u8; SHA512_DIGEST_SIZE];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Object-store pathname `xx/yyyyy` (2 + 1 + 126 = 129 chars).
    ///
    /// From `hashvalue.rs:111-117` (`format!("{:02x}/{}", b[0], hex::encode(&b[1..])`).
    #[must_use]
    pub fn object_pathname(&self) -> String {
        format!("{:02x}/{}", self.0[0], hex_encode(&self.0[1..]))
    }

    /// Redirect value `/{2-hex}/{126-hex}` (bare, no `.file` extension).
    ///
    /// Mirrors `cfsrs-src/crates/composefs/src/erofs/writer.rs:1174`
    /// (`format!("/{}", id.to_object_pathname())`). The object store path is
    /// `objects/<2>/<126>` with no extension, so the kernel lowerdir is that
    /// bare path. Ostree-mode redirects remain `/{2}/{62}.file` and are handled
    /// separately in `emit/collect.rs:236-237` to stay byte-identical.
    #[must_use]
    pub fn redirect_value(&self) -> Vec<u8> {
        format!("/{}", self.object_pathname()).into_bytes()
    }

    /// Raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHA512_DIGEST_SIZE] {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Karg forms
// ---------------------------------------------------------------------------

/// Kernel argument key for the self-describing digest (V1).
///
/// From `cfsrs-src/crates/composefs-boot/src/cmdline.rs:28`
/// (`KARG_COMPOSEFS_DIGEST = "composefs.digest"`).
pub const KARG_COMPOSEFS_DIGEST: &str = "composefs.digest";

/// Legacy kernel argument key (V2 shorthand).
///
/// From `cfsrs-src/crates/composefs-boot/src/cmdline.rs:16`
/// (`KARG_V2 = "composefs"`).
pub const KARG_COMPOSEFS: &str = "composefs";

/// Verity suffix for SHA-512 / 4096.
///
/// From `hashvalue.rs:329-331` (`verity_suffix() = "sha512-12"`; `-12` is
/// `lg_blocksize`, not a truncation length).
pub const VERITY_SUFFIX_SHA512_12: &str = "sha512-12";

/// A composefs kernel argument (V1 or V2).
///
/// Mirrors `cfsrs-src/crates/composefs-boot/src/cmdline.rs:46-73`
/// (`ComposefsCmdline::V1` = `composefs.digest=v1-sha512-12:<hex>`,
/// `ComposefsCmdline::V2` = `composefs=<hex>`; `?` prefix = insecure).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposefsKarg {
    /// V1: `composefs.digest=v1-sha512-12:<hex>` (or `?v1-...` for insecure).
    V1 {
        /// Image digest.
        digest: ImageDigest,
        /// When `true`, fs-verity is optional (`?` before `v1-`).
        insecure: bool,
    },
    /// V2: `composefs=<hex>` (or `?hex` for insecure).
    V2 {
        /// Image digest.
        digest: ImageDigest,
        /// When `true`, fs-verity is optional (`?` before hex).
        insecure: bool,
    },
}

impl ComposefsKarg {
    /// Creates a V1 karg.
    #[must_use]
    pub fn new_v1(digest: ImageDigest, insecure: bool) -> Self {
        Self::V1 { digest, insecure }
    }

    /// Creates a V2 karg.
    #[must_use]
    pub fn new_v2(digest: ImageDigest, insecure: bool) -> Self {
        Self::V2 { digest, insecure }
    }

    /// Renders to a kernel cmdline fragment.
    ///
    /// From `cmdline.rs:203-239`:
    /// - `V1` secure: `composefs.digest=v1-sha512-12:<hex>`
    /// - `V1` insecure: `composefs.digest=?v1-sha512-12:<hex>`
    /// - `V2` secure: `composefs=<hex>`
    /// - `V2` insecure: `composefs=?<hex>`
    #[must_use]
    pub fn to_karg(&self) -> String {
        match self {
            Self::V1 { digest, insecure } if *insecure => {
                format!(
                    "{KARG_COMPOSEFS_DIGEST}=?v1-{verity}:{}",
                    digest.to_hex(),
                    verity = VERITY_SUFFIX_SHA512_12
                )
            }
            Self::V1 { digest, .. } => {
                format!(
                    "{KARG_COMPOSEFS_DIGEST}=v1-{verity}:{}",
                    digest.to_hex(),
                    verity = VERITY_SUFFIX_SHA512_12
                )
            }
            Self::V2 { digest, insecure } if *insecure => {
                format!("{KARG_COMPOSEFS}=?{}", digest.to_hex())
            }
            Self::V2 { digest, .. } => {
                format!("{KARG_COMPOSEFS}={}", digest.to_hex())
            }
        }
    }

    /// Parses from a cmdline string (first matching token wins; V1 checked
    /// before V2, matching `cmdline.rs:145-198`).
    ///
    /// Parse accepts both `v1-sha512-12:<hex>` and `v2-sha512-12:<hex>` on the
    /// `composefs.digest` key for compatibility with bootc's ukify writing
    /// both args (upstream `ComposefsCmdline::V2` parity); emission is
    /// V1-only per the plan's ruling 3.
    pub fn parse(cmdline: &str) -> Result<Option<Self>, DigestError> {
        let tokens = split_cmdline(cmdline);
        // V1 scan
        let v1_prefix = format!("{KARG_COMPOSEFS_DIGEST}=");
        for token in &tokens {
            let Some(val) = token.strip_prefix(&v1_prefix) else {
                continue;
            };
            let (val, insecure) = strip_insecure(val);
            let Some((desc, hex)) = val.split_once(':') else {
                return Err(DigestError::BadKarg(format!(
                    "bad {KARG_COMPOSEFS_DIGEST} value {val:?}: want vN-alg:hex"
                )));
            };
            // composefs-boot's parse_digest_value errors on an unknown
            // version, hash, or block size; skipping applies only between
            // the two supported formats, never to a malformed descriptor.
            let Some((version, hash)) = desc.split_once('-') else {
                return Err(DigestError::BadKarg(format!(
                    "bad descriptor {desc:?}: want vN-sha512-12"
                )));
            };
            if version != "v1" && version != "v2" {
                return Err(DigestError::BadKarg(format!(
                    "unsupported composefs digest version {version:?}"
                )));
            }
            if hash != VERITY_SUFFIX_SHA512_12 {
                return Err(DigestError::BadKarg(format!(
                    "unsupported composefs digest hash {hash:?}"
                )));
            }
            let is_v1 = version == "v1";
            let digest = ImageDigest::from_hex(hex)?;
            let karg = if is_v1 {
                Self::V1 { digest, insecure }
            } else {
                Self::V2 { digest, insecure }
            };
            return Ok(Some(karg));
        }
        // V2 fallback: composefs=<hex> (exact key, not composefs.digest)
        for token in &tokens {
            if !token.starts_with(&format!("{KARG_COMPOSEFS}=")) {
                continue;
            }
            // Avoid matching composefs.digest= again: exact key check.
            let key_end = token.find('=').unwrap_or(token.len());
            if &token[..key_end] != KARG_COMPOSEFS {
                continue;
            }
            let val = &token[key_end + 1..];
            let (hex, insecure) = strip_insecure(val);
            let digest = ImageDigest::from_hex(hex)?;
            return Ok(Some(Self::V2 { digest, insecure }));
        }
        Ok(None)
    }

    /// Returns the digest.
    #[must_use]
    pub fn digest(&self) -> &ImageDigest {
        match self {
            Self::V1 { digest, .. } | Self::V2 { digest, .. } => digest,
        }
    }

    /// Whether this karg is insecure (`?` prefix).
    #[must_use]
    pub fn is_insecure(&self) -> bool {
        match self {
            Self::V1 { insecure, .. } | Self::V2 { insecure, .. } => *insecure,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Splits a kernel cmdline on ASCII whitespace, respecting double-quote
/// grouping (kernel `split_cmdline` rule).
///
/// From `cfsrs-src/crates/composefs-boot/src/cmdline.rs:247-256`.
fn split_cmdline(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut start: Option<usize> = None;
    for (i, c) in s.char_indices() {
        if c == '"' {
            in_quotes = !in_quotes;
        }
        let is_ws = !in_quotes && c.is_ascii_whitespace();
        if is_ws {
            if let Some(st) = start.take() {
                out.push(&s[st..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(st) = start {
        out.push(&s[st..]);
    }
    out
}

fn strip_insecure(s: &str) -> (&str, bool) {
    if let Some(rest) = s.strip_prefix('?') {
        (rest, true)
    } else {
        (s, false)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap_or('0'));
    }
    s
}

fn hex_decode(s: &str, want_len: usize) -> Result<Vec<u8>, DigestError> {
    if s.len() != want_len {
        return Err(DigestError::BadHexLength {
            got: s.len(),
            want: want_len,
        });
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Report the raw byte: casting through char would render
        // non-ASCII bytes as Latin-1 characters that are not in the input.
        let hi = hex_val(bytes[i]).ok_or_else(|| DigestError::BadHexChar {
            byte: bytes[i],
            index: i,
        })?;
        let lo = hex_val(bytes[i + 1]).ok_or_else(|| DigestError::BadHexChar {
            byte: bytes[i + 1],
            index: i + 1,
        })?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None, // lowercase-only per naedoko policy
    }
}

/// Errors from digest parsing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DigestError {
    /// Hex length mismatch.
    #[error("bad hex length: got {got}, want {want}")]
    BadHexLength {
        /// Got.
        got: usize,
        /// Want.
        want: usize,
    },
    /// Invalid hex byte.
    #[error("bad hex byte {byte:#04x} at {index}")]
    BadHexChar {
        /// The offending byte.
        byte: u8,
        /// Its index in the input.
        index: usize,
    },
    /// Bad karg string.
    #[error("bad karg: {0}")]
    BadKarg(String),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn image_digest_roundtrip() {
        let raw = Sha512HashValueForTest::fake(0xab);
        let d = ImageDigest(raw);
        let h = d.to_hex();
        assert_eq!(h.len(), 128);
        assert!(
            h.chars()
                .all(|c| c.is_ascii_hexdigit() && (c.is_ascii_digit() || c.is_ascii_lowercase()))
        );
        let d2 = ImageDigest::from_hex(&h).unwrap();
        assert_eq!(d, d2);
    }

    #[test]
    fn object_pathname_shape() {
        let raw = [0xab; 64];
        let o = ObjectDigest(raw);
        let p = o.object_pathname();
        // "ab/<126 hex>" = 2 + 1 + 126 = 129
        assert_eq!(p.len(), 2 + 1 + 126);
        assert_eq!(&p[0..2], "ab");
        assert_eq!(&p[2..3], "/");
        assert_eq!(p.chars().filter(|&c| c == '/').count(), 1);
    }

    #[test]
    fn redirect_value_shape() {
        let raw = [0x12; 64];
        let o = ObjectDigest(raw);
        let v = o.redirect_value();
        let s = String::from_utf8(v).unwrap();
        // Native redirect is bare: /{2}/{126} (130 chars), no .file suffix.
        // Ostree-mode redirects are /{2}/{62}.file (71 chars) and are handled
        // separately in emit/collect.rs:236-237 to stay byte-identical.
        assert!(s.starts_with('/'));
        assert!(
            !s.ends_with(".file"),
            "native redirect must not have .file suffix"
        );
        assert_eq!(s.len(), 1 + 2 + 1 + 126, "native redirect length 130");
        assert_eq!(s, format!("/{}", o.object_pathname()));
        // Object pathname 2+1+126=129, redirect 1+129=130.
        assert_eq!(&s[1..3], "12");
        assert_eq!(s.chars().filter(|&c| c == '/').count(), 2);
    }

    #[test]
    fn redirect_value_is_bare_no_file_extension() {
        let raw = [0xab; 64];
        let o = ObjectDigest(raw);
        let v = o.redirect_value();
        let s = String::from_utf8(v).unwrap();
        assert!(!s.contains(".file"));
        assert_eq!(s, format!("/{}", o.object_pathname()));
    }

    #[test]
    fn karg_v1_roundtrip() {
        let raw = [0x11; 64];
        let d = ImageDigest(raw);
        let k = ComposefsKarg::new_v1(d.clone(), false);
        let s = k.to_karg();
        assert_eq!(s, format!("composefs.digest=v1-sha512-12:{}", d.to_hex()));
        let parsed = ComposefsKarg::parse(&s).unwrap().unwrap();
        assert_eq!(parsed, k);
        assert!(!parsed.is_insecure());
    }

    #[test]
    fn karg_v1_insecure() {
        let raw = [0x22; 64];
        let d = ImageDigest(raw);
        let k = ComposefsKarg::new_v1(d, true);
        let s = k.to_karg();
        assert!(s.contains("?v1-"));
        let parsed = ComposefsKarg::parse(&s).unwrap().unwrap();
        assert!(parsed.is_insecure());
    }

    #[test]
    fn karg_v2_roundtrip() {
        let raw = [0x33; 64];
        let d = ImageDigest(raw);
        let k = ComposefsKarg::new_v2(d.clone(), false);
        let s = k.to_karg();
        assert_eq!(s, format!("composefs={}", d.to_hex()));
        let parsed = ComposefsKarg::parse(&s).unwrap().unwrap();
        assert_eq!(parsed, k);
    }

    #[test]
    fn karg_v2_insecure() {
        let raw = [0x44; 64];
        let d = ImageDigest(raw);
        let hex = d.to_hex();
        let k = ComposefsKarg::new_v2(d, true);
        let s = k.to_karg();
        assert_eq!(s, format!("composefs=?{hex}"));
        assert!(ComposefsKarg::parse(&s).unwrap().unwrap().is_insecure());
    }

    #[test]
    fn karg_parse_rejects_malformed_descriptors() {
        // composefs-boot errors on unknown versions, hashes, and
        // block sizes; only a different supported format is skipped.
        let h = "ab".repeat(64);
        assert!(ComposefsKarg::parse(&format!("composefs.digest=v3-sha512-12:{h}")).is_err());
        assert!(ComposefsKarg::parse(&format!("composefs.digest=v1-sha1-12:{h}")).is_err());
        assert!(ComposefsKarg::parse(&format!("composefs.digest=v1-sha512-99:{h}")).is_err());
        assert!(ComposefsKarg::parse(&format!("composefs.digest=v1sha512:{h}")).is_err());
    }

    #[test]
    fn karg_v1_preferred_over_v2() {
        let v1hex = "aa".repeat(64);
        let v2hex = "bb".repeat(64);
        let cmdline = format!("composefs={v2hex} composefs.digest=v1-sha512-12:{v1hex}");
        let parsed = ComposefsKarg::parse(&cmdline).unwrap().unwrap();
        assert!(matches!(parsed, ComposefsKarg::V1 { .. }));
        assert_eq!(parsed.digest().to_hex(), v1hex);
    }

    #[test]
    fn karg_absent_is_none() {
        assert!(ComposefsKarg::parse("quiet splash rw").unwrap().is_none());
        assert!(ComposefsKarg::parse("").unwrap().is_none());
    }

    // Test helper: not the real FsVerity type, just for unit tests.
    struct Sha512HashValueForTest;
    impl Sha512HashValueForTest {
        fn fake(b: u8) -> [u8; 64] {
            [b; 64]
        }
    }
}

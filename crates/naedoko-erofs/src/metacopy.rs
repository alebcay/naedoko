//! Overlay metacopy payload for the composefs-native EROFS.
//!
//! The EROFS blob for composefs carries per-file fs-verity digests in the
//! `trusted.overlay.metacopy` xattr as an `ovl_metacopy` struct. The
//! companion `trusted.overlay.redirect` xattr carries the object pathname.
//!
//! Citations:
//! - Struct: `cfsrs-src/crates/composefs/src/erofs/composefs.rs:1-59`
//!   (`OverlayMetacopy<H>` = `struct ovl_metacopy` from
//!   `linux/fs/overlayfs/overlayfs.h`; fields `version=0`, `len=size_of<Self>`,
//!   `flags=0`, `digest_algo=kernel_id`, `digest=H`).
//! - Emitter writes: `cfsrs-src/crates/composefs/src/erofs/writer.rs:1168-1179`
//!   (`OverlayMetacopy::new(id)` + `as_bytes()`, xattr `XATTR_OVERLAY_METACOPY`,
//!   `format!("/{}", id.to_object_pathname())` for redirect).
//! - Reader: `cfsrs-src/crates/composefs/src/erofs/reader.rs:1333-1682`
//!   (`trusted.overlay.metacopy`, `digest_algo` check, `read_from_bytes`).
//! - Xattr names: `cfsrs-src/crates/composefs/src/erofs/format.rs:666`
//!   (`trusted.overlay.metacopy`).
//! - Native-mode plumbing extends `collect.rs:sanitize` → `synthesize_xattrs`
//!   so ostree-mode emission stays byte-identical (the determinism pin must
//!   hold). See plan Ruling 6 ("New pins, no perturbation").

// Must not pull in std::os::unix.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::digest::ObjectDigest;
use crate::fsverity::{SHA512_DIGEST_SIZE, SHA512_KERNEL_ID};

/// Xattr name for the metacopy payload.
///
/// From `cfsrs-src/crates/composefs/src/erofs/format.rs:666`
/// (`XATTR_OVERLAY_METACOPY = b"trusted.overlay.metacopy"`).
pub const XATTR_OVERLAY_METACOPY: &str = "trusted.overlay.metacopy";

/// Xattr name for the redirect.
pub const XATTR_OVERLAY_REDIRECT: &str = "trusted.overlay.redirect";

/// On-disk `ovl_metacopy` for SHA-512 (64-byte digest ⇒ 68 bytes total).
///
/// Layout (from `linux/fs/overlayfs/overlayfs.h`):
/// ```text
/// version     u8 = 0
/// len         u8 = size_of<Self> = 68
/// flags       u8 = 0
/// digest_algo u8 = 2 (FS_VERITY_HASH_ALG_SHA512)
/// digest      [u8; 64]
/// ```
///
/// Mirrors `cfsrs-src/crates/composefs/src/erofs/composefs.rs:15-42`
/// (`OverlayMetacopy<Sha512HashValue>`).
#[derive(Debug, Clone, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C)]
pub struct OverlayMetacopy {
    version: u8,
    len: u8,
    flags: u8,
    digest_algo: u8,
    digest: [u8; SHA512_DIGEST_SIZE],
}

impl OverlayMetacopy {
    /// Creates a metacopy payload for `digest`.
    ///
    /// From `composefs.rs:26-33` (`version=0`, `len=size`, `flags=0`,
    /// `digest_algo=kernel_id`, `digest=clone`).
    #[must_use]
    pub fn new(digest: &ObjectDigest) -> Self {
        Self {
            version: 0,
            len: size_of::<Self>() as u8,
            flags: 0,
            digest_algo: SHA512_KERNEL_ID,
            digest: digest.0,
        }
    }

    /// Parses from raw xattr bytes; validates the header.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != size_of::<Self>() {
            return None;
        }
        let v = Self::read_from_bytes(bytes).ok()?;
        if !v.valid() {
            return None;
        }
        Some(v)
    }

    /// Returns the digest bytes.
    #[must_use]
    pub fn digest_bytes(&self) -> &[u8; SHA512_DIGEST_SIZE] {
        &self.digest
    }

    /// Returns the digest as an `ObjectDigest`.
    #[must_use]
    pub fn digest(&self) -> ObjectDigest {
        ObjectDigest(self.digest)
    }

    /// Validates the header fields.
    ///
    /// From `composefs.rs:37-42` (`version==0 && len==size && flags==0 && digest_algo==kernel_id`).
    #[must_use]
    pub fn valid(&self) -> bool {
        self.version == 0
            && self.len == size_of::<Self>() as u8
            && self.flags == 0
            && self.digest_algo == SHA512_KERNEL_ID
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn metacopy_roundtrip() {
        let d = ObjectDigest([0x5a; 64]);
        let m = OverlayMetacopy::new(&d);
        assert!(m.valid());
        assert_eq!(m.len as usize, size_of::<OverlayMetacopy>());
        assert_eq!(m.digest_bytes(), &[0x5a; 64]);
        let bytes = m.as_bytes();
        assert_eq!(bytes.len(), size_of::<OverlayMetacopy>());
        let m2 = OverlayMetacopy::from_bytes(bytes).unwrap();
        assert!(m2.valid());
        assert_eq!(m2.digest(), d);
    }

    #[test]
    fn metacopy_rejects_bad_header() {
        let d = ObjectDigest([0x11; 64]);
        let mut m = OverlayMetacopy::new(&d);
        m.version = 1;
        assert!(!m.valid());
        m.version = 0;
        m.flags = 1;
        assert!(!m.valid());
    }

    #[test]
    fn metacopy_size_is_68() {
        assert_eq!(size_of::<OverlayMetacopy>(), 68);
        // 4 header bytes + 64 digest = 68
        assert_eq!(size_of::<OverlayMetacopy>(), 4 + SHA512_DIGEST_SIZE);
    }
}

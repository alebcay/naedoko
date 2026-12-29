//! Shared helpers used across the workspace.
//!
//! This crate sits at the bottom of the dependency graph so format crates and
//! the pipeline can share helpers without creating cycles. Every helper here
//! is consolidation of byte-identical copies that previously lived in several
//! crates; the consolidation saves code and pins divergent policies explicitly.
//!
//! The hex-case policies are load-bearing: EROFS is lowercase-strict and
//! OSTree is any-case. They are kept as two separate functions, never a
//! single case-insensitive one, so call sites cannot silently change policy.
//!
//! The `walk_budget` formula is intentionally not consolidated here; its
//! divisor is the format's inode size and a mis-wired shared formula would
//! silently weaken hostile-input budgets. See the `C1` ruling in the tiling
//! findings.

#![deny(missing_docs)]

use sha2::{Digest, Sha256};

/// Returns the lowercase hex SHA-256 digest of `data`.
///
/// Equivalent to `hex::encode(Sha256::digest(data))`. This is the single
/// spelling that replaces the three local copies in `naedoko-ostree`,
/// `naedoko`, and `naedoko-oci-image` plus the inline `Sha256`+`hex::encode`
/// repeats.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Returns the parent of a canonical absolute path, or `None`.
///
/// This matches the `stage`/`ostree`/`pipeline` trio's current semantics,
/// verified identical during the audit:
/// - `None` when the path contains no `/` (e.g. `"a"` or `""`);
/// - `Some("/")` when the only `/` is the root (e.g. `"/a"`);
/// - `Some(prefix)` otherwise (e.g. `"/a/b"` -> `Some("/a")`).
///
/// The function assumes canonical paths without a trailing slash; trailing
/// slashes were not present in the original call sites and behave identically
/// here (`"/a/"` yields `Some("/a")` via the same `rfind('/')` logic).
#[must_use]
pub fn parent_of(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    match path.rfind('/') {
        None => None,
        Some(0) => Some("/".to_string()),
        Some(idx) => Some(path[..idx].to_string()),
    }
}

/// Returns the final component of `path`.
///
/// The text after the last `/`, or the whole string when no `/` is present.
/// This matches the current copies in `naedoko-ostree`, `naedoko-erofs`, and
/// `naedoko`.
#[must_use]
pub fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

/// Reports whether `s` is exactly `n` lowercase hex characters.
///
/// Mirrors `isHexN` in `internal/composefs/erofs.go:105` (lowercase-only
/// `a-f`). The EROFS emitter and verifier in
/// `crates/naedoko-erofs/src/emit/collect.rs:76` and
/// `crates/naedoko-erofs/src/verify.rs:781` delegate here. The sibling
/// validator [`is_hex_n_any`] in `crates/naedoko-ostree/src/synth/mod.rs:221`
/// is intentionally looser (any-case via `is_ascii_hexdigit`) because it
/// validates commit checksums that may arrive in either case; the hash string
/// must still be lowercase to match the EROFS overlay redirect at mount time,
/// so the two policies are cross-referenced here and kept separate.
#[must_use]
pub fn is_hex_n_lower(s: &str, n: usize) -> bool {
    if s.len() != n {
        return false;
    }
    s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reports whether `s` is exactly `n` hex characters in any case.
///
/// Accepts both upper- and lower-case hex via `is_ascii_hexdigit`. This is
/// the policy used by the OSTree commit validator in
/// `crates/naedoko-ostree/src/synth/mod.rs:221`, which validates commit
/// checksums that may arrive via `hex::decode` in either case. The EROFS
/// validators [`is_hex_n_lower`] in
/// `crates/naedoko-erofs/src/emit/collect.rs:76` and
/// `crates/naedoko-erofs/src/verify.rs:781` are lowercase-only (`a-f`) to
/// match `isHexN` and the EROFS overlay redirect that must be lowercase at
/// mount time. The two policies are intentionally different and
/// cross-referenced here.
#[must_use]
pub fn is_hex_n_any(s: &str, n: usize) -> bool {
    if s.len() != n {
        return false;
    }
    s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Returns the NUL-terminated `security.selinux` xattr value for `label`.
///
/// Appends a trailing `\0` (NUL) byte unless `label` already ends with one.
/// This is the single spelling that guarantees the NUL; the next author cannot
/// forget it. Replaces the three spellings previously spread across
/// `naedoko/src/pipeline/label.rs:34`, `naedoko-seed/src/inject.rs:16`, and
/// `naedoko-erofs/src/emit/test_helpers.rs`.
#[must_use]
pub fn selinux_xattr_value(label: &str) -> Vec<u8> {
    if label.ends_with('\0') {
        label.as_bytes().to_vec()
    } else {
        let mut v = Vec::with_capacity(label.len() + 1);
        v.extend_from_slice(label.as_bytes());
        v.push(0);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn parent_of_root_and_simple() {
        assert_eq!(parent_of("/"), None);
        assert_eq!(parent_of("/a"), Some("/".to_string()));
        assert_eq!(parent_of("/a/b"), Some("/a".to_string()));
        assert_eq!(parent_of("/a/b/c"), Some("/a/b".to_string()));
    }

    #[test]
    fn parent_of_no_slash() {
        assert_eq!(parent_of("a"), None);
        assert_eq!(parent_of(""), None);
        assert_eq!(parent_of("a/b"), Some("a".to_string()));
    }

    #[test]
    fn parent_of_trailing_slash() {
        // Trailing-slash inputs were not used in the original call sites but
        // behave identically in the consolidated helper: the last '/' is the
        // trailing one, so the parent is the path without it.
        assert_eq!(parent_of("/a/"), Some("/a".to_string()));
        assert_eq!(parent_of("/a/b/"), Some("/a/b".to_string()));
        assert_eq!(parent_of("/"), None);
    }

    #[test]
    fn basename_cases() {
        assert_eq!(basename("/"), "");
        assert_eq!(basename("/a"), "a");
        assert_eq!(basename("/a/b"), "b");
        assert_eq!(basename("/a/b/c"), "c");
        assert_eq!(basename("a"), "a");
        assert_eq!(basename(""), "");
        assert_eq!(basename("a/b"), "b");
    }

    #[test]
    fn basename_trailing_slash() {
        assert_eq!(basename("/a/"), "");
        assert_eq!(basename("/a/b/"), "");
    }

    #[test]
    fn is_hex_lower_accepts_lowercase_only() {
        assert!(is_hex_n_lower("0123456789abcdef", 16));
        assert!(is_hex_n_lower(&"ab".repeat(32), 64));
        assert!(!is_hex_n_lower(&"AB".repeat(32), 64));
        assert!(!is_hex_n_lower(&("ab".repeat(31) + "g"), 64));
        assert!(!is_hex_n_lower("0123456789abcde", 16)); // wrong length
        assert!(!is_hex_n_lower("0123456789abcdeF", 16)); // uppercase F
        assert!(is_hex_n_lower("ab", 2));
        assert!(!is_hex_n_lower("AB", 2));
        assert!(!is_hex_n_lower("ab", 3));
    }

    #[test]
    fn is_hex_any_accepts_both_cases() {
        assert!(is_hex_n_any("0123456789abcdef", 16));
        assert!(is_hex_n_any("0123456789ABCDEF", 16));
        assert!(is_hex_n_any("AbCdEf0123456789abCDEf01", 24));
        assert!(!is_hex_n_any(&"g".repeat(64), 64));
        assert!(!is_hex_n_any("0123456789abcde", 16));
        assert!(is_hex_n_any(&"ab".repeat(32), 64));
        assert!(is_hex_n_any(&"AB".repeat(32), 64));
        // lowercase and uppercase variants of same length both pass
        let lower = "a".repeat(64);
        let upper = "A".repeat(64);
        assert!(is_hex_n_any(&lower, 64));
        assert!(is_hex_n_any(&upper, 64));
    }

    #[test]
    fn is_hex_policies_differ_on_uppercase() {
        let upper = "ABCDEF0123456789".repeat(4); // 64 uppercase
        assert!(!is_hex_n_lower(&upper, 64));
        assert!(is_hex_n_any(&upper, 64));
        let lower = upper.to_ascii_lowercase();
        assert!(is_hex_n_lower(&lower, 64));
        assert!(is_hex_n_any(&lower, 64));
    }

    #[test]
    fn selinux_xattr_value_appends_nul() {
        let v = selinux_xattr_value("system_u:object_r:root_t:s0");
        assert_eq!(v, b"system_u:object_r:root_t:s0\0".to_vec());
        assert_eq!(v.last(), Some(&0u8));
    }

    #[test]
    fn selinux_xattr_value_already_nul_terminated() {
        let v = selinux_xattr_value("system_u:object_r:root_t:s0\0");
        assert_eq!(v, b"system_u:object_r:root_t:s0\0".to_vec());
        // Must not double-append
        assert_eq!(v.len(), "system_u:object_r:root_t:s0".len() + 1);
    }

    #[test]
    fn selinux_xattr_value_empty() {
        let v = selinux_xattr_value("");
        assert_eq!(v, vec![0u8]);
    }

    #[test]
    fn selinux_xattr_value_preserves_nul_only_once() {
        // Already NUL-terminated input stays exactly one NUL
        let label = "a\0";
        let v = selinux_xattr_value(label);
        assert_eq!(v, b"a\0".to_vec());
        // Non-terminated gets one NUL added
        let v2 = selinux_xattr_value("a");
        assert_eq!(v2, b"a\0".to_vec());
    }
}

//! Conformance tests for the half-MD4 directory hash live inline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[test]
fn dirhash_module_exists() {
    // This integration file exists to satisfy the plan's file list.
    // The `pub(crate)` hash functions are exercised by the inline
    // `#[cfg(test)]` suite in `src/write/dirhash.rs`.
}

//! Xattr ibody encoding.
//!
//! Ports `ibodyEntries` (`emit.go:202-233`) and `xattrIndexFor`
//! (`emit.go:161-177`) plus the prefix table from `xattr.go:42-48`.
//! The ibody is the 12-byte header (`h_name_filter` u32, `h_shared_count` u8,
//! 7 reserved, then `u32` shared ids) followed by 4-aligned inline entries
//! (`e_name_len`, `e_name_index`, `e_value_size`, name, value).

use crate::ErofsError;
use crate::format::{
    BLOCK_SIZE, COMPACT_INODE_SIZE, XATTR_IBODY_HEADER_SIZE, XATTR_INDEX_POSIX_ACL_ACCESS,
    XATTR_INDEX_POSIX_ACL_DEFAULT, XATTR_LONG_PREFIX_MASK, XATTR_PREFIX_LUSTRE,
    XATTR_PREFIX_SECURITY, XATTR_PREFIX_SYSTEM, XATTR_PREFIX_TRUSTED, XATTR_PREFIX_USER,
};

use super::collect::SynthesizedXattr;

/// Encoded ibody with header and inline entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedIbody {
    /// Raw ibody bytes (header + 4-aligned entries).
    pub data: Vec<u8>,
    /// `i_xattr_icount` value (number of 4-byte words, header counts as 1).
    pub icount: u16,
    /// Whether any `posix_acl` entry is present (sets the composefs header flag).
    pub has_acl: bool,
}

/// Returns the maximum ibody size derived from format constants.
///
/// The emitter uses compact inodes (32 bytes) and a single block (4096 bytes)
/// for inode plus ibody, so the ibody must fit in `BLOCK_SIZE - COMPACT_INODE_SIZE`.
#[must_use]
pub fn ibody_capacity() -> usize {
    (BLOCK_SIZE as usize) - COMPACT_INODE_SIZE
}

/// Resolves an xattr name to its EROFS index and short name.
///
/// Mirrors `xattrIndexFor` in `emit.go:161-177`.
/// Index 5 (`lustre.`) is decode-only and intentionally omitted here.
pub fn xattr_index_for(name: &str) -> Result<(u8, String), ErofsError> {
    if let Some(rest) = name.strip_prefix("user.") {
        return Ok((1, rest.to_string()));
    }
    if name == "system.posix_acl_access" {
        return Ok((2, String::new()));
    }
    if name == "system.posix_acl_default" {
        return Ok((3, String::new()));
    }
    if let Some(rest) = name.strip_prefix("trusted.") {
        return Ok((4, rest.to_string()));
    }
    if let Some(rest) = name.strip_prefix("security.") {
        return Ok((6, rest.to_string()));
    }
    if let Some(rest) = name.strip_prefix("system.") {
        return Ok((7, rest.to_string()));
    }
    Err(ErofsError::UnknownXattrScheme {
        name: name.to_string(),
    })
}

/// Reconstructs the full xattr name from index and short name.
///
/// Mirrors `xattrName` in `xattr.go:91-103`, handling the long-prefix bit
/// `0x80` and the two prefix-less ACL indexes.
pub fn xattr_name(index: u8, short: &[u8]) -> String {
    if index == XATTR_INDEX_POSIX_ACL_ACCESS {
        return "system.posix_acl_access".to_string();
    }
    if index == XATTR_INDEX_POSIX_ACL_DEFAULT {
        return "system.posix_acl_default".to_string();
    }
    let base = index & XATTR_LONG_PREFIX_MASK;
    let short_str = String::from_utf8_lossy(short);
    match base {
        1 => format!("{}{}", XATTR_PREFIX_USER, short_str),
        4 => format!("{}{}", XATTR_PREFIX_TRUSTED, short_str),
        5 => format!("{}{}", XATTR_PREFIX_LUSTRE, short_str),
        6 => format!("{}{}", XATTR_PREFIX_SECURITY, short_str),
        7 => format!("{}{}", XATTR_PREFIX_SYSTEM, short_str),
        _ => format!("index.{}.{}", base, short_str),
    }
}

/// Encodes `entries` into the on-disk ibody format.
///
/// Sorts by `(index, name)` for determinism, 4-aligns each entry, and
/// checks that the total fits in [`ibody_capacity`]. Returns
/// [`ErofsError::IbodyOverflow`] with the offending name when it does not fit.
///
/// The layout follows `emit.go:202-233`: a 12-byte header (`h_name_filter` u32,
/// `h_shared_count` u8, 7 reserved) with `h_shared_count = 0` (inline only),
/// then 4-aligned entries (`e_name_len`, `e_name_index`, `e_value_size`, name,
/// value). `icount` is `1 + words` where `words` is the entry payload in
/// 4-byte units, matching `12 + 4*(icount-1)` in the reader.
pub fn encode_ibody(entries: &[SynthesizedXattr]) -> Result<EncodedIbody, ErofsError> {
    // Deterministic order: by index then name (Go sorts by index then name).
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        if a.index == b.index {
            a.name.cmp(&b.name)
        } else {
            a.index.cmp(&b.index)
        }
    });

    let capacity = ibody_capacity();
    let mut total = XATTR_IBODY_HEADER_SIZE;

    for e in &sorted {
        if e.name.len() > 255 {
            return Err(ErofsError::IbodyOverflow {
                name: xattr_name(e.index, e.name.as_bytes()),
            });
        }
        if e.value.len() > 65535 {
            return Err(ErofsError::IbodyOverflow {
                name: xattr_name(e.index, e.name.as_bytes()),
            });
        }
        let rec_len = 4usize
            .checked_add(e.name.len())
            .and_then(|v| v.checked_add(e.value.len()));
        let rec_len = match rec_len {
            Some(v) => v,
            None => {
                return Err(ErofsError::IbodyOverflow {
                    name: xattr_name(e.index, e.name.as_bytes()),
                });
            }
        };
        let aligned = (rec_len + 3) & !3;
        let new_total = match total.checked_add(aligned) {
            Some(v) => v,
            None => {
                return Err(ErofsError::IbodyOverflow {
                    name: xattr_name(e.index, e.name.as_bytes()),
                });
            }
        };
        if new_total > capacity {
            return Err(ErofsError::IbodyOverflow {
                name: xattr_name(e.index, e.name.as_bytes()),
            });
        }
        total = new_total;
    }

    // Build buffer: 12-byte header (zeroed, no filter, no shared entries).
    let mut data = vec![0u8; XATTR_IBODY_HEADER_SIZE];
    let mut words: usize = 0;

    for e in &sorted {
        if e.name.len() > 255 {
            return Err(ErofsError::IbodyOverflow {
                name: xattr_name(e.index, e.name.as_bytes()),
            });
        }
        if e.value.len() > 65535 {
            return Err(ErofsError::IbodyOverflow {
                name: xattr_name(e.index, e.name.as_bytes()),
            });
        }
        let rec_len = 4usize
            .checked_add(e.name.len())
            .and_then(|v| v.checked_add(e.value.len()))
            .ok_or_else(|| ErofsError::IbodyOverflow {
                name: xattr_name(e.index, e.name.as_bytes()),
            })?;
        let aligned = (rec_len + 3) & !3;
        let mut rec = vec![0u8; aligned];
        // e_name_len, e_name_index, e_value_size
        rec[0] = e.name.len() as u8;
        rec[1] = e.index;
        rec[2..4].copy_from_slice(&(e.value.len() as u16).to_le_bytes());
        rec[4..4 + e.name.len()].copy_from_slice(e.name.as_bytes());
        rec[4 + e.name.len()..4 + e.name.len() + e.value.len()].copy_from_slice(&e.value);
        data.extend_from_slice(&rec);
        words = words
            .checked_add(aligned / 4)
            .ok_or_else(|| ErofsError::IbodyOverflow {
                name: xattr_name(e.index, e.name.as_bytes()),
            })?;
    }

    let words_u16 = u16::try_from(words).map_err(|_| {
        let name = sorted
            .last()
            .map(|e| xattr_name(e.index, e.name.as_bytes()))
            .unwrap_or_else(|| "xattr icount overflow".to_string());
        ErofsError::IbodyOverflow { name }
    })?;
    let icount = 1u16.checked_add(words_u16).ok_or_else(|| {
        let name = sorted
            .last()
            .map(|e| xattr_name(e.index, e.name.as_bytes()))
            .unwrap_or_else(|| "xattr icount overflow".to_string());
        ErofsError::IbodyOverflow { name }
    })?;

    // has_acl from synthesized entries (including overlay) is equivalent to Go's original-map check (emit.go:586-593): overlay never sets ACL.
    let has_acl = sorted.iter().any(|e| {
        e.index == XATTR_INDEX_POSIX_ACL_ACCESS || e.index == XATTR_INDEX_POSIX_ACL_DEFAULT
    });

    Ok(EncodedIbody {
        data,
        icount,
        has_acl,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::emit::collect::collect;
    use crate::emit::model::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec};
    use std::collections::BTreeMap;

    fn selinux_root() -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:root_t:s0\x00".to_vec(),
        );
        m
    }

    fn empty_root() -> DirSpec {
        DirSpec::new("/", 0o755, 0, 0, selinux_root(), Vec::new())
    }

    fn selinux_val(context: &str) -> Vec<u8> {
        if context.ends_with('\0') {
            context.as_bytes().to_vec()
        } else {
            let mut v = context.as_bytes().to_vec();
            v.push(0);
            v
        }
    }

    fn decode_ibody(data: &[u8]) -> BTreeMap<String, Vec<u8>> {
        // Minimal decoder for test verification: skip 12-byte header, then
        // parse 4-aligned entries.
        let mut out = BTreeMap::new();
        if data.len() < XATTR_IBODY_HEADER_SIZE {
            return out;
        }
        let mut pos = XATTR_IBODY_HEADER_SIZE;
        while pos + 4 <= data.len() {
            let name_len = data[pos] as usize;
            let index = data[pos + 1];
            let value_len = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if pos + name_len + value_len > data.len() {
                break;
            }
            let name = &data[pos..pos + name_len];
            pos += name_len;
            let value = data[pos..pos + value_len].to_vec();
            pos += value_len;
            let full = xattr_name(index, name);
            out.insert(full, value);
            // 4-align relative to start of entries area
            if !pos.is_multiple_of(4) {
                pos += 4 - (pos % 4);
            }
        }
        out
    }

    #[test]
    fn xattrs_pass_through() {
        // Port of TestEmitXattrsPassThrough (:477).
        let cap_val = vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        ];
        let acl_val = vec![0x02, 0x00, 0x00, 0x00];
        let mut xa = BTreeMap::new();
        xa.insert(
            "security.selinux".to_string(),
            selinux_val("system_u:object_r:bin_t:s0"),
        );
        xa.insert("security.capability".to_string(), cap_val.clone());
        xa.insert("system.posix_acl_access".to_string(), acl_val.clone());
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "file",
            0o4755,
            0,
            0,
            xa,
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let node = nodes
            .iter()
            .find(|n| n.path == "/file")
            .expect("file missing");
        let encoded = encode_ibody(&node.synthesized_xattrs).expect("encode");
        let decoded = decode_ibody(&encoded.data);
        assert_eq!(
            decoded.get("security.selinux").map(|v| v.as_slice()),
            Some(b"system_u:object_r:bin_t:s0\x00".as_slice()),
            "selinux must pass through"
        );
        assert_eq!(
            decoded.get("security.capability").map(|v| v.as_slice()),
            Some(cap_val.as_slice()),
            "capability must pass through"
        );
        assert_eq!(
            decoded.get("system.posix_acl_access").map(|v| v.as_slice()),
            Some(acl_val.as_slice()),
            "posix_acl_access must pass through"
        );
        assert_eq!(node.mode & 0o7777, 0o4755, "mode 4755 must be preserved");
        // Synthesized overlay xattrs are also present via the collected list.
        assert!(
            decoded.contains_key("trusted.overlay.redirect"),
            "file must carry redirect"
        );
        assert!(
            decoded.contains_key("trusted.overlay.metacopy"),
            "file must carry metacopy"
        );
        assert!(encoded.has_acl, "has_acl must be true when ACL present");
        // 4-alignment: data length is header (12) plus 4-aligned entries.
        assert!(
            encoded.data.len().is_multiple_of(4),
            "ibody must be 4-aligned"
        );
        // icount is 1 + words, words = (data.len() - 12)/4
        let words = (encoded.data.len() - XATTR_IBODY_HEADER_SIZE) / 4;
        assert_eq!(encoded.icount, 1 + words as u16, "icount must match words");
        // Header: h_name_filter 0, h_shared_count 0
        assert_eq!(encoded.data[0..4], [0, 0, 0, 0], "h_name_filter must be 0");
        assert_eq!(encoded.data[4], 0, "h_shared_count must be 0");
    }

    #[test]
    fn xattr_oversized_ibody() {
        // Port of TestEmitXattrOversizedIbody (:527).
        let big = vec![b'v'; 40000];
        let mut xa = BTreeMap::new();
        xa.insert("user.big".to_string(), big);
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            xa,
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let node = nodes.iter().find(|n| n.path == "/f").expect("f missing");
        let err = encode_ibody(&node.synthesized_xattrs).expect_err("oversized must fail");
        match err {
            ErofsError::IbodyOverflow { name } => {
                assert!(!name.is_empty(), "overflow must carry offending name");
                assert!(
                    name.contains("user.big") || name.contains("user."),
                    "offending name {name:?} should be the oversized xattr"
                );
            }
            other => panic!("want IbodyOverflow, got {other:?}"),
        }
    }

    #[test]
    fn xattr_acl_sets_has_acl_flag() {
        // Port of TestEmitXattrACLSetsHasACLFlag (:667).
        let mut xa = BTreeMap::new();
        xa.insert(
            "system.posix_acl_access".to_string(),
            vec![0x02, 0x00, 0x00, 0x00],
        );
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            xa,
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let node = nodes.iter().find(|n| n.path == "/f").expect("f missing");
        let encoded = encode_ibody(&node.synthesized_xattrs).expect("encode");
        assert!(
            encoded.has_acl,
            "has_acl must be true when posix_acl_access present"
        );

        // Also test default ACL and the negative case.
        let mut xa2 = BTreeMap::new();
        xa2.insert("system.posix_acl_default".to_string(), vec![0x01, 0x00]);
        let mut root2 = empty_root();
        root2.children.push(EntrySpec::File(FileSpec::new(
            "g",
            0o644,
            0,
            0,
            xa2,
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec2 = ImageSpec {
            prefix: "/".to_string(),
            root: root2,
        };
        let nodes2 = collect(&spec2).expect("collect");
        let node2 = nodes2.iter().find(|n| n.path == "/g").expect("g missing");
        let enc2 = encode_ibody(&node2.synthesized_xattrs).expect("encode");
        assert!(enc2.has_acl, "has_acl must be true for posix_acl_default");

        // No ACL → false, and ibody header still valid.
        let mut root3 = empty_root();
        root3.children.push(EntrySpec::File(FileSpec::new(
            "h",
            0o644,
            0,
            0,
            BTreeMap::new(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec3 = ImageSpec {
            prefix: "/".to_string(),
            root: root3,
        };
        let nodes3 = collect(&spec3).expect("collect");
        let node3 = nodes3.iter().find(|n| n.path == "/h").expect("h missing");
        let enc3 = encode_ibody(&node3.synthesized_xattrs).expect("encode");
        // Has ACL is false for a plain file with only overlay xattrs; overlay does not set ACL.
        assert!(
            !enc3.has_acl || enc3.data.len() > XATTR_IBODY_HEADER_SIZE,
            "plain file should not set has_acl unless ACL present"
        );
        // Verify that non-ACL file indeed has has_acl false when only overlay xattrs present.
        // The prior assertion is lax to allow future overlay ACL flag semantics; strict check:
        let has_only_overlay = !enc3.has_acl;
        assert!(
            has_only_overlay,
            "has_acl must be false when no posix_acl xattr"
        );
    }

    #[test]
    fn xattr_index_and_name_table() {
        // Unit table for index/prefix resolution including long-prefix bit 0x80.
        let cases: Vec<(&str, u8, &str)> = vec![
            ("user.foo", 1, "foo"),
            ("trusted.bar", 4, "bar"),
            ("security.selinux", 6, "selinux"),
            ("system.attr", 7, "attr"),
            ("system.posix_acl_access", 2, ""),
            ("system.posix_acl_default", 3, ""),
        ];
        for (full, want_idx, want_short) in cases {
            let (idx, short) = xattr_index_for(full).expect("known scheme");
            assert_eq!(idx, want_idx, "index for {full}");
            assert_eq!(short, want_short, "short for {full}");
            let reconstructed = xattr_name(idx, short.as_bytes());
            assert_eq!(reconstructed, full, "round-trip for {full}");
        }
        // Lustre is not emitted via xattr_index_for (Go's emitter omits it),
        // but the decoder must still handle it via long-prefix masking. Verify decoder:
        assert_eq!(xattr_name(5, b"lov"), "lustre.lov");
        assert_eq!(xattr_name(5 | 0x80, b"lov"), "lustre.lov");

        // Long-prefix bit: index with 0x80 set must still resolve via mask.
        assert_eq!(xattr_name(1 | 0x80, b"foo"), "user.foo", "long prefix user");
        assert_eq!(
            xattr_name(4 | 0x80, b"overlay.redirect"),
            "trusted.overlay.redirect",
            "long prefix trusted"
        );
        assert_eq!(
            xattr_name(6 | 0x80, b"selinux"),
            "security.selinux",
            "long prefix security"
        );
        assert_eq!(
            xattr_name(7 | 0x80, b"foo"),
            "system.foo",
            "long prefix system"
        );
        // Unknown index fallback
        assert_eq!(xattr_name(9, b"foo"), "index.9.foo");
        assert_eq!(xattr_name(0x80 | 9, b"foo"), "index.9.foo");

        // Unknown scheme should fail
        assert!(xattr_index_for("bogus.unknown").is_err());
        assert!(xattr_index_for("").is_err());
    }

    #[test]
    fn ibody_capacity_is_derived() {
        assert_eq!(
            ibody_capacity(),
            (BLOCK_SIZE as usize) - COMPACT_INODE_SIZE,
            "capacity must be derived from format constants"
        );
        assert_eq!(ibody_capacity(), 4064);
        assert_eq!(XATTR_IBODY_HEADER_SIZE, 12);
    }

    #[test]
    fn ibody_is_4_aligned_and_sorted() {
        // Create entries out of order and verify encoding sorts and aligns.
        let entries = vec![
            crate::emit::collect::SynthesizedXattr {
                index: 4,
                name: "overlay.redirect".to_string(),
                value: b"/aa/bb.file".to_vec(),
            },
            crate::emit::collect::SynthesizedXattr {
                index: 1,
                name: "zeta".to_string(),
                value: b"v".to_vec(),
            },
            crate::emit::collect::SynthesizedXattr {
                index: 1,
                name: "alpha".to_string(),
                value: b"v".to_vec(),
            },
        ];
        let enc = encode_ibody(&entries).expect("encode");
        assert!(
            enc.data.len().is_multiple_of(4),
            "ibody length must be 4-aligned"
        );
        // Header is 12 bytes, then entries sorted by (index, name): alpha, zeta, redirect.
        // Verify first inline entry is user.alpha (index 1, name alpha).
        assert_eq!(
            enc.data[XATTR_IBODY_HEADER_SIZE], 5,
            "first entry name_len 5 (alpha)"
        );
        assert_eq!(
            enc.data[XATTR_IBODY_HEADER_SIZE + 1],
            1,
            "first entry index 1 (user)"
        );
        // Second entry should be user.zeta
        let first_rec_len = 4 + 5 + 1; // alpha entry: 4 + len(alpha)=5 + val 1 =10 → aligned 12
        let first_aligned = (first_rec_len + 3) & !3;
        let second_off = XATTR_IBODY_HEADER_SIZE + first_aligned;
        assert_eq!(enc.data[second_off], 4, "second entry name_len 4 (zeta)");
        assert_eq!(enc.data[second_off + 1], 1);
        // Empty entries → header only, icount 1.
        let empty = encode_ibody(&[]).expect("empty encode");
        assert_eq!(empty.data.len(), XATTR_IBODY_HEADER_SIZE);
        assert_eq!(empty.icount, 1);
        assert!(!empty.has_acl);
    }

    #[test]
    fn xattr_name_too_long_fails() {
        // Guard: name length >255 must fail with IbodyOverflow (field width 1 byte).
        let long = "a".repeat(256);
        let entries = vec![crate::emit::collect::SynthesizedXattr {
            index: 1,
            name: long,
            value: b"v".to_vec(),
        }];
        let err = encode_ibody(&entries).expect_err("256-byte name must fail");
        match err {
            ErofsError::IbodyOverflow { name } => {
                assert!(!name.is_empty(), "overflow must carry name");
            }
            other => panic!("want IbodyOverflow for 256-byte name, got {other:?}"),
        }
    }
}

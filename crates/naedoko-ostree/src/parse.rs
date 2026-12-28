//! OSTree object parsers.
//!
//! The OSTree repository stores commit, dirtree, dirmeta and xattrs-link
//! objects as GVariant-encoded structures. These parsers decode those
//! objects into Rust types. Integer payloads are big-endian per the
//! OSTree spec (uid, gid, mode, timestamp).
//!
//! Behaviour mirrors `internal/ostree/real_objects.go`. The GVariant
//! decoder rejects non-UTF-8 names loudly where Go kept raw bytes.

use std::collections::BTreeMap;

use naedoko_gvariant::{Type, Value, decode};

use crate::decompress::OstreeError;

/// A related object reference in a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatedRef {
    /// Key name.
    pub key: String,
    /// Object hash (64 hex characters).
    pub hash: String,
}

/// Decoded metadata of an OSTree commit.
#[derive(Debug, Clone, PartialEq)]
pub struct CommitInfo<'a> {
    /// Metadata dictionary.
    pub metadata: BTreeMap<&'a str, Value<'a>>,
    /// Parent commit hash, if present.
    pub parent: Option<String>,
    /// Related object references.
    pub related: Vec<RelatedRef>,
    /// Commit subject line.
    pub subject: String,
    /// Commit body.
    pub body: String,
    /// Commit timestamp (seconds since Unix epoch, big-endian `t`).
    pub timestamp: u64,
    /// Root tree hash (64 hex), if 32 bytes stored.
    pub tree_hash: Option<String>,
    /// Root dirmeta hash (64 hex), if 32 bytes stored.
    pub dir_meta_hash: Option<String>,
}

/// Decoded metadata from a dirmeta object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirMeta {
    /// Owning user id.
    pub uid: u32,
    /// Owning group id.
    pub gid: u32,
    /// Permission and type bits.
    pub mode: u32,
    /// Extended attributes (name -> value bytes, verbatim).
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

/// Child of a dirtree entry: either a file or a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeEntryChild {
    /// File entry with content hash.
    File {
        /// Content hash (64 hex).
        hash: String,
    },
    /// Directory entry with tree and meta hashes.
    Dir {
        /// Subdirectory tree hash (64 hex).
        tree_hash: String,
        /// Subdirectory dirmeta hash (64 hex).
        meta_hash: String,
    },
}

/// One entry of a dirtree object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    /// Entry name.
    pub name: String,
    /// Entry child (file or directory).
    pub child: TreeEntryChild,
}

fn bytes_to_sha256_hex(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 32 {
        return None;
    }
    Some(hex::encode(bytes))
}

fn parse_error(kind: &'static str, message: impl Into<String>) -> OstreeError {
    OstreeError::Parse {
        kind,
        message: message.into(),
    }
}

fn value_kind(value: &Value<'_>) -> &'static str {
    match value {
        Value::Bool(_) => "bool",
        Value::Byte(_) => "byte",
        Value::Int16(_) => "int16",
        Value::Uint16(_) => "uint16",
        Value::Int32(_) => "int32",
        Value::Uint32(_) => "uint32",
        Value::Int64(_) => "int64",
        Value::Uint64(_) => "uint64",
        Value::Double(_) => "double",
        Value::Str(_) => "string",
        Value::ObjectPath(_) => "object_path",
        Value::Signature(_) => "signature",
        Value::Tuple(_) => "tuple",
        Value::Bytes(_) => "bytes",
        Value::Array { .. } => "array",
        Value::DictEntry(_, _) => "dict_entry",
        Value::Variant(_) => "variant",
        Value::Maybe(_) => "maybe",
    }
}

/// Parses an OSTree commit object (type `(a{sv}aya(say)sstayay)`).
///
/// # Errors
///
/// Returns an error if the data cannot be decoded or has wrong structure.
pub fn parse_commit(data: &[u8]) -> Result<CommitInfo<'_>, OstreeError> {
    let ty =
        Type::parse("(a{sv}aya(say)sstayay)").map_err(|e| parse_error("commit", e.to_string()))?;
    let value = decode(&ty, data).map_err(|e| parse_error("commit", e.to_string()))?;
    let members = match value {
        Value::Tuple(m) => m,
        _ => return Err(parse_error("commit", "expected tuple")),
    };
    if members.len() < 8 {
        return Err(parse_error(
            "commit",
            format!("commit has only {} members", members.len()),
        ));
    }

    let metadata = {
        let mut map = BTreeMap::new();
        if let Value::Array { items, .. } = &members[0] {
            for item in items {
                if let Value::DictEntry(k, v) = item
                    && let Value::Str(key) = k.as_ref()
                {
                    map.insert(*key, (**v).clone());
                }
            }
        }
        map
    };

    // Parent (ay): present only when 32 bytes
    let parent = match &members[1] {
        Value::Bytes(b) if b.len() == 32 => Some(hex::encode(*b)),
        _ => None,
    };

    // Related: a(say) — skip entries whose child tuple lacks 2 members
    let mut related = Vec::new();
    if let Value::Array { items, .. } = &members[2] {
        for item in items {
            let tuple_members = match item {
                Value::Tuple(m) => m,
                _ => continue,
            };
            if tuple_members.len() != 2 {
                continue;
            }
            let key = match &tuple_members[0] {
                Value::Str(s) => s.to_string(),
                _ => continue,
            };
            let hash_bytes = match &tuple_members[1] {
                Value::Bytes(b) => *b,
                _ => continue,
            };
            let hash = bytes_to_sha256_hex(hash_bytes).unwrap_or_default();
            related.push(RelatedRef { key, hash });
        }
    }

    let subject = match &members[3] {
        Value::Str(s) => s.to_string(),
        _ => String::new(),
    };
    let body = match &members[4] {
        Value::Str(s) => s.to_string(),
        _ => String::new(),
    };

    let timestamp = members[5].u64_be().ok_or_else(|| {
        parse_error(
            "commit",
            format!("timestamp: expected u64, found {}", value_kind(&members[5])),
        )
    })?;

    let tree_hash = match &members[6] {
        Value::Bytes(b) => bytes_to_sha256_hex(b),
        _ => None,
    };

    let dir_meta_hash = match &members[7] {
        Value::Bytes(b) => bytes_to_sha256_hex(b),
        _ => None,
    };

    Ok(CommitInfo {
        metadata,
        parent,
        related,
        subject,
        body,
        timestamp,
        tree_hash,
        dir_meta_hash,
    })
}

/// Parses a dirmeta object (type `(uuua{say})`).
///
/// # Errors
///
/// Returns an error if the data cannot be decoded or has wrong structure.
pub fn parse_dir_meta(data: &[u8]) -> Result<DirMeta, OstreeError> {
    let ty = Type::parse("(uuua{say})").map_err(|e| parse_error("dirmeta", e.to_string()))?;
    let value = decode(&ty, data).map_err(|e| parse_error("dirmeta", e.to_string()))?;
    let members = match value {
        Value::Tuple(m) => m,
        _ => return Err(parse_error("dirmeta", "expected tuple")),
    };
    if members.len() < 4 {
        return Err(parse_error(
            "dirmeta",
            format!("dirmeta has {} members, expected 4", members.len()),
        ));
    }

    let uid = members[0].u32_be().ok_or_else(|| {
        parse_error(
            "dirmeta",
            format!(
                "dirmeta uid: expected u32, found {}",
                value_kind(&members[0])
            ),
        )
    })?;
    let gid = members[1].u32_be().ok_or_else(|| {
        parse_error(
            "dirmeta",
            format!(
                "dirmeta gid: expected u32, found {}",
                value_kind(&members[1])
            ),
        )
    })?;
    let mode = members[2].u32_be().ok_or_else(|| {
        parse_error(
            "dirmeta",
            format!(
                "dirmeta mode: expected u32, found {}",
                value_kind(&members[2])
            ),
        )
    })?;

    let mut xattrs = BTreeMap::new();
    if let Value::Array { items, .. } = &members[3] {
        for item in items {
            let (name, val) = match xattr_entry(item) {
                Some((n, v)) => (n, v),
                None => continue,
            };
            xattrs.insert(name, val);
        }
    }

    Ok(DirMeta {
        uid,
        gid,
        mode,
        xattrs,
    })
}

/// Parses a dirtree object (type `(a(say)a(sayay))`).
///
/// # Errors
///
/// Returns an error if the data cannot be decoded or has wrong structure.
pub fn parse_dir_tree(data: &[u8]) -> Result<Vec<TreeEntry>, OstreeError> {
    let ty = Type::parse("(a(say)a(sayay))").map_err(|e| parse_error("dirtree", e.to_string()))?;
    let value = decode(&ty, data).map_err(|e| parse_error("dirtree", e.to_string()))?;
    let members = match value {
        Value::Tuple(m) => m,
        _ => return Err(parse_error("dirtree", "expected tuple")),
    };
    if members.len() < 2 {
        return Err(parse_error(
            "dirtree",
            format!("dirtree has {} members, expected 2", members.len()),
        ));
    }

    let mut entries = Vec::new();

    // Files: a(say) — skip entries whose hash is not 64 hex
    if let Value::Array { items, .. } = &members[0] {
        for item in items {
            let tuple_members = match item {
                Value::Tuple(m) => m,
                _ => continue,
            };
            if tuple_members.len() != 2 {
                continue;
            }
            let name = match &tuple_members[0] {
                Value::Str(s) => s.to_string(),
                _ => continue,
            };
            let hash_bytes = match &tuple_members[1] {
                Value::Bytes(b) => *b,
                _ => continue,
            };
            let Some(hash) = bytes_to_sha256_hex(hash_bytes) else {
                continue;
            };
            entries.push(TreeEntry {
                name,
                child: TreeEntryChild::File { hash },
            });
        }
    }

    // Directories: a(sayay) — skip where either hash is not 64 hex
    if let Value::Array { items, .. } = &members[1] {
        for item in items {
            let tuple_members = match item {
                Value::Tuple(m) => m,
                _ => continue,
            };
            if tuple_members.len() != 3 {
                continue;
            }
            let name = match &tuple_members[0] {
                Value::Str(s) => s.to_string(),
                _ => continue,
            };
            let tree_bytes = match &tuple_members[1] {
                Value::Bytes(b) => *b,
                _ => continue,
            };
            let meta_bytes = match &tuple_members[2] {
                Value::Bytes(b) => *b,
                _ => continue,
            };
            let Some(tree_hash) = bytes_to_sha256_hex(tree_bytes) else {
                continue;
            };
            let Some(meta_hash) = bytes_to_sha256_hex(meta_bytes) else {
                continue;
            };
            entries.push(TreeEntry {
                name,
                child: TreeEntryChild::Dir {
                    tree_hash,
                    meta_hash,
                },
            });
        }
    }

    Ok(entries)
}

/// Parses a file-xattrs-link object (type `a{say}`).
///
/// # Errors
///
/// Returns an error if the data cannot be decoded.
pub fn parse_xattrs_link(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, OstreeError> {
    let ty = Type::parse("a{say}").map_err(|e| parse_error("xattrs-link", e.to_string()))?;
    let value = decode(&ty, data).map_err(|e| parse_error("xattrs-link", e.to_string()))?;

    let items = match value {
        Value::Array { items, .. } => items,
        _ => return Err(parse_error("xattrs-link", "expected array")),
    };

    let mut xattrs = BTreeMap::new();
    for item in items {
        let (name, val) = match xattr_entry(&item) {
            Some((n, v)) => (n, v),
            None => continue,
        };
        xattrs.insert(name, val);
    }

    Ok(xattrs)
}

/// Decodes one `a{say}` / `a(ayay)` xattr entry.
///
/// For `a{say}` dict entries the key is `Str` (NUL already stripped).
/// For `a(ayay)` tuple entries both parts are `Bytes` with trailing NUL.
/// In both cases one trailing NUL is trimmed from the name, an empty name
/// after trim is skipped, and values are verbatim bytes.
fn xattr_entry(value: &Value<'_>) -> Option<(String, Vec<u8>)> {
    match value {
        Value::DictEntry(k, v) => {
            let name = match k.as_ref() {
                Value::Str(s) => {
                    if s.is_empty() {
                        return None;
                    }
                    s.to_string()
                }
                Value::Bytes(b) => {
                    let trimmed = trim_one_nul(b);
                    if trimmed.is_empty() {
                        return None;
                    }
                    match std::str::from_utf8(trimmed) {
                        Ok(s) => s.to_string(),
                        Err(_) => return None,
                    }
                }
                _ => return None,
            };
            let val = match v.as_ref() {
                Value::Bytes(b) => b.to_vec(),
                _ => return None,
            };
            Some((name, val))
        }
        Value::Tuple(members) => {
            if members.len() < 2 {
                return None;
            }
            let name_bytes: &[u8] = match &members[0] {
                Value::Bytes(b) => b,
                Value::Str(s) => s.as_bytes(),
                _ => return None,
            };
            let trimmed = trim_one_nul(name_bytes);
            if trimmed.is_empty() {
                return None;
            }
            let name = match std::str::from_utf8(trimmed) {
                Ok(s) => s.to_string(),
                Err(_) => return None,
            };
            let val = match &members[1] {
                Value::Bytes(b) => b.to_vec(),
                _ => return None,
            };
            Some((name, val))
        }
        _ => None,
    }
}

fn trim_one_nul(bytes: &[u8]) -> &[u8] {
    if !bytes.is_empty() && bytes[bytes.len() - 1] == 0 {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    }
}

/// Reads a string/numeric metadata value, porting Go's `MetadataString`.
///
/// For a variant wrapping a basic string, returns the string. For a
/// variant wrapping an array of basics, joins with spaces. Otherwise
/// returns the `<kind>` rendering. Missing key yields `""`.
///
/// # Divergence from Go
///
/// Go's `MetadataString` renders non-string values from raw wire bytes:
/// the variant's `Inner.Str` holds `string(rawBytes)`, so a `b` true
/// renders as `"\x01"`, integers render as their little-endian raw bytes
/// as a string, and an `ay` renders as a per-byte `Str` join of its
/// `y` elements. Rust instead renders `b` as `"true"`/`"false"`,
/// integers via `from_le_bytes` decoded to their decimal form, and `ay`
/// via lossy UTF-8. For variant-wrapped composites Go prints
/// `"<tuple>"` (its `Kind` for dict-entry tuples) while Rust prints
/// `"<dict_entry>"` (its `Value::DictEntry` variant). This divergence
/// is intentional: Go's production consumers read strings (which match)
/// and read booleans through `Inner.Bool`, not through `MetadataString`,
/// so the byte renderings serve no consumer.
#[must_use]
pub fn metadata_string<'a>(metadata: &BTreeMap<&'a str, Value<'a>>, key: &str) -> String {
    let Some(entry) = metadata.get(key) else {
        return String::new();
    };
    // Entries are Variant-wrapped values from a{sv}
    if let Value::Variant(inner) = entry {
        match inner.as_ref() {
            Value::Str(s) => return (*s).to_string(),
            Value::ObjectPath(s) => return (*s).to_string(),
            Value::Signature(s) => return (*s).to_string(),
            Value::Bool(b) => return b.to_string(),
            Value::Byte(b) => return b.to_string(),
            Value::Int16(raw) => return i16::from_le_bytes(*raw).to_string(),
            Value::Uint16(raw) => return u16::from_le_bytes(*raw).to_string(),
            Value::Int32(raw) => return i32::from_le_bytes(*raw).to_string(),
            Value::Uint32(raw) => return u32::from_le_bytes(*raw).to_string(),
            Value::Int64(raw) => return i64::from_le_bytes(*raw).to_string(),
            Value::Uint64(raw) => return u64::from_le_bytes(*raw).to_string(),
            Value::Double(d) => return format!("{d}"),
            Value::Bytes(b) => return String::from_utf8_lossy(b).to_string(),
            Value::Array { items, .. } => {
                let mut parts = Vec::new();
                for item in items {
                    match item {
                        Value::Str(s) => parts.push((*s).to_string()),
                        Value::ObjectPath(s) => parts.push((*s).to_string()),
                        Value::Signature(s) => parts.push((*s).to_string()),
                        Value::Bool(b) => parts.push(b.to_string()),
                        Value::Byte(b) => parts.push(b.to_string()),
                        Value::Int16(raw) => parts.push(i16::from_le_bytes(*raw).to_string()),
                        Value::Uint16(raw) => parts.push(u16::from_le_bytes(*raw).to_string()),
                        Value::Int32(raw) => parts.push(i32::from_le_bytes(*raw).to_string()),
                        Value::Uint32(raw) => parts.push(u32::from_le_bytes(*raw).to_string()),
                        Value::Int64(raw) => parts.push(i64::from_le_bytes(*raw).to_string()),
                        Value::Uint64(raw) => parts.push(u64::from_le_bytes(*raw).to_string()),
                        Value::Double(d) => parts.push(format!("{d}")),
                        _ => {}
                    }
                }
                return parts.join(" ");
            }
            other => {
                let kind = value_kind(other);
                return format!("<{kind}>");
            }
        }
    }
    match entry {
        Value::Str(s) => s.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use naedoko_gvariant::{Type, Value, encode};

    use super::*;

    fn golden_bytes(name: &str) -> Vec<u8> {
        let path = format!("{}/testdata/golden/{name}.gv", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    #[test]
    fn parse_dir_meta_root() {
        let data = golden_bytes("DirMetaRoot");
        let m = parse_dir_meta(&data).unwrap();
        assert_eq!(m.uid, 0);
        assert_eq!(m.gid, 0);
        assert_eq!(m.mode, 0o40755);
        assert!(m.xattrs.is_empty(), "want no xattrs, got {:?}", m.xattrs);
    }

    #[test]
    fn parse_dir_meta_etc() {
        let data = golden_bytes("DirMetaEtc");
        let m = parse_dir_meta(&data).unwrap();
        assert_eq!(m.mode, 0o40750);
        let got = m
            .xattrs
            .get("security.selinux")
            .expect("want security.selinux");
        assert_eq!(got, b"system_u:object_r:etc_t:s0\0");
    }

    #[test]
    fn parse_dir_meta_empty_is_root() {
        let data = golden_bytes("DirMetaEmpty");
        let m = parse_dir_meta(&data).unwrap();
        assert_eq!(m.uid, 0);
        assert_eq!(m.gid, 0);
        assert_eq!(m.mode, 0o40755);
        assert!(m.xattrs.is_empty());
    }

    #[test]
    fn parse_dir_tree_root() {
        let data = golden_bytes("DirTreeRoot");
        let entries = parse_dir_tree(&data).unwrap();
        assert_eq!(entries.len(), 4, "want 4 entries, got {entries:?}");
        let by_name: std::collections::BTreeMap<String, &TreeEntry> =
            entries.iter().map(|e| (e.name.clone(), e)).collect();

        let a = by_name["a.txt"];
        match &a.child {
            TreeEntryChild::File { hash } => {
                assert_eq!(
                    hash,
                    "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495"
                );
            }
            TreeEntryChild::Dir { .. } => panic!("a.txt parsed as directory"),
        }

        let link = by_name["link.txt"];
        match &link.child {
            TreeEntryChild::File { hash } => {
                assert_eq!(
                    hash,
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                );
            }
            _ => panic!("link.txt should be file"),
        }

        let etc = by_name["etc"];
        match &etc.child {
            TreeEntryChild::Dir {
                tree_hash,
                meta_hash,
            } => {
                assert_eq!(
                    tree_hash,
                    "dc2bdaf3ea4cad2e41ed0f768ae58bb3f0b3094eaaaef9c5b8670732633eb2f8"
                );
                assert_eq!(
                    meta_hash,
                    "7782de1155d1ff7bb505f54018dea4a6c0ca026a2504d7a83a61244ada406202"
                );
            }
            _ => panic!("etc should be directory"),
        }

        let empty = by_name["empty"];
        match &empty.child {
            TreeEntryChild::Dir {
                tree_hash,
                meta_hash,
            } => {
                assert_eq!(
                    tree_hash,
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
                );
                assert_eq!(
                    meta_hash,
                    "446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488"
                );
            }
            _ => panic!("empty should be directory"),
        }
    }

    #[test]
    fn parse_dir_tree_etc() {
        let data = golden_bytes("DirTreeEtc");
        let entries = parse_dir_tree(&data).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "passwd");
        match &entries[0].child {
            TreeEntryChild::File { hash } => {
                assert_eq!(
                    hash,
                    "e787b373a74594b33b77892a903647d7a6cf519d427a0b0790e11be4482696e0"
                );
            }
            _ => panic!("passwd should be file"),
        }
    }

    #[test]
    fn parse_dir_tree_empty() {
        let data = golden_bytes("DirTreeEmpty");
        let entries = parse_dir_tree(&data).unwrap();
        assert!(entries.is_empty(), "got {} entries, want 0", entries.len());
    }

    #[test]
    fn parse_commit_real() {
        let data = golden_bytes("Commit");
        let c = parse_commit(&data).unwrap();
        assert_eq!(c.subject, "Test commit");
        assert_eq!(c.body, "Body line one\nBody line two");
        assert_eq!(c.timestamp, 0x1122334455667788);
        assert_eq!(
            c.tree_hash.as_deref().unwrap(),
            "ba45b2d81bb4f185db4c937c2bc5fad8a9372b06db845f9ceb04d88b28c7b1d3"
        );
        assert_eq!(
            c.dir_meta_hash.as_deref().unwrap(),
            "446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488"
        );
        assert!(c.parent.is_none(), "parent = {:?}, want None", c.parent);
        assert_eq!(c.related.len(), 1);
        assert_eq!(c.related[0].key, "example.related");
        assert_eq!(
            c.related[0].hash,
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        );

        let version = metadata_string(&c.metadata, "version");
        assert_eq!(version, "45.20261216.1");
        let bootable = metadata_string(&c.metadata, "ostree.bootable");
        // Rust renders b true as "true"; Go would render "\x01" here. The
        // divergence is recorded in metadata_string's rustdoc; production
        // consumers read booleans through Inner.Bool, not MetadataString.
        assert_eq!(bootable, "true");
    }

    #[test]
    fn parse_xattrs_link_atxt() {
        let data = golden_bytes("XattrsLinkATxt");
        let xattrs = parse_xattrs_link(&data).unwrap();
        let got = xattrs
            .get("security.selinux")
            .expect("want security.selinux");
        assert_eq!(got, b"system_u:object_r:usr_t:s0\0");
    }

    #[test]
    fn gvariant_fixture_round_trip() {
        // Build a commit through naedoko_gvariant::encode with a hand-built Value,
        // retires the Go gvfixtures builder.
        let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();

        // Metadata: a{sv} with one version string entry
        let meta_entries = Value::Array {
            element: Type::parse("{sv}").unwrap(),
            items: vec![Value::DictEntry(
                Box::new(Value::Str("version")),
                Box::new(Value::Variant(Box::new(Value::Str("1.0")))),
            )],
        };
        let parent = Value::Bytes(&[]);
        let related = Value::Array {
            element: Type::parse("(say)").unwrap(),
            items: Vec::new(),
        };
        let subject = Value::Str("");
        let body = Value::Str("");
        let timestamp = Value::Uint64(0x0102030405060708u64.to_be_bytes());
        let tree_hash_bytes = vec![0xaa; 32];
        let meta_hash_bytes = vec![0xbb; 32];
        let tree = Value::Bytes(&tree_hash_bytes);
        let dirmeta = Value::Bytes(&meta_hash_bytes);

        let value = Value::Tuple(vec![
            meta_entries,
            parent,
            related,
            subject,
            body,
            timestamp,
            tree,
            dirmeta,
        ]);

        let encoded = encode(&ty, &value).unwrap();
        let info = parse_commit(&encoded).unwrap();

        assert_eq!(info.timestamp, 0x0102030405060708);
        assert_eq!(info.tree_hash.as_deref().unwrap(), "aa".repeat(32));
        assert_eq!(info.dir_meta_hash.as_deref().unwrap(), "bb".repeat(32));
        assert_eq!(metadata_string(&info.metadata, "version"), "1.0");
    }

    #[test]
    fn metadata_string_missing_key_is_empty() {
        let map: BTreeMap<&str, Value<'_>> = BTreeMap::new();
        assert_eq!(metadata_string(&map, "missing"), "");
    }

    #[test]
    fn metadata_string_array_joined_with_spaces() {
        let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();
        // Simulate variant wrapping array of strings
        let inner_array = Value::Array {
            element: Type::parse("s").unwrap(),
            items: vec![Value::Str("a"), Value::Str("b")],
        };
        let entries = Value::Array {
            element: Type::parse("{sv}").unwrap(),
            items: vec![Value::DictEntry(
                Box::new(Value::Str("key")),
                Box::new(Value::Variant(Box::new(inner_array))),
            )],
        };
        let value = Value::Tuple(vec![
            entries,
            Value::Bytes(&[]),
            Value::Array {
                element: Type::parse("(say)").unwrap(),
                items: Vec::new(),
            },
            Value::Str(""),
            Value::Str(""),
            Value::Uint64(0u64.to_be_bytes()),
            Value::Bytes(&[]),
            Value::Bytes(&[]),
        ]);
        let encoded = encode(&ty, &value).unwrap();
        let info = parse_commit(&encoded).unwrap();
        assert_eq!(metadata_string(&info.metadata, "key"), "a b");
    }

    #[test]
    fn parse_non_utf8_name_fails_loudly() {
        // Build a valid dirtree, flip one name byte to 0xff so the name is
        // non-UTF-8, and assert the decoder rejects it as OstreeError::Parse
        // with kind "dirtree".
        let ty = Type::parse("(a(say)a(sayay))").unwrap();
        let fake_hash = vec![0x11; 32];
        let files = Value::Array {
            element: Type::parse("(say)").unwrap(),
            items: vec![Value::Tuple(vec![
                Value::Str("hello"),
                Value::Bytes(&fake_hash),
            ])],
        };
        let dirs = Value::Array {
            element: Type::parse("(sayay)").unwrap(),
            items: Vec::new(),
        };
        let value = Value::Tuple(vec![files, dirs]);
        let mut encoded = encode(&ty, &value).unwrap();
        // The encoded bytes contain "hello\0" for the s field; flip one byte
        // to 0xff to make the name non-UTF-8.
        if let Some(pos) = encoded.windows(b"hello".len()).position(|w| w == b"hello") {
            encoded[pos] = 0xff;
        } else {
            panic!("name bytes not found in encoded dirtree");
        }
        let err = parse_dir_tree(&encoded).unwrap_err();
        assert!(
            matches!(&err, OstreeError::Parse { kind, .. } if *kind == "dirtree"),
            "want OstreeError::Parse with kind \"dirtree\", got {err:?}",
        );
    }

    #[test]
    fn parse_garbage_bytes_fails() {
        let err = parse_dir_tree(&[0xff, 0xff, 0xff]).unwrap_err();
        assert!(
            matches!(&err, OstreeError::Parse { kind, .. } if *kind == "dirtree"),
            "want OstreeError::Parse with kind \"dirtree\" for garbage bytes, got {err:?}",
        );
    }

    #[test]
    fn parse_commit_related_non32_byte_hash_empty() {
        let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();
        let related = Value::Array {
            element: Type::parse("(say)").unwrap(),
            items: vec![Value::Tuple(vec![
                Value::Str("example.related"),
                Value::Bytes(&[0x01, 0x02, 0x03]),
            ])],
        };
        let value = Value::Tuple(vec![
            Value::Array {
                element: Type::parse("{sv}").unwrap(),
                items: Vec::new(),
            },
            Value::Bytes(&[]),
            related,
            Value::Str("subject"),
            Value::Str("body"),
            Value::Uint64(0u64.to_be_bytes()),
            Value::Bytes(&[]),
            Value::Bytes(&[]),
        ]);
        let encoded = encode(&ty, &value).unwrap();
        let info = parse_commit(&encoded).unwrap();
        assert_eq!(
            info.related.len(),
            1,
            "want 1 related entry, got {:?}",
            info.related
        );
        assert_eq!(info.related[0].key, "example.related");
        assert_eq!(
            info.related[0].hash, "",
            "non-32-byte ay must yield empty hash (Go parity: bytesToSHA256Hex returns \"\" and entry is still appended)"
        );
    }
}

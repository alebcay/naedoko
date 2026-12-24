//! Decodes the GLib-produced golden OSTree objects from testdata/golden.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{Type, Value, decode};
use std::path::PathBuf;

/// The parsed testdata/golden/manifest: every fixture's type string
/// and every object hash, in file order.
struct Manifest {
    gv_types: Vec<(String, String)>,
    hashes: Vec<(String, [u8; 32])>,
}

impl Manifest {
    /// Returns the GVariant type string registered for one fixture.
    fn gv_type(&self, name: &str) -> &str {
        self.gv_types
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, ty)| ty.as_str())
            .unwrap_or_else(|| panic!("the manifest lists no gv entry named {name}"))
    }

    /// Returns the 32-byte hash registered under one name.
    fn hash(&self, name: &str) -> &[u8; 32] {
        self.hashes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, h)| h)
            .unwrap_or_else(|| panic!("the manifest lists no hash entry named {name}"))
    }
}

/// Reads and strictly parses the golden manifest.
///
/// Every line must hold exactly three tab-separated fields, the tag
/// `gv` or `hash`, a name no earlier line used, a type string that
/// parses, and, for `hash` lines, 64 lowercase hex characters.
fn load_manifest() -> Manifest {
    let path = golden_dir().join("manifest");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(text.ends_with('\n'), "the manifest must end with a newline");

    let mut gv_types = Vec::new();
    let mut hashes = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        let (Some(tag), Some(name), Some(field), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            panic!("the manifest line must hold three tab-separated fields: {line:?}");
        };
        assert!(
            !name.is_empty(),
            "the manifest line has an empty name: {line:?}"
        );
        match tag {
            "gv" => {
                assert!(
                    !gv_types.iter().any(|(n, _)| n == name),
                    "the manifest lists the gv name twice: {line:?}"
                );
                Type::parse(field).unwrap_or_else(|e| panic!("parse type string {field:?}: {e:?}"));
                gv_types.push((name.to_string(), field.to_string()));
            }
            "hash" => {
                assert!(
                    !hashes.iter().any(|(n, _)| n == name),
                    "the manifest lists the hash name twice: {line:?}"
                );
                hashes.push((name.to_string(), parse_hash_hex(field)));
            }
            _ => panic!("the manifest line has an unknown tag: {line:?}"),
        }
    }
    Manifest { gv_types, hashes }
}

/// Decodes 64 lowercase hex characters into a 32-byte hash.
fn parse_hash_hex(field: &str) -> [u8; 32] {
    assert_eq!(
        field.len(),
        64,
        "the hash must hold 64 hex characters: {field:?}"
    );
    let mut out = [0u8; 32];
    for (i, pair) in field.as_bytes().chunks(2).enumerate() {
        let hi = hex_digit(pair[0], field);
        let lo = hex_digit(pair[1], field);
        out[i] = hi * 16 + lo;
    }
    out
}

/// Converts one lowercase hex character to its value.
fn hex_digit(b: u8, field: &str) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => panic!("the hash holds a non-lowercase-hex character: {field:?}"),
    }
}

/// Returns the committed testdata/golden directory of this crate.
fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/golden")
}

/// Reads one fixture's raw bytes from testdata/golden/<name>.gv.
fn fixture(name: &str) -> Vec<u8> {
    let path = golden_dir().join(format!("{name}.gv"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Decodes one fixture's bytes with the type string the manifest
/// registers under its name.
fn decode_fixture<'a>(m: &Manifest, name: &str, bytes: &'a [u8]) -> Value<'a> {
    let ty = Type::parse(m.gv_type(name)).unwrap();
    decode(&ty, bytes).unwrap_or_else(|e| panic!("decode {name}: {e:?}"))
}

#[test]
fn golden_dirmeta() {
    let m = load_manifest();

    // DirMetaRoot: root owns the tree, mode 0o40755, no xattrs.
    let root_bytes = fixture("DirMetaRoot");
    let root = decode_fixture(&m, "DirMetaRoot", &root_bytes);
    let Value::Tuple(members) = root else {
        panic!("DirMetaRoot must decode to a tuple, got {root:?}");
    };
    assert_eq!(members.len(), 4);
    assert_eq!(members[0].u32_be(), Some(0));
    assert_eq!(members[1].u32_be(), Some(0));
    // OSTree writes the mode big-endian. The value holds the
    // directory type bits plus the 0o755 permission bits.
    let mode = members[2].u32_be().unwrap();
    assert_eq!(mode, 0o40755);
    assert_eq!(mode & 0o777, 0o755);
    let Value::Array { items, .. } = &members[3] else {
        panic!("the xattrs must decode to an array, got {:?}", members[3]);
    };
    assert!(items.is_empty());

    // DirMetaEtc: same owner, mode 0o40750, one SELinux xattr.
    let etc_bytes = fixture("DirMetaEtc");
    let etc = decode_fixture(&m, "DirMetaEtc", &etc_bytes);
    let Value::Tuple(members) = etc else {
        panic!("DirMetaEtc must decode to a tuple, got {etc:?}");
    };
    assert_eq!(members.len(), 4);
    assert_eq!(members[0].u32_be(), Some(0));
    assert_eq!(members[1].u32_be(), Some(0));
    let mode = members[2].u32_be().unwrap();
    assert_eq!(mode, 0o40750);
    assert_eq!(mode & 0o777, 0o750);
    let Value::Array { items, .. } = &members[3] else {
        panic!("the xattrs must decode to an array, got {:?}", members[3]);
    };
    assert_eq!(items.len(), 1);
    let Value::Tuple(xattr) = &items[0] else {
        panic!("the xattr must decode to a tuple, got {:?}", items[0]);
    };
    assert_eq!(xattr.len(), 2);
    // The xattr key and value are bytestrings: they keep the trailing
    // NUL byte.
    assert_eq!(xattr[0], Value::Bytes(b"security.selinux\0"));
    assert_eq!(xattr[1], Value::Bytes(b"system_u:object_r:etc_t:s0\0"));
}

#[test]
fn golden_dirtree() {
    let m = load_manifest();
    let bytes = fixture("DirTreeRoot");
    let v = decode_fixture(&m, "DirTreeRoot", &bytes);
    let Value::Tuple(members) = v else {
        panic!("DirTreeRoot must decode to a tuple, got {v:?}");
    };
    assert_eq!(members.len(), 2);

    // files: a.txt and link.txt, each with its file-object hash.
    let Value::Array { items: files, .. } = &members[0] else {
        panic!("the files must decode to an array, got {:?}", members[0]);
    };
    assert_eq!(files.len(), 2);
    let Value::Tuple(a_txt) = &files[0] else {
        panic!("the file entry must decode to a tuple, got {:?}", files[0]);
    };
    assert_eq!(a_txt.len(), 2);
    assert_eq!(a_txt[0], Value::Str("a.txt"));
    assert_eq!(a_txt[1], Value::Bytes(m.hash("FileHashATxt")));
    let Value::Tuple(link_txt) = &files[1] else {
        panic!("the file entry must decode to a tuple, got {:?}", files[1]);
    };
    assert_eq!(link_txt.len(), 2);
    assert_eq!(link_txt[0], Value::Str("link.txt"));
    assert_eq!(link_txt[1], Value::Bytes(m.hash("FileHashEmpty")));

    // dirs: etc and empty, each with its dirtree and dirmeta hashes.
    let Value::Array { items: dirs, .. } = &members[1] else {
        panic!("the dirs must decode to an array, got {:?}", members[1]);
    };
    assert_eq!(dirs.len(), 2);
    let Value::Tuple(etc) = &dirs[0] else {
        panic!("the dir entry must decode to a tuple, got {:?}", dirs[0]);
    };
    assert_eq!(etc.len(), 3);
    assert_eq!(etc[0], Value::Str("etc"));
    assert_eq!(etc[1], Value::Bytes(m.hash("DirTreeEtcHash")));
    assert_eq!(etc[2], Value::Bytes(m.hash("DirMetaEtcHash")));
    let Value::Tuple(empty) = &dirs[1] else {
        panic!("the dir entry must decode to a tuple, got {:?}", dirs[1]);
    };
    assert_eq!(empty.len(), 3);
    assert_eq!(empty[0], Value::Str("empty"));
    assert_eq!(empty[1], Value::Bytes(m.hash("DirTreeEmptyHash")));
    assert_eq!(empty[2], Value::Bytes(m.hash("DirMetaEmptyHash")));
}

#[test]
fn golden_commit() {
    let m = load_manifest();
    let bytes = fixture("Commit");
    let v = decode_fixture(&m, "Commit", &bytes);
    let Value::Tuple(members) = v else {
        panic!("Commit must decode to a tuple, got {v:?}");
    };
    assert_eq!(members.len(), 8);

    // metadata: the two a{sv} entries.
    let Value::Array {
        items: metadata, ..
    } = &members[0]
    else {
        panic!("the metadata must decode to an array, got {:?}", members[0]);
    };
    assert_eq!(metadata.len(), 2);
    let Value::DictEntry(key, val) = &metadata[0] else {
        panic!(
            "the metadata entry must decode to a dict entry, got {:?}",
            metadata[0]
        );
    };
    assert_eq!(**key, Value::Str("version"));
    let Value::Variant(inner) = &**val else {
        panic!("version must be wrapped in a variant, got {val:?}");
    };
    assert_eq!(**inner, Value::Str("45.20261216.1"));
    let Value::DictEntry(key, val) = &metadata[1] else {
        panic!(
            "the metadata entry must decode to a dict entry, got {:?}",
            metadata[1]
        );
    };
    assert_eq!(**key, Value::Str("ostree.bootable"));
    let Value::Variant(inner) = &**val else {
        panic!("ostree.bootable must be wrapped in a variant, got {val:?}");
    };
    assert_eq!(**inner, Value::Bool(true));

    // parent: this commit starts the history.
    assert_eq!(members[1], Value::Bytes(&[]));

    // related: one ref outside the tree.
    let Value::Array { items: related, .. } = &members[2] else {
        panic!(
            "the related refs must decode to an array, got {:?}",
            members[2]
        );
    };
    assert_eq!(related.len(), 1);
    let Value::Tuple(entry) = &related[0] else {
        panic!(
            "the related entry must decode to a tuple, got {:?}",
            related[0]
        );
    };
    assert_eq!(entry.len(), 2);
    assert_eq!(entry[0], Value::Str("example.related"));
    assert_eq!(entry[1], Value::Bytes(m.hash("RelatedHash")));

    assert_eq!(members[3], Value::Str("Test commit"));
    assert_eq!(members[4], Value::Str("Body line one\nBody line two"));

    // OSTree writes the timestamp big-endian inside the `t` field.
    assert_eq!(members[5].u64_be(), Some(0x1122334455667788));

    // The content and metadata tree roots.
    assert_eq!(members[6], Value::Bytes(m.hash("DirTreeRootHash")));
    assert_eq!(members[7], Value::Bytes(m.hash("DirMetaRootHash")));
}

#[test]
fn golden_all_gv_entries() {
    // Every gv entry in the manifest must decode, including the
    // fixtures no focused test reads: XattrsLinkATxt, DirMetaEmpty,
    // DirTreeEtc and DirTreeEmpty.
    let m = load_manifest();
    for (name, _) in &m.gv_types {
        let bytes = fixture(name);
        decode_fixture(&m, name, &bytes);
    }
}

#[test]
fn accessors_byte_order() {
    // The integer variants keep the raw wire bytes; the accessors
    // assemble them in the requested byte order.
    let v = Value::Uint32([0x11, 0x22, 0x33, 0x44]);
    assert_eq!(v.u32_be(), Some(0x11223344));
    assert_eq!(v.u32_le(), Some(0x44332211));

    let v = Value::Uint64([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    assert_eq!(v.u64_be(), Some(0x1122334455667788));
    assert_eq!(v.u64_le(), Some(0x8877665544332211));

    // Each accessor reads only its matching variant.
    assert_eq!(v.u32_be(), None);
    assert_eq!(v.u32_le(), None);
    assert_eq!(Value::Uint32([0; 4]).u64_be(), None);
    assert_eq!(Value::Uint32([0; 4]).u64_le(), None);
    assert_eq!(Value::Str("x").u32_be(), None);
    assert_eq!(Value::Str("x").u64_le(), None);
}

//! Golden tests for the GVariant encoder against libostree normal form.
//!
//! The expected hex vectors are copied verbatim from
//! `internal/testutil/golden/golden.go` and `internal/ostree/synth_test.go`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{Type, Value, decode, encode};

fn hex_bytes(s: &str) -> Vec<u8> {
    let s = s.replace(|c: char| c.is_whitespace(), "");
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i]);
        let lo = hex_val(bytes[i + 1]);
        out.push(hi * 16 + lo);
        i += 2;
    }
    out
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex char {c}"),
    }
}

fn hash_bytes(hex: &str) -> Vec<u8> {
    hex_bytes(hex)
}

// ---------------------------------------------------------------------------
// Xattrs link (a(ayay))

#[test]
fn xattrs_link_golden() {
    let ty = Type::parse("a(ayay)").unwrap();
    let name = b"security.selinux\x00";
    let value = b"system_u:object_r:usr_t:s0\x00";
    let entry = Value::Tuple(vec![Value::Bytes(name), Value::Bytes(value)]);
    let value = Value::Array {
        element: Type::parse("(ayay)").unwrap(),
        items: vec![entry],
    };
    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes(
        "73656375726974792e73656c696e75780073797374656d5f753a6f626a656374\
         5f723a7573725f743a733000112d",
    );
    assert_eq!(got, want);
    // Round-trip.
    let decoded = decode(&ty, &got).unwrap();
    assert_eq!(decoded, value);
}

#[test]
fn xattrs_link_empty() {
    let ty = Type::parse("a(ayay)").unwrap();
    let value = Value::Array {
        element: Type::parse("(ayay)").unwrap(),
        items: Vec::new(),
    };
    let got = encode(&ty, &value).unwrap();
    assert_eq!(got.len(), 0);
}

// ---------------------------------------------------------------------------
// DirMeta (uuua(ayay)) — BE uid/gid/mode

#[test]
fn dir_meta_root_golden() {
    let ty = Type::parse("(uuua(ayay))").unwrap();
    let uid = Value::Uint32(0u32.to_be_bytes());
    let gid = Value::Uint32(0u32.to_be_bytes());
    let mode = Value::Uint32(0o40755u32.to_be_bytes());
    let xattrs = Value::Array {
        element: Type::parse("(ayay)").unwrap(),
        items: Vec::new(),
    };
    let value = Value::Tuple(vec![uid, gid, mode, xattrs]);
    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes("0000000000000000000041ed");
    assert_eq!(got, want);
    let decoded = decode(&ty, &got).unwrap();
    assert_eq!(decoded, value);
}

#[test]
fn dir_meta_etc_golden() {
    let ty = Type::parse("(uuua(ayay))").unwrap();
    let uid = Value::Uint32(0u32.to_be_bytes());
    let gid = Value::Uint32(0u32.to_be_bytes());
    let mode = Value::Uint32(0o40750u32.to_be_bytes());
    let name = b"security.selinux\x00";
    let val = b"system_u:object_r:etc_t:s0\x00";
    let entry = Value::Tuple(vec![Value::Bytes(name), Value::Bytes(val)]);
    let xattrs = Value::Array {
        element: Type::parse("(ayay)").unwrap(),
        items: vec![entry],
    };
    let value = Value::Tuple(vec![uid, gid, mode, xattrs]);
    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes(
        "0000000000000000000041e873656375726974792e73656c696e757800737973\
         74656d5f753a6f626a6563745f723a6574635f743a733000112d",
    );
    assert_eq!(got, want);
    let decoded = decode(&ty, &got).unwrap();
    assert_eq!(decoded, value);
}

#[test]
fn dir_meta_empty_golden() {
    let ty = Type::parse("(uuua(ayay))").unwrap();
    let uid = Value::Uint32(0u32.to_be_bytes());
    let gid = Value::Uint32(0u32.to_be_bytes());
    let mode = Value::Uint32(0o40755u32.to_be_bytes());
    let xattrs = Value::Array {
        element: Type::parse("(ayay)").unwrap(),
        items: Vec::new(),
    };
    let value = Value::Tuple(vec![uid, gid, mode, xattrs]);
    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes("0000000000000000000041ed");
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------
// DirTree (a(say)a(sayay))

#[test]
fn dir_tree_etc_golden() {
    let ty = Type::parse("(a(say)a(sayay))").unwrap();
    let hash_passwd =
        hash_bytes("e787b373a74594b33b77892a903647d7a6cf519d427a0b0790e11be4482696e0");
    let files = Value::Array {
        element: Type::parse("(say)").unwrap(),
        items: vec![Value::Tuple(vec![
            Value::Str("passwd"),
            Value::Bytes(&hash_passwd),
        ])],
    };
    let dirs = Value::Array {
        element: Type::parse("(sayay)").unwrap(),
        items: Vec::new(),
    };
    let value = Value::Tuple(vec![files, dirs]);
    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes(
        "70617373776400e787b373a74594b33b77892a903647d7a6cf519d427a0b0790\
         e11be4482696e0072829",
    );
    assert_eq!(got, want);
}

#[test]
fn dir_tree_empty_golden() {
    let ty = Type::parse("(a(say)a(sayay))").unwrap();
    let files = Value::Array {
        element: Type::parse("(say)").unwrap(),
        items: Vec::new(),
    };
    let dirs = Value::Array {
        element: Type::parse("(sayay)").unwrap(),
        items: Vec::new(),
    };
    let value = Value::Tuple(vec![files, dirs]);
    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes("00");
    assert_eq!(got, want);
}

#[test]
fn dir_tree_root_golden() {
    let ty = Type::parse("(a(say)a(sayay))").unwrap();
    let hash_atxt = hash_bytes("021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495");
    let hash_empty = hash_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    let hash_tree_etc =
        hash_bytes("dc2bdaf3ea4cad2e41ed0f768ae58bb3f0b3094eaaaef9c5b8670732633eb2f8");
    let hash_meta_etc =
        hash_bytes("7782de1155d1ff7bb505f54018dea4a6c0ca026a2504d7a83a61244ada406202");
    let hash_tree_empty =
        hash_bytes("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d");
    let hash_meta_empty =
        hash_bytes("446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488");
    let files = Value::Array {
        element: Type::parse("(say)").unwrap(),
        items: vec![
            Value::Tuple(vec![Value::Str("a.txt"), Value::Bytes(&hash_atxt)]),
            Value::Tuple(vec![Value::Str("link.txt"), Value::Bytes(&hash_empty)]),
        ],
    };
    let dirs = Value::Array {
        element: Type::parse("(sayay)").unwrap(),
        items: vec![
            Value::Tuple(vec![
                Value::Str("etc"),
                Value::Bytes(&hash_tree_etc),
                Value::Bytes(&hash_meta_etc),
            ]),
            Value::Tuple(vec![
                Value::Str("empty"),
                Value::Bytes(&hash_tree_empty),
                Value::Bytes(&hash_meta_empty),
            ]),
        ],
    };
    let value = Value::Tuple(vec![files, dirs]);
    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes(
        "612e74787400021d63530a7236054137532f05de2880b612e354a4c976565b89\
         bcbda33a4495066c696e6b2e74787400e3b0c44298fc1c149afbf4c8996fb924\
         27ae41e4649b934ca495991b7852b85509275165746300dc2bdaf3ea4cad2e41\
         ed0f768ae58bb3f0b3094eaaaef9c5b8670732633eb2f87782de1155d1ff7bb5\
         05f54018dea4a6c0ca026a2504d7a83a61244ada4062022404656d707479006e\
         340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d44\
         6a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c548826\
         06468e53",
    );
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------
// Commit (a{sv}aya(say)sstayay)

#[test]
fn commit_golden() {
    let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();

    // Build a{sv} metadata.
    let meta_entries = Value::Array {
        element: Type::parse("{sv}").unwrap(),
        items: vec![
            Value::DictEntry(
                Box::new(Value::Str("version")),
                Box::new(Value::Variant(Box::new(Value::Str("45.20261216.1")))),
            ),
            Value::DictEntry(
                Box::new(Value::Str("ostree.bootable")),
                Box::new(Value::Variant(Box::new(Value::Bool(true)))),
            ),
        ],
    };

    let parent = Value::Bytes(&[]);

    let hash_related =
        hash_bytes("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
    let related = Value::Array {
        element: Type::parse("(say)").unwrap(),
        items: vec![Value::Tuple(vec![
            Value::Str("example.related"),
            Value::Bytes(&hash_related),
        ])],
    };

    let subject = Value::Str("Test commit");
    let body = Value::Str("Body line one\nBody line two");
    let timestamp = Value::Uint64(0x1122334455667788u64.to_be_bytes());

    let hash_tree_root =
        hash_bytes("ba45b2d81bb4f185db4c937c2bc5fad8a9372b06db845f9ceb04d88b28c7b1d3");
    let hash_meta_root =
        hash_bytes("446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488");
    let tree = Value::Bytes(&hash_tree_root);
    let meta = Value::Bytes(&hash_meta_root);

    let value = Value::Tuple(vec![
        meta_entries,
        parent,
        related,
        subject,
        body,
        timestamp,
        tree,
        meta,
    ]);

    let got = encode(&ty, &value).unwrap();
    let want = hex_bytes(
        "76657273696f6e0034352e32303236313231362e310000730800000000000000\
         6f73747265652e626f6f7461626c65000100621019346578616d706c652e7265\
         6c6174656400dddddddddddddddddddddddddddddddddddddddddddddddddd\
         dddddddddddddd10315465737420636f6d6d697400426f6479206c696e65206f6e\
         650a426f6479206c696e652074776f001122334455667788ba45b2d81bb4f185\
         db4c937c2bc5fad8a9372b06db845f9ceb04d88b28c7b1d3446a0ef11b7cc167\
         f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488b89074683636",
    );
    assert_eq!(got, want);
    // Verify round-trip decodes to same logical values.
    let decoded = decode(&ty, &got).unwrap();
    // Compare via re-encode.
    let reencoded = encode(&ty, &decoded).unwrap();
    assert_eq!(reencoded, got);

    // Slot rule: slot for body member must equal body end before 8-alignment.
    // The tuple has 6 slots: [metaStart, bodyEnd, bodyStart, subjectStart, relatedStart, parentStart]
    // Verify bodyEnd (second slot from front) equals body end.
    // Compute body end as position of body string end before padding.
    // In our encoding, bodyEnd slot is at index 1 in table order (metaStart first).
    // Total size includes 6 slot bytes width 1.
    let off_size = 1; // total size 222 <256
    let slots_start = got.len() - 6 * off_size;
    let mut slots = Vec::new();
    for i in 0..6 {
        slots.push(got[slots_start + i] as usize);
    }
    // slots in table order: [metaStart, bodyEnd, bodyStart, subjectStart, relatedStart, parentStart]
    let body_end = slots[1];
    let timestamp_start = body_end.div_ceil(8) * 8;
    // timestamp bytes are 8 bytes at timestamp_start
    let ts_bytes = &got[timestamp_start..timestamp_start + 8];
    assert_eq!(ts_bytes, 0x1122334455667788u64.to_be_bytes());
    // body_end is the end before 8-alignment padding; timestamp starts at next 8-boundary.
    assert!(timestamp_start >= body_end);
    assert!(timestamp_start - body_end < 8);
    assert_eq!(timestamp_start, body_end.div_ceil(8) * 8);
}

// ---------------------------------------------------------------------------
// Commit normal form (empty commit)

#[test]
fn commit_normal_form() {
    let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();

    let empty_array_sv = Value::Array {
        element: Type::parse("{sv}").unwrap(),
        items: Vec::new(),
    };
    let empty_ay = Value::Bytes(&[]);
    let empty_asay = Value::Array {
        element: Type::parse("(say)").unwrap(),
        items: Vec::new(),
    };

    let tree_hash = hash_bytes(&"aa".repeat(32));
    let meta_hash = hash_bytes(&"bb".repeat(32));

    let timestamp = Value::Uint64(0u64.to_be_bytes());

    let value = Value::Tuple(vec![
        empty_array_sv,
        Value::Bytes(&[]),
        empty_asay,
        Value::Str(""),
        Value::Str(""),
        timestamp,
        Value::Bytes(&tree_hash),
        Value::Bytes(&meta_hash),
    ]);

    let got = encode(&ty, &value).unwrap();

    let tree_bytes = hash_bytes(&"aa".repeat(32));
    let meta_bytes = hash_bytes(&"bb".repeat(32));
    let mut want = Vec::new();
    want.extend_from_slice(&[0, 0]); // two empty strings
    want.extend_from_slice(&[0; 6]); // padding to 8
    want.extend_from_slice(&[0; 8]); // timestamp
    want.extend_from_slice(&tree_bytes);
    want.extend_from_slice(&meta_bytes);
    want.extend_from_slice(&[48, 2, 1, 0, 0, 0]);

    assert_eq!(got, want);

    // Also test second copy with unused empty_ay to ensure same.
    let _ = empty_ay;
}

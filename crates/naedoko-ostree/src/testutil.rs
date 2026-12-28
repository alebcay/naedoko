//! Shared fixtures for the inline test modules.
//!
//! The integration tests under `tests/` share `tests/support`; this
//! module serves the `#[cfg(test)]` modules inside `src/`. The GVariant
//! encoders pin the same type strings as the production synth module,
//! so a wire-format change lands in one place.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use naedoko_gvariant::{Type, Value, encode};

use crate::store::{Object, ObjectId, ObjectKind, ObjectStore};

/// Reads one golden GVariant fixture from `testdata/golden`.
pub(crate) fn golden_bytes(name: &str) -> Vec<u8> {
    let path = format!("{}/testdata/golden/{name}.gv", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// Builds a 64-hex test hash from a short prefix.
pub(crate) fn cycle_test_hash(prefix: &str) -> String {
    format!("{}{}", prefix, "0".repeat(64 - prefix.len()))
}

/// Encodes a `(uuua{say})` dirmeta object.
pub(crate) fn encode_dir_meta(uid: u32, gid: u32, mode: u32) -> Vec<u8> {
    let ty = Type::parse("(uuua{say})").unwrap();
    let xattrs = Value::Array {
        element: Type::parse("{say}").unwrap(),
        items: Vec::new(),
    };
    let value = Value::Tuple(vec![
        Value::Uint32(uid.to_be_bytes()),
        Value::Uint32(gid.to_be_bytes()),
        Value::Uint32(mode.to_be_bytes()),
        xattrs,
    ]);
    encode(&ty, &value).unwrap()
}

/// Encodes a `(a(say)a(sayay))` dirtree object.
pub(crate) fn encode_dir_tree(files: Vec<(&str, &str)>, dirs: Vec<(&str, &str, &str)>) -> Vec<u8> {
    let ty = Type::parse("(a(say)a(sayay))").unwrap();
    let file_hashes: Vec<Vec<u8>> = files.iter().map(|(_, h)| hex::decode(h).unwrap()).collect();
    let dir_tree_hashes: Vec<Vec<u8>> = dirs
        .iter()
        .map(|(_, t, _)| hex::decode(t).unwrap())
        .collect();
    let dir_meta_hashes: Vec<Vec<u8>> = dirs
        .iter()
        .map(|(_, _, m)| hex::decode(m).unwrap())
        .collect();
    let mut file_items = Vec::new();
    for (i, (name, _)) in files.iter().enumerate() {
        file_items.push(Value::Tuple(vec![
            Value::Str(name),
            Value::Bytes(&file_hashes[i]),
        ]));
    }
    let mut dir_items = Vec::new();
    for (i, (name, _, _)) in dirs.iter().enumerate() {
        dir_items.push(Value::Tuple(vec![
            Value::Str(name),
            Value::Bytes(&dir_tree_hashes[i]),
            Value::Bytes(&dir_meta_hashes[i]),
        ]));
    }
    let value = Value::Tuple(vec![
        Value::Array {
            element: Type::parse("(say)").unwrap(),
            items: file_items,
        },
        Value::Array {
            element: Type::parse("(sayay)").unwrap(),
            items: dir_items,
        },
    ]);
    encode(&ty, &value).unwrap()
}

/// Encodes a `(a{sv}aya(say)sstayay)` commit object.
pub(crate) fn encode_commit(tree_hash_hex: &str, meta_hash_hex: &str, ts: u64) -> Vec<u8> {
    let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();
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
    let tree_bytes = hex::decode(tree_hash_hex).unwrap();
    let meta_bytes = hex::decode(meta_hash_hex).unwrap();
    let value = Value::Tuple(vec![
        meta_entries,
        parent,
        related,
        Value::Str(""),
        Value::Str(""),
        Value::Uint64(ts.to_be_bytes()),
        Value::Bytes(&tree_bytes),
        Value::Bytes(&meta_bytes),
    ]);
    encode(&ty, &value).unwrap()
}

/// An object with the standard test defaults (mode 0644, root-owned,
/// not a symlink).
pub(crate) fn test_object(data: Vec<u8>) -> Object {
    Object {
        data: Arc::from(data.into_boxed_slice()),
        mode: 0o644,
        uid: 0,
        gid: 0,
        symlink: None,
        is_symlink: false,
    }
}

/// Inserts a default-shaped object into a store.
pub(crate) fn insert_object(
    store: &mut ObjectStore,
    hash: String,
    kind: ObjectKind,
    data: Vec<u8>,
) {
    store.insert(ObjectId::new(kind, hash), test_object(data));
}

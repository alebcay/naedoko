//! File-header checksum.

use std::collections::BTreeMap;

use naedoko_gvariant::{Type, Value, encode};
use sha2::{Digest, Sha256};

fn pinned_type(s: &'static str) -> Type {
    Type::parse(s).unwrap_or_else(|e| panic!("invalid pinned type string {s}: {e}"))
}

/// Computes the `.file` object hash.
///
/// The hash covers the length-prefixed file header variant plus the
/// content, mirroring libostree's `_ostree_file_header_new`.
pub fn synth_file_checksum(
    uid: u32,
    gid: u32,
    mode: u32,
    symlink_target: Option<&str>,
    xattrs: &BTreeMap<String, Vec<u8>>,
    content: &[u8],
) -> String {
    let header = synth_file_header(uid, gid, mode, symlink_target, xattrs);
    let mut hasher = Sha256::new();
    hasher.update(&header);
    if !content.is_empty() {
        hasher.update(content);
    }
    hex::encode(hasher.finalize())
}

fn synth_file_header(
    uid: u32,
    gid: u32,
    mode: u32,
    symlink_target: Option<&str>,
    xattrs: &BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let ty = pinned_type("(uuuusa(ayay))");
    // Build xattrs items with owned name buffers.
    let mut name_buffers: Vec<Vec<u8>> = Vec::with_capacity(xattrs.len());
    for k in xattrs.keys() {
        let mut nb = k.as_bytes().to_vec();
        nb.push(0);
        name_buffers.push(nb);
    }
    let mut xattrs_items = Vec::with_capacity(xattrs.len());
    for (i, (_, v)) in xattrs.iter().enumerate() {
        let name_bytes = name_buffers[i].as_slice();
        let entry = Value::Tuple(vec![Value::Bytes(name_bytes), Value::Bytes(v.as_slice())]);
        xattrs_items.push(entry);
    }
    let xattrs_array = Value::Array {
        element: pinned_type("(ayay)"),
        items: xattrs_items,
    };
    let value = Value::Tuple(vec![
        Value::Uint32(uid.to_be_bytes()),
        Value::Uint32(gid.to_be_bytes()),
        Value::Uint32(mode.to_be_bytes()),
        Value::Uint32(0u32.to_be_bytes()),
        Value::Str(symlink_target.unwrap_or("")),
        xattrs_array,
    ]);
    let body = encode(&ty, &value).unwrap_or_else(|e| panic!("encode file header failed: {e}"));
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&body);
    out
}

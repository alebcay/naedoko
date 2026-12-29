use std::collections::BTreeMap;

use naedoko_gvariant::{Value, encode};

use crate::OstreeError;

use super::pinned_type;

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
) -> Result<String, OstreeError> {
    use sha2::{Digest, Sha256};
    let header = synth_file_header(uid, gid, mode, symlink_target, xattrs)?;
    let mut hasher = Sha256::new();
    hasher.update(&header);
    hasher.update(content);
    Ok(hex::encode(hasher.finalize()))
}

/// Returns `len` as `u32` or errors if it exceeds `u32::MAX`.
///
/// Extracted so a unit test can exercise the checked conversion without
/// allocating 4 GiB.
pub fn checked_u32_len(len: usize) -> Result<u32, OstreeError> {
    if len > u32::MAX as usize {
        return Err(OstreeError::InvalidTree {
            reason: format!("file header length {len} exceeds u32::MAX"),
        });
    }
    Ok(len as u32)
}

fn synth_file_header(
    uid: u32,
    gid: u32,
    mode: u32,
    symlink_target: Option<&str>,
    xattrs: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, OstreeError> {
    let ty = pinned_type("(uuuusa(ayay))");
    let mut name_buffers = Vec::with_capacity(xattrs.len());
    let xattrs_value = super::xattrs_array(&mut name_buffers, xattrs);
    let value = Value::Tuple(vec![
        Value::Uint32(uid.to_be_bytes()),
        Value::Uint32(gid.to_be_bytes()),
        Value::Uint32(mode.to_be_bytes()),
        Value::Uint32(0u32.to_be_bytes()),
        Value::Str(symlink_target.unwrap_or("")),
        xattrs_value,
    ]);
    let body = encode(&ty, &value).unwrap_or_else(|e| panic!("encode file header failed: {e}"));
    let len_u32 = checked_u32_len(body.len())?;
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn checked_u32_len_rejects_overflow() {
        let err = checked_u32_len(u32::MAX as usize + 1).unwrap_err();
        assert!(err.to_string().contains("exceeds u32::MAX"));
    }

    #[test]
    fn checked_u32_len_accepts_max() {
        assert_eq!(checked_u32_len(u32::MAX as usize).unwrap(), u32::MAX);
    }
}

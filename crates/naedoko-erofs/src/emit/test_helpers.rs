//! Shared selinux test helpers.

use std::collections::BTreeMap;

/// Selinux root helper.
pub fn selinux_root() -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    m
}

/// Selinux value helper.
pub fn selinux_val(s: &str) -> Vec<u8> {
    naedoko_util::selinux_xattr_value(s)
}

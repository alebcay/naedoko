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
    if s.ends_with('\0') {
        s.as_bytes().to_vec()
    } else {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }
}

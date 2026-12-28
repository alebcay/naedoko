//! Shared fixtures for the integration tests.
//!
//! One tar builder, one stage tree, and the layer helpers, following
//! the naedoko-erofs convention. The helpers emit GNU headers with
//! mtime 0; per-case mode and ownership overrides mutate the returned
//! entries.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::sync::Arc;

use naedoko_ostree::LayerSource;
use naedoko_stage::Tree;

/// One tar entry for [`build_tar`]; per-case tests mutate the
/// defaults they care about.
pub struct TestEntry {
    /// Entry name.
    pub name: String,
    /// Entry payload.
    pub data: Vec<u8>,
    /// Permission bits.
    pub mode: u32,
    /// Owning user id.
    pub uid: u64,
    /// Owning group id.
    pub gid: u64,
    /// Tar typeflag.
    pub entry_type: tar::EntryType,
    /// Link name, verbatim.
    pub link_name: Option<String>,
    /// Device major number, when the typeflag carries one.
    pub dev_major: Option<u32>,
    /// Device minor number, when the typeflag carries one.
    pub dev_minor: Option<u32>,
    /// PAX records written as an x-header before the entry.
    pub pax: Vec<(String, Vec<u8>)>,
}

/// Builds a GNU tar from entries; names `set_path` rejects are written raw.
pub fn build_tar(entries: &[TestEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    for e in entries {
        // If there are PAX records, write them as an XHeader before the entry.
        if !e.pax.is_empty() {
            let pax_refs: Vec<(&str, &[u8])> = e
                .pax
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice()))
                .collect();
            builder.append_pax_extensions(pax_refs).unwrap();
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(e.entry_type);
        header.set_size(e.data.len() as u64);
        header.set_mode(e.mode);
        header.set_uid(e.uid);
        header.set_gid(e.gid);
        header.set_mtime(0);
        if let Some(link) = &e.link_name {
            // Use literal to keep verbatim
            header.set_link_name_literal(link.as_bytes()).unwrap();
        }
        if let Some(maj) = e.dev_major {
            header.set_device_major(maj).unwrap();
        }
        if let Some(min) = e.dev_minor {
            header.set_device_minor(min).unwrap();
        }
        if header.set_path(&e.name).is_err() {
            // Raw fallback for unsafe paths like "../escape" that set_path rejects.
            let slot = &mut header.as_old_mut().name;
            *slot = [0; 100];
            let bytes = e.name.as_bytes();
            let len = bytes.len().min(slot.len() - 1);
            slot[..len].copy_from_slice(&bytes[..len]);
        }
        header.set_cksum();
        builder.append(&header, e.data.as_slice()).unwrap();
    }
    builder.finish().unwrap();
    drop(builder);
    out
}

/// Gzips the bytes for the gzip-sniffing tests.
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Wraps tar bytes in a named layer source.
pub fn layer_source(name: &str, tar_bytes: Vec<u8>) -> LayerSource {
    LayerSource {
        name: name.to_string(),
        reader: Box::new(Cursor::new(tar_bytes)),
    }
}

/// A regular entry at mode 0644.
pub fn reg(name: &str, data: &[u8]) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: data.to_vec(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

/// A directory entry.
pub fn dir(name: &str, mode: u32) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Directory,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

/// A symlink entry at mode 0777.
pub fn sym(name: &str, target: &str) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode: 0o777,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Symlink,
        link_name: Some(target.to_string()),
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

/// A character-device entry.
pub fn chr(name: &str, maj: u32, min: u32) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Char,
        link_name: None,
        dev_major: Some(maj),
        dev_minor: Some(min),
        pax: Vec::new(),
    }
}

/// A hardlink entry.
pub fn hard(name: &str, target: &str) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Link,
        link_name: Some(target.to_string()),
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

/// A regular entry used as a whiteout marker.
pub fn wht(name: &str) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

/// Builds a one-entry tar whose name field carries raw bytes, for
/// fixtures the `tar` builder refuses (non-UTF-8 names).
/// Builds a one-entry tar whose name field carries raw bytes, for fixtures the `tar` builder refuses (non-UTF-8 names).
pub fn build_tar_raw_name(entry: &TestEntry, raw_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry.entry_type);
    header.set_size(entry.data.len() as u64);
    header.set_mode(entry.mode);
    header.set_uid(entry.uid);
    header.set_gid(entry.gid);
    header.set_mtime(0);
    let slot = &mut header.as_old_mut().name;
    *slot = [0; 100];
    let len = raw_name.len().min(slot.len() - 1);
    slot[..len].copy_from_slice(&raw_name[..len]);
    header.set_cksum();
    builder.append(&header, entry.data.as_slice()).unwrap();
    builder.finish().unwrap();
    drop(builder);
    out
}

/// A stage tree shared by the synth and round-trip tests: `/etc` with a
/// selinux xattr, `/empty`, `/a.txt` with a usr_t label, `/link.txt`.
pub fn build_synth_tree() -> Tree {
    let mut tree = Tree::new();
    let selinux = |v: &str| {
        let mut m = BTreeMap::new();
        m.insert("security.selinux".to_string(), v.as_bytes().to_vec());
        m
    };
    tree.add_directory("/etc", 0o750, 0, 0, selinux("system_u:object_r:etc_t:s0\0"))
        .unwrap();
    tree.add_file(
        "/etc/passwd",
        Arc::from(b"root:x:0:0:root:/root:/bin/bash\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory("/empty", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/a.txt",
        Arc::from(b"hello from a.txt\n".as_slice()),
        0o644,
        0,
        0,
        selinux("system_u:object_r:usr_t:s0\0"),
        None,
    )
    .unwrap();
    tree.add_symlink("/link.txt", "a.txt", 0, 0, BTreeMap::new(), None)
        .unwrap();
    tree
}

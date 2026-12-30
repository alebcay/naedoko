//! Determinism self-pin: two `write_image` calls on a fixed spec produce
//! byte-identical output, pinned as a named SHA-256 constant.
//!
//! The spec exercises all four directory formats (shortform, block, leaf,
//! node) plus hardlinks, xattrs and a multi-chunk inode count. Size is
//! 64 MiB, big enough for the node format.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_block::BlockDevice;
use naedoko_testutil::InMemory;
use naedoko_xfs::spec::{DirSpec, EntrySpec, FileSpec, SymlinkSpec, XfsSpec};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Pinned SHA-256 of the determinism fixture image.
///
/// Re-pin only when the writer's bytes change for a recorded reason. The
/// fixture is non-trivial: shortform, block, leaf and node directories,
/// hardlinks, xattrs, symlink and a multi-chunk inode count. Deterministic
/// layout means two builds produce this exact hash.
const DETERMINISM_FIXTURE_SHA256: &str =
    "53b50cbee10c53d57b55f71e53f0f1f72b8de5788fb49abca161445173a3e57e";

fn selinux(val: &str) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert("security.selinux".to_string(), val.as_bytes().to_vec());
    m
}

fn determinism_spec() -> XfsSpec {
    let size = 64 * 1024 * 1024;
    let uuid = uuid::Uuid::parse_str("12345678-1234-4abc-8def-1234567890ab").unwrap();
    let mut entries = vec![
        EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
        EntrySpec::Dir(DirSpec::new("/short", 0o755, 0, 0)),
        EntrySpec::Dir(DirSpec::new("/block", 0o755, 0, 0)),
        EntrySpec::Dir(DirSpec::new("/leaf", 0o755, 0, 0)),
        EntrySpec::Dir(DirSpec::new("/node", 0o755, 0, 0)),
    ];
    entries.push(EntrySpec::File(FileSpec::new(
        "/short/a",
        0o644,
        0,
        0,
        b"short-a".to_vec(),
    )));
    entries.push(EntrySpec::File(FileSpec::new(
        "/short/b",
        0o644,
        0,
        0,
        b"short-b".to_vec(),
    )));
    for i in 0..40 {
        entries.push(EntrySpec::File(FileSpec::new(
            format!("/block/file{i:02}"),
            0o644,
            0,
            0,
            b"block".to_vec(),
        )));
    }
    for i in 0..200 {
        entries.push(EntrySpec::File(FileSpec::new(
            format!("/leaf/file{i:04}"),
            0o644,
            0,
            0,
            format!("leaf {i}").into_bytes(),
        )));
    }
    for i in 0..600 {
        entries.push(EntrySpec::File(FileSpec::new(
            format!("/node/file{i:04}"),
            0o644,
            0,
            0,
            format!("node {i}").into_bytes(),
        )));
    }
    let mut hard_a = FileSpec::new("/hard-a", 0o644, 0, 0, b"shared".to_vec());
    hard_a.xattrs = selinux("system_u:object_r:bin_t:s0");
    entries.push(EntrySpec::File(hard_a));
    let hard_a_idx = entries.len() - 1;
    let mut hard_b = FileSpec::new("/hard-b", 0o644, 0, 0, b"shared".to_vec());
    hard_b.hardlink_to = Some(hard_a_idx);
    entries.push(EntrySpec::File(hard_b));

    let mut xattr_dir = DirSpec::new("/xattr-dir", 0o755, 0, 0);
    xattr_dir.xattrs = selinux("system_u:object_r:etc_t:s0");
    entries.push(EntrySpec::Dir(xattr_dir));
    let mut xattr_file = FileSpec::new("/xattr-dir/file", 0o644, 0, 0, b"xattr".to_vec());
    xattr_file.xattrs = {
        let mut m = BTreeMap::new();
        m.insert("user.comment".to_string(), b"hello".to_vec());
        m.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:file_t:s0".to_vec(),
        );
        m
    };
    entries.push(EntrySpec::File(xattr_file));
    entries.push(EntrySpec::Symlink(SymlinkSpec::new(
        "/link", 0o777, 0, 0, "short/a",
    )));
    XfsSpec::new(size, uuid, entries)
}

fn image_bytes(dev: &InMemory) -> Vec<u8> {
    let size = dev.size() as usize;
    let mut buf = vec![0u8; size];
    dev.read_at(0, &mut buf).unwrap();
    buf
}

fn image_sha256(dev: &InMemory) -> String {
    let bytes = image_bytes(dev);
    let hash = Sha256::digest(&bytes);
    format!("{hash:x}")
}

#[test]
fn two_builds_are_identical_and_pinned() {
    let spec = determinism_spec();
    let mut a = InMemory::new(spec.size).unwrap();
    naedoko_xfs::write::write_image(&mut a, &spec).expect("write_image a");
    let mut b = InMemory::new(spec.size).unwrap();
    naedoko_xfs::write::write_image(&mut b, &spec).expect("write_image b");
    let bytes_a = image_bytes(&a);
    let bytes_b = image_bytes(&b);
    assert_eq!(
        bytes_a, bytes_b,
        "two builds of the same spec must be byte-identical"
    );
    let sha_a = image_sha256(&a);
    assert_eq!(
        sha_a, DETERMINISM_FIXTURE_SHA256,
        "determinism fixture SHA-256 mismatch for build a: got {sha_a}"
    );
    let sha_b = image_sha256(&b);
    assert_eq!(
        sha_b, DETERMINISM_FIXTURE_SHA256,
        "determinism fixture SHA-256 mismatch for build b: got {sha_b}"
    );
    let mut c = InMemory::new(spec.size).unwrap();
    naedoko_xfs::write::write_image(&mut c, &spec).expect("write_image c");
    let bytes_c = image_bytes(&c);
    assert_eq!(bytes_a, bytes_c, "third build must match the first");
}

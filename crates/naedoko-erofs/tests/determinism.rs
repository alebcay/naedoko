//! Determinism self-pin: two emits on a fixed ImageSpec produce
//! byte-identical output, pinned as a named SHA-256 constant.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_erofs::emit::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec, SymlinkSpec};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Pinned SHA-256 of the determinism fixture image.
///
/// Re-pin only when the emitter's bytes change for a recorded reason.
/// The fixture is non-trivial: dirs, a 200 KiB file with capability
/// xattrs, a symlink, and nested xattrs. Deterministic layout means
/// two builds produce this exact hash.
const DETERMINISM_FIXTURE_SHA256: &str =
    "77451e3d3e89b9d806ab95936f544659b9f32ac496e983e89753b419ce3756cc";

fn selinux_root() -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    m
}

fn selinux_val(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn determinism_spec() -> ImageSpec {
    let mut root = DirSpec::new("/", 0o755, 0, 0, selinux_root(), Vec::new());
    let mut usr = DirSpec::new(
        "usr",
        0o755,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            selinux_val("system_u:object_r:lib_t:s0"),
        )]),
        Vec::new(),
    );
    let mut usr_bin = DirSpec::new(
        "bin",
        0o755,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            selinux_val("system_u:object_r:bin_t:s0"),
        )]),
        Vec::new(),
    );
    usr_bin.children.push(EntrySpec::File(FileSpec::new(
        "bash",
        0o4755,
        0,
        0,
        {
            let mut m = BTreeMap::new();
            m.insert(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:bin_t:s0"),
            );
            m.insert(
                "security.capability".to_string(),
                vec![
                    0x40, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                ],
            );
            m
        },
        FileContent::Bytes(vec![b'B'; 200_000]),
    )));
    usr_bin.children.push(EntrySpec::Symlink(SymlinkSpec::new(
        "sh",
        0o777,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            selinux_val("system_u:object_r:bin_t:s0"),
        )]),
        "bash",
    )));
    let mut usr_lib = DirSpec::new(
        "lib",
        0o755,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            selinux_val("system_u:object_r:lib_t:s0"),
        )]),
        Vec::new(),
    );
    usr_lib.children.push(EntrySpec::File(FileSpec::new(
        "os-release",
        0o644,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            selinux_val("system_u:object_r:lib_t:s0"),
        )]),
        FileContent::Bytes(b"PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n".to_vec()),
    )));
    usr.children.push(EntrySpec::Dir(usr_bin));
    usr.children.push(EntrySpec::Dir(usr_lib));
    root.children.push(EntrySpec::Dir(usr));
    root.children.push(EntrySpec::Dir(DirSpec::new(
        "etc",
        0o750,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            selinux_val("system_u:object_r:etc_t:s0"),
        )]),
        vec![EntrySpec::File(FileSpec::new(
            "hostname",
            0o644,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:etc_t:s0"),
            )]),
            FileContent::Bytes(b"synthetic\n".to_vec()),
        ))],
    )));
    ImageSpec {
        prefix: "/".to_string(),
        root,
    }
}

fn image_sha256(img: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(img);
    format!("{:x}", hasher.finalize())
}

#[test]
fn two_builds_are_identical_and_pinned() {
    let spec = determinism_spec();
    let a = naedoko_erofs::emit::emit(&spec).expect("emit a");
    let b = naedoko_erofs::emit::emit(&spec).expect("emit b");
    assert_eq!(a, b, "two emits of the same spec must be byte-identical");
    let sha_a = image_sha256(&a);
    assert_eq!(
        sha_a, DETERMINISM_FIXTURE_SHA256,
        "determinism fixture SHA-256 mismatch for build a: got {sha_a}"
    );
    // Both builds must hash to the pin, not just the first.
    let sha_b = image_sha256(&b);
    assert_eq!(
        sha_b, DETERMINISM_FIXTURE_SHA256,
        "determinism fixture SHA-256 mismatch for build b: got {sha_b}"
    );
    // A third build of the same spec confirms determinism holds.
    let c = naedoko_erofs::emit::emit(&spec).expect("emit c");
    assert_eq!(a, c, "third build must match the first");
}

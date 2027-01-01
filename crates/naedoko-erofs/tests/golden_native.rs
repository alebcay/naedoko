//! Native golden vectors: SHA512 fs-verity and EROFS image digests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_erofs::{
    digest::{ImageDigest, ObjectDigest},
    emit::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec, SymlinkSpec},
};
use std::collections::BTreeMap;
use zerocopy::IntoBytes as _;

// Fs-verity object digests (SHA-512, 4096) — external ground truth where available.
// HELLO is from composefs-rs `cfsrs-src/crates/composefs/src/fsverity/digest.rs:237-246`
// (test_digest: FsVerityHasher::<Sha512HashValue, 12>::hash(b"hello world") == 1843…).
// Our implementation must reproduce that digest; the value is reproduced exactly here
// and also asserted in `naedoko-erofs/src/fsverity.rs:276-289` (golden_hello_world_sha512)
// which cites the same upstream file:line.
// EMPTY has no published hex in composefs-rs: test_digest only covers hello world;
// the kernel crosscheck at `cfsrs-src/crates/composefs/src/fsverity/mod.rs:689-732`
// validates the Merkle against the kernel for many sizes including 0 (empty) but
// does not publish a hex. We keep the self-computed empty pin as a determinism
// gate and note the absence of external hex.
// KERNEL and INITRAMFS are fixture-local pins for synthetic content
// (b"kernel-data", b"initramfs-data") — no upstream vector exists for those
// inputs; they pin determinism of the hasher for the fixture.
// Dropped external vectors: `cfsrs-src/crates/composefs-integration-tests/src/tests/digest_stability.rs:42-52`
// (UBI10 ff8dad03…, CENTOS_BOOTC ad575e…, etc.) are image digests over the
// full EROFS V2 writer output for real OCI images (ubi10, centos-bootc …).
// Their inputs are not single byte slices but the whole OCI pipeline
// (layers, mtimes, xattrs, EROFS layout); they cannot be reconstructed from
// source without a live `cfsctl oci pull` and are therefore not usable as
// byte-level fs-verity goldens here. The same applies to the V1 EROFS pins
// in that file.
const EMPTY_OBJECT_DIGEST: &str = "ccf9e5aea1c2a64efa2f2354a6024b90dffde6bbc017825045dce374474e13d10adb9dadcc6ca8e17a3c075fbd31336e8f266ae6fa93a6c3bed66f9e784e5abf";
const HELLO_OBJECT_DIGEST: &str = "18430270729d162d4e469daca123ae61893db4b0583d8f7081e3bf4f92b88ba514e7982f10733fb6aa895195c5ae8fd2eb2c47a8be05513ce5a0c51a6f570409";
const KERNEL_OBJECT_DIGEST: &str = "62b4596ccf18a1fdd76c6224683771d032c9464c6dfc09d3930f04a5439b085508024c36cf54717649d96cfdf5fa856bc7c21218044a846627d81f7cfb19431f";
const INITRAMFS_OBJECT_DIGEST: &str = "bc31ee2b939d13666022d603eae6197183d65f9fd17d7bacc5a4453f065bad19854ec976ad3999ed666e5836e995b2a1eb314400b7617bf3995b7ccdf597563b";

// Image digests for EROFS fixtures via `emit_native` (V1, FsVerityObject).
// The emitter is deterministic; these pin its bytes for the trivial fixtures.
// Re-pinned for the composefs 0.10.0 Epoch1 writer port (Task 5): the
// V1 serialization (compact inodes with `i_ino` = BFS index, shared
// xattr table, build_time = min mtime, whiteout stubs inheriting the
// root's stat). The parity for this serialization is proven by the
// byte-parity oracle in crates/naedoko/tests/pipeline_native.rs
// (native_composefs_byte_parity_fixture), which runs the same V1 writer
// through the cfs-dumpfile-oracle container (hack/cfs-dumpfile-oracle.Containerfile).
// These specific fixture digests are pinned determinism gates, not
// oracle outputs — the oracle verifies the parity fixture's image and
// the ucore image.
const SIMPLE_HELLO_IMAGE_DIGEST: &str = "7bdb50244915b6bfec8cc16cb3cba8d70f17b09cd2c0151d336ceaefe3c8dbd40ecb9c909424190681bdcca1d97a6e44104eb85050fbaaf096da505156da7d75";
// Re-pinned for the Epoch1 writer port (Task 5). A pinned determinism
// gate, not an oracle output — see the comment on
// SIMPLE_HELLO_IMAGE_DIGEST for the oracle coverage.
const EMPTY_ROOT_IMAGE_DIGEST: &str = "cfc0d7784a818401e7dd4f6ecded38bf4f58da37d2d918680de98d0d7a2ecc1fa33da1546a57651365105ffeab84cd8900813d6bd0023e151ff308f170adf9d0";

fn object_digest_golden(name: &str, data: &[u8], expected: &str) {
    let got = ObjectDigest::of_bytes(data).to_hex();
    assert_eq!(got, expected, "{name} object digest mismatch");
    // Round-trip
    let reparsed = ObjectDigest::from_hex(&got).unwrap();
    assert_eq!(reparsed.to_hex(), expected);
    // Pathname shape is 2+1+126=129 and object_pathname matches redirect.
    let pathname = reparsed.object_pathname();
    assert_eq!(pathname.len(), 129);
    assert_eq!(pathname.chars().filter(|&c| c == '/').count(), 1);
    let redirect = reparsed.redirect_value();
    let red_str = String::from_utf8(redirect).unwrap();
    assert_eq!(red_str, format!("/{}", pathname));
    assert!(!red_str.ends_with(".file"));
}

#[test]
fn object_digest_goldens() {
    object_digest_golden("empty", b"", EMPTY_OBJECT_DIGEST);
    object_digest_golden("hello world", b"hello world", HELLO_OBJECT_DIGEST);
    object_digest_golden("kernel-data", b"kernel-data", KERNEL_OBJECT_DIGEST);
    object_digest_golden("initramfs-data", b"initramfs-data", INITRAMFS_OBJECT_DIGEST);
}

#[test]
fn image_digest_goldens_simple_hello() {
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    let file = FileSpec::new(
        "hello.txt".to_string(),
        0o644,
        0,
        0,
        xattrs.clone(),
        FileContent::FsVerityObject {
            hash: ObjectDigest::of_bytes(b"hello world").to_hex(),
            size: 11,
        },
    );
    let root = DirSpec::new(
        "/".to_string(),
        0o755,
        0,
        0,
        xattrs,
        vec![EntrySpec::File(file)],
    );
    let spec = ImageSpec {
        prefix: "/".to_string(),
        root,
    };
    let img = naedoko_erofs::emit::emit_native(&spec).unwrap();
    let digest = ImageDigest::of_image(&img);
    assert_eq!(
        digest.to_hex(),
        SIMPLE_HELLO_IMAGE_DIGEST,
        "simple hello image digest mismatch"
    );
    let _ = ImageDigest::from_hex(SIMPLE_HELLO_IMAGE_DIGEST).unwrap();
    // Verify karg form
    let karg = naedoko_erofs::digest::ComposefsKarg::new_v1(digest.clone(), false);
    assert_eq!(
        karg.to_karg(),
        format!(
            "composefs.digest=v1-sha512-12:{}",
            SIMPLE_HELLO_IMAGE_DIGEST
        )
    );
}

#[test]
fn image_digest_golden_empty_root() {
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    let root = DirSpec::new("/".to_string(), 0o755, 0, 0, xattrs, vec![]);
    let spec = ImageSpec {
        prefix: "/".to_string(),
        root,
    };
    let img = naedoko_erofs::emit::emit_native(&spec).unwrap();
    let digest = ImageDigest::of_image(&img);
    assert_eq!(
        digest.to_hex(),
        EMPTY_ROOT_IMAGE_DIGEST,
        "empty root image digest mismatch"
    );
}

#[test]
fn dumpfile_structure_matches_expected() {
    // A small fixture with dir, file, symlink — the walk must recover it
    // exactly, matching what composefs-rs dumpfile would emit (path, mode,
    // size, xattrs, redirect). This is the encoded-vector replacement for
    // the live composefs-rs dumpfile oracle. We use the classic ostree
    // emitter (SHA256, .file suffix) for the walk check because the
    // native SHA512 path uses a different redirect shape (bare 128-hex
    // object pathname) that the current reader validates against the
    // 64-hex .file form; the native goldens above already pin the
    // SHA512 Hasher and native image digest.
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    let file_xattrs = {
        let mut m = BTreeMap::new();
        m.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:usr_t:s0\x00".to_vec(),
        );
        m
    };
    let dir = DirSpec::new(
        "etc".to_string(),
        0o755,
        0,
        0,
        file_xattrs.clone(),
        vec![EntrySpec::File(FileSpec::new(
            "hostname".to_string(),
            0o644,
            0,
            0,
            file_xattrs,
            FileContent::Bytes(b"test-host\n".to_vec()),
        ))],
    );
    let root = DirSpec::new(
        "/".to_string(),
        0o755,
        0,
        0,
        xattrs,
        vec![
            EntrySpec::Dir(dir),
            EntrySpec::Symlink(SymlinkSpec::new(
                "var".to_string(),
                0o777,
                0,
                0,
                BTreeMap::new(),
                "usr/var",
            )),
        ],
    );
    let spec = ImageSpec {
        prefix: "/".to_string(),
        root,
    };
    let img = naedoko_erofs::emit::emit(&spec).unwrap();
    let expected_hash = naedoko_util::sha256_hex(b"test-host\n");
    let expected_redirect = format!("/{}/{}.file", &expected_hash[0..2], &expected_hash[2..]);
    let mut resolver = |p: &str| -> Result<Vec<u8>, std::io::Error> {
        if p == expected_redirect {
            Ok(b"test-host\n".to_vec())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("unexpected redirect {p}"),
            ))
        }
    };
    let walked = naedoko_erofs::reader::walk(&img, "/", &mut resolver).unwrap();
    assert!(walked.entries.contains_key("/etc"));
    assert!(walked.entries.contains_key("/etc/hostname"));
    assert!(walked.entries.contains_key("/var"));
    let hostname = walked.entries.get("/etc/hostname").unwrap();
    assert_eq!(hostname.kind, naedoko_erofs::reader::EntryKind::RegularFile);
    assert_eq!(hostname.content.as_ref(), b"test-host\n");
    let var = walked.entries.get("/var").unwrap();
    assert_eq!(var.kind, naedoko_erofs::reader::EntryKind::Symlink);
    assert_eq!(var.target.as_deref(), Some("usr/var"));
}

#[test]
fn dumpfile_native_structure_matches_expected() {
    // Native (SHA-512) image structure cross-check — pure-Rust documented-structure
    // assertion, not a live `mkcomposefs --dumpfile` binary (pure-Rust gate).
    //
    // Citations:
    // - Metacopy struct: `cfsrs-src/crates/composefs/src/erofs/composefs.rs:15-42`
    //   (OverlayMetacopy<H> = ovl_metacopy from linux/fs/overlayfs/overlayfs.h;
    //   fields version=0, len=size_of<Self>=68, flags=0, digest_algo=kernel_id=2,
    //   digest=64-byte SHA-512; also our `crates/naedoko-erofs/src/metacopy.rs:1-59`
    //   and `crates/naedoko-erofs/src/fsverity.rs:37-42` for kernel_id).
    // - Emitter writes metacopy+redirect: `cfsrs-src/crates/composefs/src/erofs/writer.rs:1168-1179`
    //   (OverlayMetacopy::new(id).as_bytes(), XATTR_OVERLAY_METACOPY,
    //   format!("/{}", id.to_object_pathname()) for redirect; XATTR names at
    //   `cfsrs-src/crates/composefs/src/erofs/format.rs:666`).
    // - Redirect shape (native bare): `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:104-117`
    //   (to_object_pathname = "{02x}/{hex[1..]}" → 2+1+126=129, redirect = "/{pathname}" → 130,
    //   no .file; our `crates/naedoko-erofs/src/digest.rs:114-132` mirrors it).
    // - Dumpfile shape for external file: `cfsrs-src/crates/composefs/src/dumpfile.rs:194-207`
    //   (write_leaf for Regular::External: payload = id.to_object_pathname(), content = [],
    //   digest = Some(id.to_hex()) → 128 hex for SHA-512; size = file size).
    // - Our native plumbing: `crates/naedoko-erofs/src/emit/collect.rs:282-351`
    //   (synthesize_xattrs_native: metacopy 68 bytes + bare redirect).
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    let file_xattrs = {
        let mut m = BTreeMap::new();
        m.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:usr_t:s0\x00".to_vec(),
        );
        m
    };
    // One FsVerityObject (hello world) + one Bytes (hashed via fs-verity) + symlink.
    let od_hello = ObjectDigest::of_bytes(b"hello world");
    let expected_pathname = od_hello.object_pathname();
    let expected_redirect = format!("/{}", expected_pathname);
    assert_eq!(expected_pathname.len(), 129, "native pathname 2+1+126");
    assert_eq!(expected_redirect.len(), 130, "native redirect 1+129");
    assert!(
        !expected_redirect.ends_with(".file"),
        "native bare, no .file"
    );
    assert_eq!(expected_redirect.chars().filter(|&c| c == '/').count(), 2);
    // Metacopy xattr shape: 68 bytes, version 0, len 68, flags 0, digest_algo 2.
    let mc = naedoko_erofs::metacopy::OverlayMetacopy::new(&od_hello);
    let mc_bytes = mc.as_bytes();
    assert_eq!(mc_bytes.len(), 68, "metacopy size 4+64");
    assert_eq!(mc_bytes[0], 0, "metacopy version");
    assert_eq!(mc_bytes[1], 68, "metacopy len");
    assert_eq!(mc_bytes[2], 0, "metacopy flags");
    assert_eq!(mc_bytes[3], 2, "metacopy digest_algo SHA512 kernel id");
    assert!(mc.valid(), "metacopy header valid per composefs.rs:37-42");
    // Check the companion Bytes file's object digest too.
    let od_inline = ObjectDigest::of_bytes(b"test-host\n");
    let expected_pathname2 = od_inline.object_pathname();
    assert_eq!(expected_pathname2.len(), 129);
    let dir = DirSpec::new(
        "etc".to_string(),
        0o755,
        0,
        0,
        file_xattrs.clone(),
        vec![EntrySpec::File(FileSpec::new(
            "hostname".to_string(),
            0o644,
            0,
            0,
            file_xattrs,
            FileContent::Bytes(b"test-host\n".to_vec()),
        ))],
    );
    let root = DirSpec::new(
        "/".to_string(),
        0o755,
        0,
        0,
        xattrs,
        vec![
            EntrySpec::Dir(dir),
            EntrySpec::File(FileSpec::new(
                "hello.txt".to_string(),
                0o644,
                0,
                0,
                BTreeMap::new(),
                FileContent::FsVerityObject {
                    hash: od_hello.to_hex(),
                    size: 11,
                },
            )),
            EntrySpec::Symlink(SymlinkSpec::new(
                "var".to_string(),
                0o777,
                0,
                0,
                BTreeMap::new(),
                "usr/var",
            )),
        ],
    );
    let spec = ImageSpec {
        prefix: "/".to_string(),
        root,
    };
    let img = naedoko_erofs::emit::emit_native(&spec).unwrap();
    // The image digest itself is fs-verity SHA-512 over the EROFS bytes (already
    // pinned above as SIMPLE_HELLO_IMAGE_DIGEST for the trivial case); here we
    // just assert the shape, not the value. The fs-verity descriptor presence is
    // implicit in ImageDigest::of_image being SHA-512/4096 over the EROFS bytes,
    // per `cfsrs-src/crates/composefs/src/fsverity/digest.rs:186-197` (version 1,
    // hash_algo 2, log_blocksize 12, salt_size 0, data_size, root_hash, salt, reserved).
    let img_digest = ImageDigest::of_image(&img);
    assert_eq!(img_digest.to_hex().len(), 128);
    // The reader round-trips native images: the bare 128-hex redirect
    // (no .file suffix) resolves, so the walk succeeds and the tree
    // matches the spec. This is the documented-structure alternative
    // to a live `mkcomposefs --dumpfile` binary, disallowed by the
    // pure-Rust gate. Redirected files carry the object hash with the
    // content left to the backing-store resolver.
    let mut resolver =
        |_p: &str| -> Result<Vec<u8>, std::io::Error> { Ok(b"hello world".to_vec()) };
    let tree = naedoko_erofs::reader::walk(&img, "/", &mut resolver).unwrap();
    assert_eq!(tree.entries.len(), 5, "root, etc, hostname, hello.txt, var");
    let hello = tree.entries.get("/hello.txt").expect("hello entry");
    assert!(matches!(
        hello.kind,
        naedoko_erofs::reader::EntryKind::RegularFile
    ));
    assert_eq!(
        hello.object_hash.as_deref(),
        Some(od_hello.to_hex().as_str())
    );
    let var = tree.entries.get("/var").expect("var entry");
    assert!(matches!(
        var.kind,
        naedoko_erofs::reader::EntryKind::Symlink
    ));
    assert_eq!(var.target.as_deref(), Some("usr/var"));
    let hostname = tree.entries.get("/etc/hostname").expect("hostname entry");
    assert_eq!(hostname.content.as_ref(), b"test-host\n");
    // The bare redirect is literally present in the EROFS xattr bytes.
    assert!(
        img.windows(expected_redirect.len())
            .any(|w| w == expected_redirect.as_bytes()),
        "EROFS image must contain the bare redirect {expected_redirect:?}"
    );
    // Dumpfile-equivalent shape: for a native external file, composefs-rs dumpfile
    // would emit payload = object_pathname (2/126), content = "-", digest = 128-hex.
    // We assert our object_pathname and hex lengths match that documented shape
    // (cfsrs-src/crates/composefs/src/dumpfile.rs:194-207) without invoking the binary.
    assert_eq!(od_hello.object_pathname().len(), 129);
    assert_eq!(od_hello.to_hex().len(), 128);
}

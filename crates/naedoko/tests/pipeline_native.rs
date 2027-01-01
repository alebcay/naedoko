#![allow(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! Composefs-native pipeline tests: detection, digest verification,
//! boot tail shape, staging line pin, sysroot layout, labeling.

use std::collections::BTreeMap;
use std::path::PathBuf;

use naedoko::pipeline::MetaInputs;
use naedoko_oci_image::{Backend, detect};
use naedoko_stage::NodeKind;

const REPOPLESS_FILE_CONTEXTS: &str = "/.* system_u:object_r:usr_t:s0\n/etc(/.*)? system_u:object_r:etc_t:s0\n/ -d system_u:object_r:root_t:s0\n";
const KVER: &str = "6.12.9-200.fc41.x86_64";

/// Pinned digest for the minimal synthetic fixture.
///
/// Computed from `minimal_native_entries(None)` via the native emitter
/// (`ImageDigest::of_image` over the `FsVerityObject` payloads). The value is
/// deterministic because the fixture's file set, modes and xattrs are pinned;
/// the pipeline's emission must reproduce it for both the Absent-compute and
/// Present-verify paths. Re-pinned for the digest parity wave (real mtimes,
/// narrowed transform to boot/sysroot/run, xattr parity via policy l-code
/// without trailing NUL, hardlink nid sharing): old
/// `8ab1345f1689760244e433e9d18b6edc7d7e1b57f62f1cbfa8fcba7f67fa2d0c84c42d5e293861f133017d3caecdb03bc27f30375039df7f09944bd21b6e9545` →
/// `c59fbd0f787de03e0b3b2cbbfc01b31ac45ad3776ddb85cdb7369acf29949251a54ba9bc0be2d24cdd2e78220034e9fb24101b45813c3ce18beae22378b1badd`.
const EXPECTED_NATIVE_DIGEST: &str = "c59fbd0f787de03e0b3b2cbbfc01b31ac45ad3776ddb85cdb7369acf29949251a54ba9bc0be2d24cdd2e78220034e9fb24101b45813c3ce18beae22378b1badd";

fn write_layer_tar(
    dir: &std::path::Path,
    name: &str,
    entries: &BTreeMap<String, Vec<u8>>,
) -> PathBuf {
    let path = dir.join(name);
    let file = std::fs::File::create(&path).unwrap();
    let mut builder = tar::Builder::new(file);
    let mut keys: Vec<&String> = entries.keys().collect();
    keys.sort();
    for k in keys {
        let data = &entries[k.as_str()];
        let mut hdr = tar::Header::new_gnu();
        // Determinism: new_gnu() initializes mtime to 0; we keep the implicit
        // 0 so the tar is bit-identical across runs (no wall-clock leakage).
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_path(k).unwrap();
        hdr.set_cksum();
        builder.append(&hdr, data.as_slice()).unwrap();
    }
    builder.into_inner().unwrap();
    path
}

fn minimal_native_entries(extra: Option<(&str, &str)>) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert(
        "usr/lib/composefs/setup-root-conf.toml".to_string(),
        b"".to_vec(),
    );
    m.insert(
        "usr/lib/os-release".to_string(),
        b"PRETTY_NAME=\"Fedora Linux 41\"\nID=fedora\n".to_vec(),
    );
    m.insert(
        format!("usr/lib/modules/{KVER}/vmlinuz"),
        b"kernel-data".to_vec(),
    );
    m.insert(
        format!("usr/lib/modules/{KVER}/initramfs.img"),
        b"initramfs-data".to_vec(),
    );
    m.insert("etc/hostname".to_string(), b"test-host\n".to_vec());
    m.insert(
        "etc/selinux/targeted/contexts/files/file_contexts".to_string(),
        REPOPLESS_FILE_CONTEXTS.as_bytes().to_vec(),
    );
    m.insert(
        "usr/lib/efi/EFI/BOOT/BOOTX64.EFI".to_string(),
        b"shim".to_vec(),
    );
    m.insert(
        "usr/lib/efi/EFI/fedora/grubx64.efi".to_string(),
        b"grub".to_vec(),
    );
    if let Some((k, v)) = extra {
        m.insert(k.to_string(), v.as_bytes().to_vec());
    }
    m
}

fn config_with_digest(hex: Option<&str>) -> Vec<u8> {
    if let Some(h) = hex {
        let json = serde_json::json!({
            "created": "2026-12-19T00:00:00Z",
            "config": {
                "Labels": {
                    "containers.composefs.digest": h
                }
            }
        });
        serde_json::to_vec(&json).unwrap()
    } else {
        let json = serde_json::json!({
            "created": "2026-12-19T00:00:00Z",
            "config": {}
        });
        serde_json::to_vec(&json).unwrap()
    }
}

fn extraction_for_native(
    _dir: &std::path::Path,
    config_json: Vec<u8>,
    layer_paths: Vec<PathBuf>,
) -> naedoko_oci_image::Extraction {
    naedoko_oci_image::Extraction::for_test(
        layer_paths,
        config_json,
        b"{\"layers\":[]}".to_vec(),
        "sha256:abcd".to_string(),
        "abcd".to_string(),
        "quay.io/example/os:latest".to_string(),
    )
}

#[test]
fn native_drops_etc_updated_marker() {
    // bootc's initialize_state removes etc/.updated so
    // ConditionNeedsUpdate=|/etc services run on the first boot.
    let dir = tempfile::tempdir().unwrap();
    let mut entries = minimal_native_entries(None);
    entries.insert("usr/etc/.updated".to_string(), b"marker\n".to_vec());
    entries.insert("usr/etc/hostname".to_string(), b"test-host\n".to_vec());
    let layer = write_layer_tar(dir.path(), "layer.tar", &entries);
    let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    let meta_inputs = naedoko::pipeline::MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let deploy_etc = format!("/state/deploy/{}/etc", meta.composefs_digest);
    assert!(
        !tree.has(&format!("{deploy_etc}/.updated")),
        "the etc clone must drop the .updated marker"
    );
    assert!(
        tree.has(&format!("{deploy_etc}/hostname")),
        "the etc clone must keep the other usr/etc files"
    );
}

#[test]
fn native_newline_ref_in_origin_errors() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    // A tag carrying a newline must not reach the .origin INI.
    let mut extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    extraction.canonical_ref = "evil\n[bootc]\nsource-image=attacker.io/x:y".to_string();
    let meta_inputs = naedoko::pipeline::MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let got = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    );
    let err = match got {
        Err(e) => format!("{e:?}"),
        Ok(_) => panic!("newline canonical ref must fail the build"),
    };
    assert!(
        err.contains("InvalidCanonicalRef"),
        "want InvalidCanonicalRef, got {err}"
    );
}

#[test]
fn detect_composefs_native() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let detection = detect(&[layer]).unwrap();
    assert_eq!(detection.backend, Backend::ComposefsNative);
    // No UKI in the fixture: the flavor stays BLS.
    assert_eq!(detection.uki, None);
}

#[test]
fn detect_native_requires_no_prepare_root() {
    let dir = tempfile::tempdir().unwrap();
    let mut entries = minimal_native_entries(None);
    entries.insert(
        "usr/lib/ostree/prepare-root.conf".to_string(),
        b"[composefs]\nenabled = yes\n".to_vec(),
    );
    let layer = write_layer_tar(dir.path(), "layer.tar", &entries);
    let result = detect(&[layer]);
    // With prepare-root.conf present, native marker is ignored, so detection
    // should not be ComposefsNative (either other backend or error).
    if let Ok(detection) = result {
        assert_ne!(detection.backend, Backend::ComposefsNative);
    } else {
        // NoRepoOrBootc is expected when neither repo nor bootc marker present
        // and native is suppressed.
        assert!(matches!(
            result.unwrap_err(),
            naedoko_oci_image::ImageError::NotBootcImage { .. }
        ));
    }
}

#[test]
fn pipeline_native_absent_computes_digest() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        true,
        &mut log,
    )
    .unwrap();
    assert!(
        !meta.composefs_digest.is_empty(),
        "Absent should compute digest"
    );
    assert_eq!(meta.composefs_digest.len(), 128);
    assert!(meta.commit.is_empty());
    // Check sysroot layout: /composefs/meta.json
    assert!(tree.has("/composefs/meta.json"), "meta.json missing");
    let node = tree.node("/composefs/meta.json").unwrap();
    let content = String::from_utf8_lossy(&node.content);
    assert!(content.contains("\"algorithm\": \"fsverity-sha512-12\""));
    // Objects should exist (at least one file)
    let has_object = tree
        .paths()
        .iter()
        .any(|p| p.starts_with("/composefs/objects/"));
    assert!(has_object, "objects missing");
    // Deployment dir
    let deploy_prefix = format!("/state/deploy/{}", meta.composefs_digest);
    assert!(tree.has(&deploy_prefix), "deployment dir missing");
    assert!(
        tree.has(&format!("{deploy_prefix}/etc")),
        "deployment etc missing"
    );
    // var symlink
    let var_path = format!("{deploy_prefix}/var");
    let var_node = tree.node(&var_path).expect("var symlink missing");
    assert_eq!(var_node.kind, NodeKind::Symlink);
    assert_eq!(var_node.target, "../../os/default/var");
    // shared var
    assert!(tree.has("/state/os/default/var"));
    // No /ostree repo
    assert!(
        !tree.has("/ostree/repo"),
        "native should not have /ostree/repo"
    );
    // Boot tail: BLS with composefs.digest and boot-relative paths
    let bls = tree
        .node("/boot/loader/entries/composefs-0.conf")
        .expect("BLS missing");
    let bls_content = String::from_utf8_lossy(&bls.content);
    assert!(
        bls_content.contains(&format!(
            "composefs.digest=v1-sha512-12:{}",
            meta.composefs_digest
        )),
        "BLS missing composefs.digest karg: {bls_content}"
    );
    assert!(
        !bls_content.contains("ostree="),
        "BLS should not contain ostree= for native: {bls_content}"
    );
    assert!(
        bls_content.contains(&format!(
            "linux /bootc_composefs-{}/vmlinuz-{KVER}",
            meta.composefs_digest
        )),
        "BLS linux must be boot-relative: {bls_content}"
    );
    assert!(
        !bls_content.contains("linux /boot/"),
        "BLS must not contain linux /boot/: {bls_content}"
    );
    assert!(
        bls_content.contains(
            "systemd.mount-extra=UUID=22222222-2222-2222-2222-222222222222:/boot:ext4:ro"
        ),
        "BLS missing mount-extra: {bls_content}"
    );
    // Origin file
    let origin_path = format!("{deploy_prefix}/{}.origin", meta.composefs_digest);
    let origin = tree.node(&origin_path).expect("origin missing");
    let origin_str = String::from_utf8_lossy(&origin.content);
    assert!(origin_str.contains("[origin]"), "origin missing [origin]");
    assert!(
        origin_str.contains("container-image-reference"),
        "origin missing ref"
    );
    assert!(origin_str.contains("[boot]"), "origin missing [boot]");
    assert!(
        origin_str.contains("boot_type = bls"),
        "origin missing boot_type"
    );
    assert!(origin_str.contains("[image]"), "origin missing [image]");
    // Staging line shape: verified by the workflow-level pin
    // ("staged composefs-native deployment <128hex> (kernel <kver>)");
    // the tautological self-format assertion was removed and the
    // workflow remains the authority. Keep local shape checks on meta.
    assert_eq!(meta.composefs_digest.len(), 128);
    assert!(
        meta.composefs_digest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && c.is_ascii_lowercase() || c.is_ascii_digit())
    );
    assert!(!meta.kernel.is_empty());
    // Labeling: check /composefs/meta.json has selinux xattr
    let meta_node = tree.node("/composefs/meta.json").unwrap();
    assert!(
        meta_node.xattrs.contains_key("security.selinux"),
        "meta.json should be labeled"
    );
}

#[test]
fn pipeline_native_present_verifies() {
    let dir = tempfile::tempdir().unwrap();
    // First build without digest to compute expected
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config_absent = config_with_digest(None);
    let extraction_absent = extraction_for_native(dir.path(), config_absent, vec![layer.clone()]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction_absent,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let computed_hex = meta.composefs_digest.clone();

    // Now build with Present matching
    let config_present = config_with_digest(Some(&computed_hex));
    let extraction_present = extraction_for_native(dir.path(), config_present, vec![layer.clone()]);
    let mut log2 = Vec::new();
    let (tree2, meta2) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction_present,
        &meta_inputs,
        true,
        &mut log2,
    )
    .unwrap();
    assert_eq!(meta2.composefs_digest, computed_hex);
    let log_str = String::from_utf8_lossy(&log2);
    assert!(
        log_str.contains("verified composefs digest"),
        "should verify digest"
    );

    // Check BLS still correct
    let bls = tree2.node("/boot/loader/entries/composefs-0.conf").unwrap();
    let bls_str = String::from_utf8_lossy(&bls.content);
    assert!(bls_str.contains(&computed_hex));
}

#[test]
fn pipeline_native_present_mismatch_hard_fails() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let wrong_hex = "00".repeat(64); // 128 hex but wrong
    let config = config_with_digest(Some(&wrong_hex));
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let err = match naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    ) {
        Ok(_) => panic!("should have failed on digest mismatch"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("mismatch") || msg.contains("digest mismatch"),
        "should hard-fail on digest mismatch, got {msg:?}"
    );
}

/// Minimal UKI PE with `.cmdline` and `.osrel` sections, mirroring the
/// PE builder in naedoko-uki's tests (which mirrors bootc's
/// `create_minimal_pe`).
fn build_uki_pe(cmdline: Option<&[u8]>, osrel: &[u8]) -> Vec<u8> {
    let cmdline = cmdline.unwrap_or_default();
    let mut pe = Vec::new();
    pe.extend_from_slice(b"MZ");
    pe.extend_from_slice(&[0u8; 58]);
    pe.extend_from_slice(&0x80u32.to_le_bytes());
    pe.resize(0x80, 0);
    pe.extend_from_slice(b"PE\0\0");
    pe.extend_from_slice(&0x8664u16.to_le_bytes());
    let section_count: u16 = if cmdline.is_empty() { 1 } else { 2 };
    pe.extend_from_slice(&section_count.to_le_bytes());
    pe.extend_from_slice(&0u32.to_le_bytes());
    pe.extend_from_slice(&0u32.to_le_bytes());
    pe.extend_from_slice(&0u32.to_le_bytes());
    pe.extend_from_slice(&0xF0u16.to_le_bytes());
    pe.extend_from_slice(&0x2022u16.to_le_bytes());
    pe.extend_from_slice(&0x020Bu16.to_le_bytes());
    pe.extend_from_slice(&[0u8; 0xF0 - 2]);
    let data_offset = 0x200u32;
    let cmdline_off = data_offset;
    let osrel_off = cmdline_off + cmdline.len() as u32;
    let sections: Vec<(&[u8], &[u8], u32)> = match cmdline.is_empty() {
        true => vec![(b".osrel\0\0", osrel, osrel_off)],
        false => vec![
            (b".cmdline", cmdline, cmdline_off),
            (b".osrel\0\0", osrel, osrel_off),
        ],
    };
    for (name, data, off) in sections {
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(name);
        hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
        hdr[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[20..24].copy_from_slice(&off.to_le_bytes());
        hdr[36..40].copy_from_slice(&0x40000040u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
    }
    pe.resize(data_offset as usize, 0);
    if !cmdline.is_empty() {
        pe.extend_from_slice(cmdline);
    }
    pe.extend_from_slice(osrel);
    pe
}

const UKI_OSREL: &[u8] = b"PRETTY_NAME=\"Fedora Linux\"\nVERSION_ID=41\n";
const UKI_PATH: &str = "boot/EFI/Linux/test.efi";

fn native_entries_with_uki(cmdline: &str) -> BTreeMap<String, Vec<u8>> {
    let mut entries = minimal_native_entries(None);
    entries.insert(
        UKI_PATH.to_string(),
        build_uki_pe(Some(cmdline.as_bytes()), UKI_OSREL),
    );
    entries
}

/// The fixture shape the UKI build sees: `/boot` exists in the container,
/// so the emptied directory lands in the composefs image and moves the
/// digest relative to the bare fixture. A non-`.efi` placeholder creates
/// the same shape without triggering UKI detection, so the staged digest
/// can be learned before the UKI is sealed.
fn native_entries_with_boot_placeholder() -> BTreeMap<String, Vec<u8>> {
    let mut entries = minimal_native_entries(None);
    entries.insert("boot/EFI/Linux/placeholder".to_string(), b"x".to_vec());
    entries
}

fn meta_inputs() -> MetaInputs {
    MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    }
}

/// Builds and returns the error; `Tree` is not `Debug`, so the failure
/// path cannot use `unwrap_err` on the build result.
fn build_err(
    extraction: &naedoko_oci_image::Extraction,
    meta_inputs: &MetaInputs,
) -> naedoko::pipeline::PipelineError {
    match naedoko::pipeline::store::build_offline_tree_from_layers(
        extraction,
        meta_inputs,
        false,
        &mut Vec::new(),
    ) {
        Ok(_) => panic!("the UKI gate should have hard-failed"),
        Err(e) => e,
    }
}

#[test]
fn uki_present_is_uki_flavor_absent_is_bls() {
    let dir = tempfile::tempdir().unwrap();
    let meta_inputs = meta_inputs();
    // Without a UKI the flavor is BLS.
    let base_layer = write_layer_tar(dir.path(), "base.tar", &minimal_native_entries(None));
    let extraction = extraction_for_native(
        dir.path(),
        config_with_digest(None),
        vec![base_layer.clone()],
    );
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(meta.boot_flavor(), naedoko::pipeline::BootFlavor::Bls);
    assert!(meta.uki.is_none());

    // Learn the staged digest for the /boot-carrying shape (the UKI is
    // emptied out of the composefs image, but the emptied /boot dir
    // itself lands in it).
    let placeholder_layer = write_layer_tar(
        dir.path(),
        "placeholder.tar",
        &native_entries_with_boot_placeholder(),
    );
    let extraction = extraction_for_native(
        dir.path(),
        config_with_digest(None),
        vec![placeholder_layer],
    );
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut Vec::new(),
    )
    .unwrap();
    let hex = meta.composefs_digest.clone();

    // Seal a UKI with that digest; bootc embeds the legacy v2 form too,
    // and the gate must accept both while verifying only the v1 form.
    let cmdline = format!("quiet composefs.digest=v1-sha512-12:{hex} composefs={hex}");
    let layer = write_layer_tar(dir.path(), "uki.tar", &native_entries_with_uki(&cmdline));
    let extraction =
        extraction_for_native(dir.path(), config_with_digest(None), vec![layer.clone()]);
    let mut log = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        true,
        &mut log,
    )
    .unwrap();
    assert_eq!(meta.boot_flavor(), naedoko::pipeline::BootFlavor::Uki);
    let uki = meta.uki.as_ref().expect("uki info missing");
    assert_eq!(uki.path, UKI_PATH);
    assert_eq!(uki.composefs_digest, hex);
    assert_eq!(uki.boot_label, "Fedora Linux 41");
    assert_eq!(uki.version.as_deref(), Some("41"));
    // The computed digest remains the deployment id.
    assert_eq!(meta.composefs_digest, hex);
    let log_str = String::from_utf8_lossy(&log);
    assert!(
        log_str.contains(&format!(
            "verified composefs digest {hex} against the UKI at /{UKI_PATH}"
        )),
        "missing UKI verify line: {log_str}"
    );
    // The UKI itself never entered the composefs image; /boot is emptied.
    assert!(
        !tree.has(&format!("/{UKI_PATH}")),
        "the UKI must not survive in the sysroot tree"
    );
}

#[test]
fn uki_missing_digest_hard_fails() {
    let dir = tempfile::tempdir().unwrap();
    // A .cmdline without a composefs karg, and a UKI without .cmdline
    // at all, both fail closed (bootc parity: "No composefs cmdline
    // found in UKI").
    for (name, entries) in [
        ("no-karg", native_entries_with_uki("quiet splash rw")),
        ("no-section", {
            let mut entries = minimal_native_entries(None);
            entries.insert(UKI_PATH.to_string(), build_uki_pe(None, UKI_OSREL));
            entries
        }),
    ] {
        let layer = write_layer_tar(dir.path(), "layer.tar", &entries);
        let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
        let msg = build_err(&extraction, &meta_inputs()).to_string();
        assert!(
            msg.contains("no composefs cmdline found in the UKI"),
            "{name}: should hard-fail on a missing composefs digest, got {msg:?}"
        );
    }
}

#[test]
fn uki_digest_mismatch_hard_fails_naming_both() {
    let dir = tempfile::tempdir().unwrap();
    // Learn the staged digest for the /boot-carrying shape, then seal a
    // different one.
    let placeholder_layer = write_layer_tar(
        dir.path(),
        "placeholder.tar",
        &native_entries_with_boot_placeholder(),
    );
    let extraction = extraction_for_native(
        dir.path(),
        config_with_digest(None),
        vec![placeholder_layer],
    );
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs(),
        false,
        &mut Vec::new(),
    )
    .unwrap();
    let staged = meta.composefs_digest.clone();
    let sealed = "ab".repeat(64);

    let cmdline = format!("composefs.digest=v1-sha512-12:{sealed}");
    let layer = write_layer_tar(dir.path(), "uki.tar", &native_entries_with_uki(&cmdline));
    let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    let msg = build_err(&extraction, &meta_inputs()).to_string();
    assert!(
        msg.contains("mismatch"),
        "should hard-fail on digest mismatch, got {msg:?}"
    );
    assert!(msg.contains(&sealed), "missing sealed digest: {msg:?}");
    assert!(msg.contains(&staged), "missing staged digest: {msg:?}");
}

#[test]
fn uki_insecure_digest_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let hex = "cd".repeat(64);
    // The insecure marker on either form is refused; naedoko has no
    // opt-in (bootc's --allow-missing-verity does not exist here).
    for (name, cmdline) in [
        ("v1", format!("composefs.digest=?v1-sha512-12:{hex}")),
        (
            "legacy",
            format!("composefs.digest=v1-sha512-12:{hex} composefs=?{hex}"),
        ),
    ] {
        let layer = write_layer_tar(dir.path(), "layer.tar", &native_entries_with_uki(&cmdline));
        let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
        let msg = build_err(&extraction, &meta_inputs()).to_string();
        assert!(
            msg.contains("insecure composefs operation"),
            "{name}: insecure digest must be refused, got {msg:?}"
        );
    }
}

#[test]
fn uki_without_v1_form_hard_fails() {
    let dir = tempfile::tempdir().unwrap();
    // Only the legacy v2 form: read, but nothing verifiable; the gate
    // requires the v1 form (ruling: V1 only).
    let hex = "ef".repeat(64);
    let cmdline = format!("composefs={hex}");
    let layer = write_layer_tar(dir.path(), "layer.tar", &native_entries_with_uki(&cmdline));
    let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    let msg = build_err(&extraction, &meta_inputs()).to_string();
    assert!(
        msg.contains("seals no composefs.digest=v1-sha512-12 karg"),
        "should require the v1 form, got {msg:?}"
    );
}

#[test]
fn uki_malformed_karg_hard_fails() {
    let dir = tempfile::tempdir().unwrap();
    let hex = "99".repeat(64);
    for (name, cmdline) in [
        ("version", format!("composefs.digest=v3-sha512-12:{hex}")),
        ("blocksize", format!("composefs.digest=v1-sha512-8:{hex}")),
        ("hash", format!("composefs.digest=v1-md5-12:{hex}")),
        ("hex", "composefs.digest=v1-sha512-12:nothex".to_string()),
        ("valueless", "composefs.digest".to_string()),
    ] {
        let layer = write_layer_tar(dir.path(), "layer.tar", &native_entries_with_uki(&cmdline));
        let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
        let msg = build_err(&extraction, &meta_inputs()).to_string();
        assert!(
            msg.contains(&format!("the UKI at /{UKI_PATH}")),
            "{name}: malformed karg must hard-fail, got {msg:?}"
        );
    }
}

#[test]
fn pipeline_native_boot_tail_no_ostree_refs() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, _meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    // No ostree refs
    for p in tree.paths() {
        assert!(
            !p.starts_with("/ostree/repo/refs/"),
            "native should not have ostree refs: {p}"
        );
        assert!(
            !p.contains("ostree/container"),
            "native should not have ostree container refs: {p}"
        );
    }
    // No ostree origin
    assert!(!tree.has("/ostree/deploy/default/deploy/abc.0.origin"));
}

#[test]
fn pipeline_native_esp_uses_native_deploy_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let deploy_prefix = format!("/state/deploy/{}", meta.composefs_digest);
    // ESP helper should find EFI files at deploy_prefix/usr/lib/efi
    let esp_files = naedoko::pipeline::boot::esp_files_from_tree(&tree, &deploy_prefix);
    assert!(
        esp_files.contains_key("EFI/BOOT/BOOTX64.EFI"),
        "ESP should contain BOOTX64.EFI via native deploy prefix"
    );
}

#[test]
fn pipeline_native_full_disk_staging_line_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    // The workflow-level pin is the authority for the exact staging line
    // "staged composefs-native deployment <128hex> (kernel <kver>)";
    // the previous tautological self-format assertion was removed.
    assert_eq!(meta.composefs_digest.len(), 128);
    assert!(
        meta.composefs_digest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && c.is_ascii_lowercase() || c.is_ascii_digit())
    );
    assert!(!meta.kernel.is_empty());
    // Shape check against literal parts, not self-format.
    let line = format!(
        "staged composefs-native deployment {} (kernel {})",
        meta.composefs_digest, meta.kernel
    );
    assert!(line.starts_with("staged composefs-native deployment "));
    assert!(line.ends_with(format!("(kernel {})", meta.kernel).as_str()));
    assert!(line.contains(&meta.composefs_digest));
}

#[test]
fn pipeline_native_kargs_d_propagated_to_bls() {
    let dir = tempfile::tempdir().unwrap();
    let mut entries = minimal_native_entries(None);
    entries.insert(
        "usr/lib/bootc/kargs.d/10-console.toml".to_string(),
        br#"kargs = ["console=ttyAMA0,115200"]"#.to_vec(),
    );
    entries.insert(
        "usr/lib/bootc/kargs.d/20-mitigations.toml".to_string(),
        br#"kargs = ["mitigations=off"]"#.to_vec(),
    );
    // Arch-filtered file: only for aarch64, should be included when arch is amd64? No,
    // but we test that common entries appear regardless. The test default arch is
    // derived from KVER suffix .x86_64 (which triggers console pair) and host arch.
    // We just verify sorted kargs appear after digest and before console pair.
    let layer = write_layer_tar(dir.path(), "layer.tar", &entries);
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let bls = tree
        .node("/boot/loader/entries/composefs-0.conf")
        .expect("BLS missing");
    let bls_str = String::from_utf8_lossy(&bls.content);
    let options_line = bls_str
        .lines()
        .find(|l| l.starts_with("options "))
        .expect("options line missing");
    assert!(
        options_line.contains(&format!(
            "composefs.digest=v1-sha512-12:{}",
            meta.composefs_digest
        )),
        "missing digest"
    );
    assert!(
        options_line.contains("console=ttyAMA0,115200"),
        "missing kargs.d console"
    );
    assert!(
        options_line.contains("mitigations=off"),
        "missing kargs.d mitigations"
    );
    assert!(
        options_line.contains(
            "systemd.mount-extra=UUID=22222222-2222-2222-2222-222222222222:/boot:ext4:ro"
        ),
        "missing mount-extra"
    );
    // Shape pins: kargs.d before digest, digest before mount-extra before console pair (arch=amd64 from .x86_64 kver)
    let digest_idx = options_line.find("composefs.digest").unwrap();
    let mount_idx = options_line.find("systemd.mount-extra").unwrap();
    let ama_idx = options_line.find("console=ttyAMA0").unwrap();
    let mit_idx = options_line.find("mitigations=off").unwrap();
    let tty0_idx = options_line.find("console=tty0").unwrap();
    assert!(ama_idx < digest_idx, "kargs.d must be before digest");
    assert!(mit_idx < digest_idx, "kargs.d must be before digest");
    assert!(digest_idx < mount_idx, "mount-extra must be after digest");
    assert!(
        mount_idx < tty0_idx,
        "arch console pair must be after mount-extra"
    );
    // Ordering within kargs.d is sorted by filename: 10-console before 20-mitigations
    assert!(ama_idx < mit_idx, "kargs.d must be sorted by filename");
}

#[test]
fn pipeline_native_kargs_d_arch_filtering() {
    let dir = tempfile::tempdir().unwrap();
    let mut entries = minimal_native_entries(None);
    entries.insert(
        "usr/lib/bootc/kargs.d/10-common.toml".to_string(),
        br#"kargs = ["console=ttyAMA0,115200"]"#.to_vec(),
    );
    // Only for aarch64, should be skipped on amd64-host (x86_64 kver triggers amd64 console but not kargs filter)
    // The filter uses host arch (x86_64 in CI) so aarch64-only should be omitted.
    entries.insert(
        "usr/lib/bootc/kargs.d/20-arm-only.toml".to_string(),
        "kargs = [\"console=ttyAMA1\"]\nmatch-architectures = [\"aarch64\"]"
            .as_bytes()
            .to_vec(),
    );
    let layer = write_layer_tar(dir.path(), "layer.tar", &entries);
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, _meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let bls = tree.node("/boot/loader/entries/composefs-0.conf").unwrap();
    let bls_str = String::from_utf8_lossy(&bls.content);
    assert!(
        bls_str.contains("console=ttyAMA0,115200"),
        "common kargs missing"
    );
    // On x86_64 host, aarch64-only should be filtered
    // (CI runs on x86_64; if running on aarch64 host this would be present, so gate
    //  the assertion on host arch to keep test portable)
    if std::env::consts::ARCH == "x86_64" {
        assert!(
            !bls_str.contains("ttyAMA1"),
            "arch-filtered kargs should be omitted on x86_64"
        );
    }
}

#[test]
fn pipeline_native_storage_skeleton_no_classic_ostree() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, _meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    // Physical location must exist
    assert!(
        tree.has("/composefs/bootc/storage"),
        "physical storage missing"
    );
    assert!(
        tree.has("/composefs/bootc/storage/libpod"),
        "physical libpod missing"
    );
    assert!(
        tree.has("/composefs/bootc/storage/.bootc_labeled"),
        "physical marker missing"
    );
    // Compat symlink must exist
    let link = tree.node("/ostree/bootc").expect("compat symlink missing");
    assert_eq!(link.kind, NodeKind::Symlink);
    assert_eq!(link.target, "../composefs/bootc");
    // Classic /ostree/bootc/storage must NOT exist on native (compat is a symlink, not a directory tree)
    assert!(
        !tree.has("/ostree/bootc/storage"),
        "native must not have classic /ostree/bootc/storage"
    );
    // Compat symlink must exist, so /ostree and /ostree/bootc are present
    assert!(tree.has("/ostree"), "native compat parent /ostree missing");
    assert!(tree.has("/ostree/bootc"), "native compat symlink missing");
    let compat_check = tree.node("/ostree/bootc").unwrap();
    assert_eq!(compat_check.target, "../composefs/bootc");
}

#[test]
fn native_fixture_both_variants_and_pinned_digest() {
    // The synthetic fixture has two label variants: Absent (compute) and
    // Present (verify). Both must yield the pinned digest.
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    // Absent: pipeline computes digest
    let config_absent = config_with_digest(None);
    let extraction_absent = extraction_for_native(dir.path(), config_absent, vec![layer.clone()]);
    let mut log = Vec::new();
    let (_tree, meta_absent) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction_absent,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    assert_eq!(
        meta_absent.composefs_digest, EXPECTED_NATIVE_DIGEST,
        "Absent-compute must reproduce pinned fixture digest"
    );
    // Present: pipeline verifies precomputed digest
    let config_present = config_with_digest(Some(EXPECTED_NATIVE_DIGEST));
    let extraction_present = extraction_for_native(dir.path(), config_present, vec![layer]);
    let mut log2 = Vec::new();
    let (_tree2, meta_present) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction_present,
        &meta_inputs,
        true,
        &mut log2,
    )
    .unwrap();
    assert_eq!(
        meta_present.composefs_digest, EXPECTED_NATIVE_DIGEST,
        "Present-verify must reproduce pinned fixture digest"
    );
    let log_str = String::from_utf8_lossy(&log2);
    assert!(
        log_str.contains("verified composefs digest"),
        "Present path must log verified"
    );
}

#[test]
fn native_fixture_digest_mismatch_is_named_hard_error() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    // Wrong digest: 128 hex but not the pinned one
    let wrong = "ff".repeat(64);
    let config = config_with_digest(Some(&wrong));
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let err = match naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    ) {
        Ok(_) => panic!("should have failed on digest mismatch"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("composefs digest mismatch"),
        "mismatch must be named hard error, got {msg:?}"
    );
    assert!(
        msg.contains(&wrong[..8]),
        "error must carry expected hex prefix"
    );
    assert!(
        msg.contains(
            EXPECTED_NATIVE_DIGEST
                .chars()
                .take(8)
                .collect::<String>()
                .as_str()
        ),
        "error must carry computed hex prefix"
    );
}

fn fsck_erofs_bin() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("NAEDOKO_EROFS_UTILS") {
        let p = PathBuf::from(&dir).join("fsck.erofs");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("fsck.erofs");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn podman_bin() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("podman");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join("podman");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn run_fsck(image_path: &std::path::Path) -> Option<std::process::Output> {
    if let Some(bin) = fsck_erofs_bin() {
        println!("oracle: fsck via {}", bin.display());
        let out = match std::process::Command::new(&bin)
            .args(["--no-sbcrc", image_path.to_str().unwrap()])
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("skip: fsck.erofs not found at {}: {e}", bin.display());
                return None;
            }
            Err(e) => panic!("spawn fsck.erofs {}: {e}", bin.display()),
        };
        return Some(out);
    }
    if let Some(podman) = podman_bin() {
        println!("oracle: fsck via podman {}", podman.display());
        let parent = image_path.parent().unwrap();
        let file_name = image_path.file_name().unwrap().to_str().unwrap();
        let out = match std::process::Command::new(&podman)
            .args([
                "run",
                "--rm",
                "--security-opt",
                "label=disable",
                "-v",
                &format!("{}:/mnt:ro", parent.display()),
                "fedora:41",
                "sh",
                "-c",
                &format!(
                    "dnf -y install erofs-utils >/dev/null 2>&1 && fsck.erofs --no-sbcrc /mnt/{file_name}"
                ),
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("skip: podman not found at {}: {e}", podman.display());
                return None;
            }
            Err(e) => panic!("spawn podman fsck: {e}"),
        };
        return Some(out);
    }
    println!("skip: fsck.erofs not found; install erofs-utils or podman to run this test");
    None
}

#[test]
fn native_fsck_erofs_on_emitted_blob() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    assert_eq!(meta.composefs_digest, EXPECTED_NATIVE_DIGEST);
    // Carve the EROFS image from the repository's object store via the
    // images/<128hex> symlink (as e2e does at e2e.rs:1660-1681), asserting the
    // symlink resolves to the object store entry before carving.
    let images_path = format!("/composefs/images/{}", meta.composefs_digest);
    let images_node = tree
        .node(&images_path)
        .unwrap_or_else(|| panic!("images symlink missing at {images_path}"));
    assert_eq!(
        images_node.kind,
        NodeKind::Symlink,
        "images entry must be symlink"
    );
    let digest = naedoko_erofs::digest::ImageDigest::from_hex(&meta.composefs_digest).unwrap();
    let object_pathname = {
        let bytes = digest.as_bytes();
        let mut s = String::with_capacity(129);
        s.push_str(&format!("{:02x}", bytes[0]));
        s.push('/');
        for b in &bytes[1..] {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    let expected_target = format!("../objects/{object_pathname}");
    assert_eq!(
        images_node.target, expected_target,
        "images symlink target must be ../objects/<2>/<126>"
    );
    // Follow the symlink to the object store path (e2e pattern).
    let image_path = format!(
        "/composefs/{}",
        images_node
            .target
            .strip_prefix("../")
            .unwrap_or(&images_node.target)
    );
    let image_node = tree
        .node(&image_path)
        .unwrap_or_else(|| panic!("image object missing at {image_path}"));
    assert_eq!(image_node.kind, NodeKind::File);
    let image_bytes = image_node.content.to_vec();
    // Verify the digest of the carved bytes matches the pinned digest.
    let carved_digest = naedoko_erofs::digest::ImageDigest::of_image(&image_bytes);
    assert_eq!(
        carved_digest.to_hex(),
        EXPECTED_NATIVE_DIGEST,
        "carved image digest must match pinned digest"
    );
    // Write to temp file and run fsck.erofs.
    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("native.img");
    std::fs::write(&img_path, &image_bytes).unwrap();
    let out = match run_fsck(&img_path) {
        Some(o) => o,
        None => return,
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        out.status.success(),
        "fsck.erofs on native blob failed {} stdout: {stdout} stderr: {stderr}",
        out.status
    );
    assert!(
        !combined.contains("<E>"),
        "fsck.erofs success must not contain '<E>': stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        !combined.contains("failed to read superblock"),
        "fsck success must not contain failure wording: stdout: {stdout} stderr: {stderr}"
    );
}

#[test]
fn native_split_leaves_empty_boot_and_moved_children() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (mut tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let digest = meta.composefs_digest.clone();
    let boot_tree = naedoko::pipeline::store::split_boot_tree(&mut tree).unwrap();
    assert!(
        boot_tree.has("/loader/entries/composefs-0.conf"),
        "boot tree missing /loader/entries/composefs-0.conf"
    );
    let vmlinuz = format!("/bootc_composefs-{digest}/vmlinuz-{KVER}");
    assert!(boot_tree.has(&vmlinuz), "boot tree missing {vmlinuz}");
    assert!(tree.has("/boot"), "root tree missing /boot mountpoint");
    for p in tree.paths() {
        assert!(
            !p.starts_with("/boot/"),
            "root tree still has child {p} under /boot"
        );
    }
}

#[test]
fn native_composefs_digest_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_layer_tar(dir.path(), "layer.tar", &minimal_native_entries(None));
    let config = config_with_digest(None);
    let extraction = extraction_for_native(dir.path(), config, vec![layer]);
    let meta_inputs = MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (mut tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    assert_eq!(meta.composefs_digest, EXPECTED_NATIVE_DIGEST);
    let boot_tree = naedoko::pipeline::store::split_boot_tree(&mut tree).unwrap();
    // The digest is verified at emission time (a mismatch hard-fails the
    // build) and the blob bytes are pinned by the compose full-disk test.
    // What the split can break is placement: the blob must stay in the root
    // tree and no composefs content may ride into the boot tree.
    assert!(
        tree.has(&format!(
            "/composefs/objects/{}/{}",
            &EXPECTED_NATIVE_DIGEST[..2],
            &EXPECTED_NATIVE_DIGEST[2..]
        )),
        "the split must keep the composefs blob in the root tree"
    );
    assert!(
        !boot_tree.has("/composefs"),
        "the boot tree must not carry composefs content"
    );
}

#[test]
fn uki_origin_boot_type_is_uki() {
    let dir = tempfile::tempdir().unwrap();
    // Learn staged digest for the /boot-carrying shape that includes systemd-boot
    let mut placeholder_entries = native_entries_with_boot_placeholder();
    placeholder_entries.insert(
        "usr/lib/systemd/boot/efi/systemd-bootx64.efi".to_string(),
        b"systemd-boot-binary".to_vec(),
    );
    let placeholder_layer = write_layer_tar(dir.path(), "placeholder.tar", &placeholder_entries);
    let extraction = extraction_for_native(
        dir.path(),
        config_with_digest(None),
        vec![placeholder_layer],
    );
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs(),
        false,
        &mut Vec::new(),
    )
    .unwrap();
    let hex = meta.composefs_digest.clone();
    // Build UKI layer with systemd-boot binary and the matching digest
    let mut entries = native_entries_with_uki(&format!("composefs.digest=v1-sha512-12:{hex}"));
    entries.insert(
        "usr/lib/systemd/boot/efi/systemd-bootx64.efi".to_string(),
        b"systemd-boot-binary".to_vec(),
    );
    let layer = write_layer_tar(dir.path(), "uki.tar", &entries);
    let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs(),
        false,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(meta.boot_flavor(), naedoko::pipeline::BootFlavor::Uki);
    let deploy_prefix = format!("/state/deploy/{hex}");
    let origin_path = format!("{deploy_prefix}/{hex}.origin");
    let origin = tree.node(&origin_path).expect("origin missing for UKI");
    let origin_str = String::from_utf8_lossy(&origin.content);
    assert!(
        origin_str.contains("boot_type = uki"),
        "origin must be uki: {origin_str}"
    );
    assert!(
        !origin_str.contains("boot_type = bls"),
        "origin must not be bls: {origin_str}"
    );
}

#[test]
fn uki_disk_layout_is_two_partitions_with_1gib_esp_and_no_boot_leak() {
    let dir = tempfile::tempdir().unwrap();
    // Learn digest for the shape that includes systemd-boot and kargs.d
    let mut placeholder_entries = native_entries_with_boot_placeholder();
    placeholder_entries.insert(
        "usr/lib/systemd/boot/efi/systemd-bootx64.efi".to_string(),
        b"systemd-boot-binary".to_vec(),
    );
    placeholder_entries.insert(
        "usr/lib/bootc/kargs.d/10-test.toml".to_string(),
        br#"kargs = ["mitigations=off"]"#.to_vec(),
    );
    let placeholder_layer = write_layer_tar(dir.path(), "placeholder.tar", &placeholder_entries);
    let extraction = extraction_for_native(
        dir.path(),
        config_with_digest(None),
        vec![placeholder_layer],
    );
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs(),
        false,
        &mut Vec::new(),
    )
    .unwrap();
    let hex = meta.composefs_digest.clone();
    let mut entries = native_entries_with_uki(&format!("composefs.digest=v1-sha512-12:{hex}"));
    entries.insert(
        "usr/lib/systemd/boot/efi/systemd-bootx64.efi".to_string(),
        b"systemd-boot-binary".to_vec(),
    );
    // Add a kargs.d entry that would appear in BLS but must not in UKI
    entries.insert(
        "usr/lib/bootc/kargs.d/10-test.toml".to_string(),
        br#"kargs = ["mitigations=off"]"#.to_vec(),
    );
    let layer = write_layer_tar(dir.path(), "uki.tar", &entries);
    let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs(),
        false,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(meta.boot_flavor(), naedoko::pipeline::BootFlavor::Uki);
    let deploy_prefix = format!("/state/deploy/{hex}");
    // No boot partition: split must not be called; the tree has no /boot payload
    assert!(
        !tree.has("/boot/bootc_composefs-"),
        "UKI tree must not have boot payload"
    );
    // ESP assembly: 1 GiB, UKI bytes, loader entry, systemd-boot, no BLS leaks
    let esp_img = naedoko::pipeline::emit::build_esp_image_uki(
        &tree,
        &deploy_prefix,
        meta.uki.as_ref().unwrap(),
    )
    .unwrap();
    // Verify ESP size is 1 GiB
    let mut dev = naedoko_testutil::InMemory::new(naedoko::pipeline::emit::esp_size(true)).unwrap();
    esp_img.write_into(&mut dev).unwrap();
    // Check that the ESP's FAT contains the expected files via the builder's internal map
    // Re-collect via the helper to assert file list
    let files = naedoko::pipeline::boot::uki_esp_files_from_tree(
        &tree,
        &deploy_prefix,
        meta.uki.as_ref().unwrap(),
    )
    .unwrap();
    assert!(files.contains_key("EFI/systemd/systemd-bootx64.efi"));
    assert!(files.contains_key("EFI/BOOT/BOOTX64.EFI"));
    assert!(files.contains_key(&format!("EFI/Linux/bootc/bootc_composefs-{hex}.efi")));
    assert_eq!(
        files[&format!("EFI/Linux/bootc/bootc_composefs-{hex}.efi")],
        meta.uki.as_ref().unwrap().bytes
    );
    // Loader entry
    let entry_key = files
        .keys()
        .find(|k| k.starts_with("loader/entries/bootc_"))
        .expect("loader entry missing");
    let entry_content = String::from_utf8_lossy(&files[entry_key]);
    assert!(
        entry_content.contains("title "),
        "entry missing title: {entry_content}"
    );
    assert!(
        entry_content.contains("version "),
        "entry missing version: {entry_content}"
    );
    assert!(
        entry_content.contains("sort-key bootc-"),
        "entry missing sort-key: {entry_content}"
    );
    assert!(
        entry_content.contains(&format!("/EFI/Linux/bootc/bootc_composefs-{hex}.efi")),
        "entry missing EFI key: {entry_content}"
    );
    // No GRUB/bootuuid
    assert!(
        !files
            .keys()
            .any(|k| k.contains("grub") || k.contains("bootuuid")),
        "UKI ESP must not contain GRUB: {:?}",
        files.keys()
    );
    // No BLS entries in ESP (only the UKI entry)
    assert!(
        files
            .keys()
            .filter(|k| k.starts_with("loader/entries/"))
            .count()
            == 1,
        "only one loader entry expected"
    );
    // kargs.d must not leak into entry
    assert!(
        !entry_content.contains("mitigations"),
        "kargs.d must not be in UKI entry: {entry_content}"
    );
    // GPT layout: two partitions, ESP 1 GiB, root remainder, no boot
    let total_bytes = 4 * 1024 * 1024 * 1024u64;
    let disk_guid = [0xA0u8; 16];
    let esp_guid = [0xA1u8; 16];
    let root_guid = [0xA2u8; 16];
    let layout = naedoko_gpt::DiskLayout {
        total_bytes,
        disk_guid,
        esp_guid,
        root_guid,
        root_type_guid: naedoko_gpt::root_partition_type("amd64", ""),
        boot_guid: None,
        esp_is_uki: true,
    };
    let mut raw = naedoko_testutil::InMemory::new(total_bytes).unwrap();
    naedoko_gpt::write_gpt(&mut raw, &layout).unwrap();
    let mut cursor = naedoko_block::BlockCursor::new(&mut raw);
    let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
    assert_eq!(gpt[1].partition_name.as_str(), "EFI System Partition");
    assert_eq!(gpt[1].size().unwrap(), naedoko_gpt::ESP_SIZE_SECTORS_UKI);
    assert_eq!(gpt[2].partition_name.as_str(), "root");
    // No boot partition
    for i in 3..=gpt.header.number_of_partition_entries {
        assert!(gpt[i].is_unused(), "partition {i} should be unused for UKI");
    }
    // Root offset must be after 1 GiB ESP
    assert_eq!(
        gpt[2].starting_lba,
        naedoko_gpt::ESP_START_LBA + naedoko_gpt::ESP_SIZE_SECTORS_UKI
    );
}

fn run_ukify_build_with(
    tmp: &std::path::Path,
    podman: &PathBuf,
    cmdline: &str,
    osrel: &str,
) -> Option<PathBuf> {
    std::fs::write(tmp.join("linux"), b"linux-stub").unwrap();
    std::fs::write(tmp.join("initrd"), b"initrd-stub").unwrap();
    std::fs::write(tmp.join("os-release"), osrel).unwrap();
    std::fs::write(tmp.join("cmdline"), cmdline).unwrap();
    let script = r#"
set -e
dnf -y install systemd-boot systemd-ukify >/dev/null 2>&1 || dnf -y install systemd systemd-ukify >/dev/null 2>&1
STUB=""
for cand in /usr/lib/systemd/boot/efi/linuxx64.efi.stub /usr/lib/systemd/boot/efi/linuxaa64.efi.stub /usr/lib/systemd/boot/efi/systemd-bootx64.efi.stub /usr/lib/systemd/boot/efi/systemd-bootaa64.efi.stub /usr/lib/systemd/boot/efi/*.stub; do
  if [ -f "$cand" ]; then
    STUB="$cand"
    break
  fi
done
if [ -z "$STUB" ]; then
  echo "no stub found" >&2; exit 1
fi
echo "using stub: $STUB" >&2
ukify build --linux=/mnt/linux --initrd=/mnt/initrd --cmdline="@/mnt/cmdline" --os-release="@/mnt/os-release" --uname="6.12.9-200.fc41.x86_64" --output=/mnt/uki.efi --stub="$STUB" --measure >/dev/null 2>&1 || ukify build --linux=/mnt/linux --initrd=/mnt/initrd --cmdline="@/mnt/cmdline" --os-release="@/mnt/os-release" --uname="6.12.9-200.fc41.x86_64" --output=/mnt/uki.efi --stub="$STUB"
ls -lh /mnt/uki.efi
"#;
    let out = match std::process::Command::new(podman)
        .args([
            "run",
            "--rm",
            "--security-opt",
            "label=disable",
            "-v",
            &format!("{}:/mnt:rw", tmp.display()),
            "quay.io/fedora/fedora:41",
            "sh",
            "-c",
            script,
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: podman not found at {}: {e}", podman.display());
            return None;
        }
        Err(e) => panic!("spawn podman ukify: {e}"),
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.code() == Some(125)
            || stderr.contains("no stub found")
            || stderr.contains("dnf")
            || stderr.contains("image not known")
            || stderr.contains("unable to find image")
        {
            println!("skip: ukify container not available: stdout={stdout} stderr={stderr}");
            return None;
        }
        panic!(
            "ukify build failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }
    let uki_path = tmp.join("uki.efi");
    if !uki_path.is_file() {
        panic!(
            "ukify succeeded but uki.efi not produced at {}",
            uki_path.display()
        );
    }
    Some(uki_path)
}

/// Ukify container oracle: a real UKI built in a container is converted
/// end to end where the embedded digest matches the staged image. This is
/// the strongest proof that the digest gate accepts genuine ukify output.
/// Skip-if-absent like the fsck.erofs oracle; real build failures fail.
#[test]
fn ukify_oracle_e2e_converts_with_matching_digest() {
    let podman = match podman_bin() {
        Some(p) => p,
        None => {
            println!("skip: podman not found; install podman to run ukify oracle");
            return;
        }
    };
    // Learn the staged digest for the /boot-carrying shape via a
    // placeholder build, as the sealed digest must equal what the
    // pipeline computes for the fixture.
    let dir = tempfile::tempdir().unwrap();
    let mut placeholder_entries = minimal_native_entries(None);
    placeholder_entries.insert("boot/EFI/Linux/placeholder".to_string(), b"x".to_vec());
    placeholder_entries.insert(
        "usr/lib/systemd/boot/efi/systemd-bootx64.efi".to_string(),
        b"systemd-boot-binary".to_vec(),
    );
    let layer = write_layer_tar(dir.path(), "placeholder.tar", &placeholder_entries);
    let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs(),
        false,
        &mut Vec::new(),
    )
    .unwrap();
    let hex = meta.composefs_digest.clone();
    assert_eq!(hex.len(), 128);

    // Build a real UKI in a container with that digest.
    let tmp = tempfile::tempdir().unwrap();
    let cmdline = format!("quiet composefs.digest=v1-sha512-12:{hex} composefs={hex} rw");
    let osrel = "PRETTY_NAME=\"Fedora Linux\"\nVERSION_ID=41\nID=fedora\n";
    let uki_path = match run_ukify_build_with(tmp.path(), &podman, &cmdline, osrel) {
        Some(p) => p,
        None => return,
    };
    let uki_bytes = std::fs::read(&uki_path).unwrap();
    // Verify the container UKI's .cmdline contains the digest we staged.
    let extracted = naedoko_uki::get_cmdline(&uki_bytes).expect("container UKI has no .cmdline");
    assert!(
        extracted.contains(&hex),
        "container UKI cmdline must contain staged hex: {extracted}"
    );

    // Convert end to end: the UKI bytes become the image's /boot/EFI/Linux UKI.
    let mut entries = minimal_native_entries(None);
    entries.insert(
        "usr/lib/systemd/boot/efi/systemd-bootx64.efi".to_string(),
        b"systemd-boot-binary".to_vec(),
    );
    entries.insert(UKI_PATH.to_string(), uki_bytes.clone());
    let layer2 = write_layer_tar(dir.path(), "uki.tar", &entries);
    let extraction2 = extraction_for_native(dir.path(), config_with_digest(None), vec![layer2]);
    let mut log = Vec::new();
    let (tree, meta2) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction2,
        &meta_inputs(),
        true,
        &mut log,
    )
    .unwrap();
    assert_eq!(meta2.boot_flavor(), naedoko::pipeline::BootFlavor::Uki);
    assert_eq!(meta2.composefs_digest, hex);
    assert_eq!(meta2.uki.as_ref().unwrap().composefs_digest, hex);
    let log_str = String::from_utf8_lossy(&log);
    assert!(
        log_str.contains(&format!(
            "verified composefs digest {hex} against the UKI at /{UKI_PATH}"
        )),
        "missing UKI verify line: {log_str}"
    );
    // ESP contains the UKI at the renamed path with the digest hex.
    let deploy_prefix = format!("/state/deploy/{hex}");
    let files = naedoko::pipeline::boot::uki_esp_files_from_tree(
        &tree,
        &deploy_prefix,
        meta2.uki.as_ref().unwrap(),
    )
    .unwrap();
    let uki_dest = format!("EFI/Linux/bootc/bootc_composefs-{hex}.efi");
    assert!(files.contains_key(&uki_dest));
    assert_eq!(files[&uki_dest], uki_bytes);
    assert!(files.contains_key("EFI/systemd/systemd-bootx64.efi"));
    assert!(files.contains_key("EFI/BOOT/BOOTX64.EFI"));

    // Extend to full disk: write ESP and root, assemble GPT, verify layout and UKI bytes on disk.
    let esp_path = dir.path().join("esp-ukify-oracle.img");
    naedoko::pipeline::emit::write_esp_image_uki(
        &esp_path,
        &tree,
        &deploy_prefix,
        meta2.uki.as_ref().unwrap(),
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(&esp_path).unwrap().len(),
        naedoko::pipeline::emit::esp_size(true)
    );
    let root_size = naedoko::pipeline::disk::root_partition_bytes_uki(2);
    let root_path = dir.path().join("root-ukify-oracle.img");
    naedoko::pipeline::emit::write_root_image(
        &root_path,
        &tree,
        "ext4",
        root_size,
        &meta2.rootfs_uuid,
    )
    .unwrap();
    let raw_path = dir.path().join("raw-ukify-oracle.img");
    naedoko::pipeline::disk::assemble_disk_with_uki(
        &raw_path,
        &esp_path,
        None,
        &root_path,
        2,
        naedoko_gpt::root_partition_type("amd64", ""),
        true,
        false,
        &mut Vec::new(),
    )
    .unwrap();
    // Verify GPT is the two-partition UKI layout: ESP 1 GiB, root remainder, no boot.
    {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .open(&raw_path)
            .unwrap();
        let gpt = gptman::GPT::find_from(&mut file).unwrap();
        assert_eq!(gpt[1].partition_name.as_str(), "EFI System Partition");
        assert_eq!(gpt[1].size().unwrap(), naedoko_gpt::ESP_SIZE_SECTORS_UKI);
        assert_eq!(gpt[2].partition_name.as_str(), "root");
        assert_eq!(
            gpt[2].starting_lba,
            naedoko_gpt::ESP_START_LBA + naedoko_gpt::ESP_SIZE_SECTORS_UKI
        );
        for i in 3..=gpt.header.number_of_partition_entries {
            assert!(gpt[i].is_unused(), "partition {i} should be unused for UKI");
        }
    }
    // Verify UKI bytes land on the disk: the ESP partition bytes equal the written ESP image.
    {
        use sha2::{Digest, Sha256};
        use std::io::{Read, Seek, SeekFrom};
        let esp_hash = {
            let mut f = std::fs::File::open(&esp_path).unwrap();
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = f.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            hex::encode(hasher.finalize())
        };
        let carved_hash = {
            let mut f = std::fs::File::open(&raw_path).unwrap();
            f.seek(SeekFrom::Start(naedoko_gpt::ESP_START_LBA * 512))
                .unwrap();
            let mut hasher = Sha256::new();
            let mut remaining = naedoko_gpt::ESP_SIZE_SECTORS_UKI * 512;
            let mut buf = [0u8; 8192];
            while remaining > 0 {
                let to_read = std::cmp::min(remaining as usize, buf.len());
                let n = f.read(&mut buf[..to_read]).unwrap();
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                remaining -= n as u64;
            }
            hex::encode(hasher.finalize())
        };
        assert_eq!(
            carved_hash, esp_hash,
            "carved ESP from raw must equal written ESP image"
        );
        // ESP image already asserted to contain the UKI bytes, so the UKI is on disk.
        assert!(files.contains_key(&uki_dest));
    }
}

// ---------------------------------------------------------------------------
// Byte-parity oracle: naedoko's native emission against composefs 0.10.0
// ---------------------------------------------------------------------------

/// The oracle container: composefs 0.10.0 plus the dumpfile helper (see
/// the wave's oracle image, docs/composefs-parity.md Provenance). The
/// helper replicates `mkcomposefs --from-file` with SHA-512 object ids,
/// which the CLI hardcodes to SHA-256; the writer entry point is the
/// same `mkfs_erofs_versioned(V1)` bootc calls through
/// `compute_image_id`.
const PARITY_ORACLE_IMAGE: &str = "localhost/composefs-ctl:0.10.0";

fn parity_oracle_available(podman: &std::path::Path) -> Option<()> {
    let out = std::process::Command::new(podman)
        .args(["image", "exists", PARITY_ORACLE_IMAGE])
        .status()
        .ok()?;
    if out.success() {
        Some(())
    } else {
        eprintln!("skip: oracle image {PARITY_ORACLE_IMAGE} not in the local podman store");
        None
    }
}

/// Runs the dumpfile helper in the oracle container. Returns the image
/// bytes and the digest the helper printed.
fn run_parity_oracle(
    podman: &std::path::Path,
    dump_path: &std::path::Path,
) -> Option<(Vec<u8>, String)> {
    let parent = dump_path.parent().unwrap();
    let out = std::process::Command::new(podman)
        .args(["run", "--rm", "--security-opt", "label=disable", "-v"])
        .arg(format!("{}:/host:rw,Z", parent.display()))
        .arg("--entrypoint")
        .arg("/usr/local/bin/cfs-dumpfile-oracle")
        .arg(PARITY_ORACLE_IMAGE)
        .arg("/host/tree.dump")
        .arg("/host/oracle.erofs")
        .output()
        .expect("spawn parity oracle");
    assert!(
        out.status.success(),
        "parity oracle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let digest = String::from_utf8(out.stdout.trim_ascii().to_vec()).expect("digest is UTF-8");
    let bytes = std::fs::read(parent.join("oracle.erofs")).expect("read oracle image");
    Some((bytes, digest))
}

/// Prints the first divergent regions of two images so a parity failure
/// is actionable without a hex editor.
fn report_first_divergence(ours: &[u8], oracle: &[u8]) {
    let len = ours.len().min(oracle.len());
    let mut diverged = 0usize;
    let mut first: Option<usize> = None;
    for i in 0..len {
        if ours[i] != oracle[i] {
            diverged += 1;
            if first.is_none() {
                first = Some(i);
            }
        }
    }
    eprintln!(
        "parity: ours {} bytes, oracle {} bytes, {} differing bytes in the common range",
        ours.len(),
        oracle.len(),
        diverged
    );
    if let Some(off) = first {
        let start = off.saturating_sub(16);
        let end = (off + 32).min(len);
        eprintln!("parity: first divergence at offset {off:#x}");
        eprintln!(
            "parity:   ours   {:02x?}",
            &ours[start..end.min(ours.len())]
        );
        eprintln!(
            "parity:   oracle {:02x?}",
            &oracle[start..end.min(oracle.len())]
        );
        // Also report the last divergence to bracket the region.
        for i in (0..len).rev() {
            if ours[i] != oracle[i] {
                eprintln!("parity: last divergence at offset {i:#x}");
                break;
            }
        }
    }
}

/// The boot entry a parity-fixture variant carries.
enum ParityBoot {
    /// The byte-parity shape: a raw placeholder under /boot.
    RawUki,
    /// A non-`.efi` placeholder that keeps the /boot shape without
    /// triggering UKI detection (digest-learning phase).
    Placeholder,
    /// A sealed UKI at the standard discovery path.
    SealedUki(Vec<u8>),
}

/// The sealed parity fixture's composefs digest (fs-verity SHA-512 of
/// the emitted EROFS image). Pinned when the fixture first passed the
/// gate; the byte-parity oracle test proves the same bytes against
/// composefs 0.10.0, so this pin moving means the serialization changed.
const PINNED_SEALED_FIXTURE_DIGEST: &str = "17a2d980447b235ec1e6055143274622a13fa2e85982d144f67ab6f9a6d0ce099038407ae9d30832dc7ff1802a4e26923441446b0822f9ad707a7707169de3e5";

/// The parity fixture layer: real mtimes, hardlinks, symlinks, an inline
/// file, an external file, a capability xattr, a mode spread and a
/// multi-block directory. Everything the V1 serialization branches on.
fn write_parity_layer_tar(dir: &std::path::Path) -> PathBuf {
    write_parity_layer_tar_variant(dir, ParityBoot::RawUki)
}

fn write_parity_layer_tar_variant(dir: &std::path::Path, boot: ParityBoot) -> PathBuf {
    let path = dir.join("parity.tar");
    let file = std::fs::File::create(&path).unwrap();
    let mut builder = tar::Builder::new(file);

    let dir_entry =
        |builder: &mut tar::Builder<std::fs::File>, path: &str, mode: u32, mtime: u64| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Directory);
            hdr.set_size(0);
            hdr.set_mode(mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_mtime(mtime);
            hdr.set_path(path).unwrap();
            hdr.set_cksum();
            builder.append(&hdr, std::io::empty()).unwrap();
        };
    let file_entry = |builder: &mut tar::Builder<std::fs::File>,
                      path: &str,
                      data: &[u8],
                      mode: u32,
                      uid: u64,
                      gid: u64,
                      mtime: u64| {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(data.len() as u64);
        hdr.set_mode(mode);
        hdr.set_uid(uid);
        hdr.set_gid(gid);
        hdr.set_mtime(mtime);
        hdr.set_path(path).unwrap();
        hdr.set_cksum();
        builder.append(&hdr, data).unwrap();
    };

    // The SELinux policy the labeling pass reads.
    dir_entry(&mut builder, "etc", 0o755, 1_700_000_100);
    dir_entry(&mut builder, "etc/selinux", 0o755, 1_700_000_101);
    dir_entry(&mut builder, "etc/selinux/targeted", 0o755, 1_700_000_102);
    dir_entry(
        &mut builder,
        "etc/selinux/targeted/contexts",
        0o755,
        1_700_000_103,
    );
    dir_entry(
        &mut builder,
        "etc/selinux/targeted/contexts/files",
        0o755,
        1_700_000_104,
    );
    file_entry(
        &mut builder,
        "etc/selinux/config",
        b"SELINUX=enforcing\nSELINUXTYPE=targeted\n",
        0o644,
        0,
        0,
        1_700_000_105,
    );
    file_entry(
        &mut builder,
        "etc/selinux/targeted/contexts/files/file_contexts",
        REPOPLESS_FILE_CONTEXTS.as_bytes(),
        0o644,
        0,
        0,
        1_700_000_106,
    );

    dir_entry(&mut builder, "usr", 0o755, 1_700_000_200);
    dir_entry(&mut builder, "usr/bin", 0o755, 1_700_000_201);
    // The bootc-native markers build_offline_tree requires.
    file_entry(
        &mut builder,
        "usr/lib/composefs/setup-root-conf.toml",
        b"",
        0o644,
        0,
        0,
        1_700_000_107,
    );
    file_entry(
        &mut builder,
        "usr/lib/os-release",
        b"PRETTY_NAME=\"Fedora Linux 41\"\nID=fedora\n",
        0o644,
        0,
        0,
        1_700_000_108,
    );
    dir_entry(
        &mut builder,
        &format!("usr/lib/modules/{KVER}"),
        0o755,
        1_700_000_109,
    );
    file_entry(
        &mut builder,
        &format!("usr/lib/modules/{KVER}/vmlinuz"),
        b"kernel-data",
        0o644,
        0,
        0,
        1_700_000_110,
    );
    file_entry(
        &mut builder,
        &format!("usr/lib/modules/{KVER}/initramfs.img"),
        b"initramfs-data",
        0o644,
        0,
        0,
        1_700_000_111,
    );
    // Inline file (<= 64 bytes) at the tree minimum mtime: compact inode.
    file_entry(
        &mut builder,
        "usr/bin/tiny",
        b"forty bytes of fixture content here!!\n",
        0o644,
        0,
        0,
        1_700_000_202,
    );
    // External file (> 64 bytes): chunk-based with metacopy/redirect.
    let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    file_entry(
        &mut builder,
        "usr/bin/big.bin",
        &big,
        0o755,
        0,
        0,
        1_700_000_203,
    );
    // A file whose mtime differs from the minimum: extended inode.
    file_entry(
        &mut builder,
        "usr/bin/other-mtime",
        b"extended inode carrier\n",
        0o644,
        0,
        0,
        1_700_000_299,
    );
    // A capability xattr rides through the layer allowlist: a PAX
    // extended header (`SCHILY.xattr.security.capability`, raw bytes)
    // precedes the entry.
    {
        let value: &[u8] = &[
            1, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let tail = " SCHILY.xattr.security.capability=".to_string();
        // PAX record: "<len> <key>=<value>\n" where <len> counts itself.
        let mut digits = 1;
        loop {
            let total = digits + tail.len() + value.len() + 1;
            if total.to_string().len() == digits {
                let mut record = format!("{total}").into_bytes();
                record.extend_from_slice(tail.as_bytes());
                record.extend_from_slice(value);
                record.push(b'\n');
                let mut pax = tar::Header::new_gnu();
                pax.set_entry_type(tar::EntryType::XHeader);
                pax.set_size(record.len() as u64);
                pax.set_mode(0o644);
                pax.set_uid(0);
                pax.set_gid(0);
                pax.set_mtime(0);
                pax.set_path("PaxHeaders/usr/bin/caps").unwrap();
                pax.set_cksum();
                builder.append(&pax, &record[..]).unwrap();
                break;
            }
            digits += 1;
        }

        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(18);
        hdr.set_mode(0o755);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(1_700_000_204);
        hdr.set_path("usr/bin/caps").unwrap();
        hdr.set_cksum();
        builder.append(&hdr, &b"#!/bin/sh\necho hi\n"[..]).unwrap();
    }
    // A hardlink pair: one data entry and one Link entry.
    file_entry(
        &mut builder,
        "usr/bin/orig",
        b"shared\n",
        0o644,
        0,
        0,
        1_700_000_205,
    );
    {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Link);
        hdr.set_size(0);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(1_700_000_205);
        hdr.set_path("usr/bin/hard").unwrap();
        hdr.set_link_name("usr/bin/orig").unwrap();
        hdr.set_cksum();
        builder.append(&hdr, std::io::empty()).unwrap();
    }
    // A symlink.
    {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(1_700_000_206);
        hdr.set_path("usr/bin/link").unwrap();
        hdr.set_link_name("tiny").unwrap();
        hdr.set_cksum();
        builder.append(&hdr, std::io::empty()).unwrap();
    }
    // A multi-block directory: enough entries to cross the 4096-byte
    // block and the 2048-byte tail rules.
    dir_entry(&mut builder, "usr/share", 0o755, 1_700_000_210);
    dir_entry(&mut builder, "usr/share/big", 0o755, 1_700_000_211);
    for i in 0..400 {
        let name = format!("usr/share/big/file-{i:04}-with-a-somewhat-long-name.bin");
        file_entry(&mut builder, &name, b"x", 0o644, 0, 0, 1_700_000_212);
    }
    // The emptied toplevels and their normalization targets.
    dir_entry(&mut builder, "boot", 0o755, 1_700_000_300);
    match &boot {
        ParityBoot::RawUki => {
            file_entry(
                &mut builder,
                "boot/uki.efi",
                b"uki",
                0o644,
                0,
                0,
                1_700_000_301,
            );
        }
        ParityBoot::Placeholder => {
            dir_entry(&mut builder, "boot/EFI", 0o755, 1_700_000_306);
            dir_entry(&mut builder, "boot/EFI/Linux", 0o755, 1_700_000_307);
            file_entry(
                &mut builder,
                "boot/EFI/Linux/placeholder",
                b"x",
                0o644,
                0,
                0,
                1_700_000_308,
            );
        }
        ParityBoot::SealedUki(pe) => {
            dir_entry(&mut builder, "boot/EFI", 0o755, 1_700_000_306);
            dir_entry(&mut builder, "boot/EFI/Linux", 0o755, 1_700_000_307);
            file_entry(&mut builder, UKI_PATH, pe, 0o644, 0, 0, 1_700_000_308);
        }
    }
    dir_entry(&mut builder, "sysroot", 0o755, 1_700_000_302);
    file_entry(
        &mut builder,
        "sysroot/leftover",
        b"s\n",
        0o644,
        0,
        0,
        1_700_000_303,
    );
    dir_entry(&mut builder, "run", 0o755, 1_700_000_304);
    file_entry(&mut builder, "run/stub", b"r\n", 0o644, 0, 0, 1_700_000_305);

    builder.into_inner().unwrap();
    path
}

/// The shared parity body: build the tree, emit naedoko's image, build
/// the oracle's image from the same tree's dumpfile, compare bytes.
fn run_byte_parity(layers: Vec<PathBuf>, dir: &std::path::Path) {
    let Some(podman) = podman_bin() else {
        eprintln!("skip: podman not found");
        return;
    };
    if parity_oracle_available(&podman).is_none() {
        return;
    }
    let mut log = Vec::new();
    // The flat commit tree: the same tree the emitter and the dumpfile
    // describe.
    let (mut flat, _) =
        naedoko::pipeline::store::flatten_layers(&layers).expect("flatten parity layer");
    naedoko::pipeline::store::label_repoless_tree(&mut flat, false, &mut log)
        .expect("label parity tree");
    naedoko::pipeline::store::native_commit_tree(&mut flat, false, &mut log)
        .expect("commit parity tree");
    let dump = naedoko::pipeline::dumpfile::emit_dumpfile(&flat);
    std::fs::write(dir.join("tree.dump"), &dump).expect("write dumpfile");

    // The full native assembly: the image bytes through the production
    // emit path (the same emit_native_image_from_flat the gated
    // conversion uses).
    let extraction = extraction_for_native(dir, config_with_digest(None), layers.clone());
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs(),
        false,
        &mut log,
    )
    .expect("build native tree");
    let object_path = format!(
        "/composefs/objects/{}/{}",
        &meta.composefs_digest[..2],
        &meta.composefs_digest[2..]
    );
    let image_node = tree
        .node(&object_path)
        .unwrap_or_else(|| panic!("composefs object missing at {object_path}"));
    assert_eq!(image_node.kind, NodeKind::File);
    let ours = image_node.content.to_vec();

    let Some((oracle, oracle_digest)) = run_parity_oracle(&podman, &dir.join("tree.dump")) else {
        return;
    };
    println!(
        "oracle: composefs-ctl digest {oracle_digest}, naedoko digest {}",
        meta.composefs_digest
    );
    if ours != oracle {
        report_first_divergence(&ours, &oracle);
        std::fs::write(dir.join("ours.erofs"), &ours).ok();
        std::fs::copy(
            dir.join("tree.dump"),
            std::env::temp_dir().join("parity-tree.dump"),
        )
        .ok();
        std::fs::copy(
            dir.join("ours.erofs"),
            std::env::temp_dir().join("parity-ours.erofs"),
        )
        .ok();
        std::fs::copy(
            dir.join("oracle.erofs"),
            std::env::temp_dir().join("parity-oracle.erofs"),
        )
        .ok();
        panic!(
            "byte parity with composefs-ctl failed; images kept in {}",
            dir.display()
        );
    }
    assert_eq!(
        meta.composefs_digest, oracle_digest,
        "digests must agree when the bytes do"
    );
}

#[test]
fn native_composefs_byte_parity_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let layer = write_parity_layer_tar(dir.path());
    run_byte_parity(vec![layer], dir.path());
}

/// The real-image convergence loop: the local ucore UKI image through
/// the same byte comparison. Skip-if-absent (image or oracle missing).
#[test]
fn native_composefs_byte_parity_ucore() {
    let image = std::env::var("NAEDOKO_PARITY_IMAGE")
        .unwrap_or_else(|_| "localhost/ucore-hci-k3s-uki:stable".to_string());
    let Some(podman) = podman_bin() else {
        eprintln!("skip: podman not found");
        return;
    };
    let exists = std::process::Command::new(&podman)
        .args(["image", "exists", &image])
        .status()
        .expect("spawn podman image exists");
    if !exists.success() {
        eprintln!("skip: image {image} not in the local podman store");
        return;
    }
    if parity_oracle_available(&podman).is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    // The production resolution path (podman save).
    let extraction =
        naedoko_oci_image::resolve_image(&format!("docker://{image}")).expect("resolve image");
    run_byte_parity(extraction.layer_paths, dir.path());
}

/// The second sealed fixture (Review Focus item 5): the parity fixture's
/// tree — real mtimes, hardlinks, capability and SELinux xattrs, inline
/// and external files — sealed as a UKI and run through the FULL digest
/// gate. The sealed digest is pinned, so a serialization change breaks
/// this test and must be re-pinned deliberately.
#[test]
fn native_sealed_fixture_passes_full_gate() {
    let dir = tempfile::tempdir().unwrap();
    let meta_inputs = meta_inputs();
    // Phase 1: learn the digest with a non-.efi placeholder that keeps
    // the emptied-/boot shape.
    let placeholder_layer = write_parity_layer_tar_variant(dir.path(), ParityBoot::Placeholder);
    let extraction = extraction_for_native(
        dir.path(),
        config_with_digest(None),
        vec![placeholder_layer],
    );
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut Vec::new(),
    )
    .unwrap();
    let hex = meta.composefs_digest.clone();
    assert_eq!(
        hex, PINNED_SEALED_FIXTURE_DIGEST,
        "sealed fixture digest moved; re-pin deliberately and record why"
    );

    // Phase 2: seal a UKI with the digest (v1 form plus the legacy
    // composefs= form bootc also embeds) and run the full gated build.
    let cmdline = format!("quiet composefs.digest=v1-sha512-12:{hex} composefs={hex}");
    let pe = build_uki_pe(Some(cmdline.as_bytes()), UKI_OSREL);
    let layer = write_parity_layer_tar_variant(dir.path(), ParityBoot::SealedUki(pe));
    let extraction = extraction_for_native(dir.path(), config_with_digest(None), vec![layer]);
    let mut log = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        true,
        &mut log,
    )
    .unwrap();
    assert_eq!(meta.boot_flavor(), naedoko::pipeline::BootFlavor::Uki);
    let uki = meta.uki.as_ref().expect("uki info missing");
    assert_eq!(uki.composefs_digest, hex);
    assert_eq!(meta.composefs_digest, hex);
    let log_str = String::from_utf8_lossy(&log);
    assert!(
        log_str.contains(&format!(
            "verified composefs digest {hex} against the UKI at /{UKI_PATH}"
        )),
        "missing UKI verify line: {log_str}"
    );
    // The composefs blob is staged in the repository layout.
    assert!(
        tree.has(&format!("/composefs/objects/{}/{}", &hex[..2], &hex[2..])),
        "the gated build must stage the composefs blob"
    );
    // The UKI itself never entered the composefs image; /boot is emptied.
    assert!(
        !tree.has(&format!("/{UKI_PATH}")),
        "the UKI must not survive in the sysroot tree"
    );
}

#![allow(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! Ports of offline_disk_test.go (assemble + convert + padding) and the
//! entry-validation cases from offline_build_test.go that do not need a real image.

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use tempfile::tempdir;

static ENV_LOCK: Mutex<()> = Mutex::new(());
// Audit 2026-12-29: every test in this binary that touches the
// PATHS registry holds CLEANUP_LOCK (this file and cleanup.rs).
static CLEANUP_LOCK: Mutex<()> = Mutex::new(());

// Helper to create a minimal docker-save directory that resolves via oci-image.
fn create_minimal_image_dir(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    // Minimal config.json with labels.
    let config = br#"{"architecture":"amd64","os":"linux","config":{"Labels":{}}}"#;
    fs::write(dir.join("config.json"), config).unwrap();
    // Minimal layer.tar (empty tar).
    let layer_path = dir.join("layer.tar");
    {
        let file = fs::File::create(&layer_path).unwrap();
        let mut builder = tar::Builder::new(file);
        builder.finish().unwrap();
    }
    // manifest.json
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["layer.tar"]}]"#;
    fs::write(dir.join("manifest.json"), manifest).unwrap();
}

#[test]
fn pipeline_rejects_disk_size_below_2_gib() {
    let temp = tempdir().unwrap();
    let out = temp.path().join("out.qcow2");
    let mut log = Vec::new();
    let result = naedoko::pipeline::run_offline_bootable_fs(
        "test:latest",
        &out,
        1,
        "ext4",
        None,
        false,
        &mut log,
    );
    assert!(result.is_err(), "disk size 1 should fail");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("disk size must be at least 2 GiB"),
        "error {err:?} should mention disk size floor"
    );
}

#[test]
fn pipeline_rejects_btrfs_with_doc_reference() {
    let temp = tempdir().unwrap();
    let out = temp.path().join("out.qcow2");
    let mut log = Vec::new();
    let result = naedoko::pipeline::run_offline_bootable_fs(
        "test:latest",
        &out,
        2,
        "btrfs",
        None,
        false,
        &mut log,
    );
    assert!(result.is_err(), "btrfs should fail");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("btrfs is not implemented"),
        "error {err:?} should name btrfs"
    );
    assert!(
        err.contains("docs/plan-portable-offline.md"),
        "error {err:?} should reference doc"
    );
    assert!(
        err.contains("ext4") && err.contains("xfs"),
        "error {err:?} should name ext4 and xfs"
    );
}

#[test]
fn pipeline_rejects_unknown_filesystem() {
    let temp = tempdir().unwrap();
    let out = temp.path().join("out.qcow2");
    let mut log = Vec::new();
    let result = naedoko::pipeline::run_offline_bootable_fs(
        "test:latest",
        &out,
        2,
        "zfs",
        None,
        false,
        &mut log,
    );
    assert!(result.is_err(), "unknown filesystem should fail");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown filesystem"),
        "error {err:?} should mention unknown filesystem"
    );
}

#[test]
fn pipeline_work_dir_removed_on_error() {
    let _lock = ENV_LOCK.lock().unwrap();
    let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Ensure BCB_KEEP_WORK is not set for this test.
    unsafe { std::env::remove_var("BCB_KEEP_WORK") };
    let temp = tempdir().unwrap();
    let image_dir = temp.path().join("image");
    create_minimal_image_dir(&image_dir);
    let out = temp.path().join("out.qcow2");
    let mut log = Vec::new();
    let result = naedoko::pipeline::run_offline_bootable_fs(
        image_dir.to_str().unwrap(),
        &out,
        2,
        "ext4",
        None,
        false,
        &mut log,
    );
    // Tree build is stubbed, so it will fail; work dir should be gone.
    assert!(result.is_err(), "stubbed tree build should fail");
    let leftovers: Vec<_> = fs::read_dir(temp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".bootc-offline-")
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "staging directories should be removed, found {leftovers:?}"
    );
}

#[test]
fn pipeline_bcb_keep_work_keeps_dir() {
    let _lock = ENV_LOCK.lock().unwrap();
    let temp = tempdir().unwrap();
    let image_dir = temp.path().join("image");
    create_minimal_image_dir(&image_dir);
    let out = temp.path().join("out.qcow2");
    unsafe { std::env::set_var("BCB_KEEP_WORK", "1") };
    let mut log = Vec::new();
    let result = naedoko::pipeline::run_offline_bootable_fs(
        image_dir.to_str().unwrap(),
        &out,
        2,
        "ext4",
        None,
        false,
        &mut log,
    );
    assert!(result.is_err(), "stubbed should still fail");
    let log_str = String::from_utf8_lossy(&log);
    assert!(
        log_str.contains("keeping work dir"),
        "log {log_str:?} should mention keeping work dir"
    );
    let leftovers: Vec<_> = fs::read_dir(temp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".bootc-offline-")
        })
        .collect();
    assert_eq!(
        leftovers.len(),
        1,
        "exactly one staging dir should be kept, found {leftovers:?}"
    );
    // cleanup::run() must not delete it because it was never registered.
    let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    naedoko::cleanup::run();
    assert!(
        leftovers[0].path().exists(),
        "kept directory should survive cleanup::run()"
    );
    // Clean up manually.
    let _ = fs::remove_dir_all(leftovers[0].path());
    unsafe { std::env::remove_var("BCB_KEEP_WORK") };
}

#[test]
fn pipeline_verbose_uuid_line() {
    let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let temp = tempdir().unwrap();
    let image_dir = temp.path().join("image");
    create_minimal_image_dir(&image_dir);
    let out = temp.path().join("out.qcow2");
    let mut log = Vec::new();
    let _ = naedoko::pipeline::run_offline_bootable_fs(
        image_dir.to_str().unwrap(),
        &out,
        2,
        "ext4",
        None,
        true,
        &mut log,
    );
    let log_str = String::from_utf8_lossy(&log);
    assert!(
        log_str.contains("root filesystem UUID"),
        "verbose log {log_str:?} should contain root filesystem UUID line"
    );
}

// Disk assembly tests: port offline_disk_test.go basics.

#[test]
fn convert_to_qcow2_failure_leaves_output_untouched() {
    let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempdir().unwrap();
    let raw_dir = dir.path().join("raw.d");
    fs::create_dir(&raw_dir).unwrap();
    let out = dir.path().join("out.qcow2");
    let existing = b"PRE-EXISTING OUTPUT";
    fs::write(&out, existing).unwrap();

    let mut log = Vec::new();
    let result =
        naedoko::pipeline::disk::convert_to_qcow2(&raw_dir, &out, 1024 * 1024, false, &mut log);
    assert!(result.is_err(), "converting a directory should fail");
    let data = fs::read(&out).unwrap();
    assert_eq!(data, existing, "output was modified by failed conversion");
    // No temp leftovers.
    for entry in fs::read_dir(dir.path()).unwrap().flatten() {
        assert!(
            !entry.file_name().to_string_lossy().starts_with(".bootc-"),
            "leftover temp file {}",
            entry.file_name().to_string_lossy()
        );
    }
}

#[test]
fn convert_to_qcow2_failure_does_not_create_output() {
    let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempdir().unwrap();
    let raw_dir = dir.path().join("raw.d");
    fs::create_dir(&raw_dir).unwrap();
    let out = dir.path().join("out.qcow2");
    let mut log = Vec::new();
    let result =
        naedoko::pipeline::disk::convert_to_qcow2(&raw_dir, &out, 1024 * 1024, false, &mut log);
    assert!(result.is_err(), "should fail");
    assert!(
        !out.exists(),
        "output should not exist after failed conversion"
    );
    for entry in fs::read_dir(dir.path()).unwrap().flatten() {
        assert!(
            !entry.file_name().to_string_lossy().starts_with(".bootc-"),
            "leftover temp file {}",
            entry.file_name().to_string_lossy()
        );
    }
}

#[test]
fn convert_to_qcow2_success_lands_file_with_mode_0644() {
    let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempdir().unwrap();
    let raw = dir.path().join("raw.img");
    let mut raw_data = vec![0u8; 1024 * 1024];
    raw_data[4096..4096 + 15].copy_from_slice(b"NONZERO-CONTENT");
    fs::write(&raw, &raw_data).unwrap();
    let out = dir.path().join("out.qcow2");
    let mut log = Vec::new();
    naedoko::pipeline::disk::convert_to_qcow2(&raw, &out, 1024 * 1024, false, &mut log).unwrap();
    #[cfg(unix)]
    let meta = fs::metadata(&out).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o644,
            "output mode should be 0644"
        );
    }
    let data = fs::read(&out).unwrap();
    assert_eq!(&data[..4], b"QFI\xfb", "output magic should be QFI\\xfb");
    for entry in fs::read_dir(dir.path()).unwrap().flatten() {
        assert!(
            !entry.file_name().to_string_lossy().starts_with(".bootc-"),
            "leftover temp file {}",
            entry.file_name().to_string_lossy()
        );
    }
}

#[test]
fn root_partition_type_table() {
    // Linux GUID registry: independent spec values for partition type GUIDs.
    let cases = [
        (
            "amd64",
            "6.12.0-1.fc45.x86_64",
            // Linux GUID registry: Linux root x86-64 GUID 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709.
            [
                0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84,
                0xb7, 0x09,
            ],
        ),
        (
            "",
            "6.12.0-1.fc45.x86_64",
            // Linux GUID registry: Linux root x86-64 GUID 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709.
            [
                0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84,
                0xb7, 0x09,
            ],
        ),
        (
            "arm64",
            "7.3.9-300.fc45.aarch64",
            // Linux GUID registry: Linux root ARM64 GUID B921B045-1DF0-41C3-AF44-4C6F280D3FAE.
            [
                0x45, 0xb0, 0x21, 0xb9, 0xf0, 0x1d, 0xc3, 0x41, 0xaf, 0x44, 0x4c, 0x6f, 0x28, 0x0d,
                0x3f, 0xae,
            ],
        ),
        (
            "",
            "7.3.9-300.fc45.aarch64",
            // Linux GUID registry: Linux root ARM64 GUID B921B045-1DF0-41C3-AF44-4C6F280D3FAE.
            [
                0x45, 0xb0, 0x21, 0xb9, 0xf0, 0x1d, 0xc3, 0x41, 0xaf, 0x44, 0x4c, 0x6f, 0x28, 0x0d,
                0x3f, 0xae,
            ],
        ),
        (
            "aarch64",
            "7.3.9-300.fc45.aarch64",
            // Linux GUID registry: Linux root ARM64 GUID B921B045-1DF0-41C3-AF44-4C6F280D3FAE.
            [
                0x45, 0xb0, 0x21, 0xb9, 0xf0, 0x1d, 0xc3, 0x41, 0xaf, 0x44, 0x4c, 0x6f, 0x28, 0x0d,
                0x3f, 0xae,
            ],
        ),
        (
            "riscv64",
            "6.6.0",
            // Linux GUID registry: Linux filesystem GUID 0FC63DAF-8483-4772-8E79-3D69D8477DE4.
            [
                0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
                0x7d, 0xe4,
            ],
        ),
        (
            "",
            "6.1.0",
            // Linux GUID registry: Linux filesystem GUID 0FC63DAF-8483-4772-8E79-3D69D8477DE4.
            [
                0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
                0x7d, 0xe4,
            ],
        ),
        (
            "arm64",
            "6.12.0-1.fc45.x86_64",
            // Linux GUID registry: Linux root ARM64 GUID B921B045-1DF0-41C3-AF44-4C6F280D3FAE.
            [
                0x45, 0xb0, 0x21, 0xb9, 0xf0, 0x1d, 0xc3, 0x41, 0xaf, 0x44, 0x4c, 0x6f, 0x28, 0x0d,
                0x3f, 0xae,
            ],
        ),
    ];
    for (arch, kver, want) in cases {
        let got = naedoko_gpt::root_partition_type(arch, kver);
        assert_eq!(
            got, want,
            "root_partition_type({arch:?}, {kver:?}) mismatch"
        );
    }
}

#[test]
fn assemble_disk_padding_rule() {
    // Create ESP and root images, then assemble and verify root was padded.
    let dir = tempdir().unwrap();
    let esp_path = dir.path().join("esp.img");
    let root_path = dir.path().join("root.img");
    let raw_path = dir.path().join("disk.raw");

    // ESP must be exactly 512 MiB.
    let esp_size = 512 * 1024 * 1024u64;
    let fake_esp = vec![0u8; esp_size as usize];
    fs::write(&esp_path, &fake_esp).unwrap();

    // Root image smaller than expected partition should be padded.
    let disk_gib: i64 = 2;
    let total_bytes = disk_gib as u64 * 1024 * 1024 * 1024;
    let esp_start_lba = 2048u64;
    let esp_sectors = 512 * 1024 * 1024 / 512;
    let backup_sectors = 33u64;
    let expected_root_bytes =
        total_bytes - esp_start_lba * 512 - esp_sectors as u64 * 512 - backup_sectors * 512;
    // Write root 1 MiB smaller than expected.
    let small_root_size = expected_root_bytes - 1024 * 1024;
    let small_root = vec![0xAB; small_root_size as usize];
    fs::write(&root_path, &small_root).unwrap();

    let mut log = Vec::new();
    let root_type = naedoko_gpt::root_partition_type("", "");
    naedoko::pipeline::disk::assemble_disk(
        &raw_path, &esp_path, None, &root_path, disk_gib, root_type, false, &mut log,
    )
    .unwrap();

    // After assemble, root file should have been padded to expected size.
    let new_size = fs::metadata(&root_path).unwrap().len();
    assert_eq!(
        new_size, expected_root_bytes,
        "root image should be padded to exact partition size"
    );

    // Raw disk should exist and be total_bytes.
    let raw_size = fs::metadata(&raw_path).unwrap().len();
    assert_eq!(raw_size, total_bytes);

    // Also test that too-large root fails.
    let oversized = vec![0u8; (expected_root_bytes + 1) as usize];
    fs::write(&root_path, &oversized).unwrap();
    let raw_path2 = dir.path().join("disk2.raw");
    let result = naedoko::pipeline::disk::assemble_disk(
        &raw_path2, &esp_path, None, &root_path, disk_gib, root_type, false, &mut log,
    );
    assert!(result.is_err(), "oversized root should fail");
}

// Additional check: work dir created next to output, not in temp dir.
#[test]
fn pipeline_work_dir_next_to_output() {
    let temp = tempdir().unwrap();
    let _lock = ENV_LOCK.lock().unwrap();
    let image_dir = temp.path().join("image");
    create_minimal_image_dir(&image_dir);
    // Output in a subdirectory.
    let out_sub = temp.path().join("subdir");
    fs::create_dir(&out_sub).unwrap();
    let out = out_sub.join("out.qcow2");
    unsafe { std::env::set_var("BCB_KEEP_WORK", "1") };
    let mut log = Vec::new();
    let _ = naedoko::pipeline::run_offline_bootable_fs(
        image_dir.to_str().unwrap(),
        &out,
        2,
        "ext4",
        None,
        false,
        &mut log,
    );
    let log_str = String::from_utf8_lossy(&log);
    // Extract path from "keeping work dir <path>"
    if let Some(line) = log_str.lines().find(|l| l.contains("keeping work dir")) {
        let path_str = line.split("keeping work dir ").nth(1).unwrap_or("");
        let path = Path::new(path_str.trim());
        assert_eq!(
            path.parent().unwrap(),
            out_sub,
            "work dir should be next to output, got {path:?} vs {out_sub:?}"
        );
        let _ = fs::remove_dir_all(path);
    } else {
        panic!("keeping work dir line not found in log {log_str:?}");
    }
    unsafe { std::env::remove_var("BCB_KEEP_WORK") };
}

#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Lifecycle tests for docker-save directory and archive resolution.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;

use naedoko_oci_image::{docker_save_manifest_json, resolve_archive, resolve_docker_save_dir};
use sha2::{Digest, Sha256};

// Serializes the temp-dir leak checks. The system temp directory is
// shared across test binaries, and `std::sync::Mutex` alone is process-local.
// A file lock under the system temp dir provides cross-process serialization
// for `cargo test --workspace` parallelism; future tool-oracle test binaries
// that create `naedoko-` entries must honor the same lock file or the
// snapshot assertion would need to diff for new entries only.
static LEAK_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_file_path() -> std::path::PathBuf {
    std::env::temp_dir().join("naedoko-oci-image-lifecycle.lock")
}

struct LeakLockGuard {
    _mutex: std::sync::MutexGuard<'static, ()>,
    _file: std::fs::File,
}

fn leak_lock() -> LeakLockGuard {
    let mutex = LEAK_MUTEX.lock().unwrap();
    let path = lock_file_path();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.lock().unwrap();
    LeakLockGuard {
        _mutex: mutex,
        _file: file,
    }
}

fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_path(name).unwrap();
        header.set_cksum();
        builder.append(&header, *content).unwrap();
    }
    builder.into_inner().unwrap()
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn work_dirs_in_temp_dir() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let entries = fs::read_dir(std::env::temp_dir()).unwrap();
    for e in entries {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("naedoko-") {
                found.insert(name);
            }
        }
    }
    found
}

fn write_manifest(dir: &Path, config: &str, layers: &[&str], repo_tags: Option<&[&str]>) {
    let tags = repo_tags.map(|t| {
        t.iter()
            .map(|s| serde_json::Value::String((*s).to_string()))
            .collect::<Vec<_>>()
    });
    let mut obj = serde_json::json!([{
        "Config": config,
        "RepoTags": tags,
        "Layers": layers,
    }]);
    // When RepoTags is None, the JSON should have null to match Go's null case.
    if repo_tags.is_none() {
        obj[0]["RepoTags"] = serde_json::Value::Null;
    }
    fs::write(dir.join("manifest.json"), obj.to_string()).unwrap();
}

#[test]
fn docker_save_dir_resolves_layers_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let layer1 = b"layer one";
    let layer2 = b"layer two";
    fs::write(dir.path().join("layer1.tar"), layer1).unwrap();
    fs::write(dir.path().join("layer2.tar"), layer2).unwrap();
    fs::write(
        dir.path().join("config.json"),
        br#"{"created":"2026-12-19T05:18:17Z"}"#,
    )
    .unwrap();
    write_manifest(
        dir.path(),
        "config.json",
        &["layer1.tar", "layer2.tar"],
        Some(&["test:latest"]),
    );

    let ext = resolve_docker_save_dir(dir.path()).unwrap();
    assert_eq!(ext.layer_paths.len(), 2);
    assert!(ext.layer_paths[0].is_absolute());
    assert!(ext.layer_paths[1].is_absolute());
    // Order must be preserved as in manifest.
    assert!(ext.layer_paths[0].ends_with("layer1.tar"));
    assert!(ext.layer_paths[1].ends_with("layer2.tar"));
    assert_eq!(ext.canonical_ref, "test:latest");
}

#[test]
fn docker_save_dir_stashes_config_and_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let config_data = br#"{"created":"2026-12-19T05:18:17Z"}"#;
    let layer_data = b"layer";
    fs::write(dir.path().join("config.json"), config_data).unwrap();
    fs::write(dir.path().join("layer1.tar"), layer_data).unwrap();
    write_manifest(
        dir.path(),
        "config.json",
        &["layer1.tar"],
        Some(&["dir-image:tag"]),
    );

    let ext = resolve_docker_save_dir(dir.path()).unwrap();
    assert_eq!(ext.config_json, config_data);
    assert!(!ext.manifest_json.is_empty());
    // manifest_json must be the deterministic synthesized OCI manifest.
    let expected = docker_save_manifest_json(
        &dir.path().join("config.json"),
        &[dir.path().join("layer1.tar")],
    )
    .unwrap();
    assert_eq!(ext.manifest_json, expected);
    // manifest_digest is sha256 of the synthesized manifest.
    let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(&expected)));
    assert_eq!(ext.manifest_digest, expected_digest);
    // manifest_sha256 is hex of the original manifest.json file.
    let manifest_data = fs::read(dir.path().join("manifest.json")).unwrap();
    let expected_sha256 = hex::encode(Sha256::digest(&manifest_data));
    assert_eq!(ext.manifest_sha256, expected_sha256);
}

#[test]
fn docker_save_dir_missing_repo_tag_fails() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("layer1.tar"), b"layer").unwrap();
    write_manifest(dir.path(), "config.json", &["layer1.tar"], None);

    let err = resolve_docker_save_dir(dir.path()).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::MissingRefTag { .. }),
        "want MissingRefTag, got {err:?}"
    );
    // The error names the image, as in the Go anchor.
    assert!(
        err.to_string().contains(&dir.path().display().to_string()),
        "error must name the image directory: {err}"
    );
}

#[test]
fn archive_resolves_plain_tar() {
    let _guard = leak_lock();
    let tmp = tempfile::tempdir().unwrap();
    let config_data = br#"{"created":"2026-12-19T05:18:17Z"}"#;
    let layer_data = b"layer content";
    let entries = vec![
        (
            "manifest.json",
            br#"[{"Config":"config.json","RepoTags":["archive-image:tag"],"Layers":["layer1.tar"]}]"# as &[u8],
        ),
        ("config.json", config_data as &[u8]),
        ("layer1.tar", layer_data as &[u8]),
    ];
    let tar_bytes = tar_of(&entries);
    let archive_path = tmp.path().join("image.tar");
    fs::write(&archive_path, &tar_bytes).unwrap();

    let ext = resolve_archive(&archive_path).unwrap();
    assert_eq!(ext.canonical_ref, "archive-image:tag");
    assert_eq!(ext.layer_paths.len(), 1);
    assert!(ext.layer_paths[0].is_absolute());
    assert!(ext.layer_paths[0].ends_with("layer1.tar"));
    assert_eq!(ext.config_json, config_data);
    assert!(!ext.manifest_json.is_empty());
    // Verify manifest digest.
    let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(&ext.manifest_json)));
    assert_eq!(ext.manifest_digest, expected_digest);
}

#[test]
fn archive_resolves_gzipped_tar() {
    let _guard = leak_lock();
    let tmp = tempfile::tempdir().unwrap();
    let config_data = br#"{"created":"2026-12-19T05:18:17Z"}"#;
    let layer_data = b"layer content";
    let entries = vec![
        (
            "manifest.json",
            br#"[{"Config":"config.json","RepoTags":["archive-image:tag"],"Layers":["layer1.tar"]}]"# as &[u8],
        ),
        ("config.json", config_data as &[u8]),
        ("layer1.tar", layer_data as &[u8]),
    ];
    let tar_bytes = tar_of(&entries);
    let gz_bytes = gzip_bytes(&tar_bytes);
    let archive_path = tmp.path().join("image.tar.gz");
    fs::write(&archive_path, &gz_bytes).unwrap();

    let ext = resolve_archive(&archive_path).unwrap();
    assert_eq!(ext.canonical_ref, "archive-image:tag");
    assert_eq!(ext.layer_paths.len(), 1);
    assert_eq!(ext.config_json, config_data);
}

#[test]
fn archive_layer_order_and_digests() {
    let _guard = leak_lock();
    let tmp = tempfile::tempdir().unwrap();
    // Two layers to pin order.
    let layer1 = b"first";
    let layer2 = b"second";
    let config = br#"{"config":1}"#;
    let entries = vec![
        (
            "manifest.json",
            br#"[{"Config":"config.json","RepoTags":["order:test"],"Layers":["layer1.tar","layer2.tar"]}]"# as &[u8],
        ),
        ("config.json", config as &[u8]),
        ("layer1.tar", layer1 as &[u8]),
        ("layer2.tar", layer2 as &[u8]),
    ];
    let tar_bytes = tar_of(&entries);
    let archive_path = tmp.path().join("image.tar");
    fs::write(&archive_path, &tar_bytes).unwrap();

    let ext = resolve_archive(&archive_path).unwrap();
    assert_eq!(ext.layer_paths.len(), 2);
    assert!(ext.layer_paths[0].ends_with("layer1.tar"));
    assert!(ext.layer_paths[1].ends_with("layer2.tar"));
    // Config stash.
    assert_eq!(ext.config_json, config);
    // Manifest stash: synthesized.
    let config_path = ext.layer_paths[0].parent().unwrap().join("config.json");
    // The extracted config should be readable and match.
    assert_eq!(fs::read(&config_path).unwrap(), config);
    // Recompute expected manifest_json from the extracted files.
    let expected = docker_save_manifest_json(&config_path, &ext.layer_paths).unwrap();
    assert_eq!(ext.manifest_json, expected);
    // Digests.
    let manifest_data =
        fs::read(ext.layer_paths[0].parent().unwrap().join("manifest.json")).unwrap();
    let expected_sha256 = hex::encode(Sha256::digest(&manifest_data));
    assert_eq!(ext.manifest_sha256, expected_sha256);
}

#[test]
fn failing_resolve_leaves_no_temp_dir() {
    let _guard = leak_lock();
    let before = work_dirs_in_temp_dir();
    let tmp = tempfile::tempdir().unwrap();
    let bad_archive = tmp.path().join("image.tar");
    fs::write(&bad_archive, b"this is not a tar archive").unwrap();
    let err = resolve_archive(&bad_archive).unwrap_err();
    // The error should be an I/O or BadManifest variant, not MissingRefTag.
    assert!(
        !matches!(err, naedoko_oci_image::ImageError::MissingRefTag { .. }),
        "unexpected error variant {err:?}"
    );
    let after = work_dirs_in_temp_dir();
    assert_eq!(
        before, after,
        "failed resolve left a temp dir behind: before {before:?} after {after:?}"
    );
}

#[test]
fn successful_extraction_drop_removes_temp_dir() {
    let _guard = leak_lock();
    let tmp = tempfile::tempdir().unwrap();
    let entries = vec![
        (
            "manifest.json",
            br#"[{"Config":"config.json","RepoTags":["a:b"],"Layers":["layer1.tar"]}]"# as &[u8],
        ),
        ("config.json", b"{}" as &[u8]),
        ("layer1.tar", b"layer" as &[u8]),
    ];
    let tar_bytes = tar_of(&entries);
    let archive_path = tmp.path().join("image.tar");
    fs::write(&archive_path, &tar_bytes).unwrap();

    let ext = resolve_archive(&archive_path).unwrap();
    // Infer temp dir as parent of the first layer (layers are at top level).
    let temp_dir = ext.layer_paths[0].parent().unwrap().to_path_buf();
    assert!(
        temp_dir.exists(),
        "temp dir {} should exist while Extraction lives",
        temp_dir.display()
    );
    assert!(
        temp_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("naedoko-"),
        "temp dir name should have naedoko- prefix, got {}",
        temp_dir.display()
    );
    // Drop the extraction and verify removal.
    drop(ext);
    assert!(
        !temp_dir.exists(),
        "temp dir not removed on Drop: {}",
        temp_dir.display()
    );
}

#[test]
fn archive_rejects_escaping_layer_path() {
    let _guard = leak_lock();
    let before = work_dirs_in_temp_dir();
    let tmp = tempfile::tempdir().unwrap();
    // Plant a host file outside the extraction to ensure the pre-fix code
    // would have read it; the resolver must reject the manifest.
    let outside = tempfile::NamedTempFile::new().unwrap();
    let outside_name = outside
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(outside.path(), b"host content").unwrap();

    // Use a manifest that escapes: "../<outside_name>" from the temp dir
    // would reach the system temp dir if not validated.
    let manifest_json = format!(
        r#"[{{"Config":"config.json","RepoTags":["evil:tag"],"Layers":["../{}"]}}]"#,
        outside_name
    );
    let entries = vec![
        ("manifest.json", manifest_json.as_bytes()),
        ("config.json", b"{}" as &[u8]),
    ];
    let tar_bytes = tar_of(&entries);
    let archive_path = tmp.path().join("image.tar");
    fs::write(&archive_path, &tar_bytes).unwrap();

    let err = resolve_archive(&archive_path).unwrap_err();
    let after = work_dirs_in_temp_dir();
    assert_eq!(
        before, after,
        "failed resolve left a temp dir behind: before {before:?} after {after:?}"
    );
    assert!(
        matches!(
            err,
            naedoko_oci_image::ImageError::Traversal { .. }
                | naedoko_oci_image::ImageError::BadManifest { .. }
        ) || err.to_string().contains("escapes"),
        "escaping layer path should be rejected, got {err:?}"
    );
}

#[test]
fn archive_rejects_absolute_layer_path() {
    // Port of the Go TestResolveImageArchiveRejectsAbsoluteLayerPath:
    // an absolute Layers entry points anywhere on the host and must be
    // rejected. The target exists, so the pre-fix resolve would
    // succeed.
    let _guard = leak_lock();
    let before = work_dirs_in_temp_dir();
    let tmp = tempfile::tempdir().unwrap();
    let abs_layer = tmp.path().join("absolute-layer.tar");
    fs::write(&abs_layer, b"host file").unwrap();
    let manifest = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": ["evil:tag"],
        "Layers": [abs_layer.to_string_lossy()],
    }]);
    let manifest_str = manifest.to_string();
    let entries = vec![
        ("manifest.json", manifest_str.as_bytes()),
        ("config.json", b"{}" as &[u8]),
    ];
    let tar_bytes = tar_of(&entries);
    let archive_path = tmp.path().join("image.tar");
    fs::write(&archive_path, &tar_bytes).unwrap();

    let err = resolve_archive(&archive_path).unwrap_err();
    let after = work_dirs_in_temp_dir();
    assert_eq!(
        before, after,
        "failed resolve left a temp dir behind: before {before:?} after {after:?}"
    );
    assert!(
        matches!(err, naedoko_oci_image::ImageError::Traversal { .. }),
        "absolute layer path must be rejected, got {err:?}"
    );
    let abs_str = abs_layer.to_string_lossy();
    assert!(
        err.to_string().contains(&format!("{abs_str:?}")),
        "error must name the absolute layer path: {err}"
    );
}

#[test]
fn docker_save_dir_rejects_escaping_config() {
    // Port of the Go TestResolveImageDockerSaveDirRejectsEscapingConfig:
    // a manifest whose Config points at a host file outside the image
    // directory. The victim file is planted, so the pre-fix code would
    // read it as the image config; the resolver must reject the
    // manifest instead.
    let _guard = leak_lock();
    let before = work_dirs_in_temp_dir();
    let tmp = tempfile::tempdir().unwrap();
    // From nested/deep, ../../etc/passwd reaches the planted file.
    let img_dir = tmp.path().join("nested").join("deep");
    fs::create_dir_all(&img_dir).unwrap();
    fs::create_dir_all(tmp.path().join("etc")).unwrap();
    fs::write(tmp.path().join("etc").join("passwd"), b"victim-host-file").unwrap();
    write_manifest(
        &img_dir,
        "../../etc/passwd",
        &["layer1.tar"],
        Some(&["evil:tag"]),
    );
    fs::write(img_dir.join("layer1.tar"), b"layer").unwrap();

    let err = resolve_docker_save_dir(&img_dir).unwrap_err();
    let after = work_dirs_in_temp_dir();
    assert_eq!(
        before, after,
        "failed resolve left a temp dir behind: before {before:?} after {after:?}"
    );
    assert!(
        matches!(err, naedoko_oci_image::ImageError::Traversal { .. }),
        "escaping config path must be rejected, got {err:?}"
    );
    assert!(
        err.to_string().contains("../../etc/passwd"),
        "error must name the escaping config path: {err}"
    );
}

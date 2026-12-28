#![allow(clippy::unwrap_used, clippy::expect_used)]
//! OCI layout resolution tests — ports of the Go OCI cases.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

// Serializes temp-dir leak checks; same file lock as lifecycle.rs.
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

/// Writes a synthetic OCI layout directory.
///
/// `layer_datas` are the raw bytes for each layer blob (already compressed
/// if desired). `config_data` is the raw config JSON. The manifest layers
/// use `media_type` for each entry (e.g. `application/vnd.oci.image.layer.v1.tar+gzip`);
/// when `None`, the standard gzip type is used. `annotation` is the value
/// for `org.opencontainers.image.ref.name` in `index.json`; when `None` the
/// annotation is omitted.
fn write_oci_layout(
    dir: &Path,
    layer_datas: &[&[u8]],
    config_data: &[u8],
    media_type: Option<&str>,
    annotation: Option<&str>,
) {
    let oci_layout = r#"{"imageLayoutVersion":"1.0.0"}"#;
    fs::write(dir.join("oci-layout"), oci_layout).unwrap();

    fs::create_dir_all(dir.join("blobs").join("sha256")).unwrap();

    // Write config blob.
    let config_digest = hex::encode(Sha256::digest(config_data));
    fs::write(
        dir.join("blobs").join("sha256").join(&config_digest),
        config_data,
    )
    .unwrap();

    // Write layer blobs.
    let mut layer_descriptors = Vec::new();
    for data in layer_datas {
        let digest = hex::encode(Sha256::digest(data));
        fs::write(dir.join("blobs").join("sha256").join(&digest), data).unwrap();
        let mt = media_type.unwrap_or("application/vnd.oci.image.layer.v1.tar+gzip");
        layer_descriptors.push(serde_json::json!({
            "mediaType": mt,
            "digest": format!("sha256:{digest}"),
            "size": data.len(),
        }));
    }

    // Write manifest blob.
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config_digest}"),
            "size": config_data.len(),
        },
        "layers": layer_descriptors,
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_digest = hex::encode(Sha256::digest(&manifest_bytes));
    fs::write(
        dir.join("blobs").join("sha256").join(&manifest_digest),
        &manifest_bytes,
    )
    .unwrap();

    // Write index.json.
    let mut manifest_desc = serde_json::json!({
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": format!("sha256:{manifest_digest}"),
        "size": manifest_bytes.len(),
    });
    if let Some(ann) = annotation {
        manifest_desc["annotations"] =
            serde_json::json!({"org.opencontainers.image.ref.name": ann});
    }
    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [manifest_desc],
    });
    fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

/// Helper that writes an OCI layout with the given manifest digest string
/// override, bypassing normal hex computation. Used for hostile digests.
fn write_oci_layout_with_manifest_digest(
    dir: &Path,
    manifest_digest_str: &str,
    annotation: Option<&str>,
) {
    let oci_layout = r#"{"imageLayoutVersion":"1.0.0"}"#;
    fs::write(dir.join("oci-layout"), oci_layout).unwrap();
    fs::create_dir_all(dir.join("blobs").join("sha256")).unwrap();

    // Minimal valid manifest blob, but we will not write it under the hostile digest
    // to test blobPath sanitization via index digest.
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "size": 2
        }]
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    // Write manifest blob under its correct digest so the file exists,
    // but index will reference the hostile digest.
    let correct_digest = hex::encode(Sha256::digest(&manifest_bytes));
    fs::write(
        dir.join("blobs").join("sha256").join(&correct_digest),
        &manifest_bytes,
    )
    .unwrap();

    let mut manifest_desc = serde_json::json!({
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": manifest_digest_str,
        "size": manifest_bytes.len(),
    });
    if let Some(ann) = annotation {
        manifest_desc["annotations"] =
            serde_json::json!({"org.opencontainers.image.ref.name": ann});
    }
    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [manifest_desc],
    });
    fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

#[test]
fn oci_layout_resolves_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    let layer1 = b"layer one content";
    let layer2 = b"layer two content";
    let config = br#"{"architecture":"amd64","created":"2026-12-19T05:18:17Z"}"#;

    write_oci_layout(
        &layout_dir,
        &[layer1 as &[u8], layer2 as &[u8]],
        config,
        None,
        Some("synthetic-oci:latest"),
    );

    let ext = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap();
    assert_eq!(ext.layer_paths.len(), 2);
    for p in &ext.layer_paths {
        assert!(p.is_absolute(), "layer path {p:?} is not absolute");
    }
    assert!(ext.layer_paths[0].ends_with("layer-0.tar"));
    assert!(ext.layer_paths[1].ends_with("layer-1.tar"));
    assert_eq!(ext.canonical_ref, "synthetic-oci:latest");

    // Config stash.
    assert_eq!(ext.config_json, config);

    // Manifest stash: verbatim bytes with digest and SHA-256.
    assert!(!ext.manifest_json.is_empty());
    let expected_manifest_bytes = {
        let blobs_dir = layout_dir.join("blobs").join("sha256");
        // Re-read the manifest blob to compare.
        let index_data = fs::read(layout_dir.join("index.json")).unwrap();
        let index: serde_json::Value = serde_json::from_slice(&index_data).unwrap();
        let digest_str = index["manifests"][0]["digest"].as_str().unwrap();
        let hex_part = digest_str.strip_prefix("sha256:").unwrap();
        fs::read(blobs_dir.join(hex_part)).unwrap()
    };
    assert_eq!(ext.manifest_json, expected_manifest_bytes);
    let expected_digest = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(&expected_manifest_bytes))
    );
    assert_eq!(ext.manifest_digest, expected_digest);
    let expected_sha256 = hex::encode(Sha256::digest(&expected_manifest_bytes));
    assert_eq!(ext.manifest_sha256, expected_sha256);

    // Layer contents match original blobs.
    assert_eq!(fs::read(&ext.layer_paths[0]).unwrap(), layer1);
    assert_eq!(fs::read(&ext.layer_paths[1]).unwrap(), layer2);
}

#[test]
fn oci_layout_missing_annotation_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    let layer = b"layer";
    let config = br#"{}"#;
    // No annotation.
    write_oci_layout(&layout_dir, &[layer as &[u8]], config, None, None);

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::MissingRefTag)
            || err
                .to_string()
                .contains("org.opencontainers.image.ref.name"),
        "want MissingRefTag or annotation error, got {err:?}"
    );
}

#[test]
fn oci_layout_non_sha256_digest_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    // Index digest uses sha512 instead of sha256.
    write_oci_layout_with_manifest_digest(
        &layout_dir,
        "sha512:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        Some("test:latest"),
    );

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::BadDigest { .. })
            || err.to_string().contains("sha256")
            || err.to_string().contains("digest"),
        "want BadDigest for non-sha256, got {err:?}: {}",
        err
    );
}

#[test]
fn oci_layout_zstd_manifest_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    let layer = b"layer";
    let config = br#"{}"#;
    // zstd media type.
    write_oci_layout(
        &layout_dir,
        &[layer as &[u8]],
        config,
        Some("application/vnd.oci.image.layer.v1.tar+zstd"),
        Some("test:latest"),
    );

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::UnsupportedCompression)
            || err.to_string().contains("zstd")
            || err.to_string().to_lowercase().contains("unsupported"),
        "want UnsupportedCompression for zstd, got {err:?}: {}",
        err
    );
}

#[test]
fn oci_layout_digest_with_slash_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    write_oci_layout_with_manifest_digest(&layout_dir, "sha256:abc/def", Some("test:latest"));

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::BadDigest { .. })
            || err.to_string().contains("invalid digest")
            || err.to_string().contains("digest"),
        "want BadDigest for slash in digest, got {err:?}: {}",
        err
    );
}

#[test]
fn oci_layout_digest_with_dotdot_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    write_oci_layout_with_manifest_digest(&layout_dir, "sha256:abc..def", Some("test:latest"));

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::BadDigest { .. })
            || err.to_string().contains("invalid digest")
            || err.to_string().contains("digest"),
        "want BadDigest for .. in digest, got {err:?}: {}",
        err
    );
}

#[test]
fn oci_layout_blob_sharing_hard_link_or_copy() {
    let _guard = leak_lock();
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    let layer = b"layer content for hardlink test";
    let config = br#"{}"#;
    write_oci_layout(
        &layout_dir,
        &[layer as &[u8]],
        config,
        None,
        Some("test:latest"),
    );

    let ext = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap();
    assert_eq!(ext.layer_paths.len(), 1);

    // Content must match regardless of link vs copy.
    let dest_content = fs::read(&ext.layer_paths[0]).unwrap();
    assert_eq!(dest_content, layer);

    // Where the platform allows hard links (same filesystem, Unix), the
    // inode should be shared. On Windows or cross-filesystem, fall back
    // to content equality.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Find the source blob path.
        let index_data = fs::read(layout_dir.join("index.json")).unwrap();
        let index: serde_json::Value = serde_json::from_slice(&index_data).unwrap();
        let manifest_digest_str = index["manifests"][0]["digest"].as_str().unwrap();
        let manifest_hex = manifest_digest_str.strip_prefix("sha256:").unwrap();
        let manifest_bytes =
            fs::read(layout_dir.join("blobs").join("sha256").join(manifest_hex)).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
        let layer_digest_str = manifest["layers"][0]["digest"].as_str().unwrap();
        let layer_hex = layer_digest_str.strip_prefix("sha256:").unwrap();
        let src_path = layout_dir.join("blobs").join("sha256").join(layer_hex);
        let src_meta = fs::metadata(&src_path).unwrap();
        let dst_meta = fs::metadata(&ext.layer_paths[0]).unwrap();
        // If hard link succeeded, inodes match. If not (e.g. different
        // mount), content equality already proved fallback.
        if src_meta.ino() == dst_meta.ino() {
            // Hard link was used; nlink should be at least 2.
            assert!(
                dst_meta.nlink() >= 2,
                "hard link nlink should be >=2, got {}",
                dst_meta.nlink()
            );
        } else {
            // Copy fallback: still content equal, which we already checked.
            assert_eq!(dest_content, layer);
        }
    }
    #[cfg(not(unix))]
    {
        // On Windows, just verify content; hard link is a fallback anyway.
        assert_eq!(dest_content, layer);
    }

    // Cleanup via Drop should remove temp dir.
    let temp_dir = ext.layer_paths[0].parent().unwrap().to_path_buf();
    assert!(temp_dir.exists());
    drop(ext);
    assert!(!temp_dir.exists(), "temp dir not removed on Drop");
}

#[test]
fn oci_layout_layer_digest_with_slash_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    // Create a layout where the manifest's layer digest contains a slash.
    // We craft the manifest JSON by hand to inject the hostile digest.
    let oci_layout = r#"{"imageLayoutVersion":"1.0.0"}"#;
    fs::write(layout_dir.join("oci-layout"), oci_layout).unwrap();
    fs::create_dir_all(layout_dir.join("blobs").join("sha256")).unwrap();

    let config = br#"{}"#;
    let config_digest = hex::encode(Sha256::digest(config));
    fs::write(
        layout_dir.join("blobs").join("sha256").join(&config_digest),
        config,
    )
    .unwrap();

    let layer_data = b"layer";
    let layer_hex = hex::encode(Sha256::digest(layer_data));
    fs::write(
        layout_dir.join("blobs").join("sha256").join(&layer_hex),
        layer_data,
    )
    .unwrap();

    // Hostile layer digest with slash.
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config_digest}"),
            "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": "sha256:abc/def",
            "size": layer_data.len(),
        }]
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_digest = hex::encode(Sha256::digest(&manifest_bytes));
    fs::write(
        layout_dir
            .join("blobs")
            .join("sha256")
            .join(&manifest_digest),
        &manifest_bytes,
    )
    .unwrap();

    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{manifest_digest}"),
            "size": manifest_bytes.len(),
            "annotations": {"org.opencontainers.image.ref.name": "test:latest"}
        }]
    });
    fs::write(
        layout_dir.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::BadDigest { .. })
            || err.to_string().contains("invalid digest"),
        "want BadDigest for layer digest with slash, got {err:?}: {}",
        err
    );
}

#[test]
fn oci_layout_missing_oci_layout_file_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    // Write index.json but no oci-layout marker.
    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "size": 100,
            "annotations": {"org.opencontainers.image.ref.name": "test:latest"}
        }]
    });
    fs::write(
        layout_dir.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        err.to_string().contains("oci-layout") || err.to_string().contains("not an OCI layout"),
        "want error about missing oci-layout, got {err:?}: {}",
        err
    );
}

#[test]
fn oci_layout_non_utf8_index_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();
    fs::write(
        layout_dir.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(layout_dir.join("index.json"), [0xff, 0xfe, 0x00]).unwrap();

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::BadManifest { .. }),
        "want BadManifest for non-UTF8 index.json, got {err:?}: {}",
        err
    );
}

#[test]
fn oci_layout_temp_dir_leak_on_error() {
    let _guard = leak_lock();
    let before = work_dirs_in_temp_dir();
    let tmp = tempfile::tempdir().unwrap();
    let layout_dir = tmp.path().join("layout");
    fs::create_dir(&layout_dir).unwrap();

    // Create a layout that will fail after temp dir creation:
    // valid index/manifest but layer digest is non-sha256 (fails during materialization,
    // after temp dir is created).
    let oci_layout = r#"{"imageLayoutVersion":"1.0.0"}"#;
    fs::write(layout_dir.join("oci-layout"), oci_layout).unwrap();
    fs::create_dir_all(layout_dir.join("blobs").join("sha256")).unwrap();

    let config = br#"{}"#;
    let config_digest = hex::encode(Sha256::digest(config));
    fs::write(
        layout_dir.join("blobs").join("sha256").join(&config_digest),
        config,
    )
    .unwrap();

    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config_digest}"),
            "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "size": 10
        }]
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_digest = hex::encode(Sha256::digest(&manifest_bytes));
    fs::write(
        layout_dir
            .join("blobs")
            .join("sha256")
            .join(&manifest_digest),
        &manifest_bytes,
    )
    .unwrap();

    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{manifest_digest}"),
            "size": manifest_bytes.len(),
            "annotations": {"org.opencontainers.image.ref.name": "test:latest"}
        }]
    });
    fs::write(
        layout_dir.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();

    // Corrupt the layer blob to be a bad digest containing slash, so blobPath fails after temp dir.
    // Actually the manifest already has a valid-looking layer digest but the blob file is not written
    // under that digest, so materialization will fail with Io (missing file) after temp dir creation.
    // We want a BadDigest failure after temp dir: use a layer digest that is non-sha256.
    // Re-write manifest with sha512 digest for layer.
    let manifest_bad = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config_digest}"),
            "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": "sha512:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "size": 10
        }]
    });
    let manifest_bad_bytes = serde_json::to_vec(&manifest_bad).unwrap();
    let manifest_bad_digest = hex::encode(Sha256::digest(&manifest_bad_bytes));
    fs::write(
        layout_dir
            .join("blobs")
            .join("sha256")
            .join(&manifest_bad_digest),
        &manifest_bad_bytes,
    )
    .unwrap();
    let index_bad = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{manifest_bad_digest}"),
            "size": manifest_bad_bytes.len(),
            "annotations": {"org.opencontainers.image.ref.name": "test:latest"}
        }]
    });
    fs::write(
        layout_dir.join("index.json"),
        serde_json::to_vec(&index_bad).unwrap(),
    )
    .unwrap();

    let err = naedoko_oci_image::resolve_oci_layout(&layout_dir).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::BadDigest { .. }),
        "want BadDigest, got {err:?}: {}",
        err
    );
    let after = work_dirs_in_temp_dir();
    assert_eq!(
        before, after,
        "failed OCI resolve left temp dir: before {before:?} after {after:?}"
    );
}

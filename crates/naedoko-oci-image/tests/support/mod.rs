//! Shared test support for the naedoko-oci-image integration tests.
//!
//! One copy of the cross-process leak-lock protocol and the fixture
//! builders. The lock file name is the contract: every test binary
//! that creates `naedoko-` entries in the system temp directory must
//! hold this lock, or the lifecycle snapshot assertions can flake
//! under a harness that runs test binaries in parallel.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::Digest;

// Serializes the temp-dir leak checks. The system temp directory is
// shared across test binaries, and `std::sync::Mutex` alone is
// process-local. A file lock under the system temp dir provides
// cross-process serialization for `cargo test --workspace`
// parallelism.
static LEAK_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_file_path() -> PathBuf {
    std::env::temp_dir().join("naedoko-oci-image-lifecycle.lock")
}

/// Holds the process-local mutex and the cross-process file lock.
pub struct LeakLockGuard {
    _mutex: std::sync::MutexGuard<'static, ()>,
    _file: fs::File,
}

/// Takes the leak lock: the intra-process mutex, then the
/// cross-process file lock.
pub fn leak_lock() -> LeakLockGuard {
    let mutex = LEAK_MUTEX.lock().unwrap();
    let path = lock_file_path();
    let file = fs::OpenOptions::new()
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

/// Snapshots the `naedoko-` work directories under the system temp
/// directory.
pub fn work_dirs_in_temp_dir() -> BTreeSet<String> {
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

/// Builds a tar of regular files. Names are safe relative paths,
/// which the tar crate's builder accepts.
pub fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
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

/// Gzips `data` into an in-memory stream.
pub fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// Writes a synthetic OCI layout directory.
///
/// `layer_datas` are the raw bytes for each layer blob (already
/// compressed if desired). `config_data` is the raw config JSON. The
/// manifest layers use `media_type` for each entry (e.g. `application/
/// vnd.oci.image.layer.v1.tar+gzip`); when `None`, the standard gzip
/// type is used. `annotation` is the value for
/// `org.opencontainers.image.ref.name` in `index.json`; when `None`
/// the annotation is omitted.
pub fn write_oci_layout(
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
    let config_digest = hex::encode(sha2::Sha256::digest(config_data));
    fs::write(
        dir.join("blobs").join("sha256").join(&config_digest),
        config_data,
    )
    .unwrap();

    // Write layer blobs.
    let mut layer_descriptors = Vec::new();
    for data in layer_datas {
        let digest = hex::encode(sha2::Sha256::digest(data));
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
    let manifest_digest = hex::encode(sha2::Sha256::digest(&manifest_bytes));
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

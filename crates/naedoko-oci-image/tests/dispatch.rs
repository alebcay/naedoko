#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Dispatch table tests for `resolve_image`.
//!
//! Each input form routes to its resolver; a bare ref naming an
//! existing local path resolves locally; prefixes route correctly; a
//! nonexistent bare ref routes to the container tool path without
//! spawning a process.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

// Helpers to synthesize docker-save and OCI inputs, matching
// lifecycle.rs and oci_layout.rs.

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

fn write_docker_save_dir(dir: &Path, layers: &[(&str, &[u8])], repo_tag: &str) {
    let mut layer_names = Vec::new();
    for (name, data) in layers {
        fs::write(dir.join(name), data).unwrap();
        layer_names.push(*name);
    }
    let config_data = br#"{"created":"2026-12-19T05:18:17Z"}"#;
    fs::write(dir.join("config.json"), config_data).unwrap();
    let manifest = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": [repo_tag],
        "Layers": layer_names,
    }]);
    fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
}

fn write_oci_layout(dir: &Path, layer_datas: &[&[u8]], annotation: &str) {
    let config_data = br#"{"architecture":"amd64"}"#;
    fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    fs::create_dir_all(dir.join("blobs").join("sha256")).unwrap();
    let cfg_digest = hex::encode(Sha256::digest(config_data));
    fs::write(
        dir.join("blobs").join("sha256").join(&cfg_digest),
        config_data,
    )
    .unwrap();
    let mut layer_descriptors = Vec::new();
    for data in layer_datas {
        let h = hex::encode(Sha256::digest(data));
        fs::write(dir.join("blobs").join("sha256").join(&h), data).unwrap();
        layer_descriptors.push(serde_json::json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": format!("sha256:{h}"),
            "size": data.len(),
        }));
    }
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{cfg_digest}"),
            "size": config_data.len(),
        },
        "layers": layer_descriptors,
    });
    let mbytes = serde_json::to_vec(&manifest).unwrap();
    let mdigest = hex::encode(Sha256::digest(&mbytes));
    fs::write(dir.join("blobs").join("sha256").join(&mdigest), &mbytes).unwrap();
    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{mdigest}"),
            "size": mbytes.len(),
            "annotations": {"org.opencontainers.image.ref.name": annotation}
        }]
    });
    fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

fn write_archive(path: &Path, manifest_json: &[u8], config: &[u8], layers: &[(&str, &[u8])]) {
    let mut entries: Vec<(&str, &[u8])> =
        vec![("manifest.json", manifest_json), ("config.json", config)];
    for (n, d) in layers {
        entries.push((n, d));
    }
    let bytes = tar_of(&entries);
    fs::write(path, bytes).unwrap();
}

// --- Dispatch: local directory as docker-save ---

#[test]
fn dispatch_dir_without_index_is_docker_save() {
    let dir = tempfile::tempdir().unwrap();
    write_docker_save_dir(dir.path(), &[("layer1.tar", b"layer")], "dispatch-dir:test");
    let ext = naedoko_oci_image::resolve_image(dir.path().to_str().unwrap()).unwrap();
    assert_eq!(ext.canonical_ref, "dispatch-dir:test");
    assert_eq!(ext.layer_paths.len(), 1);
}

#[test]
fn dispatch_dir_with_index_is_oci_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("layout");
    fs::create_dir(&layout).unwrap();
    write_oci_layout(&layout, &[b"layer"], "dispatch-oci:latest");
    let ext = naedoko_oci_image::resolve_image(layout.to_str().unwrap()).unwrap();
    assert_eq!(ext.canonical_ref, "dispatch-oci:latest");
    assert_eq!(ext.layer_paths.len(), 1);
}

// --- Dispatch: local file is archive (gzip-sniffed) ---

#[test]
fn dispatch_file_is_archive_plain() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("image.tar");
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["file-plain:tag"],"Layers":["l.tar"]}]"#;
    write_archive(&archive, manifest, br#"{}"#, &[("l.tar", b"layer")]);
    let ext = naedoko_oci_image::resolve_image(archive.to_str().unwrap()).unwrap();
    assert_eq!(ext.canonical_ref, "file-plain:tag");
}

#[test]
fn dispatch_file_is_archive_gzip() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("image.tar.gz");
    let manifest = br#"[{"Config":"config.json","RepoTags":["file-gz:tag"],"Layers":["l.tar"]}]"#;
    let entries: Vec<(&str, &[u8])> = vec![
        ("manifest.json", manifest as &[u8]),
        ("config.json", br#"{}"# as &[u8]),
        ("l.tar", b"layer" as &[u8]),
    ];
    let raw = tar_of(&entries);
    let gz = gzip_bytes(&raw);
    fs::write(&archive, gz).unwrap();
    let ext = naedoko_oci_image::resolve_image(archive.to_str().unwrap()).unwrap();
    assert_eq!(ext.canonical_ref, "file-gz:tag");
}

// --- Prefixes route correctly ---

#[test]
fn dispatch_oci_prefix_routes_to_oci_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("layout");
    fs::create_dir(&layout).unwrap();
    write_oci_layout(&layout, &[b"layer"], "oci-prefix:test");
    let input = format!("oci://{}", layout.display());
    let ext = naedoko_oci_image::resolve_image(&input).unwrap();
    assert_eq!(ext.canonical_ref, "oci-prefix:test");
}

#[test]
fn dispatch_docker_archive_prefix_routes_to_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("image.tar");
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["arc-prefix:tag"],"Layers":["l.tar"]}]"#;
    write_archive(&archive, manifest, br#"{}"#, &[("l.tar", b"layer")]);
    let input = format!("docker-archive:{}", archive.display());
    let ext = naedoko_oci_image::resolve_image(&input).unwrap();
    assert_eq!(ext.canonical_ref, "arc-prefix:tag");
}

#[test]
fn dispatch_docker_prefix_routes_to_tool() {
    // A docker:// ref must route to the container tool. Use the
    // injectable finder to assert routing without spawning.
    let ref_str = "docker://ghcr.io/example/dispatch-docker-test:latest";
    let err =
        naedoko_oci_image::resolve_image_with_tool_lookup(ref_str, || None::<PathBuf>).unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::Tool { .. }),
        "docker:// must route to container tool, got {err:?}: {err}"
    );
}

#[test]
fn dispatch_bare_ref_tool_path_without_spawn() {
    // A bare ref that names no local file must route to the tool
    // path. Use the injectable helper to assert routing without
    // spawning a subprocess.
    let fake_ref = "ghcr.io/example/nonexistent-dispatch-test:latest";
    let err = naedoko_oci_image::resolve_image_with_tool_lookup(fake_ref, || None::<PathBuf>)
        .unwrap_err();
    assert!(
        matches!(err, naedoko_oci_image::ImageError::Tool { .. }),
        "nonexistent bare ref must route to container tool, got {err:?}: {err}"
    );
}

// --- Bare ref local-path wins ---

#[test]
fn dispatch_bare_ref_local_path_wins_over_registry() {
    // A bare ref that names an existing local path resolves locally,
    // not through the container tool.
    let tmp = tempfile::tempdir().unwrap();
    // Create a docker-save dir whose path string looks like a
    // registry ref (contains a colon and slash). filesystem allows
    // colon in file names on Unix.
    let tricky_dir = tmp.path().join("myregistry.example.com:5000");
    fs::create_dir(&tricky_dir).unwrap();
    let image_dir = tricky_dir.join("myimage:latest");
    fs::create_dir(&image_dir).unwrap();
    write_docker_save_dir(&image_dir, &[("layer1.tar", b"layer")], "local-win:test");
    // The ref string is the path itself; even though it looks like
    // host:port/image:tag, local existence wins.
    let input = image_dir.to_str().unwrap();
    let ext = naedoko_oci_image::resolve_image(input).unwrap();
    assert_eq!(ext.canonical_ref, "local-win:test");
}

#[test]
fn dispatch_bare_ref_local_file_wins() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("ghcr.io.example.image.tar");
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["local-file-win:tag"],"Layers":["l.tar"]}]"#;
    write_archive(&archive, manifest, br#"{}"#, &[("l.tar", b"layer")]);
    let input = archive.to_str().unwrap();
    let ext = naedoko_oci_image::resolve_image(input).unwrap();
    assert_eq!(ext.canonical_ref, "local-file-win:tag");
}

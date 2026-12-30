//! Docker-save `manifest.json` handling.
//!
//! A docker-save archive contains `manifest.json` at its top level; it
//! lists the config blob and the layer tarballs in order. The manifest
//! contents are attacker-controlled (a crafted archive), so `Config` and
//! `Layers` entries are validated through [`resolve_in_dir`] against
//! absolute or escaping paths, as in the Go `resolveInDir` guard.

use std::fs;
use std::path::{Path, PathBuf};

use naedoko_util::sha256_hex;
use serde::Deserialize;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::ImageError;

/// Parsed docker-save manifest, with resolved absolute paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerSaveManifest {
    /// Absolute path to the config blob.
    pub config: PathBuf,
    /// Repository tags, in the order the archiver wrote them.
    pub repo_tags: Vec<String>,
    /// Absolute paths to layer tarballs, in order.
    pub layers: Vec<PathBuf>,
}

/// Validates that `p` stays inside `dir`, returning `dir` joined
/// with `p` verbatim.
///
/// Absolute paths and paths that escape `dir` after the join are
/// rejected, as the manifest is attacker-controlled. The absolute
/// check and the containment under the cleaned `dir` prefix mirror
/// the Go `resolveInDir` guard. The containment check normalizes
/// backslashes to slashes first, so a backslash-traversal shape that
/// the Go Linux build would accept as a literal file name is
/// rejected here (a recorded divergence). The returned path is the
/// verbatim join, as Go's `filepath.Join` produces: a backslash stays
/// a filename character on Unix, so an entry named `foo\bar` resolves
/// to one literal path and fails NotFound at read time, and a
/// directory whose own name contains a backslash is never rewritten.
pub fn resolve_in_dir(dir: &Path, p: &str, what: &str) -> Result<PathBuf, ImageError> {
    // Absolute check: Go tests both filepath.IsAbs and HasPrefix("/"),
    // the latter to catch slash-rooted paths on Windows where IsAbs
    // would not fire. Do the same here.
    if p.starts_with('/') || Path::new(p).is_absolute() {
        return Err(ImageError::Traversal {
            path: p.to_string(),
            what: what.to_string(),
        });
    }
    let dir_str = dir.to_string_lossy().replace('\\', "/");
    let dir_clean = crate::safe_entry::clean(&dir_str);
    let joined_path = dir.join(p);
    // Normalize backslashes to slashes (Windows traversal that the
    // tar decoder may have already converted), then clean. The check
    // runs on this normalized form only.
    let joined_str = joined_path.to_string_lossy().replace('\\', "/");
    let joined_clean = crate::safe_entry::clean(&joined_str);
    if !joined_clean.starts_with(&format!("{dir_clean}/")) {
        return Err(ImageError::Traversal {
            path: p.to_string(),
            what: what.to_string(),
        });
    }
    Ok(joined_path)
}

#[derive(Debug, Deserialize)]
struct RawEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags")]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

/// Parses a docker-save `manifest.json` at `manifest_path`.
///
/// Reads the file as UTF-8, parses the JSON array, validates the first
/// entry has layers, and resolves `Config` and `Layers` through
/// [`resolve_in_dir`]. Non-UTF-8 contents fail with
/// [`ImageError::BadManifest`].
pub fn parse_manifest(manifest_path: &Path) -> Result<DockerSaveManifest, ImageError> {
    let data = crate::read_capped_file(manifest_path, "manifest.json")?;
    let text = String::from_utf8(data).map_err(|err| ImageError::BadManifest {
        detail: format!(
            "manifest {} is not valid UTF-8: {err}",
            manifest_path.display()
        ),
    })?;
    let raw: Vec<RawEntry> =
        serde_json::from_str(&text).map_err(|err| ImageError::BadManifest {
            detail: format!("parse manifest: {err}"),
        })?;
    let Some(first) = raw.into_iter().next() else {
        return Err(ImageError::BadManifest {
            detail: "manifest is empty".to_string(),
        });
    };
    if first.layers.is_empty() {
        return Err(ImageError::BadManifest {
            detail: "manifest has no layers".to_string(),
        });
    }
    let dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut layers = Vec::with_capacity(first.layers.len());
    for (i, l) in first.layers.iter().enumerate() {
        let what = format!("layer {i}");
        let resolved = resolve_in_dir(dir, l, &what)?;
        layers.push(resolved);
    }
    let config = resolve_in_dir(dir, &first.config, "config")?;
    Ok(DockerSaveManifest {
        config,
        repo_tags: first.repo_tags.unwrap_or_default(),
        layers,
    })
}

/// Returns the hex SHA-256 and size of the file at `path`.
///
/// Streams the file through the hasher, as the Go anchor's
/// `io.Copy(h, f)` does.
pub fn hash_file(path: &Path) -> Result<(String, u64), ImageError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let size = std::io::copy(&mut file, &mut hasher)?;
    Ok((hex::encode(hasher.finalize()), size))
}

/// Returns the first repository tag, or [`ImageError::MissingRefTag`] when
/// none is present.
pub fn canonical_ref_from_repo_tags(tags: &[String], source: &str) -> Result<String, ImageError> {
    if tags.is_empty() || tags[0].is_empty() || tags[0] == "<none>:<none>" {
        return Err(ImageError::MissingRefTag {
            image: source.to_string(),
        });
    }
    Ok(tags[0].clone())
}

#[derive(Debug, Serialize)]
struct Descriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Debug, Serialize)]
struct OciManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

/// Reconstructs the deterministic OCI manifest for a docker-save image.
///
/// Reads `config_path` and each entry in `layers`, hashes them, and
/// serializes the OCI manifest with stable field order, as in
/// `dockerSaveManifestJSON`.
///
/// Resolution step exercised by the crate's own dispatch tests.
pub fn docker_save_manifest_json(
    config_path: &Path,
    layers: &[PathBuf],
) -> Result<Vec<u8>, ImageError> {
    let config_data = crate::read_capped_file(config_path, "config")?;
    let config_hex = sha256_hex(&config_data);
    let mut manifest = OciManifest {
        schema_version: 2,
        media_type: "application/vnd.docker.distribution.manifest.v2+json".to_string(),
        config: Descriptor {
            media_type: "application/vnd.docker.container.image.v1+json".to_string(),
            digest: format!("sha256:{config_hex}"),
            size: config_data.len() as u64,
        },
        layers: Vec::with_capacity(layers.len()),
    };
    for l in layers {
        let (hex, size) = hash_file(l)?;
        manifest.layers.push(Descriptor {
            media_type: "application/vnd.docker.image.rootfs.diff.tar".to_string(),
            digest: format!("sha256:{hex}"),
            size,
        });
    }
    let bytes = serde_json::to_vec(&manifest).map_err(|err| ImageError::BadManifest {
        detail: format!("serialize manifest: {err}"),
    })?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::fs;
    use std::path::Path;

    fn write_manifest(dir: &Path, json: &str) {
        fs::write(dir.join("manifest.json"), json).unwrap();
    }

    #[test]
    fn parse_valid() {
        let dir = tempfile::tempdir().unwrap();
        let manifest =
            r#"[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["a.tar","b.tar"]}]"#;
        write_manifest(dir.path(), manifest);
        let m = parse_manifest(&dir.path().join("manifest.json")).unwrap();
        assert_eq!(m.layers.len(), 2);
        for l in &m.layers {
            assert!(l.is_absolute(), "layer path {l:?} is not absolute");
        }
        assert_eq!(m.repo_tags[0], "test:latest");
        assert!(m.config.is_absolute());
    }

    #[test]
    fn parse_empty() {
        let dir = tempfile::tempdir().unwrap();
        write_manifest(dir.path(), "[]");
        let err = parse_manifest(&dir.path().join("manifest.json")).unwrap_err();
        assert!(matches!(err, ImageError::BadManifest { .. }));
    }

    #[test]
    fn parse_rejects_unsafe_paths() {
        let cases = [
            (
                "escaping layer",
                "config.json",
                vec!["../../outside.tar"],
                "../../outside.tar",
            ),
            (
                "deep escaping layer",
                "config.json",
                vec!["a/b/../../../outside.tar"],
                "a/b/../../../outside.tar",
            ),
            (
                "absolute layer",
                "config.json",
                vec!["/etc/passwd"],
                "/etc/passwd",
            ),
            (
                "escaping config",
                "../../etc/passwd",
                vec!["a.tar"],
                "../../etc/passwd",
            ),
            (
                "absolute config",
                "/etc/passwd",
                vec!["a.tar"],
                "/etc/passwd",
            ),
        ];
        for (name, config, layers, bad) in cases {
            let dir = tempfile::tempdir().unwrap();
            let raw = serde_json::json!([{
                "Config": config,
                "RepoTags": ["test:latest"],
                "Layers": layers,
            }]);
            write_manifest(dir.path(), &raw.to_string());
            let err = parse_manifest(&dir.path().join("manifest.json")).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(bad),
                "case {name:?}: error {msg:?} does not name bad path {bad:?}"
            );
            assert!(
                matches!(
                    err,
                    ImageError::Traversal { .. }
                        | ImageError::UnsafePath { .. }
                        | ImageError::BadManifest { .. }
                ),
                "case {name:?}: error {err:?} has wrong variant"
            );
        }
    }

    #[test]
    fn parse_rejects_non_utf8() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("manifest.json"), [0xff, 0xfe, 0x00]).unwrap();
        let err = parse_manifest(&dir.path().join("manifest.json")).unwrap_err();
        assert!(matches!(err, ImageError::BadManifest { .. }));
    }

    #[test]
    fn canonical_ref_missing_tag() {
        let err = canonical_ref_from_repo_tags(&[], "test-source").unwrap_err();
        assert!(
            matches!(err, ImageError::MissingRefTag { .. }),
            "want MissingRefTag, got {err:?}"
        );
        assert!(
            err.to_string().contains("image test-source"),
            "error must name the image: {err}"
        );
        let err = canonical_ref_from_repo_tags(&["".to_string()], "test-source").unwrap_err();
        assert!(
            matches!(err, ImageError::MissingRefTag { .. }),
            "want MissingRefTag, got {err:?}"
        );
        assert!(
            err.to_string().contains("image test-source"),
            "error must name the image: {err}"
        );
        let err = canonical_ref_from_repo_tags(&["<none>:<none>".to_string()], "src").unwrap_err();
        assert!(
            matches!(err, ImageError::MissingRefTag { .. }),
            "want MissingRefTag, got {err:?}"
        );
        // The remediation hint from the Go anchor travels with the error.
        assert!(
            err.to_string().contains("tag it before saving"),
            "error must carry the remediation hint: {err}"
        );
    }

    #[test]
    fn canonical_ref_ok() {
        let r = canonical_ref_from_repo_tags(&["myreg/image:tag".to_string()], "src").unwrap();
        assert_eq!(r, "myreg/image:tag");
        let r = canonical_ref_from_repo_tags(
            &["first:tag".to_string(), "second:tag".to_string()],
            "src",
        )
        .unwrap();
        assert_eq!(r, "first:tag");
    }

    #[test]
    fn hash_file_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        fs::write(&path, b"hello").unwrap();
        let (hex, size) = hash_file(&path).unwrap();
        assert_eq!(size, 5);
        assert_eq!(
            hex,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn docker_save_manifest_json_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let layer1_path = dir.path().join("layer1.tar");
        let layer2_path = dir.path().join("layer2.tar");
        fs::write(&config_path, b"{\"config\":1}").unwrap();
        fs::write(&layer1_path, b"layer one").unwrap();
        fs::write(&layer2_path, b"layer two").unwrap();
        let out = docker_save_manifest_json(&config_path, &[layer1_path, layer2_path]).unwrap();
        // Compute expected digests and sizes for the fixture.
        let config_data = b"{\"config\":1}";
        let layer1_data = b"layer one";
        let layer2_data = b"layer two";
        use sha2::{Digest, Sha256};
        let config_hex = hex::encode(Sha256::digest(config_data));
        let l1_hex = hex::encode(Sha256::digest(layer1_data));
        let l2_hex = hex::encode(Sha256::digest(layer2_data));
        let expected_str = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:{config_hex}","size":{}}},"layers":[{{"mediaType":"application/vnd.docker.image.rootfs.diff.tar","digest":"sha256:{l1_hex}","size":{}}},{{"mediaType":"application/vnd.docker.image.rootfs.diff.tar","digest":"sha256:{l2_hex}","size":{}}}]}}"#,
            config_data.len(),
            layer1_data.len(),
            layer2_data.len()
        );
        let expected_bytes = expected_str.into_bytes();
        assert_eq!(out, expected_bytes);
        // Pin stable serialization: field order and no whitespace.
        let out_str = String::from_utf8(out).unwrap();
        assert!(
            out_str.starts_with(r#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"#),
            "manifest JSON has unstable field order: {out_str}"
        );
    }

    #[test]
    fn resolve_in_dir_rejects_absolute() {
        let dir = tempfile::tempdir().unwrap();
        let err = resolve_in_dir(dir.path(), "/etc/passwd", "config").unwrap_err();
        assert!(err.to_string().contains("/etc/passwd"));
        assert!(matches!(err, ImageError::Traversal { .. }));
    }

    #[test]
    fn resolve_in_dir_rejects_escaping() {
        let dir = tempfile::tempdir().unwrap();
        let err = resolve_in_dir(dir.path(), "../../outside.tar", "layer 0").unwrap_err();
        assert!(err.to_string().contains("../../outside.tar"));
        assert!(matches!(err, ImageError::Traversal { .. }));
    }

    #[test]
    fn resolve_in_dir_traversal_carries_the_entry_verbatim() {
        // The payload holds the offending entry and its context as
        // data, not a pre-formatted sentence; the tar extractor's
        // Traversal errors carry the same shape.
        let dir = tempfile::tempdir().unwrap();
        match resolve_in_dir(dir.path(), "../../outside.tar", "layer 0").unwrap_err() {
            ImageError::Traversal { path, what } => {
                assert_eq!(path, "../../outside.tar");
                assert_eq!(what, "layer 0");
            }
            other => panic!("want Traversal, got {other:?}"),
        }
        match resolve_in_dir(dir.path(), "/etc/passwd", "config").unwrap_err() {
            ImageError::Traversal { path, what } => {
                assert_eq!(path, "/etc/passwd");
                assert_eq!(what, "config");
            }
            other => panic!("want Traversal, got {other:?}"),
        }
    }

    #[test]
    fn resolve_in_dir_ok() {
        let dir = tempfile::tempdir().unwrap();
        let p = resolve_in_dir(dir.path(), "a/b.tar", "layer 0").unwrap();
        assert!(p.is_absolute());
        assert!(p.ends_with("a/b.tar"));
    }

    #[test]
    #[cfg(unix)]
    fn resolve_in_dir_joins_backslash_entries_verbatim_on_unix() {
        // Go's filepath.Join leaves a backslash as a filename
        // character on Unix: the resolved path names the literal file
        // and reads fail NotFound when it does not exist, never a
        // rewritten separator-joined path.
        let dir = tempfile::tempdir().unwrap();
        let p = resolve_in_dir(dir.path(), "foo\\bar.tar", "layer 0").unwrap();
        assert_eq!(p, dir.path().join("foo\\bar.tar"));
        assert_eq!(
            fs::read(&p).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        // Planting the literal name makes the same entry resolve to it.
        fs::write(dir.path().join("foo\\bar.tar"), b"literal").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"literal");

        // A directory whose own name contains a backslash resolves
        // entries inside it; the directory prefix is never rewritten.
        let outer = tempfile::tempdir().unwrap();
        let weird = outer.path().join("foo\\bar");
        fs::create_dir(&weird).unwrap();
        fs::write(weird.join("layer.tar"), b"inside").unwrap();
        let q = resolve_in_dir(&weird, "layer.tar", "layer 0").unwrap();
        assert_eq!(fs::read(&q).unwrap(), b"inside");
    }

    #[test]
    fn parse_manifest_rejects_oversized_blob() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        // Create sparse file >64 MiB without allocating.
        let file = fs::File::create(&path).unwrap();
        file.set_len(crate::MAX_METADATA_BLOB_BYTES + 1).unwrap();
        let err = parse_manifest(&path).unwrap_err();
        assert!(
            matches!(err, ImageError::TooLarge { .. }),
            "oversized manifest must fail with TooLarge, got {err:?}"
        );
    }
}

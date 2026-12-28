//! Docker-save directory and archive resolution with the extraction lifecycle.
//!
//! A docker-save directory contains `manifest.json` at its top level; a
//! docker-save archive is a tar (optionally gzip-compressed) that extracts to
//! the same layout. Resolution turns either form into an owned [`Extraction`]:
//! the layer tar paths in manifest order, the config JSON, the synthesized OCI
//! manifest with its digest and SHA-256, and the canonical reference. The
//! archive path creates a temporary directory under the system temp directory
//! with the `naedoko-` prefix; the directory is owned by the
//! [`Extraction`] and removed on every error path and on [`Drop`].

use std::fs::File;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{ImageError, canonical_ref_from_repo_tags, docker_save_manifest_json, parse_manifest};

/// An extracted docker-save image.
///
/// The layer paths are absolute and in manifest order. `config_json` holds
/// the raw config blob, `manifest_json` the deterministic synthesized OCI
/// manifest, `manifest_digest` its `sha256:`-prefixed digest and
/// `manifest_sha256` the hex SHA-256 of the original `manifest.json` file.
/// `canonical_ref` is the first repository tag. The owned temporary directory,
/// when present, is removed on [`Drop`].
pub struct Extraction {
    /// Absolute paths to layer tarballs, in manifest order.
    pub layer_paths: Vec<PathBuf>,
    /// Raw bytes of the image config.
    pub config_json: Vec<u8>,
    /// Synthesized OCI manifest JSON.
    pub manifest_json: Vec<u8>,
    /// Digest of the synthesized manifest, `sha256:<hex>`.
    pub manifest_digest: String,
    /// Hex SHA-256 of the original `manifest.json` file.
    pub manifest_sha256: String,
    /// Canonical registry reference from the first repository tag.
    pub canonical_ref: String,
    temp_dir: Option<PathBuf>,
}

impl Drop for Extraction {
    fn drop(&mut self) {
        if let Some(dir) = self.temp_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl std::fmt::Debug for Extraction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extraction")
            .field("layer_paths", &self.layer_paths)
            .field("config_json_len", &self.config_json.len())
            .field("manifest_json_len", &self.manifest_json.len())
            .field("manifest_digest", &self.manifest_digest)
            .field("manifest_sha256", &self.manifest_sha256)
            .field("canonical_ref", &self.canonical_ref)
            .field("temp_dir", &self.temp_dir)
            .finish()
    }
}

/// Creates a temporary directory under the system temp directory with the
/// `naedoko-` prefix.
///
/// The path is valid UTF-8, so `extract_tar`'s lossy round-trip of a
/// non-UTF-8 `dst` never fires.
fn create_temp_dir() -> Result<PathBuf, ImageError> {
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let suffix = uuid::Uuid::new_v4().to_string();
        let path = base.join(format!("naedoko-{suffix}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        #[cfg(not(unix))]
        {
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Err(ImageError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to create temp dir after 100 attempts",
    )))
}

/// Resolves an already-extracted docker-save directory.
///
/// No copying is needed; the directory is used in place. The manifest's
/// `Config` and `Layers` entries are validated through `resolve_in_dir` so a
/// crafted manifest cannot escape the directory.
pub fn resolve_docker_save_dir(dir: &Path) -> Result<Extraction, ImageError> {
    let manifest_path = dir.join("manifest.json");
    let manifest = parse_manifest(&manifest_path)?;
    let canonical_ref =
        canonical_ref_from_repo_tags(&manifest.repo_tags, &dir.display().to_string())?;

    // Synthesized OCI manifest: deterministic, from the config and layer digests.
    let manifest_json = docker_save_manifest_json(&manifest.config, &manifest.layers)?;
    let config_json = std::fs::read(&manifest.config)?;
    let manifest_data = std::fs::read(&manifest_path)?;
    let manifest_sha256 = hex::encode(Sha256::digest(&manifest_data));
    let manifest_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest_json)));

    Ok(Extraction {
        layer_paths: manifest.layers,
        config_json,
        manifest_json,
        manifest_digest,
        manifest_sha256,
        canonical_ref,
        temp_dir: None,
    })
}

/// Resolves a docker-save archive, gzip-sniffed, extracting to a temporary
/// directory.
///
/// The archive is sniffed for the gzip magic `0x1f 0x8b` and decompressed
/// through [`crate::maybe_gzip`] before extraction. The temporary directory
/// is created under the system temp directory with the `naedoko-`
/// prefix and is owned by the returned [`Extraction`]; it is removed on every
/// error path after creation.
pub fn resolve_archive(archive_path: &Path) -> Result<Extraction, ImageError> {
    let temp_path = create_temp_dir()?;
    // Guard removes the temp directory on every error path after creation.
    struct Guard {
        path: Option<PathBuf>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(p) = self.path.take() {
                let _ = std::fs::remove_dir_all(p);
            }
        }
    }
    let mut guard = Guard {
        path: Some(temp_path.clone()),
    };

    let mut file = File::open(archive_path)?;
    let reader = crate::maybe_gzip(&mut file)?;
    crate::extract_tar(&temp_path, reader)?;

    let manifest_path = temp_path.join("manifest.json");
    let manifest = parse_manifest(&manifest_path)?;
    let canonical_ref =
        canonical_ref_from_repo_tags(&manifest.repo_tags, &archive_path.display().to_string())?;

    let manifest_json = docker_save_manifest_json(&manifest.config, &manifest.layers)?;
    let config_json = std::fs::read(&manifest.config)?;
    let manifest_data = std::fs::read(&manifest_path)?;
    let manifest_sha256 = hex::encode(Sha256::digest(&manifest_data));
    let manifest_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest_json)));

    // Success: disarm the guard and transfer ownership to Extraction.
    guard.path = None;
    Ok(Extraction {
        layer_paths: manifest.layers,
        config_json,
        manifest_json,
        manifest_digest,
        manifest_sha256,
        canonical_ref,
        temp_dir: Some(temp_path),
    })
}

/// Resolves an OCI layout directory into an [`Extraction`].
///
/// The layout must contain `oci-layout`, `index.json` and `blobs/sha256/<digest>`
/// entries. The index `org.opencontainers.image.ref.name` annotation is
/// required; only `sha256` digests are accepted and digests are sanitized
/// against `/` and `..`. Zstd-compressed layers are rejected with
/// [`ImageError::UnsupportedCompression`]. Blobs enter the extraction through
/// `link_or_copy` (hard link with copy fallback). The manifest bytes are kept
/// verbatim with their digest and SHA-256.
pub fn resolve_oci_layout(layout_dir: &Path) -> Result<Extraction, ImageError> {
    // Marker check: the Go anchor rejects a directory without oci-layout.
    if std::fs::metadata(layout_dir.join("oci-layout")).is_err() {
        return Err(ImageError::BadManifest {
            detail: format!(
                "{} is not an OCI layout directory (missing oci-layout)",
                layout_dir.display()
            ),
        });
    }

    // Read index.json as bytes to enforce UTF-8 handling.
    let index_bytes =
        std::fs::read(layout_dir.join("index.json")).map_err(|err| ImageError::BadManifest {
            detail: format!("read index.json: {err}"),
        })?;
    let index_text = String::from_utf8(index_bytes).map_err(|err| ImageError::BadManifest {
        detail: format!("index.json is not valid UTF-8: {err}"),
    })?;

    // Use oci-spec types for parsing per the brief. Digest-related parse
    // failures are mapped to BadDigest to preserve the frozen invariant
    // that only sha256 is accepted and digests are sanitized against
    // path separators, even when the strict oci-spec parser rejects them
    // first.
    let index: oci_spec::image::ImageIndex = serde_json::from_str(&index_text).map_err(|err| {
        let msg = err.to_string();
        let lower = msg.to_lowercase();
        if lower.contains("digest") || lower.contains("invalid") {
            ImageError::BadDigest {
                digest: msg.clone(),
            }
        } else {
            ImageError::BadManifest {
                detail: format!("parse index.json: {err}"),
            }
        }
    })?;
    if index.manifests().is_empty() {
        return Err(ImageError::BadManifest {
            detail: "index.json has no manifests".to_string(),
        });
    }
    let first = &index.manifests()[0];
    let canonical_ref = first
        .annotations()
        .as_ref()
        .and_then(|ann| ann.get(oci_spec::image::ANNOTATION_REF_NAME))
        .cloned()
        .unwrap_or_default();
    if canonical_ref.is_empty() {
        return Err(ImageError::BadManifest {
            detail: format!(
                "OCI layout {} carries no {} annotation; the deployment origin needs a registry reference (pass the image by reference instead)",
                layout_dir.display(),
                oci_spec::image::ANNOTATION_REF_NAME
            ),
        });
    }

    // Helper to validate a digest string and return the hex part and blob path.
    let blob_path_for = |digest_str: &str| -> Result<PathBuf, ImageError> {
        // Only sha256 is supported; the brief freezes this invariant.
        if !digest_str.starts_with("sha256:") {
            return Err(ImageError::BadDigest {
                digest: digest_str.to_string(),
            });
        }
        let hex_part = digest_str.strip_prefix("sha256:").unwrap_or_default();
        if hex_part.is_empty()
            || hex_part.contains('/')
            || hex_part.contains('\\')
            || hex_part.contains("..")
        {
            return Err(ImageError::BadDigest {
                digest: digest_str.to_string(),
            });
        }
        Ok(layout_dir.join("blobs").join("sha256").join(hex_part))
    };

    // Validate the manifest descriptor digest from the index.
    let manifest_digest_str = first.digest().to_string();
    // Also enforce the Go sanitization on the raw digest string.
    if manifest_digest_str.contains('/')
        || manifest_digest_str.contains('\\')
        || manifest_digest_str.contains("..")
    {
        return Err(ImageError::BadDigest {
            digest: manifest_digest_str.clone(),
        });
    }
    // Check algorithm is sha256 via the parsed descriptor.
    if first.digest().algorithm() != &oci_spec::image::DigestAlgorithm::Sha256 {
        return Err(ImageError::BadDigest {
            digest: manifest_digest_str.clone(),
        });
    }
    let manifest_blob_path = blob_path_for(&manifest_digest_str)?;
    let manifest_data = std::fs::read(&manifest_blob_path).map_err(ImageError::Io)?;

    // UTF-8 check for the manifest blob (named error per session ruling).
    let manifest_text =
        String::from_utf8(manifest_data.clone()).map_err(|err| ImageError::BadManifest {
            detail: format!("manifest blob is not valid UTF-8: {err}"),
        })?;

    let manifest: oci_spec::image::ImageManifest =
        serde_json::from_str(&manifest_text).map_err(|err| {
            let msg = err.to_string();
            let lower = msg.to_lowercase();
            if lower.contains("digest") || lower.contains("invalid") {
                ImageError::BadDigest {
                    digest: msg.clone(),
                }
            } else {
                ImageError::BadManifest {
                    detail: format!("parse manifest blob: {err}"),
                }
            }
        })?;
    if manifest.layers().is_empty() {
        return Err(ImageError::BadManifest {
            detail: "manifest blob has no layers".to_string(),
        });
    }

    // Validate each layer descriptor for sha256 and zstd.
    for desc in manifest.layers() {
        let digest_str = desc.digest().to_string();
        if digest_str.contains('/') || digest_str.contains('\\') || digest_str.contains("..") {
            return Err(ImageError::BadDigest {
                digest: digest_str.clone(),
            });
        }
        if desc.digest().algorithm() != &oci_spec::image::DigestAlgorithm::Sha256 {
            return Err(ImageError::BadDigest {
                digest: digest_str.clone(),
            });
        }
        // Zstd check: fails loudly, not skipped.
        let mt_str = desc.media_type().to_string();
        if mt_str.contains("zstd") {
            return Err(ImageError::UnsupportedCompression);
        }
        // Also check the MediaType enum variants explicitly.
        if matches!(
            desc.media_type(),
            oci_spec::image::MediaType::ImageLayerZstd
                | oci_spec::image::MediaType::ImageLayerNonDistributableZstd
        ) {
            return Err(ImageError::UnsupportedCompression);
        }
        // Digest sanitization for the layer hex part.
        let hex_part = digest_str.strip_prefix("sha256:").unwrap_or_default();
        if hex_part.is_empty()
            || hex_part.contains('/')
            || hex_part.contains('\\')
            || hex_part.contains("..")
        {
            return Err(ImageError::BadDigest {
                digest: digest_str.clone(),
            });
        }
    }

    // Create temp dir and guard for leak-free failure paths.
    let temp_path = create_temp_dir()?;
    struct Guard {
        path: Option<PathBuf>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(p) = self.path.take() {
                let _ = std::fs::remove_dir_all(p);
            }
        }
    }
    let mut guard = Guard {
        path: Some(temp_path.clone()),
    };

    let mut layer_paths = Vec::with_capacity(manifest.layers().len());
    for (i, desc) in manifest.layers().iter().enumerate() {
        let digest_str = desc.digest().to_string();
        let src = blob_path_for(&digest_str)?;
        let dst = temp_path.join(format!("layer-{i}.tar"));
        link_or_copy(&src, &dst).map_err(|err| {
            ImageError::Io(std::io::Error::new(
                err.kind(),
                format!("materialize layer {i} ({digest_str}): {err}"),
            ))
        })?;
        layer_paths.push(dst);
    }

    let manifest_sha256 = hex::encode(Sha256::digest(&manifest_data));
    let manifest_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest_data)));

    // Config blob is best-effort, like the Go anchor: only set if readable.
    let mut config_json = Vec::new();
    let config_digest_str = manifest.config().digest().to_string();
    // Validate config digest is sha256 before attempting read; non-sha256 is
    // treated as missing rather than hard error, matching the Go anchor's
    // `if cfgBlob, err := blobPath(...); err == nil` guard.
    if config_digest_str.starts_with("sha256:")
        && !config_digest_str.contains('/')
        && !config_digest_str.contains('\\')
        && !config_digest_str.contains("..")
        && manifest.config().digest().algorithm() == &oci_spec::image::DigestAlgorithm::Sha256
        && let Ok(cfg_path) = blob_path_for(&config_digest_str)
        && let Ok(data) = std::fs::read(&cfg_path)
    {
        // Config JSON should be UTF-8, but the Go anchor silently
        // ignores read errors; we keep the bytes verbatim if present.
        config_json = data;
    }

    guard.path = None;
    Ok(Extraction {
        layer_paths,
        config_json,
        manifest_json: manifest_data.clone(),
        manifest_digest,
        manifest_sha256,
        canonical_ref,
        temp_dir: Some(temp_path),
    })
}

/// Hard-links `src` to `dst`, falling back to a byte copy on failure.
///
/// The Windows cross-filesystem fallback is preserved from the Go anchor.
fn link_or_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    if std::fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    std::fs::copy(src, dst).map(|_| ())
}

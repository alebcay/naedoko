//! Docker-save directory and archive resolution with the extraction lifecycle.
//!
//! A docker-save directory contains `manifest.json` at its top level; a
//! docker-save archive is a tar (optionally gzip-compressed) that extracts to
//! the same layout. Resolution turns either form into an owned [`Extraction`]:
//! the layer tar paths in manifest order, the config JSON, the synthesized OCI
//! manifest with its digest and SHA-256, and the canonical reference. The
//! archive path creates a temporary directory under the system temp directory
//! with the `.bootc-offline-` prefix; the directory is owned by the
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
/// `.bootc-offline-` prefix.
///
/// The path is valid UTF-8, so `extract_tar`'s lossy round-trip of a
/// non-UTF-8 `dst` never fires.
fn create_temp_dir() -> Result<PathBuf, ImageError> {
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let suffix = uuid::Uuid::new_v4().to_string();
        let path = base.join(format!(".bootc-offline-{suffix}"));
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
/// is created under the system temp directory with the `.bootc-offline-`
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

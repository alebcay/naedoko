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
//!
//! This module exposes a fixture and test-support surface. The `pub`
//! on its items is deliberate: [`resolve_image`] and
//! [`resolve_docker_save_dir`] are fixture APIs consumed by the OSTree
//! oracle suites and the pipeline integration tests, while
//! [`resolve_archive`], [`resolve_oci_layout`] and
//! [`docker_save_manifest_json`](crate::docker_save_manifest_json) are
//! resolution steps exercised by the crate's own dispatch tests.
//! Production enters through [`resolve_image_with_hook`].

use std::fs::File;
use std::path::{Path, PathBuf};

/// Hook for the bin to kill the `podman save`/`docker save` child on signal.
///
/// The bin owns signal handling; the tool-save path calls `on_spawn` after
/// `Command::spawn` and `on_complete` after the child exits. On signal the
/// bin kills every registered child before exiting. No signal code lives in
/// this crate.
pub trait ChildHook: Send + Sync {
    /// Called after the child is spawned, with its process id.
    fn on_spawn(&self, pid: u32);
    /// Called after the child completes, with its process id.
    fn on_complete(&self, pid: u32);
}

use crate::{
    DockerSaveManifest, ImageError, canonical_ref_from_repo_tags, docker_save_manifest_json,
    parse_manifest,
};
use naedoko_util::sha256_hex;

/// An extracted docker-save image.
///
/// The layer paths are absolute and in manifest order. `config_json` holds
/// the raw config blob, `manifest_json` the deterministic synthesized OCI
/// manifest, `manifest_digest` its `sha256:`-prefixed digest and
/// `manifest_sha256` the hex SHA-256 of the original `manifest.json` file.
/// `canonical_ref` is the first repository tag. The owned temporary directory,
/// when present, is removed when the extraction drops.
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
    temp_dir: Option<TempDir>,
}

/// A temporary directory removed when dropped.
///
/// Ownership replaces the disarm protocol: the guard moves into the
/// [`Extraction`] on success and drops on every error path, so the
/// directory dies exactly when the extraction does.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Extraction {
    /// Creates an extraction for tests without a temp dir.
    #[must_use]
    pub fn for_test(
        layer_paths: Vec<PathBuf>,
        config_json: Vec<u8>,
        manifest_json: Vec<u8>,
        manifest_digest: String,
        manifest_sha256: String,
        canonical_ref: String,
    ) -> Self {
        Self {
            layer_paths,
            config_json,
            manifest_json,
            manifest_digest,
            manifest_sha256,
            canonical_ref,
            temp_dir: None,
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
            .field("temp_dir", &self.temp_dir.as_ref().map(|d| &d.0))
            .finish()
    }
}

impl Extraction {
    /// Assembles the extraction of a parsed docker-save manifest: the
    /// synthesized OCI manifest, the config stash and both manifest
    /// hashes.
    ///
    /// `manifest_path` is the `manifest.json` the entries were resolved
    /// from; its bytes are hashed for `manifest_sha256`. The temp dir,
    /// when present, is owned by the result and dropped with it.
    fn from_docker_save(
        manifest_path: &Path,
        manifest: DockerSaveManifest,
        canonical_ref: String,
        temp_dir: Option<TempDir>,
    ) -> Result<Self, ImageError> {
        let manifest_json = docker_save_manifest_json(&manifest.config, &manifest.layers)?;
        let config_json = crate::read_capped_file(&manifest.config, "config")?;
        let manifest_data = crate::read_capped_file(manifest_path, "manifest.json")?;
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_json));
        let manifest_sha256 = sha256_hex(&manifest_data);
        Ok(Extraction {
            layer_paths: manifest.layers,
            config_json,
            manifest_json,
            manifest_digest,
            manifest_sha256,
            canonical_ref,
            temp_dir,
        })
    }
}

/// Creates a temporary directory under the system temp directory with the
/// `naedoko-` prefix.
///
/// The path is valid UTF-8, so `extract_tar`'s lossy round-trip of a
/// non-UTF-8 `dst` never fires.
fn create_temp_dir() -> Result<TempDir, ImageError> {
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let suffix = uuid::Uuid::new_v4().to_string();
        let path = base.join(format!("naedoko-{suffix}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(TempDir(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        #[cfg(not(unix))]
        {
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(TempDir(path)),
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
///
/// Fixture API consumed by the OSTree oracle suites and the pipeline
/// integration tests.
pub fn resolve_docker_save_dir(dir: &Path) -> Result<Extraction, ImageError> {
    let manifest_path = dir.join("manifest.json");
    let manifest = parse_manifest(&manifest_path)?;
    let canonical_ref =
        canonical_ref_from_repo_tags(&manifest.repo_tags, &dir.display().to_string())?;

    Extraction::from_docker_save(&manifest_path, manifest, canonical_ref, None)
}

/// Resolves a docker-save archive, gzip-sniffed, extracting to a temporary
/// directory.
///
/// The archive is sniffed for the gzip magic `0x1f 0x8b` and decompressed
/// through [`crate::maybe_gzip`] before extraction. The temporary directory
/// is created under the system temp directory with the `naedoko-`
/// prefix and is owned by the returned [`Extraction`]; it is removed on every
/// error path after creation.
///
/// Resolution step exercised by the crate's own dispatch tests.
pub fn resolve_archive(archive_path: &Path) -> Result<Extraction, ImageError> {
    let temp_dir = create_temp_dir()?;

    let mut file = File::open(archive_path)
        .map_err(|err| io_context("open archive".to_string(), err.into()))?;
    let reader = crate::maybe_gzip(&mut file)
        .map_err(|err| io_context("read archive".to_string(), err.into()))?;
    crate::extract_tar(&temp_dir.0, reader)
        .map_err(|err| io_context(format!("extract {}", archive_path.display()), err))?;

    let manifest_path = temp_dir.0.join("manifest.json");
    let manifest = parse_manifest(&manifest_path)?;
    let canonical_ref =
        canonical_ref_from_repo_tags(&manifest.repo_tags, &archive_path.display().to_string())?;

    Extraction::from_docker_save(&manifest_path, manifest, canonical_ref, Some(temp_dir))
}

fn map_oci_parse_error(err: serde_json::Error, ctx: &str) -> ImageError {
    let msg = err.to_string();
    let lower = msg.to_lowercase();
    if lower.contains("digest") || lower.contains("encoded") || lower.contains("algorithm") {
        ImageError::BadDigest {
            digest: msg.clone(),
        }
    } else {
        ImageError::BadManifest {
            detail: format!("{ctx}: {err}"),
        }
    }
}

/// Validates that `digest` is a `sha256` digest with no path separators.
///
/// The check mirrors `blob_path_for` and the Go `blobPath` sanitization,
/// rejecting any digest that does not start with `sha256:` or whose hex
/// part contains `/`, `\` or `.`. Go's `strings.ContainsAny(digest, "/\\..")`
/// rejects any dot, not just `..`.
fn validate_digest(digest: &str) -> Result<(), ImageError> {
    if !digest.starts_with("sha256:") {
        return Err(ImageError::BadDigest {
            digest: digest.to_string(),
        });
    }
    let hex_part = digest.strip_prefix("sha256:").unwrap_or_default();
    if hex_part.is_empty()
        || hex_part.contains('/')
        || hex_part.contains('\\')
        || hex_part.contains('.')
    {
        return Err(ImageError::BadDigest {
            digest: digest.to_string(),
        });
    }
    Ok(())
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
///
/// Recorded loud-failure divergence from the Go anchor: parsing runs
/// through oci-spec's serde types, which mark `schemaVersion` on the
/// index and the manifest, `mediaType`, `digest` and `size` on every
/// descriptor, and `architecture`/`os` on a platform object as
/// required. The Go anchor reads only `digest` and `annotations`
/// through anonymous structs, so a layout that omits those fields
/// resolves in Go and fails with [`ImageError::BadManifest`] here.
/// Rust rejects more and never accepts more; the failure is loud
/// (docs/plans/2026-12-27-rust-phase5.md, 5b corrections).
///
/// Resolution step exercised by the crate's own dispatch tests.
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
    let index_bytes = crate::read_capped_file(&layout_dir.join("index.json"), "index.json")
        .map_err(|e| match e {
            ImageError::TooLarge { .. } => e,
            ImageError::Io(err) => ImageError::BadManifest {
                detail: format!("read index.json: {err}"),
            },
            other => other,
        })?;
    let index_text = String::from_utf8(index_bytes).map_err(|err| ImageError::BadManifest {
        detail: format!("index.json is not valid UTF-8: {err}"),
    })?;

    // Use oci-spec types for parsing per the brief; the required-field
    // strictness this brings over the Go anchor is recorded on
    // resolve_oci_layout. Digest-related parse
    // failures are mapped to BadDigest to preserve the frozen invariant
    // that only sha256 is accepted and digests are sanitized against
    // path separators, even when the strict oci-spec parser rejects them
    // first. The heuristic is narrowed to digest-specific substrings so
    // unrelated JSON errors (e.g. "invalid type") surface as BadManifest.
    let index: oci_spec::image::ImageIndex = serde_json::from_str(&index_text)
        .map_err(|err| map_oci_parse_error(err, "parse index.json"))?;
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

    // Helper to validate a digest string and return the blob path.
    let blob_path_for = |digest_str: &str| -> Result<PathBuf, ImageError> {
        validate_digest(digest_str)?;
        let hex_part = digest_str.strip_prefix("sha256:").unwrap_or_default();
        Ok(layout_dir.join("blobs").join("sha256").join(hex_part))
    };

    // Validate the manifest descriptor digest from the index.
    let manifest_digest_str = first.digest().to_string();
    validate_digest(&manifest_digest_str)?;
    let manifest_blob_path = blob_path_for(&manifest_digest_str)?;
    let manifest_data =
        crate::read_capped_file(&manifest_blob_path, "manifest blob").map_err(|e| match e {
            ImageError::TooLarge { .. } => e,
            ImageError::Io(err) => ImageError::Io(err),
            other => other,
        })?;

    // UTF-8 check for the manifest blob (named error per session ruling).
    let manifest_text =
        std::str::from_utf8(&manifest_data).map_err(|err| ImageError::BadManifest {
            detail: format!("manifest blob is not valid UTF-8: {err}"),
        })?;

    // Same oci-spec strictness as the index parse: schemaVersion and
    // descriptor mediaType/digest/size are required here, a recorded
    // divergence from the Go anchor (see resolve_oci_layout).
    let manifest: oci_spec::image::ImageManifest = serde_json::from_str(manifest_text)
        .map_err(|err| map_oci_parse_error(err, "parse manifest blob"))?;
    if manifest.layers().is_empty() {
        return Err(ImageError::BadManifest {
            detail: "manifest blob has no layers".to_string(),
        });
    }

    // Validate each layer descriptor for sha256 and zstd.
    for desc in manifest.layers() {
        let digest_str = desc.digest().to_string();
        validate_digest(&digest_str)?;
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
    }

    // Create the temp dir; it is owned by the guard and moved into the
    // extraction on success.
    let temp_dir = create_temp_dir()?;

    let mut layer_paths = Vec::with_capacity(manifest.layers().len());
    for (i, desc) in manifest.layers().iter().enumerate() {
        let digest_str = desc.digest().to_string();
        let src = blob_path_for(&digest_str)?;
        let dst = temp_dir.0.join(format!("layer-{i}.tar"));
        link_or_copy(&src, &dst).map_err(|err| {
            ImageError::Io(std::io::Error::new(
                err.kind(),
                format!("materialize layer {i} ({digest_str}): {err}"),
            ))
        })?;
        layer_paths.push(dst);
    }

    let manifest_sha256 = sha256_hex(&manifest_data);
    let manifest_digest = format!("sha256:{manifest_sha256}");

    // Config blob is best-effort, like the Go anchor: only set if readable.
    let mut config_json = Vec::new();
    let config_digest_str = manifest.config().digest().to_string();
    // Validate config digest is sha256 before attempting read; non-sha256 is
    // treated as missing rather than hard error, matching the Go anchor's
    // `if cfgBlob, err := blobPath(...); err == nil` guard.
    if validate_digest(&config_digest_str).is_ok()
        && let Ok(cfg_path) = blob_path_for(&config_digest_str)
    {
        match crate::read_capped_file(&cfg_path, "config blob") {
            Ok(data) => config_json = data,
            // Divergence from Go: Go treats an oversized config blob as best-effort
            // and ignores it; Rust hard-errors with TooLarge.
            Err(e @ ImageError::TooLarge { .. }) => return Err(e),
            Err(_) => {}
        }
    }

    Ok(Extraction {
        layer_paths,
        config_json,
        manifest_json: manifest_data,
        manifest_digest,
        manifest_sha256,
        canonical_ref,
        temp_dir: Some(temp_dir),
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

/// Adds context to an error's I/O cause, keeping the error kind, as
/// the Go anchor does ("open archive: %w", "extract %s: %w").
/// Non-I/O errors keep their variants so callers can match them.
fn io_context(context: String, err: ImageError) -> ImageError {
    match err {
        ImageError::Io(e) => {
            ImageError::Io(std::io::Error::new(e.kind(), format!("{context}: {e}")))
        }
        other => other,
    }
}

/// Resolves an image reference into an [`Extraction`] following the
/// frozen dispatch order from `internal/image/extract.go:137-169`.
///
/// The prefix `oci://` resolves as an OCI layout, `docker://` and a
/// bare registry ref resolve through the container tool,
/// `docker-archive:` resolves as a docker-save archive, and an
/// existing local path wins over a registry ref. A local directory
/// containing `index.json` is treated as an OCI layout; otherwise it
/// is treated as a docker-save directory; a local file is treated as
/// a docker-save archive.
///
/// Fixture API consumed by the OSTree oracle suites and the pipeline
/// integration tests.
pub fn resolve_image(image_ref: &str) -> Result<Extraction, ImageError> {
    resolve_image_inner(image_ref, find_container_tool, None)
}

/// Resolves an image reference with a cancellation hook for the tool-save path.
///
/// The hook is the D1 seam: after `Command::spawn` the child is
/// registered; on signal it is killed before the process exit; on
/// completion it is unregistered. No signal code lives in this crate.
///
/// Production entry point for image resolution; fixture consumers use
/// [`resolve_image`] and [`resolve_docker_save_dir`] instead.
pub fn resolve_image_with_hook(
    image_ref: &str,
    hook: Option<&dyn ChildHook>,
) -> Result<Extraction, ImageError> {
    resolve_image_inner(image_ref, find_container_tool, hook)
}

/// Resolves an image reference with a custom container-tool lookup.
///
/// This entry point is the injectable variant used in tests to assert
/// dispatch reaches the tool path without spawning a subprocess.
/// Production code calls [`resolve_image`].
#[allow(dead_code)] // test-only injectable helper
fn resolve_image_with_tool_lookup<F>(
    image_ref: &str,
    find_tool: F,
) -> Result<Extraction, ImageError>
where
    F: Fn() -> Option<PathBuf>,
{
    resolve_image_inner(image_ref, find_tool, None)
}

fn resolve_image_inner<F>(
    image_ref: &str,
    find_tool: F,
    hook: Option<&dyn ChildHook>,
) -> Result<Extraction, ImageError>
where
    F: Fn() -> Option<PathBuf>,
{
    if let Some(path) = image_ref.strip_prefix("oci://") {
        return resolve_oci_layout(Path::new(path));
    }
    if let Some(stripped) = image_ref.strip_prefix("docker://") {
        return resolve_via_container_tool_inner(stripped, find_tool, hook);
    }
    if let Some(path) = image_ref.strip_prefix("docker-archive:") {
        return resolve_archive(Path::new(path));
    }
    let p = Path::new(image_ref);
    if let Ok(meta) = std::fs::metadata(p) {
        if meta.is_dir() {
            if p.join("index.json").exists() {
                return resolve_oci_layout(p);
            }
            return resolve_docker_save_dir(p);
        }
        return resolve_archive(p);
    }
    resolve_via_container_tool_inner(image_ref, find_tool, hook)
}

/// Finds the container tool on `PATH`, preferring `podman` over `docker`.
///
/// Mirrors the Go `exec.LookPath` loop.
fn find_container_tool() -> Option<PathBuf> {
    find_in_path("podman").or_else(|| find_in_path("docker"))
}

/// Looks up `name` on `PATH`, mirroring the Go `exec.LookPath` loop:
/// empty PATH entries are skipped and a candidate needs the execute
/// bit.
#[cfg(unix)]
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        if candidate.is_file() && is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Looks up `name` on `PATH`, mirroring the Go `exec.LookPath` rules
/// on Windows: the current directory is probed first, so an unset or
/// empty `PATH` still searches it; candidates are probed through the
/// PATHEXT extension list; an extensionless candidate is never
/// accepted. Go's `NoDefaultCurrentDirectoryInExePath` opt-out is not
/// mirrored; the CWD probe stays unconditional. Under the default
/// `GODEBUG=execerrdot=1` Go returns `ErrDot` (treated as tool-not-found
/// by the anchor) when the CWD probe is the only hit, while the Rust
/// lookup returns the hit; an availability-only, Windows-only divergence.
#[cfg(not(unix))]
fn find_in_path(name: &str) -> Option<PathBuf> {
    let exts = path_exts();
    if let Some(found) = find_executable(Path::new("."), name, &exts) {
        return Some(found);
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if let Some(found) = find_executable(&dir, name, &exts) {
            return Some(found);
        }
    }
    None
}

/// Returns the PATHEXT extensions: the environment variable, split on
/// `;`, lowercased and dot-prefixed, with Go's `.com;.exe;.bat;.cmd`
/// default when it is unset or empty.
#[cfg(not(unix))]
fn path_exts() -> Vec<String> {
    match std::env::var("PATHEXT") {
        Ok(v) if !v.is_empty() => v
            .to_lowercase()
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| {
                if e.starts_with('.') {
                    e.to_string()
                } else {
                    format!(".{e}")
                }
            })
            .collect(),
        _ => [".com", ".exe", ".bat", ".cmd"]
            .into_iter()
            .map(String::from)
            .collect(),
    }
}

/// Probes `name` under `dir` with the PATHEXT rules of Go's
/// `findExecutable`: a name that already carries an extension is
/// tried as-is first, then each extension is appended. An
/// extensionless candidate is only reachable through the extension
/// list.
#[cfg(not(unix))]
fn find_executable(dir: &Path, name: &str, exts: &[String]) -> Option<PathBuf> {
    if has_ext(name) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for ext in exts {
        let candidate = dir.join(format!("{name}{ext}"));
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Returns whether `name` carries an extension: the last `.` comes
/// after any path separator, as in Go's `hasExt`.
#[cfg(not(unix))]
fn has_ext(name: &str) -> bool {
    match (name.rfind('.'), name.rfind([':', '\\', '/'])) {
        (Some(dot), Some(sep)) => sep < dot,
        (Some(_), None) => true,
        _ => false,
    }
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o111 != 0
        })
        .unwrap_or(false)
}

fn resolve_via_container_tool_inner<F>(
    image_ref: &str,
    find_tool: F,
    hook: Option<&dyn ChildHook>,
) -> Result<Extraction, ImageError>
where
    F: Fn() -> Option<PathBuf>,
{
    let tool_path = find_tool().ok_or_else(|| ImageError::ToolUnavailable {
        image: image_ref.to_string(),
    })?;
    let tool_display = tool_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("podman")
        .to_string();

    let temp_dir = create_temp_dir()?;

    let target = temp_dir.0.join("image.tar");
    let Some(target_str) = target.to_str() else {
        return Err(ImageError::BadManifest {
            detail: format!("temp path is not valid UTF-8: {}", target.display()),
        });
    };
    // The single permitted subprocess in the crate. The seam wraps
    // this site: spawn → register the child → kill on cancellation →
    // unregister on completion.
    let child = std::process::Command::new(&tool_path)
        .args(["save", "-o", target_str, image_ref])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| ImageError::Tool {
            tool: tool_display.clone(),
            detail: format!("spawn {tool_display} save: {e}"),
        })?;
    let pid = child.id();
    if let Some(h) = hook {
        h.on_spawn(pid);
    }
    let output = match child.wait_with_output() {
        Ok(o) => {
            if let Some(h) = hook {
                h.on_complete(pid);
            }
            o
        }
        Err(e) => {
            if let Some(h) = hook {
                h.on_complete(pid);
            }
            return Err(ImageError::Tool {
                tool: tool_display.clone(),
                detail: format!("wait {tool_display} save: {e}"),
            });
        }
    };
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{stdout}{stderr}");
        return Err(ImageError::Tool {
            tool: tool_display.clone(),
            detail: format!(
                "{tool_display} save {image_ref} failed: {}\n{combined}",
                output.status
            ),
        });
    }

    let extracted = temp_dir.0.join("extracted");
    std::fs::create_dir(&extracted)?;
    let mut file = File::open(&target)
        .map_err(|err| io_context("open saved image".to_string(), err.into()))?;
    let reader = crate::maybe_gzip(&mut file)
        .map_err(|err| io_context("read saved image".to_string(), err.into()))?;
    crate::extract_tar(&extracted, reader)
        .map_err(|err| io_context("extract saved image".to_string(), err))?;
    let _ = std::fs::remove_file(&target);

    let manifest_path = extracted.join("manifest.json");
    let manifest = parse_manifest(&manifest_path)?;
    // Go's container-tool path uses the input ref as the canonical ref,
    // not the RepoTags, so the deployment origin tracks the requested ref.
    Extraction::from_docker_save(
        &manifest_path,
        manifest,
        image_ref.to_string(),
        Some(temp_dir),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    // Guard serializes PATH manipulation across parallel test threads.
    static PATH_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn dispatch_docker_prefix_routes_to_tool() {
        let ref_str = "docker://ghcr.io/example/dispatch-docker-test:latest";
        let err = resolve_image_with_tool_lookup(ref_str, || None::<PathBuf>).unwrap_err();
        match &err {
            // The docker:// prefix is stripped before the tool path, as
            // in Go, so the payload carries the bare ref.
            crate::ImageError::ToolUnavailable { image } => {
                assert_eq!(image, "ghcr.io/example/dispatch-docker-test:latest")
            }
            other => panic!("docker:// must route to the container tool, got {other:?}"),
        }
    }

    #[test]
    fn dispatch_bare_ref_tool_path_without_spawn() {
        let fake_ref = "ghcr.io/example/nonexistent-dispatch-test:latest";
        let err = resolve_image_with_tool_lookup(fake_ref, || None::<PathBuf>).unwrap_err();
        match &err {
            crate::ImageError::ToolUnavailable { image } => assert_eq!(image, fake_ref),
            other => panic!("nonexistent bare ref must route to the container tool, got {other:?}"),
        }
    }

    #[test]
    #[cfg(unix)]
    fn find_in_path_skips_non_executable_candidates() {
        let _guard = PATH_GUARD.lock().unwrap();
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();

        // Non-executable podman placeholder in first PATH entry.
        let podman_path = dir1.path().join("podman");
        fs::write(&podman_path, b"placeholder").unwrap();
        fs::set_permissions(&podman_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Non-executable docker placeholder in second PATH entry.
        let docker_path = dir2.path().join("docker");
        fs::write(&docker_path, b"placeholder").unwrap();
        fs::set_permissions(&docker_path, fs::Permissions::from_mode(0o644)).unwrap();

        let original = std::env::var_os("PATH");
        let new_path = std::env::join_paths([dir1.path(), dir2.path()]).unwrap();
        // SAFETY: serialized by PATH_GUARD.
        unsafe { std::env::set_var("PATH", &new_path) };

        let podman_found = find_in_path("podman");
        let docker_found = find_in_path("docker");
        let tool_found = find_container_tool();

        // Restore original PATH before assertions so cleanup happens even on failure.
        unsafe {
            match original {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
        }

        // Both candidates lack the execute bit, so they are skipped.
        assert!(
            podman_found.is_none(),
            "non-executable podman candidate should be skipped, got {podman_found:?}"
        );
        assert!(
            docker_found.is_none(),
            "non-executable docker candidate should be skipped, got {docker_found:?}"
        );
        assert!(
            tool_found.is_none(),
            "lookup should return None when both candidates are non-executable, got {tool_found:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn find_in_path_selects_executable_docker_when_podman_not_executable() {
        let _guard = PATH_GUARD.lock().unwrap();
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();

        // Non-executable podman in first entry.
        let podman_path = dir1.path().join("podman");
        fs::write(&podman_path, b"placeholder").unwrap();
        fs::set_permissions(&podman_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Executable docker in second entry.
        let docker_path = dir2.path().join("docker");
        fs::write(&docker_path, b"#!/bin/sh\necho hi").unwrap();
        fs::set_permissions(&docker_path, fs::Permissions::from_mode(0o755)).unwrap();

        let original = std::env::var_os("PATH");
        let new_path = std::env::join_paths([dir1.path(), dir2.path()]).unwrap();
        unsafe { std::env::set_var("PATH", &new_path) };

        let podman_found = find_in_path("podman");
        let docker_found = find_in_path("docker");
        let tool_found = find_container_tool();

        unsafe {
            match original {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
        }

        assert!(
            podman_found.is_none(),
            "non-executable podman should be skipped, got {podman_found:?}"
        );
        assert!(
            docker_found.is_some(),
            "executable docker should be selected, got {docker_found:?}"
        );
        assert_eq!(
            docker_found.as_ref().unwrap(),
            &docker_path,
            "docker path should be the executable candidate"
        );
        assert_eq!(
            tool_found.as_ref().unwrap(),
            &docker_path,
            "container tool should be docker when podman is not executable"
        );
    }

    #[test]
    #[cfg(unix)]
    fn find_in_path_unix_accepts_extensionless_executables() {
        // Pins the unix rule against the Windows PATHEXT refactor:
        // Go's LookPath accepts an extensionless executable on Unix.
        let _guard = PATH_GUARD.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let podman = dir.path().join("podman");
        fs::write(&podman, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&podman, fs::Permissions::from_mode(0o755)).unwrap();

        let original = std::env::var_os("PATH");
        unsafe { std::env::set_var("PATH", dir.path().as_os_str()) };

        let found = find_in_path("podman");

        unsafe {
            match original {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
        }

        assert_eq!(
            found.as_deref(),
            Some(podman.as_path()),
            "extensionless executable must be found on unix"
        );
    }

    #[test]
    #[cfg(windows)]
    fn find_in_path_windows_probes_pathext_extensions() {
        let _guard = PATH_GUARD.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        // A .bat shim is invisible to a plain-name probe; PATHEXT
        // finds it, as Go's LookPath does.
        fs::write(dir.path().join("podman.bat"), b"@echo off\r\n").unwrap();

        let original = std::env::var_os("PATH");
        let original_pathext = std::env::var_os("PATHEXT");
        unsafe { std::env::remove_var("PATHEXT") };
        unsafe { std::env::set_var("PATH", dir.path().as_os_str()) };
        let found_default = find_in_path("podman");
        // A PATHEXT without .BAT restricts the probe to the other
        // extensions and misses the shim.
        unsafe { std::env::set_var("PATHEXT", ".EXE") };
        let found_restricted = find_in_path("podman");
        unsafe {
            match original {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
            match original_pathext {
                Some(v) => std::env::set_var("PATHEXT", v),
                None => std::env::remove_var("PATHEXT"),
            }
        }

        assert_eq!(
            found_default.as_deref(),
            Some(dir.path().join("podman.bat").as_path()),
            "default PATHEXT probing must find podman.bat"
        );
        assert!(
            found_restricted.is_none(),
            "PATHEXT=.EXE must not find podman.bat, got {found_restricted:?}"
        );
    }

    #[test]
    #[cfg(windows)]
    fn find_in_path_windows_rejects_extensionless_candidates() {
        let _guard = PATH_GUARD.lock().unwrap();
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        // An extensionless decoy in an earlier PATH entry is skipped,
        // as Go's LookPath does; the probe continues to podman.exe.
        fs::write(dir1.path().join("podman"), b"decoy").unwrap();
        fs::write(dir2.path().join("podman.exe"), b"placeholder").unwrap();

        let original = std::env::var_os("PATH");
        let original_pathext = std::env::var_os("PATHEXT");
        unsafe { std::env::remove_var("PATHEXT") };
        unsafe {
            std::env::set_var(
                "PATH",
                std::env::join_paths([dir1.path(), dir2.path()]).unwrap(),
            )
        };
        let found = find_in_path("podman");
        unsafe {
            match original {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
            match original_pathext {
                Some(v) => std::env::set_var("PATHEXT", v),
                None => std::env::remove_var("PATHEXT"),
            }
        }

        assert_eq!(
            found.as_deref(),
            Some(dir2.path().join("podman.exe").as_path()),
            "extensionless decoy must be skipped for podman.exe"
        );
    }

    #[test]
    #[cfg(windows)]
    fn find_in_path_windows_unset_path_searches_cwd() {
        let _guard = PATH_GUARD.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("podman.exe"), b"placeholder").unwrap();

        let original = std::env::var_os("PATH");
        let original_pathext = std::env::var_os("PATHEXT");
        let original_cwd = std::env::current_dir().unwrap();
        unsafe { std::env::remove_var("PATHEXT") };
        unsafe { std::env::remove_var("PATH") };
        std::env::set_current_dir(dir.path()).unwrap();
        let found = find_in_path("podman");
        // Restore before asserting so later tests keep a normal
        // process state.
        std::env::set_current_dir(&original_cwd).unwrap();
        unsafe {
            match original {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
            match original_pathext {
                Some(v) => std::env::set_var("PATHEXT", v),
                None => std::env::remove_var("PATHEXT"),
            }
        }

        assert!(
            found.is_some(),
            "unset PATH must still search the current directory"
        );
    }

    #[test]
    fn validate_digest_rejects_single_dot() {
        for bad in ["sha256:.", "sha256:a.b", "sha256:abc.def"] {
            assert!(
                matches!(validate_digest(bad), Err(ImageError::BadDigest { .. })),
                "validate_digest({bad:?}) should be BadDigest"
            );
        }
        // Existing .. and / still rejected
        for bad in ["sha256:..", "sha256:a/..b", "sha256:ab/cd"] {
            assert!(
                matches!(validate_digest(bad), Err(ImageError::BadDigest { .. })),
                "validate_digest({bad:?}) should be BadDigest"
            );
        }
        // Good digest passes
        assert!(validate_digest("sha256:abcdef1234567890").is_ok());
    }
}

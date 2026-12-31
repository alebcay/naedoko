//! Backend detection from layer tar headers.
//!
//! The detector scans tar headers only, without extracting file contents.
//! Gzip-compressed layers are sniffed via [`crate::maybe_gzip`].

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::ImageError;

/// How the image ships its OSTree payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Classic OSTree repository image: the object store carries the deployment.
    Ostree,
    /// Composefs-backed image: metadata ships as an EROFS image and the
    /// backing files live in the OSTree repository.
    Composefs,
    /// Bootc container image that ships no OSTree repository; the pipeline
    /// synthesizes the repository from the flattened container filesystem.
    Repoless,
    /// Composefs-native image: ships `usr/lib/composefs/setup-root-conf.toml`
    /// and no OSTree repository. The pipeline emits the composefs repository
    /// directly from the flattened filesystem.
    ComposefsNative,
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Backend::Ostree => write!(f, "ostree"),
            Backend::Composefs => write!(f, "composefs"),
            Backend::Repoless => write!(f, "repoless"),
            Backend::ComposefsNative => write!(f, "composefs-native"),
        }
    }
}

/// Why an image could not be classified as an OSTree or bootc image.
///
/// The two failures need different remediation hints, so they stay
/// distinguishable for the caller instead of collapsing into one
/// sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotBootcReason {
    /// A composefs artifact was present without an OSTree repository
    /// config; the repository is the backing store for a composefs
    /// deployment.
    ComposefsWithoutRepo,
    /// Neither a repository config nor a bootc marker was found in
    /// any layer.
    NoRepoOrBootc,
}

impl std::fmt::Display for NotBootcReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ComposefsWithoutRepo => write!(
                f,
                "composefs artifact present but no OSTree repository config found in layers (the \
                 repository is the backing store for a composefs deployment)"
            ),
            Self::NoRepoOrBootc => {
                write!(
                    f,
                    "not an OSTree/bootc image: no repository config found in layers"
                )
            }
        }
    }
}

/// Classifies the image backend from its layer tar headers.
///
/// The scan reads tar headers only, gzip-sniffed, with no extraction to
/// disk. The rules follow `internal/backend/detect.go`:
/// composefs artifacts (`.ostree.cfs`, `rootfs.composefs`) with a repo
/// config classify as composefs; a repo config alone is ostree; a bootc
/// marker without a repo is repoless; anything else is an error.
pub fn detect(layer_paths: &[PathBuf]) -> Result<Backend, ImageError> {
    let mut config_set: BTreeSet<String> = BTreeSet::new();
    let mut composefs_set: BTreeSet<String> = BTreeSet::new();
    let mut bootc_set: BTreeSet<String> = BTreeSet::new();
    let mut native_marker_set: BTreeSet<String> = BTreeSet::new();
    let mut prepare_root_set: BTreeSet<String> = BTreeSet::new();

    for path in layer_paths {
        let mut file = std::fs::File::open(path).map_err(|err| layer_io(path, "open", err))?;
        // Short-layer divergence from the Go anchor: the Go sniff reads
        // two bytes with io.ReadFull and fails on a layer shorter than
        // that with a read error, while maybe_gzip treats a short file
        // as plain tar; such a layer surfaces as NotBootcImage from the
        // marker scan.
        let reader = crate::maybe_gzip(&mut file)?;
        let mut archive = tar::Archive::new(reader);
        let raw_entries = archive
            .entries()
            .map_err(|err| layer_io(path, "read", err))?;
        // Buffer the layer first: the OCI image-spec applies a layer's
        // whiteouts to the lower layers only, regardless of tar order, so
        // the fold needs the whiteout set before the layer's own entries.
        let mut layer: Vec<(String, tar::EntryType)> = Vec::new();
        for entry in raw_entries {
            let entry = entry.map_err(|err| layer_io(path, "read", err))?;
            let raw = entry.path_bytes();
            // The tar crate already resolves GNU long names and PAX headers,
            // so the bytes are the decoded name. Use lossy UTF-8 as markers
            // are ASCII; non-UTF-8 names simply do not match.
            let decoded = String::from_utf8_lossy(&raw);
            // docker-save layers sometimes carry a "./" prefix.
            let name = decoded.strip_prefix("./").unwrap_or(&decoded);
            if name.is_empty() {
                continue;
            }
            layer.push((name.to_string(), entry.header().entry_type()));
        }
        for (name, _) in &layer {
            let (dir, base) = name.rsplit_once('/').unwrap_or(("", name));
            // Opaque marker hides all lower-layer entries under its directory.
            if base == ".wh..wh..opq" {
                apply_opaque(
                    dir,
                    &mut config_set,
                    &mut composefs_set,
                    &mut bootc_set,
                    &mut native_marker_set,
                    &mut prepare_root_set,
                );
                continue;
            }
            // Whiteout deletes the target path and everything under it.
            if let Some(target) = base.strip_prefix(".wh.") {
                if target.is_empty() {
                    continue;
                }
                let affected = if dir.is_empty() {
                    target.to_string()
                } else {
                    format!("{dir}/{target}")
                };
                apply_whiteout(
                    &affected,
                    &mut config_set,
                    &mut composefs_set,
                    &mut bootc_set,
                    &mut native_marker_set,
                    &mut prepare_root_set,
                );
            }
        }
        for (name, entry_type) in &layer {
            let (_, base) = name.rsplit_once('/').unwrap_or(("", name));
            if base == ".wh..wh..opq" || base.starts_with(".wh.") {
                continue;
            }
            if is_repo_config(name) {
                config_set.insert(name.clone());
            }
            if entry_type.is_dir() {
                continue;
            }
            if is_bootc_marker(name) {
                bootc_set.insert(name.clone());
            }
            // Regular files and hardlink entries count as composefs
            // artifacts; directories with the same name must not be
            // mistaken for the artifact.
            if (entry_type.is_file() || entry_type.is_hard_link()) && is_composefs_artifact(name) {
                composefs_set.insert(name.clone());
            }
            if is_composefs_native_marker(name) {
                native_marker_set.insert(name.clone());
            }
            if is_prepare_root_conf(name) {
                prepare_root_set.insert(name.clone());
            }
        }
    }

    let found_config = !config_set.is_empty();
    let found_composefs = !composefs_set.is_empty();
    let found_bootc = !bootc_set.is_empty();
    let found_composefs_native_marker = !native_marker_set.is_empty();
    let found_prepare_root = !prepare_root_set.is_empty();

    if found_composefs && found_config {
        return Ok(Backend::Composefs);
    }
    if found_composefs {
        return Err(ImageError::NotBootcImage {
            reason: NotBootcReason::ComposefsWithoutRepo,
        });
    }
    if found_config {
        return Ok(Backend::Ostree);
    }
    // Composefs-native: marker present, no repo, no prepare-root.conf,
    // no composefs artifact. An artifact without a repo is already
    // handled above as ComposefsWithoutRepo; a native image has no
    // artifact so that error stands unchanged.
    if found_composefs_native_marker && !found_prepare_root {
        return Ok(Backend::ComposefsNative);
    }
    if found_bootc {
        return Ok(Backend::Repoless);
    }
    Err(ImageError::NotBootcImage {
        reason: NotBootcReason::NoRepoOrBootc,
    })
}

fn alias_for_path(path: &str) -> Option<String> {
    if path == "ostree" || path.starts_with("ostree/") {
        Some(format!("sysroot/{path}"))
    } else if path == "sysroot/ostree" || path.starts_with("sysroot/ostree/") {
        Some(path["sysroot/".len()..].to_string())
    } else {
        None
    }
}

fn remove_path_and_children(set: &mut BTreeSet<String>, path: &str) {
    let prefix = format!("{path}/");
    set.retain(|p| p != path && !p.starts_with(&prefix));
}

fn remove_children(set: &mut BTreeSet<String>, dir: &str) {
    if dir.is_empty() {
        set.clear();
        return;
    }
    let prefix = format!("{dir}/");
    set.retain(|p| !p.starts_with(&prefix));
}

fn apply_whiteout(
    affected: &str,
    config: &mut BTreeSet<String>,
    composefs: &mut BTreeSet<String>,
    bootc: &mut BTreeSet<String>,
    native: &mut BTreeSet<String>,
    prepare: &mut BTreeSet<String>,
) {
    remove_path_and_children(config, affected);
    remove_path_and_children(composefs, affected);
    remove_path_and_children(bootc, affected);
    remove_path_and_children(native, affected);
    remove_path_and_children(prepare, affected);
    // The ostree <-> sysroot/ostree alias spans two spellings of the same
    // location only where both spellings are recordable: composefs
    // artifacts. The repo config is recorded only as
    // sysroot/ostree/repo/config, and in overlayfs the root-level ostree
    // entry is a distinct object from the sysroot/ostree directory, so a
    // whiteout of the symlink must not clear the repository.
    if let Some(alias) = alias_for_path(affected) {
        remove_path_and_children(composefs, &alias);
    }
}

fn apply_opaque(
    dir: &str,
    config: &mut BTreeSet<String>,
    composefs: &mut BTreeSet<String>,
    bootc: &mut BTreeSet<String>,
    native: &mut BTreeSet<String>,
    prepare: &mut BTreeSet<String>,
) {
    remove_children(config, dir);
    remove_children(composefs, dir);
    remove_children(bootc, dir);
    remove_children(native, dir);
    remove_children(prepare, dir);
    // See apply_whiteout: the alias applies only where both spellings
    // are recordable.
    if let Some(alias) = alias_for_path(dir) {
        remove_children(composefs, &alias);
    }
}

// I/O failures name the layer and the failed operation, as the Go
// anchor does ("open layer %s", "read layer %s"), so a multi-layer
// image reports which layer failed.
fn layer_io(path: &std::path::Path, op: &str, err: std::io::Error) -> ImageError {
    ImageError::Io(std::io::Error::new(
        err.kind(),
        format!("{op} layer {}: {err}", path.display()),
    ))
}

// Helpers follow the Go anchor exactly: the composefs artifact check
// distinguishes the tools under usr/ from the artifact locations.

fn is_composefs_artifact(name: &str) -> bool {
    let (dir, base) = name.rsplit_once('/').unwrap_or(("", name));
    if base == ".ostree.cfs" {
        return is_composefs_artifact_dir(dir);
    }
    if !base.ends_with(".cfs") && !base.ends_with(".composefs") {
        return false;
    }
    is_composefs_artifact_dir(dir)
}

/// Composefs artifacts live at the image root or inside the two ostree
/// trees; the exact-name `.ostree.cfs` form gets the same restriction as
/// the suffixed forms so a stray same-named file elsewhere cannot flip
/// the backend.
fn is_composefs_artifact_dir(dir: &str) -> bool {
    dir.is_empty()
        || dir == "ostree"
        || dir.starts_with("ostree/")
        || dir == "sysroot"
        || dir.starts_with("sysroot/")
}

fn is_repo_config(name: &str) -> bool {
    name == "sysroot/ostree/repo/config" || name.ends_with("/sysroot/ostree/repo/config")
}

fn is_bootc_marker(name: &str) -> bool {
    name == "usr/bin/bootc"
        || name == "usr/libexec/bootc"
        || name.starts_with("usr/lib/bootc/install/")
}

fn is_composefs_native_marker(name: &str) -> bool {
    name == "usr/lib/composefs/setup-root-conf.toml"
        || name.ends_with("/usr/lib/composefs/setup-root-conf.toml")
}

fn is_prepare_root_conf(name: &str) -> bool {
    name == "usr/lib/ostree/prepare-root.conf"
        || name.ends_with("/usr/lib/ostree/prepare-root.conf")
        || name == "etc/ostree/prepare-root.conf"
        || name.ends_with("/etc/ostree/prepare-root.conf")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::path::Path;

    fn write_layer_tar(
        dir: &Path,
        name: &str,
        entries: &BTreeMap<String, Vec<u8>>,
        gz: bool,
    ) -> PathBuf {
        let path = dir.join(name);
        if gz {
            let file = std::fs::File::create(&path).unwrap();
            let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(Vec::new());
            let mut names: Vec<&String> = entries.keys().collect();
            names.sort();
            for n in names {
                let data = &entries[n.as_str()];
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_path(n).unwrap();
                header.set_cksum();
                builder.append(&header, data.as_slice()).unwrap();
            }
            let tar_bytes = builder.into_inner().unwrap();
            encoder.write_all(&tar_bytes).unwrap();
            encoder.finish().unwrap();
        } else {
            let file = std::fs::File::create(&path).unwrap();
            let mut builder = tar::Builder::new(file);
            let mut names: Vec<&String> = entries.keys().collect();
            names.sort();
            for n in names {
                let data = &entries[n.as_str()];
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_path(n).unwrap();
                header.set_cksum();
                builder.append(&header, data.as_slice()).unwrap();
            }
            builder.into_inner().unwrap();
        }
        path
    }

    fn entries(pairs: &[(&str, &[u8])]) -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), v.to_vec());
        }
        m
    }

    #[test]
    fn detect_ostree() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare-split-xattrs\n",
                ),
                (
                    "sysroot/ostree/repo/objects/00/abc.dirtree",
                    b"fake-dirtree",
                ),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Ostree);
    }

    #[test]
    fn detect_ostree_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar.gz",
            &entries(&[(
                "sysroot/ostree/repo/config",
                b"[core]\nrepo_version=1\nmode=bare\n",
            )]),
            true,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Ostree);
    }

    #[test]
    fn detect_composefs() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\nreadonly=true\n",
                ),
                ("sysroot/ostree/deploy/x/.ostree.cfs", b"fake-erofs-image"),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Composefs);
    }

    #[test]
    fn detect_composefs_rootfs_composefs() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                (
                    "sysroot/ostree/deploy/x/rootfs.composefs",
                    b"fake-erofs-image",
                ),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Composefs);
    }

    #[test]
    fn detect_composefs_without_repo_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[("sysroot/ostree/deploy/x/.ostree.cfs", b"fake-erofs-image")]),
            false,
        );
        let err = detect(&[layer]).unwrap_err();
        match &err {
            ImageError::NotBootcImage { reason } => {
                assert_eq!(*reason, NotBootcReason::ComposefsWithoutRepo)
            }
            other => panic!("want NotBootcImage, got {other:?}"),
        }
    }

    #[test]
    fn detect_composefs_tool_binaries_are_not_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("usr/bin/mount.composefs", b"ELF-binary"),
                ("usr/bin/mkcomposefs", b"ELF-binary"),
                ("usr/bin/composefs-info", b"ELF-binary"),
                ("usr/lib64/libcomposefs.so.1.4.0", b"ELF-binary"),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Ostree);
    }

    #[test]
    fn detect_composefs_artifact_at_image_root() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("rootfs.composefs", b"fake-erofs-image"),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Composefs);
    }

    #[test]
    fn detect_repoless_bootc_image() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[("usr/bin/bootc", b"ELF-binary")]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Repoless);
        assert_eq!(got.to_string(), "repoless");
    }

    #[test]
    fn detect_repoless_bootc_image_with_bootc_lib_dir() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[("usr/lib/bootc/install/README.md", b"doc")]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Repoless);
    }

    #[test]
    fn detect_repo_takes_precedence_over_bootc_marker() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare-split-xattrs\n",
                ),
                ("usr/bin/bootc", b"ELF-binary"),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Ostree);
    }

    #[test]
    fn detect_unknown_image_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[(
                "usr/lib/os-release",
                b"PRETTY_NAME=\"not an ostree image\"\n",
            )]),
            false,
        );
        let err = detect(&[layer]).unwrap_err();
        match &err {
            ImageError::NotBootcImage { reason } => {
                assert_eq!(*reason, NotBootcReason::NoRepoOrBootc)
            }
            other => panic!("want NotBootcImage, got {other:?}"),
        }
    }

    #[test]
    fn detect_io_error_names_the_layer() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.tar");
        let err = detect(std::slice::from_ref(&missing)).unwrap_err();
        match err {
            ImageError::Io(e) => {
                let msg = e.to_string();
                assert!(msg.contains("open layer"), "{msg}");
                assert!(
                    msg.contains(missing.display().to_string().as_str()),
                    "{msg}"
                );
            }
            other => panic!("want Io, got {other:?}"),
        }
    }

    #[test]
    fn detect_multiple_layers() {
        let dir = tempfile::tempdir().unwrap();
        let layer1 = write_layer_tar(
            dir.path(),
            "layer1.tar",
            &entries(&[("usr/lib/os-release", b"PRETTY_NAME=\"x\"\n")]),
            false,
        );
        let layer2 = write_layer_tar(
            dir.path(),
            "layer2.tar",
            &entries(&[(
                "sysroot/ostree/repo/config",
                b"[core]\nrepo_version=1\nmode=bare\n",
            )]),
            false,
        );
        let got = detect(&[layer1, layer2]).unwrap();
        assert_eq!(got, Backend::Ostree);
    }

    // Regression: one-level composefs artifacts under ostree/ or sysroot/
    // must be recognised. The rsplit_once('/') refactoring dropped the
    // trailing '/' that Go's slicing keeps (detect.go:60 dir includes the
    // slash for "ostree/rootfs.composefs"), so "ostree" failed the
    // "ostree/" prefix check.
    #[test]
    fn is_composefs_artifact_one_level_shapes() {
        assert!(
            is_composefs_artifact("ostree/rootfs.composefs"),
            "ostree/rootfs.composefs should be an artifact"
        );
        assert!(
            is_composefs_artifact("sysroot/x.cfs"),
            "sysroot/x.cfs should be an artifact"
        );
        assert!(
            is_composefs_artifact("ostree/x.cfs"),
            "ostree/x.cfs should be an artifact"
        );
        assert!(
            is_composefs_artifact("sysroot/rootfs.composefs"),
            "sysroot/rootfs.composefs should be an artifact"
        );
    }

    #[test]
    fn is_composefs_artifact_deeper_paths_are_artifacts() {
        assert!(is_composefs_artifact("ostree/deploy/x/rootfs.composefs"));
        assert!(is_composefs_artifact("sysroot/ostree/deploy/x/x.cfs"));
        assert!(is_composefs_artifact("ostree/a/b.cfs"));
        assert!(is_composefs_artifact("rootfs.composefs"));
        assert!(is_composefs_artifact(".ostree.cfs"));
    }

    #[test]
    fn is_composefs_artifact_rejects_non_artifact_prefixes() {
        assert!(!is_composefs_artifact("usr/bin/mount.composefs"));
        assert!(!is_composefs_artifact("ostree-bogus/x.cfs"));
        assert!(!is_composefs_artifact("sysroot-bogus/x.composefs"));
        assert!(!is_composefs_artifact("other/x.cfs"));
        assert!(!is_composefs_artifact("ostree/x.txt"));
    }

    #[test]
    fn detect_one_level_composefs_with_repo_is_composefs() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("ostree/rootfs.composefs", b"fake-erofs-image"),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Composefs);
    }

    #[test]
    fn detect_one_level_composefs_without_repo_is_composefs_without_repo() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[("sysroot/x.cfs", b"fake-erofs-image")]),
            false,
        );
        let err = detect(&[layer]).unwrap_err();
        match &err {
            ImageError::NotBootcImage { reason } => {
                assert_eq!(*reason, NotBootcReason::ComposefsWithoutRepo)
            }
            other => panic!("want ComposefsWithoutRepo, got {other:?}"),
        }
    }

    #[test]
    fn detect_composefs_native_marker_alone() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[("usr/lib/composefs/setup-root-conf.toml", b"")]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::ComposefsNative);
    }

    #[test]
    fn detect_composefs_native_marker_with_repo_config_prefers_ostree() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("usr/lib/composefs/setup-root-conf.toml", b""),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        // Repo config takes precedence over native marker (priority ordering).
        assert_eq!(got, Backend::Ostree);
    }

    #[test]
    fn detect_composefs_native_via_whiteout_three_layers() {
        let dir = tempfile::tempdir().unwrap();
        let layer_a = write_layer_tar(
            dir.path(),
            "layer-a.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                (
                    "usr/lib/ostree/prepare-root.conf",
                    b"[composefs]\nenabled=false\n",
                ),
                ("usr/bin/bootc", b"ELF"),
                ("usr/lib/os-release", b"PRETTY_NAME=test\n"),
                ("etc/os-release", b"PRETTY_NAME=test\n"),
            ]),
            false,
        );
        let layer_b = write_layer_tar(
            dir.path(),
            "layer-b.tar",
            &entries(&[
                (".wh.ostree", b""),
                ("sysroot/.wh.ostree", b""),
                ("usr/lib/ostree/.wh.prepare-root.conf", b""),
                ("usr/lib/composefs/setup-root-conf.toml", b"[composefs]\n"),
            ]),
            false,
        );
        let layer_c = write_layer_tar(
            dir.path(),
            "layer-c.tar",
            &entries(&[("usr/lib/dracut/rebuilt", b"1")]),
            false,
        );
        let got = detect(&[layer_a, layer_b, layer_c]).unwrap();
        assert_eq!(got, Backend::ComposefsNative);
    }

    #[test]
    fn detect_same_layer_whiteout_does_not_delete_same_layer_marker() {
        // OCI layer.md: whiteouts affect lower layers only. The opaque
        // entry at usr/lib/ostree must not hide the prepare-root.conf
        // that travels in the same layer, so the image stays Repoless
        // instead of flipping to ComposefsNative.
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                ("usr/bin/bootc", b"ELF"),
                ("usr/lib/ostree/prepare-root.conf", b"orig"),
                ("usr/lib/ostree/.wh..wh..opq", b""),
                ("usr/lib/composefs/setup-root-conf.toml", b""),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Repoless);
    }

    #[test]
    fn detect_same_layer_marker_survives_later_whiteout() {
        // Tar order must not matter: the marker rides in the same layer
        // as its whiteout, so the image is ComposefsNative either way.
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                ("usr/bin/bootc", b"ELF"),
                ("usr/lib/composefs/setup-root-conf.toml", b""),
                ("usr/lib/composefs/.wh.setup-root-conf.toml", b""),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::ComposefsNative);
    }

    #[test]
    fn detect_stray_ostree_cfs_outside_allowed_dirs_is_not_an_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer_tar(
            dir.path(),
            "layer.tar",
            &entries(&[
                ("sysroot/ostree/repo/config", b"[core]\nrepo_version=1\n"),
                ("usr/share/doc/pkg/.ostree.cfs", b"stray"),
            ]),
            false,
        );
        let got = detect(&[layer]).unwrap();
        assert_eq!(got, Backend::Ostree);
    }

    #[test]
    fn detect_hardlink_artifact_counts() {
        // The OCI layer spec permits hardlink entries; an artifact
        // stored as one must still classify as Composefs.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("layer.tar");
        let mut builder = tar::Builder::new(Vec::new());
        let data = b"fake-cfs";
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_link_name("elsewhere").unwrap();
        header.set_path("rootfs.composefs").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_path("sysroot/ostree/repo/config").unwrap();
        header.set_cksum();
        builder.append(&header, data.as_slice()).unwrap();
        let bytes = builder.into_inner().unwrap();
        std::fs::write(&path, bytes).unwrap();
        let got = detect(&[path]).unwrap();
        assert_eq!(got, Backend::Composefs);
    }

    #[test]
    fn detect_bootc_directory_is_not_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("layer.tar");
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_uid(0);
        header.set_gid(0);
        header.set_path("usr/bin/bootc").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();
        let bytes = builder.into_inner().unwrap();
        std::fs::write(&path, bytes).unwrap();
        let got = detect(&[path]).unwrap_err();
        assert!(matches!(
            got,
            ImageError::NotBootcImage {
                reason: NotBootcReason::NoRepoOrBootc
            }
        ));
    }

    #[test]
    fn detect_whiteout_readd_prepare_root_blocks_native() {
        let dir = tempfile::tempdir().unwrap();
        let layer_a = write_layer_tar(
            dir.path(),
            "layer-a.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("usr/lib/ostree/prepare-root.conf", b"orig"),
                ("usr/bin/bootc", b"ELF"),
            ]),
            false,
        );
        let layer_b = write_layer_tar(
            dir.path(),
            "layer-b.tar",
            &entries(&[
                (".wh.ostree", b""),
                ("sysroot/.wh.ostree", b""),
                ("usr/lib/ostree/.wh.prepare-root.conf", b""),
                ("usr/lib/composefs/setup-root-conf.toml", b""),
            ]),
            false,
        );
        let layer_c = write_layer_tar(
            dir.path(),
            "layer-c.tar",
            &entries(&[("usr/lib/ostree/prepare-root.conf", b"re-added")]),
            false,
        );
        let got = detect(&[layer_a, layer_b, layer_c]).unwrap();
        assert_eq!(got, Backend::Repoless);
    }

    #[test]
    fn detect_opaque_hides_prepare_root_and_config() {
        let dir = tempfile::tempdir().unwrap();
        let layer_a = write_layer_tar(
            dir.path(),
            "layer-a.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("usr/lib/ostree/prepare-root.conf", b"orig"),
                ("usr/bin/bootc", b"ELF"),
            ]),
            false,
        );
        let layer_b = write_layer_tar(
            dir.path(),
            "layer-b.tar",
            &entries(&[
                ("sysroot/ostree/.wh..wh..opq", b""),
                ("usr/lib/ostree/.wh..wh..opq", b""),
                ("usr/lib/composefs/setup-root-conf.toml", b""),
            ]),
            false,
        );
        let got = detect(&[layer_a, layer_b]).unwrap();
        assert_eq!(got, Backend::ComposefsNative);
    }

    #[test]
    fn detect_whiteout_of_ostree_symlink_keeps_sysroot_repo() {
        // The root-level ostree entry and sysroot/ostree are distinct
        // objects in overlayfs; whiteouting the symlink leaves the
        // repository, so the image stays Ostree.
        let dir = tempfile::tempdir().unwrap();
        let layer_a = write_layer_tar(
            dir.path(),
            "layer-a.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("usr/bin/bootc", b"ELF"),
            ]),
            false,
        );
        let layer_b = write_layer_tar(
            dir.path(),
            "layer-b.tar",
            &entries(&[(".wh.ostree", b"")]),
            false,
        );
        let got = detect(&[layer_a, layer_b]).unwrap();
        assert_eq!(got, Backend::Ostree);
    }

    #[test]
    fn detect_whiteout_alias_sysroot_ostree_clears_ostree() {
        let dir = tempfile::tempdir().unwrap();
        let layer_a = write_layer_tar(
            dir.path(),
            "layer-a.tar",
            &entries(&[
                (
                    "sysroot/ostree/repo/config",
                    b"[core]\nrepo_version=1\nmode=bare\n",
                ),
                ("ostree/rootfs.composefs", b"fake"),
            ]),
            false,
        );
        let layer_b = write_layer_tar(
            dir.path(),
            "layer-b.tar",
            &entries(&[("sysroot/.wh.ostree", b"")]),
            false,
        );
        let got = detect(&[layer_a, layer_b]).unwrap_err();
        match got {
            ImageError::NotBootcImage { reason } => {
                assert_eq!(reason, NotBootcReason::NoRepoOrBootc);
            }
            other => panic!("want NoRepoOrBootc, got {other:?}"),
        }
    }
}

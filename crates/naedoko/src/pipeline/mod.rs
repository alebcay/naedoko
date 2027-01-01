//! Pipeline entry and disk assembly.

#![deny(missing_docs)]

/// Boot configuration and composefs emission.
pub mod boot;
/// Disk assembly.
pub mod disk;
pub mod dumpfile;
/// Stage-to-format adaptation and composed disk.
pub mod emit;
/// Sysroot SELinux labeling.
pub mod label;
/// Materialize helpers ported from `offline_materialize.go`.
pub mod materialize;
/// Store assembly.
pub mod store;
/// Sysroot assembly.
pub mod sysroot;

use std::path::{Path, PathBuf};

/// Seed specification for the pipeline.
#[derive(Debug, Clone)]
pub struct SeedSpec {
    /// Machine to seed.
    pub machine: naedoko_seed::Machine,
}

/// Metadata about the offline image.
#[derive(Debug, Clone)]
pub struct OfflineImageMeta {
    /// Deployment commit hash (ostree modes; empty for composefs-native).
    pub commit: String,
    /// Composefs-native deployment digest (128 hex; empty for ostree modes).
    pub composefs_digest: String,
    /// Whether the native image declares a transient `/etc` in its
    /// setup-root-conf.toml; false for the ostree backends, which the
    /// seed reads from prepare-root.conf instead.
    pub etc_transient: bool,
    /// Kernel version.
    pub kernel: String,
    /// Root filesystem UUID.
    pub rootfs_uuid: String,
    /// Boot filesystem UUID (only used by the composefs-native backend).
    pub bootfs_uuid: String,
    /// Manifest SHA256.
    pub manifest_sha256: String,
    /// Manifest digest (sha256:hex).
    pub manifest_digest: String,
    /// Canonical registry reference.
    pub canonical_ref: String,
    /// CPU architecture from image config.
    pub architecture: String,
    /// Image labels.
    pub labels: std::collections::BTreeMap<String, String>,
    /// The image's sealed UKI. Present only for the composefs-native
    /// backend, and only when detection found a UKI under
    /// `/boot/EFI/Linux` and the composefs digest gate verified it.
    pub uki: Option<UkiInfo>,
}

impl OfflineImageMeta {
    /// The composefs-native boot flavor.
    ///
    /// [`BootFlavor::Uki`] when the image carries a verified sealed UKI,
    /// [`BootFlavor::Bls`] otherwise. Non-native backends never carry a
    /// UKI, so they are always `Bls`.
    pub fn boot_flavor(&self) -> BootFlavor {
        if self.uki.is_some() {
            BootFlavor::Uki
        } else {
            BootFlavor::Bls
        }
    }
}

/// How the composefs-native backend boots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BootFlavor {
    /// BLS loader entries on a boot partition; the default when the
    /// image ships no UKI.
    #[default]
    Bls,
    /// A sealed UKI on the ESP; the UKI's embedded composefs digest is
    /// verified against the staged image.
    Uki,
}

/// The image's sealed UKI, recorded by detection and verified by the
/// composefs digest gate.
#[derive(Debug, Clone)]
pub struct UkiInfo {
    /// Image-relative path where detection found the UKI, for example
    /// `boot/EFI/Linux/foo.efi`.
    pub path: String,
    /// Raw PE bytes, carried for the ESP copy in the UKI flavor.
    pub bytes: Vec<u8>,
    /// Boot label from the `.osrel` section (composefs-boot
    /// `get_boot_label`: `PRETTY_NAME`, then `NAME`, then `ID`, plus the
    /// version).
    pub boot_label: String,
    /// Version from the `.osrel` section (`VERSION_ID`, then `VERSION`),
    /// `None` when the section carries neither.
    pub version: Option<String>,
    /// The composefs digest sealed in the `.cmdline` section
    /// (`composefs.digest=v1-sha512-12:<hex>`), lowercase 128-hex. The
    /// digest gate requires it to match the staged image; the computed
    /// digest stays the deployment id.
    pub composefs_digest: String,
}

/// Errors from the pipeline.
#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    /// Disk size too small.
    #[error("disk size must be at least 2 GiB")]
    DiskTooSmall,

    /// Disk size too large.
    #[error("disk size {size} GiB out of range (2..4096)")]
    DiskTooLarge {
        /// Requested size.
        size: i64,
    },

    /// PRETTY_NAME contains control characters.
    #[error("PRETTY_NAME contains control characters: {pretty:?}")]
    InvalidPrettyName {
        /// The rejected value.
        pretty: String,
    },

    /// Kernel version contains invalid characters.
    #[error("invalid kernel version {kver:?}: must match [A-Za-z0-9._+-]+")]
    InvalidKver {
        /// The rejected value.
        kver: String,
    },

    /// Composefs tree depth exceeded.
    #[error("composefs tree depth {depth} exceeds maximum {max}")]
    ComposeFsDepthExceeded {
        /// Reached depth.
        depth: usize,
        /// Maximum allowed.
        max: usize,
    },

    /// Canonical ref contains control characters.
    #[error("canonical ref contains control characters: {reference:?}")]
    InvalidCanonicalRef {
        /// The rejected value.
        reference: String,
    },

    /// A bootc kargs.d value carries a control character that would
    /// splice BLS directives into the options line.
    #[error("karg contains a control character: {karg:?}")]
    InvalidKarg {
        /// The offending value.
        karg: String,
    },

    /// Unknown filesystem.
    #[error("unknown filesystem {filesystem:?} (want ext4, xfs or btrfs)")]
    UnknownFilesystem {
        /// Filesystem name.
        filesystem: String,
    },

    /// Btrfs not implemented.
    #[error(
        "btrfs is not implemented in this build (see docs/plan-portable-offline.md, Phase 6c); use --filesystem=ext4 or --filesystem=xfs"
    )]
    BtrfsNotImplemented,

    /// Image resolution error.
    #[error(transparent)]
    Image(#[from] naedoko_oci_image::ImageError),

    /// Work directory creation error.
    #[error(
        "create work directory next to {path}: {source} (pick an output path in a writable directory)"
    )]
    WorkDir {
        /// Output path.
        path: String,
        /// Source error.
        source: std::io::Error,
    },

    /// UUID generation error.
    #[error("generate UUID: {0}")]
    Uuid(String),

    /// Generic pipeline error.
    #[error("{0}")]
    Other(String),

    /// Assemble error.
    #[error("assemble disk: {0}")]
    Assemble(String),

    /// Convert error.
    #[error("convert to qcow2: {0}")]
    Convert(String),

    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// OSTree error.
    #[error(transparent)]
    Ostree(#[from] naedoko_ostree::OstreeError),

    /// Stage error.
    #[error(transparent)]
    Stage(#[from] naedoko_stage::StageError),

    /// SELinux error.
    #[error(transparent)]
    Selinux(#[from] naedoko_selinux::SelinuxError),

    /// Backend detection error.
    #[error("detect backend: {0}")]
    Backend(String),
}

/// Work directory guard that removes the directory on drop unless kept.
struct WorkDirGuard {
    path: PathBuf,
    keep: bool,
}

impl WorkDirGuard {
    /// Creates a guard for the given path.
    fn new(path: PathBuf, keep: bool) -> Self {
        Self { path, keep }
    }
}

impl Drop for WorkDirGuard {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let path_str = self.path.to_string_lossy().to_string();
        let _ = std::fs::remove_dir_all(&self.path);
        crate::cleanup::unregister(&path_str);
    }
}

/// Returns the root partition sectors for a given disk size in GiB.
fn root_partition_sectors(disk_gib: i64) -> u64 {
    crate::pipeline::disk::root_partition_bytes(disk_gib) / 512
}

/// Mirrors `escapeForRef` in Go.
pub(crate) fn escape_for_ref(s: &str) -> Result<String, PipelineError> {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut out = String::new();
    let mut prev_alnum = false;
    for (i, (_, c)) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            out.push(*c);
            prev_alnum = true;
            continue;
        }
        if (*c == '/' && prev_alnum && i + 1 < chars.len()) || *c == '-' {
            out.push(*c);
        } else if *c == '_' {
            out.push_str("__");
        } else if *c == '\0' {
            return Err(PipelineError::Other(
                "invalid NUL in string for ostree ref".to_string(),
            ));
        } else {
            out.push_str(&format!("_{:02X}_", *c as u32));
        }
        prev_alnum = false;
    }
    Ok(out)
}

/// Validates the filesystem kind for the CLI dispatch.
///
/// Shared check prevents drift between CLI dispatch and emit layer.
pub(crate) fn validate_fs_kind(filesystem: &str) -> Result<(), PipelineError> {
    match filesystem {
        "ext4" | "xfs" => Ok(()),
        "btrfs" => Err(PipelineError::BtrfsNotImplemented),
        other => Err(PipelineError::UnknownFilesystem {
            filesystem: other.to_string(),
        }),
    }
}

/// Validates a kernel version string against `[A-Za-z0-9._+-]+`.
///
/// Divergence: Go interpolates `kver` unescaped into BLS and boot paths
/// (`offline_build.go` and `boot.go`); a newline or `/` injects directives
/// or rewrites paths. Real kernel versions (`6.12.9-200.fc41.x86_64`,
/// `5.14.0-427.el9.x86_64`, local `+` versions) fit this charset, so the
/// validation rejects everything outside it with a named error.
pub(crate) fn validate_kver(kver: &str) -> Result<(), PipelineError> {
    if kver.is_empty() {
        return Err(PipelineError::InvalidKver {
            kver: kver.to_string(),
        });
    }
    if !kver
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '+' || c == '-')
    {
        return Err(PipelineError::InvalidKver {
            kver: kver.to_string(),
        });
    }
    Ok(())
}

/// Inputs needed alongside the extraction to build the offline tree.
#[derive(Debug, Clone)]
pub struct MetaInputs {
    /// Root filesystem UUID.
    pub rootfs_uuid: String,
    /// Boot filesystem UUID (only used by the composefs-native backend).
    pub bootfs_uuid: String,
}

/// The pipeline entry: image ref → qcow2 at the output path.
///
/// Verbose log lines go to the writer; warnings always print. The offline
/// (in-memory) tree build is the only mode.
///
/// Divergence from Go: Go's `os.MkdirTemp` appends a random numeric suffix; the Rust
/// entry appends a uuid string. The `.bootc-offline-*` prefix and next-to-output
/// placement are the consumed contract.
pub fn run_offline_bootable_fs(
    image_ref: &str,
    output_path: &Path,
    disk_gib: i64,
    filesystem: &str,
    seed_spec: Option<&SeedSpec>,
    verbose: bool,
    w: &mut dyn std::io::Write,
) -> Result<(), PipelineError> {
    if disk_gib < 2 {
        return Err(PipelineError::DiskTooSmall);
    }
    if disk_gib > 4096 {
        return Err(PipelineError::DiskTooLarge { size: disk_gib });
    }
    validate_fs_kind(filesystem)?;

    // 1. Resolve the image.
    if verbose {
        let _ = writeln!(w, "resolving image {image_ref}");
    }
    let hook = crate::cleanup::Hook;
    let extraction = naedoko_oci_image::resolve_image_with_hook(
        image_ref,
        Some(&hook as &dyn naedoko_oci_image::ChildHook),
    )?;

    // 2. Create the work directory next to the output.
    let out_dir = output_path.parent().unwrap_or_else(|| Path::new("."));
    let work_path = {
        let mut attempts = 0;
        loop {
            let suffix = uuid::Uuid::new_v4().to_string();
            let candidate = out_dir.join(format!(".bootc-offline-{suffix}"));
            match std::fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    attempts += 1;
                    if attempts > 100 {
                        return Err(PipelineError::WorkDir {
                            path: output_path.display().to_string(),
                            source: e,
                        });
                    }
                    continue;
                }
                Err(e) => {
                    return Err(PipelineError::WorkDir {
                        path: output_path.display().to_string(),
                        source: e,
                    });
                }
            }
        }
    };
    let keep_work = std::env::var("BCB_KEEP_WORK")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let work_path_str = work_path.to_string_lossy().to_string();
    if keep_work {
        let _ = writeln!(w, "keeping work dir {}", work_path.display());
    } else {
        crate::cleanup::register(&work_path_str);
    }
    let _guard = WorkDirGuard::new(work_path.clone(), keep_work);
    run_inner(RunInnerArgs {
        _image_ref: image_ref,
        output_path,
        disk_gib,
        filesystem,
        seed_spec,
        verbose,
        w,
        extraction: &extraction,
        work_path: &work_path,
    })
}

/// Arguments for the inner pipeline after work dir setup.
struct RunInnerArgs<'a> {
    /// Image reference, currently unused inside the inner pipeline.
    _image_ref: &'a str,
    /// Output qcow2 path.
    output_path: &'a Path,
    /// Disk size in GiB.
    disk_gib: i64,
    /// Filesystem name.
    filesystem: &'a str,
    /// Seed specification, when present.
    seed_spec: Option<&'a SeedSpec>,
    /// Verbose flag.
    verbose: bool,
    /// Writer for log lines.
    w: &'a mut dyn std::io::Write,
    /// Resolved image extraction.
    extraction: &'a naedoko_oci_image::Extraction,
    /// Work directory path.
    work_path: &'a Path,
}

/// Inner pipeline after work dir setup.
fn run_inner(args: RunInnerArgs<'_>) -> Result<(), PipelineError> {
    let RunInnerArgs {
        _image_ref: _,
        output_path,
        disk_gib,
        filesystem,
        seed_spec,
        verbose,
        w,
        extraction,
        work_path,
    } = args;
    // Generate the root and boot filesystem UUIDs up front.
    let rootfs_uuid = uuid::Uuid::new_v4().to_string();
    let bootfs_uuid = uuid::Uuid::new_v4().to_string();
    if verbose {
        let _ = writeln!(w, "root filesystem UUID {rootfs_uuid}");
    }

    // 3. Build the sysroot tree entirely in memory.
    let meta_inputs = MetaInputs {
        rootfs_uuid: rootfs_uuid.clone(),
        bootfs_uuid: bootfs_uuid.clone(),
    };
    let (mut tree, meta) =
        store::build_offline_tree_from_layers(extraction, &meta_inputs, verbose, w)?;
    if verbose {
        if !meta.composefs_digest.is_empty() {
            let _ = writeln!(
                w,
                "staged composefs-native deployment {} (kernel {})",
                meta.composefs_digest, meta.kernel
            );
        } else {
            let _ = writeln!(
                w,
                "staged deployment for commit {} (kernel {})",
                meta.commit, meta.kernel
            );
        }
    }
    if verbose && !meta.composefs_digest.is_empty() {
        let _ = writeln!(w, "boot filesystem UUID {bootfs_uuid}");
    }

    // 3a. Seed the machine identity.
    if let Some(seed) = seed_spec {
        let deploy_prefix = if !meta.composefs_digest.is_empty() {
            format!("/state/deploy/{}", meta.composefs_digest)
        } else {
            format!("/ostree/deploy/default/deploy/{}.0", meta.commit)
        };
        // Warnings print unconditionally; verbose controls the seeded summary.
        let machine_id = naedoko_seed::seed(
            &mut tree,
            &seed.machine,
            &deploy_prefix,
            meta.etc_transient,
            &mut |msg: String| {
                let _ = writeln!(w, "warning: {msg}");
            },
        )
        .map_err(|e| PipelineError::Other(e.to_string()))?;
        // UKI disks have no BLS entry in /boot; the UKI cmdline is baked
        // and machine-id is seeded only via /var, so skip BLS injection.
        if meta.boot_flavor() == BootFlavor::Bls {
            let bls_path = if !meta.composefs_digest.is_empty() {
                "/boot/loader/entries/composefs-0.conf"
            } else {
                "/boot/loader.0/entries/ostree-0.conf"
            };
            // Native writes the BLS entry in both loader paths so the seed
            // step can inject before the split; every injection must
            // succeed, or the booted machine id silently diverges from the
            // seeded one.
            naedoko_seed::inject_machine_id_karg(&mut tree, &machine_id, bls_path)
                .map_err(|e| PipelineError::Other(e.to_string()))?;
            if !meta.composefs_digest.is_empty() {
                let compat = "/boot/loader.0/entries/composefs-0.conf";
                if tree.has(compat) {
                    naedoko_seed::inject_machine_id_karg(&mut tree, &machine_id, compat)
                        .map_err(|e| PipelineError::Other(e.to_string()))?;
                }
            }
        }
        if verbose {
            let _ = writeln!(
                w,
                "seeded machine {} ({} files)",
                seed.machine.name,
                seed.machine.files.len()
            );
        }
    }

    // Split the boot subtree after the seed so seed-injected BLS kargs land
    // in the boot tree. UKI mode has no boot partition.
    let boot_tree = if !meta.composefs_digest.is_empty() && meta.boot_flavor() == BootFlavor::Bls {
        Some(store::split_boot_tree(&mut tree)?)
    } else {
        None
    };

    // 4. Build the ESP from the image's EFI payloads.
    let deploy_prefix = if !meta.composefs_digest.is_empty() {
        format!("/state/deploy/{}", meta.composefs_digest)
    } else {
        format!("/ostree/deploy/default/deploy/{}.0", meta.commit)
    };
    let esp_path = work_path.join("esp.img");
    if verbose {
        let _ = writeln!(w, "building EFI system partition");
    }
    let is_uki = meta.boot_flavor() == BootFlavor::Uki;
    if is_uki {
        let Some(uki) = meta.uki.as_ref() else {
            return Err(PipelineError::Other(
                "UKI flavor must carry UKI info".to_string(),
            ));
        };
        crate::pipeline::emit::write_esp_image_uki(&esp_path, &tree, &deploy_prefix, uki)
            .map_err(|e| PipelineError::Other(format!("build ESP: {e}")))?;
    } else {
        let esp_uuid = if !meta.composefs_digest.is_empty() {
            &bootfs_uuid
        } else {
            &rootfs_uuid
        };
        crate::pipeline::emit::write_esp_image(&esp_path, &tree, &deploy_prefix, esp_uuid)
            .map_err(|e| PipelineError::Other(format!("build ESP: {e}")))?;
    }

    // 4a. Write the boot filesystem (native only).
    let boot_image_path: Option<PathBuf> = if let Some(ref bt) = boot_tree {
        let path = work_path.join("boot.img");
        if verbose {
            let _ = writeln!(w, "writing ext4 boot filesystem");
        }
        let boot_size = naedoko_gpt::BOOT_SIZE_SECTORS * 512;
        crate::pipeline::emit::write_boot_image(&path, bt, boot_size, &bootfs_uuid)
            .map_err(|e| PipelineError::Other(format!("write boot filesystem: {e}")))?;
        Some(path)
    } else {
        None
    };

    // 5. Write the bare root filesystem at the exact partition size.
    let root_size = if is_uki {
        crate::pipeline::disk::root_partition_bytes_uki(disk_gib)
    } else if !meta.composefs_digest.is_empty() {
        crate::pipeline::disk::root_partition_bytes_with_boot(disk_gib)
    } else {
        root_partition_sectors(disk_gib) * 512
    };
    let root_image = work_path.join("root.img");
    if verbose {
        let _ = writeln!(
            w,
            "writing {filesystem} root filesystem (this may take a moment)"
        );
    }
    crate::pipeline::emit::write_root_image(
        &root_image,
        &tree,
        filesystem,
        root_size,
        &rootfs_uuid,
    )
    .map_err(|e| PipelineError::Other(format!("write root filesystem: {e}")))?;

    // 6. Assemble the GPT disk and convert to qcow2.
    let raw_path = work_path.join("disk.raw");
    if verbose {
        let _ = writeln!(w, "assembling GPT disk");
    }
    let root_type = naedoko_gpt::root_partition_type(&meta.architecture, &meta.kernel);
    crate::pipeline::disk::assemble_disk_with_uki(
        &raw_path,
        &esp_path,
        boot_image_path.as_deref(),
        &root_image,
        disk_gib,
        root_type,
        is_uki,
        verbose,
        w,
    )
    .map_err(|e| PipelineError::Other(format!("assemble disk: {e}")))?;

    if verbose {
        let _ = writeln!(w, "converting to qcow2");
    }
    crate::pipeline::disk::convert_to_qcow2(
        &raw_path,
        output_path,
        disk_gib as u64 * 1024 * 1024 * 1024,
        verbose,
        w,
    )
    .map_err(|e| PipelineError::Other(format!("convert to qcow2: {e}")))?;

    // Final unconditional line.
    let _ = writeln!(
        w,
        "created {} ({} GiB; bootable; offline; filesystem {})",
        output_path.display(),
        disk_gib,
        filesystem
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn escape_for_ref_ascii_parity() {
        // Alphanumeric and '-' pass through.
        assert_eq!(escape_for_ref("abc-123").unwrap(), "abc-123");
        // Slash survives when previous is alnum and not at end.
        assert_eq!(escape_for_ref("a/b").unwrap(), "a/b");
        // Underscore doubles.
        assert_eq!(escape_for_ref("a_b").unwrap(), "a__b");
        // Dot is escaped as rune hex.
        assert_eq!(escape_for_ref("a.b").unwrap(), "a_2E_b");
    }

    #[test]
    fn escape_for_ref_non_ascii_rune_parity() {
        // é (U+00E9) must escape as rune _E9_, not bytes _C3__A9_.
        assert_eq!(escape_for_ref("café").unwrap(), "caf_E9_");
        assert_eq!(escape_for_ref("aéb").unwrap(), "a_E9_b");
    }

    #[test]
    fn disk_gib_bounds() {
        use std::sync::Mutex;
        static TEST_MUTEX: Mutex<()> = Mutex::new(());
        let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out.qcow2");
        // 0, 1, 4097 fail; 2 and 4096 pass the size check (they will fail later on image resolve, but not with DiskTooSmall/Large)
        for size in [0, 1] {
            let err = run_offline_bootable_fs(
                "oci:///nonexistent/naedoko-disk-gib-test",
                &out,
                size,
                "ext4",
                None,
                false,
                &mut Vec::new(),
            )
            .unwrap_err();
            match err {
                PipelineError::DiskTooSmall => {}
                other => panic!("size {size} want DiskTooSmall, got {other:?}"),
            }
        }
        let err = run_offline_bootable_fs(
            "oci:///nonexistent/naedoko-disk-gib-test",
            &out,
            4097,
            "ext4",
            None,
            false,
            &mut Vec::new(),
        )
        .unwrap_err();
        match err {
            PipelineError::DiskTooLarge { size } => assert_eq!(size, 4097),
            other => panic!("size 4097 want DiskTooLarge, got {other:?}"),
        }
        // 2 and 4096 pass bounds (they fail later, but not on size)
        for size in [2, 4096] {
            let err = run_offline_bootable_fs(
                "oci:///nonexistent/naedoko-disk-gib-test",
                &out,
                size,
                "ext4",
                None,
                false,
                &mut Vec::new(),
            )
            .unwrap_err();
            // Should not be DiskTooSmall/Large; could be Image error due to dummy ref
            assert!(
                !matches!(
                    err,
                    PipelineError::DiskTooSmall | PipelineError::DiskTooLarge { .. }
                ),
                "size {size} should pass bounds, got {err:?}"
            );
        }
    }
}

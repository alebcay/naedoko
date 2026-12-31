//! Stage-to-format adaptation and composed disk.
//!
//! Ports `offline_build.go:1384-1414` (`treeToFileEntries`) and
//! `offline_disk.go` plus `esp.BuildESP`: the tree is adapted to the
//! per-filesystem writer specs (directories, files, symlinks, xattrs
//! and the hardlink groups that map to the `xfs` `hardlink_to` indices
//! and the `ext4` hardlink API), the root image is written at the exact
//! partition size, the ESP is built from the extracted payloads with the
//! hidden-sectors offset, and the GPT and qcow2 steps are delegated to
//! [`crate::pipeline::disk`].
//!
//! The `ext4` and `xfs` paths produce the pinned disk bytes their own
//! crates already pin; this module pins the adaptation.

#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use naedoko_block::{BlockDevice, SparseFile};
use naedoko_stage::{NodeKind, Tree};

/// Errors from emit operations.
#[derive(Debug, thiserror::Error)]
pub enum EmitError {
    /// The tree is missing the root directory.
    #[error("tree has no root directory")]
    NoRoot,

    /// The output path has no parent.
    #[error("output path has no parent: {path}")]
    NoParent {
        /// The path that has no parent.
        path: String,
    },

    /// UUID parse error.
    #[error("parse UUID {input:?}: {source}")]
    Uuid {
        /// The input that failed to parse.
        input: String,
        /// The underlying error.
        source: uuid::Error,
    },

    /// Size error.
    #[error("size must be positive: {size}")]
    BadSize {
        /// The size that failed.
        size: i64,
    },

    /// Ext4 writer error.
    #[error(transparent)]
    Ext4(#[from] naedoko_ext4::Ext4Error),

    /// XFS writer error.
    #[error(transparent)]
    Xfs(#[from] naedoko_xfs::XfsError),

    /// FAT writer error.
    #[error(transparent)]
    Fat(#[from] naedoko_fat::FatError),

    /// Disk error.
    #[error(transparent)]
    Disk(#[from] crate::pipeline::disk::DiskError),

    /// GPT error.
    #[error(transparent)]
    Gpt(#[from] naedoko_gpt::GptError),

    /// QCOW2 error.
    #[error(transparent)]
    Qcow2(#[from] naedoko_qcow2::Qcow2Error),

    /// I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),

    /// Unknown filesystem.
    #[error("unknown filesystem {filesystem:?} (want ext4 or xfs)")]
    UnknownFilesystem {
        /// Filesystem name.
        filesystem: String,
    },

    /// ESP error.
    #[error("{0}")]
    Esp(String),
}

// ---------------------------------------------------------------------------
// Helpers: xattr conversion
// ---------------------------------------------------------------------------

fn xattrs_to_ext4_list(xattrs: &BTreeMap<String, Vec<u8>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::with_capacity(xattrs.len());
    for (k, v) in xattrs {
        out.push((k.as_bytes().to_vec(), v.clone()));
    }
    out
}

// ---------------------------------------------------------------------------
// XFS adaptation: Tree -> XfsSpec
// ---------------------------------------------------------------------------

/// Builds an [`naedoko_xfs::spec::XfsSpec`] from the finished `tree`.
///
/// Mirrors `treeToFileEntries` plus the `hardlinkGroups` mapping: each
/// hardlink group lists the members that share one inode, the first path
/// is the representative and every later member aliases it via
/// `hardlink_to`. The adaptation is bytewise-sorted, directories before
/// files, identical to the Go order.
///
/// Public so integration tests can pin the adaptation without writing a
/// full image.
pub fn tree_to_xfs_spec(
    tree: &Tree,
    size: u64,
    uuid: uuid::Uuid,
) -> Result<naedoko_xfs::spec::XfsSpec, EmitError> {
    let groups = tree.hardlink_groups();
    validate_hardlink_groups_xfs(tree, &groups)?;
    // Map path -> representative index for hardlink_to.
    // Build entries in sorted order first, then resolve hardlink_to.
    let paths = tree.paths();
    // Paths are already bytewise sorted from Tree::paths().
    let mut entries: Vec<naedoko_xfs::spec::EntrySpec> = Vec::with_capacity(paths.len());
    // Path -> index in entries vec, for hardlink_to resolution.
    let mut path_index: BTreeMap<String, usize> = BTreeMap::new();

    for p in &paths {
        let node = tree.node(p).ok_or(EmitError::NoRoot)?;
        let spec = match node.kind {
            NodeKind::Directory => naedoko_xfs::spec::EntrySpec::Dir(naedoko_xfs::spec::DirSpec {
                path: p.clone(),
                mode: node.mode,
                uid: node.uid as i32,
                gid: node.gid as i32,
                xattrs: node.xattrs.clone(),
            }),
            NodeKind::File => naedoko_xfs::spec::EntrySpec::File(naedoko_xfs::spec::FileSpec {
                path: p.clone(),
                mode: node.mode,
                uid: node.uid as i32,
                gid: node.gid as i32,
                xattrs: node.xattrs.clone(),
                content: naedoko_xfs::spec::FileContent::Bytes(std::sync::Arc::clone(
                    &node.content,
                )),
                hardlink_to: None,
            }),
            NodeKind::Symlink => {
                naedoko_xfs::spec::EntrySpec::Symlink(naedoko_xfs::spec::SymlinkSpec {
                    path: p.clone(),
                    mode: node.mode,
                    uid: node.uid as i32,
                    gid: node.gid as i32,
                    xattrs: node.xattrs.clone(),
                    target: node.target.clone(),
                    hardlink_to: None,
                })
            }
        };
        let idx = entries.len();
        path_index.insert(p.clone(), idx);
        entries.push(spec);
    }

    // Apply hardlink_to: for each group, the first member is the
    // representative (hardlink_to=None), later members point to it.
    for group in &groups {
        if group.len() < 2 {
            continue;
        }
        let rep_path = &group[0];
        let rep_idx = *path_index.get(rep_path).ok_or_else(|| {
            EmitError::Esp(format!(
                "hardlink group representative {rep_path:?} not in file map"
            ))
        })?;
        for member in &group[1..] {
            let member_idx = *path_index.get(member).ok_or_else(|| {
                EmitError::Esp(format!("hardlink group member {member:?} not in file map"))
            })?;
            match &mut entries[member_idx] {
                naedoko_xfs::spec::EntrySpec::File(f) => {
                    f.hardlink_to = Some(rep_idx);
                }
                naedoko_xfs::spec::EntrySpec::Symlink(s) => {
                    s.hardlink_to = Some(rep_idx);
                }
                naedoko_xfs::spec::EntrySpec::Dir(_) => {
                    // hardlink_groups never includes directories, but
                    // be defensive.
                }
            }
        }
    }

    Ok(naedoko_xfs::spec::XfsSpec::new(size, uuid, entries))
}

// ---------------------------------------------------------------------------
// Hardlink group validation (matches Go's ext4_bare.go:72-84 and xfs.go:171-185)
// ---------------------------------------------------------------------------

fn validate_hardlink_groups_common(tree: &Tree, groups: &[Vec<String>]) -> Result<(), EmitError> {
    for group in groups {
        if group.len() < 2 {
            continue;
        }
        for path in group {
            if let Some(node) = tree.node(path)
                && node.kind == NodeKind::Directory
            {
                return Err(EmitError::Esp(format!(
                    "hardlink group contains a directory ({path:?})"
                )));
            }
        }
        let rep_path = &group[0];
        let Some(rep_node) = tree.node(rep_path) else {
            continue;
        };
        let rep_is_symlink = rep_node.kind == NodeKind::Symlink;
        for member in &group[1..] {
            let Some(node) = tree.node(member) else {
                continue;
            };
            let is_symlink = node.kind == NodeKind::Symlink;
            if is_symlink != rep_is_symlink {
                return Err(EmitError::Esp(format!(
                    "hardlink group mixes regular files and symlinks ({rep_path:?} and {member:?})"
                )));
            }
        }
    }
    Ok(())
}

/// Validates hardlink groups for the XFS path.
fn validate_hardlink_groups_xfs(tree: &Tree, groups: &[Vec<String>]) -> Result<(), EmitError> {
    validate_hardlink_groups_common(tree, groups)
}

/// Validates hardlink groups for the ext4 path.
fn validate_hardlink_groups_ext4(tree: &Tree, groups: &[Vec<String>]) -> Result<(), EmitError> {
    for group in groups {
        if group.len() < 2 {
            continue;
        }
        let rep_path = &group[0];
        if let Some(node) = tree.node(rep_path)
            && node.kind == NodeKind::Directory
        {
            return Err(EmitError::Esp(format!(
                "hardlink group representative {rep_path:?} is a directory"
            )));
        }
        let Some(rep_node) = tree.node(rep_path) else {
            continue;
        };
        let rep_is_symlink = rep_node.kind == NodeKind::Symlink;
        for member in &group[1..] {
            if let Some(node) = tree.node(member)
                && node.kind == NodeKind::Directory
            {
                return Err(EmitError::Esp(format!(
                    "hardlink group member {member:?} is a directory"
                )));
            }
            if let Some(node) = tree.node(member) {
                let is_symlink = node.kind == NodeKind::Symlink;
                if is_symlink != rep_is_symlink {
                    return Err(EmitError::Esp(format!(
                        "hardlink group mixes regular files and symlinks ({rep_path:?} and {member:?})"
                    )));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ext4 / XFS image writers (BlockDevice)
// ---------------------------------------------------------------------------

fn ext4_format_params(
    size: u64,
    uuid: uuid::Uuid,
    volume_name: &str,
) -> Result<naedoko_ext4::write::FormatParams, EmitError> {
    let block_size: u32 = 4096;
    let blocks = size / u64::from(block_size);
    if blocks == 0 {
        return Err(EmitError::BadSize { size: size as i64 });
    }
    Ok(naedoko_ext4::write::FormatParams {
        uuid: *uuid.as_bytes(),
        blocks,
        block_size,
        inode_size: 512,
        inodes: None,
        volume_name: volume_name.to_string(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    })
}

/// Writes a bare ext4 filesystem image onto `dev` from the `tree`.
///
/// The device must already be sized to `size` bytes (the exact
/// partition size). Hardlink groups share one inode via
/// [`naedoko_ext4::write::Writer::link`].
pub fn write_ext4_image(
    dev: &mut dyn BlockDevice,
    tree: &Tree,
    size: u64,
    uuid: uuid::Uuid,
) -> Result<(), EmitError> {
    let params = ext4_format_params(size, uuid, "root")?;

    // Root from the tree, or default.
    let root_node = tree.node("/").ok_or(EmitError::NoRoot)?;
    let root_spec = naedoko_ext4::write::DirSpec {
        mode: root_node.mode,
        uid: root_node.uid,
        gid: root_node.gid,
        xattrs: xattrs_to_ext4_list(&root_node.xattrs),
    };

    let mut writer = naedoko_ext4::write::Writer::format(dev, &params, root_spec)?;

    // Sorted paths: directories first (parents before children), then
    // files and symlinks, mirroring Go's two-pass order.
    let paths = tree.paths();
    let groups = tree.hardlink_groups();
    validate_hardlink_groups_ext4(tree, &groups)?;
    // Map member -> representative for hardlink handling.
    let mut hardlink_rep: BTreeMap<String, String> = BTreeMap::new();
    for group in &groups {
        if group.len() < 2 {
            continue;
        }
        let rep = group[0].clone();
        for member in &group[1..] {
            hardlink_rep.insert(member.clone(), rep.clone());
        }
    }

    // Track inodes for hardlink representatives.
    let mut path_to_inode: BTreeMap<String, naedoko_ext4::Inode> = BTreeMap::new();
    path_to_inode.insert("/".to_string(), naedoko_ext4::Inode(2));

    // First pass: directories.
    for p in &paths {
        if p == "/" {
            continue;
        }
        let node = tree.node(p).ok_or(EmitError::NoRoot)?;
        if node.kind != NodeKind::Directory {
            continue;
        }
        let spec = naedoko_ext4::write::DirSpec {
            mode: node.mode,
            uid: node.uid,
            gid: node.gid,
            xattrs: xattrs_to_ext4_list(&node.xattrs),
        };
        let ino = writer.mkdir(p, spec)?;
        path_to_inode.insert(p.clone(), ino);
    }

    // Second pass: files and symlinks, skipping hardlink members.
    for p in &paths {
        if p == "/" {
            continue;
        }
        let node = tree.node(p).ok_or(EmitError::NoRoot)?;
        if node.kind == NodeKind::Directory {
            continue;
        }
        if hardlink_rep.contains_key(p) {
            continue;
        }
        match node.kind {
            NodeKind::File => {
                let content = naedoko_ext4::write::FileContent {
                    size: node.content.len() as u64,
                    // Shared with the tree: no per-file copy.
                    runs: vec![(0, std::sync::Arc::clone(&node.content))],
                };
                let spec = naedoko_ext4::write::FileSpec {
                    mode: node.mode,
                    uid: node.uid,
                    gid: node.gid,
                    xattrs: xattrs_to_ext4_list(&node.xattrs),
                    content,
                };
                let ino = writer.write_file(p, spec)?;
                path_to_inode.insert(p.clone(), ino);
            }
            NodeKind::Symlink => {
                let spec = naedoko_ext4::write::SymlinkSpec {
                    mode: node.mode,
                    uid: node.uid,
                    gid: node.gid,
                    xattrs: xattrs_to_ext4_list(&node.xattrs),
                    target: node.target.clone(),
                };
                let ino = writer.symlink(p, spec)?;
                path_to_inode.insert(p.clone(), ino);
            }
            NodeKind::Directory => unreachable!(),
        }
    }

    // Third pass: hardlink members.
    for (member, rep) in &hardlink_rep {
        let existing = *path_to_inode.get(rep).ok_or_else(|| {
            EmitError::Esp(format!("hardlink representative {rep:?} not yet created"))
        })?;
        let ino = writer.link(existing, member)?;
        path_to_inode.insert(member.clone(), ino);
    }

    writer.finish()?;
    Ok(())
}

/// Writes a bare XFS filesystem image onto `dev` from the `tree`.
pub fn write_xfs_image(
    dev: &mut dyn BlockDevice,
    tree: &Tree,
    size: u64,
    uuid: uuid::Uuid,
) -> Result<(), EmitError> {
    let spec = tree_to_xfs_spec(tree, size, uuid)?;
    naedoko_xfs::write::write_image(dev, &spec)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// ESP: FAT32 image from tree
// ---------------------------------------------------------------------------

const ESP_SIZE: u64 = 512 * 1024 * 1024;

/// Shim fallback GRUB config, byte-identical to `espGrubCfg` in
/// `internal/esp/esp.go`.
const ESP_GRUB_CFG: &str = "if [ -e (md/md-boot) ]; then\n  set prefix=md/md-boot\nelse\n  if [ -f ${config_directory}/bootuuid.cfg ]; then\n    source ${config_directory}/bootuuid.cfg\n  fi\n  if [ -n \"${BOOT_UUID}\" ]; then\n    search --fs-uuid \"${BOOT_UUID}\" --set prefix --no-floppy\n  else\n    search --label boot --set prefix --no-floppy\n  fi\nfi\nif [ -d ($prefix)/grub2 ]; then\n  set prefix=($prefix)/grub2\n  configfile $prefix/grub.cfg\nelse\n  set prefix=($prefix)/boot/grub2\n  configfile $prefix/grub.cfg\nfi\n\n";

/// Returns whether `path` matches the `prefix/*` pattern used to
/// sanity-check the ESP payloads.
fn esp_has_prefix(files: &BTreeMap<String, Vec<u8>>, prefix: &str) -> bool {
    files.keys().any(|k| k.starts_with(prefix))
}

/// Builds a [`naedoko_fat::Fat32Image`] for the ESP from the finished
/// `tree`.
///
/// The payloads are collected via
/// [`crate::pipeline::boot::esp_files_from_tree`]; the generated
/// `grub.cfg` and `bootuuid.cfg` are added atop them. Hidden sectors
/// are set to `ESP_START_LBA` (2048) so the BPB matches Go's
/// `WriteFAT32Image` call.
///
/// Public so integration tests can pin the adaptation.
pub fn build_esp_image(
    tree: &Tree,
    deploy_prefix: &str,
    root_uuid: &str,
) -> Result<naedoko_fat::Fat32Image, EmitError> {
    let mut files = crate::pipeline::boot::esp_files_from_tree(tree, deploy_prefix);

    // Case-sensitive like Go's; the shim shape is always upper-case BOOT*.EFI.
    if !esp_has_prefix(&files, "EFI/BOOT/BOOT") {
        return Err(EmitError::Esp(
            "image has no EFI/BOOT/BOOT*.EFI shim binary".to_string(),
        ));
    }
    if !esp_has_prefix(&files, "EFI/fedora/grub") {
        return Err(EmitError::Esp(
            "image has no EFI/fedora/grub*.efi binary".to_string(),
        ));
    }

    files.insert(
        "EFI/fedora/grub.cfg".to_string(),
        ESP_GRUB_CFG.as_bytes().to_vec(),
    );
    files.insert(
        "EFI/fedora/bootuuid.cfg".to_string(),
        format!("set BOOT_UUID=\"{root_uuid}\"\n").into_bytes(),
    );

    let mut img = naedoko_fat::Fat32Image::new(ESP_SIZE, naedoko_gpt::ESP_START_LBA as u32)?;
    for (path, data) in &files {
        img.add_file(path, data)?;
    }
    Ok(img)
}

/// Writes the ESP image at `esp_path` (a host file) from the `tree`.
///
/// The file is created sparsely at exactly 512 MiB, matching Go's
/// `WriteFAT32Image` size and `espSectorsBytes`.
pub fn write_esp_image(
    esp_path: &Path,
    tree: &Tree,
    deploy_prefix: &str,
    root_uuid: &str,
) -> Result<(), EmitError> {
    let img = build_esp_image(tree, deploy_prefix, root_uuid)?;
    let mut dev = SparseFile::create(esp_path, ESP_SIZE)?;
    img.write_into(&mut dev)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Root image dispatch
// ---------------------------------------------------------------------------

fn parse_root_uuid(input: &str) -> Result<uuid::Uuid, EmitError> {
    uuid::Uuid::parse_str(input).map_err(|e| EmitError::Uuid {
        input: input.to_string(),
        source: e,
    })
}

/// Validates the filesystem for the emit layer.
///
/// The CLI dispatch in `super::validate_fs_kind` covers the same ext4/xfs
/// set plus a dedicated btrfs message; this inner layer only knows
/// ext4/xfs and maps everything else to `UnknownFilesystem`. The two
/// sites share the same domain for ext4/xfs so they cannot drift.
fn validate_emit_fs_kind(filesystem: &str) -> Result<(), EmitError> {
    match filesystem {
        "ext4" | "xfs" => Ok(()),
        other => Err(EmitError::UnknownFilesystem {
            filesystem: other.to_string(),
        }),
    }
}

fn write_to_device(
    dev: &mut dyn BlockDevice,
    tree: &Tree,
    filesystem: &str,
    size: u64,
    uuid: uuid::Uuid,
) -> Result<(), EmitError> {
    validate_emit_fs_kind(filesystem)?;
    match filesystem {
        "xfs" => write_xfs_image(dev, tree, size, uuid),
        "ext4" => write_ext4_image(dev, tree, size, uuid),
        _ => unreachable!("validate_emit_fs_kind already rejected {filesystem:?}"),
    }
}

/// Writes the bare root filesystem image at `root_path` from the
/// `tree` for the given `filesystem` (`"ext4"` or `"xfs"`).
///
/// The image is written at the exact partition size `size` bytes
/// (already padded per `root_partition_sectors`); the file must not
/// exist.
pub fn write_root_image(
    root_path: &Path,
    tree: &Tree,
    filesystem: &str,
    size: u64,
    root_uuid: &str,
) -> Result<(), EmitError> {
    let uuid = parse_root_uuid(root_uuid)?;
    let mut dev = SparseFile::create(root_path, size)?;
    write_to_device(&mut dev, tree, filesystem, size, uuid)
}

/// Writes the bare root filesystem image into an in-memory device from
/// the `tree` for the given `filesystem`.
///
/// Useful for tests that pin the adaptation without touching the host
/// filesystem.
pub fn write_root_image_to_device(
    dev: &mut dyn BlockDevice,
    tree: &Tree,
    filesystem: &str,
    size: u64,
    root_uuid: &str,
) -> Result<(), EmitError> {
    let uuid = parse_root_uuid(root_uuid)?;
    write_to_device(dev, tree, filesystem, size, uuid)
}

/// Writes the boot filesystem image at `boot_path` from the `tree`.
///
/// The boot partition is always ext4 with volume name `boot`. The caller
/// sizes the image to `BOOT_SIZE_SECTORS * 512` bytes.
pub fn write_boot_image(
    boot_path: &Path,
    tree: &Tree,
    size: u64,
    uuid: &str,
) -> Result<(), EmitError> {
    let parsed = parse_root_uuid(uuid)?;
    let mut dev = SparseFile::create(boot_path, size)?;
    write_boot_image_to_device_inner(&mut dev, tree, size, parsed)
}

/// Writes the boot filesystem image into `dev` from the `tree`.
///
/// Device variant of [`write_boot_image`] for memory-backed tests.
pub fn write_boot_image_to_device(
    dev: &mut dyn BlockDevice,
    tree: &Tree,
    size: u64,
    uuid: &str,
) -> Result<(), EmitError> {
    let parsed = parse_root_uuid(uuid)?;
    write_boot_image_to_device_inner(dev, tree, size, parsed)
}

fn write_boot_image_to_device_inner(
    dev: &mut dyn BlockDevice,
    tree: &Tree,
    size: u64,
    uuid: uuid::Uuid,
) -> Result<(), EmitError> {
    // boot is ext4 only with volume name "boot"
    let params = ext4_format_params(size, uuid, "boot")?;
    let root_node = tree.node("/").ok_or(EmitError::NoRoot)?;
    let root_spec = naedoko_ext4::write::DirSpec {
        mode: root_node.mode,
        uid: root_node.uid,
        gid: root_node.gid,
        xattrs: xattrs_to_ext4_list(&root_node.xattrs),
    };
    let mut writer = naedoko_ext4::write::Writer::format(dev, &params, root_spec)?;
    let paths = tree.paths();
    let groups = tree.hardlink_groups();
    validate_hardlink_groups_ext4(tree, &groups)?;
    let mut hardlink_rep: BTreeMap<String, String> = BTreeMap::new();
    for group in &groups {
        if group.len() < 2 {
            continue;
        }
        let rep = group[0].clone();
        for member in &group[1..] {
            hardlink_rep.insert(member.clone(), rep.clone());
        }
    }
    let mut path_to_inode: BTreeMap<String, naedoko_ext4::Inode> = BTreeMap::new();
    path_to_inode.insert("/".to_string(), naedoko_ext4::Inode(2));
    for p in &paths {
        if p == "/" {
            continue;
        }
        let node = tree.node(p).ok_or(EmitError::NoRoot)?;
        if node.kind != NodeKind::Directory {
            continue;
        }
        let spec = naedoko_ext4::write::DirSpec {
            mode: node.mode,
            uid: node.uid,
            gid: node.gid,
            xattrs: xattrs_to_ext4_list(&node.xattrs),
        };
        let ino = writer.mkdir(p, spec)?;
        path_to_inode.insert(p.clone(), ino);
    }
    for p in &paths {
        if p == "/" {
            continue;
        }
        let node = tree.node(p).ok_or(EmitError::NoRoot)?;
        if node.kind == NodeKind::Directory {
            continue;
        }
        if hardlink_rep.contains_key(p) {
            continue;
        }
        match node.kind {
            NodeKind::File => {
                let content = naedoko_ext4::write::FileContent {
                    size: node.content.len() as u64,
                    runs: vec![(0, std::sync::Arc::clone(&node.content))],
                };
                let spec = naedoko_ext4::write::FileSpec {
                    mode: node.mode,
                    uid: node.uid,
                    gid: node.gid,
                    xattrs: xattrs_to_ext4_list(&node.xattrs),
                    content,
                };
                let ino = writer.write_file(p, spec)?;
                path_to_inode.insert(p.clone(), ino);
            }
            NodeKind::Symlink => {
                let spec = naedoko_ext4::write::SymlinkSpec {
                    mode: node.mode,
                    uid: node.uid,
                    gid: node.gid,
                    xattrs: xattrs_to_ext4_list(&node.xattrs),
                    target: node.target.clone(),
                };
                let ino = writer.symlink(p, spec)?;
                path_to_inode.insert(p.clone(), ino);
            }
            NodeKind::Directory => unreachable!(),
        }
    }
    for (member, rep) in &hardlink_rep {
        let existing = *path_to_inode.get(rep).ok_or_else(|| {
            EmitError::Esp(format!("hardlink representative {rep:?} not yet created"))
        })?;
        let ino = writer.link(existing, member)?;
        path_to_inode.insert(member.clone(), ino);
    }
    writer.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[test]
    fn hardlink_guard_rejects_directory_ext4() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/b",
            Arc::from(b"data".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("hash".to_string()),
        )
        .unwrap();
        let groups = vec![vec!["/a".to_string(), "/b".to_string()]];
        let err = validate_hardlink_groups_ext4(&tree, &groups).unwrap_err();
        assert!(
            err.to_string()
                .contains("hardlink group representative \"/a\" is a directory"),
            "got {err}"
        );
    }

    #[test]
    fn hardlink_guard_rejects_mixing_ext4() {
        let mut tree = Tree::new();
        tree.add_file(
            "/a",
            Arc::from(b"data".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_symlink("/b", "/a", 0, 0, BTreeMap::new(), None)
            .unwrap();
        let groups = vec![vec!["/a".to_string(), "/b".to_string()]];
        let err = validate_hardlink_groups_ext4(&tree, &groups).unwrap_err();
        assert!(
            err.to_string()
                .contains("hardlink group mixes regular files and symlinks"),
            "got {err}"
        );
    }

    #[test]
    fn hardlink_guard_rejects_directory_xfs() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/b",
            Arc::from(b"data".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let groups = vec![vec!["/a".to_string(), "/b".to_string()]];
        let err = validate_hardlink_groups_xfs(&tree, &groups).unwrap_err();
        assert!(
            err.to_string()
                .contains("hardlink group contains a directory"),
            "got {err}"
        );
    }

    #[test]
    fn hardlink_guard_rejects_mixing_xfs() {
        let mut tree = Tree::new();
        tree.add_file(
            "/a",
            Arc::from(b"data".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_symlink("/b", "/a", 0, 0, BTreeMap::new(), None)
            .unwrap();
        let groups = vec![vec!["/a".to_string(), "/b".to_string()]];
        let err = validate_hardlink_groups_xfs(&tree, &groups).unwrap_err();
        assert!(
            err.to_string()
                .contains("hardlink group mixes regular files and symlinks"),
            "got {err}"
        );
    }

    #[test]
    fn unknown_filesystem_fails() {
        let tree = Tree::new();
        let id = uuid::Uuid::new_v4();
        let mut dev = naedoko_testutil::InMemory::new(10 * 1024 * 1024).unwrap();
        let err =
            write_root_image_to_device(&mut dev, &tree, "btrfs", 10 * 1024 * 1024, &id.to_string())
                .unwrap_err();
        match err {
            EmitError::UnknownFilesystem { filesystem } => assert_eq!(filesystem, "btrfs"),
            other => panic!("want UnknownFilesystem, got {other:?}"),
        }
    }

    #[test]
    fn known_filesystems_emit() {
        let mut tree = Tree::new();
        tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let id = uuid::Uuid::new_v4();
        let mut dev = naedoko_testutil::InMemory::new(10 * 1024 * 1024).unwrap();
        // ext4 should succeed (empty tree still has root)
        write_root_image_to_device(&mut dev, &tree, "ext4", 10 * 1024 * 1024, &id.to_string())
            .unwrap();
        let mut dev2 = naedoko_testutil::InMemory::new(10 * 1024 * 1024).unwrap();
        write_root_image_to_device(&mut dev2, &tree, "xfs", 10 * 1024 * 1024, &id.to_string())
            .unwrap();
    }

    #[test]
    fn write_boot_image_labels_volume_boot() {
        let mut tree = Tree::new();
        tree.add_directory("/boot", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/boot/vmlinuz",
            Arc::from(b"kernel".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let uuid_str = "11111111-2222-3333-4444-555555555555";
        let uuid = uuid::Uuid::parse_str(uuid_str).unwrap();
        let size = 10 * 1024 * 1024u64;
        let mut dev = naedoko_testutil::InMemory::new(size).unwrap();
        write_boot_image_to_device(&mut dev, &tree, size, uuid_str).unwrap();
        // superblock at 1024, s_volume_name at 0x78
        let mut vol = [0u8; 16];
        dev.read_at(1024 + 0x78, &mut vol).unwrap();
        let end = vol.iter().position(|&b| b == 0).unwrap_or(16);
        assert_eq!(&vol[..end], b"boot");
        let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
        assert_eq!(fs.superblock().uuid(), uuid);
    }
}

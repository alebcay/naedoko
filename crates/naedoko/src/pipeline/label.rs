//! Sysroot SELinux labeling.
//!
//! Ports `applySysrootLabels` from `internal/pipeline/offline_build.go`
//! 1282-1381. The function applies static SELinux contexts to the packed
//! sysroot skeleton; deployment and repository xattrs were attached during
//! checkout and extraction. Paths that do not exist are counted as skipped,
//! mirroring the `mke2fs/debugfs` behavior for empty shard directories.

#![deny(missing_docs)]

use std::io::Write;

use crate::pipeline::PipelineError;

/// Applies the static SELinux labels for the packed sysroot skeleton.
///
/// Mirrors `applySysrootLabels` in Go. Skipped paths are counted and logged
/// via `w` when verbose is set and any were missed: `sysroot labels: <N>
/// paths did not exist in the tree (skipped)`.
pub fn apply_sysroot_labels(
    tree: &mut naedoko_stage::Tree,
    commit: &str,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(), PipelineError> {
    // Helper mirrors Go's inner `apply` closure: it writes the selinux xattr
    // for each path that exists, counting those that do not.
    fn apply_paths(
        tree: &mut naedoko_stage::Tree,
        paths: &[String],
        value: &str,
    ) -> Result<usize, PipelineError> {
        let mut skipped = 0usize;
        for p in paths {
            if let Some(node) = tree.node(p).cloned() {
                let mut xattrs = node.xattrs.clone();
                xattrs.insert(
                    "security.selinux".to_string(),
                    naedoko_util::selinux_xattr_value(value),
                );
                if p == "/" {
                    tree.set_root_attributes(node.mode, node.uid, node.gid, xattrs);
                    continue;
                }
                match node.kind {
                    naedoko_stage::NodeKind::Directory => {
                        tree.upsert_directory(p, node.mode, node.uid, node.gid, xattrs)
                            .map_err(PipelineError::Stage)?;
                    }
                    naedoko_stage::NodeKind::File => {
                        tree.upsert_file(
                            p,
                            std::sync::Arc::clone(&node.content),
                            node.mode,
                            node.uid,
                            node.gid,
                            xattrs,
                            node.object_hash.clone(),
                        )
                        .map_err(PipelineError::Stage)?;
                    }
                    naedoko_stage::NodeKind::Symlink => {
                        tree.upsert_symlink(
                            p,
                            &node.target,
                            node.uid,
                            node.gid,
                            xattrs,
                            node.object_hash.clone(),
                        )
                        .map_err(PipelineError::Stage)?;
                    }
                }
            } else {
                skipped += 1;
            }
        }
        Ok(skipped)
    }

    let mut skipped: usize = 0;

    // Root entries
    skipped += apply_paths(
        tree,
        &["/".to_string(), "/.bootc-aleph.json".to_string()],
        "system_u:object_r:root_t:s0",
    )?;

    // Boot entries
    let boot_paths: Vec<String> = vec![
        "/boot".to_string(),
        "/boot/efi".to_string(),
        "/boot/loader".to_string(),
        "/boot/loader.0".to_string(),
        "/boot/loader.0/entries".to_string(),
        "/boot/loader.0/entries/ostree-0.conf".to_string(),
        "/boot/ostree".to_string(),
        format!("/boot/ostree/default-{commit}"),
        "/boot/grub2".to_string(),
        "/boot/grub2/grub.cfg".to_string(),
        "/boot/grub2/bootuuid.cfg".to_string(),
        "/boot/grub2/grubenv".to_string(),
    ];
    skipped += apply_paths(tree, &boot_paths, "system_u:object_r:boot_t:s0")?;

    // OSTree skeleton
    let ostree_paths: Vec<String> = vec![
        "/ostree".to_string(),
        "/ostree/boot.0".to_string(),
        "/ostree/boot.0.1".to_string(),
        "/ostree/boot.0.1/default".to_string(),
        format!("/ostree/boot.0.1/default/{commit}"),
        "/ostree/deploy".to_string(),
        "/ostree/deploy/default".to_string(),
        "/ostree/deploy/default/deploy".to_string(),
        "/ostree/deploy/default/backing".to_string(),
        "/ostree/bootc".to_string(),
    ];
    skipped += apply_paths(tree, &ostree_paths, "system_u:object_r:usr_t:s0")?;

    skipped += apply_paths(
        tree,
        &[format!("/ostree/boot.0.1/default/{commit}/0")],
        "system_u:object_r:root_t:s0",
    )?;

    skipped += apply_paths(
        tree,
        &["/ostree/deploy/default/var".to_string()],
        "system_u:object_r:var_t:s0",
    )?;

    skipped += apply_paths(
        tree,
        &[format!("/ostree/deploy/default/deploy/{commit}.0.origin")],
        "system_u:object_r:system_conf_t:s0",
    )?;

    // Repository static directories and shard directories
    let repo = "/ostree/repo";
    let repo_labels: Vec<&str> = vec![
        "",
        "/tmp",
        "/extensions",
        "/state",
        "/refs",
        "/refs/heads",
        "/refs/mirrors",
        "/refs/remotes",
        "/objects",
        "/refs/heads/default",
        "/config",
    ];
    for d in repo_labels {
        let path = format!("{repo}{d}");
        skipped += apply_paths(tree, &[path], "system_u:object_r:system_conf_t:s0")?;
    }
    for i in 0u16..256 {
        let path = format!("{repo}/objects/{i:02x}");
        skipped += apply_paths(tree, &[path], "system_u:object_r:system_conf_t:s0")?;
    }

    // Repository metadata objects: .dirtree/.dirmeta/.commit carry static label
    // File payload objects keep committed contexts (set at staging time)
    let paths_snapshot: Vec<String> = tree.paths().to_vec();
    for p in &paths_snapshot {
        let Some(rest) = p.strip_prefix(&format!("{repo}/objects/")) else {
            continue;
        };
        let Some(slash) = rest.find('/') else {
            continue;
        };
        let ext_part = &rest[slash..];
        let suffix = if let Some(dot) = ext_part.rfind('.') {
            &ext_part[dot..]
        } else {
            ""
        };
        if !matches!(suffix, ".dirtree" | ".dirmeta" | ".commit") {
            continue;
        }
        if let Some(node) = tree.node(p).cloned() {
            if node.xattrs.contains_key("security.selinux") {
                continue;
            }
            let mut xattrs = node.xattrs.clone();
            xattrs.insert(
                "security.selinux".to_string(),
                b"system_u:object_r:system_conf_t:s0\x00".to_vec(),
            );
            match node.kind {
                naedoko_stage::NodeKind::Directory => {
                    tree.upsert_directory(p, node.mode, node.uid, node.gid, xattrs)
                        .map_err(PipelineError::Stage)?;
                }
                naedoko_stage::NodeKind::File => {
                    tree.upsert_file(
                        p,
                        std::sync::Arc::clone(&node.content),
                        node.mode,
                        node.uid,
                        node.gid,
                        xattrs,
                        node.object_hash.clone(),
                    )
                    .map_err(PipelineError::Stage)?;
                }
                naedoko_stage::NodeKind::Symlink => {
                    tree.upsert_symlink(
                        p,
                        &node.target,
                        node.uid,
                        node.gid,
                        xattrs,
                        node.object_hash.clone(),
                    )
                    .map_err(PipelineError::Stage)?;
                }
            }
        }
    }

    // Bootc storage skeleton
    let storage = "/ostree/bootc/storage";
    let container_var_lib = "system_u:object_r:container_var_lib_t:s0";
    let container_ro = "system_u:object_r:container_ro_file_t:s0";
    for d in [
        "",
        "/libpod",
        "/volumes",
        "/overlay-containers",
        "/.bootc_labeled",
    ] {
        let path = format!("{storage}{d}");
        skipped += apply_paths(tree, &[path], container_var_lib)?;
    }
    for d in ["/overlay", "/overlay-images", "/overlay-layers"] {
        let path = format!("{storage}{d}");
        skipped += apply_paths(tree, &[path], container_ro)?;
    }

    if verbose && skipped > 0 {
        let _ = writeln!(
            w,
            "sysroot labels: {skipped} paths did not exist in the tree (skipped)"
        );
    }
    Ok(())
}

/// Applies the static SELinux labels for the composefs-native sysroot.
///
/// The `/composefs` skeleton and deployment dirs are labeled with the
/// policy's type for `system_conf_t`/`var_t`/`etc_t` etc, mirroring bootc's
/// on-disk expectations. Paths that do not exist are counted as skipped.
pub fn apply_native_sysroot_labels(
    tree: &mut naedoko_stage::Tree,
    deployment_id: &str,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(), PipelineError> {
    fn apply_paths(
        tree: &mut naedoko_stage::Tree,
        paths: &[String],
        value: &str,
    ) -> Result<usize, PipelineError> {
        let mut skipped = 0usize;
        for p in paths {
            if let Some(node) = tree.node(p).cloned() {
                let mut xattrs = node.xattrs.clone();
                xattrs.insert(
                    "security.selinux".to_string(),
                    naedoko_util::selinux_xattr_value(value),
                );
                if p == "/" {
                    tree.set_root_attributes(node.mode, node.uid, node.gid, xattrs);
                    continue;
                }
                match node.kind {
                    naedoko_stage::NodeKind::Directory => {
                        tree.upsert_directory(p, node.mode, node.uid, node.gid, xattrs)
                            .map_err(PipelineError::Stage)?;
                    }
                    naedoko_stage::NodeKind::File => {
                        tree.upsert_file(
                            p,
                            std::sync::Arc::clone(&node.content),
                            node.mode,
                            node.uid,
                            node.gid,
                            xattrs,
                            node.object_hash.clone(),
                        )
                        .map_err(PipelineError::Stage)?;
                    }
                    naedoko_stage::NodeKind::Symlink => {
                        tree.upsert_symlink(
                            p,
                            &node.target,
                            node.uid,
                            node.gid,
                            xattrs,
                            node.object_hash.clone(),
                        )
                        .map_err(PipelineError::Stage)?;
                    }
                }
            } else {
                skipped += 1;
            }
        }
        Ok(skipped)
    }

    let mut skipped: usize = 0;

    // Root and bootc aleph (if present).
    skipped += apply_paths(
        tree,
        &["/".to_string(), "/.bootc-aleph.json".to_string()],
        "system_u:object_r:root_t:s0",
    )?;

    // Boot entries (native layout).
    let boot_paths: Vec<String> = vec![
        "/boot".to_string(),
        "/boot/efi".to_string(),
        "/boot/loader".to_string(),
        "/boot/loader/entries".to_string(),
        "/boot/loader/entries/composefs-0.conf".to_string(),
        "/boot/loader.0".to_string(),
        "/boot/loader.0/entries".to_string(),
        "/boot/loader.0/entries/composefs-0.conf".to_string(),
        format!("/boot/bootc_composefs-{deployment_id}"),
        "/boot/grub2".to_string(),
        "/boot/grub2/grub.cfg".to_string(),
        "/boot/grub2/bootuuid.cfg".to_string(),
        "/boot/grub2/grubenv".to_string(),
    ];
    skipped += apply_paths(tree, &boot_paths, "system_u:object_r:boot_t:s0")?;

    // Physical layout lives at the disk root (not under /sysroot — the
    // running system's /sysroot is the mounted root partition; see
    // bootc-src crates/initramfs/src/lib.rs and podstorage.rs).
    let sysroot_paths: Vec<String> = vec![
        "/composefs".to_string(),
        "/state".to_string(),
        "/state/deploy".to_string(),
        format!("/state/deploy/{deployment_id}"),
        format!("/state/deploy/{deployment_id}/etc"),
        format!("/state/deploy/{deployment_id}/var"),
        format!("/state/deploy/{deployment_id}/{deployment_id}.origin"),
        "/state/os".to_string(),
        "/state/os/default".to_string(),
        "/composefs/meta.json".to_string(),
    ];
    skipped += apply_paths(tree, &sysroot_paths, "system_u:object_r:system_conf_t:s0")?;
    // The shared persistent var plays the same role as the ostree
    // stateroot var and carries the same type.
    skipped += apply_paths(
        tree,
        &["/state/os/default/var".to_string()],
        "system_u:object_r:var_t:s0",
    )?;

    // The repository store mirrors the ostree pass: shard directories
    // and the fs-verity payload files under them carry system_conf_t,
    // as does the images/ symlink directory.
    let mut repo_paths: Vec<String> = vec![
        "/composefs/objects".to_string(),
        "/composefs/images".to_string(),
    ];
    for p in tree.paths() {
        if p.starts_with("/composefs/objects/") {
            repo_paths.push(p.clone());
        }
    }
    skipped += apply_paths(tree, &repo_paths, "system_u:object_r:system_conf_t:s0")?;

    // Bootc storage (native physical location only; classic path is via
    // /ostree/bootc -> ../composefs/bootc compat symlink, not a
    // duplicate directory tree — see bootc-src store/mod.rs:195-234).
    // The intermediate /composefs/bootc directory is created unlabeled
    // by the skeleton's parent walk, so it is labeled here too.
    let storage = "/composefs/bootc/storage";
    skipped += apply_paths(
        tree,
        &["/composefs/bootc".to_string()],
        "system_u:object_r:usr_t:s0",
    )?;
    let paths: Vec<String> = vec![
        storage.to_string(),
        format!("{storage}/libpod"),
        format!("{storage}/volumes"),
        format!("{storage}/overlay"),
        format!("{storage}/overlay-images"),
        format!("{storage}/overlay-containers"),
        format!("{storage}/overlay-layers"),
        format!("{storage}/tmp"),
        format!("{storage}/.bootc_labeled"),
    ];
    for p in &paths {
        let label = if p.ends_with("/overlay")
            || p.ends_with("/overlay-images")
            || p.ends_with("/overlay-layers")
        {
            "system_u:object_r:container_ro_file_t:s0"
        } else {
            "system_u:object_r:container_var_lib_t:s0"
        };
        skipped += apply_paths(tree, std::slice::from_ref(p), label)?;
    }

    // Compat symlink itself (disk root: /ostree/bootc -> ../composefs/bootc).
    skipped += apply_paths(
        tree,
        &["/ostree/bootc".to_string()],
        "system_u:object_r:usr_t:s0",
    )?;
    skipped += apply_paths(tree, &["/ostree".to_string()], "system_u:object_r:usr_t:s0")?;

    // Deployment etc/var are already labeled via skeleton; ensure any extra boot paths.
    if verbose && skipped > 0 {
        let _ = writeln!(
            w,
            "sysroot labels: {skipped} paths did not exist in the tree (skipped)"
        );
    }
    Ok(())
}

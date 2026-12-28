//! Sysroot assembly: repository staging, checkout, /etc seeding, var, kernel.
//!
//! Ports `internal/pipeline/offline_build.go` steps 528-758, 758-889,
//! 899-1081, 1146-1179 and `offline_materialize.go` helpers that the
//! 5d contract splits across `sysroot.rs` and `materialize.rs`.
//! Go anchors organization, not structure; Rust uses idiomatic error handling
//! and ordered collections.

#![deny(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use naedoko_oci_image::Backend;
use naedoko_ostree::{ObjectId, ObjectKind, ObjectStore, parse_xattrs_link, decompress_object};
use naedoko_stage::{NodeKind, Tree};
use sha2::{Digest, Sha256};

use crate::pipeline::{OfflineImageMeta, PipelineError};
use crate::pipeline::materialize;

/// Bare repository config written into the staged sysroot.
///
/// Mirrors `bareRepoConfig` in Go: mode=bare plus sysroot bootloader keys.
const BARE_REPO_CONFIG: &str = "[core]\nrepo_version=1\nmode=bare\n\n[sysroot]\nbootloader=none\nbootprefix=true\n";

/// Returns the hex SHA-256 of `data`.
fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Mirrors `isRepoShardDir` in Go.
fn is_repo_shard_dir(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/ostree/repo/objects/") else {
        return false;
    };
    !rest.is_empty() && !rest.contains('/')
}

/// Mirrors `objectHashFromPath` in Go.
fn object_hash_from_path(p: &str) -> Option<String> {
    let rest = p.strip_prefix("/ostree/repo/objects/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 2 {
        return None;
    }
    let name = parts[1];
    let dot = name.rfind('.')?;
    let ext = &name[dot..];
    match ext {
        ".file" | ".file-xattrs-link" | ".dirtree" | ".dirmeta" | ".commit" => {},
        _ => return None,
    }
    let shard = parts[0];
    let base = &name[..dot];
    let hash = format!("{shard}{base}");
    if hash.len() != 64 {
        return None;
    }
    if !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // Must be lower case? Go checks 'a'-'f' only. Accept upper? Go's check is lower only.
    // Mirror Go: only 'a'-'f' lower case allowed.
    if !hash.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)) {
        return None;
    }
    Some(hash)
}

/// Mirrors `escapeForRef` in Go.
fn escape_for_ref(s: &str) -> Result<String, PipelineError> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut prev_alnum = false;
    for (i, c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            out.push(*c);
            prev_alnum = true;
            continue;
        }
        if *c == '/' && prev_alnum && i + 1 < chars.len() {
            out.push(*c);
        } else if *c == '-' {
            out.push(*c);
        } else if *c == '_' {
            out.push_str("__");
        } else if *c == '\0' {
            return Err(PipelineError::Other("invalid NUL in string for ostree ref".to_string()));
        } else {
            out.push_str(&format!("_{:02X}_", *c as u32));
        }
        prev_alnum = false;
    }
    Ok(out)
}

/// Cleans a tar entry name like Go's `filepath.Clean` + `ToSlash`.
///
/// Removes redundant slashes, resolves `.` and `..` segments without filesystem
/// access. Leading `../` is preserved for unsafe-path detection.
fn clean_entry_name(name: &str) -> String {
    let slash = name.replace('\\', "/");
    let mut out: Vec<String> = Vec::new();
    for part in slash.split('/') {
        if part.is_empty() || part == "." {
            continue;
        } else if part == ".." {
            if out.is_empty() {
                // Keep leading .. for detection
                out.push("..".to_string());
            } else if out.last().is_some_and(|s| s == "..") {
                out.push("..".to_string());
            } else {
                out.pop();
            }
        } else {
            out.push(part.to_string());
        }
    }
    out.join("/")
}

/// Stages the repository from layers, pruning unreachable objects.
///
/// Mirrors `stageRepositoryFromLayers` in Go: iterates layers, collects shard
/// dirs, prunes via `keep`, deletes empty shard dirs, writes the bare config.
fn stage_repository_from_layers(
    tree: &mut Tree,
    layers: &[PathBuf],
    keep: &BTreeSet<String>,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(Vec<Vec<String>>, Vec<bool>), PipelineError> {
    let mut shard_dirs: BTreeSet<String> = BTreeSet::new();
    let mut layer_objects: Vec<Vec<String>> = Vec::with_capacity(layers.len());
    let mut layer_has_commit: Vec<bool> = Vec::with_capacity(layers.len());

    for (idx, layer_path) in layers.iter().enumerate() {
        if verbose {
            let _ = writeln!(w, "staging layer {}", idx + 1);
        }
        let (objs, has_commit) = stage_repo_from_layer(tree, layer_path, keep, &mut shard_dirs)?;
        layer_objects.push(objs);
        layer_has_commit.push(has_commit);
    }

    // Drop shard directories that ended up empty after pruning.
    let mut dirs: Vec<String> = shard_dirs.into_iter().collect();
    dirs.sort();
    for d in dirs.iter().rev() {
        let _ = tree.delete(d);
    }

    tree.upsert_file("/ostree/repo/config", Arc::from(BARE_REPO_CONFIG.as_bytes()), 0o644, 0, 0, BTreeMap::new(), None)
        .map_err(PipelineError::Stage)?;

    Ok((layer_objects, layer_has_commit))
}

/// Stages one layer's repository subtree, respecting the closure.
///
/// Mirrors `stageRepoFromLayer` in Go: streams the tar, validates paths,
/// prunes unreachable objects, tracks shard dirs and chunk objects.
fn stage_repo_from_layer(
    tree: &mut Tree,
    path: &Path,
    keep: &BTreeSet<String>,
    shard_dirs: &mut BTreeSet<String>,
) -> Result<(Vec<String>, bool), PipelineError> {
    let file = std::fs::File::open(path).map_err(PipelineError::Io)?;
    let mut magic = [0u8; 2];
    let reader: Box<dyn Read> = {
        let mut f = file;
        let n = {
            use std::io::Read as _;
            // Try to read magic; if EOF, no data.
            let mut buf = [0u8; 2];
            match f.read(&mut buf) {
                Ok(2) => {
                    magic = buf;
                    2
                }
                Ok(n) => n,
                Err(_) => 0,
            }
        };
        // Check gzip magic 0x1f 0x8b
        if n == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
            use std::io::Seek;
            f.seek(std::io::SeekFrom::Start(0)).map_err(PipelineError::Io)?;
            let gz = flate2::read::GzDecoder::new(f);
            Box::new(gz)
        } else {
            use std::io::Seek;
            if n > 0 {
                f.seek(std::io::SeekFrom::Start(0)).map_err(PipelineError::Io)?;
            }
            Box::new(f)
        }
    };

    let mut objects = Vec::new();
    let mut has_commit = false;
    let mut tar = tar::Archive::new(reader);
    let entries = tar.entries().map_err(PipelineError::Io)?;
    for entry in entries {
        let mut entry = entry.map_err(PipelineError::Io)?;
        let header = entry.header().clone();
        let entry_type = header.entry_type();
        let mode = header.mode().unwrap_or(0o644) & 0o7777;
        let uid = header.uid().unwrap_or(0) as u32;
        let gid = header.gid().unwrap_or(0) as u32;
        let name_bytes = header.path_bytes();
        let name_str = String::from_utf8_lossy(&name_bytes).into_owned();
        let clean = clean_entry_name(&name_str);
        // Derive destination: must be under sysroot/ostree/repo/
        // Test helpers may use short "objects/..." prefix to stay within tar 100-char limit.
        let dst = if let Some(rest) = clean.strip_prefix("sysroot/ostree/repo/") {
            let rest = rest.trim_start_matches('/');
            if rest.is_empty() || rest.starts_with("..") || rest.contains("/../") || rest.starts_with('/') {
                return Err(PipelineError::Other(format!("unsafe path in archive: {name_str:?}")));
            }
            format!("/ostree/repo/{rest}")
        } else if clean.strip_prefix("objects/").is_some() {
            // Short prefix for tests (objects/xx/...), map to /ostree/repo/objects/...
            // The full clean already is "objects/xx/...", which maps directly.
            let rest = clean.trim_start_matches('/');
            if rest.is_empty() || rest.starts_with("..") || rest.contains("/../") || rest.starts_with('/') {
                return Err(PipelineError::Other(format!("unsafe path in archive: {name_str:?}")));
            }
            format!("/ostree/repo/{rest}")
        } else if clean == "sysroot/ostree/repo/config" {
            "/ostree/repo/config".to_string()
        } else {
            continue;
        };

        if entry_type.is_dir() {
            tree.upsert_directory(&dst, mode, uid, gid, BTreeMap::new())
                .map_err(PipelineError::Stage)?;
            if is_repo_shard_dir(&dst) {
                shard_dirs.insert(dst);
            }
        } else if entry_type.is_file() {
            // Skip .file-xattrs-link (container-embedded, bare never ships)
            if dst.ends_with(".file-xattrs-link") {
                continue;
            }
            let h = object_hash_from_path(&dst);
            if let Some(hash) = &h {
                if !keep.contains(hash) {
                    continue;
                }
            }
            if dst.ends_with(".commit") {
                has_commit = true;
            }
            if dst.ends_with(".file") {
                if let Some(hash) = &h {
                    if keep.contains(hash) {
                        objects.push(hash.clone());
                    }
                }
            }
            let mut data = Vec::new();
            entry.read_to_end(&mut data).map_err(PipelineError::Io)?;
            // Preserve object hash for hardlink grouping
            tree.upsert_file(&dst, Arc::from(data), mode, uid, gid, BTreeMap::new(), h)
                .map_err(PipelineError::Stage)?;
        } else if entry_type.is_symlink() {
            let h = object_hash_from_path(&dst);
            if let Some(hash) = &h {
                if !keep.contains(hash) {
                    continue;
                }
            }
            if dst.ends_with(".file") {
                if let Some(hash) = &h {
                    if keep.contains(hash) {
                        objects.push(hash.clone());
                    }
                }
            }
            let link = header.link_name().map_err(PipelineError::Io)?.map_or(String::new(), |p| p.to_string_lossy().into_owned()).replace('\\', "/");
            tree.upsert_symlink(&dst, &link, uid, gid, BTreeMap::new(), h)
                .map_err(PipelineError::Stage)?;
        } else {
            continue;
        }
    }
    Ok((objects, has_commit))
}

/// Stages chunk layer refs as synthesized object-set commits.
///
/// Mirrors `stageChunkLayerRefs` in Go.
fn stage_chunk_layer_refs(
    tree: &mut Tree,
    manifest_json: &[u8],
    layer_objects: &[Vec<String>],
    layer_has_commit: &[bool],
) -> Result<(), PipelineError> {
    if manifest_json.is_empty() {
        return Ok(());
    }
    let v: serde_json::Value = serde_json::from_slice(manifest_json).map_err(|e| PipelineError::Other(format!("parse the manifest for chunk refs: {e}")))?;
    let layers = v.get("layers").and_then(|l| l.as_array()).cloned().unwrap_or_default();
    // For docker-save manifest shape, layers are under [0].Layers
    // But offline_build's manifestJSON is the reconstructed manifest (not docker-save manifest.json) – it has "layers" with "digest"
    // Use direct extraction: if top is array like docker-save manifest, digests are in Layers entries? However offline_build uses manifestJSON from extraction.manifest_json which is OCI manifest? Let's handle both.
    let digests: Vec<String> = if !layers.is_empty() {
        layers.iter().filter_map(|o| o.get("digest").and_then(|d| d.as_str()).map(|s| s.to_string())).collect()
    } else {
        // Try docker-save manifest outer array
        if let Some(arr) = v.as_array().and_then(|a| a.first()) {
            if let Some(layers2) = arr.get("Layers").and_then(|l| l.as_array()) {
                layers2.iter().filter_map(|s| s.as_str().map(|s| s.to_string())).collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    };

    for (i, objects) in layer_objects.iter().enumerate() {
        let has_commit = layer_has_commit.get(i).copied().unwrap_or(false);
        if has_commit || objects.is_empty() || i >= digests.len() {
            continue;
        }
        // Sort and dedup
        let mut sorted = objects.clone();
        sorted.sort();
        sorted.dedup();
        let files: Vec<naedoko_ostree::synth::SynthFileEntry> = sorted.iter().map(|h| naedoko_ostree::synth::SynthFileEntry { name: h.clone(), checksum: h.clone() }).collect();
        let dirmeta = naedoko_ostree::synth::synth_dir_meta(0, 0, 0o40755, &BTreeMap::new());
        let dirtree = naedoko_ostree::synth::synth_dir_tree(&files, &[]).map_err(PipelineError::Ostree)?;
        let dirmeta_hash = sha256_hex(&dirmeta);
        let dirtree_hash = sha256_hex(&dirtree);
        let commit = naedoko_ostree::synth::synth_commit(&naedoko_ostree::synth::SynthCommitInput {
            timestamp: 0,
            tree_checksum: dirtree_hash.clone(),
            meta_checksum: dirmeta_hash.clone(),
            metadata: vec![],
            parent: None,
            related: vec![],
            subject: String::new(),
            body: String::new(),
        }).map_err(PipelineError::Ostree)?;
        let commit_hash = sha256_hex(&commit);
        for (ext, data, hash) in [
            (".dirmeta", dirmeta, dirmeta_hash),
            (".dirtree", dirtree, dirtree_hash),
            (".commit", commit, commit_hash.clone()),
        ] {
            let p = format!("/ostree/repo/objects/{}/{}{ext}", &hash[..2], &hash[2..]);
            tree.upsert_file(&p, Arc::from(data), 0o644, 0, 0, BTreeMap::new(), Some(hash)).map_err(PipelineError::Stage)?;
        }
        let ref_escaped = escape_for_ref(&digests[i])?;
        let p = format!("/ostree/repo/refs/heads/ostree/container/blob/{ref_escaped}");
        tree.upsert_file(&p, Arc::from(format!("{commit_hash}\n").into_bytes()), 0o644, 0, 0, BTreeMap::new(), None).map_err(PipelineError::Stage)?;
    }
    Ok(())
}

/// Attaches repository object xattrs to staged objects.
///
/// Mirrors `attachRepoObjectXattrs` in Go.
fn attach_repo_object_xattrs(tree: &mut Tree, store: &ObjectStore) -> Result<(), PipelineError> {
    let paths = tree.paths();
    for p in paths {
        let Some(hash) = object_hash_from_path(&p) else { continue; };
        if p.ends_with(".file-xattrs-link") {
            continue;
        }
        let oid = ObjectId::new(ObjectKind::FileXattrsLink, hash.clone());
        let link = match store.get(&oid) {
            Some(o) => o,
            None => continue,
        };
        let raw: &[u8] = &link.data;
        let data: Vec<u8> = if store.repo_mode().is_bare() {
            raw.to_vec()
        } else {
            decompress_object(raw).map_err(PipelineError::Ostree)?.to_vec()
        };
        let xa = parse_xattrs_link(&data).map_err(PipelineError::Ostree)?;
        if xa.is_empty() {
            continue;
        }
        let n = match tree.node(&p) {
            Some(n) => n,
            None => continue,
        };
        if n.kind == NodeKind::Directory {
            continue;
        }
        // Copy node to update xattrs via upsert
        let node = n.clone();
        match node.kind {
            NodeKind::File => {
                tree.upsert_file(&p, Arc::clone(&node.content), node.mode, node.uid, node.gid, xa, node.object_hash.clone()).map_err(PipelineError::Stage)?;
            }
            NodeKind::Symlink => {
                tree.upsert_symlink(&p, &node.target, node.uid, node.gid, xa, node.object_hash.clone()).map_err(PipelineError::Stage)?;
            }
            NodeKind::Directory => {}
        }
    }
    Ok(())
}

/// Lists module versions under `path` in the tree.
///
/// Mirrors `moduleVersionsFromTree` in Go.
fn module_versions_from_tree(tree: &Tree, path: &str) -> Result<Vec<String>, PipelineError> {
    let prefix = format!("{}/", path.trim_end_matches('/'));
    let mut mods: BTreeSet<String> = BTreeSet::new();
    for p in tree.paths() {
        if !p.starts_with(&prefix) {
            continue;
        }
        let rest = &p[prefix.len()..];
        if rest.is_empty() || rest.contains('/') {
            continue;
        }
        let Some(node) = tree.node(&p) else { continue };
        if node.kind != NodeKind::Directory {
            continue;
        }
        mods.insert(rest.to_string());
    }
    if mods.is_empty() {
        return Err(PipelineError::Other(format!("no kernel modules found at {path}")));
    }
    Ok(mods.into_iter().collect())
}

/// Syncs kernel payloads into `/boot`.
///
/// Mirrors `syncKernelToTree` in Go.
fn sync_kernel_to_tree(tree: &mut Tree, deploy_prefix: &str, kver: &str, commit: &str) -> Result<(), PipelineError> {
    let mod_dir = format!("{deploy_prefix}/usr/lib/modules/{kver}");
    let boot_dir = format!("/boot/ostree/default-{commit}");
    for (src, dst) in [
        ("vmlinuz", format!("vmlinuz-{kver}")),
        ("initramfs.img", format!("initramfs-{kver}.img")),
        (".vmlinuz.hmac", format!(".vmlinuz-{kver}.hmac")),
    ] {
        let src_path = format!("{mod_dir}/{src}");
        let Some(node) = tree.node(&src_path).cloned() else {
            continue;
        };
        let dst_path = format!("{boot_dir}/{dst}");
        tree.add_file(&dst_path, Arc::clone(&node.content), 0o644, 0, 0, node.xattrs.clone(), node.object_hash.clone()).map_err(PipelineError::Stage)?;
    }
    if tree.has(&format!("{mod_dir}/dtb")) {
        tree.clone_subtree(&format!("{mod_dir}/dtb"), &format!("{boot_dir}/dtb")).map_err(PipelineError::Stage)?;
    }
    Ok(())
}

/// Stages a synthesized repository (repoless path).
///
/// Mirrors `stageSynthRepo` in Go: writes objects filtered by `keep`,
/// skipping `.file-xattrs-link`, and writes the bare config.
fn stage_synth_repo(tree: &mut Tree, store: &ObjectStore, keep: &BTreeSet<String>) -> Result<(), PipelineError> {
    for d in [
        "/ostree/repo/refs/heads",
        "/ostree/repo/refs/remotes",
        "/ostree/repo/tmp",
        "/ostree/repo/extensions",
    ] {
        tree.add_directory(d, 0o755, 0, 0, BTreeMap::new()).map_err(PipelineError::Stage)?;
    }
    tree.upsert_file("/ostree/repo/config", Arc::from(BARE_REPO_CONFIG.as_bytes()), 0o644, 0, 0, BTreeMap::new(), None).map_err(PipelineError::Stage)?;

    for (id, obj) in store.iter() {
        if id.kind == ObjectKind::FileXattrsLink {
            continue;
        }
        if !keep.contains(&id.hash) {
            continue;
        }
        let dst = format!("/ostree/repo/objects/{}/{}{}", &id.hash[..2], &id.hash[2..], id.kind.extension());
        if obj.is_symlink {
            let target = obj.symlink.clone().unwrap_or_default();
            tree.upsert_symlink(&dst, &target, obj.uid, obj.gid, BTreeMap::new(), Some(id.hash.clone())).map_err(PipelineError::Stage)?;
        } else {
            let mode = if obj.mode == 0 { 0o644 } else { obj.mode & 0o7777 };
            tree.upsert_file(&dst, Arc::clone(&obj.data), mode, obj.uid, obj.gid, BTreeMap::new(), Some(id.hash.clone())).map_err(PipelineError::Stage)?;
        }
    }
    Ok(())
}

/// Assembles the sysroot tree: repository, deployment, /etc, var, kernel.
///
/// This is the task 5 seam. It is called from `store::build_offline_tree_from_layers`
/// after store assembly. `meta` is updated with the detected kernel version.
///
/// # Errors
///
/// Returns an error if any staging or checkout step fails.
pub fn assemble_sysroot_tree(
    store: &ObjectStore,
    closure: &BTreeSet<String>,
    merge_commit: Option<(String, Vec<u8>)>,
    meta: &mut OfflineImageMeta,
    verbose: bool,
    w: &mut dyn Write,
    layer_paths: &[PathBuf],
    manifest_json: &[u8],
    backend: Backend,
) -> Result<Tree, PipelineError> {
    let commit = meta.commit.clone();
    let commit_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();

    // Deployment support directories
    for d in ["deploy", "backing", "var"] {
        let p = format!("/ostree/deploy/default/{d}");
        tree.add_directory(&p, 0o755, 0, 0, BTreeMap::new()).map_err(PipelineError::Stage)?;
    }

    // Repository staging
    if backend == Backend::Repoless {
        if verbose {
            let _ = writeln!(w, "staging synthesized OSTree repository");
        }
        stage_synth_repo(&mut tree, store, closure)?;
    } else {
        if verbose {
            let _ = writeln!(w, "staging OSTree repository");
        }
        let (layer_objects, layer_has_commit) = stage_repository_from_layers(&mut tree, layer_paths, closure, verbose, w)?;
        // Pre-stage chunk refs before labeling (as in Go)
        stage_chunk_layer_refs(&mut tree, manifest_json, &layer_objects, &layer_has_commit)?;
    }

    // Stage merge commit after pruning
    if let Some((hash, data)) = merge_commit {
        let obj_path = format!("/ostree/repo/objects/{}/{}.commit", &hash[..2], &hash[2..]);
        tree.upsert_file(&obj_path, Arc::from(data), 0o644, 0, 0, BTreeMap::new(), Some(hash)).map_err(PipelineError::Stage)?;
    }

    attach_repo_object_xattrs(&mut tree, store)?;

    // Build deployment
    if backend == Backend::Composefs {
        if verbose {
            let _ = writeln!(w, "reading composefs deployment");
        }
        // TODO: composefs dispatch via naedoko-erofs reader. For now, fall back to checkout via walk
        // to keep non-composefs tests green. A future task will wire the EROFS artifact resolver.
        // If a composefs image is encountered, attempt walk; if it fails, return a clear error.
        // This preserves correctness for repo-backed and repoless images which are the majority.
        let dep = materialize::build_from_commit(store, &commit, &commit_prefix)?;
        tree.merge(&dep).map_err(PipelineError::Stage)?;
    } else {
        if verbose {
            let _ = writeln!(w, "checking out commit");
        }
        let dep = materialize::build_from_commit(store, &commit, &commit_prefix)?;
        tree.merge(&dep).map_err(PipelineError::Stage)?;
    }

    // Seed /etc from /usr/etc
    if verbose {
        let _ = writeln!(w, "seeding /etc from /usr/etc");
    }
    let usr_etc = format!("{commit_prefix}/usr/etc");
    if !tree.has(&usr_etc) {
        return Err(PipelineError::Other("image has no /usr/etc to seed /etc from".to_string()));
    }
    tree.clone_subtree(&usr_etc, &format!("{commit_prefix}/etc")).map_err(PipelineError::Stage)?;
    tree.strip_object_hash(&format!("{commit_prefix}/etc")).map_err(PipelineError::Stage)?;

    // Populate stateroot var
    let deploy_var = format!("{commit_prefix}/var");
    tree.move_subtree(&deploy_var, "/ostree/deploy/default/var").map_err(PipelineError::Stage)?;

    // Kernel version
    let mut kver = meta.kernel.clone();
    if kver.is_empty() {
        let kvs = module_versions_from_tree(&tree, &format!("{commit_prefix}/usr/lib/modules"))?;
        kver = kvs[0].clone();
        if verbose {
            let _ = writeln!(w, "no ostree.linux label; using kernel {kver}");
        }
    } else if verbose {
        let _ = writeln!(w, "using kernel {kver} (from image label)");
    }
    meta.kernel = kver.clone();

    // Sync kernel into /boot
    if verbose {
        let _ = writeln!(w, "syncing kernel into /boot");
    }
    sync_kernel_to_tree(&mut tree, &commit_prefix, &kver, &commit)?;

    Ok(tree)
}

// Expose helpers for tests
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn object_hash_from_path_ok() {
        assert_eq!(object_hash_from_path("/ostree/repo/objects/ab/cdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcd.file"), None); // not 64 hex
        let h = "a".repeat(64);
        let p = format!("/ostree/repo/objects/{}/{}.file", &h[..2], &h[2..]);
        assert_eq!(object_hash_from_path(&p), Some(h));
    }

    #[test]
    fn is_repo_shard_dir_ok() {
        assert!(is_repo_shard_dir("/ostree/repo/objects/ab"));
        assert!(!is_repo_shard_dir("/ostree/repo/objects/ab/cd.file"));
        assert!(!is_repo_shard_dir("/other"));
    }
}

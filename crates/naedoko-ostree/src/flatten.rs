//! Container layer flattener.
//!
//! Ports `internal/containerfs/flatten.go` behaviour: layer tars are replayed
//! onto a [`naedoko_stage::Tree`] with normalisation, PAX xattr extraction,
//! type-transition handling and stats accounting. The loader's gzip sniff is
//! reused via the shared `maybe_wrap_gzip` helper.
//!
//! This module exposes a fuzz entry surface. [`flatten`] and
//! [`LayerSource`] are `pub` because fuzz harnesses are separate crates
//! and cannot see `pub(crate)`. Production enters through
//! [`load_object_store_paths`](crate::load::load_object_store_paths).
//! Direct consumers are the crate's `flatten` fuzz target and its own
//! roundtrip test suite.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use crate::OstreeError;
use crate::load::{LayerInput, LayerSource, maybe_wrap_gzip, wrap_layer_err};

/// Statistics for a flatten run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlattenStats {
    /// Number of layers processed.
    pub layers: usize,
    /// Number of surviving directories.
    pub directories: usize,
    /// Number of surviving files.
    pub files: usize,
    /// Number of surviving symlinks.
    pub symlinks: usize,
    /// Total xattr entries on surviving nodes.
    pub xattrs: usize,
    /// Number of hardlink entries applied during replay.
    pub hardlinks: usize,
    /// Number of whiteout markers applied during replay.
    pub whiteouts: usize,
    /// Number of opaque-directory markers applied during replay.
    pub opaque_dirs: usize,
    /// Sum of surviving file content lengths.
    pub content_bytes: u64,
}

/// Normalizes a tar entry name into a relative path.
///
/// Repeated `./` prefixes and one trailing `/` are stripped; `.` alone becomes
/// empty; `/.`-segments and `//` collapse only when present.
///
/// Loader-store surface consumed by the crate's own oracle and
/// roundtrip suites.
#[must_use]
pub fn normalize_entry_name(name: &str) -> String {
    let mut start = 0;
    while name[start..].starts_with("./") {
        start += 2;
    }
    let mut n = name[start..].to_string();
    if n.ends_with('/') {
        n.pop();
    }
    if n == "." {
        return String::new();
    }
    if !n.contains("/.") && !n.contains("//") {
        return n;
    }
    let parts: Vec<&str> = n.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    for seg in parts {
        if seg.is_empty() || seg == "." {
            continue;
        }
        out.push(seg);
    }
    if out.is_empty() {
        return String::new();
    }
    out.join("/")
}

/// Reports whether `p` is a clean relative path.
///
/// Absolute paths, the empty path, and `.`, `..` or empty segments are
/// rejected.
///
/// Loader-store surface consumed by the crate's own oracle and
/// roundtrip suites.
#[must_use]
pub fn valid_rel_path(p: &str) -> bool {
    if p.is_empty() || p.starts_with('/') {
        return false;
    }
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Extracts PAX xattrs from the entry's extensions.
fn pax_xattrs<R: Read>(
    entry: &mut tar::Entry<'_, R>,
) -> Result<BTreeMap<String, Vec<u8>>, OstreeError> {
    let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let exts = entry.pax_extensions().map_err(OstreeError::Io)?;
    let Some(iter) = exts else {
        return Ok(out);
    };
    for ext_res in iter {
        let ext = ext_res.map_err(OstreeError::Io)?;
        let key = match ext.key() {
            Ok(k) => k.to_string(),
            Err(_) => continue,
        };
        let value_bytes = ext.value_bytes().to_vec();
        let (name, value) = if let Some(rest) = key.strip_prefix("SCHILY.xattr.") {
            if rest.is_empty() {
                continue;
            }
            (rest.to_string(), value_bytes)
        } else if let Some(rest) = key.strip_prefix("LIBARCHIVE.xattr.") {
            if rest.is_empty() {
                continue;
            }
            // LIBARCHIVE base64 handling: optional b64: prefix, standard
            // alphabet, fallback to the raw record bytes when decoding
            // fails. Go's StdEncoding rejects whitespace, so the padded
            // value falls back to the raw bytes; do not trim.
            let value_str = String::from_utf8_lossy(&value_bytes);
            let enc = value_str.strip_prefix("b64:").unwrap_or(&value_str);
            let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, enc);
            let val = match decoded {
                Ok(d) => d,
                Err(_) => value_bytes.clone(),
            };
            (rest.to_string(), val)
        } else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        out.insert(name, value);
    }
    Ok(out)
}

fn replace_if_type_differs(
    tree: &mut naedoko_stage::Tree,
    abs: &str,
    want: naedoko_stage::NodeKind,
) {
    if let Some(node) = tree.node(abs)
        && node.kind != want
    {
        tree.remove(abs);
    }
}

/// Classifies a tar entry as a whiteout marker.
///
/// Two shapes exist: the OCI name-based form (a regular or continuous
/// entry whose basename starts with `.wh.`) and the char-device form
/// (major 0, minor 0), which whiteouts the entry's own name. Used by
/// both fold passes so the classification cannot drift.
fn is_whiteout_entry(
    entry_type: tar::EntryType,
    header: &tar::Header,
    base: &str,
) -> Result<bool, OstreeError> {
    if entry_type == tar::EntryType::Char {
        let major = header.device_major().map_err(OstreeError::Io)?.unwrap_or(0);
        let minor = header.device_minor().map_err(OstreeError::Io)?.unwrap_or(0);
        if major == 0 && minor == 0 {
            return Ok(true);
        }
    }
    Ok(
        (entry_type == tar::EntryType::Regular || entry_type == tar::EntryType::Continuous)
            && base.starts_with(".wh."),
    )
}

fn apply_whiteout(
    tree: &mut naedoko_stage::Tree,
    name: &str,
    base: &str,
    parent_rel: &str,
    stats: &mut FlattenStats,
) -> Result<(), OstreeError> {
    if base == ".wh..wh..opq" {
        let abs_dir = if parent_rel.is_empty() {
            "/".to_string()
        } else {
            format!("/{parent_rel}")
        };
        tree.remove_children(&abs_dir);
        stats.opaque_dirs += 1;
        return Ok(());
    }
    if let Some(target) = base.strip_prefix(".wh.") {
        if target.is_empty() {
            return Err(OstreeError::InvalidTree {
                reason: format!("whiteout {name:?} has no target name"),
            });
        }
        let abs = if parent_rel.is_empty() {
            format!("/{target}")
        } else {
            format!("/{parent_rel}/{target}")
        };
        tree.remove(&abs);
        stats.whiteouts += 1;
        return Ok(());
    }
    let abs = format!("/{name}");
    tree.remove(&abs);
    stats.whiteouts += 1;
    Ok(())
}

// Alias to keep the header-metadata return type below the complexity threshold.
pub(crate) type EntryMeta = (u32, u32, u32, BTreeMap<String, Vec<u8>>, u64, u32);

fn extract_mtime<R: Read>(
    header: &tar::Header,
    entry: &mut tar::Entry<'_, R>,
) -> Result<(u64, u32), OstreeError> {
    let mut sec = header.mtime().map_err(OstreeError::Io)?;
    let mut nsec: u32 = 0;
    if let Some(exts) = entry.pax_extensions().map_err(OstreeError::Io)? {
        for ext_res in exts {
            let ext = ext_res.map_err(OstreeError::Io)?;
            if ext.key_bytes() == b"mtime" {
                let val_str = match ext.value() {
                    Ok(s) => s.to_string(),
                    Err(_) => continue,
                };
                if let Some(dot) = val_str.find('.') {
                    let sec_str = &val_str[..dot];
                    let frac_str = &val_str[dot + 1..];
                    if let Ok(psec) = sec_str.parse::<u64>() {
                        sec = psec;
                    }
                    if frac_str.is_empty() {
                        nsec = 0;
                    } else if frac_str.len() >= 9 {
                        nsec = frac_str[..9].parse::<u32>().unwrap_or(0);
                    } else {
                        let parsed = frac_str.parse::<u32>().unwrap_or(0);
                        nsec = parsed * 10u32.pow(9 - frac_str.len() as u32);
                    }
                } else if let Ok(psec) = val_str.parse::<u64>() {
                    sec = psec;
                    nsec = 0;
                }
                break;
            }
        }
    }
    if nsec >= 1_000_000_000 {
        nsec = 999_999_999;
    }
    Ok((sec, nsec))
}

fn header_meta<R: Read>(
    header: &tar::Header,
    entry: &mut tar::Entry<'_, R>,
) -> Result<EntryMeta, OstreeError> {
    let mode = header.mode().map_err(OstreeError::Io)?;
    let uid_raw = header.uid().map_err(OstreeError::Io)?;
    let gid_raw = header.gid().map_err(OstreeError::Io)?;
    let uid = u32::try_from(uid_raw).map_err(|_| OstreeError::UidOverflow { value: uid_raw })?;
    let gid = u32::try_from(gid_raw).map_err(|_| OstreeError::GidOverflow { value: gid_raw })?;
    let xattrs = filter_layer_xattrs(pax_xattrs(entry)?);
    let (mtime_sec, mtime_nsec) = extract_mtime(header, entry)?;
    Ok((mode, uid, gid, xattrs, mtime_sec, mtime_nsec))
}

/// Keeps only `security.capability` from the layer tar's PAX xattrs.
///
/// Per `docs/composefs-parity.md` SELinux labeling ruling
/// (`composefs/src/generic_tree.rs:13-32`, `CONTAINER_XATTR_ALLOWLIST`):
/// the layer-xattr allowlist keeps only `security.capability`; everything
/// else from layers is dropped at read, including any `security.selinux` that
/// leaked from the build host. `security.selinux` is regenerated for every
/// node from the image's own policy, and the BLS on-disk labels now come
/// from the same policy pass alone (the policy labels everything in practice;
/// bootc parity is the authority — host-storage labeling via
/// `CStorage::ensure_labeled` is not part of the image tree).
fn filter_layer_xattrs(xattrs: BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Some(v) = xattrs.get("security.capability") {
        out.insert("security.capability".to_string(), v.clone());
    }
    out
}

fn populate_stats(tree: &naedoko_stage::Tree, stats: &mut FlattenStats) {
    let ts = tree.stats();
    stats.directories = ts.directories;
    stats.files = ts.files;
    stats.symlinks = ts.symlinks;
    stats.xattrs = ts.xattrs;
    for p in tree.paths() {
        if let Some(node) = tree.node(&p)
            && node.kind == naedoko_stage::NodeKind::File
        {
            stats.content_bytes += node.content.len() as u64;
        }
    }
}

fn apply_entry<R: Read>(
    tree: &mut naedoko_stage::Tree,
    header: &tar::Header,
    entry: &mut tar::Entry<'_, R>,
    stats: &mut FlattenStats,
    raw_name: &str,
) -> Result<(), OstreeError> {
    let name = normalize_entry_name(raw_name);
    if name.is_empty() {
        return Ok(());
    }
    if !valid_rel_path(&name) {
        return Err(OstreeError::UnsafeEntryPath { path: name });
    }

    let entry_type = header.entry_type();

    if entry_type == tar::EntryType::Link {
        let link_str = match entry.link_name() {
            Ok(Some(p)) => p.to_string_lossy().into_owned(),
            Ok(None) => String::new(),
            Err(e) => return Err(OstreeError::Io(e)),
        };
        let target = normalize_entry_name(&link_str);
        if !valid_rel_path(&target) {
            return Err(OstreeError::InvalidTree {
                reason: format!("hardlink target {link_str:?} is not a clean relative path"),
            });
        }
        let target_abs = format!("/{target}");
        let target_node = match tree.node(&target_abs) {
            Some(n) => n.clone(),
            None => {
                return Err(OstreeError::InvalidTree {
                    reason: format!(
                        "hardlink targets {:?}, which does not exist (tar order requires the data entry first)",
                        link_str
                    ),
                });
            }
        };
        let (mode, uid, gid, xattrs, _mtime_sec, _mtime_nsec) = header_meta(header, entry)?;
        let abs = format!("/{name}");
        // Hardlink identity: record one leaf key for the target and every
        // link to it (composefs-oci `process_entry` resolves the target's
        // LeafId, image.rs:64-70). The stage tree keeps per-path nodes, so
        // the shared leaf is expressed as an equal `object_hash`; the
        // grouping consumer (`Tree::hardlink_leaf_groups`) additionally
        // requires identical stat and content, which keeps the identity
        // correct when a later layer replaces the target with new bytes.
        let leaf_key = target_node
            .object_hash
            .clone()
            .unwrap_or_else(|| format!("link:{target_abs}"));
        match target_node.kind {
            naedoko_stage::NodeKind::File => {
                replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::File);
                // Hardlink determinism: the target's mtime wins (first regular file's mtime),
                // matching composefs-oci leaf reuse (process_entry reuses LeafId without updating leaf stat).
                tree.upsert_file_with_mtime(
                    &abs,
                    target_node.content.clone(),
                    mode,
                    uid,
                    gid,
                    xattrs,
                    Some(leaf_key.clone()),
                    target_node.mtime_sec,
                    target_node.mtime_nsec,
                )
                .map_err(|e| OstreeError::InvalidTree {
                    reason: e.to_string(),
                })?;
                tree.set_object_hash(&target_abs, leaf_key);
            }
            naedoko_stage::NodeKind::Symlink => {
                replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::Symlink);
                tree.upsert_symlink_with_mtime(
                    &abs,
                    &target_node.target,
                    uid,
                    gid,
                    xattrs,
                    Some(leaf_key.clone()),
                    target_node.mtime_sec,
                    target_node.mtime_nsec,
                )
                .map_err(|e| OstreeError::InvalidTree {
                    reason: e.to_string(),
                })?;
                tree.set_object_hash(&target_abs, leaf_key);
            }
            _ => {
                return Err(OstreeError::InvalidTree {
                    reason: format!(
                        "hardlink targets {:?}, which is neither a regular file nor a symlink",
                        link_str
                    ),
                });
            }
        }
        stats.hardlinks += 1;
        return Ok(());
    }

    let (mode, uid, gid, xattrs, mtime_sec, mtime_nsec) = header_meta(header, entry)?;

    let abs = format!("/{name}");

    match entry_type {
        tar::EntryType::Directory => {
            replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::Directory);
            tree.upsert_directory_with_mtime(&abs, mode, uid, gid, xattrs, mtime_sec, mtime_nsec)
                .map_err(|e| OstreeError::InvalidTree {
                    reason: e.to_string(),
                })?;
            Ok(())
        }
        tar::EntryType::Regular | tar::EntryType::Continuous => {
            let mut content = Vec::new();
            io::copy(entry, &mut content).map_err(OstreeError::Io)?;
            replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::File);
            tree.upsert_file_with_mtime(
                &abs,
                Arc::from(content.into_boxed_slice()),
                mode,
                uid,
                gid,
                xattrs,
                None,
                mtime_sec,
                mtime_nsec,
            )
            .map_err(|e| OstreeError::InvalidTree {
                reason: e.to_string(),
            })?;
            Ok(())
        }
        tar::EntryType::Symlink => {
            let target = match entry.link_name() {
                Ok(Some(p)) => p.to_string_lossy().into_owned(),
                Ok(None) => String::new(),
                Err(e) => return Err(OstreeError::Io(e)),
            };
            replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::Symlink);
            tree.upsert_symlink_with_mtime(
                &abs, &target, uid, gid, xattrs, None, mtime_sec, mtime_nsec,
            )
            .map_err(|e| OstreeError::InvalidTree {
                reason: e.to_string(),
            })?;
            Ok(())
        }
        tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
            let major = header.device_major().map_err(OstreeError::Io)?.unwrap_or(0) as i64;
            let minor = header.device_minor().map_err(OstreeError::Io)?.unwrap_or(0) as i64;
            let kind_str = format!("{:?}", entry_type);
            Err(OstreeError::DeviceEntry {
                kind: kind_str,
                major,
                minor,
            })
        }
        _ => {
            let kind_str = format!("{:?}", entry_type);
            Err(OstreeError::UnsupportedEntryType { kind: kind_str })
        }
    }
}

/// One fold pass over a layer.
enum FoldPass {
    /// Apply the whiteouts to the accumulated lower-layer state.
    Whiteouts,
    /// Fold the content, skipping the whiteout entries.
    Content,
}

/// Opens a path-backed layer, gzip-sniffed.
fn open_layer(path: &Path) -> Result<Box<dyn Read>, OstreeError> {
    let file = std::fs::File::open(path).map_err(|e| OstreeError::OpenLayer {
        path: path.display().to_string(),
        source: e,
    })?;
    maybe_wrap_gzip(Box::new(file))
}

/// Runs one fold pass of [`apply_layer`] over a fresh reader.
///
/// The OCI image-spec applies a layer's whiteouts to the lower layers
/// only, regardless of tar order, so the passes are: whiteouts against
/// the accumulated state, then the layer's own entries.
fn fold_pass(
    tree: &mut naedoko_stage::Tree,
    reader: Box<dyn Read + '_>,
    pass: FoldPass,
    stats: &mut FlattenStats,
) -> Result<(), OstreeError> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive.entries().map_err(OstreeError::Io)?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(OstreeError::Io)?;
        let header = entry.header().clone();
        let raw_name = decode_entry_name(&entry)?;
        let name = normalize_entry_name(&raw_name);
        if name.is_empty() {
            continue;
        }
        if !valid_rel_path(&name) {
            return Err(OstreeError::Entry {
                entry: raw_name.clone(),
                source: Box::new(OstreeError::UnsafeEntryPath { path: name }),
            });
        }
        let base = name.rsplit('/').next().unwrap_or(&name).to_string();
        match pass {
            FoldPass::Whiteouts => {
                if !is_whiteout_entry(header.entry_type(), &header, &base)? {
                    continue;
                }
                let parent_rel = if let Some(idx) = name.rfind('/') {
                    name[..idx].to_string()
                } else {
                    String::new()
                };
                if let Err(e) = apply_whiteout(tree, &name, &base, &parent_rel, stats) {
                    return Err(OstreeError::Entry {
                        entry: raw_name.clone(),
                        source: Box::new(e),
                    });
                }
            }
            FoldPass::Content => {
                if is_whiteout_entry(header.entry_type(), &header, &base)? {
                    continue;
                }
                if let Err(e) = apply_entry(tree, &header, &mut entry, stats, &raw_name) {
                    return Err(OstreeError::Entry {
                        entry: raw_name.clone(),
                        source: Box::new(e),
                    });
                }
            }
        }
    }
    Ok(())
}

fn apply_layer(
    tree: &mut naedoko_stage::Tree,
    source: LayerSource,
    stats: &mut FlattenStats,
) -> Result<(), OstreeError> {
    match source.input {
        // Path sources re-open per pass: no layer bytes are buffered,
        // so a multi-GiB layer costs no peak memory beyond the tree.
        LayerInput::Path(path) => {
            fold_pass(tree, open_layer(&path)?, FoldPass::Whiteouts, stats)?;
            fold_pass(tree, open_layer(&path)?, FoldPass::Content, stats)?;
        }
        // Single-shot readers are buffered once; each pass reads a
        // cursor over the bytes.
        LayerInput::Reader(mut reader) => {
            let mut bytes = Vec::new();
            io::copy(&mut reader, &mut bytes).map_err(OstreeError::Io)?;
            let cursor: Box<dyn Read + '_> = Box::new(std::io::Cursor::new(&bytes));
            fold_pass(tree, maybe_wrap_gzip(cursor)?, FoldPass::Whiteouts, stats)?;
            let cursor: Box<dyn Read + '_> = Box::new(std::io::Cursor::new(&bytes));
            fold_pass(tree, maybe_wrap_gzip(cursor)?, FoldPass::Content, stats)?;
        }
    }
    Ok(())
}

/// Entry names that are not valid UTF-8 fail loudly here: Go carried
/// the raw bytes into the image, which the phase-5 loud-failure ruling
/// replaces with a named error at the tar boundary (recorded
/// divergence; 5b validates only the outer docker-save tar, not these
/// inner layer tars).
fn decode_entry_name<R: Read>(entry: &tar::Entry<'_, R>) -> Result<String, OstreeError> {
    let pb = entry.path_bytes();
    match std::str::from_utf8(&pb) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => Err(OstreeError::NonUtf8EntryName {
            name: pb.into_owned(),
        }),
    }
}

/// Flattens an iterator of layer sources onto a stage tree.
///
/// Layers are applied in order, base first. Gzip layers are detected by the
/// `1f 8b` magic and decompressed transparently. Empty names skip silently;
/// unsafe paths error. PAX xattrs are extracted per the `SCHILY`/`LIBARCHIVE`
/// rules. Type transitions remove the existing node of differing kind before
/// upsert. Entry names that are not valid UTF-8 fail with
/// [`OstreeError::NonUtf8EntryName`].
///
/// Fuzz entry surface consumed by the crate's `flatten` fuzz target and
/// its own roundtrip tests. Production enters through
/// [`load_object_store_paths`](crate::load::load_object_store_paths).
///
/// # tar-rs PAX edges
///
/// The `tar` reader diverges from Go's `archive/tar` on three hostile-only
/// PAX edges: a dangling `x` header at the end of the archive errors instead
/// of finishing cleanly, unparseable PAX numeric records fall back to the
/// ustar field instead of erroring, and duplicate `path` records resolve
/// first-wins instead of last-wins. Fixing them needs a fork of the reader;
/// the divergence is recorded in the roadmap corrections.
pub fn flatten(
    layers: impl IntoIterator<Item = LayerSource>,
) -> Result<(naedoko_stage::Tree, FlattenStats), OstreeError> {
    let layers: Vec<LayerSource> = layers.into_iter().collect();
    let mut tree = naedoko_stage::Tree::new();
    let mut stats = FlattenStats {
        layers: layers.len(),
        ..Default::default()
    };
    for layer in layers {
        let name = layer.name.clone();
        if let Err(e) = apply_layer(&mut tree, layer, &mut stats) {
            return Err(wrap_layer_err(e, name));
        }
    }
    tree.validate().map_err(|e| OstreeError::InvalidTree {
        reason: e.to_string(),
    })?;
    populate_stats(&tree, &mut stats);
    Ok((tree, stats))
}

/// Flattens a slice of paths onto a stage tree.
///
/// Missing files produce an error that includes the path. Other errors are
/// wrapped with the layer path for context. See [`flatten`] for the
/// non-UTF-8 name boundary and the tar-rs PAX edges.
pub fn flatten_paths<P>(layers: &[P]) -> Result<(naedoko_stage::Tree, FlattenStats), OstreeError>
where
    P: AsRef<Path>,
{
    let mut tree = naedoko_stage::Tree::new();
    let mut stats = FlattenStats {
        layers: layers.len(),
        ..Default::default()
    };
    for path in layers {
        let path_ref = path.as_ref();
        let source = LayerSource::from_path(path_ref);
        if let Err(e) = apply_layer(&mut tree, source, &mut stats) {
            return Err(wrap_layer_err(e, path_ref.display().to_string()));
        }
    }
    tree.validate().map_err(|e| OstreeError::InvalidTree {
        reason: e.to_string(),
    })?;
    populate_stats(&tree, &mut stats);
    Ok((tree, stats))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::io::Cursor;

    // Minimal local builder: only the seam test needs the private
    // apply_layer; the public-surface tests live in tests/flatten.rs
    // and share tests/support.
    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            if header.set_path(name).is_err() {
                // Raw fallback for unsafe paths like "../escape" that
                // set_path rejects.
                let slot = &mut header.as_old_mut().name;
                *slot = [0; 100];
                let bytes = name.as_bytes();
                let len = bytes.len().min(slot.len() - 1);
                slot[..len].copy_from_slice(&bytes[..len]);
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn layer_source(name: &str, tar_bytes: Vec<u8>) -> LayerSource {
        LayerSource {
            name: name.to_string(),
            input: LayerInput::Reader(Box::new(Cursor::new(tar_bytes))),
        }
    }

    // Helper that mirrors Go's (nil, st, err) return: always returns stats
    // even on failure, with layers set upfront.
    fn flatten_capture_stats(
        layers: Vec<LayerSource>,
    ) -> (FlattenStats, Result<naedoko_stage::Tree, OstreeError>) {
        let total = layers.len();
        let mut tree = naedoko_stage::Tree::new();
        let mut stats = FlattenStats {
            layers: total,
            ..Default::default()
        };
        for layer in layers {
            let name = layer.name.clone();
            if let Err(e) = apply_layer(&mut tree, layer, &mut stats) {
                return (stats, Err(wrap_layer_err(e, name)));
            }
        }
        // On success fill surviving stats like flatten does
        let ts = tree.stats();
        stats.directories = ts.directories;
        stats.files = ts.files;
        stats.symlinks = ts.symlinks;
        stats.xattrs = ts.xattrs;
        for p in tree.paths() {
            if let Some(node) = tree.node(&p)
                && node.kind == naedoko_stage::NodeKind::File
            {
                stats.content_bytes += node.content.len() as u64;
            }
        }
        (stats, Ok(tree))
    }

    #[test]
    fn flatten_same_layer_whiteout_after_content_keeps_content() {
        // OCI layer.md: whiteouts affect lower layers only, regardless
        // of tar order. The same-layer file must survive the whiteout
        // that follows it in the archive.
        let tar = build_tar(&[("usr/bin/tool", b"data"), (".wh.usr", b"")]);
        let (.., res) = flatten_capture_stats(vec![layer_source("layer.tar", tar)]);
        let tree = res.unwrap();
        assert!(
            tree.has("/usr/bin/tool"),
            "same-layer content deleted by a later same-layer whiteout"
        );
    }

    #[test]
    fn flatten_same_layer_opaque_after_content_keeps_content() {
        let tar = build_tar(&[
            ("var/lib/x", b"data"),
            ("var/lib/.wh..wh..opq", b""),
            ("var/lib/y", b"data2"),
        ]);
        let (.., res) = flatten_capture_stats(vec![layer_source("layer.tar", tar)]);
        let tree = res.unwrap();
        assert!(tree.has("/var/lib/x"), "same-layer x hidden by opq");
        assert!(tree.has("/var/lib/y"), "same-layer y hidden by opq");
    }

    #[test]
    fn flatten_paths_same_layer_whiteout_after_content_keeps_content() {
        // The path-backed form re-opens the layer per pass; the OCI
        // same-layer semantics must hold there too.
        let dir = tempfile::tempdir().unwrap();
        let tar_path = dir.path().join("layer.tar");
        std::fs::write(
            &tar_path,
            build_tar(&[("usr/bin/tool", b"data"), (".wh.usr", b"")]),
        )
        .unwrap();
        let (tree, stats) = flatten_paths(&[&tar_path]).unwrap();
        assert!(
            tree.has("/usr/bin/tool"),
            "same-layer content deleted by a later same-layer whiteout"
        );
        assert_eq!(stats.layers, 1);
    }

    #[test]
    fn flatten_whiteout_still_deletes_lower_layer_content() {
        let base = build_tar(&[("usr/bin/tool", b"old"), ("usr/bin/keep", b"old")]);
        let top = build_tar(&[(".wh.usr", b"")]);
        let (.., res) = flatten_capture_stats(vec![
            layer_source("base.tar", base),
            layer_source("top.tar", top),
        ]);
        let tree = res.unwrap();
        assert!(
            !tree.has("/usr/bin/tool"),
            "lower-layer content must be deleted"
        );
        assert!(!tree.has("/usr/bin/keep"), "opq-like deletion missing");
    }

    #[test]
    fn flatten_mid_layer_failure_reports_full_layer_count() {
        let good = build_tar(&[("a", b"x")]);
        let bad = build_tar(&[("../escape", b"x")]);
        let layers = vec![
            layer_source("base.tar", good.clone()),
            layer_source("mid.tar", bad.clone()),
            layer_source("top.tar", good.clone()),
        ];
        let (stats, res) = flatten_capture_stats(layers);
        assert!(res.is_err(), "mid-layer unsafe path should error");
        assert_eq!(
            stats.layers, 3,
            "mid-layer failure should still report full layer count (Go parity: st.Layers = len(layerPaths) upfront)"
        );
        let Err(err) = res else {
            panic!("expected error")
        };
        let msg = err.to_string();
        assert!(
            msg.contains("mid.tar"),
            "error should name failing layer, got: {msg}"
        );
        assert!(
            msg.contains("../escape"),
            "error should name failing entry, got: {msg}"
        );

        // Also pin flatten_paths parity: create temp files for the same scenario
        let dir = tempfile::tempdir().unwrap();
        let p0 = dir.path().join("base.tar");
        let p1 = dir.path().join("mid.tar");
        let p2 = dir.path().join("top.tar");
        std::fs::write(&p0, &good).unwrap();
        std::fs::write(&p1, &bad).unwrap();
        std::fs::write(&p2, &good).unwrap();
        let res2 = flatten_paths(&[p0, p1, p2]);
        assert!(res2.is_err());
        let Err(err2) = res2 else {
            panic!("expected error")
        };
        let msg2 = err2.to_string();
        assert!(
            msg2.contains("mid.tar"),
            "flatten_paths error should name failing layer, got: {msg2}"
        );
    }

    #[test]
    fn flatten_mtime_nanos_round_trip() {
        // TDD: tar mtime 1798243200.123456789 survives flatten -> stage
        // The pax mtime value is "1798243200.123456789" per spec (u64 sec + u32 nsec).
        fn build_tar_with_pax_mtime(name: &str, data: &[u8], mtime_str: &str) -> Vec<u8> {
            let mut builder = tar::Builder::new(Vec::new());
            // PAX header for mtime
            let pax_line = {
                let kv = format!("mtime={mtime_str}");
                // PAX line is "<len> <kv>\n" where len includes the whole line
                let mut len = kv.len() + 3; // rough
                // Iterate to find correct len (pax spec: len is decimal chars + space + kv + newline)
                loop {
                    let candidate = format!("{len} {kv}\n");
                    if candidate.len() == len {
                        break candidate;
                    }
                    len = candidate.len();
                }
            };
            let mut pax_header = tar::Header::new_gnu();
            pax_header.set_entry_type(tar::EntryType::XHeader);
            pax_header.set_size(pax_line.len() as u64);
            pax_header.set_mode(0o644);
            pax_header.set_mtime(0);
            // Use a pax header path that tar crate will associate with next entry
            // The path for pax header is traditionally the next entry's path with PaxHeader prefix
            // We'll set path to empty; builder will handle
            pax_header.set_path("pax_header").unwrap();
            pax_header.set_cksum();
            builder.append(&pax_header, pax_line.as_bytes()).unwrap();
            // Now file entry with basic mtime (will be overridden by pax)
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(1798243200);
            header.set_path(name).unwrap();
            header.set_cksum();
            builder.append(&header, data).unwrap();
            builder.into_inner().unwrap()
        }
        let tar_bytes = build_tar_with_pax_mtime("usr/bin/test", b"hello", "1798243200.123456789");
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let node = tree.node("/usr/bin/test").expect("missing");
        assert_eq!(node.mtime_sec, 1798243200, "sec mismatch");
        assert_eq!(node.mtime_nsec, 123456789, "nsec truncation");
        // Also check directory mtime defaults to 0 if not created via pax? Our fixture creates dir via ensure_parents with 0.
        // For this file, its parent /usr/bin was auto-created with 0, which is expected.
    }

    #[test]
    fn flatten_hardlink_mtime_winner_is_target() {
        // Hardlink determinism: which member's mtime wins. Spec: composefs-oci reuses LeafId without updating leaf stat,
        // so the first regular file's mtime wins (target). Documented in flatten.rs: target's mtime wins.
        fn build_tar_with_two_entries() -> Vec<u8> {
            let mut builder = tar::Builder::new(Vec::new());
            let mut h1 = tar::Header::new_gnu();
            h1.set_entry_type(tar::EntryType::Regular);
            h1.set_size(7);
            h1.set_mode(0o644);
            h1.set_uid(0);
            h1.set_gid(0);
            h1.set_mtime(100);
            h1.set_path("orig.txt").unwrap();
            h1.set_cksum();
            builder.append(&h1, b"shared\n".as_slice()).unwrap();
            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(tar::EntryType::Link);
            h2.set_mode(0o644);
            h2.set_uid(0);
            h2.set_gid(0);
            h2.set_size(0);
            h2.set_mtime(200);
            h2.set_path("hard.txt").unwrap();
            // link_name for hardlink
            h2.set_link_name("orig.txt").unwrap();
            h2.set_cksum();
            builder.append(&h2, &[] as &[u8]).unwrap();
            builder.into_inner().unwrap()
        }
        let tar_bytes = build_tar_with_two_entries();
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let orig = tree.node("/orig.txt").unwrap();
        let hard = tree.node("/hard.txt").unwrap();
        assert_eq!(orig.mtime_sec, 100);
        assert_eq!(
            hard.mtime_sec, 100,
            "hardlink mtime should be target's 100, not header's 200"
        );
        assert_eq!(hard.mtime_nsec, 0);
        // Modes from hardlink header are preserved (per existing test), but mtime is target's.
        assert_eq!(hard.mode, 0o644);
    }

    #[test]
    fn flatten_directory_mtime_is_preserved() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1790000100);
        header.set_path("etc").unwrap();
        header.set_cksum();
        builder.append(&header, &[] as &[u8]).unwrap();
        let tar_bytes = builder.into_inner().unwrap();
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let node = tree.node("/etc").unwrap();
        assert_eq!(node.mtime_sec, 1790000100);
        assert_eq!(node.mtime_nsec, 0);
    }
}

//! Container layer flattener.
//!
//! Ports `internal/containerfs/flatten.go` behaviour: layer tars are replayed
//! onto a [`naedoko_stage::Tree`] with normalisation, PAX xattr extraction,
//! type-transition handling and stats accounting. The loader's gzip sniff is
//! reused via the shared `maybe_wrap_gzip` helper.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use crate::OstreeError;
use crate::load::{LayerSource, maybe_wrap_gzip};

/// Statistics for a flatten run.
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[must_use]
pub fn normalize_entry_name(name: &str) -> String {
    let mut n = name.to_string();
    while n.starts_with("./") {
        n = n[2..].to_string();
    }
    if n.ends_with('/') && !n.is_empty() {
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
fn pax_xattrs(
    entry: &mut tar::Entry<'_, Box<dyn Read>>,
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

fn apply_entry(
    tree: &mut naedoko_stage::Tree,
    header: &tar::Header,
    entry: &mut tar::Entry<'_, Box<dyn Read>>,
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
    let base = name.rsplit('/').next().unwrap_or(&name).to_string();
    let parent_rel = if let Some(idx) = name.rfind('/') {
        name[..idx].to_string()
    } else {
        String::new()
    };

    if entry_type == tar::EntryType::Char {
        let major = header.device_major().map_err(OstreeError::Io)?.unwrap_or(0) as i64;
        let minor = header.device_minor().map_err(OstreeError::Io)?.unwrap_or(0) as i64;
        if major == 0 && minor == 0 {
            return apply_whiteout(tree, &name, &base, &parent_rel, stats);
        }
    }
    if (entry_type == tar::EntryType::Regular || entry_type == tar::EntryType::Continuous)
        && base.starts_with(".wh.")
    {
        return apply_whiteout(tree, &name, &base, &parent_rel, stats);
    }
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
        let mode = header.mode().map_err(OstreeError::Io)?;
        let uid_raw = header.uid().map_err(OstreeError::Io)?;
        let gid_raw = header.gid().map_err(OstreeError::Io)?;
        let uid =
            u32::try_from(uid_raw).map_err(|_| OstreeError::UidOverflow { value: uid_raw })?;
        let gid =
            u32::try_from(gid_raw).map_err(|_| OstreeError::GidOverflow { value: gid_raw })?;
        let xattrs = pax_xattrs(entry)?;
        let abs = format!("/{name}");
        match target_node.kind {
            naedoko_stage::NodeKind::File => {
                replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::File);
                tree.upsert_file(
                    &abs,
                    target_node.content.clone(),
                    mode,
                    uid,
                    gid,
                    xattrs,
                    None,
                )
                .map_err(|e| OstreeError::InvalidTree {
                    reason: e.to_string(),
                })?;
            }
            naedoko_stage::NodeKind::Symlink => {
                replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::Symlink);
                tree.upsert_symlink(&abs, &target_node.target, uid, gid, xattrs, None)
                    .map_err(|e| OstreeError::InvalidTree {
                        reason: e.to_string(),
                    })?;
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

    let mode = header.mode().map_err(OstreeError::Io)?;
    let uid_raw = header.uid().map_err(OstreeError::Io)?;
    let gid_raw = header.gid().map_err(OstreeError::Io)?;
    let uid = u32::try_from(uid_raw).map_err(|_| OstreeError::UidOverflow { value: uid_raw })?;
    let gid = u32::try_from(gid_raw).map_err(|_| OstreeError::GidOverflow { value: gid_raw })?;
    let xattrs = pax_xattrs(entry)?;

    let abs = format!("/{name}");

    match entry_type {
        tar::EntryType::Directory => {
            replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::Directory);
            tree.upsert_directory(&abs, mode, uid, gid, xattrs)
                .map_err(|e| OstreeError::InvalidTree {
                    reason: e.to_string(),
                })?;
            Ok(())
        }
        tar::EntryType::Regular | tar::EntryType::Continuous => {
            let mut content = Vec::new();
            io::copy(entry, &mut content).map_err(OstreeError::Io)?;
            replace_if_type_differs(tree, &abs, naedoko_stage::NodeKind::File);
            tree.upsert_file(
                &abs,
                Arc::from(content.into_boxed_slice()),
                mode,
                uid,
                gid,
                xattrs,
                None,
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
            tree.upsert_symlink(&abs, &target, uid, gid, xattrs, None)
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

fn apply_layer(
    tree: &mut naedoko_stage::Tree,
    source: LayerSource,
    stats: &mut FlattenStats,
) -> Result<(), OstreeError> {
    let reader = maybe_wrap_gzip(source.reader)?;
    let mut archive = tar::Archive::new(reader);
    let entries = archive.entries().map_err(OstreeError::Io)?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(OstreeError::Io)?;
        let header = entry.header().clone();
        // Entry names that are not valid UTF-8 fail loudly here: Go
        // carried the raw bytes into the image, which the phase-5
        // loud-failure ruling replaces with a named error at the tar
        // boundary (recorded divergence; 5b validates only the outer
        // docker-save tar, not these inner layer tars).
        let raw_name = {
            let pb = entry.path_bytes();
            match std::str::from_utf8(&pb) {
                Ok(s) => s.to_string(),
                Err(_) => {
                    return Err(OstreeError::NonUtf8EntryName {
                        name: pb.into_owned(),
                    });
                }
            }
        };
        if let Err(e) = apply_entry(tree, &header, &mut entry, stats, &raw_name) {
            return Err(OstreeError::Entry {
                entry: raw_name.clone(),
                source: Box::new(e),
            });
        }
    }
    Ok(())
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
        directories: 0,
        files: 0,
        symlinks: 0,
        xattrs: 0,
        hardlinks: 0,
        whiteouts: 0,
        opaque_dirs: 0,
        content_bytes: 0,
    };
    for layer in layers {
        let name = layer.name.clone();
        if let Err(e) = apply_layer(&mut tree, layer, &mut stats) {
            match e {
                OstreeError::OpenLayer { .. } | OstreeError::Layer { .. } => return Err(e),
                other => {
                    return Err(OstreeError::Layer {
                        name,
                        source: Box::new(other),
                    });
                }
            }
        }
    }
    // Validate tree
    tree.validate().map_err(|e| OstreeError::InvalidTree {
        reason: e.to_string(),
    })?;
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
        layers: 0,
        directories: 0,
        files: 0,
        symlinks: 0,
        xattrs: 0,
        hardlinks: 0,
        whiteouts: 0,
        opaque_dirs: 0,
        content_bytes: 0,
    };
    stats.layers = layers.len();
    for path in layers {
        let path_ref = path.as_ref();
        let file = std::fs::File::open(path_ref).map_err(|e| OstreeError::OpenLayer {
            path: path_ref.display().to_string(),
            source: e,
        })?;
        let reader: Box<dyn Read> = Box::new(file);
        let source = LayerSource {
            name: path_ref.display().to_string(),
            reader,
        };
        if let Err(e) = apply_layer(&mut tree, source, &mut stats) {
            match e {
                OstreeError::OpenLayer { .. } | OstreeError::Layer { .. } => return Err(e),
                other => {
                    return Err(OstreeError::Layer {
                        name: path_ref.display().to_string(),
                        source: Box::new(other),
                    });
                }
            }
        }
    }
    tree.validate().map_err(|e| OstreeError::InvalidTree {
        reason: e.to_string(),
    })?;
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
    Ok((tree, stats))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use base64::Engine as _;
    use std::io::{Cursor, Write};

    struct TestEntry {
        name: String,
        data: Vec<u8>,
        mode: u32,
        uid: u64,
        gid: u64,
        entry_type: tar::EntryType,
        link_name: Option<String>,
        dev_major: Option<u32>,
        dev_minor: Option<u32>,
        pax: Vec<(String, Vec<u8>)>,
    }

    fn build_tar(entries: &[TestEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut builder = tar::Builder::new(&mut out);
        for e in entries {
            // If there are PAX records, write them as an XHeader before the entry.
            if !e.pax.is_empty() {
                let pax_refs: Vec<(&str, &[u8])> = e
                    .pax
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_slice()))
                    .collect();
                builder.append_pax_extensions(pax_refs).unwrap();
            }
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(e.entry_type);
            header.set_size(e.data.len() as u64);
            header.set_mode(e.mode);
            header.set_uid(e.uid);
            header.set_gid(e.gid);
            header.set_mtime(0);
            if let Some(link) = &e.link_name {
                // Use literal to keep verbatim
                header.set_link_name_literal(link.as_bytes()).unwrap();
            }
            if let Some(maj) = e.dev_major {
                header.set_device_major(maj).unwrap();
            }
            if let Some(min) = e.dev_minor {
                header.set_device_minor(min).unwrap();
            }
            if header.set_path(&e.name).is_err() {
                // Raw fallback for unsafe paths like "../escape" that set_path rejects.
                let slot = &mut header.as_old_mut().name;
                *slot = [0; 100];
                let bytes = e.name.as_bytes();
                let len = bytes.len().min(slot.len() - 1);
                slot[..len].copy_from_slice(&bytes[..len]);
            }
            header.set_cksum();
            builder.append(&header, e.data.as_slice()).unwrap();
        }
        builder.finish().unwrap();
        drop(builder);
        out
    }

    fn gzip_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn layer_source(name: &str, tar_bytes: Vec<u8>) -> LayerSource {
        LayerSource {
            name: name.to_string(),
            reader: Box::new(Cursor::new(tar_bytes)),
        }
    }

    fn reg(name: &str, data: &[u8]) -> TestEntry {
        TestEntry {
            name: name.to_string(),
            data: data.to_vec(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        }
    }

    fn dir(name: &str, mode: u32) -> TestEntry {
        TestEntry {
            name: name.to_string(),
            data: Vec::new(),
            mode,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Directory,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        }
    }

    fn sym(name: &str, target: &str) -> TestEntry {
        TestEntry {
            name: name.to_string(),
            data: Vec::new(),
            mode: 0o777,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Symlink,
            link_name: Some(target.to_string()),
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        }
    }

    fn chr(name: &str, maj: u32, min: u32) -> TestEntry {
        TestEntry {
            name: name.to_string(),
            data: Vec::new(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Char,
            link_name: None,
            dev_major: Some(maj),
            dev_minor: Some(min),
            pax: Vec::new(),
        }
    }

    fn hard(name: &str, target: &str) -> TestEntry {
        TestEntry {
            name: name.to_string(),
            data: Vec::new(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Link,
            link_name: Some(target.to_string()),
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        }
    }

    fn wht(name: &str) -> TestEntry {
        TestEntry {
            name: name.to_string(),
            data: Vec::new(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        }
    }

    #[test]
    fn flatten_single_layer() {
        let entries = vec![
            dir("usr/", 0o755),
            dir("usr/bin/", 0o755),
            TestEntry {
                name: "usr/bin/tool".to_string(),
                data: b"tool-bytes".to_vec(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Regular,
                link_name: None,
                dev_major: None,
                dev_minor: None,
                pax: Vec::new(),
            },
            TestEntry {
                name: "etc/motd".to_string(),
                data: b"hello\n".to_vec(),
                mode: 0o644,
                uid: 3,
                gid: 4,
                entry_type: tar::EntryType::Regular,
                link_name: None,
                dev_major: None,
                dev_minor: None,
                pax: Vec::new(),
            },
            sym("bin", "usr/bin"),
        ];
        let tar_bytes = build_tar(&entries);
        let (tree, stats) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        tree.validate().unwrap();
        let n = tree.node("/etc/motd").expect("/etc/motd missing");
        assert_eq!(n.kind, naedoko_stage::NodeKind::File);
        assert_eq!(n.content.as_ref(), b"hello\n");
        assert_eq!(n.mode, 0o644);
        assert_eq!(n.uid, 3);
        assert_eq!(n.gid, 4);
        let l = tree.node("/bin").expect("/bin missing");
        assert_eq!(l.kind, naedoko_stage::NodeKind::Symlink);
        assert_eq!(l.target, "usr/bin");
        assert_eq!(stats.files, 2);
        assert_eq!(stats.directories, 4);
        assert_eq!(stats.symlinks, 1);
    }

    #[test]
    fn flatten_later_layer_overrides() {
        let base = build_tar(&[reg("etc/config", b"old")]);
        let top = build_tar(&[TestEntry {
            name: "etc/config".to_string(),
            data: b"new".to_vec(),
            mode: 0o600,
            uid: 7,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        }]);
        let (tree, _) =
            flatten(vec![layer_source("base", base), layer_source("top", top)]).unwrap();
        let n = tree.node("/etc/config").unwrap();
        assert_eq!(n.content.as_ref(), b"new");
        assert_eq!(n.mode, 0o600);
        assert_eq!(n.uid, 7);
    }

    #[test]
    fn flatten_dot_slash_prefix() {
        let tar_bytes = build_tar(&[reg("./usr/./x", b"y")]);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        assert!(
            tree.has("/usr/x"),
            "./-prefixed entry not normalized to /usr/x"
        );
    }

    #[test]
    fn flatten_dir_metadata_last_layer_wins() {
        let base = build_tar(&[dir("srv/", 0o755), dir("srv/data/", 0o700)]);
        let top = build_tar(&[dir("srv/data/", 0o755)]);
        let (tree, _) =
            flatten(vec![layer_source("base", base), layer_source("top", top)]).unwrap();
        let n = tree.node("/srv/data").unwrap();
        assert_eq!(n.mode, 0o755, "/srv/data mode = {:o}, want 0755", n.mode);
    }

    #[test]
    fn flatten_type_transitions() {
        let base = build_tar(&[
            dir("a/", 0o755),
            reg("a/child", b"c"),
            reg("b", b"file-b"),
            sym("c", "b"),
        ]);
        let top = build_tar(&[
            reg("a", b"a-is-now-a-file"),
            dir("b/", 0o755),
            reg("b/inner", b"i"),
            reg("c", b"c-is-now-a-file"),
            sym("d", "b"),
            reg("d", b"d-is-now-a-file"),
        ]);
        let (tree, _) =
            flatten(vec![layer_source("base", base), layer_source("top", top)]).unwrap();
        tree.validate().unwrap();
        let n = tree.node("/a").unwrap();
        assert_eq!(n.kind, naedoko_stage::NodeKind::File);
        assert_eq!(n.content.as_ref(), b"a-is-now-a-file");
        assert!(!tree.has("/a/child"), "/a/child survived dir->file");
        let n = tree.node("/b").unwrap();
        assert_eq!(n.kind, naedoko_stage::NodeKind::Directory);
        assert!(tree.has("/b/inner"));
        let n = tree.node("/c").unwrap();
        assert_eq!(n.kind, naedoko_stage::NodeKind::File);
        let n = tree.node("/d").unwrap();
        assert_eq!(n.kind, naedoko_stage::NodeKind::File);
    }

    #[test]
    fn flatten_pax_xattrs() {
        let capability =
            b"\x01\x00\x00\x02\x00\x14\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let entries = vec![TestEntry {
            name: "usr/bin/ping".to_string(),
            data: b"x".to_vec(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: vec![(
                "SCHILY.xattr.security.capability".to_string(),
                capability.to_vec(),
            )],
        }];
        let tar_bytes = build_tar(&entries);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let n = tree.node("/usr/bin/ping").unwrap();
        assert_eq!(n.xattrs.get("security.capability").unwrap(), capability);
    }

    #[test]
    fn flatten_pax_xattrs_on_dir_and_symlink() {
        let entries = vec![
            TestEntry {
                name: "srv/".to_string(),
                data: Vec::new(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Directory,
                link_name: None,
                dev_major: None,
                dev_minor: None,
                pax: vec![("SCHILY.xattr.user.marker".to_string(), b"dir".to_vec())],
            },
            TestEntry {
                name: "srv/link".to_string(),
                data: Vec::new(),
                mode: 0o777,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Symlink,
                link_name: Some("target".to_string()),
                dev_major: None,
                dev_minor: None,
                pax: vec![("SCHILY.xattr.user.marker".to_string(), b"sym".to_vec())],
            },
        ];
        let tar_bytes = build_tar(&entries);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let d = tree.node("/srv").unwrap();
        assert_eq!(d.xattrs.get("user.marker").unwrap(), b"dir");
        let s = tree.node("/srv/link").unwrap();
        assert_eq!(s.xattrs.get("user.marker").unwrap(), b"sym");
    }

    /// Builds a one-entry tar whose name field carries raw bytes, for
    /// fixtures the `tar` builder refuses (non-UTF-8 names).
    fn build_tar_raw_name(entry: &TestEntry, raw_name: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut builder = tar::Builder::new(&mut out);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry.entry_type);
        header.set_size(entry.data.len() as u64);
        header.set_mode(entry.mode);
        header.set_uid(entry.uid);
        header.set_gid(entry.gid);
        header.set_mtime(0);
        let slot = &mut header.as_old_mut().name;
        *slot = [0; 100];
        let len = raw_name.len().min(slot.len() - 1);
        slot[..len].copy_from_slice(&raw_name[..len]);
        header.set_cksum();
        builder.append(&header, entry.data.as_slice()).unwrap();
        builder.finish().unwrap();
        drop(builder);
        out
    }

    #[test]
    fn flatten_rejects_non_utf8_entry_name() {
        // Go carried the raw bytes into the image; the loud-failure
        // ruling for the tar boundary turns non-UTF-8 entry names into
        // a named error (recorded divergence). 5b validates the outer
        // docker-save tar; these inner layer tars are validated here.
        let e = reg("placeholder", b"x");
        let tar_bytes = build_tar_raw_name(&e, b"etc\xff/passwd");
        let err = match flatten(vec![layer_source("l.tar", tar_bytes)]) {
            Ok(_) => panic!("non-UTF-8 entry name accepted"),
            Err(e) => e,
        };
        assert!(
            matches!(&err, OstreeError::Layer { source, .. }
                if matches!(&**source, OstreeError::NonUtf8EntryName { .. })),
            "got {err:?}"
        );
    }

    #[test]
    fn flatten_gzip_layer() {
        let tar_bytes = build_tar(&[reg("etc/hostname", b"host\n")]);
        let gz_bytes = gzip_compress(&tar_bytes);
        let (tree, _) = flatten(vec![layer_source("l.tar.gz", gz_bytes)]).unwrap();
        let n = tree.node("/etc/hostname").unwrap();
        assert_eq!(n.content.as_ref(), b"host\n");
    }

    #[test]
    fn flatten_rejects_unsafe_paths() {
        for name in ["../escape", "/absolute", "a/../../b"] {
            let tar_bytes = build_tar(&[reg(name, b"x")]);
            let res = flatten(vec![layer_source("l.tar", tar_bytes)]);
            assert!(res.is_err(), "unsafe path {name:?} accepted");
        }
    }

    #[test]
    fn flatten_empty_name_skipped() {
        let entries = vec![
            TestEntry {
                name: "./".to_string(),
                data: Vec::new(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Directory,
                link_name: None,
                dev_major: None,
                dev_minor: None,
                pax: Vec::new(),
            },
            dir("usr/", 0o755),
            reg("usr/x", b"x"),
        ];
        let tar_bytes = build_tar(&entries);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        assert!(tree.has("/usr/x"), "/usr/x missing despite './' root entry");
    }

    #[test]
    fn flatten_layer_not_found() {
        let p = std::path::PathBuf::from("/nonexistent/path/missing.tar");
        let res = flatten_paths(std::slice::from_ref(&p));
        assert!(res.is_err(), "missing layer accepted");
        match res {
            Ok(_) => panic!("expected error"),
            Err(OstreeError::OpenLayer { path, .. }) => assert!(path.contains("missing")),
            Err(other) => panic!("expected OpenLayer, got {other:?}"),
        }
    }

    #[test]
    fn flatten_devices_are_errors() {
        let cases = vec![
            chr("dev/node", 1, 3),
            TestEntry {
                name: "dev/blk".to_string(),
                data: Vec::new(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Block,
                link_name: None,
                dev_major: Some(8),
                dev_minor: Some(0),
                pax: Vec::new(),
            },
            TestEntry {
                name: "dev/fifo".to_string(),
                data: Vec::new(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Fifo,
                link_name: None,
                dev_major: None,
                dev_minor: None,
                pax: Vec::new(),
            },
        ];
        for e in cases {
            let tar_bytes = build_tar(std::slice::from_ref(&e));
            let res = flatten(vec![layer_source("l.tar", tar_bytes)]);
            assert!(res.is_err(), "device entry {:?} accepted", e.name);
        }
    }

    #[test]
    fn flatten_libarchive_xattrs() {
        // LIBARCHIVE base64 with and without b64: prefix, invalid base64 fallback, empty names skip.
        let valid_b64 = base64::engine::general_purpose::STANDARD.encode(b"hello");
        let invalid_b64 = "!!! not base64 !!!";
        let entries = vec![TestEntry {
            name: "a".to_string(),
            data: b"x".to_vec(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: vec![
                (
                    "LIBARCHIVE.xattr.user.valid".to_string(),
                    valid_b64.as_bytes().to_vec(),
                ),
                (
                    "LIBARCHIVE.xattr.user.prefixed".to_string(),
                    format!("b64:{valid_b64}").as_bytes().to_vec(),
                ),
                (
                    "LIBARCHIVE.xattr.user.invalid".to_string(),
                    invalid_b64.as_bytes().to_vec(),
                ),
                (
                    "LIBARCHIVE.xattr.user.spaced".to_string(),
                    format!(" {valid_b64} ").into_bytes(),
                ),
                ("LIBARCHIVE.xattr.".to_string(), b"skip".to_vec()),
                ("SCHILY.xattr.".to_string(), b"skip2".to_vec()),
            ],
        }];
        let tar_bytes = build_tar(&entries);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let n = tree.node("/a").unwrap();
        assert_eq!(n.xattrs.get("user.valid").unwrap(), b"hello");
        assert_eq!(n.xattrs.get("user.prefixed").unwrap(), b"hello");
        assert_eq!(
            n.xattrs.get("user.invalid").unwrap(),
            invalid_b64.as_bytes()
        );
        // Go's StdEncoding rejects whitespace: a padded value falls back
        // to the raw record bytes instead of decoding.
        assert_eq!(
            n.xattrs.get("user.spaced").unwrap(),
            format!(" {valid_b64} ").as_bytes()
        );
        assert!(!n.xattrs.contains_key(""), "empty name should be skipped");
    }

    #[test]
    fn flatten_entry_name_in_unsafe_path_error() {
        let tar_bytes = build_tar(&[reg("../escape", b"x")]);
        let Err(err) = flatten(vec![layer_source("base.tar", tar_bytes)]) else {
            panic!("expected error");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("../escape"),
            "unsafe-path error should carry entry name, got: {msg}"
        );
        assert!(
            msg.contains("base.tar"),
            "unsafe-path error should carry layer name, got: {msg}"
        );
    }

    #[test]
    fn flatten_entry_name_in_device_error() {
        let tar_bytes = build_tar(&[chr("dev/node", 1, 3)]);
        let Err(err) = flatten(vec![layer_source("layer0.tar", tar_bytes)]) else {
            panic!("expected error");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("dev/node"),
            "device error should carry entry name, got: {msg}"
        );
        assert!(
            msg.contains("layer0.tar"),
            "device error should carry layer name, got: {msg}"
        );
    }

    #[test]
    fn flatten_entry_name_in_unsupported_type_error() {
        let tar_bytes = build_tar(&[TestEntry {
            name: "weird".to_string(),
            data: Vec::new(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::new(b'A'),
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        }]);
        let Err(err) = flatten(vec![layer_source("l.tar", tar_bytes)]) else {
            panic!("expected error");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("weird"),
            "unsupported-type error should carry entry name, got: {msg}"
        );
        assert!(
            msg.contains("l.tar"),
            "unsupported-type error should carry layer name, got: {msg}"
        );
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
            directories: 0,
            files: 0,
            symlinks: 0,
            xattrs: 0,
            hardlinks: 0,
            whiteouts: 0,
            opaque_dirs: 0,
            content_bytes: 0,
        };
        for layer in layers {
            let name = layer.name.clone();
            if let Err(e) = apply_layer(&mut tree, layer, &mut stats) {
                let err = match e {
                    OstreeError::OpenLayer { .. } | OstreeError::Layer { .. } => e,
                    other => OstreeError::Layer {
                        name,
                        source: Box::new(other),
                    },
                };
                return (stats, Err(err));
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
        (stats.clone(), Ok(tree))
    }

    #[test]
    fn flatten_mid_layer_failure_reports_full_layer_count() {
        let good = build_tar(&[reg("a", b"x")]);
        let bad = build_tar(&[reg("../escape", b"x")]);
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

    // --- Task 8: whiteouts and hardlinks ---

    #[test]
    fn flatten_whiteout_deletes() {
        let base = build_tar(&[
            dir("var/lib/", 0o755),
            reg("var/lib/keep", b"k"),
            reg("var/lib/gone", b"g"),
            dir("var/lib/sub/", 0o755),
            reg("var/lib/sub/deep", b"d"),
        ]);
        let top = build_tar(&[
            wht("var/lib/.wh.gone"),
            wht("var/lib/.wh.sub"),
            wht("var/lib/.wh.never-existed"),
        ]);
        let (tree, _) = flatten(vec![
            layer_source("base.tar", base),
            layer_source("top.tar", top),
        ])
        .unwrap();
        assert!(
            tree.has("/var/lib/keep"),
            "/var/lib/keep deleted by whiteout"
        );
        for p in ["/var/lib/gone", "/var/lib/sub", "/var/lib/sub/deep"] {
            assert!(!tree.has(p), "{p} survived its whiteout");
        }
        assert!(
            !tree.has("/var/lib/.wh.never-existed") && !tree.has("/var/lib/.wh.gone"),
            "whiteout marker files leaked into the tree"
        );
    }

    #[test]
    fn flatten_whiteout_deletes_symlink() {
        let base = build_tar(&[sym("usr/bin/python", "python3")]);
        let top = build_tar(&[wht("usr/bin/.wh.python")]);
        let (tree, _) = flatten(vec![
            layer_source("base.tar", base),
            layer_source("top.tar", top),
        ])
        .unwrap();
        assert!(
            !tree.has("/usr/bin/python"),
            "symlink survived its whiteout"
        );
        assert!(
            tree.has("/usr/bin"),
            "parent directory removed by the whiteout"
        );
    }

    #[test]
    fn flatten_opaque_dir() {
        let base = build_tar(&[
            dir("opt/app/", 0o755),
            reg("opt/app/lower1", b"1"),
            reg("opt/app/lower2", b"2"),
        ]);
        let top = build_tar(&[
            dir("opt/app/", 0o755),
            wht("opt/app/.wh..wh..opq"),
            reg("opt/app/upper", b"3"),
        ]);
        let (tree, _) = flatten(vec![
            layer_source("base.tar", base),
            layer_source("top.tar", top),
        ])
        .unwrap();
        for p in ["/opt/app/lower1", "/opt/app/lower2"] {
            assert!(!tree.has(p), "{p} survived the opaque marker");
        }
        assert!(
            tree.has("/opt/app/upper"),
            "/opt/app/upper missing (same-layer entry after opaque marker)"
        );
        assert!(tree.has("/opt/app"), "opaque directory itself missing");
    }

    #[test]
    fn flatten_opaque_marker_on_missing_dir() {
        let top = build_tar(&[
            wht("opt/new/.wh..wh..opq"),
            dir("opt/new/", 0o755),
            reg("opt/new/file", b"x"),
        ]);
        let (tree, _) = flatten(vec![layer_source("top.tar", top)]).unwrap();
        assert!(
            tree.has("/opt/new") && tree.has("/opt/new/file"),
            "directory or file lost to an opaque marker on a missing directory"
        );
    }

    #[test]
    fn flatten_legacy_char_device_whiteout() {
        let base = build_tar(&[reg("etc/old", b"x")]);
        let top = build_tar(&[chr("etc/old", 0, 0)]);
        let (tree, _) = flatten(vec![
            layer_source("base.tar", base),
            layer_source("top.tar", top),
        ])
        .unwrap();
        assert!(
            !tree.has("/etc/old"),
            "legacy char-device whiteout did not delete /etc/old"
        );
    }

    #[test]
    fn flatten_directory_named_wh_is_not_whiteout() {
        let tar_bytes = build_tar(&[dir(".wh.foo/", 0o755), dir("a/.wh.bar/", 0o755)]);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        assert!(
            tree.has("/.wh.foo"),
            "directory .wh.foo should be stored literally"
        );
        assert!(
            tree.has("/a/.wh.bar"),
            "directory a/.wh.bar should be stored literally"
        );
        let n = tree.node("/.wh.foo").unwrap();
        assert_eq!(n.kind, naedoko_stage::NodeKind::Directory);
    }

    #[test]
    fn flatten_whiteout_empty_target_is_error() {
        let tar_bytes = build_tar(&[wht("a/.wh.")]);
        let res = flatten(vec![layer_source("l.tar", tar_bytes)]);
        assert!(res.is_err(), "whiteout with empty target accepted");
    }

    #[test]
    fn flatten_whiteout_removes_absent_is_silent() {
        let base = build_tar(&[reg("a/file", b"x")]);
        let top = build_tar(&[wht("a/.wh.nonexistent")]);
        let (tree, _) = flatten(vec![
            layer_source("base.tar", base),
            layer_source("top.tar", top),
        ])
        .unwrap();
        assert!(
            tree.has("/a/file"),
            "existing file removed by unrelated whiteout"
        );
        assert!(!tree.has("/a/.wh.nonexistent"), "whiteout marker leaked");
    }

    #[test]
    fn flatten_hardlink() {
        let layer = build_tar(&[
            dir("usr/share/doc/", 0o755),
            reg("usr/share/doc/copying", b"license-text"),
            hard("usr/share/doc/pkg/COPYING", "usr/share/doc/copying"),
        ]);
        let (tree, stats) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
        let a = tree
            .node("/usr/share/doc/copying")
            .expect("copying missing");
        let b = tree
            .node("/usr/share/doc/pkg/COPYING")
            .expect("hardlink endpoint missing");
        assert_eq!(
            a.content.as_ref(),
            b.content.as_ref(),
            "hardlink content differs"
        );
        assert!(
            std::sync::Arc::ptr_eq(&a.content, &b.content),
            "hardlink content is not shared"
        );
        assert_eq!(
            stats.hardlinks, 1,
            "stats.Hardlinks = {}, want 1",
            stats.hardlinks
        );
    }

    #[test]
    fn flatten_hardlink_chain() {
        let layer = build_tar(&[
            dir("usr/share/", 0o755),
            reg("usr/share/a", b"shared"),
            hard("usr/share/b", "usr/share/a"),
            hard("usr/share/c", "usr/share/b"),
        ]);
        let (tree, stats) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
        let a = tree.node("/usr/share/a").unwrap();
        let b = tree.node("/usr/share/b").unwrap();
        let c = tree.node("/usr/share/c").unwrap();
        assert!(std::sync::Arc::ptr_eq(&a.content, &b.content));
        assert!(std::sync::Arc::ptr_eq(&b.content, &c.content));
        assert_eq!(
            stats.hardlinks, 2,
            "stats.Hardlinks = {}, want 2",
            stats.hardlinks
        );
    }

    #[test]
    fn flatten_hardlink_dot_slash_linkname() {
        let layer = build_tar(&[reg("usr/x", b"v"), hard("usr/y", "./usr/x")]);
        let (tree, _) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
        let y = tree.node("/usr/y").expect("/usr/y missing");
        assert_eq!(y.kind, naedoko_stage::NodeKind::File);
        assert_eq!(y.content.as_ref(), b"v");
    }

    #[test]
    fn flatten_hardlink_to_symlink() {
        let layer = build_tar(&[
            dir("usr/bin/", 0o755),
            sym(
                "sysroot/ostree/repo/objects/e4/obj.file",
                "xtables-nft-multi",
            ),
            hard(
                "usr/bin/ip6tables-nft-save",
                "sysroot/ostree/repo/objects/e4/obj.file",
            ),
        ]);
        let (tree, stats) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
        let s = tree
            .node("/usr/bin/ip6tables-nft-save")
            .expect("/usr/bin/ip6tables-nft-save missing");
        assert_eq!(s.kind, naedoko_stage::NodeKind::Symlink);
        assert_eq!(s.target, "xtables-nft-multi");
        assert_eq!(
            stats.hardlinks, 1,
            "stats.Hardlinks = {}, want 1",
            stats.hardlinks
        );
    }

    #[test]
    fn flatten_hardlink_ownership_and_xattrs() {
        let cap =
            b"\x01\x00\x00\x02\x00\x14\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let layer = build_tar(&[reg("usr/share/doc/copying", b"license-text"), {
            let mut e = hard("usr/share/doc/pkg/COPYING", "usr/share/doc/copying");
            e.mode = 0o600;
            e.uid = 1000;
            e.gid = 1001;
            e.pax = vec![("SCHILY.xattr.security.capability".to_string(), cap.to_vec())];
            e
        }]);
        let (tree, _) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
        let b = tree.node("/usr/share/doc/pkg/COPYING").unwrap();
        assert_eq!(b.mode, 0o600);
        assert_eq!(b.uid, 1000);
        assert_eq!(b.gid, 1001);
        assert_eq!(b.xattrs.get("security.capability").unwrap(), cap);
        // Symlink variant
        let layer2 = build_tar(&[sym("orig", "target1"), {
            let mut e = hard("alias", "orig");
            e.uid = 7;
            e.gid = 8;
            e.pax = vec![("SCHILY.xattr.user.marker".to_string(), b"sym".to_vec())];
            e
        }]);
        let (tree2, _) = flatten(vec![layer_source("l2.tar", layer2)]).unwrap();
        let alias = tree2.node("/alias").unwrap();
        assert_eq!(alias.kind, naedoko_stage::NodeKind::Symlink);
        assert_eq!(alias.target, "target1");
        assert_eq!(alias.uid, 7);
        assert_eq!(alias.gid, 8);
        assert_eq!(alias.xattrs.get("user.marker").unwrap(), b"sym");
    }

    #[test]
    fn flatten_dangling_hardlink_is_error() {
        let layer = build_tar(&[hard("a", "missing-target")]);
        let res = flatten(vec![layer_source("l.tar", layer)]);
        assert!(res.is_err(), "dangling hardlink accepted");
        let msg = match res {
            Ok(_) => panic!("expected error"),
            Err(e) => e.to_string(),
        };
        assert!(
            msg.contains("does not exist") || msg.contains("data entry must come first"),
            "dangling hardlink error should mention missing target, got: {msg}"
        );
    }

    #[test]
    fn flatten_hardlink_to_directory_is_error() {
        let layer = build_tar(&[dir("usr/share/", 0o755), hard("usr/alias", "usr/share")]);
        let res = flatten(vec![layer_source("l.tar", layer)]);
        assert!(res.is_err(), "hardlink to a directory accepted");
    }

    #[test]
    fn flatten_hardlink_invalid_target_is_error() {
        for bad in ["/absolute", "../escape", "a//b", "a/./b", ""] {
            let layer = build_tar(&[reg("src", b"x"), hard("dst", bad)]);
            let res = flatten(vec![layer_source("l.tar", layer)]);
            assert!(res.is_err(), "hardlink with target {bad:?} accepted");
        }
    }

    #[test]
    fn flatten_stats_counters() {
        let base = build_tar(&[
            dir("a/", 0o755),
            reg("a/one", b"1"),
            reg("a/two", b"22"),
            reg("gone", b"333"),
        ]);
        let mid = build_tar(&[
            wht("a/.wh.one"),
            wht(".wh.gone"),
            wht("a/.wh..wh..opq"),
            reg("a/three", b"4444"),
        ]);
        let top = build_tar(&[reg("b", b"55555"), hard("b-link", "b")]);
        let (_, stats) = flatten(vec![
            layer_source("base.tar", base),
            layer_source("mid.tar", mid),
            layer_source("top.tar", top),
        ])
        .unwrap();
        assert_eq!(stats.layers, 3, "stats.Layers = {}, want 3", stats.layers);
        assert_eq!(
            stats.whiteouts, 2,
            "stats.Whiteouts = {}, want 2",
            stats.whiteouts
        );
        assert_eq!(
            stats.opaque_dirs, 1,
            "stats.OpaqueDirs = {}, want 1",
            stats.opaque_dirs
        );
        assert_eq!(
            stats.hardlinks, 1,
            "stats.Hardlinks = {}, want 1",
            stats.hardlinks
        );
        assert_eq!(
            stats.content_bytes, 14,
            "stats.ContentBytes = {}, want 14",
            stats.content_bytes
        );
        assert_eq!(stats.files, 3, "stats.Files = {}, want 3", stats.files);
    }

    fn long_target_path() -> String {
        // 112-char path exceeding 100-byte ustar linkname field; triggers PAX
        // linkpath or GNU K. Use a realistic deep path similar to the
        // fedora-bootc evidence (108-char hardlink target in PAX).
        format!("usr/share/doc/{}/COPYING", "a".repeat(80))
    }

    fn build_long_regular_and_hardlink_gnu(long_path: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut builder = tar::Builder::new(&mut out);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(b"license-text".len() as u64);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(0);
        builder
            .append_data(&mut hdr, long_path, b"license-text".as_slice())
            .unwrap();
        let mut hdr2 = tar::Header::new_gnu();
        hdr2.set_entry_type(tar::EntryType::Link);
        hdr2.set_size(0);
        hdr2.set_mode(0o644);
        hdr2.set_uid(0);
        hdr2.set_gid(0);
        hdr2.set_mtime(0);
        builder
            .append_link(&mut hdr2, "short/link", long_path)
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        out
    }

    fn build_long_regular_and_hardlink_pax(long_path: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut builder = tar::Builder::new(&mut out);
        // Regular file via GNU long-name handling (path >100 handled by builder).
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(b"license-text".len() as u64);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(0);
        builder
            .append_data(&mut hdr, long_path, b"license-text".as_slice())
            .unwrap();
        // Hardlink with explicit PAX linkpath record.
        builder
            .append_pax_extensions([("linkpath", long_path.as_bytes())])
            .unwrap();
        let mut hdr2 = tar::Header::new_gnu();
        hdr2.set_entry_type(tar::EntryType::Link);
        hdr2.set_size(0);
        hdr2.set_mode(0o644);
        hdr2.set_uid(0);
        hdr2.set_gid(0);
        hdr2.set_mtime(0);
        hdr2.set_path("short/link-pax").unwrap();
        hdr2.set_cksum();
        builder.append(&hdr2, std::io::empty()).unwrap();
        builder.finish().unwrap();
        drop(builder);
        out
    }

    fn build_long_symlink_gnu(long_target: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut builder = tar::Builder::new(&mut out);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(0);
        builder
            .append_link(&mut hdr, "short/sym", long_target)
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        out
    }

    fn build_long_symlink_pax(long_target: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut builder = tar::Builder::new(&mut out);
        builder
            .append_pax_extensions([("linkpath", long_target.as_bytes())])
            .unwrap();
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(0);
        hdr.set_path("short/sym-pax").unwrap();
        hdr.set_cksum();
        builder.append(&hdr, std::io::empty()).unwrap();
        builder.finish().unwrap();
        drop(builder);
        out
    }

    #[test]
    fn flatten_hardlink_long_target_gnu() {
        let long = long_target_path();
        assert!(long.len() > 100, "long target must exceed 100 chars");
        let tar_bytes = build_long_regular_and_hardlink_gnu(&long);
        let (tree, stats) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let a = tree.node(&format!("/{long}")).expect("long file missing");
        let b = tree.node("/short/link").expect("hardlink missing");
        assert_eq!(
            a.content.as_ref(),
            b.content.as_ref(),
            "hardlink content differs"
        );
        assert!(
            std::sync::Arc::ptr_eq(&a.content, &b.content),
            "hardlink content not shared"
        );
        assert_eq!(stats.hardlinks, 1);
    }

    #[test]
    fn flatten_hardlink_long_target_pax() {
        let long = long_target_path();
        assert!(long.len() > 100);
        let tar_bytes = build_long_regular_and_hardlink_pax(&long);
        let (tree, stats) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let a = tree.node(&format!("/{long}")).unwrap();
        let b = tree.node("/short/link-pax").expect("pax hardlink missing");
        assert_eq!(a.content.as_ref(), b.content.as_ref());
        assert!(std::sync::Arc::ptr_eq(&a.content, &b.content));
        assert_eq!(stats.hardlinks, 1);
    }

    #[test]
    fn flatten_symlink_long_target_gnu() {
        let long = long_target_path();
        assert!(long.len() > 100);
        let tar_bytes = build_long_symlink_gnu(&long);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let n = tree.node("/short/sym").expect("symlink missing");
        assert_eq!(n.kind, naedoko_stage::NodeKind::Symlink);
        assert_eq!(n.target, long, "symlink target truncated");
    }

    #[test]
    fn flatten_symlink_long_target_pax() {
        let long = long_target_path();
        assert!(long.len() > 100);
        let tar_bytes = build_long_symlink_pax(&long);
        let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
        let n = tree.node("/short/sym-pax").expect("pax symlink missing");
        assert_eq!(n.kind, naedoko_stage::NodeKind::Symlink);
        assert_eq!(n.target, long, "pax symlink target truncated");
    }
}

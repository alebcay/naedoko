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

use crate::decompress::OstreeError;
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

/// Normalises a tar entry name into a relative path.
///
/// Repeated `./` prefixes and one trailing `/` are stripped; `.` alone becomes
/// empty; `/.`-segments and `//` collapse only when present.
pub(crate) fn normalize_entry_name(name: &str) -> String {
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
pub(crate) fn valid_rel_path(p: &str) -> bool {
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
            // LIBARCHIVE base64 handling: optional b64: prefix, standard alphabet,
            // fallback to raw record bytes when decoding fails.
            let value_str = String::from_utf8_lossy(&value_bytes);
            let enc = value_str.strip_prefix("b64:").unwrap_or(&value_str);
            let decoded =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, enc.trim());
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

fn apply_entry(
    tree: &mut naedoko_stage::Tree,
    header: &tar::Header,
    entry: &mut tar::Entry<'_, Box<dyn Read>>,
    _stats: &mut FlattenStats,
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
    // Whiteout and hardlink arms are stubbed to error in part one; part two fills them.
    // Detect whiteout markers early like Go's applyEntry.
    let base = name.rsplit('/').next().unwrap_or(&name);
    if entry_type == tar::EntryType::Char {
        let major = header.device_major().map_err(OstreeError::Io)?.unwrap_or(0) as i64;
        let minor = header.device_minor().map_err(OstreeError::Io)?.unwrap_or(0) as i64;
        if major == 0 && minor == 0 {
            return Err(OstreeError::UnsupportedEntryType {
                kind: "whiteout (stub)".to_string(),
            });
        }
    }
    if (entry_type == tar::EntryType::Regular || entry_type == tar::EntryType::Continuous)
        && base.starts_with(".wh.")
    {
        return Err(OstreeError::UnsupportedEntryType {
            kind: "whiteout (stub)".to_string(),
        });
    }
    if entry_type == tar::EntryType::Link {
        return Err(OstreeError::UnsupportedEntryType {
            kind: "hardlink (stub)".to_string(),
        });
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
            let target = header
                .link_name_bytes()
                .map(|c| String::from_utf8_lossy(&c).into_owned())
                .unwrap_or_default();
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
        let raw_name = {
            let pb = entry.path_bytes();
            String::from_utf8_lossy(&pb).into_owned()
        };
        // Need to handle PAX xattrs extraction after we have raw_name but before consuming entry.
        // pax_xattrs needs mutable entry; we will do it inside apply_entry.
        // However we already cloned header; apply_entry will re-extract pax.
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
/// upsert.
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
/// wrapped with the layer path for context.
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
}

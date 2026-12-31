//! Layer loading and object store assembly.
//!
//! The Go loader scans each tar layer for `objects/<aa>/<bbbb...>.<ext>`
//! entries, collects config `mode=` lines, and fills five parallel maps.
//! This module performs the same scan over generic readers, storing the
//! result in one `BTreeMap` keyed by [`ObjectId`]. Behaviour mirrors
//! `internal/ostree/loader.go`: cleaning, hex validation, last-writer-wins,
//! verbatim hash storage, config handling, mode masking, uid/gid
//! overflow as a loud failure, gzip sniffing, and uncapped `.file`
//! payloads.
#![allow(dead_code)] // demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::OstreeError;
use crate::store::{Object, ObjectId, ObjectKind, ObjectStore, RepoMode};

/// How a layer's bytes reach the fold.
///
/// Path sources re-open the file for each fold pass, so no layer bytes
/// are buffered; reader sources are single-shot and are buffered once.
///
/// Fuzz entry surface consumed by the crate's `flatten` fuzz target and
/// its own roundtrip tests. Production enters through
/// [`load_object_store_paths`] and [`flatten_paths`] with paths.
pub enum LayerInput {
    /// Re-open the file per pass (production form; no buffering).
    Path(PathBuf),
    /// Buffer the reader once, then a cursor per pass (fuzz form).
    Reader(Box<dyn Read>),
}

/// A layer source: a name for diagnostics and its input form.
///
/// Fuzz entry surface consumed by the crate's `flatten` fuzz target and
/// its own roundtrip tests. Production enters through
/// [`load_object_store_paths`].
pub struct LayerSource {
    /// Layer name used in error messages.
    pub name: String,
    /// The path or reader form.
    pub input: LayerInput,
}

impl LayerSource {
    /// Creates a buffered layer source from a single-shot reader.
    ///
    /// Fuzz entry surface alongside [`LayerSource`] itself.
    pub fn new(name: impl Into<String>, reader: Box<dyn Read>) -> Self {
        Self {
            name: name.into(),
            input: LayerInput::Reader(reader),
        }
    }

    /// Creates a path-backed layer source that re-opens per pass.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        Self {
            name: path.display().to_string(),
            input: LayerInput::Path(path),
        }
    }
}

/// Parses an OSTree object path into an [`ObjectId`].
///
/// The last three path components must be `objects/<dir>/<file>`; the
/// file splits at its last dot; the extension must be one of
/// `.file`, `.file-xattrs-link`, `.dirtree`, `.dirmeta`, `.commit`;
/// the hash is `dir + basename-without-extension`, must be 64 hex
/// characters (case-insensitive), and is stored verbatim.
#[must_use]
pub fn parse_object_path(path: &str) -> Option<ObjectId> {
    let cleaned = clean_path(path);
    let parts: Vec<&str> = cleaned.split('/').collect();
    if parts.len() < 3 {
        return None;
    }
    if parts[parts.len() - 3] != "objects" {
        return None;
    }
    let dir = parts[parts.len() - 2];
    let file = parts[parts.len() - 1];
    let dot = file.rfind('.')?;
    if dot == 0 {
        return None;
    }
    let ext = &file[dot..];
    let kind = ObjectKind::from_extension(ext)?;
    let hash = format!("{}{}", dir, &file[..dot]);
    if hash.len() != 64 || !is_hex(&hash) {
        return None;
    }
    Some(ObjectId { kind, hash })
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn clean_path(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    // Normalize separators. On Windows `filepath.ToSlash` converts `\` to `/`;
    // on Unix it is an identity and `\` remains literal.
    #[cfg(windows)]
    let normalized = path.replace('\\', "/");
    #[cfg(not(windows))]
    let normalized = path.to_string();
    let is_abs = normalized.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        } else if part == ".." {
            if let Some(last) = stack.last()
                && *last != ".."
            {
                stack.pop();
                continue;
            }
            if !is_abs {
                stack.push("..");
            }
        } else {
            stack.push(part);
        }
    }
    let mut out = String::new();
    if is_abs {
        out.push('/');
    }
    out.push_str(&stack.join("/"));
    if out.is_empty() {
        if is_abs {
            "/".to_string()
        } else {
            ".".to_string()
        }
    } else {
        out
    }
}

/// Sniffs the gzip magic (`1f 8b`) and wraps the reader with a decoder if present.
///
/// The helper reads a two-byte prefix and chains it back in front of the
/// reader. It is `pub(crate)` so the flattener can reuse the same sniff
/// logic without duplication.
pub(crate) fn maybe_wrap_gzip<'a>(
    mut reader: Box<dyn Read + 'a>,
) -> Result<Box<dyn Read + 'a>, OstreeError> {
    let mut prefix = [0u8; 2];
    let mut n = 0;
    while n < 2 {
        match reader.read(&mut prefix[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) => return Err(OstreeError::Io(e)),
        }
    }
    if n < 2 {
        let cur = std::io::Cursor::new(prefix[..n].to_vec());
        Ok(Box::new(cur.chain(reader)))
    } else if prefix == [0x1f, 0x8b] {
        let cur = std::io::Cursor::new(prefix.to_vec());
        let chained = cur.chain(reader);
        Ok(Box::new(flate2::read::GzDecoder::new(chained)))
    } else {
        let cur = std::io::Cursor::new(prefix.to_vec());
        Ok(Box::new(cur.chain(reader)))
    }
}

/// Wraps a layer-processing failure with the layer name for context,
/// matching Go's `layer %d (%s): %w` framing. Opens happen inside the
/// fold, so open errors arrive wrapped with the layer name too; for
/// path sources the name and the OpenLayer path coincide.
pub(crate) fn wrap_layer_err(e: OstreeError, name: String) -> OstreeError {
    OstreeError::Layer {
        name,
        source: Box::new(e),
    }
}

fn load_layer_into(store: &mut ObjectStore, source: LayerSource) -> Result<(), OstreeError> {
    let reader: Box<dyn Read> = match source.input {
        // The loader is single-pass: one open, no buffering.
        LayerInput::Path(path) => {
            let file = std::fs::File::open(&path).map_err(|e| OstreeError::OpenLayer {
                path: path.display().to_string(),
                source: e,
            })?;
            maybe_wrap_gzip(Box::new(file))?
        }
        LayerInput::Reader(r) => maybe_wrap_gzip(r)?,
    };
    let mut archive = tar::Archive::new(reader);
    let entries = archive.entries().map_err(OstreeError::Io)?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(OstreeError::Io)?;
        let raw_path = entry.path_bytes();
        // Non-UTF-8 entry names are skipped wherever the bytes appear in
        // the path, prefix included. For the hash segment this is Go
        // parity: a non-UTF-8 name can never form a valid object hash,
        // so Go's loader skips it when hex validation fails. The skip is
        // broader for prefix bytes, which the up-front UTF-8 check
        // rejects before hex validation runs. The loud-failure rule for
        // non-UTF-8 applies to the object parsers (gvariant, task 3),
        // not to the loader.
        let path_str = match std::str::from_utf8(&raw_path) {
            Ok(s) => s.to_string(),
            Err(_) => continue,
        };
        let cleaned = clean_path(&path_str);
        let basename = cleaned.rsplit('/').next().unwrap_or(&cleaned);
        if basename == "config" {
            let mut buf = Vec::new();
            if io::copy(&mut entry, &mut buf).is_ok() {
                let content = String::from_utf8_lossy(&buf);
                for line in content.split('\n') {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("mode=") {
                        store.set_repo_mode(RepoMode::new(rest.to_string()));
                    }
                }
            }
            continue;
        }
        let Some(obj_id) = parse_object_path(&cleaned) else {
            continue;
        };
        let header = entry.header();
        let mode = header.mode().map_err(OstreeError::Io)? & 0o7777;
        let uid_raw = header.uid().map_err(OstreeError::Io)?;
        let gid_raw = header.gid().map_err(OstreeError::Io)?;
        let uid =
            u32::try_from(uid_raw).map_err(|_| OstreeError::UidOverflow { value: uid_raw })?;
        let gid =
            u32::try_from(gid_raw).map_err(|_| OstreeError::GidOverflow { value: gid_raw })?;
        // Go always records `hdr.Linkname` for every entry, regardless of
        // entry type. Capture the tar link name unconditionally; `None`
        // corresponds to Go's empty string. This narrowing from Go's `string`
        // to `Option<String>` is documented on [`crate::store::Object::symlink`].
        let symlink_target = match entry.link_name() {
            Ok(Some(p)) => Some(p.to_string_lossy().into_owned()),
            Ok(None) => None,
            Err(e) => return Err(OstreeError::Io(e)),
        };
        // Classification comes from the tar typeflag, never from the link
        // name (Go: `hdr.Typeflag == tar.TypeSymlink`).
        let is_symlink = entry.header().entry_type() == tar::EntryType::Symlink;
        let mut data = Vec::new();
        io::copy(&mut entry, &mut data).map_err(OstreeError::Io)?;
        let object = Object {
            data: Arc::from(data.into_boxed_slice()),
            mode,
            uid,
            gid,
            symlink: symlink_target,
            is_symlink,
        };
        store.insert(obj_id, object);
    }
    Ok(())
}

/// Loads an object store from an iterator of layer sources.
///
/// Later layers overwrite earlier entries with the same identity.
/// Gzip layers are detected by the `1f 8b` magic and decompressed
/// transparently.
///
/// Loader-store surface consumed by the crate's own oracle and
/// roundtrip suites.
///
/// # tar-rs PAX edges
///
/// The `tar` reader diverges from Go's `archive/tar` on three hostile-only
/// PAX edges: a dangling `x` header at the end of the archive errors instead
/// of finishing cleanly, unparseable PAX numeric records fall back to the
/// ustar field instead of erroring, and duplicate `path` records resolve
/// first-wins instead of last-wins. Fixing them needs a fork of the reader;
/// the divergence is recorded in the roadmap corrections.
pub fn load_object_store<I>(layers: I) -> Result<ObjectStore, OstreeError>
where
    I: IntoIterator<Item = LayerSource>,
{
    let mut store = ObjectStore::new();
    for layer in layers {
        let name = layer.name.clone();
        if let Err(e) = load_layer_into(&mut store, layer) {
            return Err(wrap_layer_err(e, name));
        }
    }
    Ok(store)
}

/// Loads an object store from a slice of paths.
///
/// Missing files produce an error that includes the path. Other errors
/// are wrapped with the layer path for context, matching Go's
/// `layer %d (%s): %w` wrapping.
///
/// The signature uses `AsRef<Path>` so callers can pass `PathBuf` or
/// `&Path` slices; the brief's `&[Path]` spelling is not `Sized` and
/// cannot compile.
///
/// See [`load_object_store`] for the tar-rs PAX edges.
pub fn load_object_store_paths<P>(layers: &[P]) -> Result<ObjectStore, OstreeError>
where
    P: AsRef<Path>,
{
    let mut store = ObjectStore::new();
    for path in layers {
        let path_ref = path.as_ref();
        let source = LayerSource::from_path(path_ref);
        if let Err(e) = load_layer_into(&mut store, source) {
            return Err(wrap_layer_err(e, path_ref.display().to_string()));
        }
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::io::{Cursor, Write};

    fn object_path(hash: &str, ext: &str) -> String {
        format!(
            "sysroot/ostree/repo/objects/{}/{}{}",
            &hash[..2],
            &hash[2..],
            ext
        )
    }

    struct TestEntry {
        name: String,
        data: Vec<u8>,
        mode: u32,
        uid: u64,
        gid: u64,
        entry_type: tar::EntryType,
        linkname: Option<String>,
    }

    fn build_tar(entries: &[TestEntry]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for e in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(e.entry_type);
            header.set_size(e.data.len() as u64);
            header.set_mode(e.mode);
            header.set_uid(e.uid);
            header.set_gid(e.gid);
            header.set_mtime(0);
            if let Some(link) = &e.linkname {
                header.set_link_name(link).unwrap();
            }
            header.set_path(&e.name).unwrap();
            header.set_cksum();
            builder.append(&header, e.data.as_slice()).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn tar_of_regular(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let test_entries: Vec<TestEntry> = entries
            .iter()
            .map(|(name, data)| TestEntry {
                name: (*name).to_string(),
                data: data.to_vec(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Regular,
                linkname: None,
            })
            .collect();
        build_tar(&test_entries)
    }

    fn gzip_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn layer_source_from_tar(name: &str, tar_bytes: Vec<u8>) -> LayerSource {
        LayerSource {
            name: name.to_string(),
            input: LayerInput::Reader(Box::new(Cursor::new(tar_bytes))),
        }
    }

    #[test]
    fn parse_object_path_table() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let cases = vec![
            (
                "bare object",
                format!("objects/{}/{}.file", &sha[..2], &sha[2..]),
                Some((sha.to_string(), ".file")),
                true,
            ),
            (
                "nested sysroot",
                format!(
                    "sysroot/ostree/repo/objects/{}/{}.dirtree",
                    &sha[..2],
                    &sha[2..]
                ),
                Some((sha.to_string(), ".dirtree")),
                true,
            ),
            (
                "commit",
                format!("objects/{}/{}.commit", &sha[..2], &sha[2..]),
                Some((sha.to_string(), ".commit")),
                true,
            ),
            (
                "xattrs link",
                format!("objects/{}/{}.file-xattrs-link", &sha[..2], &sha[2..]),
                Some((sha.to_string(), ".file-xattrs-link")),
                true,
            ),
            (
                "dirmeta",
                format!("objects/{}/{}.dirmeta", &sha[..2], &sha[2..]),
                Some((sha.to_string(), ".dirmeta")),
                true,
            ),
            (
                "not an object (wrong ext)",
                format!("objects/{}/{}.blob", &sha[..2], &sha[2..]),
                None,
                false,
            ),
            (
                "outside objects dir",
                format!("usr/share/docs/{}/{}.file", &sha[..2], &sha[2..]),
                None,
                false,
            ),
            (
                "hash too short",
                "objects/ab/cd.file".to_string(),
                None,
                false,
            ),
            (
                "invalid hex",
                format!("objects/zz/{}.file", &sha[2..]),
                None,
                false,
            ),
            (
                "trailing junk",
                format!("objects/{}/{}.file/extra", &sha[..2], &sha[2..]),
                None,
                false,
            ),
            (
                "dotfile dir",
                format!("./objects/{}/{}.file", &sha[..2], &sha[2..]),
                Some((sha.to_string(), ".file")),
                true,
            ),
            // Additional cases from brief: nested objects at depth, uppercase hex, bad extension
            (
                "uppercase hex verbatim",
                format!(
                    "objects/{}/{}.file",
                    sha[..2].to_uppercase(),
                    sha[2..].to_uppercase()
                ),
                Some((sha.to_uppercase(), ".file")),
                true,
            ),
            (
                "nested objects at depth",
                format!("a/b/c/objects/{}/{}.file", &sha[..2], &sha[2..]),
                Some((sha.to_string(), ".file")),
                true,
            ),
        ];

        for (name, path, expected, ok) in cases {
            let result = parse_object_path(&path);
            match (result, ok) {
                (Some(id), true) => {
                    let (exp_hash, exp_ext) = expected.unwrap();
                    assert_eq!(id.hash, exp_hash, "hash mismatch for case {name}: {path}");
                    assert_eq!(
                        id.kind.extension(),
                        exp_ext,
                        "ext mismatch for case {name}: {path}"
                    );
                }
                (None, false) => {}
                (Some(_), false) => panic!("case {name} path {path:?} should be None but got Some"),
                (None, true) => panic!("case {name} path {path:?} should be Some but got None"),
            }
        }
    }

    #[test]
    fn parse_object_path_preserves_case() {
        // Brief: hash stored verbatim; uppercase-spelled object simply never matches
        // lowercase references.
        let upper = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let path = format!("objects/{}/{}.file", &upper[..2], &upper[2..]);
        let id = parse_object_path(&path).unwrap();
        assert_eq!(id.hash, upper);
        // Ensure uppercase is valid but not lowercased
        assert_ne!(id.hash, upper.to_lowercase());
    }

    #[test]
    fn load_single_layer_with_content_and_metadata() {
        let sha_a = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let sha_b = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let tar_bytes = tar_of_regular(&[
            (object_path(sha_a, ".file").as_str(), b"file A content"),
            (object_path(sha_b, ".commit").as_str(), b"fake commit bytes"),
            ("usr/share/doc/readme.txt", b"not an object"),
            (&format!("objects/{}/short.file", &sha_a[..2]), b"bad hash"),
        ]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        let id_a = ObjectId::new(ObjectKind::File, sha_a.to_string());
        let got_a = store.get(&id_a).expect("Files[sha_a] missing");
        assert_eq!(got_a.data.as_ref(), b"file A content");
        assert_eq!(got_a.mode, 0o644);
        assert_eq!(got_a.uid, 0);
        assert_eq!(got_a.gid, 0);
        assert!(got_a.symlink.is_none());

        let id_b = ObjectId::new(ObjectKind::Commit, sha_b.to_string());
        let got_b = store.get(&id_b).expect("Commits[sha_b] missing");
        assert_eq!(got_b.data.as_ref(), b"fake commit bytes");

        assert_eq!(store.len(), 2);
        assert_eq!(store.count_kind(ObjectKind::File), 1);
        assert_eq!(store.count_kind(ObjectKind::Commit), 1);
    }

    #[test]
    fn load_single_layer_mode_mask_and_uid_gid() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let test_entries = vec![TestEntry {
            name: object_path(sha, ".file"),
            data: b"content".to_vec(),
            mode: 0o100777, // includes file type bits, should mask to 0o777
            uid: 1000,
            gid: 1001,
            entry_type: tar::EntryType::Regular,
            linkname: None,
        }];
        let tar_bytes = build_tar(&test_entries);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        let id = ObjectId::new(ObjectKind::File, sha.to_string());
        let got = store.get(&id).unwrap();
        assert_eq!(got.mode, 0o777, "mode should be masked &0o7777");
        assert_eq!(got.uid, 1000);
        assert_eq!(got.gid, 1001);
    }

    #[test]
    fn load_gzip_layer() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let content = b"gzipped file A content";
        let tar_bytes = tar_of_regular(&[(object_path(sha, ".file").as_str(), content)]);
        let gz_bytes = gzip_compress(&tar_bytes);
        let store = load_object_store(vec![layer_source_from_tar("layer0", gz_bytes)]).unwrap();
        let id = ObjectId::new(ObjectKind::File, sha.to_string());
        let got = store.get(&id).expect("gzipped file missing");
        assert_eq!(got.data.as_ref(), content);
    }

    #[test]
    fn load_last_writer_wins() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let tar1 = tar_of_regular(&[(object_path(sha, ".file").as_str(), b"first")]);
        let tar2 = tar_of_regular(&[(object_path(sha, ".file").as_str(), b"second")]);
        let store = load_object_store(vec![
            layer_source_from_tar("layer0", tar1),
            layer_source_from_tar("layer1", tar2),
        ])
        .unwrap();
        let id = ObjectId::new(ObjectKind::File, sha.to_string());
        let got = store.get(&id).unwrap();
        assert_eq!(got.data.as_ref(), b"second");
    }

    #[test]
    fn load_symlink_file() {
        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let entry = TestEntry {
            name: object_path(sha, ".file"),
            data: Vec::new(),
            mode: 0o777,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Symlink,
            linkname: Some("/a.txt".to_string()),
        };
        let tar_bytes = build_tar(&[entry]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        let id = ObjectId::new(ObjectKind::File, sha.to_string());
        let got = store.get(&id).expect("symlink object missing");
        assert_eq!(got.symlink.as_deref(), Some("/a.txt"));
        assert_eq!(got.mode, 0o777);
        assert_eq!(got.data.len(), 0);
    }

    #[test]
    fn load_config_mode_extraction() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let tar_bytes = {
            let entries = vec![
                TestEntry {
                    name: object_path(sha, ".file"),
                    data: b"content".to_vec(),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    entry_type: tar::EntryType::Regular,
                    linkname: None,
                },
                TestEntry {
                    name: "sysroot/ostree/repo/config".to_string(),
                    data: b"[core]\nrepo_version=1\nmode=bare\nmode=bare-split-xattrs\n".to_vec(),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    entry_type: tar::EntryType::Regular,
                    linkname: None,
                },
            ];
            build_tar(&entries)
        };
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        assert_eq!(store.repo_mode().as_str(), "bare-split-xattrs");
        assert!(store.repo_mode().is_bare());

        // Config at any depth should be detected
        let tar_bytes2 = build_tar(&[TestEntry {
            name: "a/b/config".to_string(),
            data: b"mode=archive-z2\n".to_vec(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            linkname: None,
        }]);
        let store2 = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes2)]).unwrap();
        assert_eq!(store2.repo_mode().as_str(), "archive-z2");
        assert!(!store2.repo_mode().is_bare());
    }

    #[test]
    fn load_config_last_line_wins() {
        // Multiple mode= lines, last wins, trimmed
        let tar_bytes = build_tar(&[TestEntry {
            name: "config".to_string(),
            data: b"  mode=bare  \nmode= bare-split-xattrs \n  mode=archive\n".to_vec(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            linkname: None,
        }]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        assert_eq!(store.repo_mode().as_str(), "archive");
    }

    #[test]
    fn load_config_ignore_read_error_is_silent() {
        // Config entry read error is silently ignored. We cannot easily
        // simulate a read error via in-memory tar, but we can ensure
        // that a config with valid content does not cause the store to
        // fail and that non-config entries are still processed.
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let tar_bytes = build_tar(&[
            TestEntry {
                name: "config".to_string(),
                data: b"mode=bare\n".to_vec(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Regular,
                linkname: None,
            },
            TestEntry {
                name: object_path(sha, ".file"),
                data: b"ok".to_vec(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                entry_type: tar::EntryType::Regular,
                linkname: None,
            },
        ]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        assert!(store.repo_mode().is_bare());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn load_uid_overflow_error() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let entry = TestEntry {
            name: object_path(sha, ".file"),
            data: b"content".to_vec(),
            mode: 0o644,
            uid: u64::from(u32::MAX) + 1,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            linkname: None,
        };
        let tar_bytes = build_tar(&[entry]);
        let err = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap_err();
        match err {
            OstreeError::Layer { name, source } => {
                assert_eq!(name, "layer0");
                match *source {
                    OstreeError::UidOverflow { value } => {
                        assert_eq!(value, u64::from(u32::MAX) + 1);
                    }
                    ref other => panic!("expected UidOverflow inside Layer, got {other:?}"),
                }
            }
            other => panic!("expected Layer wrapping UidOverflow, got {other:?}"),
        }
    }

    #[test]
    fn load_gid_overflow_error() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let entry = TestEntry {
            name: object_path(sha, ".file"),
            data: b"content".to_vec(),
            mode: 0o644,
            uid: 0,
            gid: u64::from(u32::MAX) + 10,
            entry_type: tar::EntryType::Regular,
            linkname: None,
        };
        let tar_bytes = build_tar(&[entry]);
        let err = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap_err();
        match err {
            OstreeError::Layer { name, source } => {
                assert_eq!(name, "layer0");
                match *source {
                    OstreeError::GidOverflow { value } => {
                        assert_eq!(value, u64::from(u32::MAX) + 10);
                    }
                    ref other => panic!("expected GidOverflow inside Layer, got {other:?}"),
                }
            }
            other => panic!("expected Layer wrapping GidOverflow, got {other:?}"),
        }
    }

    #[test]
    fn load_object_store_paths_missing_file() {
        let missing = std::path::PathBuf::from("/nonexistent/path/layer.tar");
        let err = load_object_store_paths(std::slice::from_ref(&missing)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("nonexistent") || msg.contains(missing.display().to_string().as_str()),
            "error message should contain path, got {msg:?}"
        );
        // The open happens inside the layer fold, so the error arrives
        // wrapped with the layer name.
        match err {
            OstreeError::Layer { source, .. } => {
                assert!(
                    matches!(*source, OstreeError::OpenLayer { .. }),
                    "got {source:?}"
                );
            }
            other => panic!("expected Layer(OpenLayer), got {other:?}"),
        }
    }

    #[test]
    fn load_non_object_paths_skipped() {
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let tar_bytes = tar_of_regular(&[
            ("usr/share/doc/readme.txt", b"not an object"),
            ("objects/ab/cd.file", b"bad hash too short"),
            (
                "objects/zz/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.file",
                b"invalid hex zz",
            ),
            ("notobjects/aa/bb.file", b"outside"),
            (object_path(sha, ".file").as_str(), b"valid"),
        ]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn load_large_file_no_cap() {
        // .file payloads are loaded whole with no size cap — Go parity.
        // We test with a moderately large payload (1 MiB) to ensure no cap is applied.
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let large = vec![b'x'; 1024 * 1024];
        let tar_bytes = build_tar(&[TestEntry {
            name: object_path(sha, ".file"),
            data: large.clone(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            linkname: None,
        }]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        let id = ObjectId::new(ObjectKind::File, sha.to_string());
        let got = store.get(&id).unwrap();
        assert_eq!(got.data.len(), large.len());
        assert_eq!(got.data.as_ref(), large.as_slice());
    }

    #[test]
    #[cfg(not(windows))]
    fn parse_object_path_backslash_not_separator_on_unix() {
        // On Unix `filepath.ToSlash` is an identity and `\` remains literal,
        // so a backslash-separated name is not an object path and is skipped
        // as junk. This pins the `#[cfg(windows)]` gating of `\` handling.
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let backslash_path = format!("objects\\{0}\\{1}.commit", &sha[..2], &sha[2..]);
        assert!(parse_object_path(&backslash_path).is_none());
        // Also via the loader: the entry is skipped, not stored.
        let tar_bytes = tar_of_regular(&[(backslash_path.as_str(), b"should be junk")]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        assert_eq!(store.len(), 0);
    }

    #[test]
    #[cfg(windows)]
    fn parse_object_path_backslash_is_separator_on_windows() {
        // On Windows `filepath.ToSlash` converts `\` to `/`, so
        // backslash-separated names are treated as object paths.
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let backslash_path = format!("objects\\{0}\\{1}.commit", &sha[..2], &sha[2..]);
        let id = parse_object_path(&backslash_path).expect("should parse on Windows");
        assert_eq!(id.hash, sha);
        assert_eq!(id.kind, ObjectKind::Commit);
    }

    #[test]
    fn load_symlink_target_always_captured() {
        // Go always records `hdr.Linkname` for every entry, not just symlinks.
        // The Rust store narrows Go's `string` to `Option<String>` with `None`
        // for empty, but must capture the link name for any type. Pin that
        // a regular file entry with a link name stores it.
        let sha = "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495";
        let entry = TestEntry {
            name: object_path(sha, ".file"),
            data: b"content".to_vec(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            linkname: Some("/target/from/regular".to_string()),
        };
        let tar_bytes = build_tar(&[entry]);
        let store = load_object_store(vec![layer_source_from_tar("layer0", tar_bytes)]).unwrap();
        let id = ObjectId::new(ObjectKind::File, sha.to_string());
        let got = store.get(&id).unwrap();
        assert_eq!(got.symlink.as_deref(), Some("/target/from/regular"));
    }
}

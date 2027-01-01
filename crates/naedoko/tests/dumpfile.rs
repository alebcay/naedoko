#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Composefs dumpfile emitter and the bootc dumpfile oracle.
//!
//! The parity wave converges naedoko's composefs image on the bytes
//! composefs-oci 0.10.0 produces. This test-only module prints naedoko's
//! staged commit tree in the composefs dumpfile text format and diffs it
//! against a fresh `bootc container compute-composefs-digest
//! --write-dumpfile-to` run, so every metadata divergence is visible as a
//! plain-text line difference.
//!
//! Format reference (composefs 0.10.0, the crate bootc's composefs-ctl
//! re-exports): `src/dumpfile.rs` `write_entry` prints
//! `path size mode nlink uid gid rdev mtime payload content digest`
//! followed by one `key=value` pair per xattr. The `@120000` marker is
//! the HARDLINK row form: the second and later paths that share one
//! inode print `path 0 @120000 - - - - 0.0 target - -`.
//! Symlinks are ordinary rows with mode `120777` and the target in the
//! payload column. mtime prints as `secs.nanos`.
//!
//! The dumpfile oracle (real ucore image) is skip-if-absent: podman or the
//! image missing skips the test; a real conversion failure fails it.

use std::collections::BTreeMap;

use std::path::{Path, PathBuf};

use naedoko_stage::{NodeKind, Tree};

/// Files at or below this size serialize their content inline in the
/// dumpfile; larger files print the object-store pathname and the
/// fs-verity digest. From composefs 0.10.0 `src/lib.rs:96`
/// (`INLINE_CONTENT_MAX_V0 = 64`); `src/fs.rs:618` applies it when reading
/// a mounted root.
const INLINE_CONTENT_MAX_V0: usize = 64;

/// The composefs dumpfile oracle image. Override with
/// `NAEDOKO_DUMPFILE_IMAGE` when the sealed fixture differs.
const DEFAULT_ORACLE_IMAGE: &str = "localhost/ucore-hci-k3s-uki:stable";

/// The digest the ucore UKI seals (`composefs.digest=v1-sha512-12:<hex>`
/// in the UKI `.cmdline`). Regenerating the dumpfile must reproduce it;
/// a different value means the local image moved and the pins need a
/// deliberate re-pin.
const SEALED_UCORE_DIGEST: &str = "5d31c18bc0f8c3ace22c5ddfb4ac5cd1a875e91afbef71ae740eba09db3ba012d0d78999a96f7cd8851595406c951d1a3cdea4df5bb48f19e4e287d843cad112";

// ---------------------------------------------------------------------------
// Escaping (composefs 0.10.0 src/dumpfile.rs:29-98)
// ---------------------------------------------------------------------------

/// Escapes a dumpfile field that uses `-` as its empty sentinel
/// (`write_escaped`): empty maps to `-`, a bare `-` maps to `\x2d`.
fn escape_field(out: &mut String, bytes: &[u8]) {
    if bytes.is_empty() {
        out.push('-');
        return;
    }
    if bytes == b"-" {
        out.push_str("\\x2d");
        return;
    }
    escape_raw(out, bytes, false);
}

/// Escapes bytes without the `-` sentinel (`write_escaped_raw`): named
/// escapes for `\\`, `\n`, `\r`, `\t`; `\xHH` for bytes outside
/// `!`..=`~`; `=` is escaped only inside xattr key/value fields where it
/// separates key from value.
fn escape_raw(out: &mut String, bytes: &[u8], escape_equals: bool) {
    for &c in bytes {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b'=' if escape_equals => {
                out.push_str(&format!("\\x{c:02x}"));
            }
            c if !(b'!'..=b'~').contains(&c) => {
                out.push_str(&format!("\\x{c:02x}"));
            }
            c => out.push(c as char),
        }
    }
}

/// Reverses [`escape_raw`]. Malformed escapes pass through unchanged; the
/// comparator only needs to agree with the writer, not validate input.
fn unescape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'x' if i + 3 < bytes.len() => {
                    let hex = &bytes[i + 2..i + 4];
                    if let Some(v) = hex_val(hex[0]).zip(hex_val(hex[1])) {
                        out.push(v.0 * 16 + v.1);
                        i += 4;
                    } else {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                _ => {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Emitter: walk the staged tree and print the dumpfile columns
// ---------------------------------------------------------------------------

/// Prints the dumpfile for naedoko's staged commit tree.
///
/// The walk is depth-first pre-order with children in name byte order,
/// matching composefs's `Directory::sorted_entries` (BTreeMap over `OsStr`)
/// driven from `DumpfileWriter::write_dir` (composefs 0.10.0
/// `src/dumpfile.rs:323-354`).
///
/// naedoko's stage tree models three node kinds only (directories, regular
/// files, symlinks); device, FIFO and socket rows cannot arise. The stage
/// tree carries no mtime yet and keeps no hardlink identity (the flatten
/// replay copies the content), so every leaf prints `nlink 1` and mtime
/// `0.0`; those two columns are the recorded divergences this wave's
/// Tasks 2 and 5 close.
pub fn emit_dumpfile(tree: &Tree) -> String {
    // Children of each directory in name byte order. `Tree` iterates its
    // full paths in byte order; within one parent that order equals the
    // name byte order because sibling names can only differ inside the
    // name (a name that is a byte prefix of another sorts first either
    // way).
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in tree.paths() {
        if path == "/" {
            continue;
        }
        if let Some(parent) = naedoko_util::parent_of(&path) {
            children.entry(parent).or_default().push(path);
        }
    }
    let mut out = String::new();
    write_dir_row(tree, &mut out, "/", &children);
    out
}

fn write_dir_row(
    tree: &Tree,
    out: &mut String,
    path: &str,
    children: &BTreeMap<String, Vec<String>>,
) {
    let node = tree
        .node(path)
        .unwrap_or_else(|| panic!("dumpfile emitter: missing directory {path}"));
    let kids = children.get(path).map(Vec::as_slice).unwrap_or_default();
    // nlink is 2 + the number of subdirectories ('.' and '..' plus each
    // child dir); composefs `src/dumpfile.rs:324-333`.
    let subdirs = kids
        .iter()
        .filter(|p| tree.node(p).is_some_and(|n| n.kind == NodeKind::Directory))
        .count();
    write_row(
        out,
        path,
        0o040000,
        node.mode,
        0,
        2 + subdirs,
        node.uid,
        node.gid,
        0,
        node.mtime_sec,
        node.mtime_nsec,
        b"",
        &[],
        None,
        &node.xattrs,
    );
    for kid in kids {
        match &tree.node(kid).expect("child disappeared").kind {
            NodeKind::Directory => write_dir_row(tree, out, kid, children),
            NodeKind::File => {
                let node = tree.node(kid).expect("child disappeared");
                write_file_row(out, kid, node);
            }
            NodeKind::Symlink => {
                let node = tree.node(kid).expect("child disappeared");
                write_symlink_row(out, kid, node);
            }
        }
    }
}

fn write_file_row(out: &mut String, path: &str, node: &naedoko_stage::Node) {
    let size = node.content.len();
    if size <= INLINE_CONTENT_MAX_V0 {
        write_row(
            out,
            path,
            0o100000,
            node.mode,
            size,
            1,
            node.uid,
            node.gid,
            0,
            node.mtime_sec,
            node.mtime_nsec,
            b"",
            &node.content,
            None,
            &node.xattrs,
        );
    } else {
        let digest = naedoko_erofs::digest::ObjectDigest::of_bytes(&node.content);
        write_row(
            out,
            path,
            0o100000,
            node.mode,
            size,
            1,
            node.uid,
            node.gid,
            0,
            node.mtime_sec,
            node.mtime_nsec,
            digest.object_pathname().as_bytes(),
            &[],
            Some(digest.to_hex()),
            &node.xattrs,
        );
    }
}

fn write_symlink_row(out: &mut String, path: &str, node: &naedoko_stage::Node) {
    write_row(
        out,
        path,
        0o120000,
        node.mode,
        node.target.len(),
        1,
        node.uid,
        node.gid,
        0,
        node.mtime_sec,
        node.mtime_nsec,
        node.target.as_bytes(),
        &[],
        None,
        &node.xattrs,
    );
}

/// One dumpfile row: `path size mode nlink uid gid rdev mtime payload
/// content digest` plus ` key=value` per xattr. `mode` is the permission
/// bits OR the type bits, printed octal (composefs `src/dumpfile.rs:113`,
/// `write_entry`). mtime is `secs.nanos` (spec docs/composefs-parity.md, EROFS timestamp encoding u64 sec + u32 nsec).
#[allow(clippy::too_many_arguments)]
fn write_row(
    out: &mut String,
    path: &str,
    type_bits: u32,
    mode: u32,
    size: usize,
    nlink: usize,
    uid: u32,
    gid: u32,
    rdev: u64,
    mtime_sec: u64,
    mtime_nsec: u32,
    payload: &[u8],
    content: &[u8],
    digest: Option<String>,
    xattrs: &BTreeMap<String, Vec<u8>>,
) {
    escape_field(out, path.as_bytes());
    let full_mode = type_bits | (mode & 0o7777);
    out.push_str(&format!(
        " {size} {full_mode:o} {nlink} {uid} {gid} {rdev} {mtime_sec}.{mtime_nsec} "
    ));
    escape_field(out, payload);
    out.push(' ');
    escape_field(out, content);
    out.push(' ');
    match digest {
        Some(d) => out.push_str(&d),
        None => out.push('-'),
    }
    for (key, value) in xattrs {
        out.push(' ');
        escape_raw(out, key.as_bytes(), true);
        out.push('=');
        escape_raw(out, value, true);
    }
    out.push('\n');
}

// ---------------------------------------------------------------------------
// Parser: read a dumpfile (the bootc side of the oracle)
// ---------------------------------------------------------------------------

/// One parsed dumpfile row. Hardlink rows carry `hardlink_to` and leave
/// the stat fields unset; [`resolve_hardlinks`] fills them from the target.
#[derive(Debug, Clone)]
struct Entry {
    path: String,
    size: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    mtime: String,
    payload: Vec<u8>,
    content: Vec<u8>,
    digest: Option<String>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    hardlink_to: Option<String>,
}

fn parse_dump(dump: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    for line in dump.lines() {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        assert!(
            parts.len() >= 11,
            "dumpfile line has {} fields, need at least 11: {line}",
            parts.len()
        );
        let path = String::from_utf8(unescape(parts[0].as_bytes())).expect("path is UTF-8");
        if parts[2].starts_with('@') {
            // `path 0 @120000 - - - - 0.0 target - -`
            out.push(Entry {
                path,
                size: 0,
                mode: 0,
                nlink: 0,
                uid: 0,
                gid: 0,
                rdev: 0,
                mtime: String::new(),
                payload: Vec::new(),
                content: Vec::new(),
                digest: None,
                xattrs: Vec::new(),
                hardlink_to: Some(
                    String::from_utf8(unescape(parts[8].as_bytes()))
                        .expect("hardlink target is UTF-8"),
                ),
            });
            continue;
        }
        let (sec, nsec) = parts[7].rsplit_once('.').expect("mtime has secs.nanos");
        let mut xattrs = Vec::new();
        for field in &parts[11..] {
            let (key, value) = field.split_once('=').expect("xattr field has =");
            xattrs.push((unescape(key.as_bytes()), unescape(value.as_bytes())));
        }
        out.push(Entry {
            path,
            size: parts[1].parse().expect("size"),
            mode: u32::from_str_radix(parts[2], 8).expect("mode"),
            nlink: parts[3].parse().expect("nlink"),
            uid: parts[4].parse().expect("uid"),
            gid: parts[5].parse().expect("gid"),
            rdev: parts[6].parse().expect("rdev"),
            mtime: format!("{sec}.{nsec}"),
            payload: unescape(parts[8].as_bytes()),
            content: unescape(parts[9].as_bytes()),
            digest: (parts[10] != "-").then(|| parts[10].to_string()),
            xattrs,
            hardlink_to: None,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Comparator: classify the differences between two dumpfiles
// ---------------------------------------------------------------------------

/// Mismatch categories. One row can land in several categories; each
/// category counts rows.
#[derive(Debug, Default)]
struct DiffReport {
    /// Paths present in the bootc dump but not in naedoko's.
    only_bootc: Vec<String>,
    /// Paths present in naedoko's dump but not in bootc's.
    only_naedoko: Vec<String>,
    /// category name -> (count, first example line).
    categories: BTreeMap<String, (usize, String)>,
}

impl DiffReport {
    fn note(&mut self, category: &str, example: String) {
        let e = self
            .categories
            .entry(category.to_string())
            .or_insert((0, example));
        e.0 += 1;
    }

    fn present(&self) -> Vec<&str> {
        self.categories.keys().map(String::as_str).collect()
    }
}

/// Compares a bootc dumpfile against naedoko's dumpfile.
///
/// Hardlink rows in the bootc dump are resolved first: a `@120000` row
/// inherits the full metadata (stat, content, xattrs) of its target row,
/// because both denote the same inode. That keeps the comparison at the
/// path level and isolates the hardlink-encoding difference into the
/// `nlink` and `hardlink_rows` categories instead of drowning every other
/// category in duplicate noise.
fn compare_dumps(bootc_dump: &str, naedoko_dump: &str) -> DiffReport {
    let bootc = resolve_hardlinks(parse_dump(bootc_dump));
    let ours: BTreeMap<String, Entry> = parse_dump(naedoko_dump)
        .into_iter()
        .map(|e| (e.path.clone(), e))
        .collect();
    let theirs: BTreeMap<String, Entry> = bootc.into_iter().map(|e| (e.path.clone(), e)).collect();

    let mut report = DiffReport::default();
    for path in theirs.keys() {
        if !ours.contains_key(path) {
            report.only_bootc.push(path.clone());
        }
    }
    for path in ours.keys() {
        if !theirs.contains_key(path) {
            report.only_naedoko.push(path.clone());
        }
    }
    for (path, t) in &theirs {
        let Some(o) = ours.get(path) else { continue };
        if o.size != t.size {
            report.note("size", format!("{path}: {} vs {}", o.size, t.size));
        }
        if o.mode != t.mode {
            report.note("mode", format!("{path}: {:o} vs {:o}", o.mode, t.mode));
        }
        if o.nlink != t.nlink {
            report.note("nlink", format!("{path}: {} vs {}", o.nlink, t.nlink));
        }
        if o.uid != t.uid || o.gid != t.gid {
            report.note(
                "uid_gid",
                format!("{path}: {}.{} vs {}.{}", o.uid, o.gid, t.uid, t.gid),
            );
        }
        if o.rdev != t.rdev {
            report.note("rdev", format!("{path}: {} vs {}", o.rdev, t.rdev));
        }
        if o.mtime != t.mtime {
            report.note("mtime", format!("{path}: {} vs {}", o.mtime, t.mtime));
        }
        if o.payload != t.payload || o.content != t.content || o.digest != t.digest {
            report.note("content", format!("{path}: payload/content/digest differ"));
        }
        compare_xattrs(&mut report, path, o, t);
    }
    report
}

/// Splits xattr differences into the categories the divergence list
/// tracks: SELinux values that differ only by naedoko's trailing NUL,
/// SELinux presence, capabilities, and everything else.
fn compare_xattrs(report: &mut DiffReport, path: &str, ours: &Entry, theirs: &Entry) {
    let o: BTreeMap<Vec<u8>, Vec<u8>> = ours.xattrs.iter().cloned().collect();
    let t: BTreeMap<Vec<u8>, Vec<u8>> = theirs.xattrs.iter().cloned().collect();
    for (key, tval) in &t {
        match o.get(key) {
            None => report.note(
                xattr_category(key, false),
                format!("{path}: {key:?} missing"),
            ),
            Some(oval) => {
                if oval != tval {
                    // naedoko's labeler appends a NUL; bootc's digest view
                    // writes the raw context bytes. A value that differs
                    // only by that NUL is its own category.
                    let trimmed_nul = || {
                        oval.strip_suffix(b"\0")
                            .is_some_and(|s| s == tval.as_slice())
                    };
                    if key.as_slice() == b"security.selinux" && trimmed_nul() {
                        report.note("xattr_selinux_nul", format!("{path}: trailing NUL"));
                    } else {
                        report.note(
                            xattr_category(key, false),
                            format!("{path}: {key:?} value differs"),
                        );
                    }
                }
            }
        }
    }
    for key in o.keys() {
        if !t.contains_key(key) {
            report.note(xattr_category(key, true), format!("{path}: extra {key:?}"));
        }
    }
}

fn xattr_category(key: &[u8], extra: bool) -> &'static str {
    match key {
        b"security.selinux" => {
            if extra {
                "xattr_selinux_extra"
            } else {
                "xattr_selinux"
            }
        }
        b"security.capability" => "xattr_capability",
        _ => "xattr_other",
    }
}

/// Replaces `@120000` hardlink rows with full rows inheriting the target
/// row's metadata, content and xattrs (same inode), keeping the
/// hardlink's own path.
fn resolve_hardlinks(entries: Vec<Entry>) -> Vec<Entry> {
    let by_path: BTreeMap<String, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.path.clone(), i))
        .collect();
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        match e.hardlink_to.clone() {
            None => out.push(e),
            Some(target) => {
                let &idx = by_path
                    .get(&target)
                    .unwrap_or_else(|| panic!("hardlink target {target} not found"));
                let mut resolved = out[idx].clone();
                resolved.path = e.path;
                out.push(resolved);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Fixture test: the emitter against a pinned tar with real mtimes/xattrs
// ---------------------------------------------------------------------------

/// Builds naedoko's staged commit tree for a single layer tar: flatten,
/// label with the image's own policy, apply the native commit-tree
/// transform. This is the tree the native sysroot assembly feeds to the
/// EROFS emitter (`build_native_offline_tree` in
/// `crates/naedoko/src/pipeline/store.rs`), minus the UKI extraction which
/// does not modify the tree.
fn staged_tree_from_layer(layer: &Path) -> Tree {
    let layer_paths = vec![layer.to_path_buf()];
    let (mut tree, _stats) =
        naedoko::pipeline::store::flatten_layers(&layer_paths).expect("flatten fixture");
    let mut log = Vec::new();
    naedoko::pipeline::store::label_repoless_tree(&mut tree, false, &mut log)
        .expect("label fixture");
    naedoko::pipeline::store::native_commit_tree(&mut tree, false, &mut log)
        .expect("commit-tree fixture");
    tree
}

#[test]
fn emitter_pins_the_fixture_dump() {
    // cargo test runs from the crate directory; the fallback covers
    // workspace-root invocations.
    let fixture = [
        "testdata/dumpfile-parity-fixture.tar",
        "crates/naedoko/testdata/dumpfile-parity-fixture.tar",
    ]
    .iter()
    .map(Path::new)
    .find(|p| p.is_file())
    .unwrap_or_else(|| panic!("fixture tar not found"));
    let tree = staged_tree_from_layer(fixture);
    let dump = emit_dumpfile(&tree);
    // The pin records naedoko's CURRENT view: mtime 0.0 everywhere (Task
    // 2 plumbs real mtimes and updates this pin), the wider emptied
    // toplevel list (Task 3 narrows it), NUL-terminated labels (Task 4
    // drops the NUL), and full rows for hardlinked paths (Task 5 restores
    // identity). Each task cites its divergence item when it moves the
    // pin.
    let expected = include_str!("../testdata/dumpfile-parity-expected.dump");
    if dump != expected {
        // Print both for the pin update; keep the failure actionable.
        eprintln!("--- emitted ---\n{dump}--- expected ---\n{expected}");
    }
    assert_eq!(dump, expected);
}

// ---------------------------------------------------------------------------
// Comparator unit tests (no container tools, memory-backed)
// ---------------------------------------------------------------------------

#[test]
fn comparator_resolves_hardlink_rows() {
    let bootc = concat!(
        "/ 0 40755 3 0 0 0 100.0 - - -\n",
        "/usr 0 40755 2 0 0 0 100.0 - - -\n",
        "/usr/bin 0 40755 2 0 0 0 100.0 - - -\n",
        "/usr/bin/e2fsck 373712 100755 2 0 0 0 100.0 9a/2ffd2e5f - 9a2ffd2e5f\n",
        "/usr/bin/fsck.ext4 0 @120000 - - - - 0.0 /usr/bin/e2fsck - -\n",
    );
    let ours = concat!(
        "/ 0 40755 3 0 0 0 0.0 - - -\n",
        "/usr 0 40755 2 0 0 0 0.0 - - -\n",
        "/usr/bin 0 40755 2 0 0 0 0.0 - - -\n",
        "/usr/bin/e2fsck 373712 100755 1 0 0 0 0.0 9a/2ffd2e5f - 9a2ffd2e5f\n",
        "/usr/bin/fsck.ext4 373712 100755 1 0 0 0 0.0 9a/2ffd2e5f - 9a2ffd2e5f\n",
    );
    let report = compare_dumps(bootc, ours);
    // No shape differences: hardlink resolution worked.
    assert!(report.only_bootc.is_empty(), "{:?}", report.only_bootc);
    assert!(report.only_naedoko.is_empty(), "{:?}", report.only_naedoko);
    // Both hardlinked paths carry the nlink difference (real nlink 2 vs
    // naedoko's 1) and every path the mtime difference; content is equal
    // after resolution.
    assert_eq!(report.categories["nlink"].0, 2);
    assert_eq!(report.categories["mtime"].0, 5);
    assert!(!report.categories.contains_key("content"));
}

#[test]
fn comparator_flags_shape_and_xattr_categories() {
    let bootc = concat!(
        "/ 0 40755 3 0 0 0 100.0 - - -\n",
        "/tmp 0 41777 2 0 0 0 100.0 - - -\n",
        "/tmp/leftover 2 100644 1 0 0 0 100.0 - t\\n - ",
        "security.selinux=system_u:object_r:tmp_t:s0\n",
        "/usr 0 40755 2 0 0 0 100.0 - - - ",
        "security.selinux=system_u:object_r:usr_t:s0\n",
    );
    let ours = concat!(
        "/ 0 40755 2 0 0 0 0.0 - - -\n",
        "/tmp 0 41777 2 0 0 0 0.0 - - -\n",
        "/usr 0 40755 2 0 0 0 0.0 - - - ",
        // naedoko's labeler appends the NUL bootc does not write.
        "security.selinux=system_u:object_r:usr_t:s0\\x00\n",
    );
    let report = compare_dumps(bootc, ours);
    assert_eq!(report.only_bootc, vec!["/tmp/leftover"]);
    assert!(report.only_naedoko.is_empty());
    // mtime on every common path, nlink only on the root, the NUL-only
    // label difference on /usr, and nothing else.
    assert_eq!(report.categories["mtime"].0, 3);
    assert_eq!(report.categories["nlink"].0, 1);
    assert_eq!(report.categories["xattr_selinux_nul"].0, 1);
    let mut present = report.present();
    present.sort_unstable();
    assert_eq!(present, vec!["mtime", "nlink", "xattr_selinux_nul"]);
}

#[test]
fn escaping_round_trips_the_composefs_forms() {
    let mut s = String::new();
    escape_field(&mut s, b"");
    assert_eq!(s, "-");
    s.clear();
    escape_field(&mut s, b"-");
    assert_eq!(s, "\\x2d");
    s.clear();
    escape_field(&mut s, b"a b\nc\\d");
    assert_eq!(s, "a\\x20b\\nc\\\\d");
    assert_eq!(unescape(s.as_bytes()), b"a b\nc\\d");
    s.clear();
    escape_raw(&mut s, b"security.selinux", true);
    assert_eq!(s, "security.selinux");
    // `=` is escaped only in xattr key/value fields.
    s.clear();
    escape_raw(&mut s, b"a=b", true);
    assert_eq!(s, "a\\x3db");
    s.clear();
    escape_raw(&mut s, b"a=b", false);
    assert_eq!(s, "a=b");
}

// ---------------------------------------------------------------------------
// Oracle: the real ucore image against a fresh bootc computation
// ---------------------------------------------------------------------------

fn podman_bin() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        let sep = if cfg!(windows) { ';' } else { ':' };
        for dir in path_var.split(sep) {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("podman");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join("podman");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn skip(reason: &str) {
    eprintln!("SKIP: {reason}");
}

/// Removes the oracle container on drop so a failed assertion does not
/// leak it into the local podman store.
struct ContainerGuard {
    podman: PathBuf,
    id: String,
}

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new(&self.podman)
            .args(["rm", &self.id])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

#[test]
fn dumpfile_oracle_ucore() {
    let Some(podman) = podman_bin() else {
        skip("podman not found");
        return;
    };
    let image = std::env::var("NAEDOKO_DUMPFILE_IMAGE")
        .unwrap_or_else(|_| DEFAULT_ORACLE_IMAGE.to_string());

    // The image must exist in the local store; absent means skip.
    let exists = std::process::Command::new(&podman)
        .args(["image", "exists", &image])
        .status()
        .expect("spawn podman image exists");
    if !exists.success() {
        skip(&format!("image {image} not in local podman store"));
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let cidfile = dir.path().join("cid");

    // bootc's own view: mount the image read-only inside itself and let
    // bootc compute the digest and write its dumpfile. The digest on
    // stdout must be the sealed value the UKI embeds.
    let out = std::process::Command::new(&podman)
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "-u",
            "root",
            "--cidfile",
        ])
        .arg(&cidfile)
        .arg("--mount")
        .arg(format!("type=image,src={image},target=/target"))
        .arg(&image)
        .args([
            "bootc",
            "container",
            "compute-composefs-digest",
            "--write-dumpfile-to",
            "/tmp/bootc.dump",
            "/target",
        ])
        .output()
        .expect("spawn podman run bootc");
    assert!(
        out.status.success(),
        "bootc compute failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let digest = String::from_utf8(out.stdout.trim_ascii().to_vec()).expect("digest is UTF-8");
    assert_eq!(
        digest, SEALED_UCORE_DIGEST,
        "the local {image} no longer seals the pinned digest; re-pin deliberately"
    );

    let cid = std::fs::read_to_string(&cidfile).expect("cidfile");
    let _guard = ContainerGuard {
        podman: podman.clone(),
        id: cid.trim().to_string(),
    };
    let bootc_dump_path = dir.path().join("bootc.dump");
    let cp = std::process::Command::new(&podman)
        .args(["cp", &format!("{}:tmp/bootc.dump", cid.trim())])
        .arg(&bootc_dump_path)
        .output()
        .expect("spawn podman cp");
    assert!(
        cp.status.success(),
        "podman cp failed: {}",
        String::from_utf8_lossy(&cp.stderr)
    );
    let bootc_dump = std::fs::read_to_string(&bootc_dump_path).expect("read bootc dump");

    // naedoko's view of the same image: resolve (podman save, the
    // production path), flatten, label with the image's own policy,
    // apply the native commit-tree transform, then emit the dumpfile.
    let extraction =
        naedoko_oci_image::resolve_image(&format!("docker://{image}")).expect("resolve image");
    let (mut tree, _stats) =
        naedoko::pipeline::store::flatten_layers(&extraction.layer_paths).expect("flatten");
    let mut log = Vec::new();
    naedoko::pipeline::store::label_repoless_tree(&mut tree, false, &mut log)
        .expect("label with the image's own policy");
    naedoko::pipeline::store::native_commit_tree(&mut tree, false, &mut log).expect("commit tree");
    let ours = emit_dumpfile(&tree);

    let report = compare_dumps(&bootc_dump, &ours);
    eprintln!(
        "oracle: bootc dump has {} lines",
        bootc_dump.lines().count()
    );
    eprintln!("oracle: naedoko dump has {} lines", ours.lines().count());
    eprintln!(
        "oracle: {} paths only in bootc, {} only in naedoko",
        report.only_bootc.len(),
        report.only_naedoko.len()
    );
    for p in &report.only_bootc {
        eprintln!("oracle: only in bootc: {p}");
    }
    for p in &report.only_naedoko {
        eprintln!("oracle: only in naedoko: {p}");
    }
    for (category, (count, example)) in &report.categories {
        eprintln!("oracle: category {category}: {count} rows, e.g. {example}");
    }

    // The pinned divergence signature: the exact category set and path sets
    // the current pipeline produces against this image. Tasks 2 to 5 shrink
    // this signature to empty; any NEW category fails here so no divergence
    // slips in unreviewed. Items are numbered per the Task 1 divergence list
    // in the SDD ledger.
    //
    // Measured 2026-12-31 against the local ucore image: 68328 lines on
    // both sides, zero path-set differences, mtime 49178 rows, nlink 5624
    // rows, xattr_selinux_nul 68328 rows.
    assert!(
        report.only_bootc.is_empty() && report.only_naedoko.is_empty(),
        "tree shape differs: only bootc {:?}, only naedoko {:?}",
        report.only_bootc,
        report.only_naedoko
    );
    let mut present = report.present();
    present.sort_unstable();
    assert_eq!(
        present,
        vec![
            // item 4: hardlink identity is lost, so nlink is 1 everywhere (Task 5).
            "nlink",
        ],
        "divergence categories changed; re-pin deliberately and record why — Task 4 removed xattr_selinux_nul (implemented ruling: allowlist keeps only security.capability, security.selinux regenerated from image policy with raw context bytes no trailing NUL, per docs/composefs-parity.md selabel.rs:370-429,598-620; previously 68328 rows had trailing NUL)"
    );
}

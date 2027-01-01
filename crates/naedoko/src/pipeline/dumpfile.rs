//! The composefs dumpfile text format, emit side.
//!
//! One row per path: `path size mode nlink uid gid rdev mtime payload
//! content digest` followed by one `key=value` pair per xattr. The
//! `@120000` marker is the hardlink row form: the second and later paths
//! that share one inode print `path 0 @120000 - - - - 0.0 target - -`
//! (composefs 0.10.0 `src/dumpfile.rs:283-296`, `356-374`). The walk is
//! depth-first pre-order with children in name byte order
//! (`src/dumpfile.rs:323-354`). This is the comparison plane the parity
//! wave uses: the composefs-ctl oracle and the digest computation accept
//! the same text.

use std::collections::BTreeMap;

use naedoko_stage::{NodeKind, Tree};

// ---------------------------------------------------------------------------
// Escaping (composefs 0.10.0 src/dumpfile.rs:29-98)
// ---------------------------------------------------------------------------

/// Escapes a dumpfile field that uses `-` as its empty sentinel
/// (`write_escaped`): empty maps to `-`, a bare `-` maps to `\x2d`.
pub fn escape_field(out: &mut String, bytes: &[u8]) {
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
pub fn escape_raw(out: &mut String, bytes: &[u8], escape_equals: bool) {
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

/// Files at or below this size serialize their content inline in the
/// dumpfile; larger files print the object-store pathname and the
/// fs-verity digest. From composefs 0.10.0 `src/lib.rs:96`
/// (`INLINE_CONTENT_MAX_V0 = 64`); `src/fs.rs:618` applies it when reading
/// a mounted root.
const INLINE_CONTENT_MAX_V0: usize = 64;

/// Prints the dumpfile for naedoko's staged commit tree.
///
/// The walk is depth-first pre-order with children in name byte order,
/// matching composefs's `Directory::sorted_entries` (BTreeMap over `OsStr`)
/// driven from `DumpfileWriter::write_dir` (composefs 0.10.0
/// `src/dumpfile.rs:323-354`).
///
/// naedoko's stage tree models three node kinds only (directories, regular
/// files, symlinks); device, FIFO and socket rows cannot arise. Hardlink
/// identity is the flatten's leaf key: the canonical occurrence (first in
/// walk order) prints the full row with the real nlink and every later
/// occurrence prints the `@120000` hardlink row (composefs
/// `src/dumpfile.rs:283-296`, `356-374`).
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
    // Hardlink leaf: canonical path and link count per grouped path.
    let mut leaf: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for group in tree.hardlink_leaf_groups() {
        let canonical = group[0].clone();
        let nlink = group.len();
        for member in &group {
            leaf.insert(member.clone(), (canonical.clone(), nlink));
        }
    }
    let mut out = String::new();
    write_dir_row(tree, &mut out, "/", &children, &leaf);
    out
}

fn write_dir_row(
    tree: &Tree,
    out: &mut String,
    path: &str,
    children: &BTreeMap<String, Vec<String>>,
    leaf: &BTreeMap<String, (String, usize)>,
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
        match &tree
            .node(kid)
            .unwrap_or_else(|| panic!("dumpfile emitter: missing child {kid}"))
            .kind
        {
            NodeKind::Directory => write_dir_row(tree, out, kid, children, leaf),
            NodeKind::File => {
                let node = tree
                    .node(kid)
                    .unwrap_or_else(|| panic!("dumpfile emitter: missing child {kid}"));
                write_file_row(out, kid, node, leaf);
            }
            NodeKind::Symlink => {
                let node = tree
                    .node(kid)
                    .unwrap_or_else(|| panic!("dumpfile emitter: missing child {kid}"));
                write_symlink_row(out, kid, node, leaf);
            }
        }
    }
}

/// The hardlink row (composefs `src/dumpfile.rs:283-296`): the stat fields
/// print `-` and the mtime column is the literal `0.0`.
fn write_hardlink_row(out: &mut String, path: &str, target: &str) {
    escape_field(out, path.as_bytes());
    out.push_str(" 0 @120000 - - - - 0.0 ");
    escape_field(out, target.as_bytes());
    out.push_str(" - -\n");
}

fn write_file_row(
    out: &mut String,
    path: &str,
    node: &naedoko_stage::Node,
    leaf: &BTreeMap<String, (String, usize)>,
) {
    if let Some((canonical, nlink)) = leaf.get(path) {
        if canonical != path {
            write_hardlink_row(out, path, canonical);
            return;
        }
        write_file_full_row(out, path, node, *nlink);
        return;
    }
    write_file_full_row(out, path, node, 1);
}

fn write_file_full_row(out: &mut String, path: &str, node: &naedoko_stage::Node, nlink: usize) {
    let size = node.content.len();
    if size <= INLINE_CONTENT_MAX_V0 {
        write_row(
            out,
            path,
            0o100000,
            node.mode,
            size,
            nlink,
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
            nlink,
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

fn write_symlink_row(
    out: &mut String,
    path: &str,
    node: &naedoko_stage::Node,
    leaf: &BTreeMap<String, (String, usize)>,
) {
    if let Some((canonical, nlink)) = leaf.get(path) {
        if canonical != path {
            write_hardlink_row(out, path, canonical);
            return;
        }
        write_symlink_full_row(out, path, node, *nlink);
        return;
    }
    write_symlink_full_row(out, path, node, 1);
}

fn write_symlink_full_row(out: &mut String, path: &str, node: &naedoko_stage::Node, nlink: usize) {
    write_row(
        out,
        path,
        0o120000,
        node.mode,
        node.target.len(),
        nlink,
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

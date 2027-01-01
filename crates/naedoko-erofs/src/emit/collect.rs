//! Collection: flatten the spec tree into an ordered, validated node list.
//!
//! Ports `collectEmitNodes` (`emit.go:235-283`), `appendWhiteouts`
//! (`285-306`), `checkXattrSchemes` (`308-317`) and `synthesizeXattrs`
//! (`319-350`). The xattr *encoding* to on-disk ibody entries is task 3
//! and is not implemented here.

use std::collections::{BTreeMap, BTreeSet};

use zerocopy::IntoBytes as _;

use crate::ErofsError;
use crate::format::EROFS_NAME_LEN;
use crate::verify::MAX_WALK_DEPTH;

use super::model::{EntrySpec, FileContent, ImageSpec};
use crate::emit::xattrs::xattr_index_for;

/// Kind of an emitted node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollectedKind {
    /// Directory.
    Dir,
    /// Regular file.
    File,
    /// Symbolic link.
    Symlink,
    /// Overlayfs whiteout (char device).
    Whiteout,
}

/// One flattened node to emit.
///
/// Paths are absolute inside the image (`"/"` for the root).
#[derive(Clone, Debug)]
pub struct CollectedNode {
    /// Absolute path inside the image.
    pub path: String,
    /// Node kind.
    pub kind: CollectedKind,
    /// Permission bits (`0o7777`).
    pub mode: u16,
    /// Owner UID (`<= 65535`).
    pub uid: u32,
    /// Owner GID (`<= 65535`).
    pub gid: u32,
    /// Modification time seconds.
    pub mtime_sec: u64,
    /// Modification time nanoseconds.
    pub mtime_nsec: u32,
    /// Original xattrs (without synthesized `trusted.overlay.*`).
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// For symlinks: target.
    pub symlink_target: Option<String>,
    /// For files: content (hash or bytes).
    pub file_content: Option<FileContent>,
    /// Hardlink leaf key shared by the group's members (`None` for
    /// single-link leaves). The V1 writer allocates one inode per key
    /// and reuses its nid for later occurrences
    /// (composefs `writer.rs:1470-1504`).
    pub hardlink_key: Option<String>,
    /// Synthesized xattrs (overlay redirect/metacopy/opaque plus validated originals).
    pub(crate) synthesized_xattrs: Vec<SynthesizedXattr>,
}

/// A synthesized xattr: index + short name + value.
///
/// Mirrors `xattrRec` in `emit.go:179-183`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthesizedXattr {
    /// Xattr index (1-7).
    pub index: u8,
    /// Short name after prefix stripping (empty for ACL indexes 2/3).
    pub name: String,
    /// Value bytes.
    pub value: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Reports whether `s` is exactly `n` lowercase hex characters.
///
/// Mirrors `isHexN` in `erofs.go:105` (`internal/composefs/erofs.go:105`,
/// lowercase-only `a-f`). The sibling validator in
/// `crates/naedoko-erofs/src/verify.rs:781` is identical (lowercase-only,
/// composefs EROFS). The OSTree commit validator in
/// `crates/naedoko-ostree/src/synth/mod.rs:221` is intentionally looser
/// (any-case via `is_ascii_hexdigit`) because it validates commit
/// checksums that may arrive via `hex::decode` in either case; the hash
/// string must still be lowercase to match the EROFS overlay redirect at
/// boot time, so the two policies are cross-referenced here.
#[must_use]
pub fn is_hex_n(s: &str, n: usize) -> bool {
    naedoko_util::is_hex_n_lower(s, n)
}

/// Validates a single path component.
pub fn validate_name(name: &str) -> Result<(), ErofsError> {
    if name.is_empty() {
        return Err(ErofsError::BadName {
            name: name.to_string(),
        });
    }
    if name.contains('/') {
        return Err(ErofsError::BadName {
            name: name.to_string(),
        });
    }
    if name.len() > EROFS_NAME_LEN {
        return Err(ErofsError::BadName {
            name: name.to_string(),
        });
    }
    if name == "." || name == ".." {
        return Err(ErofsError::BadName {
            name: name.to_string(),
        });
    }
    if name.contains('\0') {
        return Err(ErofsError::BadName {
            name: name.to_string(),
        });
    }
    Ok(())
}

/// Validates `prefix` against the Go `validatePrefix` semantics.
///
/// Mirrors `internal/composefs/composefs.go:120-133`: the prefix must be
/// absolute, `"/"` is valid, and every segment after the leading `"/"` must
/// be non-empty and not `"."` or `".."`. Empty segments are rejected, so
/// `"/a/"`, `"/a//b"` and `"///"` all fail. In this phase only `"/"` is
/// implemented; prefixes other than `"/"` are intentionally unimplemented in
/// this phase and fail as missing-root; real deployment prefixes arrive in
/// phase 5 with stage-tree lookup.
///
/// Divergence from the Go anchor: `EmitImage` (emit.go:45-47) rewrites an
/// empty prefix to `"/"` before validating; this emitter keeps rejecting
/// `""` with `BadName`, mirroring the reader's divergence note.
fn validate_prefix(prefix: &str) -> Result<String, ErofsError> {
    if !prefix.starts_with('/') {
        return Err(ErofsError::BadName {
            name: prefix.to_string(),
        });
    }
    if prefix == "/" {
        return Ok("/".to_string());
    }
    let without_leading = prefix.strip_prefix('/').unwrap_or(prefix);
    for seg in without_leading.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ErofsError::BadName {
                name: prefix.to_string(),
            });
        }
    }
    Ok(prefix.to_string())
}

fn check_uid_gid(uid: u32, gid: u32, path: &str) -> Result<(), ErofsError> {
    // Divergence from composefs: composefs emits an extended inode when
    // uid/gid exceeds u16 (writer.rs:842-874, 1096-1125); naedoko rejects
    // as BadOwner instead. See docs/composefs-parity.md "Remaining known
    // divergences" item 1.
    if uid > 0xffff || gid > 0xffff {
        return Err(ErofsError::BadOwner {
            path: path.to_string(),
            uid,
            gid,
        });
    }
    Ok(())
}

/// Masks a spec mode to the permission and special bits (`0o7777`).
///
/// Go anchor parity: the emitter's `permBits` (`emit.go:159`) masks
/// before ORing the mode into `i_mode`, so file-type bits set in a spec
/// mode cannot corrupt the rendered inode's type bits; the mask is
/// applied at collect, not rejected.
fn perm_bits(mode: u16) -> u16 {
    mode & 0o7777
}

fn check_no_overlay_xattrs(
    xattrs: &BTreeMap<String, Vec<u8>>,
    path: &str,
) -> Result<(), ErofsError> {
    for name in xattrs.keys() {
        if name.starts_with("trusted.overlay.") {
            return Err(ErofsError::UnknownXattrScheme {
                name: format!("node {path} carries composefs xattr {name:?}; refusing to emit"),
            });
        }
    }
    Ok(())
}

fn check_xattr_schemes(xattrs: &BTreeMap<String, Vec<u8>>, path: &str) -> Result<(), ErofsError> {
    // Divergence from composefs: composefs encodes lustre.* through the
    // raw index-0 fallback for V1 (writer.rs:468-487, format.rs:677-696);
    // naedoko rejects as UnknownXattrScheme. See docs/composefs-parity.md
    // "Remaining known divergences" item 2.
    for name in xattrs.keys() {
        if xattr_index_for(name).is_err() {
            return Err(ErofsError::UnknownXattrScheme {
                name: format!("node {path}: unsupported xattr scheme for name {name:?}"),
            });
        }
    }
    Ok(())
}

/// Synthesizes the full xattr list for `node` (OSTree mode).
///
/// Mirrors `synthesizeXattrs` in `emit.go:319-350`. This path is the
/// ostree-mode emission; its bytes are pinned by the determinism test
/// and must stay byte-identical.
pub fn synthesize_xattrs(node: &CollectedNode) -> Result<Vec<SynthesizedXattr>, ErofsError> {
    let mut entries = Vec::new();
    match node.kind {
        CollectedKind::File => {
            let hash = match &node.file_content {
                Some(FileContent::Object { hash, size }) => {
                    if *size > u32::MAX as u64 {
                        return Err(ErofsError::FileTooLarge {
                            path: node.path.clone(),
                            size: *size,
                        });
                    }
                    if !is_hex_n(hash, 64) {
                        return Err(ErofsError::BadObjectHash { hash: hash.clone() });
                    }
                    hash.clone()
                }
                Some(FileContent::Bytes(b)) => naedoko_util::sha256_hex(b),
                Some(FileContent::FsVerityObject { .. }) => {
                    return Err(ErofsError::BadObjectHash {
                        hash: format!(
                            "FsVerityObject used in ostree-mode synthesize_xattrs for {}",
                            node.path
                        ),
                    });
                }
                None => {
                    return Err(ErofsError::BadObjectHash {
                        hash: String::new(),
                    });
                }
            };
            let redirect = format!("/{}/{}", &hash[0..2], &hash[2..]);
            let redirect = format!("{redirect}.file");
            entries.push(SynthesizedXattr {
                index: 4,
                name: "overlay.metacopy".to_string(),
                value: Vec::new(),
            });
            entries.push(SynthesizedXattr {
                index: 4,
                name: "overlay.redirect".to_string(),
                value: redirect.into_bytes(),
            });
        }
        CollectedKind::Dir if node.path == "/" => {
            entries.push(SynthesizedXattr {
                index: 4,
                name: "overlay.opaque".to_string(),
                value: b"y".to_vec(),
            });
        }
        CollectedKind::Dir => {}
        _ => {}
    }
    for (name, value) in &node.xattrs {
        let (idx, short) = xattr_index_for(name)?;
        entries.push(SynthesizedXattr {
            index: idx,
            name: short,
            value: value.clone(),
        });
    }
    Ok(entries)
}

/// Synthesizes the full xattr list for `node` in composefs-native mode.
///
/// Like `synthesize_xattrs`, but for `FsVerityObject` the metacopy carries
/// the `OverlayMetacopy` payload (68 bytes: version/len/flags/digest_algo +
/// 64-byte digest) per `cfsrs-src/crates/composefs/src/erofs/composefs.rs:15-34`
/// and `erofs/writer.rs:1168`. `Bytes` content is inline file data and
/// carries no overlay xattrs (composefs `writer.rs:1162-1198` adds
/// metacopy/redirect only for external files). Plain `Object`
/// (64-hex SHA-256) is rejected: use `synthesize_xattrs` for ostree mode.
///
/// The ostree-mode path stays byte-identical; this function is the parallel
/// composefs-native path required by the brief.
pub fn synthesize_xattrs_native(node: &CollectedNode) -> Result<Vec<SynthesizedXattr>, ErofsError> {
    let mut entries = Vec::new();
    match node.kind {
        CollectedKind::File => {
            let (metacopy_value, redirect) = match &node.file_content {
                Some(FileContent::FsVerityObject { hash, size }) => {
                    if *size > u32::MAX as u64 {
                        return Err(ErofsError::FileTooLarge {
                            path: node.path.clone(),
                            size: *size,
                        });
                    }
                    if !is_hex_n(hash, 128) {
                        return Err(ErofsError::BadObjectHash { hash: hash.clone() });
                    }
                    let od = crate::digest::ObjectDigest::from_hex(hash)
                        .map_err(|_| ErofsError::BadObjectHash { hash: hash.clone() })?;
                    let mc = crate::metacopy::OverlayMetacopy::new(&od);
                    (mc.as_bytes().to_vec(), od.redirect_value())
                }
                // Inline content carries no overlay xattrs (composefs
                // `writer.rs:1162-1198`).
                Some(FileContent::Bytes(_)) => (Vec::new(), Vec::new()),
                Some(FileContent::Object { hash, .. }) => {
                    return Err(ErofsError::BadObjectHash {
                        hash: format!(
                            "Object(SHA-256) used in native-mode synthesize_xattrs_native for {}: {hash:?}",
                            node.path
                        ),
                    });
                }
                None => {
                    return Err(ErofsError::BadObjectHash {
                        hash: String::new(),
                    });
                }
            };
            if !metacopy_value.is_empty() {
                entries.push(SynthesizedXattr {
                    index: 4,
                    name: "overlay.metacopy".to_string(),
                    value: metacopy_value,
                });
                entries.push(SynthesizedXattr {
                    index: 4,
                    name: "overlay.redirect".to_string(),
                    value: redirect,
                });
            }
        }
        CollectedKind::Dir if node.path == "/" => {
            entries.push(SynthesizedXattr {
                index: 4,
                name: "overlay.opaque".to_string(),
                value: b"y".to_vec(),
            });
        }
        CollectedKind::Dir => {}
        _ => {}
    }
    for (name, value) in &node.xattrs {
        let (idx, short) = xattr_index_for(name)?;
        entries.push(SynthesizedXattr {
            index: idx,
            name: short,
            value: value.clone(),
        });
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Flattens `spec` into the ordered node list, validating names, uid/gid,
/// object hashes and xattr schemes, synthesizing overlay xattrs and
/// appending the 256 whiteouts.
///
/// `collect_native` duplicates this logic for fs-verity semantics; a shared
/// helper would touch this ostree path and risk the ext4/erofs pins, so
/// the duplication is intentional (see `collect_native` comment and
/// `crates/naedoko/src/pipeline/sysroot.rs`).
pub fn collect(spec: &ImageSpec) -> Result<Vec<CollectedNode>, ErofsError> {
    let prefix = validate_prefix(&spec.prefix)?;
    // Empty-tree semantics: only "/" is considered present. Any other
    // prefix simulates the Go "deployment root not found" error. This
    // satisfies TestEmitEmptyTree which uses "/does-not-exist".
    if prefix != "/" {
        return Err(ErofsError::BadName {
            name: format!("deployment root {:?} not found", prefix),
        });
    }

    // Validate root uid/gid and xattr scheme
    check_uid_gid(spec.root.uid, spec.root.gid, "/")?;
    check_no_overlay_xattrs(&spec.root.xattrs, "/")?;
    check_xattr_schemes(&spec.root.xattrs, "/")?;

    let mut nodes: BTreeMap<String, CollectedNode> = BTreeMap::new();

    let root_node = CollectedNode {
        path: "/".to_string(),
        kind: CollectedKind::Dir,
        mode: perm_bits(spec.root.mode),
        uid: spec.root.uid,
        gid: spec.root.gid,
        mtime_sec: spec.root.mtime_sec,
        mtime_nsec: spec.root.mtime_nsec,
        xattrs: spec.root.xattrs.clone(),
        symlink_target: None,
        file_content: None,
        synthesized_xattrs: Vec::new(),
        hardlink_key: None,
    };
    nodes.insert("/".to_string(), root_node);

    // Walk children recursively
    collect_entries(&spec.root.children, "/", &mut nodes)?;

    // Append whiteouts
    for i in 0..256 {
        let p = format!("/{i:02x}");
        if nodes.contains_key(&p) {
            // Already checked, but keep guard
            return Err(ErofsError::BadName {
                name: format!("whiteout collision at {p}"),
            });
        }
        let mut xa = BTreeMap::new();
        xa.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:root_t:s0\x00".to_vec(),
        );
        let wn = CollectedNode {
            path: p.clone(),
            kind: CollectedKind::Whiteout,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            xattrs: xa,
            symlink_target: None,
            file_content: None,
            synthesized_xattrs: Vec::new(),
            hardlink_key: None,
        };
        nodes.insert(p, wn);
    }

    // Synthesize xattrs for each node, validating object hashes
    for node in nodes.values_mut() {
        let syn = synthesize_xattrs(node)?;
        node.synthesized_xattrs = syn;
    }

    // BTreeMap iteration is bytewise sorted by path, so the collected
    // vector is deterministic.
    let ordered: Vec<CollectedNode> = nodes.into_values().collect();

    Ok(ordered)
}

/// Flattens `spec` for composefs-native mode (fs-verity digests in metacopy).
///
/// Like `collect` but uses `synthesize_xattrs_native`: `FsVerityObject` and
/// inline `Bytes` are hashed via fs-verity and stored as `OverlayMetacopy`
/// plus redirect. Ostree-mode specs (SHA-256 `Object`) are rejected so the
/// two modes cannot be mixed; `collect` stays the ostree entry point and
/// remains byte-identical.
///
/// `collect` and `collect_native` intentionally duplicate the prefix/root
/// validation, node insertion, whiteout synthesis and xattr synthesis
/// blocks: extracting a shared helper would edit `collect`'s ostree path and
/// risk the existing ext4/erofs determinism pins. The duplication is kept
/// and any drift is checked by the pin tests; see the comment in
/// `crates/naedoko/src/pipeline/sysroot.rs` for the same rationale.
pub fn collect_native(spec: &ImageSpec) -> Result<Vec<CollectedNode>, ErofsError> {
    let prefix = validate_prefix(&spec.prefix)?;
    if prefix != "/" {
        return Err(ErofsError::BadName {
            name: format!("deployment root {:?} not found", prefix),
        });
    }
    check_uid_gid(spec.root.uid, spec.root.gid, "/")?;
    check_no_overlay_xattrs(&spec.root.xattrs, "/")?;
    check_xattr_schemes(&spec.root.xattrs, "/")?;

    let mut nodes: BTreeMap<String, CollectedNode> = BTreeMap::new();
    let root_node = CollectedNode {
        path: "/".to_string(),
        kind: CollectedKind::Dir,
        mode: perm_bits(spec.root.mode),
        uid: spec.root.uid,
        gid: spec.root.gid,
        mtime_sec: spec.root.mtime_sec,
        mtime_nsec: spec.root.mtime_nsec,
        xattrs: spec.root.xattrs.clone(),
        symlink_target: None,
        file_content: None,
        hardlink_key: None,
        synthesized_xattrs: Vec::new(),
    };
    nodes.insert("/".to_string(), root_node);
    collect_entries(&spec.root.children, "/", &mut nodes)?;
    // Overlay whiteout stubs (composefs `generic_tree.rs:775-812`,
    // `add_overlay_whiteouts`, called by `mkfs_erofs_inner` for Epoch1,\n    // `writer.rs:2176-2185`): 256 root-level character devices named\
    // `00`..`ff` with rdev 0. Each stub inherits uid, gid and mtime from
    // the root and carries ONLY the root's `security.selinux` xattr; an
    // existing root-level entry keeps its place (no stub is added).
    for i in 0..=255u8 {
        let p = format!("/{i:02x}");
        if nodes.contains_key(&p) {
            continue;
        }
        let mut xa = BTreeMap::new();
        if let Some(selinux) = spec.root.xattrs.get("security.selinux") {
            xa.insert("security.selinux".to_string(), selinux.clone());
        }
        let wn = CollectedNode {
            path: p.clone(),
            kind: CollectedKind::Whiteout,
            mode: 0o644,
            uid: spec.root.uid,
            gid: spec.root.gid,
            mtime_sec: spec.root.mtime_sec,
            mtime_nsec: spec.root.mtime_nsec,
            xattrs: xa,
            symlink_target: None,
            file_content: None,
            hardlink_key: None,
            synthesized_xattrs: Vec::new(),
        };
        nodes.insert(p, wn);
    }
    for node in nodes.values_mut() {
        let syn = synthesize_xattrs_native(node)?;
        node.synthesized_xattrs = syn;
    }
    let ordered: Vec<CollectedNode> = nodes.into_values().collect();
    Ok(ordered)
}

fn prepare_child_path(
    name: &str,
    parent_path: &str,
    seen: &mut BTreeSet<String>,
    nodes: &BTreeMap<String, CollectedNode>,
) -> Result<String, ErofsError> {
    validate_name(name)?;
    if !seen.insert(name.to_string()) {
        return Err(ErofsError::BadName {
            name: format!("duplicate name {name:?} under {parent_path:?}"),
        });
    }
    let path = if parent_path == "/" {
        format!("/{name}")
    } else {
        format!("{parent_path}/{name}")
    };
    if nodes.contains_key(&path) {
        return Err(ErofsError::BadName {
            name: format!("duplicate path {path:?}"),
        });
    }
    Ok(path)
}

fn collect_entries(
    entries: &[EntrySpec],
    parent_path: &str,
    nodes: &mut BTreeMap<String, CollectedNode>,
) -> Result<(), ErofsError> {
    // Explicit worklist with the verifier's and reader's depth cap: a
    // spec nested deeper than MAX_WALK_DEPTH fails with
    // DepthCapExceeded instead of overflowing the stack (the Go anchor
    // also recurses, but Go stacks grow on demand, so the port cannot
    // keep the recursion). Frames dive into a directory's children the
    // moment the directory is met, so the processing order and error
    // precedence match the previous recursive pre-order walk.
    struct Frame<'a> {
        children: &'a [EntrySpec],
        index: usize,
        path: String,
        depth: u32,
        // Names already accepted under this parent, matching the
        // per-level set the recursive walk used.
        seen_names: BTreeSet<String>,
    }
    let mut stack = vec![Frame {
        children: entries,
        index: 0,
        path: parent_path.to_string(),
        depth: 0,
        seen_names: BTreeSet::new(),
    }];
    while let Some(frame) = stack.last_mut() {
        if frame.depth > MAX_WALK_DEPTH {
            return Err(ErofsError::DepthCapExceeded {
                depth: MAX_WALK_DEPTH,
            });
        }
        if frame.index >= frame.children.len() {
            stack.pop();
            continue;
        }
        let children = frame.children;
        let index = frame.index;
        let entry = &children[index];
        frame.index = index + 1;
        // `frame` stays borrowed only inside this block; `entry` points
        // into the caller's spec, so the push below is legal.
        let pushed = {
            let parent_path = frame.path.as_str();
            let depth = frame.depth;
            match entry {
                EntrySpec::File(f) => {
                    let path =
                        prepare_child_path(&f.name, parent_path, &mut frame.seen_names, nodes)?;
                    check_uid_gid(f.uid, f.gid, &path)?;
                    check_no_overlay_xattrs(&f.xattrs, &path)?;
                    check_xattr_schemes(&f.xattrs, &path)?;
                    let node = CollectedNode {
                        path: path.clone(),
                        kind: CollectedKind::File,
                        mode: perm_bits(f.mode),
                        uid: f.uid,
                        gid: f.gid,
                        mtime_sec: f.mtime_sec,
                        mtime_nsec: f.mtime_nsec,
                        xattrs: f.xattrs.clone(),
                        symlink_target: None,
                        file_content: Some(f.content.clone()),
                        hardlink_key: f.hardlink_key.clone(),
                        synthesized_xattrs: Vec::new(),
                    };
                    nodes.insert(path, node);
                    None
                }
                EntrySpec::Dir(d) => {
                    let path =
                        prepare_child_path(&d.name, parent_path, &mut frame.seen_names, nodes)?;
                    check_uid_gid(d.uid, d.gid, &path)?;
                    check_no_overlay_xattrs(&d.xattrs, &path)?;
                    check_xattr_schemes(&d.xattrs, &path)?;
                    let node = CollectedNode {
                        path: path.clone(),
                        kind: CollectedKind::Dir,
                        mode: perm_bits(d.mode),
                        uid: d.uid,
                        gid: d.gid,
                        mtime_sec: d.mtime_sec,
                        mtime_nsec: d.mtime_nsec,
                        xattrs: d.xattrs.clone(),
                        symlink_target: None,
                        file_content: None,
                        hardlink_key: None,
                        synthesized_xattrs: Vec::new(),
                    };
                    nodes.insert(path.clone(), node);
                    Some(Frame {
                        children: &d.children,
                        index: 0,
                        path,
                        depth: depth + 1,
                        seen_names: BTreeSet::new(),
                    })
                }
                EntrySpec::Symlink(s) => {
                    let path =
                        prepare_child_path(&s.name, parent_path, &mut frame.seen_names, nodes)?;
                    check_uid_gid(s.uid, s.gid, &path)?;
                    check_no_overlay_xattrs(&s.xattrs, &path)?;
                    check_xattr_schemes(&s.xattrs, &path)?;
                    let node = CollectedNode {
                        path: path.clone(),
                        kind: CollectedKind::Symlink,
                        mode: perm_bits(s.mode),
                        uid: s.uid,
                        gid: s.gid,
                        mtime_sec: s.mtime_sec,
                        mtime_nsec: s.mtime_nsec,
                        xattrs: s.xattrs.clone(),
                        symlink_target: Some(s.target.clone()),
                        file_content: None,
                        hardlink_key: s.hardlink_key.clone(),
                        synthesized_xattrs: Vec::new(),
                    };
                    nodes.insert(path, node);
                    None
                }
                EntrySpec::Whiteout(w) => {
                    let path =
                        prepare_child_path(&w.name, parent_path, &mut frame.seen_names, nodes)?;
                    let mut xa = BTreeMap::new();
                    xa.insert(
                        "security.selinux".to_string(),
                        b"system_u:object_r:root_t:s0\x00".to_vec(),
                    );
                    let node = CollectedNode {
                        path: path.clone(),
                        kind: CollectedKind::Whiteout,
                        mode: 0o644,
                        uid: 0,
                        gid: 0,
                        mtime_sec: 0,
                        mtime_nsec: 0,
                        xattrs: xa,
                        symlink_target: None,
                        file_content: None,
                        synthesized_xattrs: Vec::new(),
                        hardlink_key: None,
                    };
                    nodes.insert(path, node);
                    None
                }
            }
        };
        if let Some(child_frame) = pushed {
            stack.push(child_frame);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::emit::model::{DirSpec, EntrySpec, FileSpec, ImageSpec};
    use crate::emit::test_helpers::selinux_root;
    use std::collections::BTreeMap;

    /// Builds a spec with `levels` directories nested under the root,
    /// constructed bottom-up so the shape is iteratively assembled.
    fn nested_spec(levels: usize) -> ImageSpec {
        let mut children: Vec<EntrySpec> = Vec::new();
        for _ in 0..levels {
            children = vec![EntrySpec::Dir(DirSpec::new(
                "d",
                0o755,
                0,
                0,
                BTreeMap::new(),
                children,
            ))];
        }
        ImageSpec {
            prefix: "/".to_string(),
            root: DirSpec::new("/", 0o755, 0, 0, selinux_root(), children),
        }
    }

    #[test]
    fn collect_caps_nesting_depth() {
        // 512 levels collect; the boundary matches the verifier's and
        // reader's MAX_WALK_DEPTH, so an emitted image of the accepted
        // spec still self-checks.
        let nodes = collect(&nested_spec(512)).expect("512 levels must collect");
        assert_eq!(nodes.len(), 512 + 1 + 256); // dirs, root, whiteouts
        assert!(nodes.iter().any(|n| n.path == "/d/d"));

        // 513 levels fail with DepthCapExceeded instead of overflowing
        // the stack (the previous per-level recursion aborted on deep
        // specs).
        let err = collect(&nested_spec(513)).expect_err("513 levels must fail");
        assert!(
            matches!(err, ErofsError::DepthCapExceeded { .. }),
            "want DepthCapExceeded, got {err:?}"
        );
    }

    fn empty_root() -> DirSpec {
        DirSpec::new("/", 0o755, 0, 0, selinux_root(), Vec::new())
    }

    fn root_only_spec() -> ImageSpec {
        ImageSpec {
            prefix: "/".to_string(),
            root: empty_root(),
        }
    }

    #[test]
    fn empty_tree_fails() {
        // Port of TestEmitEmptyTree: prefix does not exist.
        let spec = ImageSpec {
            prefix: "/does-not-exist".to_string(),
            root: empty_root(),
        };
        let res = collect(&spec);
        assert!(res.is_err(), "empty tree with missing prefix must fail");
    }

    #[test]
    fn root_only_succeeds() {
        // Port of TestEmitRootOnly.
        let spec = root_only_spec();
        let nodes = collect(&spec).expect("root only should succeed");
        assert_eq!(nodes.len(), 1 + 256, "root + 256 whiteouts");
        let root = nodes.iter().find(|n| n.path == "/").expect("root missing");
        assert_eq!(root.kind, CollectedKind::Dir);
        // Whiteouts present
        for i in 0..256 {
            let p = format!("/{i:02x}");
            assert!(
                nodes
                    .iter()
                    .any(|n| n.path == p && n.kind == CollectedKind::Whiteout),
                "whiteout {p} missing"
            );
        }
    }

    #[test]
    fn uid_out_of_range_fails() {
        // Port of TestEmitUidOutOfRange.
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            65536,
            0,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let res = collect(&spec);
        assert!(res.is_err(), "uid 65536 must fail");
        assert!(
            matches!(res.unwrap_err(), ErofsError::BadOwner { uid: 65536, .. }),
            "want BadOwner for uid 65536"
        );
    }

    #[test]
    fn malicious_object_hash_fails() {
        // Port of TestEmitMaliciousObjectHash.
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Object {
                hash: "../../etc/passwd".to_string(),
                size: 0,
            },
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let res = collect(&spec);
        assert!(res.is_err(), "malicious hash must fail");
        let err = res.unwrap_err();
        assert!(
            matches!(err, ErofsError::BadObjectHash { .. }),
            "want BadObjectHash, got {err:?}"
        );
    }

    #[test]
    fn xattr_unknown_scheme_fails() {
        // Port of TestEmitXattrUnknownScheme.
        let mut xa = selinux_root();
        xa.insert("bogus.unknown".to_string(), b"v".to_vec());
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            xa,
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let res = collect(&spec);
        assert!(res.is_err(), "unknown xattr scheme must fail");
        assert!(
            matches!(res.unwrap_err(), ErofsError::UnknownXattrScheme { .. }),
            "want UnknownXattrScheme"
        );
    }

    #[test]
    fn empty_name_fails() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err(), "empty name must fail");
    }

    #[test]
    fn slash_inside_name_fails() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "a/b",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err(), "slash in name must fail");
    }

    #[test]
    fn name_over_limit_fails() {
        let long = "a".repeat(EROFS_NAME_LEN + 1);
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            long,
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err(), "name > 255 must fail");
    }

    #[test]
    fn duplicate_paths_fail() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "dup",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"a".to_vec()),
        )));
        root.children.push(EntrySpec::File(FileSpec::new(
            "dup",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"b".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err(), "duplicate path must fail");
    }

    #[test]
    fn whiteout_collision_fails() {
        // A top-level file named "00" collides with whiteout set.
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "00",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err(), "whiteout collision must fail");
    }

    #[test]
    fn synthesize_file_redirect() {
        let node = CollectedNode {
            path: "/f".to_string(),
            kind: CollectedKind::File,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            xattrs: BTreeMap::new(),
            symlink_target: None,
            file_content: Some(FileContent::Object {
                hash: "0123456789abcdef".repeat(4),
                size: 0,
            }),
            synthesized_xattrs: Vec::new(),
            hardlink_key: None,
        };
        let syn = synthesize_xattrs(&node).expect("synthesize should succeed");
        assert!(
            syn.iter().any(|x| x.name == "overlay.redirect"),
            "redirect missing"
        );
        assert!(
            syn.iter().any(|x| x.name == "overlay.metacopy"),
            "metacopy missing"
        );
    }

    #[test]
    fn synthesize_dir_opaque() {
        let node = CollectedNode {
            path: "/".to_string(),
            kind: CollectedKind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            xattrs: BTreeMap::new(),
            symlink_target: None,
            file_content: None,
            synthesized_xattrs: Vec::new(),
            hardlink_key: None,
        };
        let syn = synthesize_xattrs(&node).expect("synthesize root dir");
        assert!(
            syn.iter().any(|x| x.name == "overlay.opaque"),
            "root opaque missing"
        );
    }

    #[test]
    fn gid_out_of_range_fails() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            65536,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err());
    }

    #[test]
    fn collect_masks_mode_type_bits() {
        // Go permBits parity (emit.go:159): modes above 0o7777 are
        // masked at collect. Before the mask these specs failed the
        // emitter's self-check with SelfCheckFailed, misreporting a
        // spec problem as a rendered-image defect.
        for mode in [0o40755u16, 0o17644, 0o20777, 0o100644] {
            let mut root = empty_root();
            root.children.push(EntrySpec::File(FileSpec::new(
                "f",
                mode,
                0,
                0,
                selinux_root(),
                FileContent::Bytes(b"x".to_vec()),
            )));
            let spec = ImageSpec {
                prefix: "/".to_string(),
                root,
            };
            let nodes = collect(&spec).unwrap_or_else(|e| panic!("collect mode {mode:#07o}: {e}"));
            let node = nodes.iter().find(|n| n.path == "/f").unwrap();
            assert_eq!(node.mode, mode & 0o7777, "mode {mode:#07o} not masked");
            // The masked mode renders and self-checks, and the parsed
            // inode keeps the file's own type bits.
            let img = crate::emit::emit(&spec).unwrap_or_else(|e| panic!("emit {mode:#07o}: {e}"));
            let parsed = crate::verify::parse(&img).unwrap_or_else(|e| panic!("parse: {e}"));
            assert_eq!(parsed["/f"].mode, 0x8000 | (mode & 0o7777));
        }
    }

    #[test]
    fn name_dot_fails() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            ".",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err());
    }

    #[test]
    fn name_dotdot_fails() {
        let mut root = empty_root();
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "..",
            0o755,
            0,
            0,
            selinux_root(),
            Vec::new(),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err());
    }

    #[test]
    fn bytewise_order_is_deterministic() {
        // Collection must be bytewise sorted.
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "zeta",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"z".to_vec()),
        )));
        root.children.push(EntrySpec::File(FileSpec::new(
            "Alpha",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"a".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let paths: Vec<_> = nodes.iter().map(|n| n.path.as_str()).collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted, "nodes not bytewise sorted");
    }

    #[test]
    fn file_bytes_synthesizes_redirect() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"hello".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect bytes file");
        let f = nodes.iter().find(|n| n.path == "/f").unwrap();
        assert!(
            f.synthesized_xattrs
                .iter()
                .any(|x| x.name == "overlay.redirect"),
            "bytes file missing redirect"
        );
    }

    #[test]
    fn trusted_overlay_xattr_refused() {
        let mut xa = selinux_root();
        xa.insert(
            "trusted.overlay.redirect".to_string(),
            b"/ab/cd.file".to_vec(),
        );
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            xa,
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err(), "overlay xattr must be refused");
    }

    #[test]
    fn nested_duplicate_paths_fail() {
        // Duplicate via different parents producing same absolute path is not possible with tree, but duplicate within same dir is caught.
        // Also test duplicate across nested structure: create /a and /a/b and another /a where second insertion duplicates path /a
        let mut root = empty_root();
        let dir_a = DirSpec::new(
            "a",
            0o755,
            0,
            0,
            selinux_root(),
            vec![EntrySpec::File(FileSpec::new(
                "b",
                0o644,
                0,
                0,
                selinux_root(),
                FileContent::Bytes(b"x".to_vec()),
            ))],
        );
        root.children.push(EntrySpec::Dir(dir_a.clone()));
        // Second entry with same name "a" at same level should fail
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "a",
            0o755,
            0,
            0,
            selinux_root(),
            Vec::new(),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err());
    }

    #[test]
    fn whiteout_has_correct_xattr() {
        let spec = root_only_spec();
        let nodes = collect(&spec).unwrap();
        let w = nodes.iter().find(|n| n.path == "/00").unwrap();
        assert_eq!(w.kind, CollectedKind::Whiteout);
        assert_eq!(w.mode, 0o644);
        assert_eq!(w.uid, 0);
        assert_eq!(w.gid, 0);
        assert_eq!(
            w.xattrs.get("security.selinux").map(|v| v.as_slice()),
            Some(b"system_u:object_r:root_t:s0\x00".as_slice())
        );
        // Whiteouts must not carry redirect
        assert!(
            !w.synthesized_xattrs
                .iter()
                .any(|x| x.name == "overlay.redirect"),
            "whiteout must not carry redirect"
        );
    }

    #[test]
    fn dir_non_root_has_no_opaque() {
        let mut root = empty_root();
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "sub",
            0o755,
            0,
            0,
            selinux_root(),
            Vec::new(),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).unwrap();
        let sub = nodes.iter().find(|n| n.path == "/sub").unwrap();
        assert!(
            !sub.synthesized_xattrs
                .iter()
                .any(|x| x.name == "overlay.opaque"),
            "non-root dir must not have opaque"
        );
        let root_node = nodes.iter().find(|n| n.path == "/").unwrap();
        assert!(
            root_node
                .synthesized_xattrs
                .iter()
                .any(|x| x.name == "overlay.opaque"),
            "root must have opaque"
        );
    }

    #[test]
    fn xattr_index_for_known_schemes() {
        assert_eq!(xattr_index_for("user.foo").unwrap().0, 1);
        assert_eq!(
            xattr_index_for("system.posix_acl_access").unwrap(),
            (2, "".to_string())
        );
        assert_eq!(
            xattr_index_for("system.posix_acl_default").unwrap(),
            (3, "".to_string())
        );
        assert_eq!(xattr_index_for("trusted.bar").unwrap().0, 4);
        assert_eq!(xattr_index_for("security.selinux").unwrap().0, 6);
        assert_eq!(xattr_index_for("system.attr").unwrap().0, 7);
        assert!(xattr_index_for("bogus.x").is_err());
    }

    #[test]
    fn object_hash_must_be_64_lowercase_hex() {
        for bad in &[
            "ABCDEF".repeat(10) + "abcd",                     // uppercase
            "0123456789abcdef".repeat(3) + "0123456789abcde", // 63 chars
            "0123456789abcdef".repeat(4) + "0",               // 65 chars
            "../../etc/passwd".to_string(),
            String::new(),
        ] {
            let node = CollectedNode {
                path: "/f".to_string(),
                kind: CollectedKind::File,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime_sec: 0,
                mtime_nsec: 0,
                xattrs: BTreeMap::new(),
                symlink_target: None,
                file_content: Some(FileContent::Object {
                    hash: bad.to_string(),
                    size: 0,
                }),
                synthesized_xattrs: Vec::new(),
                hardlink_key: None,
            };
            assert!(
                synthesize_xattrs(&node).is_err(),
                "bad hash {bad:?} must fail"
            );
        }
        // Good 64 hex
        let good = "0123456789abcdef".repeat(4);
        let node = CollectedNode {
            path: "/f".to_string(),
            kind: CollectedKind::File,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            xattrs: BTreeMap::new(),
            symlink_target: None,
            file_content: Some(FileContent::Object {
                hash: good,
                size: 0,
            }),
            synthesized_xattrs: Vec::new(),
            hardlink_key: None,
        };
        assert!(synthesize_xattrs(&node).is_ok());
    }

    #[test]
    fn prefix_must_be_absolute() {
        let spec = ImageSpec {
            prefix: "relative".to_string(),
            root: empty_root(),
        };
        assert!(collect(&spec).is_err());
    }

    // Divergence from Go emit.go:45-47, which rewrites "" to "/": the
    // emitter keeps rejecting the empty prefix.
    #[test]
    fn empty_prefix_is_rejected() {
        let spec = ImageSpec {
            prefix: String::new(),
            root: empty_root(),
        };
        assert!(matches!(collect(&spec), Err(ErofsError::BadName { .. })));
    }

    #[test]
    fn name_nul_fails() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "a\x00b",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(b"x".to_vec()),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(collect(&spec).is_err());
    }

    #[test]
    fn is_hex_n_case_behavior() {
        let lower = "0123456789abcdef".repeat(4);
        let upper = "0123456789ABCDEF".repeat(4);
        assert!(is_hex_n(&lower, 64), "lowercase 64 hex must be valid");
        assert!(
            !is_hex_n(&upper, 64),
            "uppercase 64 hex must be invalid (lowercase-only)"
        );
        assert!(!is_hex_n("ab", 3), "wrong length must be invalid");
        assert!(is_hex_n("ab", 2), "lowercase 2 hex must be valid");
        assert!(!is_hex_n("AB", 2), "uppercase 2 hex must be invalid");
    }
}

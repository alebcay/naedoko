//! In-memory sysroot tree used to assemble the bootc image sysroot without
//! touching the host filesystem.
//!
//! The tree is the single source of truth for the image layout. It starts
//! as the OSTree commit walk, then is extended with repository objects,
//! deployment bookkeeping and the sysroot skeleton. Everything downstream
//! reads from the tree.
//! Divergences from Go:
//! - `ensure_parents` rejects with `ParentNotDirectory` when an existing
//!   ancestor above the immediate parent is not a directory; Go creates the
//!   missing intermediates under it, succeeds, and produces a tree that only
//!   `validate` catches.
//! - `delete` guards the root (`"/"`); Go deletes it.
//! - `move_subtree` rejects overlapping source and destination with `Overlap`;
//!   Go has no overlap check and silently re-keys into itself or no-ops.
//! - `validate` also rejects non-canonical paths as deliberate extra hardening
//!   beyond the anchor.
//! - `normalize` rejects NUL bytes in any segment; Go carried the bytes and
//!   the ext4/xfs writers rejected them later. The stage now fails loudly at
//!   the earliest boundary.

use std::collections::BTreeMap;
use std::sync::Arc;
use thiserror::Error;

/// Key for hardlink grouping: object hash, mode, uid, gid, full xattr set.
type HardlinkKey = (String, u32, u32, u32, BTreeMap<String, Vec<u8>>);

/// Kind of a tree node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// Directory node.
    Directory,
    /// Regular file node.
    File,
    /// Symbolic link node.
    Symlink,
}

impl std::fmt::Display for NodeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeKind::Directory => write!(f, "directory"),
            NodeKind::File => write!(f, "file"),
            NodeKind::Symlink => write!(f, "symlink"),
        }
    }
}

/// One entry in the staged filesystem tree.
#[derive(Debug, Clone)]
pub struct Node {
    /// Kind of the node.
    pub kind: NodeKind,
    /// Permission bits masked to `0o7777`.
    pub mode: u32,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Extended attributes, values verbatim.
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// File content for [`NodeKind::File`] nodes.
    pub content: Arc<[u8]>,
    /// Symlink target for [`NodeKind::Symlink`] nodes.
    pub target: String,
    /// Backing `.file` object hash, or `None` for synthesized content.
    pub object_hash: Option<String>,
    /// Modification time seconds since epoch (default 0 for ostree/repoless paths).
    pub mtime_sec: u64,
    /// Modification time nanoseconds (0..1_000_000_000, default 0).
    pub mtime_nsec: u32,
}

/// Errors from stage operations.
#[derive(Debug, Error)]
pub enum StageError {
    /// Path is not absolute or contains invalid segments.
    #[error("invalid path {path:?}: {reason}")]
    BadPath {
        /// The offending path.
        path: String,
        /// Reason for the failure.
        reason: String,
    },
    /// Path already exists.
    #[error("path already exists: {path}")]
    PathExists {
        /// The existing path.
        path: String,
    },
    /// Parent of the path is not a directory.
    #[error("parent of {path} is not a directory")]
    ParentNotDirectory {
        /// The path whose parent is not a directory.
        path: String,
    },
    /// Directory is not empty.
    #[error("directory {path} is not empty")]
    DirNotEmpty {
        /// The directory path.
        path: String,
    },
    /// Type mismatch when upserting over an existing node of a different kind.
    #[error("path exists and is not a {expected}: {path} (found {found})")]
    TypeMismatch {
        /// The path where the type conflicts.
        path: String,
        /// The expected kind.
        expected: NodeKind,
        /// The actual kind found.
        found: NodeKind,
    },
    /// Path not found.
    #[error("path not found: {path}")]
    NotFound {
        /// The missing path.
        path: String,
    },
    /// Path is not a directory.
    #[error("not a directory: {path}")]
    NotDirectory {
        /// The path that is not a directory.
        path: String,
    },
    /// Tree validation failed.
    #[error("{reason}")]
    ValidationFailed {
        /// Reason for the failure.
        reason: String,
    },
    /// Source and destination overlap.
    #[error("source and destination overlap: {src} -> {dst}")]
    Overlap {
        /// Source prefix.
        src: String,
        /// Destination prefix.
        dst: String,
    },
}

/// Aggregate counts for the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Number of directories.
    pub directories: usize,
    /// Number of regular files.
    pub files: usize,
    /// Number of symbolic links.
    pub symlinks: usize,
    /// Total number of xattr entries across all nodes.
    pub xattrs: usize,
}

/// In-memory filesystem tree.
pub struct Tree {
    nodes: BTreeMap<String, Node>,
}

/// Normalizes and validates an absolute slash-separated path.
///
/// Rejects non-absolute paths, `.`, `..`, empty segments, NUL bytes and
/// components longer than 255 bytes. The canonical form has no trailing
/// slash except the root `/`.
pub(crate) fn normalize(path: &str) -> Result<String, StageError> {
    if !path.starts_with('/') {
        return Err(StageError::BadPath {
            path: path.to_string(),
            reason: "path must be absolute".to_string(),
        });
    }
    if path == "/" {
        return Ok("/".to_string());
    }
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    let mut out: Vec<&str> = Vec::with_capacity(parts.len());
    for p in parts {
        if p.contains('\0') {
            return Err(StageError::BadPath {
                path: path.to_string(),
                reason: format!("segment {p:?} contains NUL"),
            });
        }
        if p.is_empty() || p == "." || p == ".." {
            return Err(StageError::BadPath {
                path: path.to_string(),
                reason: format!("bad segment {p:?}"),
            });
        }
        if p.len() > 255 {
            return Err(StageError::BadPath {
                path: path.to_string(),
                reason: format!(
                    "segment {p:?} is {} bytes; name components are limited to 255 bytes (NAME_MAX)",
                    p.len()
                ),
            });
        }
        out.push(p);
    }
    Ok(format!("/{}", out.join("/")))
}

/// Returns the parent of a canonical path, or `None` for the root.
fn parent_of(path: &str) -> Option<String> {
    naedoko_util::parent_of(path)
}

/// Returns whether `path` is `prefix` or is underneath it.
fn is_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|r| r.starts_with('/'))
}

/// Equality of everything one composefs leaf carries: the stat (mode,
/// ownership, xattrs, mtime) and the content blob (file bytes or symlink
/// target). The flatten marks paths that a tar `Link` entry declared as
/// one hardlink with a shared `object_hash`; this check splits members
/// that later diverged, mirroring the leaf-clone path in
/// `composefs-boot/src/selabel.rs:474-499` and layer replacement in
/// `composefs-oci/src/image.rs:73-84`.
fn leaf_stats_equal(a: &Node, b: &Node) -> bool {
    a.kind == b.kind
        && a.mode == b.mode
        && a.uid == b.uid
        && a.gid == b.gid
        && a.xattrs == b.xattrs
        && a.mtime_sec == b.mtime_sec
        && a.mtime_nsec == b.mtime_nsec
        && a.target == b.target
        && a.content.len() == b.content.len()
        && a.content == b.content
}

impl Tree {
    /// Creates a new tree containing only the root directory.
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "/".to_string(),
            Node {
                kind: NodeKind::Directory,
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: BTreeMap::new(),
                content: Arc::from(Vec::new()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        Self { nodes }
    }
}

impl Default for Tree {
    /// Creates a new tree with only the root directory.
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    /// Creates missing parent directories of `path` with mode `0o755` and
    /// root ownership, outermost-first.
    ///
    /// Existing nodes are left alone. A non-directory ancestor is an error.
    /// Divergence from Go: Rust rejects with `ParentNotDirectory` when an
    /// existing ancestor above the immediate parent is not a directory; Go
    /// creates the missing intermediates under it, succeeds, and produces a
    /// tree that only `validate` catches.
    fn ensure_parents(&mut self, path: &str) -> Result<(), StageError> {
        let mut chain: Vec<String> = Vec::new();
        let mut cur = path.to_string();
        while let Some(parent) = parent_of(&cur) {
            if self.nodes.contains_key(&parent) {
                if let Some(node) = self.nodes.get(&parent)
                    && node.kind != NodeKind::Directory
                {
                    return Err(StageError::ParentNotDirectory {
                        path: path.to_string(),
                    });
                }
                break;
            }
            chain.push(parent.clone());
            cur = parent;
        }
        for p in chain.into_iter().rev() {
            self.nodes.insert(
                p,
                Node {
                    kind: NodeKind::Directory,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    xattrs: BTreeMap::new(),
                    content: Arc::from(Vec::new()),
                    target: String::new(),
                    object_hash: None,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                },
            );
        }
        Ok(())
    }

    fn ensure_parent_is_directory(&mut self, path: &str) -> Result<(), StageError> {
        self.ensure_parents(path)?;
        if let Some(parent) = parent_of(path)
            && let Some(node) = self.nodes.get(&parent)
            && node.kind != NodeKind::Directory
        {
            return Err(StageError::ParentNotDirectory {
                path: path.to_string(),
            });
        }
        Ok(())
    }

    fn keys_under(&self, prefix: &str, include_self: bool) -> Vec<String> {
        if include_self {
            self.nodes
                .keys()
                .filter(|k| is_under(k, prefix))
                .cloned()
                .collect()
        } else {
            self.nodes
                .keys()
                .filter(|k| *k != prefix && is_under(k, prefix))
                .cloned()
                .collect()
        }
    }

    /// Creates a directory at `path`.
    ///
    /// Missing parents are created with mode `0o755` and root ownership.
    /// An existing directory is an error.
    pub fn add_directory(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if self.nodes.contains_key(&p) {
            return Err(StageError::PathExists { path: p });
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Directory,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        Ok(())
    }

    /// Creates a regular file at `path`.
    ///
    /// `object_hash` identifies the backing `.file` object in the OSTree
    /// repository, or `None` for synthesized content.
    #[allow(clippy::too_many_arguments)]
    pub fn add_file(
        &mut self,
        path: &str,
        content: Arc<[u8]>,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::BadPath {
                path: p.clone(),
                reason: "cannot create a file at the root".to_string(),
            });
        }
        if self.nodes.contains_key(&p) {
            return Err(StageError::PathExists { path: p });
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::File,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content,
                target: String::new(),
                object_hash,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        Ok(())
    }

    /// Creates a symbolic link at `path`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_symlink(
        &mut self,
        path: &str,
        target: &str,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::BadPath {
                path: p.clone(),
                reason: "cannot create a symlink at the root".to_string(),
            });
        }
        if self.nodes.contains_key(&p) {
            return Err(StageError::PathExists { path: p });
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Symlink,
                mode: 0o777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: target.to_string(),
                object_hash,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        Ok(())
    }

    /// Creates a directory at `path`, or replaces the metadata of an existing
    /// directory.
    ///
    /// Missing parents are created with mode `0o755` and root ownership. It
    /// is an error to replace a non-directory node.
    pub fn upsert_directory(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if let Some(existing) = self.nodes.get_mut(&p) {
            if existing.kind != NodeKind::Directory {
                return Err(StageError::TypeMismatch {
                    path: p,
                    expected: NodeKind::Directory,
                    found: existing.kind,
                });
            }
            existing.mode = mode & 0o7777;
            existing.uid = uid;
            existing.gid = gid;
            existing.xattrs = xattrs;
            return Ok(());
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Directory,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        Ok(())
    }

    /// Creates a regular file at `path`, or replaces an existing file.
    ///
    /// Replacing a non-file node is an error.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_file(
        &mut self,
        path: &str,
        content: Arc<[u8]>,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if let Some(existing) = self.nodes.get_mut(&p) {
            if existing.kind != NodeKind::File {
                return Err(StageError::TypeMismatch {
                    path: p,
                    expected: NodeKind::File,
                    found: existing.kind,
                });
            }
            existing.content = content;
            existing.mode = mode & 0o7777;
            existing.uid = uid;
            existing.gid = gid;
            existing.xattrs = xattrs;
            existing.object_hash = object_hash;
            return Ok(());
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::File,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content,
                target: String::new(),
                object_hash,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        Ok(())
    }

    /// Creates a symbolic link at `path`, or replaces an existing symlink.
    ///
    /// Replacing a non-symlink node is an error.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_symlink(
        &mut self,
        path: &str,
        target: &str,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if let Some(existing) = self.nodes.get_mut(&p) {
            if existing.kind != NodeKind::Symlink {
                return Err(StageError::TypeMismatch {
                    path: p,
                    expected: NodeKind::Symlink,
                    found: existing.kind,
                });
            }
            existing.target = target.to_string();
            existing.uid = uid;
            existing.gid = gid;
            existing.xattrs = xattrs;
            existing.object_hash = object_hash;
            return Ok(());
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Symlink,
                mode: 0o777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: target.to_string(),
                object_hash,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        Ok(())
    }

    /// Removes the directory at `path`.
    ///
    /// It is an error to delete a non-directory node or a directory that
    /// still has children.
    /// Divergence from Go: the Go anchor would delete the root, Rust guards it.
    pub fn delete(&mut self, path: &str) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::BadPath {
                path: p,
                reason: "cannot delete the root".to_string(),
            });
        }
        let n = self
            .nodes
            .get(&p)
            .ok_or_else(|| StageError::NotFound { path: p.clone() })?;
        if n.kind != NodeKind::Directory {
            return Err(StageError::NotDirectory { path: p });
        }
        for child in self.nodes.keys() {
            if is_under(child, &p) && child != &p {
                return Err(StageError::DirNotEmpty { path: p });
            }
        }
        self.nodes.remove(&p);
        Ok(())
    }

    /// Deletes the node at `path` together with everything below it.
    ///
    /// A missing path is not an error. The root cannot be removed. Returns
    /// whether a node was removed.
    pub fn remove(&mut self, path: &str) -> bool {
        let p = match normalize(path) {
            Ok(v) => v,
            Err(_) => return false,
        };
        if p == "/" {
            return false;
        }
        if !self.nodes.contains_key(&p) {
            return false;
        }
        let to_remove = self.keys_under(&p, true);
        for k in to_remove {
            self.nodes.remove(&k);
        }
        true
    }

    /// Deletes every entry below the directory at `path` and returns how
    /// many were removed.
    ///
    /// The directory itself stays. A missing path is not an error.
    pub fn remove_children(&mut self, path: &str) -> usize {
        let p = match normalize(path) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        if p == "/" {
            return 0;
        }
        if !self.nodes.contains_key(&p) {
            return 0;
        }
        let to_remove = self.keys_under(&p, false);
        let n = to_remove.len();
        for k in to_remove {
            self.nodes.remove(&k);
        }
        n
    }

    /// Looks up the node at `path`.
    pub fn node(&self, path: &str) -> Option<&Node> {
        let p = normalize(path).ok()?;
        self.nodes.get(&p)
    }

    /// Reports whether `path` exists in the tree.
    pub fn has(&self, path: &str) -> bool {
        let p = match normalize(path) {
            Ok(v) => v,
            Err(_) => return false,
        };
        self.nodes.contains_key(&p)
    }

    /// Returns all paths in the tree, sorted bytewise.
    pub fn paths(&self) -> Vec<String> {
        self.nodes.keys().cloned().collect()
    }

    /// Returns the number of nodes in the tree.
    // is_empty is test-only, so len_without_is_empty does not apply to the public API.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns whether the tree is empty.
    // Used only by this crate's inline tests; kept out of the public surface.
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Reports aggregate counts for the tree.
    pub fn stats(&self) -> Stats {
        let mut s = Stats {
            directories: 0,
            files: 0,
            symlinks: 0,
            xattrs: 0,
        };
        for n in self.nodes.values() {
            s.xattrs += n.xattrs.len();
            match n.kind {
                NodeKind::Directory => s.directories += 1,
                NodeKind::File => s.files += 1,
                NodeKind::Symlink => s.symlinks += 1,
            }
        }
        s
    }

    /// Replaces the root directory's mode, ownership and xattrs.
    pub fn set_root_attributes(
        &mut self,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
    ) {
        if let Some(root) = self.nodes.get_mut("/")
            && root.kind == NodeKind::Directory
        {
            root.mode = mode & 0o7777;
            root.uid = uid;
            root.gid = gid;
            root.xattrs = xattrs;
        }
    }

    /// Sets the modification time for the node at `path`.
    pub fn set_mtime(&mut self, path: &str, sec: u64, nsec: u32) -> Result<(), StageError> {
        let p = normalize(path)?;
        let node = self
            .nodes
            .get_mut(&p)
            .ok_or_else(|| StageError::NotFound { path: p.clone() })?;
        node.mtime_sec = sec;
        node.mtime_nsec = nsec;
        Ok(())
    }

    /// Sets the hardlink leaf key for the node at `path`.
    ///
    /// The flatten replay assigns one key to a hardlink target and every
    /// link to it ([`Tree::hardlink_leaf_groups`] groups by it).
    pub fn set_object_hash(&mut self, path: &str, key: String) {
        if let Some(node) = self.nodes.get_mut(path)
            && node.kind != NodeKind::Directory
        {
            node.object_hash = Some(key);
        }
    }

    /// Creates a directory at `path` with an explicit mtime.
    #[allow(clippy::too_many_arguments)]
    pub fn add_directory_with_mtime(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        mtime_sec: u64,
        mtime_nsec: u32,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if self.nodes.contains_key(&p) {
            return Err(StageError::PathExists { path: p });
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Directory,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: String::new(),
                object_hash: None,
                mtime_sec,
                mtime_nsec,
            },
        );
        Ok(())
    }

    /// Creates a regular file at `path` with an explicit mtime.
    #[allow(clippy::too_many_arguments)]
    pub fn add_file_with_mtime(
        &mut self,
        path: &str,
        content: Arc<[u8]>,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
        mtime_sec: u64,
        mtime_nsec: u32,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::BadPath {
                path: p.clone(),
                reason: "cannot create a file at the root".to_string(),
            });
        }
        if self.nodes.contains_key(&p) {
            return Err(StageError::PathExists { path: p });
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::File,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content,
                target: String::new(),
                object_hash,
                mtime_sec,
                mtime_nsec,
            },
        );
        Ok(())
    }

    /// Creates a symlink at `path` with an explicit mtime.
    #[allow(clippy::too_many_arguments)]
    pub fn add_symlink_with_mtime(
        &mut self,
        path: &str,
        target: &str,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
        mtime_sec: u64,
        mtime_nsec: u32,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::BadPath {
                path: p.clone(),
                reason: "cannot create a symlink at the root".to_string(),
            });
        }
        if self.nodes.contains_key(&p) {
            return Err(StageError::PathExists { path: p });
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Symlink,
                mode: 0o777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: target.to_string(),
                object_hash,
                mtime_sec,
                mtime_nsec,
            },
        );
        Ok(())
    }

    /// Upserts a directory with explicit mtime.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_directory_with_mtime(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        mtime_sec: u64,
        mtime_nsec: u32,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if let Some(existing) = self.nodes.get_mut(&p) {
            if existing.kind != NodeKind::Directory {
                return Err(StageError::TypeMismatch {
                    path: p,
                    expected: NodeKind::Directory,
                    found: existing.kind,
                });
            }
            existing.mode = mode & 0o7777;
            existing.uid = uid;
            existing.gid = gid;
            existing.xattrs = xattrs;
            existing.mtime_sec = mtime_sec;
            existing.mtime_nsec = mtime_nsec;
            return Ok(());
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Directory,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: String::new(),
                object_hash: None,
                mtime_sec,
                mtime_nsec,
            },
        );
        Ok(())
    }

    /// Upserts a file with explicit mtime.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_file_with_mtime(
        &mut self,
        path: &str,
        content: Arc<[u8]>,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
        mtime_sec: u64,
        mtime_nsec: u32,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if let Some(existing) = self.nodes.get_mut(&p) {
            if existing.kind != NodeKind::File {
                return Err(StageError::TypeMismatch {
                    path: p,
                    expected: NodeKind::File,
                    found: existing.kind,
                });
            }
            existing.content = content;
            existing.mode = mode & 0o7777;
            existing.uid = uid;
            existing.gid = gid;
            existing.xattrs = xattrs;
            existing.object_hash = object_hash;
            existing.mtime_sec = mtime_sec;
            existing.mtime_nsec = mtime_nsec;
            return Ok(());
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::File,
                mode: mode & 0o7777,
                uid,
                gid,
                xattrs,
                content,
                target: String::new(),
                object_hash,
                mtime_sec,
                mtime_nsec,
            },
        );
        Ok(())
    }

    /// Upserts a symlink with explicit mtime.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_symlink_with_mtime(
        &mut self,
        path: &str,
        target: &str,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        object_hash: Option<String>,
        mtime_sec: u64,
        mtime_nsec: u32,
    ) -> Result<(), StageError> {
        let p = normalize(path)?;
        if p == "/" {
            return Err(StageError::PathExists { path: p });
        }
        if let Some(existing) = self.nodes.get_mut(&p) {
            if existing.kind != NodeKind::Symlink {
                return Err(StageError::TypeMismatch {
                    path: p,
                    expected: NodeKind::Symlink,
                    found: existing.kind,
                });
            }
            existing.target = target.to_string();
            existing.uid = uid;
            existing.gid = gid;
            existing.xattrs = xattrs;
            existing.object_hash = object_hash;
            existing.mtime_sec = mtime_sec;
            existing.mtime_nsec = mtime_nsec;
            return Ok(());
        }
        self.ensure_parent_is_directory(&p)?;
        self.nodes.insert(
            p,
            Node {
                kind: NodeKind::Symlink,
                mode: 0o777,
                uid,
                gid,
                xattrs,
                content: Arc::from(Vec::new()),
                target: target.to_string(),
                object_hash,
                mtime_sec,
                mtime_nsec,
            },
        );
        Ok(())
    }

    /// Returns groups of file paths that reference the same backing object and
    /// have identical mode, ownership and xattrs.
    ///
    /// Groups are sorted by their first path; paths inside a group are sorted
    /// bytewise. Single-member groups are excluded.
    pub fn hardlink_groups(&self) -> Vec<Vec<String>> {
        let mut by_key: BTreeMap<HardlinkKey, Vec<String>> = BTreeMap::new();
        for (path, node) in &self.nodes {
            if node.kind != NodeKind::File {
                continue;
            }
            let hash = match &node.object_hash {
                Some(h) if !h.is_empty() => h.clone(),
                _ => continue,
            };
            let key = (hash, node.mode, node.uid, node.gid, node.xattrs.clone());
            by_key.entry(key).or_default().push(path.clone());
        }
        let mut groups: Vec<Vec<String>> = Vec::new();
        for (_, mut paths) in by_key {
            if paths.len() < 2 {
                continue;
            }
            paths.sort();
            groups.push(paths);
        }
        groups.sort_by(|a, b| a[0].cmp(&b[0]));
        groups
    }

    /// Returns the tree's paths in depth-first pre-order with children
    /// sorted by name bytes.
    ///
    /// This is composefs's dumpfile and canonical-hardlink walk order
    /// (`composefs 0.10.0 src/dumpfile.rs:323-354` over
    /// `Directory::sorted_entries`); it differs from bytewise path sort
    /// whenever a directory name is a proper prefix of a sibling name.
    pub fn dfs_paths(&self) -> Vec<String> {
        fn walk(children: &BTreeMap<String, Vec<String>>, path: &str, out: &mut Vec<String>) {
            out.push(path.to_string());
            if let Some(kids) = children.get(path) {
                for kid in kids {
                    walk(children, kid, out);
                }
            }
        }
        // Children of each directory in name byte order: `Tree` iterates
        // full paths in byte order; within one parent the full-path order
        // equals the name byte order because sibling names cannot contain
        // a separator (a name that is a byte prefix of another sorts first
        // either way).
        let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for path in self.nodes.keys() {
            if path == "/" {
                continue;
            }
            if let Some(parent) = parent_of(path) {
                children.entry(parent).or_default().push(path.clone());
            }
        }
        let mut out = Vec::with_capacity(self.nodes.len());
        if self.nodes.contains_key("/") {
            walk(&children, "/", &mut out);
        }
        out
    }

    /// Returns the hardlink groups the composefs image must serialize as
    /// one shared leaf: paths whose `object_hash` was set to one key by
    /// the flatten replay (a tar `Link` entry and its target) and whose
    /// kind, mode, ownership, xattrs, mtime and content all match.
    ///
    /// Mirrors the composefs leaf model (`generic_tree::LeafId` sharing,
    /// `composefs-oci/src/image.rs:64-70`): a hardlink entry reuses the
    /// target's leaf, so both paths share one stat and one content blob.
    /// The full-equality requirement reproduces the SELinux relabel split
    /// (`composefs-boot/src/selabel.rs:474-499`): paths of one hardlink
    /// set that end up with different labels (or any divergent stat) stay
    /// separate leaves, each with its own link count. Unlike
    /// [`Tree::hardlink_groups`] this covers symlinks too, and it never
    /// groups two paths that merely have equal content: only the
    /// declared tar-link identity counts.
    ///
    /// Groups are sorted by their first path in depth-first walk order;
    /// paths inside a group are sorted bytewise. Single-member groups are
    /// excluded.
    pub fn hardlink_leaf_groups(&self) -> Vec<Vec<String>> {
        #[derive(Eq, Ord, PartialEq, PartialOrd)]
        struct LeafKey {
            hash: String,
        }
        let mut by_key: BTreeMap<LeafKey, Vec<String>> = BTreeMap::new();
        for (path, node) in &self.nodes {
            if node.kind == NodeKind::Directory {
                continue;
            }
            let hash = match &node.object_hash {
                Some(h) if !h.is_empty() => h.clone(),
                _ => continue,
            };
            by_key
                .entry(LeafKey { hash })
                .or_default()
                .push(path.clone());
        }
        let mut groups: Vec<Vec<String>> = Vec::new();
        for (_, mut paths) in by_key {
            if paths.len() < 2 {
                continue;
            }
            paths.sort();
            // Split the identity group on any stat or content divergence;
            // every surviving subgroup is one composefs leaf.
            let mut subgroups: Vec<Vec<String>> = Vec::new();
            let mut representatives: Vec<&Node> = Vec::new();
            for p in &paths {
                let Some(node) = self.node(p) else {
                    continue;
                };
                match representatives
                    .iter()
                    .position(|rep| leaf_stats_equal(node, rep))
                {
                    Some(i) => subgroups[i].push(p.clone()),
                    None => {
                        representatives.push(node);
                        subgroups.push(vec![p.clone()]);
                    }
                }
            }
            groups.extend(subgroups.into_iter().filter(|g| g.len() > 1));
        }
        // Order by first member in DFS walk order: the first path in that
        // order is the canonical occurrence the writer and the dumpfile
        // emitter print the full row for (composefs `writer.rs:1391-1411`,
        // `dumpfile.rs:356-374`).
        let order: BTreeMap<String, usize> = self
            .dfs_paths()
            .into_iter()
            .enumerate()
            .map(|(i, p)| (p, i))
            .collect();
        // Each group is ordered by the DFS walk; the first member is the
        // canonical occurrence the writer and the dumpfile emitter print
        // the full row for (composefs `writer.rs:1391-1411`,
        // `dumpfile.rs:356-374`).
        for g in &mut groups {
            g.sort_by_key(|p| order.get(p).copied().unwrap_or(usize::MAX));
        }
        groups.sort_by_key(|g| order.get(&g[0]).copied().unwrap_or(usize::MAX));
        groups
    }

    /// Checks tree invariants: the root exists and is a directory, every
    /// node's parent exists and is a directory, and paths are canonical.
    ///
    /// The canonical-path check is deliberate extra hardening beyond the Go
    /// anchor, which only validates parent existence and type.
    pub fn validate(&self) -> Result<(), StageError> {
        match self.nodes.get("/") {
            Some(root) if root.kind == NodeKind::Directory => {}
            Some(_) => {
                return Err(StageError::ValidationFailed {
                    reason: "root is not a directory".to_string(),
                });
            }
            None => {
                return Err(StageError::ValidationFailed {
                    reason: "root is missing".to_string(),
                });
            }
        }
        for path in self.nodes.keys() {
            match normalize(path) {
                Ok(canonical) if canonical == *path => {}
                Ok(_) => {
                    return Err(StageError::ValidationFailed {
                        reason: format!("path not canonical: {path}"),
                    });
                }
                Err(e) => {
                    return Err(StageError::ValidationFailed {
                        reason: format!("invalid path {path}: {e}"),
                    });
                }
            }
            if path == "/" {
                continue;
            }
            let parent = match parent_of(path) {
                Some(p) => p,
                None => continue,
            };
            match self.nodes.get(&parent) {
                Some(pn) if pn.kind == NodeKind::Directory => {}
                Some(_) => {
                    return Err(StageError::ValidationFailed {
                        reason: format!("{path}: parent {parent} is not a directory"),
                    });
                }
                None => {
                    return Err(StageError::ValidationFailed {
                        reason: format!("{path}: missing parent {parent}"),
                    });
                }
            }
        }
        Ok(())
    }

    /// Re-creates every node under `src` at `dst` with its current content
    /// and metadata; content is shared via `Arc`.
    ///
    /// Missing destination parents are created with mode `0o755` and root
    /// ownership. If the destination root already exists as a directory,
    /// its entry is kept and children are merged into it; any other
    /// conflict overwrites per `cloneNode` parity.
    pub fn clone_subtree(&mut self, src: &str, dst: &str) -> Result<(), StageError> {
        let src_prefix = normalize(src)?;
        let dst_prefix = normalize(dst)?;
        let src_node =
            self.nodes
                .get(&src_prefix)
                .cloned()
                .ok_or_else(|| StageError::NotFound {
                    path: src_prefix.clone(),
                })?;
        if src_node.kind != NodeKind::Directory {
            return Err(StageError::NotDirectory {
                path: src_prefix.clone(),
            });
        }
        let paths = self.paths();
        for p in paths {
            if p != src_prefix && !is_under(&p, &src_prefix) {
                continue;
            }
            let rel = p.strip_prefix(&src_prefix).unwrap_or("");
            let dst_path = format!("{dst_prefix}{rel}");
            if let Some(existing) = self.nodes.get(&dst_path) {
                let Some(node) = self.nodes.get(&p) else {
                    continue;
                };
                if node.kind == NodeKind::Directory && existing.kind == NodeKind::Directory {
                    continue;
                }
                let cloned = node.clone();
                self.nodes.insert(dst_path, cloned);
                continue;
            }
            let dst_norm = normalize(&dst_path)?;
            self.ensure_parents(&dst_norm)?;
            let Some(node) = self.nodes.get(&p) else {
                continue;
            };
            let cloned = node.clone();
            self.nodes.insert(dst_norm, cloned);
        }
        Ok(())
    }

    /// Re-keys every node under `src` to the matching path under `dst`.
    ///
    /// The source root itself stays; it is re-created at `dst` from the
    /// source's attributes and its contents are re-keyed. Missing
    /// destination parents are created with mode `0o755` and root
    /// ownership. It is an error for a destination path to already exist
    /// or for the prefixes to overlap.
    ///
    /// Divergence from Go: Go has no overlap check and silently re-keys into
    /// itself or no-ops; Rust rejects with `Overlap`.
    ///
    /// If the destination root exists as a non-directory, children are still
    /// re-keyed under it; the tree then fails `validate` — callers must run
    /// `validate` afterwards. This matches the Go anchor.
    pub fn move_subtree(&mut self, src: &str, dst: &str) -> Result<(), StageError> {
        let src_prefix = normalize(src)?;
        let dst_prefix = normalize(dst)?;
        if src_prefix == dst_prefix
            || is_under(&dst_prefix, &src_prefix)
            || is_under(&src_prefix, &dst_prefix)
        {
            return Err(StageError::Overlap {
                src: src_prefix.clone(),
                dst: dst_prefix.clone(),
            });
        }
        let src_node =
            self.nodes
                .get(&src_prefix)
                .cloned()
                .ok_or_else(|| StageError::NotFound {
                    path: src_prefix.clone(),
                })?;
        let paths = self.paths();
        let mut deletes: Vec<String> = Vec::new();
        for p in &paths {
            if p == &src_prefix {
                continue;
            }
            if is_under(p, &src_prefix) {
                deletes.push(p.clone());
            }
        }
        if !self.nodes.contains_key(&dst_prefix) {
            self.ensure_parents(&dst_prefix)?;
            let new_node = Node {
                kind: NodeKind::Directory,
                mode: src_node.mode,
                uid: src_node.uid,
                gid: src_node.gid,
                xattrs: src_node.xattrs.clone(),
                content: Arc::from(Vec::new()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            };
            self.nodes.insert(dst_prefix.clone(), new_node);
        }
        for p in deletes {
            let Some(rel) = p.strip_prefix(&src_prefix) else {
                continue;
            };
            let dst_path = format!("{dst_prefix}{rel}");
            let dst_norm = normalize(&dst_path)?;
            if self.nodes.contains_key(&dst_norm) {
                return Err(StageError::PathExists { path: dst_norm });
            }
            if let Some(node) = self.nodes.remove(&p) {
                self.nodes.insert(dst_norm, node);
            }
        }
        Ok(())
    }

    /// Inserts every node of `other` into the receiver.
    ///
    /// Directory entries present in both are kept from the receiver; any
    /// other collision is an error. The root of `other` is skipped.
    pub fn merge(&mut self, other: &Tree) -> Result<(), StageError> {
        for p in other.paths() {
            if p == "/" {
                continue;
            }
            let Some(other_node) = other.nodes.get(&p) else {
                continue;
            };
            if let Some(existing) = self.nodes.get(&p) {
                if existing.kind == NodeKind::Directory && other_node.kind == NodeKind::Directory {
                    continue;
                }
                return Err(StageError::PathExists { path: p.clone() });
            }
            self.ensure_parents(&p)?;
            let cloned = other_node.clone();
            self.nodes.insert(p, cloned);
        }
        Ok(())
    }

    /// Clears the backing object hash of every node under `prefix`.
    ///
    /// `prefix` is a non-root directory prefix; `"/"` only clears the root
    /// node's own hash, matching the Go anchor.
    pub fn strip_object_hash(&mut self, prefix: &str) -> Result<(), StageError> {
        let prefix_norm = normalize(prefix)?;
        let paths = self.paths();
        for p in paths {
            if (p == prefix_norm || is_under(&p, &prefix_norm))
                && let Some(node) = self.nodes.get_mut(&p)
            {
                node.object_hash = None;
            }
        }
        Ok(())
    }

    /// Moves the subtree at `path` into a new tree whose root carries the
    /// source directory's mode, ownership and xattrs.
    ///
    /// The source tree keeps its directory node at `path` with children
    /// removed. Children are re-keyed with the `path` prefix stripped. Node
    /// backing objects move, not clone, so hardlink identity within the
    /// moved set is preserved; a hardlink spanning the split becomes two
    /// independent copies.
    pub fn split_off(&mut self, path: &str) -> Result<Tree, StageError> {
        let prefix = normalize(path)?;
        if prefix == "/" {
            return Err(StageError::BadPath {
                path: prefix,
                reason: "cannot split the root".to_string(),
            });
        }
        let src_node = self
            .nodes
            .get(&prefix)
            .cloned()
            .ok_or_else(|| StageError::NotFound {
                path: prefix.clone(),
            })?;
        if src_node.kind != NodeKind::Directory {
            return Err(StageError::NotDirectory { path: prefix });
        }
        // Collect children before mutating.
        let keys = self.keys_under(&prefix, false);
        let mut new_nodes = BTreeMap::new();
        new_nodes.insert(
            "/".to_string(),
            Node {
                kind: NodeKind::Directory,
                mode: src_node.mode,
                uid: src_node.uid,
                gid: src_node.gid,
                xattrs: src_node.xattrs.clone(),
                content: Arc::from(Vec::new()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        for k in keys {
            if let Some(node) = self.nodes.remove(&k) {
                // k is guaranteed to start with `prefix` followed by '/'.
                let rel = k.strip_prefix(&prefix).unwrap_or("");
                // `rel` is absolute under the new root (e.g. "/a/b").
                let new_path = rel.to_string();
                new_nodes.insert(new_path, node);
            }
        }
        Ok(Tree { nodes: new_nodes })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[test]
    fn normalize_accepts_root() {
        assert_eq!(normalize("/").unwrap(), "/");
    }

    #[test]
    fn normalize_rejects_non_absolute() {
        assert!(normalize("relative/path").is_err());
        assert!(normalize("").is_err());
    }

    #[test]
    fn normalize_rejects_dot_and_dotdot() {
        for bad in ["/a/../b", "/./a", "/a/./b", "/a/.."] {
            assert!(normalize(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn normalize_rejects_empty_segments_and_trailing_slash() {
        for bad in ["/a//b", "/a/", "/a//"] {
            assert!(normalize(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn normalize_rejects_overlong_component() {
        let too_long = "a".repeat(256);
        let path = format!("/{too_long}");
        assert!(normalize(&path).is_err());
        // 255 is legal
        let ok = "a".repeat(255);
        let path_ok = format!("/{ok}");
        assert_eq!(normalize(&path_ok).unwrap(), path_ok);
        let path_ok2 = format!("/{ok}/{ok}");
        assert!(normalize(&path_ok2).is_ok());
    }

    #[test]
    fn normalize_must_be_canonical() {
        // trailing slash already covered, but also check that normalize does not
        // silently canonicalize; it must reject non-canonical forms
        assert!(normalize("/a/").is_err());
        assert!(normalize("/a//b").is_err());
    }

    #[test]
    fn normalize_rejects_nul_in_first_segment() {
        assert!(normalize("/\0a/b").is_err());
        assert!(normalize("/a\0/b").is_err());
    }

    #[test]
    fn normalize_rejects_nul_in_middle_segment() {
        assert!(normalize("/a/\0b/c").is_err());
        assert!(normalize("/a/b\0/c").is_err());
    }

    #[test]
    fn normalize_rejects_nul_in_last_segment() {
        assert!(normalize("/a/b/\0c").is_err());
        assert!(normalize("/a/b/c\0").is_err());
    }

    #[test]
    fn normalize_nul_does_not_break_clean_build() {
        let mut tree = Tree::new();
        tree.add_directory("/var", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/var/lib/dbus/machine-id",
            Arc::from(b"abc\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_directory("/var/log", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        assert!(tree.has("/var/lib/dbus/machine-id"));
        assert!(tree.has("/var/log"));
    }

    #[test]
    fn new_has_root() {
        let tree = Tree::new();
        assert!(tree.nodes.contains_key("/"));
        assert_eq!(tree.nodes.len(), 1);
        let root = tree.nodes.get("/").unwrap();
        assert_eq!(root.kind, NodeKind::Directory);
        assert_eq!(root.mode, 0o755);
    }

    #[test]
    fn add_directory_success() {
        let mut tree = Tree::new();
        tree.add_directory("/usr", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        assert!(tree.nodes.contains_key("/usr"));
    }

    #[test]
    fn add_directory_masks_mode() {
        let mut tree = Tree::new();
        tree.add_directory("/typeddir", 0o40750, 0, 0, BTreeMap::new())
            .unwrap();
        assert_eq!(tree.nodes.get("/typeddir").unwrap().mode, 0o750);
    }

    #[test]
    fn add_file_masks_mode() {
        let mut tree = Tree::new();
        tree.add_file(
            "/typed",
            Arc::from(b"x".as_slice()),
            0o100640,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(tree.nodes.get("/typed").unwrap().mode, 0o640);
    }

    #[test]
    fn add_file_and_dir() {
        let mut tree = Tree::new();
        tree.add_directory("/usr", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/usr/motd",
            Arc::from(b"hello\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let motd = tree.nodes.get("/usr/motd").unwrap();
        assert_eq!(motd.kind, NodeKind::File);
        assert_eq!(&*motd.content, b"hello\n");
        assert_eq!(motd.mode, 0o644);
    }

    #[test]
    fn add_symlink_success() {
        let mut tree = Tree::new();
        tree.add_symlink("/link", "/target/path", 1000, 1001, BTreeMap::new(), None)
            .unwrap();
        let n = tree.nodes.get("/link").unwrap();
        assert_eq!(n.kind, NodeKind::Symlink);
        assert_eq!(n.target, "/target/path");
        assert_eq!(n.uid, 1000);
        assert_eq!(n.gid, 1001);
        assert_eq!(n.mode, 0o777);
    }

    #[test]
    fn duplicate_path_fails() {
        let mut tree = Tree::new();
        tree.add_file(
            "/dup",
            Arc::from(b"a".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert!(
            tree.add_file(
                "/dup",
                Arc::from(b"b".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None
            )
            .is_err()
        );
        tree.add_directory("/dup2", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        assert!(
            tree.add_file(
                "/dup2",
                Arc::from(b"b".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None
            )
            .is_err()
        );
        assert!(
            tree.add_directory("/dup2", 0o755, 0, 0, BTreeMap::new())
                .is_err()
        );
    }

    #[test]
    fn path_validation_rejects_bad_paths() {
        let mut tree = Tree::new();
        for bad in [
            "",
            "relative/path",
            "/a/../b",
            "/a//b",
            "/a/",
            "/./a",
            "/a/./b",
            "/a/..",
        ] {
            assert!(
                tree.add_file(
                    bad,
                    Arc::from(b"x".as_slice()),
                    0o644,
                    0,
                    0,
                    BTreeMap::new(),
                    None
                )
                .is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn parent_auto_create() {
        let mut tree = Tree::new();
        tree.add_file(
            "/deep/nested/dir/file.txt",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        for p in ["/deep", "/deep/nested", "/deep/nested/dir"] {
            let n = tree.nodes.get(p).expect("auto-created parent missing");
            assert_eq!(n.kind, NodeKind::Directory);
            assert_eq!(n.mode, 0o755);
            assert_eq!(n.uid, 0);
            assert_eq!(n.gid, 0);
        }
    }

    #[test]
    fn parent_not_directory_fails() {
        let mut tree = Tree::new();
        tree.add_file(
            "/a",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        // trying to create /a/b should fail because /a is a file
        let err = tree
            .add_file(
                "/a/b",
                Arc::from(b"y".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap_err();
        assert!(matches!(err, StageError::ParentNotDirectory { .. }));
        // also directory under file
        let err = tree
            .add_directory("/a/b2", 0o755, 0, 0, BTreeMap::new())
            .unwrap_err();
        assert!(matches!(err, StageError::ParentNotDirectory { .. }));
        // path under file with deeper nesting
        let err = tree
            .add_file(
                "/a/b/c",
                Arc::from(b"z".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap_err();
        assert!(matches!(err, StageError::ParentNotDirectory { .. }));
    }

    #[test]
    fn path_under_file_via_auto_parents() {
        let mut tree = Tree::new();
        tree.add_file(
            "/file",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        // creating /file/sub should fail
        assert!(
            tree.add_directory("/file/sub", 0o755, 0, 0, BTreeMap::new())
                .is_err()
        );
    }

    #[test]
    fn non_canonical_input_rejected() {
        let mut tree = Tree::new();
        // trailing slash is non-canonical and must be rejected, not silently fixed
        assert!(
            tree.add_file(
                "/a/",
                Arc::from(b"x".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None
            )
            .is_err()
        );
        assert!(
            tree.add_directory("/b//c", 0o755, 0, 0, BTreeMap::new())
                .is_err()
        );
    }

    #[test]
    fn overlong_name_boundary() {
        let mut tree = Tree::new();
        let too_long = "a".repeat(256);
        assert!(
            tree.add_file(
                &format!("/{too_long}"),
                Arc::from(b"x".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None
            )
            .is_err()
        );
        // via file under long parent
        assert!(
            tree.add_file(
                &format!("/usr/{too_long}"),
                Arc::from(b"x".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None
            )
            .is_err()
        );
        let ok = "a".repeat(255);
        tree.add_file(
            &format!("/{ok}"),
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let ok2 = "b".repeat(255);
        tree.add_directory(&format!("/{ok2}/{ok2}"), 0o755, 0, 0, BTreeMap::new())
            .unwrap();
    }

    #[test]
    fn root_already_exists() {
        let mut tree = Tree::new();
        // root is created by new(); trying to add directory at "/" should fail
        assert!(
            tree.add_directory("/", 0o755, 0, 0, BTreeMap::new())
                .is_err()
        );
        assert!(
            tree.add_file(
                "/",
                Arc::from(b"x".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None
            )
            .is_err()
        );
        assert!(
            tree.add_symlink("/", "/target", 0, 0, BTreeMap::new(), None)
                .is_err()
        );
    }

    #[test]
    fn xattrs_roundtrip_and_copy() {
        let mut tree = Tree::new();
        let mut xa = BTreeMap::new();
        xa.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0\0".to_vec(),
        );
        xa.insert(
            "security.capability".to_string(),
            vec![0x00, 0x01, 0x02, 0x03],
        );
        tree.add_file(
            "/xid",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            xa.clone(),
            None,
        )
        .unwrap();
        let n = tree.nodes.get("/xid").unwrap();
        assert_eq!(n.xattrs, xa);
        // mutation of original map must not affect stored node
        let mut xa2 = BTreeMap::new();
        xa2.insert("security.selinux".to_string(), b"a\0".to_vec());
        tree.add_file("/xid2", Arc::from(b"x".as_slice()), 0o644, 0, 0, xa2, None)
            .unwrap();
        // mutate xa after insertion (we already cloned, but check)
        let mut xa_mut = BTreeMap::new();
        xa_mut.insert("security.selinux".to_string(), b"mutated\0".to_vec());
        // we can't mutate after, but verify stored is still "a\0"
        let n2 = tree.nodes.get("/xid2").unwrap();
        assert_eq!(n2.xattrs.get("security.selinux").unwrap(), b"a\0");
    }

    #[test]
    fn object_hash_stored() {
        let mut tree = Tree::new();
        tree.add_file(
            "/hashed",
            Arc::from(b"data".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("abc123".to_string()),
        )
        .unwrap();
        assert_eq!(
            tree.nodes.get("/hashed").unwrap().object_hash,
            Some("abc123".to_string())
        );
        tree.add_symlink(
            "/slink",
            "/t",
            0,
            0,
            BTreeMap::new(),
            Some("hash2".to_string()),
        )
        .unwrap();
        assert_eq!(
            tree.nodes.get("/slink").unwrap().object_hash,
            Some("hash2".to_string())
        );
    }

    #[test]
    fn case_variant_names_distinct() {
        let mut tree = Tree::new();
        tree.add_file(
            "/BONAIRE.EFI",
            Arc::from(b"upper".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/bonaire.efi",
            Arc::from(b"lower".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(&*tree.nodes.get("/BONAIRE.EFI").unwrap().content, b"upper");
        assert_eq!(&*tree.nodes.get("/bonaire.efi").unwrap().content, b"lower");
    }

    // Task 4: upsert, delete, remove, accessors

    #[test]
    fn upsert_directory_replaces_existing() {
        let mut tree = Tree::new();
        tree.add_directory("/d", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let mut xa = BTreeMap::new();
        xa.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0\0".to_vec(),
        );
        tree.upsert_directory("/d", 0o700, 1000, 1001, xa.clone())
            .unwrap();
        let n = tree.node("/d").unwrap();
        assert_eq!(n.kind, NodeKind::Directory);
        assert_eq!(n.mode, 0o700);
        assert_eq!(n.uid, 1000);
        assert_eq!(n.gid, 1001);
        assert_eq!(n.xattrs, xa);
    }

    #[test]
    fn upsert_file_replaces_existing() {
        let mut tree = Tree::new();
        tree.add_file(
            "/f",
            Arc::from(b"old".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("hash1".to_string()),
        )
        .unwrap();
        tree.upsert_file(
            "/f",
            Arc::from(b"new".as_slice()),
            0o600,
            1000,
            1001,
            BTreeMap::new(),
            Some("hash2".to_string()),
        )
        .unwrap();
        let n = tree.node("/f").unwrap();
        assert_eq!(n.kind, NodeKind::File);
        assert_eq!(&*n.content, b"new");
        assert_eq!(n.mode, 0o600);
        assert_eq!(n.uid, 1000);
        assert_eq!(n.gid, 1001);
        assert_eq!(n.object_hash, Some("hash2".to_string()));
    }

    #[test]
    fn upsert_symlink_replaces_existing() {
        let mut tree = Tree::new();
        tree.add_symlink("/l", "/old", 0, 0, BTreeMap::new(), None)
            .unwrap();
        tree.upsert_symlink(
            "/l",
            "/new",
            1000,
            1001,
            BTreeMap::new(),
            Some("h".to_string()),
        )
        .unwrap();
        let n = tree.node("/l").unwrap();
        assert_eq!(n.kind, NodeKind::Symlink);
        assert_eq!(n.target, "/new");
        assert_eq!(n.uid, 1000);
        assert_eq!(n.gid, 1001);
        assert_eq!(n.object_hash, Some("h".to_string()));
    }

    #[test]
    fn upsert_directory_creates_missing_parents() {
        let mut tree = Tree::new();
        tree.upsert_directory("/a/b/c", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        for p in ["/a", "/a/b", "/a/b/c"] {
            let n = tree.node(p).expect("missing parent");
            assert_eq!(n.kind, NodeKind::Directory);
        }
    }

    #[test]
    fn upsert_file_creates_missing_parents() {
        let mut tree = Tree::new();
        tree.upsert_file(
            "/deep/nested/file.txt",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert!(tree.has("/deep"));
        assert!(tree.has("/deep/nested"));
        assert!(tree.has("/deep/nested/file.txt"));
    }

    #[test]
    fn upsert_type_mismatch_file_over_dir() {
        let mut tree = Tree::new();
        tree.add_directory("/x", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let err = tree
            .upsert_file(
                "/x",
                Arc::from(b"y".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap_err();
        match err {
            StageError::TypeMismatch {
                path,
                expected,
                found,
            } => {
                assert_eq!(path, "/x");
                assert_eq!(expected, NodeKind::File);
                assert_eq!(found, NodeKind::Directory);
            }
            _ => panic!("expected TypeMismatch, got {err:?}"),
        }
    }

    #[test]
    fn upsert_type_mismatch_dir_over_file() {
        let mut tree = Tree::new();
        tree.add_file(
            "/x",
            Arc::from(b"y".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = tree
            .upsert_directory("/x", 0o755, 0, 0, BTreeMap::new())
            .unwrap_err();
        match err {
            StageError::TypeMismatch {
                path,
                expected,
                found,
            } => {
                assert_eq!(path, "/x");
                assert_eq!(expected, NodeKind::Directory);
                assert_eq!(found, NodeKind::File);
            }
            _ => panic!("expected TypeMismatch, got {err:?}"),
        }
    }

    #[test]
    fn upsert_type_mismatch_symlink_over_file() {
        let mut tree = Tree::new();
        tree.add_file(
            "/x",
            Arc::from(b"y".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = tree
            .upsert_symlink("/x", "/t", 0, 0, BTreeMap::new(), None)
            .unwrap_err();
        match err {
            StageError::TypeMismatch {
                path,
                expected,
                found,
            } => {
                assert_eq!(path, "/x");
                assert_eq!(expected, NodeKind::Symlink);
                assert_eq!(found, NodeKind::File);
            }
            _ => panic!("expected TypeMismatch, got {err:?}"),
        }
    }

    #[test]
    fn upsert_type_mismatch_file_over_symlink() {
        let mut tree = Tree::new();
        tree.add_symlink("/x", "/t", 0, 0, BTreeMap::new(), None)
            .unwrap();
        let err = tree
            .upsert_file(
                "/x",
                Arc::from(b"y".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap_err();
        match err {
            StageError::TypeMismatch {
                path,
                expected,
                found,
            } => {
                assert_eq!(path, "/x");
                assert_eq!(expected, NodeKind::File);
                assert_eq!(found, NodeKind::Symlink);
            }
            _ => panic!("expected TypeMismatch, got {err:?}"),
        }
    }

    #[test]
    fn upsert_type_mismatch_dir_over_symlink() {
        let mut tree = Tree::new();
        tree.add_symlink("/x", "/t", 0, 0, BTreeMap::new(), None)
            .unwrap();
        let err = tree
            .upsert_directory("/x", 0o755, 0, 0, BTreeMap::new())
            .unwrap_err();
        match err {
            StageError::TypeMismatch {
                path,
                expected,
                found,
            } => {
                assert_eq!(path, "/x");
                assert_eq!(expected, NodeKind::Directory);
                assert_eq!(found, NodeKind::Symlink);
            }
            _ => panic!("expected TypeMismatch, got {err:?}"),
        }
    }

    #[test]
    fn upsert_type_mismatch_symlink_over_dir() {
        let mut tree = Tree::new();
        tree.add_directory("/x", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let err = tree
            .upsert_symlink("/x", "/t", 0, 0, BTreeMap::new(), None)
            .unwrap_err();
        match err {
            StageError::TypeMismatch {
                path,
                expected,
                found,
            } => {
                assert_eq!(path, "/x");
                assert_eq!(expected, NodeKind::Symlink);
                assert_eq!(found, NodeKind::Directory);
            }
            _ => panic!("expected TypeMismatch, got {err:?}"),
        }
    }

    #[test]
    fn upsert_rejects_root() {
        let mut tree = Tree::new();
        assert!(
            tree.upsert_directory("/", 0o755, 0, 0, BTreeMap::new())
                .is_err()
        );
        assert!(
            tree.upsert_file(
                "/",
                Arc::from(b"x".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None
            )
            .is_err()
        );
        assert!(
            tree.upsert_symlink("/", "/t", 0, 0, BTreeMap::new(), None)
                .is_err()
        );
    }

    #[test]
    fn upsert_masks_mode() {
        let mut tree = Tree::new();
        tree.upsert_directory("/d", 0o40755, 0, 0, BTreeMap::new())
            .unwrap();
        assert_eq!(tree.node("/d").unwrap().mode, 0o755);
        tree.upsert_file(
            "/f",
            Arc::from(b"x".as_slice()),
            0o100644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(tree.node("/f").unwrap().mode, 0o644);
    }

    #[test]
    fn delete_empty_directory() {
        let mut tree = Tree::new();
        tree.add_directory("/d", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.delete("/d").unwrap();
        assert!(!tree.has("/d"));
    }

    #[test]
    fn delete_non_empty_fails() {
        let mut tree = Tree::new();
        tree.add_directory("/d", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/d/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = tree.delete("/d").unwrap_err();
        assert!(matches!(err, StageError::DirNotEmpty { .. }));
        // also nested directory
        let mut tree2 = Tree::new();
        tree2
            .add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree2
            .add_directory("/a/b", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let err2 = tree2.delete("/a").unwrap_err();
        assert!(matches!(err2, StageError::DirNotEmpty { .. }));
    }

    #[test]
    fn delete_not_directory_fails() {
        let mut tree = Tree::new();
        tree.add_file(
            "/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = tree.delete("/f").unwrap_err();
        assert!(matches!(err, StageError::NotDirectory { .. }));
        tree.add_symlink("/l", "/t", 0, 0, BTreeMap::new(), None)
            .unwrap();
        let err2 = tree.delete("/l").unwrap_err();
        assert!(matches!(err2, StageError::NotDirectory { .. }));
    }

    #[test]
    fn delete_not_found_fails() {
        let mut tree = Tree::new();
        let err = tree.delete("/nope").unwrap_err();
        assert!(matches!(err, StageError::NotFound { .. }));
    }

    #[test]
    fn remove_deletes_subtree() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_directory("/a/b", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/b/g",
            Arc::from(b"y".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/top",
            Arc::from(b"z".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert!(tree.remove("/a"));
        for p in ["/a", "/a/f", "/a/b", "/a/b/g"] {
            assert!(!tree.has(p), "{p} still present after Remove");
        }
        assert!(tree.has("/top"));
    }

    #[test]
    fn remove_missing_not_error() {
        let mut tree = Tree::new();
        assert!(!tree.remove("/nope"));
        // root cannot be removed
        assert!(!tree.remove("/"));
        // invalid path also returns false
        assert!(!tree.remove("relative"));
    }

    #[test]
    fn remove_any_node_type() {
        let mut tree = Tree::new();
        tree.add_file(
            "/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_symlink("/l", "f", 0, 0, BTreeMap::new(), None)
            .unwrap();
        assert!(tree.remove("/f"));
        assert!(tree.remove("/l"));
        assert!(!tree.has("/f"));
        assert!(!tree.has("/l"));
    }

    #[test]
    fn remove_children_counts() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/x",
            Arc::from(b"1".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/a/y",
            Arc::from(b"2".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_directory("/a/sub", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/sub/z",
            Arc::from(b"3".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/outside",
            Arc::from(b"4".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let n = tree.remove_children("/a");
        assert_eq!(n, 4);
        for p in ["/a/x", "/a/y", "/a/sub", "/a/sub/z"] {
            assert!(!tree.has(p), "{p} still present after RemoveChildren");
        }
        assert!(tree.has("/a"));
        assert!(tree.has("/outside"));
    }

    #[test]
    fn remove_children_missing_zero() {
        let mut tree = Tree::new();
        assert_eq!(tree.remove_children("/nope"), 0);
        assert_eq!(tree.remove_children("/"), 0);
        assert_eq!(tree.remove_children("relative"), 0);
    }

    #[test]
    fn remove_children_keeps_parent() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let n = tree.remove_children("/a");
        assert_eq!(n, 1);
        assert!(tree.has("/a"));
        assert!(!tree.has("/a/f"));
    }

    #[test]
    fn paths_sorted_bytewise() {
        let mut tree = Tree::new();
        for p in ["/b", "/A", "/a", "/a/b", "/a/a"] {
            if p.ends_with("/a") || p == "/a" {
                tree.add_directory(p, 0o755, 0, 0, BTreeMap::new()).unwrap();
            } else {
                tree.add_file(
                    p,
                    Arc::from(b"x".as_slice()),
                    0o644,
                    0,
                    0,
                    BTreeMap::new(),
                    None,
                )
                .unwrap();
            }
        }
        let got = tree.paths();
        for i in 1..got.len() {
            assert!(
                got[i - 1] < got[i],
                "Paths() not sorted: {:?} >= {:?}",
                got[i - 1],
                got[i]
            );
        }
        // root should be first
        assert_eq!(got[0], "/");
    }

    #[test]
    fn stats_counts() {
        let mut tree = Tree::new();
        tree.add_directory("/d", 0o755, 0, 0, {
            let mut m = BTreeMap::new();
            m.insert("security.selinux".to_string(), b"d\0".to_vec());
            m
        })
        .unwrap();
        tree.add_file(
            "/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            {
                let mut m = BTreeMap::new();
                m.insert("security.selinux".to_string(), b"f\0".to_vec());
                m.insert("security.capability".to_string(), vec![1]);
                m
            },
            None,
        )
        .unwrap();
        tree.add_symlink("/l", "/f", 0, 0, BTreeMap::new(), None)
            .unwrap();
        let s = tree.stats();
        assert_eq!(s.directories, 2); // / and /d
        assert_eq!(s.files, 1);
        assert_eq!(s.symlinks, 1);
        assert_eq!(s.xattrs, 3);
    }

    #[test]
    fn set_root_attributes_mutations() {
        let mut tree = Tree::new();
        let mut xa = BTreeMap::new();
        xa.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:root_t:s0\0".to_vec(),
        );
        tree.set_root_attributes(0o755, 1000, 1001, xa.clone());
        let root = tree.node("/").unwrap();
        assert_eq!(root.mode, 0o755);
        assert_eq!(root.uid, 1000);
        assert_eq!(root.gid, 1001);
        assert_eq!(root.xattrs, xa);
        // mode masking
        tree.set_root_attributes(0o40755, 0, 0, BTreeMap::new());
        assert_eq!(tree.node("/").unwrap().mode, 0o755);
    }

    #[test]
    fn node_and_has_accessors() {
        let mut tree = Tree::new();
        tree.add_file(
            "/f",
            Arc::from(b"hi".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert!(tree.has("/f"));
        assert!(!tree.has("/nope"));
        assert!(!tree.has("relative"));
        assert!(tree.node("/f").is_some());
        assert!(tree.node("/nope").is_none());
        assert!(tree.node("relative").is_none());
        let n = tree.node("/f").unwrap();
        assert_eq!(&*n.content, b"hi");
    }

    #[test]
    fn len_counts() {
        let tree = Tree::new();
        assert_eq!(tree.len(), 1);
        assert!(!tree.is_empty());
        let mut tree2 = Tree::new();
        tree2
            .add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree2
            .add_file(
                "/b",
                Arc::from(b"x".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap();
        assert_eq!(tree2.len(), 3);
    }

    // Task 5: hardlink groups, subtree operations, validation

    #[test]
    fn hardlink_groups_by_object_hash() {
        let mut tree = Tree::new();
        let h = "ab".repeat(32);
        for p in ["/one", "/two", "/three"] {
            tree.add_file(
                p,
                Arc::from(b"shared".as_slice()),
                0o644,
                1000,
                1000,
                BTreeMap::new(),
                Some(h.clone()),
            )
            .unwrap();
        }
        tree.add_file(
            "/other",
            Arc::from(b"other".as_slice()),
            0o644,
            1000,
            1000,
            BTreeMap::new(),
            Some("cd".repeat(32)),
        )
        .unwrap();
        let groups = tree.hardlink_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0], vec!["/one", "/three", "/two"]);
    }

    #[test]
    fn hardlink_groups_require_matching_tuple() {
        let mut tree = Tree::new();
        let h = "ef".repeat(32);
        for p in ["/own1", "/own2"] {
            tree.add_file(
                p,
                Arc::from(b"shared".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                Some(h.clone()),
            )
            .unwrap();
        }
        tree.add_file(
            "/own3",
            Arc::from(b"shared".as_slice()),
            0o644,
            1000,
            1000,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        let groups = tree.hardlink_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 2);
        assert_eq!(groups[0], vec!["/own1", "/own2"]);
    }

    #[test]
    fn hardlink_groups_differing_xattrs_no_group() {
        let mut tree = Tree::new();
        let h = "aa".repeat(32);
        let mut xa1 = BTreeMap::new();
        xa1.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:bin_t:s0\\0".to_vec(),
        );
        let mut xa2 = BTreeMap::new();
        xa2.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0\\0".to_vec(),
        );
        tree.add_file(
            "/a",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            xa1,
            Some(h.clone()),
        )
        .unwrap();
        tree.add_file(
            "/b",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            xa2,
            Some(h.clone()),
        )
        .unwrap();
        let groups = tree.hardlink_groups();
        assert!(
            groups.is_empty(),
            "differing xattrs must not group: {groups:?}"
        );
    }

    #[test]
    fn hardlink_groups_exclude_singletons() {
        let mut tree = Tree::new();
        tree.add_file(
            "/single",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("hash".to_string()),
        )
        .unwrap();
        tree.add_file(
            "/nohash1",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/nohash2",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let groups = tree.hardlink_groups();
        assert!(groups.is_empty());
    }

    #[test]
    fn hardlink_groups_ignores_dirs_and_symlinks() {
        let mut tree = Tree::new();
        let h = "ff".repeat(32);
        tree.add_directory("/d", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_symlink("/l", "/t", 0, 0, BTreeMap::new(), Some(h.clone()))
            .unwrap();
        tree.add_file(
            "/f1",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        tree.add_file(
            "/f2",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        let groups = tree.hardlink_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0], vec!["/f1", "/f2"]);
    }

    #[test]
    fn hardlink_groups_mode_mismatch_splits() {
        let mut tree = Tree::new();
        let h = "11".repeat(32);
        tree.add_file(
            "/a",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        tree.add_file(
            "/b",
            Arc::from(b"x".as_slice()),
            0o600,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        let groups = tree.hardlink_groups();
        assert!(groups.is_empty());
    }

    #[test]
    fn hardlink_groups_sorted() {
        let mut tree = Tree::new();
        let h1 = "aa".repeat(32);
        let h2 = "bb".repeat(32);
        // group 2 should sort before group 1 by first path
        for p in ["/z1", "/z2"] {
            tree.add_file(
                p,
                Arc::from(b"x".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                Some(h1.clone()),
            )
            .unwrap();
        }
        for p in ["/a1", "/a2"] {
            tree.add_file(
                p,
                Arc::from(b"y".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                Some(h2.clone()),
            )
            .unwrap();
        }
        let groups = tree.hardlink_groups();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0], vec!["/a1", "/a2"]);
        assert_eq!(groups[1], vec!["/z1", "/z2"]);
    }

    #[test]
    fn hardlink_leaf_groups_xattr_divergence_splits_to_singletons() {
        let mut tree = Tree::new();
        let lk = "leaf-selabel-split";
        let mut xa1 = BTreeMap::new();
        xa1.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:bin_t:s0".to_vec(),
        );
        let mut xa2 = BTreeMap::new();
        xa2.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0".to_vec(),
        );
        tree.add_file("/a", Arc::from(b"same".as_slice()), 0o644, 0, 0, xa1, None)
            .unwrap();
        tree.add_file("/b", Arc::from(b"same".as_slice()), 0o644, 0, 0, xa2, None)
            .unwrap();
        tree.set_object_hash("/a", lk.to_string());
        tree.set_object_hash("/b", lk.to_string());
        let groups = tree.hardlink_leaf_groups();
        assert!(
            groups.is_empty(),
            "differing xattrs must split to singletons and drop from group list: {groups:?}"
        );
    }

    #[test]
    fn hardlink_leaf_groups_target_replacement_breaks_group() {
        let mut tree = Tree::new();
        let lk = "leaf-target-replace";
        tree.add_file(
            "/a",
            Arc::from(b"payload".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/b",
            Arc::from(b"payload".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.set_object_hash("/a", lk.to_string());
        tree.set_object_hash("/b", lk.to_string());
        assert_eq!(
            tree.hardlink_leaf_groups().len(),
            1,
            "identical members must group before replacement"
        );
        // Later layer replaces /a with a regular file (no hardlink identity).
        tree.upsert_file(
            "/a",
            Arc::from(b"replaced".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let groups = tree.hardlink_leaf_groups();
        assert!(
            groups.is_empty(),
            "replacing the target must break the group: {groups:?}"
        );
    }

    #[test]
    fn hardlink_leaf_groups_identical_members_share() {
        let mut tree = Tree::new();
        let lk = "leaf-identical-share";
        let content: Arc<[u8]> = Arc::from(b"payload".as_slice());
        tree.add_file("/a", content.clone(), 0o644, 0, 0, BTreeMap::new(), None)
            .unwrap();
        tree.add_file("/b", content.clone(), 0o644, 0, 0, BTreeMap::new(), None)
            .unwrap();
        tree.set_object_hash("/a", lk.to_string());
        tree.set_object_hash("/b", lk.to_string());
        let groups = tree.hardlink_leaf_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0], vec!["/a", "/b"]);
    }

    #[test]
    fn validate_ok() {
        let mut tree = Tree::new();
        tree.add_directory("/usr", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/usr/motd",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert!(tree.validate().is_ok());
    }

    #[test]
    fn validate_missing_parent() {
        let mut tree = Tree::new();
        // Manually inject a node with missing parent to simulate corruption.
        tree.nodes.insert(
            "/a/b".to_string(),
            Node {
                kind: NodeKind::File,
                mode: 0o644,
                uid: 0,
                gid: 0,
                xattrs: BTreeMap::new(),
                content: Arc::from(b"x".as_slice()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        let err = tree.validate().unwrap_err();
        assert!(matches!(err, StageError::ValidationFailed { .. }));
    }

    #[test]
    fn validate_parent_not_directory() {
        let mut tree = Tree::new();
        tree.add_file(
            "/a",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.nodes.insert(
            "/a/b".to_string(),
            Node {
                kind: NodeKind::File,
                mode: 0o644,
                uid: 0,
                gid: 0,
                xattrs: BTreeMap::new(),
                content: Arc::from(b"y".as_slice()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        let err = tree.validate().unwrap_err();
        assert!(matches!(err, StageError::ValidationFailed { .. }));
    }

    #[test]
    fn validate_root_not_directory() {
        let mut tree = Tree::new();
        // Replace root with a file.
        tree.nodes.insert(
            "/".to_string(),
            Node {
                kind: NodeKind::File,
                mode: 0o644,
                uid: 0,
                gid: 0,
                xattrs: BTreeMap::new(),
                content: Arc::from(b"x".as_slice()),
                target: String::new(),
                object_hash: None,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        );
        let err = tree.validate().unwrap_err();
        assert!(matches!(err, StageError::ValidationFailed { .. }));
    }

    #[test]
    fn clone_subtree_basic() {
        let mut tree = Tree::new();
        tree.add_directory("/usr/etc", 0o755, 0, 0, {
            let mut m = BTreeMap::new();
            m.insert("security.selinux".to_string(), b"etc_t\\0".to_vec());
            m
        })
        .unwrap();
        tree.add_file(
            "/usr/etc/hostname",
            Arc::from(b"test\\n".as_slice()),
            0o644,
            0,
            0,
            {
                let mut m = BTreeMap::new();
                m.insert("security.selinux".to_string(), b"etc_t\\0".to_vec());
                m
            },
            None,
        )
        .unwrap();
        tree.add_symlink("/usr/etc/link", "/elsewhere", 0, 0, BTreeMap::new(), None)
            .unwrap();
        tree.clone_subtree("/usr/etc", "/etc").unwrap();
        let n = tree.node("/etc/hostname").expect("cloned file missing");
        assert_eq!(&*n.content, b"test\\n");
        assert_eq!(n.xattrs.get("security.selinux").unwrap(), b"etc_t\\0");
        let l = tree.node("/etc/link").expect("cloned symlink missing");
        assert_eq!(l.target, "/elsewhere");
        let d = tree.node("/etc").expect("cloned dir missing");
        assert_eq!(d.xattrs.get("security.selinux").unwrap(), b"etc_t\\0");
        assert!(tree.has("/usr/etc/hostname"));
    }

    #[test]
    fn clone_subtree_shares_content() {
        let mut tree = Tree::new();
        let content: Arc<[u8]> = Arc::from(b"shared".as_slice());
        tree.add_file(
            "/src/file",
            content.clone(),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("h".to_string()),
        )
        .unwrap();
        tree.add_directory("/src", 0o755, 0, 0, BTreeMap::new())
            .unwrap_or(());
        // Ensure /src exists as directory (add_directory may have already created parent)
        tree.clone_subtree("/src", "/dst").unwrap();
        let src_node = tree.node("/src/file").unwrap();
        let dst_node = tree.node("/dst/file").unwrap();
        assert!(Arc::ptr_eq(&src_node.content, &dst_node.content));
    }

    #[test]
    fn clone_subtree_merge_existing_dir() {
        let mut tree = Tree::new();
        tree.add_directory("/src", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/src/a",
            Arc::from(b"a".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_directory("/dst", 0o700, 1000, 1000, BTreeMap::new())
            .unwrap();
        // dst directory already exists; clone should keep its metadata and merge children
        tree.clone_subtree("/src", "/dst").unwrap();
        let d = tree.node("/dst").unwrap();
        assert_eq!(d.mode, 0o700);
        assert_eq!(d.uid, 1000);
        assert!(tree.has("/dst/a"));
    }

    #[test]
    fn clone_subtree_overwrites_file() {
        let mut tree = Tree::new();
        tree.add_directory("/src", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/src/f",
            Arc::from(b"new".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_directory("/dst", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/dst/f",
            Arc::from(b"old".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.clone_subtree("/src", "/dst").unwrap();
        assert_eq!(&*tree.node("/dst/f").unwrap().content, b"new");
    }

    #[test]
    fn clone_subtree_missing_src_error() {
        let mut tree = Tree::new();
        let err = tree.clone_subtree("/nope", "/dst").unwrap_err();
        assert!(matches!(err, StageError::NotFound { .. }));
    }

    #[test]
    fn clone_subtree_src_not_directory_error() {
        let mut tree = Tree::new();
        tree.add_file(
            "/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = tree.clone_subtree("/f", "/dst").unwrap_err();
        assert!(matches!(err, StageError::NotDirectory { .. }));
    }

    #[test]
    fn move_subtree_basic() {
        let mut xa_root = BTreeMap::new();
        xa_root.insert("security.selinux".to_string(), b"var_root_t\0".to_vec());
        let mut tree = Tree::new();
        tree.add_directory("/deploy/var", 0o750, 1000, 1001, xa_root.clone())
            .unwrap();
        tree.add_directory("/deploy/var/lib", 0o755, 0, 0, {
            let mut m = BTreeMap::new();
            m.insert("security.selinux".to_string(), b"var_t\\0".to_vec());
            m
        })
        .unwrap();
        tree.add_file(
            "/deploy/var/lib/marker",
            Arc::from(b"m".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("11".repeat(32)),
        )
        .unwrap();
        tree.move_subtree("/deploy/var", "/stateroot/var").unwrap();
        assert!(!tree.has("/deploy/var/lib"));
        assert!(!tree.has("/deploy/var/lib/marker"));
        let n = tree
            .node("/stateroot/var/lib/marker")
            .expect("moved file missing");
        assert_eq!(&*n.content, b"m");
        assert_eq!(n.object_hash, Some("11".repeat(32)));
        let d = tree.node("/stateroot/var/lib").expect("moved dir missing");
        assert_eq!(d.xattrs.get("security.selinux").unwrap(), b"var_t\\0");
        assert!(tree.has("/deploy/var"));
        let moved_root = tree.node("/stateroot/var").expect("moved root missing");
        assert_eq!(moved_root.mode, 0o750);
        assert_eq!(moved_root.xattrs, xa_root);
    }

    #[test]
    fn move_subtree_shares_content() {
        let mut tree = Tree::new();
        let content: Arc<[u8]> = Arc::from(b"payload".as_slice());
        tree.add_directory("/src", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/src/file",
            content.clone(),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("h".to_string()),
        )
        .unwrap();
        tree.move_subtree("/src", "/dst").unwrap();
        let dst_node = tree.node("/dst/file").unwrap();
        assert!(Arc::ptr_eq(&content, &dst_node.content));
    }

    #[test]
    fn move_subtree_missing_src_error() {
        let mut tree = Tree::new();
        let err = tree.move_subtree("/nope", "/dst").unwrap_err();
        assert!(matches!(err, StageError::NotFound { .. }));
    }

    #[test]
    fn move_subtree_existing_dst_error() {
        let mut tree = Tree::new();
        tree.add_directory("/src", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/src/a",
            Arc::from(b"a".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_directory("/dst", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/dst/a",
            Arc::from(b"existing".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = tree.move_subtree("/src", "/dst").unwrap_err();
        assert!(matches!(err, StageError::PathExists { .. }));
    }

    #[test]
    fn move_subtree_overlap_same_prefix_error() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = tree.move_subtree("/a", "/a").unwrap_err();
        assert!(matches!(err, StageError::Overlap { .. }));
    }

    #[test]
    fn move_subtree_overlap_child_of_src_error() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_directory("/a/b", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let err = tree.move_subtree("/a", "/a/b").unwrap_err();
        assert!(matches!(err, StageError::Overlap { .. }));
    }

    #[test]
    fn move_subtree_overlap_parent_of_src_error() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_directory("/a/b", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let err = tree.move_subtree("/a/b", "/a").unwrap_err();
        assert!(matches!(err, StageError::Overlap { .. }));
    }

    #[test]
    fn delete_root_is_bad_path() {
        let mut tree = Tree::new();
        let err = tree.delete("/").unwrap_err();
        assert!(matches!(err, StageError::BadPath { .. }));
    }

    #[test]
    fn merge_basic() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/f",
            Arc::from(b"orig".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let mut other = Tree::new();
        other
            .add_directory("/b", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        other
            .add_file(
                "/b/g",
                Arc::from(b"new".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap();
        tree.merge(&other).unwrap();
        assert!(tree.has("/a/f"));
        assert!(tree.has("/b/g"));
        assert_eq!(&*tree.node("/b/g").unwrap().content, b"new");
    }

    #[test]
    fn merge_directory_collision_allowed() {
        let mut tree = Tree::new();
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a/x",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let mut other = Tree::new();
        other
            .add_directory("/a", 0o700, 1000, 1000, BTreeMap::new())
            .unwrap();
        other
            .add_file(
                "/a/y",
                Arc::from(b"y".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap();
        tree.merge(&other).unwrap();
        // existing directory kept, new child merged
        assert_eq!(tree.node("/a").unwrap().mode, 0o755);
        assert!(tree.has("/a/x"));
        assert!(tree.has("/a/y"));
    }

    #[test]
    fn merge_file_collision_error() {
        let mut tree = Tree::new();
        tree.add_file(
            "/f",
            Arc::from(b"a".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let mut other = Tree::new();
        other
            .add_file(
                "/f",
                Arc::from(b"b".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap();
        let err = tree.merge(&other).unwrap_err();
        assert!(matches!(err, StageError::PathExists { .. }));
    }

    #[test]
    fn merge_shares_content() {
        let mut tree = Tree::new();
        let content: Arc<[u8]> = Arc::from(b"shared".as_slice());
        let mut other = Tree::new();
        other
            .add_file(
                "/f",
                content.clone(),
                0o644,
                0,
                0,
                BTreeMap::new(),
                Some("h".to_string()),
            )
            .unwrap();
        tree.merge(&other).unwrap();
        let n = tree.node("/f").unwrap();
        assert!(Arc::ptr_eq(&content, &n.content));
    }

    #[test]
    fn strip_object_hash_clears_under_prefix() {
        let mut tree = Tree::new();
        tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/etc/a",
            Arc::from(b"a".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("hash1".to_string()),
        )
        .unwrap();
        tree.add_file(
            "/etc/sub/b",
            Arc::from(b"b".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("hash2".to_string()),
        )
        .unwrap();
        tree.add_file(
            "/var/c",
            Arc::from(b"c".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("hash3".to_string()),
        )
        .unwrap();
        tree.strip_object_hash("/etc").unwrap();
        assert_eq!(tree.node("/etc/a").unwrap().object_hash, None);
        assert_eq!(tree.node("/etc/sub/b").unwrap().object_hash, None);
        assert_eq!(
            tree.node("/var/c").unwrap().object_hash,
            Some("hash3".to_string())
        );
    }

    #[test]
    fn strip_object_hash_leaves_outside() {
        let mut tree = Tree::new();
        tree.add_file(
            "/a",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("h".to_string()),
        )
        .unwrap();
        tree.strip_object_hash("/b").unwrap();
        assert_eq!(tree.node("/a").unwrap().object_hash, Some("h".to_string()));
    }

    #[test]
    fn strip_object_hash_on_deployment_etc() {
        // Simulate deployment etc: /ostree/deploy/default/etc with hashed files
        let mut tree = Tree::new();
        tree.add_directory("/ostree", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_directory("/ostree/deploy", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_directory("/ostree/deploy/default", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_directory("/ostree/deploy/default/etc", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/ostree/deploy/default/etc/passwd",
            Arc::from(b"root:x:0:0\\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("abc".to_string()),
        )
        .unwrap();
        tree.add_file(
            "/ostree/deploy/default/etc/hostname",
            Arc::from(b"host\\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some("def".to_string()),
        )
        .unwrap();
        // Hardlink grouping before strip should see shared hash if same
        // After strip, no groups should exist under etc
        tree.strip_object_hash("/ostree/deploy/default/etc")
            .unwrap();
        assert_eq!(
            tree.node("/ostree/deploy/default/etc/passwd")
                .unwrap()
                .object_hash,
            None
        );
        assert_eq!(
            tree.node("/ostree/deploy/default/etc/hostname")
                .unwrap()
                .object_hash,
            None
        );
        // Breaks hardlink grouping for those files
        let groups = tree.hardlink_groups();
        // No groups because hashes cleared
        assert!(groups.is_empty());
    }

    #[test]
    fn validate_parent_is_directory() {
        // Already covered by validate_parent_not_directory, but ensure root passes
        let tree = Tree::new();
        assert!(tree.validate().is_ok());
    }

    #[test]
    fn split_off_moves_children_and_strips_prefix() {
        let mut tree = Tree::new();
        tree.add_directory("/boot", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/boot/loader/entries/e.conf",
            Arc::from(b"entry".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/boot/grub2/grub.cfg",
            Arc::from(b"cfg".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let boot_tree = tree.split_off("/boot").unwrap();
        assert!(boot_tree.has("/loader/entries/e.conf"));
        assert!(boot_tree.has("/grub2/grub.cfg"));
        assert!(!boot_tree.has("/boot/loader/entries/e.conf"));
        assert!(!boot_tree.has("/boot"));
        assert!(tree.has("/boot"));
        assert!(!tree.has("/boot/loader/entries/e.conf"));
        assert!(!tree.has("/boot/grub2/grub.cfg"));
        assert!(!tree.has("/loader/entries/e.conf"));
    }

    #[test]
    fn split_off_preserves_dir_attrs_and_labels() {
        let mut xa = BTreeMap::new();
        xa.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:boot_t:s0\0".to_vec(),
        );
        let mut tree = Tree::new();
        tree.add_directory("/boot", 0o755, 1000, 1001, xa.clone())
            .unwrap();
        tree.add_file(
            "/boot/file",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let boot_tree = tree.split_off("/boot").unwrap();
        let root = boot_tree.node("/").unwrap();
        assert_eq!(root.kind, NodeKind::Directory);
        assert_eq!(root.mode, 0o755);
        assert_eq!(root.uid, 1000);
        assert_eq!(root.gid, 1001);
        assert_eq!(root.xattrs, xa);
        let kept = tree.node("/boot").unwrap();
        assert_eq!(kept.mode, 0o755);
        assert_eq!(kept.uid, 1000);
        assert_eq!(kept.gid, 1001);
        assert_eq!(kept.xattrs, xa);
    }

    #[test]
    fn split_off_keeps_hardlink_identity_inside() {
        let mut tree = Tree::new();
        tree.add_directory("/boot", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let content: Arc<[u8]> = Arc::from(b"shared".as_slice());
        let h = "aa".repeat(32);
        tree.add_file(
            "/boot/a",
            content.clone(),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        tree.add_file(
            "/boot/b",
            content.clone(),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        let boot_tree = tree.split_off("/boot").unwrap();
        let groups = boot_tree.hardlink_groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0], vec!["/a", "/b"]);
        // Arc identity preserved within the moved set
        let a = boot_tree.node("/a").unwrap();
        let b = boot_tree.node("/b").unwrap();
        assert!(Arc::ptr_eq(&a.content, &b.content));
    }

    #[test]
    fn split_off_breaks_cross_tree_hardlink() {
        let mut tree = Tree::new();
        tree.add_directory("/boot", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let content: Arc<[u8]> = Arc::from(b"shared".as_slice());
        let h = "bb".repeat(32);
        tree.add_file(
            "/boot/a",
            content.clone(),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        tree.add_file(
            "/other",
            content.clone(),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(h.clone()),
        )
        .unwrap();
        let boot_tree = tree.split_off("/boot").unwrap();
        assert!(boot_tree.hardlink_groups().is_empty());
        assert!(tree.hardlink_groups().is_empty());
        assert!(boot_tree.has("/a"));
        assert!(tree.has("/other"));
        assert!(tree.has("/boot"));
    }

    #[test]
    fn split_off_missing_path_errors() {
        let mut tree = Tree::new();
        assert!(matches!(
            tree.split_off("/nope"),
            Err(StageError::NotFound { .. })
        ));
    }

    #[test]
    fn split_off_root_errors() {
        let mut tree = Tree::new();
        assert!(matches!(
            tree.split_off("/"),
            Err(StageError::BadPath { .. })
        ));
    }

    #[test]
    fn default_mtime_is_zero_for_existing_constructors() {
        // Task 2: Node gains mtime with DEFAULT ZERO so ostree/repoless paths are unchanged.
        let mut tree = Tree::new();
        assert_eq!(tree.node("/").unwrap().mtime_sec, 0);
        assert_eq!(tree.node("/").unwrap().mtime_nsec, 0);
        tree.add_directory("/a", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        assert_eq!(tree.node("/a").unwrap().mtime_sec, 0);
        tree.add_file(
            "/a/f",
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(tree.node("/a/f").unwrap().mtime_sec, 0);
        tree.add_symlink("/a/link", "f", 0, 0, BTreeMap::new(), None)
            .unwrap();
        assert_eq!(tree.node("/a/link").unwrap().mtime_sec, 0);
    }

    #[test]
    fn mtime_with_nanos_is_preserved_via_with_mtime_constructors() {
        let mut tree = Tree::new();
        tree.add_file_with_mtime(
            "/a",
            Arc::from(b"hello".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
            1798243200,
            123456789,
        )
        .unwrap();
        let n = tree.node("/a").unwrap();
        assert_eq!(n.mtime_sec, 1798243200);
        assert_eq!(n.mtime_nsec, 123456789);
        tree.add_directory_with_mtime("/b", 0o755, 0, 0, BTreeMap::new(), 1790000100, 500)
            .unwrap();
        let d = tree.node("/b").unwrap();
        assert_eq!(d.mtime_sec, 1790000100);
        assert_eq!(d.mtime_nsec, 500);
    }
}

//! In-memory sysroot tree used to assemble the bootc image sysroot without
//! touching the host filesystem.
//!
//! The tree is the single source of truth for the image layout. It starts
//! as the OSTree commit walk, then is extended with repository objects,
//! deployment bookkeeping and the sysroot skeleton. Everything downstream
//! reads from the tree.

use std::collections::BTreeMap;
use std::sync::Arc;

use thiserror::Error;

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
/// Rejects non-absolute paths, `.`, `..`, empty segments and components
/// longer than 255 bytes. The canonical form has no trailing slash
/// except the root `/`.
pub fn normalize(path: &str) -> Result<String, StageError> {
    if !path.starts_with('/') {
        return Err(StageError::BadPath {
            path: path.to_string(),
            reason: "path must be absolute".to_string(),
        });
    }
    if path == "/" {
        return Ok("/".to_string());
    }
    // Split after the leading slash.
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    let mut out: Vec<&str> = Vec::with_capacity(parts.len());
    for p in parts {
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
    if path == "/" {
        return None;
    }
    match path.rfind('/') {
        None => None,
        Some(0) => Some("/".to_string()),
        Some(idx) => Some(path[..idx].to_string()),
    }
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
    fn ensure_parents(&mut self, path: &str) -> Result<(), StageError> {
        // Collect the chain of missing ancestors.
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
        // Create outermost-first.
        for p in chain.iter().rev() {
            // Check that the parent of this chain entry is a directory.
            if let Some(par) = parent_of(p)
                && let Some(node) = self.nodes.get(&par)
                && node.kind != NodeKind::Directory
            {
                return Err(StageError::ParentNotDirectory {
                    path: path.to_string(),
                });
            }
            // addDirectoryEntry equivalent: check PathExists then insert.
            if self.nodes.contains_key(p) {
                return Err(StageError::PathExists { path: p.clone() });
            }
            self.nodes.insert(
                p.clone(),
                Node {
                    kind: NodeKind::Directory,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    xattrs: BTreeMap::new(),
                    content: Arc::from(Vec::new()),
                    target: String::new(),
                    object_hash: None,
                },
            );
        }
        Ok(())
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
        self.ensure_parents(&p)?;
        if let Some(parent) = parent_of(&p)
            && let Some(n) = self.nodes.get(&parent)
            && n.kind != NodeKind::Directory
        {
            return Err(StageError::ParentNotDirectory { path: p });
        }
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
        self.ensure_parents(&p)?;
        if let Some(parent) = parent_of(&p)
            && let Some(n) = self.nodes.get(&parent)
            && n.kind != NodeKind::Directory
        {
            return Err(StageError::ParentNotDirectory { path: p });
        }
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
        self.ensure_parents(&p)?;
        if let Some(parent) = parent_of(&p)
            && let Some(n) = self.nodes.get(&parent)
            && n.kind != NodeKind::Directory
        {
            return Err(StageError::ParentNotDirectory { path: p });
        }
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
        self.ensure_parents(&p)?;
        if let Some(parent) = parent_of(&p)
            && let Some(n) = self.nodes.get(&parent)
            && n.kind != NodeKind::Directory
        {
            return Err(StageError::ParentNotDirectory { path: p });
        }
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
        self.ensure_parents(&p)?;
        if let Some(parent) = parent_of(&p)
            && let Some(n) = self.nodes.get(&parent)
            && n.kind != NodeKind::Directory
        {
            return Err(StageError::ParentNotDirectory { path: p });
        }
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
        self.ensure_parents(&p)?;
        if let Some(parent) = parent_of(&p)
            && let Some(n) = self.nodes.get(&parent)
            && n.kind != NodeKind::Directory
        {
            return Err(StageError::ParentNotDirectory { path: p });
        }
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
            },
        );
        Ok(())
    }

    /// Removes the directory at `path`.
    ///
    /// It is an error to delete a non-directory node or a directory that
    /// still has children.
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
        let prefix = format!("{p}/");
        for child in self.nodes.keys() {
            if child.starts_with(&prefix) {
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
        let prefix = format!("{p}/");
        let to_remove: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| *k == &p || k.starts_with(&prefix))
            .cloned()
            .collect();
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
        let prefix = format!("{p}/");
        let to_remove: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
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
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns whether the tree is empty.
    pub fn is_empty(&self) -> bool {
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
}

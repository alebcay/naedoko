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
}

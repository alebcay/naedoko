//! Input model for the XFS writer.
//!
//! The crate owns its spec shape: a validated flat list of absolute
//! paths, bytewise sorted at planning, mirroring the Go `FileEntry`
//! input (`internal/disk/fileentry.go`) and the `hardlinks [][]string`
//! aliasing semantics in `internal/disk/xfs.go:35-287`. The planner
//! builds parent/child relationships from the flat list.
//!
//! `fileentry.go` inspection: `FileEntry` carries `Data []byte`,
//! `Mode uint32`, `SymlinkTarget string`, `UID int`, `GID int`,
//! `Xattrs map[string][]byte`, `IsDir bool` — no sparse runs, no
//! separate whiteout type. `FileContent` mirrors that with a single
//! `Bytes` variant; overlayfs whiteouts are not synthesized by the XFS
//! writer (they travel as regular entries when present in the input).

use std::collections::BTreeMap;

/// File content shape, mirroring `FileEntry.Data` in
/// `internal/disk/fileentry.go:6`.
///
/// The Go `FileEntry` carries inline `Data []byte` with no sparse-run
/// representation; the Rust spec mirrors that directly. There are no
/// sparse runs to port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileContent {
    /// Inline file bytes (`FileEntry.Data`).
    Bytes(Vec<u8>),
}

/// A regular file.
#[derive(Clone, Debug)]
pub struct FileSpec {
    /// Absolute path (e.g. `"/etc/passwd"`).
    pub path: String,
    /// Permission bits (low 12 bits used; type bits implied).
    pub mode: u32,
    /// Owner UID (`-1` in Go means “do not change”, clamped to 0 at emission).
    pub uid: i32,
    /// Owner GID.
    pub gid: i32,
    /// Extended attributes, ordered for determinism.
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// File bytes.
    pub content: FileContent,
    /// If `Some(idx)`, this entry shares its inode with the entry at `idx`
    /// (the representative). The representative's field is `None`.
    ///
    /// This mirrors the Go `hardlinks [][]string` semantics where every
    /// member after the first aliases the representative's inode
    /// (`internal/disk/xfs.go:165-194`).
    pub hardlink_to: Option<usize>,
}

/// A directory.
#[derive(Clone, Debug)]
pub struct DirSpec {
    /// Absolute path (e.g. `"/etc"` or `"/"`).
    pub path: String,
    /// Permission bits.
    pub mode: u32,
    /// Owner UID.
    pub uid: i32,
    /// Owner GID.
    pub gid: i32,
    /// Extended attributes.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

/// A symbolic link.
#[derive(Clone, Debug)]
pub struct SymlinkSpec {
    /// Absolute path.
    pub path: String,
    /// Permission bits.
    pub mode: u32,
    /// Owner UID.
    pub uid: i32,
    /// Owner GID.
    pub gid: i32,
    /// Extended attributes.
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Link target (raw bytes, may be relative; stored inline).
    pub target: String,
    /// Hardlink alias, same semantics as [`FileSpec::hardlink_to`].
    ///
    /// Hardlink groups in Go must be all-regular-files or all-symlinks
    /// (`internal/disk/xfs.go:185`); the planner enforces that.
    pub hardlink_to: Option<usize>,
}

/// One entry in the spec.
#[derive(Clone, Debug)]
pub enum EntrySpec {
    /// A regular file.
    File(FileSpec),
    /// A directory.
    Dir(DirSpec),
    /// A symbolic link.
    Symlink(SymlinkSpec),
}

impl EntrySpec {
    /// Returns the absolute path of this entry.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::File(f) => &f.path,
            Self::Dir(d) => &d.path,
            Self::Symlink(s) => &s.path,
        }
    }

    /// Returns the xattrs of this entry.
    #[must_use]
    pub fn xattrs(&self) -> &BTreeMap<String, Vec<u8>> {
        match self {
            Self::File(f) => &f.xattrs,
            Self::Dir(d) => &d.xattrs,
            Self::Symlink(s) => &s.xattrs,
        }
    }

    /// Returns true if this entry is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Dir(_))
    }

    /// Returns true if this entry is a regular file.
    #[must_use]
    pub fn is_file(&self) -> bool {
        matches!(self, Self::File(_))
    }

    /// Returns true if this entry is a symlink.
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        matches!(self, Self::Symlink(_))
    }

    /// Returns the hardlink representative index, if any.
    #[must_use]
    pub fn hardlink_to(&self) -> Option<usize> {
        match self {
            Self::File(f) => f.hardlink_to,
            Self::Symlink(s) => s.hardlink_to,
            Self::Dir(_) => None,
        }
    }
}

/// The XFS image specification.
///
/// `entries` is a validated flat list of absolute paths, bytewise
/// sorted at planning (`internal/disk/xfs.go:111`, `159-161`).
/// The planner builds parent/child relationships and BFS-assigns
/// inodes; the spec itself is a pure value with no I/O.
#[derive(Clone, Debug)]
pub struct XfsSpec {
    /// Image size in bytes (must be `> 0` and satisfy the geometry floor).
    pub size: u64,
    /// Filesystem UUID.
    pub uuid: uuid::Uuid,
    /// Entries (flat list, absolute paths).
    pub entries: Vec<EntrySpec>,
}

impl XfsSpec {
    /// Creates a new spec.
    #[must_use]
    pub fn new(size: u64, uuid: uuid::Uuid, entries: Vec<EntrySpec>) -> Self {
        Self {
            size,
            uuid,
            entries,
        }
    }

    /// Returns the path of each entry, in order.
    #[must_use]
    pub fn paths(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.path()).collect()
    }
}

// Convenience constructors used by tests and the pipeline adapter (phase 5).

impl FileSpec {
    /// Creates a file spec with no xattrs and no hardlink alias.
    #[must_use]
    pub fn new(path: impl Into<String>, mode: u32, uid: i32, gid: i32, content: Vec<u8>) -> Self {
        Self {
            path: path.into(),
            mode,
            uid,
            gid,
            xattrs: BTreeMap::new(),
            content: FileContent::Bytes(content),
            hardlink_to: None,
        }
    }
}

impl DirSpec {
    /// Creates a directory spec with no xattrs.
    #[must_use]
    pub fn new(path: impl Into<String>, mode: u32, uid: i32, gid: i32) -> Self {
        Self {
            path: path.into(),
            mode,
            uid,
            gid,
            xattrs: BTreeMap::new(),
        }
    }
}

impl SymlinkSpec {
    /// Creates a symlink spec with no xattrs and no hardlink alias.
    #[must_use]
    pub fn new(
        path: impl Into<String>,
        mode: u32,
        uid: i32,
        gid: i32,
        target: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            mode,
            uid,
            gid,
            xattrs: BTreeMap::new(),
            target: target.into(),
            hardlink_to: None,
        }
    }
}

/// Validates that `path` is absolute and well-formed.
///
/// Absolute (`"/"` or `"/a/b"`), no `//`, no trailing `/` except root,
/// no `.`/`..` components, no NUL, no empty component. Mirrors the
/// Go `validateXFSName` name-length and NUL checks plus the path-shape
/// rules implied by `planXFSTree`.
pub fn validate_path(path: &str) -> Result<(), crate::XfsError> {
    if path.is_empty() {
        return Err(crate::XfsError::InvalidGeometry {
            detail: "path must be absolute and non-empty".to_string(),
        });
    }
    if !path.starts_with('/') {
        return Err(crate::XfsError::InvalidGeometry {
            detail: format!("path {path:?} must be absolute"),
        });
    }
    if path.contains('\0') {
        return Err(crate::XfsError::InvalidGeometry {
            detail: format!("path {path:?} contains a NUL byte"),
        });
    }
    if path != "/" && path.ends_with('/') {
        return Err(crate::XfsError::InvalidGeometry {
            detail: format!("path {path:?} must not have a trailing slash"),
        });
    }
    if path.contains("//") {
        return Err(crate::XfsError::InvalidGeometry {
            detail: format!("path {path:?} contains empty component (//)"),
        });
    }
    // Split into components for further checks; root has no components.
    if path == "/" {
        return Ok(());
    }
    let rel = &path[1..];
    for comp in rel.split('/') {
        if comp.is_empty() {
            return Err(crate::XfsError::InvalidGeometry {
                detail: format!("path {path:?} contains empty component"),
            });
        }
        if comp == "." || comp == ".." {
            return Err(crate::XfsError::InvalidGeometry {
                detail: format!("path {path:?} contains dot component {comp:?}"),
            });
        }
        if comp.contains('\0') {
            return Err(crate::XfsError::InvalidGeometry {
                detail: format!("name component {comp:?} contains a NUL byte"),
            });
        }
        // Length check is done in validate_xfs_name; keep here for completeness.
        if comp.len() > 255 {
            return Err(crate::XfsError::InvalidGeometry {
                detail: format!(
                    "name component is {} bytes; XFS limits name components to 255 bytes",
                    comp.len()
                ),
            });
        }
    }
    Ok(())
}

/// Validates a single XFS name component length (≤ 255 bytes).
pub fn validate_name_component(component: &str) -> Result<(), crate::XfsError> {
    if component.len() > 255 {
        return Err(crate::XfsError::InvalidGeometry {
            detail: format!(
                "name component is {} bytes; XFS limits name components to 255 bytes",
                component.len()
            ),
        });
    }
    if component.contains('\0') {
        return Err(crate::XfsError::InvalidGeometry {
            detail: format!("name component {component:?} contains a NUL byte"),
        });
    }
    Ok(())
}

/// Validates an XFS relative path (as stored in the plan, without
/// leading `/`): each component ≤ 255 bytes, no NUL.
pub fn validate_xfs_name(rel: &str) -> Result<(), crate::XfsError> {
    if rel.is_empty() {
        return Ok(());
    }
    for comp in rel.split('/') {
        if comp.len() > 255 {
            return Err(crate::XfsError::InvalidGeometry {
                detail: format!(
                    "name component is {} bytes; XFS limits name components to 255 bytes",
                    comp.len()
                ),
            });
        }
        if comp.contains('\0') {
            return Err(crate::XfsError::InvalidGeometry {
                detail: format!("name component {comp:?} contains a NUL byte"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn uuid() -> uuid::Uuid {
        uuid::Uuid::parse_str("12345678-1234-4abc-8def-1234567890ab").unwrap()
    }

    #[test]
    fn spec_paths_are_absolute() {
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))],
        );
        assert_eq!(spec.paths(), vec!["/"]);
    }

    #[test]
    fn file_content_is_bytes_only_no_sparse() {
        let fc = FileContent::Bytes(b"hello".to_vec());
        match fc {
            FileContent::Bytes(b) => assert_eq!(b, b"hello"),
        }
        // fileentry.go has no sparse runs; spec must not invent them.
    }

    #[test]
    fn validate_path_rejects_relative() {
        assert!(validate_path("etc/passwd").is_err());
    }

    #[test]
    fn validate_path_rejects_double_slash() {
        assert!(validate_path("/a//b").is_err());
    }

    #[test]
    fn validate_path_rejects_dot_components() {
        assert!(validate_path("/a/./b").is_err());
        assert!(validate_path("/a/../b").is_err());
    }
}

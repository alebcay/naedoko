//! Input model for the EROFS emitter.
//!
//! The pipeline adapts a `stage.Tree` into an [`ImageSpec`]; this crate
//! owns the spec shape and the collection that flattens it. The model is
//! crate-local: `FileContent::Object` carries a chunked redirect hash,
//! `FileContent::Bytes` carries inline data, mirroring `emitNode`
//! `objectHash` and `content` in `internal/composefs/emit.go:96-120`.

use std::collections::BTreeMap;

/// The image to emit.
///
/// `prefix` is the deployment root inside the source tree, e.g. `"/"` or
/// `"/ostree/deploy/.../0"`. It is validated like `validatePrefix` in
/// `internal/composefs/composefs.go:120`. `root` is the directory at that
/// prefix; its children are the deployment files.
///
/// In this phase only `"/"` is implemented; prefixes other than `"/"` are
/// intentionally unimplemented in this phase and fail as missing-root. Real
/// deployment prefixes arrive in phase 5 with stage-tree lookup.
#[derive(Clone, Debug)]
pub struct ImageSpec {
    /// Deployment prefix (absolute path).
    ///
    /// Prefixes other than `"/"` are intentionally unimplemented in this phase
    /// and fail as missing-root; real deployment prefixes arrive in phase 5
    /// with stage-tree lookup.
    pub prefix: String,
    /// Root directory of the deployment (always at `"/"` in the emitted image).
    pub root: DirSpec,
}

/// A directory entry.
///
/// Directories are the only entries that contain children; every other
/// entry is a leaf.
#[derive(Clone, Debug)]
pub struct DirSpec {
    /// Single path component (no `"/"`, not empty, `<= 255` bytes).
    ///
    /// For `ImageSpec::root` this field is ignored and the root is always
    /// emitted as `"/"`.
    pub name: String,
    /// Permission and special bits (`0o7777` mask).
    pub mode: u16,
    /// Owner UID (must be `<= 65535` for compact inodes).
    pub uid: u32,
    /// Owner GID (must be `<= 65535` for compact inodes).
    pub gid: u32,
    /// Extended attributes (`BTreeMap` for deterministic order).
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Modification time seconds.
    pub mtime_sec: u64,
    /// Modification time nanoseconds.
    pub mtime_nsec: u32,
    /// Direct children of this directory.
    pub children: Vec<EntrySpec>,
}

/// A regular file.
#[derive(Clone, Debug)]
pub struct FileSpec {
    /// Single path component.
    pub name: String,
    /// Permission and special bits.
    pub mode: u16,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Extended attributes.
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Modification time seconds.
    pub mtime_sec: u64,
    /// Modification time nanoseconds.
    pub mtime_nsec: u32,
    /// File content (chunked redirect or inline bytes).
    pub content: FileContent,
    /// Hardlink leaf key shared with the group's other members
    /// (`None` for single-link files). Paths sharing a key serialize as
    /// one composefs leaf: one inode, one nid, the real link count
    /// (composefs `writer.rs:1470-1504`). Used by the composefs-native
    /// writer only; the ostree emitter ignores it.
    pub hardlink_key: Option<String>,
}

/// File content: chunked redirect vs inline data.
///
/// Mirrors `emitNode.objectHash` (`Object`) and `emitNode.content` (`Bytes`)
/// in `emit.go:104-105`. `FsVerityObject` is the composefs-native variant:
/// the EROFS carries the fs-verity digest in an `OverlayMetacopy` payload
/// (68 bytes) plus the object-pathname redirect; see
/// `crates/composefs/src/erofs/composefs.rs:15-42` and `erofs/writer.rs:1168`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileContent {
    /// Chunked file referenced by object hash (64 lowercase hex chars) and size.
    ///
    /// OSTree/composefs-ostree mode: metacopy is empty, redirect is
    /// `/{2-hex}/{62-hex}.file` (SHA-256).
    Object {
        /// Object hash (64 lowercase hex chars).
        hash: String,
        /// File size in bytes.
        size: u64,
    },
    /// Chunked file referenced by fs-verity object digest (128 lowercase hex
    /// chars, SHA-512) and size.
    ///
    /// Composefs-native mode: metacopy carries the 68-byte
    /// `OverlayMetacopy` payload (`crates/composefs/src/erofs/composefs.rs`),
    /// redirect is `/{2-hex}/{126-hex}` (bare, no `.file`; the object store is
    /// `objects/<2>/<126>` and the kernel lowerdir is that bare path per
    /// `erofs/writer.rs:1174`).
    FsVerityObject {
        /// Fs-verity object hash (128 lowercase hex chars, SHA-512).
        hash: String,
        /// File size in bytes.
        size: u64,
    },
    /// Inline file bytes.
    Bytes(Vec<u8>),
}

/// A symbolic link.
#[derive(Clone, Debug)]
pub struct SymlinkSpec {
    /// Single path component.
    pub name: String,
    /// Permission bits (symlinks are always `0o777` in stage trees).
    pub mode: u16,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Extended attributes.
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Modification time seconds.
    pub mtime_sec: u64,
    /// Modification time nanoseconds.
    pub mtime_nsec: u32,
    /// Link target (raw bytes, may be relative).
    pub target: String,
    /// Hardlink leaf key shared with the group's other members
    /// (`None` for single-link symlinks).
    pub hardlink_key: Option<String>,
}

/// An overlayfs whiteout (char device `rdev 0/0`, mode `020644`).
///
/// Whiteouts are synthesized by collection; this variant exists for
/// completeness and for tests that craft colliding names.
#[derive(Clone, Debug)]
pub struct WhiteoutSpec {
    /// Single path component (two lowercase hex chars, e.g. `"00"`).
    pub name: String,
}

/// One entry in a directory.
#[derive(Clone, Debug)]
pub enum EntrySpec {
    /// A regular file.
    File(FileSpec),
    /// A subdirectory.
    Dir(DirSpec),
    /// A symbolic link.
    Symlink(SymlinkSpec),
    /// A whiteout device.
    Whiteout(WhiteoutSpec),
}

impl DirSpec {
    /// Creates a directory with the given name and mode.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        mode: u16,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        children: Vec<EntrySpec>,
    ) -> Self {
        Self {
            name: name.into(),
            mode,
            uid,
            gid,
            xattrs,
            mtime_sec: 0,
            mtime_nsec: 0,
            children,
        }
    }
}

impl FileSpec {
    /// Creates a file spec.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        mode: u16,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        content: FileContent,
    ) -> Self {
        Self {
            name: name.into(),
            mode,
            uid,
            gid,
            xattrs,
            mtime_sec: 0,
            mtime_nsec: 0,
            content,
            hardlink_key: None,
        }
    }
}

impl SymlinkSpec {
    /// Creates a symlink spec.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        mode: u16,
        uid: u32,
        gid: u32,
        xattrs: BTreeMap<String, Vec<u8>>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            mode,
            uid,
            gid,
            xattrs,
            mtime_sec: 0,
            mtime_nsec: 0,
            target: target.into(),
            hardlink_key: None,
        }
    }
}

impl WhiteoutSpec {
    /// Creates a whiteout spec.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

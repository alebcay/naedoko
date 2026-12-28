//! Object store types.
//!
//! The Go `internal/ostree` package keeps five parallel maps keyed by
//! hash. This crate stores objects in one `BTreeMap` keyed by an
//! [`ObjectId`] which carries both the hash and the [`ObjectKind`]. The
//! single-map design gives deterministic iteration order and a small
//! API surface for the pipeline to inject merge commits.

use std::collections::BTreeMap;
use std::sync::Arc;

/// Kind of an OSTree object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectKind {
    /// Regular file content.
    File,
    /// Extended attributes attached to a file.
    FileXattrsLink,
    /// Directory listing.
    DirTree,
    /// Directory metadata.
    DirMeta,
    /// Commit object.
    Commit,
}

impl ObjectKind {
    /// Returns the filename extension for this kind, including the dot.
    #[must_use]
    pub fn extension(&self) -> &'static str {
        match self {
            Self::File => ".file",
            Self::FileXattrsLink => ".file-xattrs-link",
            Self::DirTree => ".dirtree",
            Self::DirMeta => ".dirmeta",
            Self::Commit => ".commit",
        }
    }

    /// Parses an extension string into an [`ObjectKind`].
    #[must_use]
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            ".file" => Some(Self::File),
            ".file-xattrs-link" => Some(Self::FileXattrsLink),
            ".dirtree" => Some(Self::DirTree),
            ".dirmeta" => Some(Self::DirMeta),
            ".commit" => Some(Self::Commit),
            _ => None,
        }
    }
}

/// Identity of an object: its kind and its 64-character hash.
///
/// The hash is stored verbatim as spelled in the tar layer: the Go
/// loader never lowercases, and the dirtree parser emits lowercase
/// references, so an uppercase-spelled object simply never matches.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId {
    /// Object kind.
    pub kind: ObjectKind,
    /// 64 hex characters (upper or lower case), stored verbatim.
    pub hash: String,
}

impl ObjectId {
    /// Creates a new object identifier.
    #[must_use]
    pub fn new(kind: ObjectKind, hash: impl Into<String>) -> Self {
        Self {
            kind,
            hash: hash.into(),
        }
    }
}

/// One OSTree object stored in the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Raw object bytes (may be compressed for metadata objects; file
    /// payloads are stored verbatim).
    pub data: Arc<[u8]>,
    /// Permission and special bits, masked to `0o7777`.
    pub mode: u32,
    /// Owning user id.
    pub uid: u32,
    /// Owning group id.
    pub gid: u32,
    /// Symlink target from the tar header's link name.
    ///
    /// Go always records `hdr.Linkname` for every tar entry, regardless
    /// of type; this field narrows Go's `string` to `Option<String>` with
    /// `None` for empty/absent. The link name is metadata on the entry,
    /// not the classification: whether an entry is a symlink is recorded
    /// separately in [`Object::is_symlink`].
    pub symlink: Option<String>,
    /// Whether the tar entry that stored this object was a symlink
    /// (Go: `hdr.Typeflag == tar.TypeSymlink`).
    ///
    /// The walk classifies entries through this flag, never through the
    /// link name: a regular entry may carry a stray link name, and a
    /// symlink entry may carry none. Synthesized stores set it from the
    /// object body (symlink objects are symlinks, everything else is
    /// regular).
    pub is_symlink: bool,
}

/// Repository compression mode from the `config` file's `mode=` line.
///
/// The on-disk format writes `mode=bare` or `mode=bare-split-xattrs`;
/// any other spelling is kept verbatim. `is_bare` mirrors Go's
/// `strings.HasPrefix(mode, "bare")`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RepoMode {
    raw: String,
}

impl RepoMode {
    /// Creates a new mode value.
    #[must_use]
    pub fn new(mode: impl Into<String>) -> Self {
        Self { raw: mode.into() }
    }

    /// Returns the raw mode string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `true` if the mode starts with `"bare"`.
    ///
    /// This mirrors Go's `strings.HasPrefix(mode, "bare")` and covers
    /// both `bare` and `bare-split-xattrs`.
    #[must_use]
    pub fn is_bare(&self) -> bool {
        self.raw.starts_with("bare")
    }

    /// Returns `true` if the mode is empty (unknown).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
}

/// In-memory object store loaded from container layers.
///
/// Objects are keyed by [`ObjectId`] in a `BTreeMap` for deterministic
/// iteration. The store also carries the repository's [`RepoMode`]
/// derived from `config` files seen in the layers.
#[derive(Debug, Clone, Default)]
pub struct ObjectStore {
    objects: BTreeMap<ObjectId, Object>,
    repo_mode: RepoMode,
}

impl ObjectStore {
    /// Creates an empty store with no mode.
    #[must_use]
    pub fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            repo_mode: RepoMode::default(),
        }
    }

    /// Returns the repository mode.
    #[must_use]
    pub fn repo_mode(&self) -> &RepoMode {
        &self.repo_mode
    }

    /// Sets the repository mode.
    pub fn set_repo_mode(&mut self, mode: RepoMode) {
        self.repo_mode = mode;
    }

    /// Returns a reference to the object with the given id, if present.
    #[must_use]
    pub fn get(&self, id: &ObjectId) -> Option<&Object> {
        self.objects.get(id)
    }

    /// Inserts an object, returning the previous value if any.
    ///
    /// Later layers overwrite earlier entries with the same identity.
    pub fn insert(&mut self, id: ObjectId, object: Object) -> Option<Object> {
        self.objects.insert(id, object)
    }

    /// Returns the number of objects in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns `true` if the store holds no objects.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Returns an iterator over all objects.
    pub fn iter(&self) -> impl Iterator<Item = (&ObjectId, &Object)> {
        self.objects.iter()
    }

    /// Returns the underlying map.
    #[must_use]
    pub fn objects(&self) -> &BTreeMap<ObjectId, Object> {
        &self.objects
    }

    /// Returns a mutable reference to the underlying map.
    pub fn objects_mut(&mut self) -> &mut BTreeMap<ObjectId, Object> {
        &mut self.objects
    }

    /// Counts objects of a given kind.
    #[must_use]
    pub fn count_kind(&self, kind: &ObjectKind) -> usize {
        self.objects
            .iter()
            .filter(|(id, _)| &id.kind == kind)
            .count()
    }

    /// Returns `true` if the store contains the given id.
    #[must_use]
    pub fn contains(&self, id: &ObjectId) -> bool {
        self.objects.contains_key(id)
    }
}

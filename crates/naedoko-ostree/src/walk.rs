//! Tree walk over an OSTree commit.
//!
//! The walk parses the commit first; a missing root tree or root dirmeta
//! errors with a dedicated variant. Directory paths are absolute with no
//! trailing slash, root is `/`.
//!
//! Cycle detection covers the current root-to-leaf dirtree path only: a
//! dirtree seen twice through different branches keeps walking (diamond
//! DAG). The cycle error names the dirtree hash and the path.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::parse::{
    DirMeta, TreeEntry, TreeEntryChild, parse_commit, parse_dir_meta, parse_dir_tree,
};
use crate::store::{ObjectId, ObjectKind, ObjectStore};
use crate::{OstreeError, decompress_object};

/// Raw object payload of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContents {
    /// File data (empty for symlinks when returned via the walk, but stored
    /// verbatim in the object store).
    pub data: Arc<[u8]>,
    /// Permission and special bits, masked to `0o7777`.
    pub mode: u32,
    /// Owning user id.
    pub uid: u32,
    /// Owning group id.
    pub gid: u32,
    /// Symlink target, if the file is a symlink.
    pub symlink: Option<String>,
    /// Whether the file is a symlink (the tar entry's typeflag).
    ///
    /// Classification comes from this flag, never from the link name:
    /// a regular entry may carry a stray link name, and a symlink entry
    /// may carry none.
    pub is_symlink: bool,
}

/// Raw-byte object access for the walker.
///
/// Metadata objects come back under the store's compression policy; file
/// objects come back raw.
pub trait ObjectSource {
    /// Loads a metadata object (commit, dirtree, dirmeta, xattrs-link).
    ///
    /// Raw objects come back borrowed from the store; compressed
    /// objects are decompressed into owned bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the object is missing or cannot be decompressed.
    fn metadata(&self, id: &ObjectId) -> Result<Cow<'_, [u8]>, OstreeError>;

    /// Resolves a file object by its hash.
    ///
    /// # Errors
    ///
    /// Returns an error if the file object is missing.
    fn file(&self, hash: &str) -> Result<FileContents, OstreeError>;
}

/// Callbacks for the walk. Both default to no-ops, mirroring Go's optional
/// function fields.
pub trait Visitor {
    /// Called once per directory, before its children are walked.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be handled.
    fn on_dir(&mut self, _path: &str, _meta: &DirMeta) -> Result<(), OstreeError> {
        Ok(())
    }

    /// Called once per file or symlink entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry cannot be handled.
    fn on_entry(&mut self, _entry: &WalkEntry) -> Result<(), OstreeError> {
        Ok(())
    }
}

/// One entry walked from a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkEntry {
    /// Full path within the root (`/usr/bin/bash`) — leading slash, no
    /// trailing.
    ///
    /// The path carries dirtree entry names verbatim (Go parity): a
    /// hostile dirtree can name a child `..`, `.`, an empty string, a
    /// name with an embedded `/`, or an absolute-looking name, and the
    /// walk performs no validation. Consumers must validate; the 5d
    /// checkout routes every path through `stage::normalize` before
    /// touching the filesystem.
    pub path: String,
    /// For files: file content. For symlinks: `None`.
    pub data: Option<Arc<[u8]>>,
    /// Permission and special bits.
    pub mode: u32,
    /// Owning user id.
    pub uid: u32,
    /// Owning group id.
    pub gid: u32,
    /// Symlink target, if this entry is a symlink.
    ///
    /// Verbatim from the file object's tar link name; the walk
    /// performs no validation, matching Go.
    pub link_target: Option<String>,
    /// Object hash referenced by the parent dirtree.
    pub object_hash: String,
}

/// Store adapter applying the compression policy: raw when the repo mode is
/// bare, decompressed otherwise.
///
/// File objects are always returned raw through the `file` resolver; this
/// policy only affects metadata objects loaded via `metadata`.
pub struct StoreSource<'a> {
    store: &'a ObjectStore,
}

impl<'a> StoreSource<'a> {
    /// Creates a new store source.
    #[must_use]
    pub fn new(store: &'a ObjectStore) -> Self {
        Self { store }
    }
}

impl ObjectSource for StoreSource<'_> {
    fn metadata(&self, id: &ObjectId) -> Result<Cow<'_, [u8]>, OstreeError> {
        let obj = self
            .store
            .get(id)
            .ok_or_else(|| OstreeError::MissingObject {
                kind: id.kind.extension().to_string(),
                hash: id.hash.clone(),
            })?;
        // File objects are never loaded through metadata in the walk; the
        // closure's ObjectLoader checks suffix == ".file" explicitly. In the
        // trait split file objects go through `file()`, so this branch is
        // unreachable for normal walks but kept for Go parity if a caller
        // mixes kinds.
        if id.kind == ObjectKind::File || self.store.repo_mode().is_bare() {
            return Ok(Cow::Borrowed(&obj.data));
        }
        decompress_object(&obj.data)
    }

    fn file(&self, hash: &str) -> Result<FileContents, OstreeError> {
        let id = ObjectId::new(ObjectKind::File, hash.to_string());
        let obj = self
            .store
            .get(&id)
            .ok_or_else(|| OstreeError::MissingObject {
                kind: ObjectKind::File.extension().to_string(),
                hash: hash.to_string(),
            })?;
        Ok(FileContents {
            data: Arc::clone(&obj.data),
            mode: obj.mode,
            uid: obj.uid,
            gid: obj.gid,
            symlink: obj.symlink.clone(),
            is_symlink: obj.is_symlink,
        })
    }
}

/// Caps the number of dirtree visits one walk may make.
///
/// Real images walk about 130,000 entries. A diamond-shaped DAG stays
/// cycle-free on every root-to-leaf path while doubling the number of
/// paths per level, so only a global visit budget bounds the work. Go
/// has no cap, a divergence recorded in the roadmap corrections.
/// 10,000,000 visits leaves two orders of magnitude of headroom over
/// legitimate repositories and bounds a hostile diamond (2^33 paths
/// from 33 dirtrees) to a named error.
pub const MAX_WALK_VISITS: usize = 10_000_000;

/// Walks a commit, delivering directory and file entries to the visitor.
///
/// # Errors
///
/// Returns an error if the commit cannot be loaded, parsed, or walked.
pub fn walk_commit(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    commit: &str,
) -> Result<(), OstreeError> {
    walk_with_budget(source, visitor, commit, MAX_WALK_VISITS)
}

/// Walks a commit under an explicit visit budget; the test seam for
/// the hostile-DAG pins.
#[cfg(test)]
pub(crate) fn walk_commit_with_visit_budget(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    commit: &str,
    budget: usize,
) -> Result<(), OstreeError> {
    walk_with_budget(source, visitor, commit, budget)
}

fn walk_with_budget(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    commit: &str,
    budget: usize,
) -> Result<(), OstreeError> {
    let commit_id = ObjectId::new(ObjectKind::Commit, commit.to_string());
    let commit_bytes = source
        .metadata(&commit_id)
        .map_err(|e| OstreeError::LoadCommit {
            hash: commit.to_string(),
            source: Box::new(e),
        })?;
    let info = parse_commit(&commit_bytes).map_err(|e| OstreeError::ParseCommit {
        hash: commit.to_string(),
        source: Box::new(e),
    })?;
    let tree_hash = info.tree_hash.ok_or(OstreeError::MissingRootTree)?;
    let dir_meta_hash = info.dir_meta_hash.ok_or(OstreeError::MissingRootDirMeta)?;

    walk_dir_tree(
        source,
        visitor,
        &tree_hash,
        &dir_meta_hash,
        "/",
        VisitBudget {
            limit: budget,
            remaining: budget,
        },
    )
}

/// Visit budget for one walk: the configured limit and what remains.
struct VisitBudget {
    limit: usize,
    remaining: usize,
}

/// One open directory on the walk stack.
struct OpenDir {
    /// Dirtree hash; removed from the ancestors when the frame closes.
    tree_hash: String,
    /// Absolute path of the directory.
    dir_path: String,
    /// Parsed entries, in dirtree order.
    entries: Vec<TreeEntry>,
    /// Index of the next entry to visit.
    next: usize,
}

/// A directory to load and visit.
struct EnterFrame {
    /// Dirtree hash.
    tree_hash: String,
    /// Dirmeta hash.
    meta_hash: String,
    /// Absolute path of the directory.
    path: String,
}

/// One step of the iterative walk.
enum Step {
    /// Load and visit a directory, then open its entries.
    Enter(EnterFrame),
    /// Visit the next entry of an open directory.
    Next(OpenDir),
}

/// Depth-first walk over the dirtree DAG, driven by an explicit stack.
///
/// A hostile chain grows the stack on the heap where the recursive
/// form exhausted the fixed thread stack, so the Rust walk completes
/// the same deep input as Go's growable goroutine stacks. `on_dir`
/// fires before a directory's children; entries keep dirtree order
/// (files first, then subdirectories); cycle detection covers the
/// current root-to-leaf path only, so diamond DAGs keep walking; each
/// ancestor level wraps a child's failure as [`OstreeError::WalkDir`]
/// exactly like the recursive form did.
fn walk_dir_tree(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    tree_hash: &str,
    dir_meta_hash: &str,
    dir_path: &str,
    mut budget: VisitBudget,
) -> Result<(), OstreeError> {
    let mut stack = vec![Step::Enter(EnterFrame {
        tree_hash: tree_hash.to_string(),
        meta_hash: dir_meta_hash.to_string(),
        path: dir_path.to_string(),
    })];
    let mut ancestors: BTreeSet<String> = BTreeSet::new();

    while let Some(step) = stack.pop() {
        let (path, result) = match step {
            Step::Enter(frame) => {
                let p = frame.path.clone();
                (
                    p,
                    enter_dir(
                        source,
                        visitor,
                        &mut ancestors,
                        &mut budget,
                        &mut stack,
                        frame,
                    ),
                )
            }
            Step::Next(open) => {
                let p = open.dir_path.clone();
                (
                    p,
                    visit_next(source, visitor, &mut ancestors, &mut stack, open),
                )
            }
        };
        if let Err(mut err) = result {
            // Unwind through the open ancestors: each parent wraps the
            // failure of the directory it entered, keeping the
            // recursive form's error contexts.
            let mut child_path = path;
            while let Some(Step::Next(parent)) = stack.pop() {
                err = OstreeError::WalkDir {
                    path: child_path,
                    source: Box::new(err),
                };
                child_path = parent.dir_path;
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Charges the budget, checks the current path for cycles, loads and
/// parses the directory, fires `on_dir`, and opens the entry loop.
fn enter_dir(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    ancestors: &mut BTreeSet<String>,
    budget: &mut VisitBudget,
    stack: &mut Vec<Step>,
    frame: EnterFrame,
) -> Result<(), OstreeError> {
    let EnterFrame {
        tree_hash,
        meta_hash,
        path,
    } = frame;
    if budget.remaining == 0 {
        return Err(OstreeError::WalkBudgetExceeded {
            limit: budget.limit,
        });
    }
    budget.remaining -= 1;
    if ancestors.contains(&tree_hash) {
        return Err(OstreeError::Cycle {
            hash: tree_hash,
            path,
        });
    }
    ancestors.insert(tree_hash.clone());

    let dir_meta_id = ObjectId::new(ObjectKind::DirMeta, meta_hash.clone());
    let meta_bytes = source
        .metadata(&dir_meta_id)
        .map_err(|e| OstreeError::LoadDirMeta {
            hash: meta_hash.clone(),
            source: Box::new(e),
        })?;
    let dir_meta = parse_dir_meta(&meta_bytes).map_err(|e| OstreeError::LoadDirMeta {
        hash: meta_hash,
        source: Box::new(e),
    })?;

    let tree_id = ObjectId::new(ObjectKind::DirTree, tree_hash.clone());
    let frame_tree_hash = tree_hash.clone();

    let tree_bytes = source
        .metadata(&tree_id)
        .map_err(|e| OstreeError::LoadDirTree {
            hash: tree_hash.clone(),
            source: Box::new(e),
        })?;
    let entries = parse_dir_tree(&tree_bytes).map_err(|e| OstreeError::ParseDirTree {
        hash: tree_hash,
        source: Box::new(e),
    })?;

    visitor
        .on_dir(&path, &dir_meta)
        .map_err(|e| OstreeError::VisitDir {
            path: path.clone(),
            source: Box::new(e),
        })?;

    stack.push(Step::Next(OpenDir {
        tree_hash: frame_tree_hash,
        dir_path: path,
        entries,
        next: 0,
    }));
    Ok(())
}

/// Visits the next entry of an open directory: file entries resolve
/// and fire `on_entry` inline; directory entries stack the child and
/// push the parent back; an exhausted frame leaves the current path.
fn visit_next(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    ancestors: &mut BTreeSet<String>,
    stack: &mut Vec<Step>,
    mut open: OpenDir,
) -> Result<(), OstreeError> {
    let Some(entry) = open.entries.get(open.next) else {
        ancestors.remove(&open.tree_hash);
        return Ok(());
    };
    open.next += 1;
    let full_path = join_path(&open.dir_path, &entry.name);
    // Copy the child before the frame moves back onto the stack.
    let child = entry.child.clone();
    match child {
        TreeEntryChild::Dir {
            tree_hash,
            meta_hash,
        } => {
            stack.push(Step::Next(open));
            stack.push(Step::Enter(EnterFrame {
                tree_hash,
                meta_hash,
                path: full_path,
            }));
            Ok(())
        }
        TreeEntryChild::File { hash } => {
            let fc = source.file(&hash).map_err(|e| OstreeError::File {
                path: full_path.clone(),
                hash: hash.clone(),
                source: Box::new(e),
            })?;
            let is_symlink = fc.is_symlink;
            // Symlink entries carry no data, only the target.
            let (data, link_target) = if is_symlink {
                (None, fc.symlink.clone())
            } else {
                (Some(Arc::clone(&fc.data)), None)
            };
            let we = WalkEntry {
                path: full_path.clone(),
                data,
                mode: fc.mode,
                uid: fc.uid,
                gid: fc.gid,
                link_target,
                object_hash: hash.clone(),
            };
            let res = visitor.on_entry(&we).map_err(|e| OstreeError::VisitEntry {
                path: full_path,
                source: Box::new(e),
            });
            stack.push(Step::Next(open));
            res
        }
    }
}

fn join_path(dir_path: &str, name: &str) -> String {
    if dir_path == "/" || dir_path.is_empty() {
        return format!("/{name}");
    }
    let trimmed = dir_path.trim_end_matches('/');
    format!("{trimmed}/{name}")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::load::{LayerSource, load_object_store};
    use crate::parse::DirMeta;
    use crate::store::{Object, ObjectId, ObjectKind, ObjectStore, RepoMode};
    use naedoko_gvariant::{Type, Value, encode};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn golden_bytes(name: &str) -> Vec<u8> {
        let path = format!("{}/testdata/golden/{name}.gv", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    fn commit_hash() -> String {
        "dbcf9b0e0fa402f746de6d2db05a34d7c4064d42bb733fd10fa29fa60fd95429".to_string()
    }

    fn dir_tree_root_hash() -> String {
        "ba45b2d81bb4f185db4c937c2bc5fad8a9372b06db845f9ceb04d88b28c7b1d3".to_string()
    }

    fn dir_tree_etc_hash() -> String {
        "dc2bdaf3ea4cad2e41ed0f768ae58bb3f0b3094eaaaef9c5b8670732633eb2f8".to_string()
    }

    fn dir_tree_empty_hash() -> String {
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d".to_string()
    }

    fn dir_meta_root_hash() -> String {
        "446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488".to_string()
    }

    fn dir_meta_etc_hash() -> String {
        "7782de1155d1ff7bb505f54018dea4a6c0ca026a2504d7a83a61244ada406202".to_string()
    }

    fn file_hash_a_txt() -> String {
        "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495".to_string()
    }

    fn file_hash_passwd() -> String {
        "e787b373a74594b33b77892a903647d7a6cf519d427a0b0790e11be4482696e0".to_string()
    }

    fn file_hash_empty() -> String {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()
    }

    fn build_synthetic_store() -> ObjectStore {
        let mut store = ObjectStore::new();
        // Use bare mode so objects are stored raw (no decompression needed in tests)
        store.set_repo_mode(RepoMode::new("bare"));

        let mut insert = |hash: String, kind: ObjectKind, data: Vec<u8>| {
            store.insert(
                ObjectId::new(kind, hash),
                Object {
                    data: Arc::from(data.into_boxed_slice()),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    symlink: None,
                    is_symlink: false,
                },
            );
        };

        insert(commit_hash(), ObjectKind::Commit, golden_bytes("Commit"));
        insert(
            dir_tree_root_hash(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeRoot"),
        );
        insert(
            dir_tree_etc_hash(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeEtc"),
        );
        insert(
            dir_tree_empty_hash(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeEmpty"),
        );
        insert(
            dir_meta_root_hash(),
            ObjectKind::DirMeta,
            golden_bytes("DirMetaRoot"),
        );
        insert(
            dir_meta_etc_hash(),
            ObjectKind::DirMeta,
            golden_bytes("DirMetaEtc"),
        );
        // The empty dirmeta is byte-identical to root dirmeta, already inserted.

        // File objects: a.txt, passwd, empty (symlink)
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_a_txt()),
            Object {
                data: Arc::from(b"hello from a.txt\n".as_slice().to_vec().into_boxed_slice()),
                mode: 0o644,
                uid: 1000,
                gid: 1000,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_passwd()),
            Object {
                data: Arc::from(
                    b"root:x:0:0:root:/root:/bin/bash\n"
                        .as_slice()
                        .to_vec()
                        .into_boxed_slice(),
                ),
                mode: 0o640,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_empty()),
            Object {
                data: Arc::from(Vec::<u8>::new().into_boxed_slice()),
                mode: 0o777,
                uid: 0,
                gid: 0,
                symlink: Some("/a.txt".to_string()),
                is_symlink: true,
            },
        );

        store
    }

    struct CollectingVisitor {
        dirs: Vec<String>,
        metas: BTreeMap<String, DirMeta>,
        entries: Vec<WalkEntry>,
    }

    impl Visitor for CollectingVisitor {
        fn on_dir(&mut self, path: &str, meta: &DirMeta) -> Result<(), OstreeError> {
            self.dirs.push(path.to_string());
            self.metas.insert(path.to_string(), meta.clone());
            Ok(())
        }
        fn on_entry(&mut self, entry: &WalkEntry) -> Result<(), OstreeError> {
            self.entries.push(entry.clone());
            Ok(())
        }
    }

    #[test]
    fn walk_commit_golden() {
        let store = build_synthetic_store();
        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        walk_commit(&source, &mut visitor, &commit_hash()).unwrap();

        assert_eq!(visitor.dirs, vec!["/", "/etc", "/empty"]);

        let etc_meta = visitor.metas.get("/etc").expect("no dirmeta for /etc");
        assert_eq!(etc_meta.mode, 0o40750);
        let xattr = etc_meta
            .xattrs
            .get("security.selinux")
            .expect("want security.selinux");
        assert_eq!(xattr, b"system_u:object_r:etc_t:s0\0");

        assert!(visitor.metas.contains_key("/empty"));

        let mut by_path: BTreeMap<String, &WalkEntry> = BTreeMap::new();
        for e in &visitor.entries {
            by_path.insert(e.path.clone(), e);
        }

        let a_txt = by_path.get("/a.txt").expect("no entry for /a.txt");
        assert_eq!(a_txt.data.as_ref().unwrap().as_ref(), b"hello from a.txt\n");
        assert_eq!(a_txt.mode, 0o644);
        assert!(a_txt.link_target.is_none());
        assert_eq!(a_txt.object_hash, file_hash_a_txt());

        let link = by_path.get("/link.txt").expect("no entry for /link.txt");
        assert!(link.data.is_none());
        assert_eq!(link.link_target.as_deref(), Some("/a.txt"));
        assert_eq!(link.object_hash, file_hash_empty());

        let passwd = by_path
            .get("/etc/passwd")
            .expect("no entry for /etc/passwd");
        assert_eq!(
            passwd.data.as_ref().unwrap().as_ref(),
            b"root:x:0:0:root:/root:/bin/bash\n"
        );
        assert_eq!(passwd.mode, 0o640);
    }

    #[test]
    fn walk_commit_missing_commit() {
        let store = build_synthetic_store();
        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(
            &source,
            &mut visitor,
            "deadbeef_deadbeef_deadbeef_deadbeef_deadbeef_deadbeef_deadbeef_0000",
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("load commit"),
            "error = {msg:?}, want load commit failure"
        );
    }

    #[test]
    fn walk_commit_missing_dirmeta() {
        let mut store = build_synthetic_store();
        store
            .objects_mut()
            .remove(&ObjectId::new(ObjectKind::DirMeta, dir_meta_etc_hash()));
        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(&source, &mut visitor, &commit_hash()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("dirmeta"),
            "error = {msg:?}, want dirmeta failure"
        );
    }

    #[test]
    fn walk_commit_corrupt_dirtree() {
        let mut store = build_synthetic_store();
        // Corrupt the etc dirtree
        store.insert(
            ObjectId::new(ObjectKind::DirTree, dir_tree_etc_hash()),
            Object {
                data: Arc::from(vec![0xde, 0xad, 0xbe, 0xef].into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(&source, &mut visitor, &commit_hash()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("dirtree"),
            "error = {msg:?}, want dirtree failure"
        );
    }

    #[test]
    fn walk_commit_missing_file() {
        let mut store = build_synthetic_store();
        store
            .objects_mut()
            .remove(&ObjectId::new(ObjectKind::File, file_hash_a_txt()));
        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(&source, &mut visitor, &commit_hash()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("file"), "error = {msg:?}, want file failure");
    }

    // Helper to build cycle/diamond tests via gvariant encode

    fn cycle_test_hash(prefix: &str) -> String {
        format!("{}{}", prefix, "0".repeat(64 - prefix.len()))
    }

    fn encode_dir_meta(uid: u32, gid: u32, mode: u32) -> Vec<u8> {
        let ty = Type::parse("(uuua{say})").unwrap();
        let xattrs = Value::Array {
            element: Type::parse("{say}").unwrap(),
            items: Vec::new(),
        };
        let value = Value::Tuple(vec![
            Value::Uint32(uid.to_be_bytes()),
            Value::Uint32(gid.to_be_bytes()),
            Value::Uint32(mode.to_be_bytes()),
            xattrs,
        ]);
        encode(&ty, &value).unwrap()
    }

    fn encode_dir_tree(files: Vec<(&str, &str)>, dirs: Vec<(&str, &str, &str)>) -> Vec<u8> {
        let ty = Type::parse("(a(say)a(sayay))").unwrap();
        let file_hashes: Vec<Vec<u8>> =
            files.iter().map(|(_, h)| hex::decode(h).unwrap()).collect();
        let dir_tree_hashes: Vec<Vec<u8>> = dirs
            .iter()
            .map(|(_, t, _)| hex::decode(t).unwrap())
            .collect();
        let dir_meta_hashes: Vec<Vec<u8>> = dirs
            .iter()
            .map(|(_, _, m)| hex::decode(m).unwrap())
            .collect();
        let mut file_items = Vec::new();
        for (i, (name, _)) in files.iter().enumerate() {
            file_items.push(Value::Tuple(vec![
                Value::Str(name),
                Value::Bytes(&file_hashes[i]),
            ]));
        }
        let mut dir_items = Vec::new();
        for (i, (name, _, _)) in dirs.iter().enumerate() {
            dir_items.push(Value::Tuple(vec![
                Value::Str(name),
                Value::Bytes(&dir_tree_hashes[i]),
                Value::Bytes(&dir_meta_hashes[i]),
            ]));
        }
        let files_val = Value::Array {
            element: Type::parse("(say)").unwrap(),
            items: file_items,
        };
        let dirs_val = Value::Array {
            element: Type::parse("(sayay)").unwrap(),
            items: dir_items,
        };
        let value = Value::Tuple(vec![files_val, dirs_val]);
        encode(&ty, &value).unwrap()
    }

    fn encode_commit(tree_hash_hex: &str, meta_hash_hex: &str, ts: u64) -> Vec<u8> {
        let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();
        let meta_entries = Value::Array {
            element: Type::parse("{sv}").unwrap(),
            items: vec![Value::DictEntry(
                Box::new(Value::Str("version")),
                Box::new(Value::Variant(Box::new(Value::Str("1.0")))),
            )],
        };
        let parent = Value::Bytes(&[]);
        let related = Value::Array {
            element: Type::parse("(say)").unwrap(),
            items: Vec::new(),
        };
        let subject = Value::Str("");
        let body = Value::Str("");
        let timestamp = Value::Uint64(ts.to_be_bytes());
        let tree_bytes = hex::decode(tree_hash_hex).unwrap();
        let meta_bytes = hex::decode(meta_hash_hex).unwrap();
        let tree = Value::Bytes(&tree_bytes);
        let dirmeta = Value::Bytes(&meta_bytes);
        let value = Value::Tuple(vec![
            meta_entries,
            parent,
            related,
            subject,
            body,
            timestamp,
            tree,
            dirmeta,
        ]);
        encode(&ty, &value).unwrap()
    }

    #[test]
    fn walk_commit_dirtree_cycle_is_rejected() {
        let tree_hash = cycle_test_hash("c0ffee");
        let meta_hash = cycle_test_hash("dada");
        let commit_hash = cycle_test_hash("ce");

        let dirtree = encode_dir_tree(vec![], vec![("loop", &tree_hash, &meta_hash)]);
        let dirmeta = encode_dir_meta(0, 0, 0o40755);
        let commit = encode_commit(&tree_hash, &meta_hash, 0);

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        store.insert(
            ObjectId::new(ObjectKind::DirTree, tree_hash.clone()),
            Object {
                data: Arc::from(dirtree.into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::DirMeta, meta_hash.clone()),
            Object {
                data: Arc::from(dirmeta.into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::Commit, commit_hash.clone()),
            Object {
                data: Arc::from(commit.into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );

        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(&source, &mut visitor, &commit_hash).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("cycle"), "error = {msg:?}, want cycle");
        assert!(
            msg.contains(&tree_hash),
            "error = {msg:?}, want it to name dirtree {tree_hash}"
        );
    }

    #[test]
    fn walk_commit_diamond_dag_still_walks() {
        let root_tree = cycle_test_hash("11");
        let root_meta = cycle_test_hash("22");
        let shared_tree = cycle_test_hash("33");
        let shared_meta = cycle_test_hash("44");
        let file_hash = cycle_test_hash("55");
        let commit_hash = cycle_test_hash("66");

        let shared = encode_dir_tree(vec![("leaf", &file_hash)], vec![]);
        let root = encode_dir_tree(
            vec![],
            vec![
                ("a", &shared_tree, &shared_meta),
                ("b", &shared_tree, &shared_meta),
            ],
        );

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        store.insert(
            ObjectId::new(ObjectKind::DirTree, root_tree.clone()),
            Object {
                data: Arc::from(root.into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::DirTree, shared_tree.clone()),
            Object {
                data: Arc::from(shared.into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::DirMeta, root_meta.clone()),
            Object {
                data: Arc::from(encode_dir_meta(0, 0, 0o40755).into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::DirMeta, shared_meta.clone()),
            Object {
                data: Arc::from(encode_dir_meta(0, 0, 0o700).into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash.clone()),
            Object {
                data: Arc::from(b"leaf-content\n".as_slice().to_vec().into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::Commit, commit_hash.clone()),
            Object {
                data: Arc::from(encode_commit(&root_tree, &root_meta, 0).into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );

        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        walk_commit(&source, &mut visitor, &commit_hash).unwrap();

        for want in ["/", "/a", "/b"] {
            assert!(
                visitor.dirs.contains(&want.to_string()),
                "walked dirs {:?}, want {want} among them",
                visitor.dirs
            );
        }
        let entry_paths: Vec<String> = visitor.entries.iter().map(|e| e.path.clone()).collect();
        for want in ["/a/leaf", "/b/leaf"] {
            assert!(
                entry_paths.contains(&want.to_string()),
                "walked entries {entry_paths:?}, want {want} among them"
            );
        }
    }

    #[test]
    fn walk_commit_missing_root_dirmeta_errors() {
        // Commit with dirmeta ay not 32 bytes (empty) must error with MissingRootDirMeta.
        // Go's WalkCommit errors with "commit has no root dirmeta" in this case.
        let tree_hash = cycle_test_hash("aa");
        let commit_hash_local = cycle_test_hash("bb");

        // Commit with dirmeta as empty bytes (0 length, not 32) => DirMetaHash absent.
        let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();
        let meta_entries = Value::Array {
            element: Type::parse("{sv}").unwrap(),
            items: Vec::new(),
        };
        let tree_bytes_local = hex::decode(&tree_hash).unwrap();
        let value = Value::Tuple(vec![
            meta_entries,
            Value::Bytes(&[]),
            Value::Array {
                element: Type::parse("(say)").unwrap(),
                items: Vec::new(),
            },
            Value::Str(""),
            Value::Str(""),
            Value::Uint64(0u64.to_be_bytes()),
            Value::Bytes(&tree_bytes_local),
            Value::Bytes(&[]), // empty dirmeta -> None
        ]);
        let commit = encode(&ty, &value).unwrap();

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        store.insert(
            ObjectId::new(ObjectKind::Commit, commit_hash_local.clone()),
            Object {
                data: Arc::from(commit.into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );

        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(&source, &mut visitor, &commit_hash_local).unwrap_err();
        assert!(
            matches!(err, OstreeError::MissingRootDirMeta),
            "error = {err:?}, want MissingRootDirMeta"
        );
        assert!(
            err.to_string().contains("commit has no root dirmeta"),
            "message = {:?}, want 'commit has no root dirmeta'",
            err.to_string()
        );
    }

    #[test]
    fn walk_commit_non_bare_decompresses_dirmeta_zlib() {
        // StoreSource::metadata decompresses via decompress_object when the repo
        // mode is not bare. Verify that a zlib-compressed dirmeta round-trips.
        let golden_dirmeta = {
            let path = format!(
                "{}/testdata/golden/DirMetaRoot.gv",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::read(&path).unwrap()
        };
        // Compress the golden dirmeta with zlib via flate2.
        let compressed_dirmeta = {
            let mut enc =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut enc, &golden_dirmeta).unwrap();
            enc.finish().unwrap()
        };
        assert_eq!(
            compressed_dirmeta[0], 0x78,
            "zlib magic must be 0x78, got {:#x}",
            compressed_dirmeta[0]
        );

        // Also compress commit and dirtrees for non-bare mode (they will be
        // decompressed as well; raw bytes pass through decompress_object).
        let golden_commit = {
            let path = format!("{}/testdata/golden/Commit.gv", env!("CARGO_MANIFEST_DIR"));
            std::fs::read(&path).unwrap()
        };
        let golden_dirtree_root = {
            let path = format!(
                "{}/testdata/golden/DirTreeRoot.gv",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::read(&path).unwrap()
        };
        let golden_dirtree_etc = {
            let path = format!(
                "{}/testdata/golden/DirTreeEtc.gv",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::read(&path).unwrap()
        };
        let golden_dirtree_empty = {
            let path = format!(
                "{}/testdata/golden/DirTreeEmpty.gv",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::read(&path).unwrap()
        };
        let golden_dirmeta_etc = {
            let path = format!(
                "{}/testdata/golden/DirMetaEtc.gv",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::read(&path).unwrap()
        };
        let compressed_dirmeta_etc = {
            let mut enc =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut enc, &golden_dirmeta_etc).unwrap();
            enc.finish().unwrap()
        };

        let commit_hash = commit_hash();
        let dir_tree_root_hash = dir_tree_root_hash();
        let dir_tree_etc_hash = dir_tree_etc_hash();
        let dir_tree_empty_hash = dir_tree_empty_hash();
        let dir_meta_root_hash = dir_meta_root_hash();
        let dir_meta_etc_hash = dir_meta_etc_hash();
        let file_hash_a_txt = file_hash_a_txt();
        let file_hash_passwd = file_hash_passwd();
        let file_hash_empty = file_hash_empty();

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("archive"));

        let mut insert = |hash: String, kind: ObjectKind, data: Vec<u8>| {
            store.insert(
                ObjectId::new(kind, hash),
                Object {
                    data: Arc::from(data.into_boxed_slice()),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    symlink: None,
                    is_symlink: false,
                },
            );
        };
        // Store commit and dirtrees raw (decompress_object will pass through),
        // but dirmetas compressed to exercise non-bare decompression path.
        insert(commit_hash.clone(), ObjectKind::Commit, golden_commit);
        insert(
            dir_tree_root_hash.clone(),
            ObjectKind::DirTree,
            golden_dirtree_root,
        );
        insert(
            dir_tree_etc_hash.clone(),
            ObjectKind::DirTree,
            golden_dirtree_etc,
        );
        insert(
            dir_tree_empty_hash.clone(),
            ObjectKind::DirTree,
            golden_dirtree_empty,
        );
        insert(
            dir_meta_root_hash.clone(),
            ObjectKind::DirMeta,
            compressed_dirmeta,
        );
        insert(
            dir_meta_etc_hash.clone(),
            ObjectKind::DirMeta,
            compressed_dirmeta_etc,
        );

        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_a_txt.clone()),
            Object {
                data: Arc::from(b"hello from a.txt\n".as_slice().to_vec().into_boxed_slice()),
                mode: 0o644,
                uid: 1000,
                gid: 1000,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_passwd.clone()),
            Object {
                data: Arc::from(
                    b"root:x:0:0:root:/root:/bin/bash\n"
                        .as_slice()
                        .to_vec()
                        .into_boxed_slice(),
                ),
                mode: 0o640,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_empty.clone()),
            Object {
                data: Arc::from(Vec::<u8>::new().into_boxed_slice()),
                mode: 0o777,
                uid: 0,
                gid: 0,
                symlink: Some("/a.txt".to_string()),
                is_symlink: true,
            },
        );

        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        walk_commit(&source, &mut visitor, &commit_hash).unwrap();

        // Verify directory metadata decoded to golden values.
        let root_meta = visitor.metas.get("/").expect("no dirmeta for /");
        assert_eq!(root_meta.mode, 0o40755);
        assert_eq!(root_meta.uid, 0);
        assert_eq!(root_meta.gid, 0);
        assert!(root_meta.xattrs.is_empty());

        let etc_meta = visitor.metas.get("/etc").expect("no dirmeta for /etc");
        assert_eq!(etc_meta.mode, 0o40750);
        let xattr = etc_meta
            .xattrs
            .get("security.selinux")
            .expect("want security.selinux");
        assert_eq!(xattr, b"system_u:object_r:etc_t:s0\0");

        // Entries must still be walked.
        assert_eq!(visitor.dirs, vec!["/", "/etc", "/empty"]);
        let mut by_path: BTreeMap<String, &WalkEntry> = BTreeMap::new();
        for e in &visitor.entries {
            by_path.insert(e.path.clone(), e);
        }
        assert!(by_path.contains_key("/a.txt"));
        assert!(by_path.contains_key("/link.txt"));
        assert!(by_path.contains_key("/etc/passwd"));
    }

    fn object_path(hash: &str, ext: &str) -> String {
        format!("objects/{}/{}{}", &hash[..2], &hash[2..], ext)
    }

    fn append_entry(
        builder: &mut tar::Builder<Vec<u8>>,
        path: &str,
        data: &[u8],
        entry_type: tar::EntryType,
        linkname: Option<&str>,
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        if let Some(link) = linkname {
            header.set_link_name(link).unwrap();
        }
        header.set_path(path).unwrap();
        header.set_cksum();
        builder.append(&header, data).unwrap();
    }

    /// Loads the golden metadata objects from a tar layer, replacing the
    /// two `.file` objects with divergent tar shapes: a regular entry
    /// carrying a stray link name, and a symlink entry with an empty
    /// link name.
    fn divergent_shapes_store() -> ObjectStore {
        let mut builder = tar::Builder::new(Vec::new());
        append_entry(
            &mut builder,
            "config",
            b"[core]\nmode=bare\n",
            tar::EntryType::Regular,
            None,
        );
        append_entry(
            &mut builder,
            &object_path(&commit_hash(), ".commit"),
            &golden_bytes("Commit"),
            tar::EntryType::Regular,
            None,
        );
        for (hash, name) in [
            (dir_tree_root_hash(), "DirTreeRoot"),
            (dir_tree_etc_hash(), "DirTreeEtc"),
            (dir_tree_empty_hash(), "DirTreeEmpty"),
        ] {
            append_entry(
                &mut builder,
                &object_path(&hash, ".dirtree"),
                &golden_bytes(name),
                tar::EntryType::Regular,
                None,
            );
        }
        for (hash, name) in [
            (dir_meta_root_hash(), "DirMetaRoot"),
            (dir_meta_etc_hash(), "DirMetaEtc"),
        ] {
            append_entry(
                &mut builder,
                &object_path(&hash, ".dirmeta"),
                &golden_bytes(name),
                tar::EntryType::Regular,
                None,
            );
        }
        append_entry(
            &mut builder,
            &object_path(&file_hash_a_txt(), ".file"),
            b"hello from a.txt\n",
            tar::EntryType::Regular,
            Some("/stray/target"),
        );
        append_entry(
            &mut builder,
            &object_path(&file_hash_passwd(), ".file"),
            b"root:x:0:0:root:/root:/bin/bash\n",
            tar::EntryType::Regular,
            None,
        );
        append_entry(
            &mut builder,
            &object_path(&file_hash_empty(), ".file"),
            b"",
            tar::EntryType::Symlink,
            None,
        );
        let tar_bytes = builder.into_inner().unwrap();
        load_object_store(vec![LayerSource {
            name: "layer0".to_string(),
            reader: Box::new(std::io::Cursor::new(tar_bytes)),
        }])
        .unwrap()
    }

    fn walk_all(store: &ObjectStore) -> Vec<WalkEntry> {
        let source = StoreSource::new(store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        walk_commit(&source, &mut visitor, &commit_hash()).unwrap();
        visitor.entries
    }

    #[test]
    fn walk_regular_file_with_stray_linkname_is_file() {
        // Go classifies through the tar typeflag, independent of the
        // link name: a regular `.file` entry that carries a stray link
        // name walks as a file and keeps its data. The link name is
        // still stored for every entry (load_symlink_target_always_
        // captured).
        let entries = walk_all(&divergent_shapes_store());
        let a_txt = entries
            .iter()
            .find(|e| e.path == "/a.txt")
            .expect("/a.txt entry");
        assert_eq!(
            a_txt
                .data
                .as_ref()
                .expect("regular entry must keep its data")
                .as_ref(),
            b"hello from a.txt\n"
        );
        assert!(
            a_txt.link_target.is_none(),
            "a regular entry is not a symlink"
        );
    }

    #[test]
    fn walk_symlink_with_empty_linkname_is_symlink() {
        // A symlink entry with an empty link name walks as a symlink:
        // it carries no data, and no target is available.
        let entries = walk_all(&divergent_shapes_store());
        let link = entries
            .iter()
            .find(|e| e.path == "/link.txt")
            .expect("/link.txt entry");
        assert!(link.data.is_none(), "symlink entry must not carry data");
        assert!(link.link_target.is_none());
    }

    #[test]
    fn walk_commit_deep_dirtree_chain_completes() {
        // Go's growable goroutine stacks complete a chained-dirtree
        // store of this depth; a fixed Rust thread stack cannot. The
        // walk must complete the same input instead of aborting the
        // process.
        let depth = 8_000;
        let chain_hash = |i: usize| format!("{i:064x}");
        let meta_hash = cycle_test_hash("d0");
        let commit_hash = cycle_test_hash("c0");

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        let mut insert = |hash: String, kind: ObjectKind, data: Vec<u8>| {
            store.insert(
                ObjectId::new(kind, hash),
                Object {
                    data: Arc::from(data.into_boxed_slice()),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    symlink: None,
                    is_symlink: false,
                },
            );
        };
        insert(
            meta_hash.clone(),
            ObjectKind::DirMeta,
            encode_dir_meta(0, 0, 0o40755),
        );
        for i in 0..depth {
            let dirtree = encode_dir_tree(vec![], vec![("d", &chain_hash(i + 1), &meta_hash)]);
            insert(chain_hash(i), ObjectKind::DirTree, dirtree);
        }
        insert(
            chain_hash(depth),
            ObjectKind::DirTree,
            encode_dir_tree(vec![], vec![]),
        );
        insert(
            commit_hash.clone(),
            ObjectKind::Commit,
            encode_commit(&chain_hash(0), &meta_hash, 0),
        );

        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        walk_commit(&source, &mut visitor, &commit_hash).unwrap();
        assert_eq!(visitor.dirs.len(), depth + 1);
        let want_last = format!("/{}", vec!["d"; depth].join("/"));
        assert_eq!(visitor.dirs.last(), Some(&want_last));
        assert!(visitor.entries.is_empty());
    }

    #[test]
    fn walk_budget_is_ten_million() {
        // Justified in MAX_WALK_VISITS rustdoc: real images walk about
        // 130k entries, so the cap leaves two orders of magnitude of
        // headroom.
        assert_eq!(MAX_WALK_VISITS, 10_000_000);
    }

    /// Unwraps the WalkDir context chain to the error that caused it.
    fn deepest_error(err: &OstreeError) -> &OstreeError {
        match err {
            OstreeError::WalkDir { source, .. } => deepest_error(source),
            other => other,
        }
    }

    #[test]
    fn walk_commit_diamond_fan_out_hits_visit_budget() {
        // A diamond chain stays cycle-free on every root-to-leaf path
        // while doubling the visits per level, so only the global visit
        // budget bounds the work. The budget turns the exponential
        // fan-out into a named error (Go has no cap; recorded
        // divergence). The floor keeps the pin fast.
        let levels = 40;
        let tree_hash = |i: usize| format!("{i:064x}");
        let meta_hash = cycle_test_hash("e0");
        let commit_hash = cycle_test_hash("e1");

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        let mut insert = |hash: String, kind: ObjectKind, data: Vec<u8>| {
            store.insert(
                ObjectId::new(kind, hash),
                Object {
                    data: Arc::from(data.into_boxed_slice()),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    symlink: None,
                    is_symlink: false,
                },
            );
        };
        insert(
            meta_hash.clone(),
            ObjectKind::DirMeta,
            encode_dir_meta(0, 0, 0o40755),
        );
        for i in 0..levels {
            let next = tree_hash(i + 1);
            let dirtree = encode_dir_tree(
                vec![],
                vec![("a", &next, &meta_hash), ("b", &next, &meta_hash)],
            );
            insert(tree_hash(i), ObjectKind::DirTree, dirtree);
        }
        insert(
            tree_hash(levels),
            ObjectKind::DirTree,
            encode_dir_tree(vec![], vec![]),
        );
        insert(
            commit_hash.clone(),
            ObjectKind::Commit,
            encode_commit(&tree_hash(0), &meta_hash, 0),
        );

        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit_with_visit_budget(&source, &mut visitor, &commit_hash, 1_000)
            .expect_err("diamond fan-out must exhaust the visit budget");
        assert!(
            matches!(deepest_error(&err), OstreeError::WalkBudgetExceeded { limit } if *limit == 1_000),
            "got {err:?}"
        );
    }
}

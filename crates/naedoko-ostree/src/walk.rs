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
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    /// Whether this entry is a symlink.
    ///
    /// Classification comes from the tar typeflag, never from the link name.
    /// Divergence from Go: Go emits a symlink even when the link name is empty;
    /// Rust records the flag and surfaces an empty-target error at materialize,
    /// failing at the boundary instead of later at the writers which already
    /// reject empty targets.
    pub is_symlink: bool,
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
///
/// The walk also caps total decompressed metadata bytes (see
/// [`MAX_WALK_DECOMPRESSED_BYTES`]) and charges the visit budget per
/// entry in addition to per dirtree, with an LRU memo of 128 objects to
/// keep honest diamonds cheap.
pub const MAX_WALK_VISITS: usize = 10_000_000;

/// Caps total decompressed metadata bytes for one walk to 1 GiB.
///
/// The ostree store has no bounded device to derive a ceiling from, so this is
/// a fixed product constant. Real metadata objects are a few kilobytes; 1 GiB
/// allows ~16k max-size (64 MiB) objects and bounds hostile re-decompression
/// of many distinct large objects. Exceeding it fails with
/// [`OstreeError::WalkDecompressedBudgetExceeded`], consistent with
/// [`OstreeError::WalkBudgetExceeded`].
pub const MAX_WALK_DECOMPRESSED_BYTES: usize = 1 << 30;

/// LRU capacity for decompressed metadata memo (128 objects). Honest revisits
/// of one dirtree/dirmeta do not re-decompress; eviction is LRU.
const WALK_MEMO_CAPACITY: usize = 128;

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
///
/// Unlike the format-specific budgets, this walk uses explicit budgets
/// ([`MAX_WALK_VISITS`] for visits and [`MAX_WALK_DECOMPRESSED_BYTES`] for
/// decompressed metadata, the latter fixed because the ostree store has no
/// bounded device) rather than a size-divisor formula. Sibling budgets use
/// 32-byte compact inodes for EROFS (`crates/naedoko-erofs/src/verify.rs::walk_budget_for`)
/// and ext4 (`crates/naedoko-ext4/src/walk.rs::walk_budget`) and 512 bytes for XFS
/// (`crates/naedoko-xfs/src/verify.rs::walk_budget_for`).
#[cfg(test)]
pub(crate) fn walk_commit_with_visit_budget(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    commit: &str,
    budget: usize,
) -> Result<(), OstreeError> {
    walk_with_budget(source, visitor, commit, budget)
}

#[cfg(test)]
pub(crate) fn walk_commit_with_decompressed_budget(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    commit: &str,
    visit_budget: usize,
    decompressed_budget: usize,
) -> Result<(), OstreeError> {
    let mut walk_budget = WalkBudget::new(visit_budget);
    walk_budget.decompressed_limit = decompressed_budget;
    let commit_id = ObjectId::new(ObjectKind::Commit, commit.to_string());
    let commit_bytes = fetch_metadata(source, &mut walk_budget, &commit_id).map_err(|e| {
        OstreeError::LoadCommit {
            hash: commit.to_string(),
            source: Box::new(e),
        }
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
        &mut walk_budget,
    )
}

fn walk_with_budget(
    source: &dyn ObjectSource,
    visitor: &mut dyn Visitor,
    commit: &str,
    budget: usize,
) -> Result<(), OstreeError> {
    let mut walk_budget = WalkBudget::new(budget);
    let commit_id = ObjectId::new(ObjectKind::Commit, commit.to_string());
    let commit_bytes = fetch_metadata(source, &mut walk_budget, &commit_id).map_err(|e| {
        OstreeError::LoadCommit {
            hash: commit.to_string(),
            source: Box::new(e),
        }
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
        &mut walk_budget,
    )
}

/// Budget for one walk: visits and decompressed bytes with LRU memo.
struct WalkBudget {
    visit_limit: usize,
    visit_remaining: usize,
    decompressed_limit: usize,
    decompressed_used: usize,
    cache: LruCache,
}

impl WalkBudget {
    fn new(visit_limit: usize) -> Self {
        Self {
            visit_limit,
            visit_remaining: visit_limit,
            decompressed_limit: MAX_WALK_DECOMPRESSED_BYTES,
            decompressed_used: 0,
            cache: LruCache::new(WALK_MEMO_CAPACITY),
        }
    }

    fn charge_visit(&mut self) -> Result<(), OstreeError> {
        if self.visit_remaining == 0 {
            return Err(OstreeError::WalkBudgetExceeded {
                limit: self.visit_limit,
            });
        }
        self.visit_remaining -= 1;
        Ok(())
    }

    fn charge_decompressed(&mut self, n: usize) -> Result<(), OstreeError> {
        self.decompressed_used = self.decompressed_used.checked_add(n).ok_or(
            OstreeError::WalkDecompressedBudgetExceeded {
                limit: self.decompressed_limit,
            },
        )?;
        if self.decompressed_used > self.decompressed_limit {
            return Err(OstreeError::WalkDecompressedBudgetExceeded {
                limit: self.decompressed_limit,
            });
        }
        Ok(())
    }
}

/// Bounded cache for decompressed metadata (capacity 128).
///
/// Approximate LRU: insertion order drives eviction, not access order.
/// Exact recency is not required for correctness — only bounded size
/// and reuse of hot entries — so hits do not promote. Eviction pops
/// the oldest queued id that is still present, skipping stale entries
/// left by overwrites; each id enters and leaves the queue once, so
/// amortized cost is O(1).
struct LruCache {
    capacity: usize,
    map: BTreeMap<ObjectId, Vec<u8>>,
    order: VecDeque<ObjectId>,
}

impl LruCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, id: &ObjectId) -> Option<Vec<u8>> {
        self.map.get(id).cloned()
    }

    fn insert(&mut self, id: ObjectId, data: Vec<u8>) {
        let is_new = !self.map.contains_key(&id);
        self.map.insert(id.clone(), data);
        if is_new {
            self.order.push_back(id);
            while self.map.len() > self.capacity {
                if let Some(old) = self.order.pop_front() {
                    if self.map.contains_key(&old) {
                        self.map.remove(&old);
                        break;
                    }
                } else {
                    break;
                }
            }
        }
    }
}

fn fetch_metadata<'a>(
    source: &'a dyn ObjectSource,
    budget: &mut WalkBudget,
    id: &ObjectId,
) -> Result<Cow<'a, [u8]>, OstreeError> {
    if let Some(cached) = budget.cache.get(id) {
        return Ok(Cow::Owned(cached));
    }
    let data = source.metadata(id)?;
    let len = data.len();
    budget.charge_decompressed(len)?;
    let owned = data.into_owned();
    budget.cache.insert(id.clone(), owned.clone());
    Ok(Cow::Owned(owned))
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
    budget: &mut WalkBudget,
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
                    enter_dir(source, visitor, &mut ancestors, budget, &mut stack, frame),
                )
            }
            Step::Next(open) => {
                let p = open.dir_path.clone();
                (
                    p,
                    visit_next(source, visitor, &mut ancestors, budget, &mut stack, open),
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
    budget: &mut WalkBudget,
    stack: &mut Vec<Step>,
    frame: EnterFrame,
) -> Result<(), OstreeError> {
    let EnterFrame {
        tree_hash,
        meta_hash,
        path,
    } = frame;
    budget.charge_visit()?;
    if ancestors.contains(&tree_hash) {
        return Err(OstreeError::Cycle {
            hash: tree_hash,
            path,
        });
    }
    ancestors.insert(tree_hash.clone());

    let dir_meta_id = ObjectId::new(ObjectKind::DirMeta, meta_hash.clone());
    let meta_bytes =
        fetch_metadata(source, budget, &dir_meta_id).map_err(|e| OstreeError::LoadDirMeta {
            hash: meta_hash.clone(),
            source: Box::new(e),
        })?;
    let dir_meta = parse_dir_meta(&meta_bytes).map_err(|e| OstreeError::LoadDirMeta {
        hash: meta_hash,
        source: Box::new(e),
    })?;

    let tree_id = ObjectId::new(ObjectKind::DirTree, tree_hash.clone());
    let frame_tree_hash = tree_hash.clone();

    let tree_bytes =
        fetch_metadata(source, budget, &tree_id).map_err(|e| OstreeError::LoadDirTree {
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
    budget: &mut WalkBudget,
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
            budget.charge_visit()?;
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
                is_symlink,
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
    use crate::testutil::{
        cycle_test_hash, encode_commit, encode_dir_meta, encode_dir_tree, golden_bytes,
        insert_object, test_object,
    };
    use std::collections::BTreeMap;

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

        insert_object(
            &mut store,
            commit_hash(),
            ObjectKind::Commit,
            golden_bytes("Commit"),
        );
        insert_object(
            &mut store,
            dir_tree_root_hash(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeRoot"),
        );
        insert_object(
            &mut store,
            dir_tree_etc_hash(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeEtc"),
        );
        insert_object(
            &mut store,
            dir_tree_empty_hash(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeEmpty"),
        );
        insert_object(
            &mut store,
            dir_meta_root_hash(),
            ObjectKind::DirMeta,
            golden_bytes("DirMetaRoot"),
        );
        insert_object(
            &mut store,
            dir_meta_etc_hash(),
            ObjectKind::DirMeta,
            golden_bytes("DirMetaEtc"),
        );
        // The empty dirmeta is byte-identical to root dirmeta, already inserted.

        // File objects: a.txt, passwd, empty (symlink)
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_a_txt()),
            Object {
                uid: 1000,
                gid: 1000,
                ..test_object(b"hello from a.txt\n".to_vec())
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_passwd()),
            Object {
                mode: 0o640,
                ..test_object(b"root:x:0:0:root:/root:/bin/bash\n".to_vec())
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_empty()),
            Object {
                mode: 0o777,
                symlink: Some("/a.txt".to_string()),
                is_symlink: true,
                ..test_object(Vec::new())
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
        assert!(!a_txt.is_symlink);
        assert_eq!(a_txt.object_hash, file_hash_a_txt());

        let link = by_path.get("/link.txt").expect("no entry for /link.txt");
        assert!(link.data.is_none());
        assert_eq!(link.link_target.as_deref(), Some("/a.txt"));
        assert!(link.is_symlink);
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
        assert!(
            matches!(&err, OstreeError::LoadCommit { hash, .. }
                if hash == "deadbeef_deadbeef_deadbeef_deadbeef_deadbeef_deadbeef_deadbeef_0000"),
            "got {err:?}"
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
        assert!(
            matches!(&err, OstreeError::WalkDir { source, .. }
                if matches!(&**source, OstreeError::LoadDirMeta { .. })),
            "got {err:?}"
        );
    }

    #[test]
    fn walk_commit_corrupt_dirtree() {
        let mut store = build_synthetic_store();
        // Corrupt the etc dirtree
        insert_object(
            &mut store,
            dir_tree_etc_hash(),
            ObjectKind::DirTree,
            vec![0xde, 0xad, 0xbe, 0xef],
        );
        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(&source, &mut visitor, &commit_hash()).unwrap_err();
        assert!(
            matches!(&err, OstreeError::WalkDir { source, .. }
                if matches!(&**source, OstreeError::ParseDirTree { .. })),
            "got {err:?}"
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
        assert!(
            matches!(&err, OstreeError::File { path, .. } if path == "/a.txt"),
            "got {err:?}"
        );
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
        insert_object(&mut store, tree_hash.clone(), ObjectKind::DirTree, dirtree);
        insert_object(&mut store, meta_hash.clone(), ObjectKind::DirMeta, dirmeta);
        insert_object(&mut store, commit_hash.clone(), ObjectKind::Commit, commit);

        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        let err = walk_commit(&source, &mut visitor, &commit_hash).unwrap_err();
        assert!(
            matches!(&err, OstreeError::WalkDir { source, .. }
                if matches!(&**source, OstreeError::Cycle { hash, path, .. }
                    if hash == &tree_hash && path == "/loop")),
            "got {err:?}"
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
        insert_object(&mut store, root_tree.clone(), ObjectKind::DirTree, root);
        insert_object(&mut store, shared_tree.clone(), ObjectKind::DirTree, shared);
        insert_object(
            &mut store,
            root_meta.clone(),
            ObjectKind::DirMeta,
            encode_dir_meta(0, 0, 0o40755),
        );
        insert_object(
            &mut store,
            shared_meta.clone(),
            ObjectKind::DirMeta,
            encode_dir_meta(0, 0, 0o700),
        );
        insert_object(
            &mut store,
            file_hash.clone(),
            ObjectKind::File,
            b"leaf-content\n".to_vec(),
        );
        insert_object(
            &mut store,
            commit_hash.clone(),
            ObjectKind::Commit,
            encode_commit(&root_tree, &root_meta, 0),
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
        let commit = encode_commit(&tree_hash, "", 0);

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        insert_object(
            &mut store,
            commit_hash_local.clone(),
            ObjectKind::Commit,
            commit,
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
            insert_object(&mut store, hash, kind, data)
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
                uid: 1000,
                gid: 1000,
                ..test_object(b"hello from a.txt\n".to_vec())
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_passwd.clone()),
            Object {
                mode: 0o640,
                ..test_object(b"root:x:0:0:root:/root:/bin/bash\n".to_vec())
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_empty.clone()),
            Object {
                mode: 0o777,
                symlink: Some("/a.txt".to_string()),
                is_symlink: true,
                ..test_object(Vec::new())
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
            input: crate::load::LayerInput::Reader(Box::new(std::io::Cursor::new(tar_bytes))),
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
        assert!(!a_txt.is_symlink, "regular entry must not be symlink");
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
        assert!(link.is_symlink, "empty-target symlink must be symlink");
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
            insert_object(&mut store, hash, kind, data)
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
            insert_object(&mut store, hash, kind, data)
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

    struct CountingSource<'a> {
        inner: StoreSource<'a>,
        count: std::cell::Cell<usize>,
    }

    impl<'a> CountingSource<'a> {
        fn new(store: &'a ObjectStore) -> Self {
            Self {
                inner: StoreSource::new(store),
                count: std::cell::Cell::new(0),
            }
        }
        fn count(&self) -> usize {
            self.count.get()
        }
    }

    impl ObjectSource for CountingSource<'_> {
        fn metadata(&self, id: &ObjectId) -> Result<Cow<'_, [u8]>, OstreeError> {
            self.count.set(self.count.get() + 1);
            self.inner.metadata(id)
        }
        fn file(&self, hash: &str) -> Result<FileContents, OstreeError> {
            self.inner.file(hash)
        }
    }

    #[test]
    fn walk_diamond_memo_stays_cheap() {
        // Honest diamond: root a->shared, b->shared. Memo should make
        // shared dirtree/dirmeta decompressed once, not twice.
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
        insert_object(&mut store, root_tree.clone(), ObjectKind::DirTree, root);
        insert_object(&mut store, shared_tree.clone(), ObjectKind::DirTree, shared);
        insert_object(
            &mut store,
            root_meta.clone(),
            ObjectKind::DirMeta,
            encode_dir_meta(0, 0, 0o40755),
        );
        insert_object(
            &mut store,
            shared_meta.clone(),
            ObjectKind::DirMeta,
            encode_dir_meta(0, 0, 0o700),
        );
        insert_object(
            &mut store,
            file_hash.clone(),
            ObjectKind::File,
            b"leaf-content\n".to_vec(),
        );
        insert_object(
            &mut store,
            commit_hash.clone(),
            ObjectKind::Commit,
            encode_commit(&root_tree, &root_meta, 0),
        );

        let source = CountingSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        walk_commit(&source, &mut visitor, &commit_hash).unwrap();
        // Distinct metadata objects: commit, root dirmeta, root dirtree,
        // shared dirmeta, shared dirtree =5. Without memo, shared pair
        // would be fetched twice =>7.
        assert_eq!(
            source.count(),
            5,
            "memo should dedup shared dirtree/dirmeta, got {}",
            source.count()
        );
        // Verify walk still visited both a and b.
        assert!(visitor.dirs.contains(&"/a".to_string()));
        assert!(visitor.dirs.contains(&"/b".to_string()));
    }

    #[test]
    fn walk_diamond_over_bomb_hits_decompressed_budget() {
        // Chain of large dirtrees whose decompressed size exceeds 1 MiB budget.
        // Each dirtree is ~500 KiB, so 3 exceed 1 MiB.
        let meta_hash = cycle_test_hash("a0");
        let commit_hash = cycle_test_hash("b0");
        let depth = 3;
        let tree_hash = |i: usize| format!("{:064x}", 2000 + i);
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("archive"));
        // Need repo mode archive to force decompression; store compressed
        // dirtrees with zlib.
        let compress = |data: Vec<u8>| {
            use std::io::Write;
            let mut enc =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&data).unwrap();
            enc.finish().unwrap()
        };
        insert_object(
            &mut store,
            meta_hash.clone(),
            ObjectKind::DirMeta,
            compress(encode_dir_meta(0, 0, 0o40755)),
        );
        // Pre-insert dummy file objects for the large dirtrees.
        for i in 0..8000 {
            let hash = format!("{:064x}", i + 10000);
            insert_object(&mut store, hash, ObjectKind::File, b"x".to_vec());
        }
        for i in 0..depth {
            let next = tree_hash(i + 1);
            let mut files = Vec::new();
            for j in 0..8000 {
                let name = format!("f{j:05}");
                let hash = format!("{:064x}", j + 10000);
                files.push((name, hash));
            }
            let file_refs: Vec<(&str, &str)> = files
                .iter()
                .map(|(n, h)| (n.as_str(), h.as_str()))
                .collect();
            let dt = encode_dir_tree(file_refs, vec![("next", &next, &meta_hash)]);
            insert_object(&mut store, tree_hash(i), ObjectKind::DirTree, compress(dt));
        }
        insert_object(
            &mut store,
            tree_hash(depth),
            ObjectKind::DirTree,
            compress(encode_dir_tree(vec![], vec![])),
        );
        insert_object(
            &mut store,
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
        // 1 MiB decompressed budget is small; our large dirtrees should exceed it.
        let err = walk_commit_with_decompressed_budget(
            &source,
            &mut visitor,
            &commit_hash,
            10_000_000,
            1 << 20,
        )
        .expect_err("bomb chain must exhaust decompressed budget");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("WalkDecompressedBudgetExceeded") && msg.contains("1048576"),
            "got {err:?}"
        );
    }

    #[test]
    fn walk_file_entries_charge_visit_budget() {
        // One dirtree with 10 file entries, budget 5 should fail on file visit.
        let tree_hash = cycle_test_hash("a1");
        let meta_hash = cycle_test_hash("a2");
        let commit_hash = cycle_test_hash("a3");
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        let mut files = Vec::new();
        for i in 0..10 {
            let name = format!("f{i}");
            let hash = format!("{:064x}", 3000 + i);
            files.push((name, hash.clone()));
            insert_object(&mut store, hash, ObjectKind::File, b"content".to_vec());
        }
        let file_refs: Vec<(&str, &str)> = files
            .iter()
            .map(|(n, h)| (n.as_str(), h.as_str()))
            .collect();
        insert_object(
            &mut store,
            tree_hash.clone(),
            ObjectKind::DirTree,
            encode_dir_tree(file_refs, vec![]),
        );
        insert_object(
            &mut store,
            meta_hash.clone(),
            ObjectKind::DirMeta,
            encode_dir_meta(0, 0, 0o40755),
        );
        insert_object(
            &mut store,
            commit_hash.clone(),
            ObjectKind::Commit,
            encode_commit(&tree_hash, &meta_hash, 0),
        );
        let source = StoreSource::new(&store);
        let mut visitor = CollectingVisitor {
            dirs: Vec::new(),
            metas: BTreeMap::new(),
            entries: Vec::new(),
        };
        // Budget 5: 1 for root dirtree + 5 file entries =6 >5, should fail.
        // Without per-entry charging, would succeed.
        let err = walk_commit_with_visit_budget(&source, &mut visitor, &commit_hash, 5)
            .expect_err("file entries must charge visit budget");
        assert!(
            matches!(deepest_error(&err), OstreeError::WalkBudgetExceeded { .. }),
            "got {err:?}"
        );
    }
}

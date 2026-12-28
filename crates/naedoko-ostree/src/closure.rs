//! Reachability closure over an OSTree object store.
//!
//! The closure walks the given commits and returns the set of object hashes
//! reachable from them. The hashes are recorded as keys without any file
//! extension.
//!
//! The keys cover the `.file-xattrs-link` objects of every kept `.file`
//! object: in the bare-split-xattrs layout a link object carries the same
//! name as its `.file` object, and the staging code keeps a link when its
//! hash is in the set. Walking with the stock walker records every object
//! file the walk touches, which is exactly the set a deployed system needs.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeSet;

use crate::OstreeError;
use crate::store::{ObjectId, ObjectKind, ObjectStore};
use crate::walk::{FileContents, ObjectSource, StoreSource, Visitor, walk_commit};

/// Collects the transitive closure of objects reachable from the given
/// commit hashes.
///
/// If `roots` is empty, every commit in the store is used as a root.
///
/// # Errors
///
/// Returns an error if there are no commits, if a commit cannot be walked,
/// or if an object is missing.
pub fn collect_closure(
    store: &ObjectStore,
    roots: &[String],
) -> Result<BTreeSet<String>, OstreeError> {
    let mut resolved_roots: Vec<String> = if roots.is_empty() {
        store
            .objects()
            .iter()
            .filter(|(id, _)| id.kind == ObjectKind::Commit)
            .map(|(id, _)| id.hash.clone())
            .collect()
    } else {
        roots.to_vec()
    };

    if resolved_roots.is_empty() {
        return Err(OstreeError::NoCommits);
    }

    resolved_roots.sort();

    let keep = RefCell::new(BTreeSet::new());
    let store_source = StoreSource::new(store);
    let recording = RecordingSource {
        inner: &store_source,
        keep: &keep,
    };
    let mut no_op = NoOpVisitor;
    for root in &resolved_roots {
        if let Err(e) = walk_commit(&recording, &mut no_op, root) {
            return Err(OstreeError::WalkCommit {
                hash: root.clone(),
                source: Box::new(e),
            });
        }
        keep.borrow_mut().insert(root.clone());
    }
    Ok(keep.into_inner())
}

struct NoOpVisitor;

impl Visitor for NoOpVisitor {}

struct RecordingSource<'a, 'b> {
    inner: &'b StoreSource<'a>,
    keep: &'b RefCell<BTreeSet<String>>,
}

impl ObjectSource for RecordingSource<'_, '_> {
    fn metadata(&self, id: &ObjectId) -> Result<Cow<'_, [u8]>, OstreeError> {
        let res = self.inner.metadata(id);
        if res.is_ok() {
            self.keep.borrow_mut().insert(id.hash.clone());
        }
        res
    }

    fn file(&self, hash: &str) -> Result<FileContents, OstreeError> {
        let res = self.inner.file(hash);
        if res.is_ok() {
            self.keep.borrow_mut().insert(hash.to_string());
        }
        res
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::store::{Object, ObjectId, ObjectKind, ObjectStore, RepoMode};
    use naedoko_gvariant::{Type, Value, encode};
    use std::collections::BTreeSet;
    use std::sync::Arc;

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
        // Keep decoded bytes alive until encode.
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

    fn golden_bytes(name: &str) -> Vec<u8> {
        let path = format!("{}/testdata/golden/{name}.gv", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    fn build_fixture_store() -> (ObjectStore, String) {
        let commit_hash =
            "dbcf9b0e0fa402f746de6d2db05a34d7c4064d42bb733fd10fa29fa60fd95429".to_string();
        let dir_tree_root_hash =
            "ba45b2d81bb4f185db4c937c2bc5fad8a9372b06db845f9ceb04d88b28c7b1d3".to_string();
        let dir_tree_etc_hash =
            "dc2bdaf3ea4cad2e41ed0f768ae58bb3f0b3094eaaaef9c5b8670732633eb2f8".to_string();
        let dir_tree_empty_hash =
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d".to_string();
        let dir_meta_root_hash =
            "446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488".to_string();
        let dir_meta_etc_hash =
            "7782de1155d1ff7bb505f54018dea4a6c0ca026a2504d7a83a61244ada406202".to_string();
        let file_hash_a =
            "021d63530a7236054137532f05de2880b612e354a4c976565b89bcbda33a4495".to_string();
        let file_hash_passwd =
            "e787b373a74594b33b77892a903647d7a6cf519d427a0b0790e11be4482696e0".to_string();
        let file_hash_empty =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string();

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
            commit_hash.clone(),
            ObjectKind::Commit,
            golden_bytes("Commit"),
        );
        insert(
            dir_tree_root_hash.clone(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeRoot"),
        );
        insert(
            dir_tree_etc_hash.clone(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeEtc"),
        );
        insert(
            dir_tree_empty_hash.clone(),
            ObjectKind::DirTree,
            golden_bytes("DirTreeEmpty"),
        );
        insert(
            dir_meta_root_hash.clone(),
            ObjectKind::DirMeta,
            golden_bytes("DirMetaRoot"),
        );
        insert(
            dir_meta_etc_hash.clone(),
            ObjectKind::DirMeta,
            golden_bytes("DirMetaEtc"),
        );
        // files
        store.insert(
            ObjectId::new(ObjectKind::File, file_hash_a.clone()),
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
        (store, commit_hash)
    }

    #[test]
    fn collect_closure_keeps_everything() {
        let (store, commit_hash) = build_fixture_store();
        let closure = collect_closure(&store, &[]).unwrap();
        // Every object reachable from commit should be in closure
        for (id, _) in store.iter() {
            // Only check objects that are reachable (commit, dirtrees, dirmetas, files)
            // In this fixture all objects are reachable.
            assert!(
                closure.contains(&id.hash),
                "closure missing {} object {}",
                id.kind.extension(),
                id.hash
            );
        }
        assert!(closure.contains(&commit_hash));
    }

    #[test]
    fn collect_closure_drops_unreachable_objects() {
        let (mut store, commit_hash) = build_fixture_store();
        // Plant unreachable objects
        let unreachable_file_content = b"unreachable payload\n";
        let unreachable_tree_content = b"unreachable dirtree";
        let unreachable_link_content = b"unreachable xattrs-link";
        let unreachable_file_hash = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(unreachable_file_content))
        };
        let unreachable_tree_hash = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(unreachable_tree_content))
        };
        let unreachable_link_hash = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(unreachable_link_content))
        };
        store.insert(
            ObjectId::new(ObjectKind::File, unreachable_file_hash.clone()),
            Object {
                data: Arc::from(
                    unreachable_file_content
                        .as_slice()
                        .to_vec()
                        .into_boxed_slice(),
                ),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::DirTree, unreachable_tree_hash.clone()),
            Object {
                data: Arc::from(
                    unreachable_tree_content
                        .as_slice()
                        .to_vec()
                        .into_boxed_slice(),
                ),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::FileXattrsLink, unreachable_link_hash.clone()),
            Object {
                data: Arc::from(
                    unreachable_link_content
                        .as_slice()
                        .to_vec()
                        .into_boxed_slice(),
                ),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );

        let closure = collect_closure(&store, &[]).unwrap();
        assert!(!closure.contains(&unreachable_file_hash));
        assert!(!closure.contains(&unreachable_tree_hash));
        assert!(!closure.contains(&unreachable_link_hash));
        assert!(closure.contains(&commit_hash));
    }

    #[test]
    fn collect_closure_union_of_multiple_commits() {
        // Two commits with disjoint object sets: two roots, two dirtrees,
        // two dirmetas, two files. Union must contain every object of both
        // commits and nothing else, both with explicit roots and with empty
        // roots (all commits).
        let tree_a = cycle_test_hash("a1");
        let meta_a = cycle_test_hash("a2");
        let file_a = cycle_test_hash("a3");
        let commit_a = cycle_test_hash("a4");

        let tree_b = cycle_test_hash("b1");
        let meta_b = cycle_test_hash("b2");
        let file_b = cycle_test_hash("b3");
        let commit_b = cycle_test_hash("b4");

        let dirtree_a = encode_dir_tree(vec![("afile", &file_a)], vec![]);
        let dirmeta_a = encode_dir_meta(0, 0, 0o40755);
        let commit_bytes_a = encode_commit(&tree_a, &meta_a, 100);

        let dirtree_b = encode_dir_tree(vec![("bfile", &file_b)], vec![]);
        let dirmeta_b = encode_dir_meta(0, 0, 0o40755);
        let commit_bytes_b = encode_commit(&tree_b, &meta_b, 200);

        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        for (hash, kind, data) in [
            (tree_a.clone(), ObjectKind::DirTree, dirtree_a),
            (meta_a.clone(), ObjectKind::DirMeta, dirmeta_a),
            (commit_a.clone(), ObjectKind::Commit, commit_bytes_a),
            (tree_b.clone(), ObjectKind::DirTree, dirtree_b),
            (meta_b.clone(), ObjectKind::DirMeta, dirmeta_b),
            (commit_b.clone(), ObjectKind::Commit, commit_bytes_b),
        ] {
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
        }
        store.insert(
            ObjectId::new(ObjectKind::File, file_a.clone()),
            Object {
                data: Arc::from(b"content a\n".as_slice().to_vec().into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::File, file_b.clone()),
            Object {
                data: Arc::from(b"content b\n".as_slice().to_vec().into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );

        let expected: BTreeSet<String> = [
            tree_a.clone(),
            meta_a.clone(),
            file_a.clone(),
            commit_a.clone(),
            tree_b.clone(),
            meta_b.clone(),
            file_b.clone(),
            commit_b.clone(),
        ]
        .into_iter()
        .collect();

        // Explicit roots: both commits.
        let closure_explicit =
            collect_closure(&store, &[commit_a.clone(), commit_b.clone()]).unwrap();
        assert_eq!(
            closure_explicit, expected,
            "explicit union mismatch: got {:?}, want {:?}",
            closure_explicit, expected
        );

        // Empty roots means all commits: same union.
        let closure_all = collect_closure(&store, &[]).unwrap();
        assert_eq!(
            closure_all, expected,
            "all-commits union mismatch: got {:?}, want {:?}",
            closure_all, expected
        );

        // Nothing else: size is exactly 8.
        assert_eq!(closure_all.len(), 8);
        assert_eq!(closure_explicit.len(), 8);
    }

    #[test]
    fn collect_closure_empty_roots_no_commits_errors() {
        let store = ObjectStore::new();
        let err = collect_closure(&store, &[]).unwrap_err();
        assert!(err.to_string().contains("no commits"));
    }

    #[test]
    fn collect_closure_cycle_propagates() {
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

        let err = collect_closure(&store, std::slice::from_ref(&commit_hash)).unwrap_err();
        assert!(err.to_string().contains("cycle"));
        assert!(err.to_string().contains(&tree_hash));
    }

    #[test]
    fn collect_closure_explicit_roots() {
        let (store, commit_hash) = build_fixture_store();
        // Explicit roots should give same result as empty (all commits)
        let closure_explicit = collect_closure(&store, std::slice::from_ref(&commit_hash)).unwrap();
        let closure_all = collect_closure(&store, &[]).unwrap();
        assert_eq!(closure_explicit, closure_all);
    }

    #[test]
    fn collect_closure_xattrs_link_hash_sharing() {
        // Bare-split-xattrs: a .file and its .file-xattrs-link share the same
        // 64-hex name. Walking records the file hash; the pipeline keeps the
        // link when its hash is in the set. Prove the shared hash is present.
        let tree_hash = cycle_test_hash("c1");
        let meta_hash = cycle_test_hash("c2");
        let shared_hash = cycle_test_hash("f1");
        let commit_hash = cycle_test_hash("c3");

        let dirtree = encode_dir_tree(vec![("myfile", &shared_hash)], vec![]);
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
        store.insert(
            ObjectId::new(ObjectKind::File, shared_hash.clone()),
            Object {
                data: Arc::from(b"file content\n".as_slice().to_vec().into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::FileXattrsLink, shared_hash.clone()),
            Object {
                data: Arc::from(b"xattrs content\n".as_slice().to_vec().into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );

        let closure = collect_closure(&store, std::slice::from_ref(&commit_hash)).unwrap();
        assert!(
            closure.contains(&shared_hash),
            "shared hash {shared_hash} must be in closure, got {:?}",
            closure
        );
        // Also check the dirtree/dirmeta/commit themselves are present.
        assert!(closure.contains(&tree_hash));
        assert!(closure.contains(&meta_hash));
        assert!(closure.contains(&commit_hash));
    }
}

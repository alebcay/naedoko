//! Commit selection: picks the newest commit by timestamp.

use crate::parse::parse_commit;
use crate::store::{ObjectKind, ObjectStore};
use crate::{OstreeError, decompress_object};

/// Picks the newest commit in the store by timestamp.
///
/// Ties resolve to the lexicographically smaller hash.
///
/// # Errors
///
/// Returns an error if the store has no commits or if a commit cannot be
/// decompressed or parsed.
pub fn select_commit(store: &ObjectStore) -> Result<String, OstreeError> {
    let mut best_hash: Option<String> = None;
    // Go compares through time.Unix(int64(ts), 0): a timestamp >= 2^63
    // wraps negative and sorts as an older commit. Compare through the
    // same i64 conversion so hostile timestamps select the same commit
    // as the Go tool.
    let mut best_time: i64 = 0;

    let mut found = false;
    for (id, obj) in store.iter() {
        if id.kind != ObjectKind::Commit {
            continue;
        }
        found = true;
        let content = decompress_object(&obj.data).map_err(|e| OstreeError::DecompressCommit {
            hash: id.hash.clone(),
            source: Box::new(e),
        })?;
        let info = parse_commit(&content).map_err(|e| OstreeError::ParseCommit {
            hash: id.hash.clone(),
            source: Box::new(e),
        })?;
        let ts = info.timestamp as i64;
        match &best_hash {
            None => {
                best_hash = Some(id.hash.clone());
                best_time = ts;
            }
            Some(current_best) => {
                if ts > best_time || (ts == best_time && id.hash < *current_best) {
                    best_hash = Some(id.hash.clone());
                    best_time = ts;
                }
            }
        }
    }

    if !found {
        return Err(OstreeError::NoCommitObjects);
    }

    best_hash.ok_or(OstreeError::NoCommitObjects)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::store::{Object, ObjectId, ObjectKind, ObjectStore, RepoMode};
    use naedoko_gvariant::{Type, Value, encode};
    use std::sync::Arc;

    fn make_commit(ts: u64) -> Vec<u8> {
        let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();
        let dict = Value::Array {
            element: Type::parse("{sv}").unwrap(),
            items: vec![Value::DictEntry(
                Box::new(Value::Str("version")),
                Box::new(Value::Variant(Box::new(Value::Str("1.0")))),
            )],
        };
        let tree_bytes = vec![0xaa; 32];
        let meta_bytes = vec![0xbb; 32];
        let value = Value::Tuple(vec![
            dict,
            Value::Bytes(&[]),
            Value::Array {
                element: Type::parse("(say)").unwrap(),
                items: Vec::new(),
            },
            Value::Str(""),
            Value::Str(""),
            Value::Uint64(ts.to_be_bytes()),
            Value::Bytes(&tree_bytes),
            Value::Bytes(&meta_bytes),
        ]);
        encode(&ty, &value).unwrap()
    }

    #[test]
    fn select_commit_picks_newest() {
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        for (hash, ts) in [
            ("oldcommit", 0x0101010101010101u64),
            ("newcommit", 0x2222222222222222u64),
            ("midcommit", 0x1111111111111111u64),
        ] {
            store.insert(
                ObjectId::new(ObjectKind::Commit, hash.to_string()),
                Object {
                    data: Arc::from(make_commit(ts).into_boxed_slice()),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    symlink: None,
                    is_symlink: false,
                },
            );
        }
        let got = select_commit(&store).unwrap();
        assert_eq!(got, "newcommit");
    }

    #[test]
    fn select_commit_tie_break_lexicographically_smaller() {
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        let ts = 0x1111111111111111u64;
        store.insert(
            ObjectId::new(ObjectKind::Commit, "b_commit".to_string()),
            Object {
                data: Arc::from(make_commit(ts).into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        store.insert(
            ObjectId::new(ObjectKind::Commit, "a_commit".to_string()),
            Object {
                data: Arc::from(make_commit(ts).into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        let got = select_commit(&store).unwrap();
        assert_eq!(got, "a_commit");
    }

    #[test]
    fn select_commit_empty() {
        let store = ObjectStore::new();
        let err = select_commit(&store).unwrap_err();
        assert!(!err.to_string().is_empty());
        // Should contain the Go message substring
        assert!(err.to_string().contains("no .commit objects"));
    }

    #[test]
    fn select_commit_hostile_timestamp_wraps_like_go() {
        // Go converts through time.Unix(int64(ts), 0), so a timestamp
        // >= 2^63 wraps negative and sorts as an older commit. A junk
        // commit carrying such a timestamp must not outrank a real one.
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        for (hash, ts) in [
            ("realcommit", 1_000u64),
            ("zzz_junk_max", u64::MAX),
            ("aaa_junk_2p63", 1u64 << 63),
        ] {
            store.insert(
                ObjectId::new(ObjectKind::Commit, hash.to_string()),
                Object {
                    data: Arc::from(make_commit(ts).into_boxed_slice()),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    symlink: None,
                    is_symlink: false,
                },
            );
        }
        let got = select_commit(&store).unwrap();
        assert_eq!(got, "realcommit");
    }

    #[test]
    fn select_commit_corrupt() {
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        store.insert(
            ObjectId::new(ObjectKind::Commit, "bad".to_string()),
            Object {
                data: Arc::from(vec![0xde, 0xad].into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        let err = select_commit(&store).unwrap_err();
        assert!(!err.to_string().is_empty());
        // Decompression or parse failure should name the hash
        assert!(err.to_string().contains("bad"));
    }

    #[test]
    fn select_commit_decompress_failure_named() {
        // Store a commit with zlib magic but truncated data to trigger decompress failure
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("archive-z2")); // non-bare, but select_commit decompresses regardless via decompress_object
        // Create a zlib header but invalid stream: 0x78 0x9c is common zlib magic
        let bad_zlib: Vec<u8> = vec![0x78, 0x9c, 0xde, 0xad, 0xbe, 0xef];
        store.insert(
            ObjectId::new(ObjectKind::Commit, "badzlib".to_string()),
            Object {
                data: Arc::from(bad_zlib.into_boxed_slice()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                symlink: None,
                is_symlink: false,
            },
        );
        let err = select_commit(&store).unwrap_err();
        assert!(err.to_string().contains("badzlib"));
    }
}

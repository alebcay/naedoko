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
    // Go compares through time.Unix(int64(ts), 0): a timestamp >= 2^63
    // wraps negative and sorts as an older commit. Compare through the
    // same i64 conversion so hostile timestamps select the same commit
    // as the Go tool.
    let mut best: Option<(String, i64)> = None;
    for (id, obj) in store.iter().filter(|(id, _)| id.kind == ObjectKind::Commit) {
        let content = decompress_object(&obj.data).map_err(|e| OstreeError::DecompressCommit {
            hash: id.hash.clone(),
            source: Box::new(e),
        })?;
        let info = parse_commit(&content).map_err(|e| OstreeError::ParseCommit {
            hash: id.hash.clone(),
            source: Box::new(e),
        })?;
        let ts = info.timestamp as i64;
        let take = match &best {
            None => true,
            Some((hash, time)) => ts > *time || (ts == *time && id.hash < *hash),
        };
        if take {
            best = Some((id.hash.clone(), ts));
        }
    }
    best.map(|(hash, _)| hash)
        .ok_or(OstreeError::NoCommitObjects)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::store::{ObjectId, ObjectKind, ObjectStore, RepoMode};
    use crate::testutil::{encode_commit, test_object};

    fn make_commit(ts: u64) -> Vec<u8> {
        encode_commit(&hex::encode([0xaa; 32]), &hex::encode([0xbb; 32]), ts)
    }

    fn insert_commit(store: &mut ObjectStore, hash: &str, data: Vec<u8>) {
        store.insert(
            ObjectId::new(ObjectKind::Commit, hash.to_string()),
            test_object(data),
        );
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
            insert_commit(&mut store, hash, make_commit(ts));
        }
        let got = select_commit(&store).unwrap();
        assert_eq!(got, "newcommit");
    }

    #[test]
    fn select_commit_tie_break_lexicographically_smaller() {
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        let ts = 0x1111111111111111u64;
        insert_commit(&mut store, "b_commit", make_commit(ts));
        insert_commit(&mut store, "a_commit", make_commit(ts));
        let got = select_commit(&store).unwrap();
        assert_eq!(got, "a_commit");
    }

    #[test]
    fn select_commit_empty() {
        let store = ObjectStore::new();
        let err = select_commit(&store).unwrap_err();
        assert!(matches!(err, OstreeError::NoCommitObjects), "got {err:?}");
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
            insert_commit(&mut store, hash, make_commit(ts));
        }
        let got = select_commit(&store).unwrap();
        assert_eq!(got, "realcommit");
    }

    #[test]
    fn select_commit_corrupt() {
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare"));
        insert_commit(&mut store, "bad", vec![0xde, 0xad]);
        let err = select_commit(&store).unwrap_err();
        assert!(
            matches!(&err, OstreeError::ParseCommit { hash, .. } if hash == "bad"),
            "got {err:?}"
        );
    }

    #[test]
    fn select_commit_decompress_failure_named() {
        // Store a commit with zlib magic but truncated data to trigger decompress failure
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("archive-z2")); // non-bare, but select_commit decompresses regardless via decompress_object
        // Create a zlib header but invalid stream: 0x78 0x9c is common zlib magic
        let bad_zlib: Vec<u8> = vec![0x78, 0x9c, 0xde, 0xad, 0xbe, 0xef];
        insert_commit(&mut store, "badzlib", bad_zlib);
        let err = select_commit(&store).unwrap_err();
        assert!(
            matches!(&err, OstreeError::DecompressCommit { hash, .. } if hash == "badzlib"),
            "got {err:?}"
        );
    }
}

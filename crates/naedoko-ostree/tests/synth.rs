//! Synthesis tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use naedoko_ostree::OstreeError;
use naedoko_ostree::synth::{
    SynthCommitInput, SynthDirEntry, SynthFileEntry, SynthOptions, SynthRelatedEntry, synth_commit,
    synth_dir_tree, synth_file_checksum, synth_xattrs_link, synthesize_repo,
};
use naedoko_stage::Tree;

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

// Golden constants from internal/testutil/golden/golden.go
const FILE_HEADER_REG_CHECKSUM: &str =
    "7c491fb7c368485e746601b12f1c5c8953466258c9489d4b8e34b6e37d8350e3";
const FILE_HEADER_SYMLINK_CHECKSUM: &str =
    "6360016f3a20ca5457979a73868a63a1c93b718af9f5883dde70ada44d4a94cd";
const XATTRS_LINK_ATXT: &str =
    "73656375726974792e73656c696e75780073797374656d5f753a6f626a6563745f723a7573725f743a733000112d";
const FILE_HASH_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[test]
fn synth_xattrs_link_empty() {
    let got = synth_xattrs_link(&BTreeMap::new());
    assert_eq!(
        got.len(),
        0,
        "empty xattrs serialize to {} bytes, want 0",
        got.len()
    );
}

#[test]
fn synth_xattrs_link_sorted_by_name() {
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:usr_t:s0\0".to_vec(),
    );
    xattrs.insert("security.capability".to_string(), vec![1, 2, 3]);
    let got = synth_xattrs_link(&xattrs);
    assert!(
        got.starts_with(b"security.capability\0"),
        "xattrs not sorted by name: {:x?}",
        got
    );
    assert!(
        got.windows(b"security.selinux\0".len())
            .any(|w| w == b"security.selinux\0"),
        "second xattr missing: {:x?}",
        got
    );
}

#[test]
fn synth_dir_tree_preserves_entry_order() {
    let got = synth_dir_tree(
        &[
            SynthFileEntry {
                name: "z".to_string(),
                checksum: FILE_HASH_EMPTY.to_string(),
            },
            SynthFileEntry {
                name: "a".to_string(),
                checksum: FILE_HASH_EMPTY.to_string(),
            },
        ],
        &[],
    )
    .unwrap();
    let entries = naedoko_ostree::parse_dir_tree(&got).unwrap();
    assert_eq!(entries[0].name, "z");
    assert_eq!(entries[1].name, "a");
}

#[test]
fn synth_file_checksum_golden() {
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:usr_t:s0\0".to_vec(),
    );
    let got = synth_file_checksum(0, 0, 0o100644, None, &xattrs, b"hello from a.txt\n");
    assert_eq!(
        got, FILE_HEADER_REG_CHECKSUM,
        "file checksum = {}, want {} (golden)",
        got, FILE_HEADER_REG_CHECKSUM
    );

    let got2 = synth_file_checksum(0, 0, 0o120777, Some("etc/passwd"), &BTreeMap::new(), &[]);
    assert_eq!(
        got2, FILE_HEADER_SYMLINK_CHECKSUM,
        "symlink checksum = {}, want {} (golden)",
        got2, FILE_HEADER_SYMLINK_CHECKSUM
    );
}

#[test]
fn synth_file_checksum_matches_reference_repo_vector() {
    // Vector: 57-byte xattrs link parsed via ParseXattrsLink
    let link_hex = "73656375726974792e73656c696e75780073797374656d5f753a6f626a6563745f723a6d6f64756c65735f6f626a6563745f743a7330001138";
    let link_bytes = hex_bytes(link_hex);
    let xa = naedoko_ostree::parse_xattrs_link(&link_bytes).unwrap();
    let a = synth_file_checksum(0, 0, 0o100644, None, &xa, b"payload");
    let b = synth_file_checksum(0, 0, 0o100755, None, &xa, b"payload");
    assert_ne!(a, b, "checksum ignores the mode bits");
    let c = synth_file_checksum(0, 0, 0o100644, None, &xa, b"payload2");
    assert_ne!(a, c, "checksum ignores the content");
    let mut other_xa = BTreeMap::new();
    other_xa.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:other_t:s0\0".to_vec(),
    );
    let d = synth_file_checksum(0, 0, 0o100644, None, &other_xa, b"payload");
    assert_ne!(a, d, "checksum ignores the xattrs");
    let e = synth_file_checksum(1000, 0, 0o100644, None, &xa, b"payload");
    assert_ne!(a, e, "checksum ignores the uid");
}

fn build_synth_tree() -> Tree {
    let mut tree = Tree::new();
    let selinux = |v: &str| {
        let mut m = BTreeMap::new();
        m.insert("security.selinux".to_string(), v.as_bytes().to_vec());
        m
    };
    tree.add_directory("/etc", 0o750, 0, 0, selinux("system_u:object_r:etc_t:s0\0"))
        .unwrap();
    tree.add_file(
        "/etc/passwd",
        Arc::from(b"root:x:0:0:root:/root:/bin/bash\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory("/empty", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/a.txt",
        Arc::from(b"hello from a.txt\n".as_slice()),
        0o644,
        0,
        0,
        selinux("system_u:object_r:usr_t:s0\0"),
        None,
    )
    .unwrap();
    tree.add_symlink("/link.txt", "a.txt", 0, 0, BTreeMap::new(), None)
        .unwrap();
    tree
}

#[test]
fn synthesize_repo_objects() {
    let tree = build_synth_tree();
    let opts = SynthOptions {
        subject: "synth test".to_string(),
        body: String::new(),
        timestamp: 0,
        metadata: Vec::new(),
    };
    let repo = synthesize_repo(&tree, &opts).unwrap();
    assert!(!repo.commit.is_empty(), "empty commit checksum");

    // Deterministic: a second run reproduces every checksum.
    let repo2 = synthesize_repo(&tree, &opts).unwrap();
    assert_eq!(repo2.commit, repo.commit, "commit not deterministic");
    assert_eq!(
        repo2.objects.len(),
        repo.objects.len(),
        "object count not deterministic"
    );

    // /a.txt carries the golden file checksum
    let mut xa = BTreeMap::new();
    xa.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:usr_t:s0\0".to_vec(),
    );
    let a_checksum = synth_file_checksum(0, 0, 0o100644, None, &xa, b"hello from a.txt\n");
    assert_eq!(
        a_checksum, FILE_HEADER_REG_CHECKSUM,
        "/a.txt checksum {} != golden {}",
        a_checksum, FILE_HEADER_REG_CHECKSUM
    );

    let mut by_key = BTreeMap::new();
    for o in &repo.objects {
        by_key.insert(format!("{}|{:?}", o.hash, o.kind), o);
    }

    // Helper to find object
    let find = |hash: &str, kind: naedoko_ostree::ObjectKind| {
        by_key.get(&format!("{}|{:?}", hash, kind)).copied()
    };

    // /a.txt .file
    let file_obj =
        find(&a_checksum, naedoko_ostree::ObjectKind::File).expect("/a.txt .file object missing");
    match &file_obj.body {
        naedoko_ostree::synth::SynthBody::File { data, mode } => {
            assert_eq!(data.as_ref(), b"hello from a.txt\n");
            assert_eq!(*mode, 0o644);
        }
        _ => panic!("/a.txt .file body mismatch: {:?}", file_obj.body),
    }

    // Every file gets an xattrs-link under its own checksum
    let link_obj = find(&a_checksum, naedoko_ostree::ObjectKind::FileXattrsLink)
        .expect("/a.txt xattrs-link missing");
    match &link_obj.body {
        naedoko_ostree::synth::SynthBody::Metadata(data) => {
            assert_eq!(hex::encode(data.as_ref()), XATTRS_LINK_ATXT);
        }
        _ => panic!("xattrs-link body mismatch"),
    }

    // Symlink object
    let sym_checksum = synth_file_checksum(0, 0, 0o120777, Some("a.txt"), &BTreeMap::new(), &[]);
    let sym_obj = find(&sym_checksum, naedoko_ostree::ObjectKind::File)
        .expect("symlink .file object missing");
    match &sym_obj.body {
        naedoko_ostree::synth::SynthBody::Symlink { target } => {
            assert_eq!(target, "a.txt");
        }
        _ => panic!("symlink body mismatch: {:?}", sym_obj.body),
    }

    // Metadata objects: /etc dirmeta matches golden
    const DIR_META_ETC_HASH: &str =
        "7782de1155d1ff7bb505f54018dea4a6c0ca026a2504d7a83a61244ada406202";
    let etc_meta = find(DIR_META_ETC_HASH, naedoko_ostree::ObjectKind::DirMeta);
    assert!(etc_meta.is_some(), "/etc dirmeta missing (golden hash)");

    // Object counts
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for obj in &repo.objects {
        let k = format!("{:?}", obj.kind);
        *kinds.entry(k).or_default() += 1;
    }
    assert_eq!(
        kinds.get(&format!("{:?}", naedoko_ostree::ObjectKind::Commit)),
        Some(&1),
        ".commit count"
    );
    assert_eq!(
        kinds.get(&format!("{:?}", naedoko_ostree::ObjectKind::DirMeta)),
        Some(&2),
        ".dirmeta count dedup"
    );
    assert_eq!(
        kinds.get(&format!("{:?}", naedoko_ostree::ObjectKind::DirTree)),
        Some(&3),
        ".dirtree count"
    );
    assert_eq!(
        kinds.get(&format!("{:?}", naedoko_ostree::ObjectKind::File)),
        Some(&3),
        ".file count"
    );
    assert_eq!(
        kinds.get(&format!("{:?}", naedoko_ostree::ObjectKind::FileXattrsLink)),
        Some(&3),
        ".file-xattrs-link count"
    );
}

#[test]
fn synth_dir_tree_rejects_malformed_checksums() {
    // Go's checksumBytes returned nil and the encoder silently wrote an
    // empty ay member; Rust fails loudly (recorded divergence).
    let err = synth_dir_tree(
        &[SynthFileEntry {
            name: "a".to_string(),
            checksum: "zz".to_string(),
        }],
        &[],
    )
    .unwrap_err();
    assert!(
        matches!(&err, OstreeError::InvalidChecksum { what } if *what == "dirtree file checksum"),
        "got {err:?}"
    );

    let err = synth_dir_tree(
        &[],
        &[SynthDirEntry {
            name: "d".to_string(),
            tree_checksum: String::new(),
            meta_checksum: FILE_HASH_EMPTY.to_string(),
        }],
    )
    .unwrap_err();
    assert!(
        matches!(&err, OstreeError::InvalidChecksum { what } if *what == "dirtree dir tree checksum"),
        "got {err:?}"
    );

    let err = synth_dir_tree(
        &[],
        &[SynthDirEntry {
            name: "d".to_string(),
            tree_checksum: FILE_HASH_EMPTY.to_string(),
            meta_checksum: "not-hex!".to_string(),
        }],
    )
    .unwrap_err();
    assert!(
        matches!(&err, OstreeError::InvalidChecksum { what } if *what == "dirtree dir meta checksum"),
        "got {err:?}"
    );
}

#[test]
fn synth_commit_rejects_malformed_related_checksum() {
    let err = synth_commit(&SynthCommitInput {
        metadata: Vec::new(),
        parent: None,
        related: vec![SynthRelatedEntry {
            key: "ref".to_string(),
            checksum: String::new(),
        }],
        subject: String::new(),
        body: String::new(),
        timestamp: 0,
        tree_checksum: FILE_HASH_EMPTY.to_string(),
        meta_checksum: FILE_HASH_EMPTY.to_string(),
    })
    .unwrap_err();
    assert!(
        matches!(&err, OstreeError::InvalidChecksum { what } if *what == "commit related checksum"),
        "got {err:?}"
    );
}

#[test]
fn synthesize_repo_deep_stage_tree_completes() {
    // Go's growable goroutine stacks synthesize a stage tree of this
    // depth; a fixed Rust thread stack cannot (the recursive form
    // aborted the libtest harness below 1,000 levels). The synthesizer
    // must complete the same input instead of aborting the process.
    // The long-path stage-tree work makes this pin take tens of
    // seconds in debug builds.
    let depth = 14_000;
    let mut tree = Tree::new();
    let mut path = String::new();
    for _ in 0..depth {
        path.push_str("/d");
        tree.add_directory(&path, 0o755, 0, 0, BTreeMap::new())
            .unwrap();
    }
    let opts = SynthOptions {
        subject: "deep".to_string(),
        body: String::new(),
        timestamp: 0,
        metadata: Vec::new(),
    };
    let repo = synthesize_repo(&tree, &opts).unwrap();

    // Every level's dirtree is distinct (each references the next), so
    // the repo carries one dirtree per level plus the root's.
    let dirtrees = repo
        .objects
        .iter()
        .filter(|o| o.kind == naedoko_ostree::ObjectKind::DirTree)
        .count();
    assert_eq!(dirtrees, depth + 1);
    assert!(!repo.commit.is_empty());
}

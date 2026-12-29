//! The writer-side derivation: the tree the writer builds from a
//! scenario manifest, mirroring the expected oracle.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use super::expected::SELINUX_LABEL;
use super::{Manifest, Sparse, SparseContent};
use naedoko_ext4::XattrList;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, SymlinkSpec};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The harness's view of a writable tree.
pub struct WritableTree {
    /// The root directory spec.
    pub root: DirSpec,
    /// The entries below the root, each with its absolute path.
    pub entries: Vec<(String, Entry)>,
    /// The hardlink groups: each vec holds the member paths of one
    /// group, the first being the representative entry.
    pub hardlinks: Vec<Vec<String>>,
}

/// One writable entry below the root.
pub enum Entry {
    /// A directory.
    Dir(DirSpec),
    /// A regular file.
    File(FileSpec),
    /// A symlink.
    Symlink(SymlinkSpec),
}

/// Derives the writable tree of the scenario named `name`.
///
/// The staging rules mirror `expected.rs` exactly: git's mode rules
/// (0644 files, 0755 directories, 0777 symlinks), root:root, the
/// staging selinux label on every staged path, `[[override]]`
/// modes/uid/gid, `[[xattr]]` records, `[[sparse]]` runs as
/// `FileContent` runs, `[[symlink]]` pattern targets, `[[hardlink]]`
/// groups. `lost+found` never appears.
pub fn writable_tree(manifest: &Manifest, name: &str) -> WritableTree {
    let scenario = scenario_dir(name);

    let mut drafts: BTreeMap<String, Draft> = BTreeMap::new();
    stage(&mut drafts, "/".to_string(), Draft::directory());
    stage_tree(&scenario.join("tree"), "/", &mut drafts);
    for record in &manifest.sparse {
        let content = sparse_content(&scenario, record);
        stage(&mut drafts, record.path.clone(), Draft::file(content));
    }
    for record in &manifest.symlinks {
        let target = repeat_to(&record.pattern, record.length);
        stage(&mut drafts, record.path.clone(), Draft::symlink(target));
    }

    let mut group_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for group in &manifest.hardlinks {
        for path in &group.paths {
            group_of
                .entry(path.clone())
                .or_default()
                .extend(group.paths.iter().cloned());
        }
    }

    let members: BTreeSet<String> = manifest
        .hardlinks
        .iter()
        .flat_map(|g| g.paths.iter().skip(1).cloned())
        .collect();

    for record in &manifest.overrides {
        let paths = group_of
            .get(&record.path)
            .cloned()
            .unwrap_or_else(|| vec![record.path.clone()]);
        for path in &paths {
            let draft = drafts
                .get_mut(path)
                .unwrap_or_else(|| panic!("the override names no staged path: {path}"));
            draft.mode = (draft.mode & !0o777) | record.mode;
            draft.uid = record.uid;
            draft.gid = record.gid;
        }
    }

    let root_draft = drafts
        .get("/")
        .unwrap_or_else(|| panic!("the writable tree must have a root"))
        .clone();
    let root_xattrs = expected_xattrs(manifest, "/", &group_of);
    let root = DirSpec {
        mode: root_draft.mode & 0o777,
        uid: root_draft.uid,
        gid: root_draft.gid,
        xattrs: root_xattrs,
    };

    let mut entries: Vec<(String, Entry)> = Vec::new();
    for (path, draft) in &drafts {
        if path == "/" {
            continue;
        }
        if members.contains(path) {
            continue;
        }
        let xattrs = expected_xattrs(manifest, path, &group_of);
        let mode = draft.mode & 0o777;
        let entry = match &draft.kind {
            TreeKind::Directory => Entry::Dir(DirSpec {
                mode,
                uid: draft.uid,
                gid: draft.gid,
                xattrs,
            }),
            TreeKind::File { content } => {
                if let Some(sparse) = manifest.sparse.iter().find(|s| s.path == *path) {
                    let runs = sparse_runs(&scenario, sparse);
                    Entry::File(FileSpec {
                        mode,
                        uid: draft.uid,
                        gid: draft.gid,
                        xattrs,
                        content: FileContent {
                            size: sparse.size,
                            runs,
                        },
                    })
                } else {
                    Entry::File(FileSpec {
                        mode,
                        uid: draft.uid,
                        gid: draft.gid,
                        xattrs,
                        content: FileContent {
                            size: content.len() as u64,
                            runs: vec![(0, content.clone().into())],
                        },
                    })
                }
            }
            TreeKind::Symlink { target } => Entry::Symlink(SymlinkSpec {
                mode,
                uid: draft.uid,
                gid: draft.gid,
                xattrs,
                target: target.clone(),
            }),
        };
        entries.push((path.clone(), entry));
    }

    let hardlinks: Vec<Vec<String>> = manifest.hardlinks.iter().map(|g| g.paths.clone()).collect();

    WritableTree {
        root,
        entries,
        hardlinks,
    }
}

#[derive(Clone)]
struct Draft {
    kind: TreeKind,
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Clone)]
enum TreeKind {
    Directory,
    File { content: Vec<u8> },
    Symlink { target: String },
}

impl Draft {
    fn directory() -> Draft {
        Draft {
            kind: TreeKind::Directory,
            mode: 0o040755,
            uid: 0,
            gid: 0,
        }
    }

    fn file(content: Vec<u8>) -> Draft {
        Draft {
            kind: TreeKind::File { content },
            mode: 0o100644,
            uid: 0,
            gid: 0,
        }
    }

    fn symlink(target: String) -> Draft {
        Draft {
            kind: TreeKind::Symlink { target },
            mode: 0o120777,
            uid: 0,
            gid: 0,
        }
    }
}

fn stage(drafts: &mut BTreeMap<String, Draft>, path: String, draft: Draft) {
    assert!(
        drafts.insert(path.clone(), draft).is_none(),
        "the scenario stages {path} twice"
    );
}

fn stage_tree(dir: &Path, path: &str, drafts: &mut BTreeMap<String, Draft>) {
    let names = read_tree_names(dir);
    for name in names {
        if name == ".gitkeep" {
            continue;
        }
        let child = format!("{}/{name}", path.trim_end_matches('/'));
        let full = dir.join(&name);
        let meta = std::fs::symlink_metadata(&full)
            .unwrap_or_else(|e| panic!("stat {}: {e}", full.display()));
        if meta.is_symlink() {
            let target = std::fs::read_link(&full)
                .unwrap_or_else(|e| panic!("read {}: {e}", full.display()));
            let bytes = target.as_os_str().as_encoded_bytes().to_vec();
            let target = String::from_utf8(bytes)
                .unwrap_or_else(|_| panic!("the symlink target of {child} is not UTF-8"))
                .replace('\\', "/");
            stage(drafts, child, Draft::symlink(target));
        } else if meta.is_dir() {
            stage(drafts, child.clone(), Draft::directory());
            stage_tree(&full, &child, drafts);
        } else {
            let content =
                std::fs::read(&full).unwrap_or_else(|e| panic!("read {}: {e}", full.display()));
            stage(drafts, child, Draft::file(content));
        }
    }
}

fn read_tree_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| {
            let name = entry
                .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
                .file_name();
            name.to_str()
                .unwrap_or_else(|| panic!("the tree name {name:?} is not UTF-8"))
                .to_string()
        })
        .collect();
    names.sort();
    names
}

fn sparse_content(scenario: &Path, record: &Sparse) -> Vec<u8> {
    let size = usize::try_from(record.size)
        .unwrap_or_else(|_| panic!("the sparse size does not fit the host: {}", record.size));
    let mut content = vec![0u8; size];
    for run in &record.runs {
        let bytes = match &run.content {
            SparseContent::Pattern(pattern) => repeat_to(pattern, run.length).into_bytes(),
            SparseContent::Source(source) => {
                let path = scenario.join("tree").join(source);
                std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
            }
        };
        let offset = usize::try_from(run.offset).unwrap();
        let length = usize::try_from(run.length).unwrap();
        assert_eq!(
            bytes.len(),
            length,
            "the sparse run at {offset} of {} must hold exactly its length",
            record.path
        );
        content[offset..offset + length].copy_from_slice(&bytes);
    }
    content
}

fn sparse_runs(scenario: &Path, record: &Sparse) -> Vec<(u64, std::sync::Arc<[u8]>)> {
    let mut runs = Vec::new();
    for run in &record.runs {
        let bytes = match &run.content {
            SparseContent::Pattern(pattern) => repeat_to(pattern, run.length).into_bytes(),
            SparseContent::Source(source) => {
                let path = scenario.join("tree").join(source);
                let data =
                    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
                assert_eq!(
                    data.len() as u64,
                    run.length,
                    "the sparse source {} must equal its run length",
                    source
                );
                data
            }
        };
        runs.push((run.offset, bytes.into()));
    }
    runs
}

fn repeat_to(pattern: &str, len: u64) -> String {
    let len = usize::try_from(len).unwrap();
    let mut out = String::with_capacity(len);
    while out.len() < len {
        out.push_str(pattern);
    }
    out.truncate(len);
    out
}

fn expected_xattrs(
    manifest: &Manifest,
    path: &str,
    group_of: &BTreeMap<String, Vec<String>>,
) -> XattrList {
    let mut list: XattrList = Vec::new();
    // lost+found never appears in writer drafts, so this matches
    // expected.rs without an explicit LOST_FOUND exclusion.
    let is_symlink = manifest.symlinks.iter().any(|s| s.path == path);
    if !is_symlink {
        list.push((b"security.selinux".to_vec(), SELINUX_LABEL.to_vec()));
    }
    let mut paths: Vec<&str> = vec![path];
    if let Some(group) = group_of.get(path) {
        paths.extend(group.iter().map(String::as_str));
    }
    for record_path in paths {
        for record in &manifest.xattrs {
            if record.path != record_path {
                continue;
            }
            let name = record.name.as_bytes().to_vec();
            let value = record.value.clone();
            let existing = list.iter().position(|(existing, _)| *existing == name);
            match existing {
                Some(at) => list[at].1 = value,
                None => list.push((name, value)),
            }
        }
    }
    list
}

fn scenario_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/scenarios")
        .join(name)
}

//! The round-trip oracle: the expected tree of a scenario, derived
//! from its manifest and committed `tree/`.
//!
//! The harness compiles into every test binary, and each binary uses a
//! subset of it, so an unused derivation here is expected and allowed.
//! The rules mirror the generator's pipeline (`hack/ext4-gen.sh`): what
//! the derivation says is what the staging container packed.

#![allow(dead_code)]

use super::{Manifest, Sparse, SparseContent, load_manifest, scenario_dir};
use naedoko_ext4::{TreeEntry, TreeKind, XattrList};
use std::collections::BTreeMap;
use std::path::Path;

/// The security.selinux label the staging container puts on every
/// staged path: `system_u:object_r:container_file_t:s0:c1022,c1023`
/// plus the trailing NUL, 50 bytes.
///
/// The generator copies the committed tree into the container and
/// mke2fs -d packs each staged path with the label it carries, so
/// every file, directory and symlink the staging pass touched holds
/// these bytes. The xattrs and hardlinks manifests pin the label
/// through their [[xattr]] records, and the committed fixtures of the
/// other scenarios carry it from staging, which the round trip
/// proves.
pub const SELINUX_LABEL: &[u8] = b"system_u:object_r:container_file_t:s0:c1022,c1023\0";

/// The label's name.
const SELINUX_NAME: &[u8] = b"security.selinux";

/// The root's image path.
const ROOT: &str = "/";

/// lost+found's image path.
const LOST_FOUND: &str = "/lost+found";

/// Derives the expected `Vec<TreeEntry>` of the scenario named `name`:
/// the tree its image was built from, in the order `extract_tree`
/// returns.
///
/// The manifest and the committed `tree/` are the oracle. The
/// generator stages the tree (dropping `.gitkeep` markers, chowning to
/// root), mke2fs packs it plus `lost+found`, and the manifest's
/// `[[sparse]]`, `[[symlink]]`, `[[hardlink]]`, `[[override]]` and
/// `[[xattr]]` records add what neither can express. Every rule below
/// mirrors one step of that pipeline:
///
/// - The root and `lost+found` exist in every image. The root is the
///   staging directory itself, a 0755 directory whose attributes come
///   from staging. mke2fs builds `lost+found` itself, a 0700 directory
///   with no attributes.
/// - Every staged path holds the mode git can express in a checkout
///   that the staging pipeline packs unchanged: 0644 files, 0755
///   directories, 0777 symlinks. No scenario tree commits an
///   executable bit.
/// - A directory's link count is 2 plus its subdirectories: its own
///   dot, its entry in the parent, and one dotdot per subdirectory.
///   Every other path sits at 1, or at its hardlink group's size.
/// - A `[[hardlink]]` group shares one inode: every member carries the
///   first path's entry, at the group's size as its link count.
/// - A `[[sparse]]` path is a file of the declared size whose runs
///   replace zero ranges; a `[[symlink]]` path is a symlink whose
///   target repeats the pattern to the length. Both are written by the
///   generator after staging, so the symlink carries no staging label.
/// - An `[[override]]` record replaces the permission bits and owner
///   of its path, and of every path sharing its inode.
/// - A staged path carries the container's security.selinux label; a
///   `[[xattr]]` record then applies as `ea_set` applied it: a name
///   that exists is rewritten in place, a new name is appended.
pub fn expected_tree(name: &str) -> Vec<TreeEntry> {
    let manifest = load_manifest(name);
    let scenario = scenario_dir(name);

    // Every path the image holds, with its kind and mode.
    let mut drafts: BTreeMap<String, Draft> = BTreeMap::new();
    stage(&mut drafts, ROOT.to_string(), Draft::directory());
    stage(&mut drafts, LOST_FOUND.to_string(), Draft::lost_found());
    stage_tree(&scenario.join("tree"), ROOT, &mut drafts);
    for record in &manifest.sparse {
        let content = sparse_content(&scenario, record);
        stage(&mut drafts, record.path.clone(), Draft::file(content));
    }
    for record in &manifest.symlinks {
        let target = repeat_to(&record.pattern, record.length);
        stage(&mut drafts, record.path.clone(), Draft::symlink(target));
    }

    // The hardlink groups. Every member is another name for the first
    // path's inode, so it carries the first path's draft, and the
    // group's size becomes every member's link count.
    let mut group_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for group in &manifest.hardlinks {
        let source = drafts
            .get(&group.paths[0])
            .unwrap_or_else(|| {
                panic!(
                    "the hardlink group names no staged source: {}",
                    group.paths[0]
                )
            })
            .clone();
        for member in &group.paths[1..] {
            stage(&mut drafts, member.clone(), source.clone());
        }
        for path in &group.paths {
            group_of
                .entry(path.clone())
                .or_default()
                .extend(group.paths.iter().cloned());
        }
    }

    // The overrides. The generator's sif fixup resolves the path to
    // its inode, so a record on a hardlink group's member reaches
    // every member.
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

    // The link counts and the attributes need the full path set.
    let mut out = Vec::with_capacity(drafts.len());
    for (path, draft) in &drafts {
        let nlink = if matches!(draft.kind, TreeKind::Directory) {
            directory_nlink(&drafts, path)
        } else {
            group_of.get(path).map_or(1, |group| group.len() as u32)
        };
        let xattrs = expected_xattrs(&manifest, path, &group_of);
        out.push(TreeEntry {
            path: path.clone(),
            kind: draft.kind.clone(),
            mode: draft.mode,
            uid: draft.uid,
            gid: draft.gid,
            nlink,
            xattrs,
        });
    }
    out
}

/// One expected entry before link counts and attributes are derived.
#[derive(Clone)]
struct Draft {
    /// The entry's kind and payload.
    kind: TreeKind,
    /// The full mode: type bits from the kind, permission bits from
    /// the checkout or an override.
    mode: u32,
    /// The owner id.
    uid: u32,
    /// The group id.
    gid: u32,
}

impl Draft {
    /// A staged directory: git checks out 0755.
    fn directory() -> Draft {
        Draft {
            kind: TreeKind::Directory,
            mode: 0o040755,
            uid: 0,
            gid: 0,
        }
    }

    /// lost+found: mke2fs builds it 0700, owned by root.
    fn lost_found() -> Draft {
        Draft {
            kind: TreeKind::Directory,
            mode: 0o040700,
            uid: 0,
            gid: 0,
        }
    }

    /// A staged file: git checks out 0644.
    fn file(content: Vec<u8>) -> Draft {
        Draft {
            kind: TreeKind::File { content },
            mode: 0o100644,
            uid: 0,
            gid: 0,
        }
    }

    /// A staged symlink: the mode every creator writes, 0777.
    fn symlink(target: String) -> Draft {
        Draft {
            kind: TreeKind::Symlink { target },
            mode: 0o120777,
            uid: 0,
            gid: 0,
        }
    }
}

/// Stages one draft, refusing a path the scenario stages twice.
fn stage(drafts: &mut BTreeMap<String, Draft>, path: String, draft: Draft) {
    assert!(
        drafts.insert(path.clone(), draft).is_none(),
        "the scenario stages {path} twice"
    );
}

/// Stages the committed `tree/` at `path`: every file, directory and
/// symlink the generator copies into the image.
///
/// `.gitkeep` files only mark directories that git cannot hold empty;
/// the generator deletes them during staging, so the expected tree
/// drops them too. Symlinks need a checkout that creates them: the CI
/// operating systems all do (git enables its symlink support when
/// Windows Developer Mode is on, which the windows runners carry).
fn stage_tree(dir: &Path, path: &str, drafts: &mut BTreeMap<String, Draft>) {
    let names = read_tree_names(dir);
    for name in names {
        if name == ".gitkeep" {
            continue;
        }
        // The root is the only path that ends in a separator, so
        // trimming it joins both shapes: "/" + name and
        // "/a" + "/" + name.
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

/// Reads one tree directory's entry names, sorted, all UTF-8.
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

/// Materializes one sparse file: the declared size in zeros, with each
/// run written in. A pattern run repeats the pattern text to the run's
/// length; a source run copies a file under `tree/` whose size must
/// equal the run's length.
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

/// Repeats `pattern` up to `len` bytes: the recipe the generator uses
/// for pattern runs and slow-symlink targets.
fn repeat_to(pattern: &str, len: u64) -> String {
    let len = usize::try_from(len).unwrap();
    let mut out = String::with_capacity(len);
    while out.len() < len {
        out.push_str(pattern);
    }
    out.truncate(len);
    out
}

/// A directory's link count: its own dot, its entry in the parent, and
/// one dotdot per subdirectory
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>,
/// `i_links_count: Hard link count`).
fn directory_nlink(drafts: &BTreeMap<String, Draft>, path: &str) -> u32 {
    let prefix = format!("{}/", path.trim_end_matches('/'));
    let subdirs = drafts
        .iter()
        .filter(|(child, draft)| {
            matches!(draft.kind, TreeKind::Directory)
                && child.len() > prefix.len()
                && child.starts_with(&prefix)
                && !child[prefix.len()..].contains('/')
        })
        .count();
    2 + subdirs as u32
}

/// Derives one path's expected attributes.
///
/// Every staged path carries the container's security.selinux label;
/// `lost+found`, which mke2fs builds itself, and the `[[symlink]]`
/// fixups, which debugfs writes after packing, carry nothing. The
/// manifest's records then apply as `ea_set` applied them, and a
/// record on any path of a hardlink group reaches the shared inode,
/// so every member sees it.
fn expected_xattrs(
    manifest: &Manifest,
    path: &str,
    group_of: &BTreeMap<String, Vec<String>>,
) -> XattrList {
    let mut list: XattrList = Vec::new();
    let staged = path != LOST_FOUND && !manifest.symlinks.iter().any(|s| s.path == path);
    if staged {
        list.push((SELINUX_NAME.to_vec(), SELINUX_LABEL.to_vec()));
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

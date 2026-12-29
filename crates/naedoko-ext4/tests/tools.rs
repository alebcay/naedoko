//! External oracles: e2fsck and debugfs validate writer-built images.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use harness::writer_input::{Entry, writable_tree};
use naedoko_block::{BlockDevice, InMemory};
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams, SymlinkSpec};
use naedoko_ext4::{FileSystem, Inode};
use std::path::{Path, PathBuf};

#[allow(dead_code)]
const SCENARIOS: [&str; 12] = [
    "smoke",
    "dirs",
    "symlinks",
    "many-files",
    "xattrs",
    "hardlinks",
    "sparse",
    "bs-1k",
    "bs-2k",
    "inode-256",
    "no-64bit",
    "no-metacsum",
];

fn writer_params(
    manifest: &harness::Manifest,
    writable: &harness::writer_input::WritableTree,
) -> FormatParams {
    let ext64bit = !manifest.fs.features_off.iter().any(|f| f.name == "64bit");
    let metadata_csum = !manifest
        .fs
        .features_off
        .iter()
        .any(|f| f.name == "metadata_csum");
    let has_journal = manifest.fs.features.iter().any(|f| f.name == "has_journal")
        && !manifest
            .fs
            .features_off
            .iter()
            .any(|f| f.name == "has_journal");
    let inodes = (writable.entries.len() as u32).checked_add(64).unwrap();
    FormatParams {
        uuid: manifest.fs.uuid,
        blocks: manifest.fs.blocks,
        block_size: manifest.fs.block_size,
        inode_size: manifest.fs.inode_size,
        inodes: Some(inodes),
        volume_name: String::new(),
        ext64bit,
        metadata_csum,
        has_journal,
    }
}

fn build_image(name: &str) -> InMemory {
    let manifest = harness::load_manifest(name);
    let writable = writable_tree(&manifest, name);
    let params = writer_params(&manifest, &writable);
    let total = params
        .blocks
        .checked_mul(u64::from(params.block_size))
        .unwrap();
    let mut dev = InMemory::new(total).unwrap();
    let mut writer = naedoko_ext4::write::Writer::format(&mut dev, &params, writable.root).unwrap();

    let mut entries = writable.entries;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut path_to_inode: std::collections::BTreeMap<String, Inode> =
        std::collections::BTreeMap::new();
    path_to_inode.insert("/".to_string(), Inode(2));

    for (path, entry) in &entries {
        if let Entry::Dir(spec) = entry {
            let ino = writer
                .mkdir(
                    path,
                    DirSpec {
                        mode: spec.mode,
                        uid: spec.uid,
                        gid: spec.gid,
                        xattrs: spec.xattrs.clone(),
                    },
                )
                .unwrap();
            path_to_inode.insert(path.clone(), ino);
        }
    }

    for (path, entry) in &entries {
        match entry {
            Entry::Dir(_) => {}
            Entry::File(spec) => {
                let ino = writer
                    .write_file(
                        path,
                        FileSpec {
                            mode: spec.mode,
                            uid: spec.uid,
                            gid: spec.gid,
                            xattrs: spec.xattrs.clone(),
                            content: FileContent {
                                size: spec.content.size,
                                runs: spec.content.runs.clone(),
                            },
                        },
                    )
                    .unwrap();
                path_to_inode.insert(path.clone(), ino);
            }
            Entry::Symlink(spec) => {
                let ino = writer
                    .symlink(
                        path,
                        SymlinkSpec {
                            mode: spec.mode,
                            uid: spec.uid,
                            gid: spec.gid,
                            xattrs: spec.xattrs.clone(),
                            target: spec.target.clone(),
                        },
                    )
                    .unwrap();
                path_to_inode.insert(path.clone(), ino);
            }
        }
    }

    for group in &writable.hardlinks {
        let rep = &group[0];
        let ino = *path_to_inode
            .get(rep)
            .unwrap_or_else(|| panic!("hardlink rep {rep} missing"));
        for member in &group[1..] {
            writer.link(ino, member).unwrap();
            path_to_inode.insert(member.clone(), ino);
        }
    }

    writer.finish().unwrap();
    dev
}

fn tool_path(name: &str) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("NAEDOKO_E2FSPROGS") {
        let p = PathBuf::from(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let fallback = PathBuf::from("/opt/homebrew/opt/e2fsprogs/sbin").join(name);
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

fn dump_bytes(dev: &InMemory) -> Vec<u8> {
    let size = dev.size();
    let mut buf = vec![0u8; size as usize];
    dev.read_at(0, &mut buf).unwrap();
    buf
}

fn e2fsck_image(dev: &InMemory, label: &str) {
    let e2fsck = match tool_path("e2fsck") {
        Some(p) => p,
        None => {
            println!("skip: e2fsck not found; install e2fsprogs to run this test");
            return;
        }
    };
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut tmp, &dump_bytes(dev)).unwrap();
    tmp.flush().unwrap();
    let path = tmp.path().to_path_buf();

    let out = match std::process::Command::new(&e2fsck)
        .args(["-fn", path.to_str().unwrap()])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: e2fsck not found at {}: {e}", e2fsck.display());
            return;
        }
        Err(e) => panic!("spawn e2fsck: {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        panic!(
            "e2fsck -fn {label} failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }
    // The image passes: e2fsck printed its summary; the test keeps
    // the output in the failure message only, so a passing run stays
    // quiet.
    let _ = (stdout, stderr);
}

fn assert_e2fsck(scenario: &str) {
    e2fsck_image(&build_image(scenario), scenario);
}

fn debugfs_symlink_target(debugfs: &Path, image: &Path, path: &str) -> String {
    // Fast symlinks store the target in the inode's i_block and debugfs
    // shows "Fast link dest: \"...\"" in stat output. Slow symlinks are
    // external blocks and can be read via dump.
    let out = std::process::Command::new(debugfs)
        .args(["-R", &format!("stat {path}"), image.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix("Fast link dest:") {
            let rest = rest.trim();
            if let Some(start) = rest.find('"')
                && let Some(end) = rest[start + 1..].find('"')
            {
                return rest[start + 1..start + 1 + end].to_string();
            }
        }
    }
    // Slow symlink: dump the file content which is the target.
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let tmp_path = tmp.path().to_path_buf();
    let out = std::process::Command::new(debugfs)
        .args([
            "-R",
            &format!("dump {path} {}", tmp_path.display()),
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "debugfs dump {path} failed {} stdout {} stderr {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&tmp_path).unwrap();
    String::from_utf8(bytes).unwrap()
}

fn collect_dumped(dump_root: &Path, cur: &Path, out: &mut std::collections::BTreeSet<String>) {
    let entries = std::fs::read_dir(cur).unwrap();
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        let rel = path.strip_prefix(dump_root).unwrap();
        let mut rel_str = String::from("/");
        rel_str.push_str(&rel.to_string_lossy().replace('\\', "/"));
        out.insert(rel_str.clone());
        if path.is_dir() && !path.is_symlink() {
            collect_dumped(dump_root, &path, out);
        }
    }
}

fn assert_debugfs(scenario: &str) {
    let dev = build_image(scenario);
    let debugfs_bin = match tool_path("debugfs") {
        Some(p) => p,
        None => {
            println!("skip: debugfs not found; install e2fsprogs to run this test");
            return;
        }
    };
    let mut img_tmp = tempfile::NamedTempFile::new().unwrap();
    let bytes = dump_bytes(&dev);
    std::io::Write::write_all(&mut img_tmp, &bytes).unwrap();
    img_tmp.flush().unwrap();
    let img_path = img_tmp.path().to_path_buf();

    let dump_dir = tempfile::tempdir().unwrap();
    let dump_path = dump_dir.path().to_path_buf();

    let out = match std::process::Command::new(&debugfs_bin)
        .args([
            "-R",
            &format!("rdump / {}", dump_path.display()),
            img_path.to_str().unwrap(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: debugfs not found at {}: {e}", debugfs_bin.display());
            return;
        }
        Err(e) => panic!("spawn debugfs: {e}"),
    };
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!(
            "debugfs rdump {scenario} failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }

    let expected = expected_tree(scenario);
    for entry in &expected {
        let rel = entry.path.trim_start_matches('/');
        let fs_path = if rel.is_empty() {
            dump_path.clone()
        } else {
            dump_path.join(rel)
        };
        match &entry.kind {
            naedoko_ext4::TreeKind::Directory => {
                assert!(
                    fs_path.is_dir(),
                    "debugfs {scenario}: missing dir {}",
                    entry.path
                );
            }
            naedoko_ext4::TreeKind::File { content } => {
                let dumped = std::fs::read(&fs_path).unwrap_or_else(|e| {
                    panic!("debugfs {scenario}: read file {}: {e}", entry.path)
                });
                assert_eq!(
                    dumped, *content,
                    "debugfs {scenario}: file {} bytes mismatch",
                    entry.path
                );
            }
            naedoko_ext4::TreeKind::Symlink { target } => {
                // rdump creates host symlinks with 4095-byte targets, which
                // exceeds the host's limit and fails. Fall back to
                // per-path stat/dump checks via debugfs.
                let got = debugfs_symlink_target(&debugfs_bin, &img_path, &entry.path);
                assert_eq!(
                    got, *target,
                    "debugfs {scenario}: symlink {} target mismatch got {got:?} want {target:?}",
                    entry.path
                );
            }
        }
    }

    // rdump cannot create host symlinks with 4095-byte targets (host
    // limit), so the dumped directory lacks those paths. Filter
    // symlinks from the path-set check; their existence and target
    // were already verified per-path via debugfs stat/dump.
    let expected_paths: std::collections::BTreeSet<String> = expected
        .iter()
        .filter(|e| !matches!(e.kind, naedoko_ext4::TreeKind::Symlink { .. }))
        .map(|e| e.path.clone())
        .collect();
    let mut dumped_paths = std::collections::BTreeSet::new();
    dumped_paths.insert("/".to_string());
    collect_dumped(&dump_path, &dump_path, &mut dumped_paths);
    let dumped_filtered: std::collections::BTreeSet<String> = dumped_paths
        .into_iter()
        .filter(|p| {
            expected
                .iter()
                .find(|e| &e.path == p)
                .is_none_or(|e| !matches!(e.kind, naedoko_ext4::TreeKind::Symlink { .. }))
        })
        .collect();
    if dumped_filtered != expected_paths {
        let missing: Vec<_> = expected_paths
            .difference(&dumped_filtered)
            .cloned()
            .collect();
        let extra: Vec<_> = dumped_filtered
            .difference(&expected_paths)
            .cloned()
            .collect();
        panic!("debugfs {scenario}: path set mismatch missing={missing:?} extra={extra:?}");
    }
    let _ = FileSystem::open(&dev).unwrap();
}

#[test]
fn e2fsck_accepts_smoke() {
    assert_e2fsck("smoke");
}

#[test]
fn e2fsck_accepts_dirs() {
    assert_e2fsck("dirs");
}

#[test]
fn e2fsck_accepts_symlinks() {
    assert_e2fsck("symlinks");
}

#[test]
fn e2fsck_accepts_many_files() {
    assert_e2fsck("many-files");
}

#[test]
fn e2fsck_accepts_xattrs() {
    assert_e2fsck("xattrs");
}

#[test]
fn e2fsck_accepts_hardlinks() {
    assert_e2fsck("hardlinks");
}

#[test]
fn e2fsck_accepts_sparse() {
    assert_e2fsck("sparse");
}

#[test]
fn e2fsck_accepts_bs_1k() {
    assert_e2fsck("bs-1k");
}

#[test]
fn e2fsck_accepts_bs_2k() {
    assert_e2fsck("bs-2k");
}

#[test]
fn e2fsck_accepts_inode_256() {
    assert_e2fsck("inode-256");
}

#[test]
fn e2fsck_accepts_no_64bit() {
    assert_e2fsck("no-64bit");
}

#[test]
fn e2fsck_accepts_no_metacsum() {
    assert_e2fsck("no-metacsum");
}

/// Builds a synthetic image holding one file whose sixteen runs force
/// the extent tree to depth 1, so its index block joins `i_blocks`.
fn build_fragmented_image() -> (InMemory, Inode, Vec<u8>) {
    let params = FormatParams {
        uuid: [
            0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f,
            0x70, 0x81,
        ],
        blocks: 4096,
        block_size: 4096,
        inode_size: 512,
        inodes: None,
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    };
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let root = DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    };
    let mut writer = naedoko_ext4::write::Writer::format(&mut dev, &params, root).unwrap();

    // One run every other logical block, sixteen in all: past the
    // root's four extent entries, so the tree grows an index level.
    let block_size = u64::from(params.block_size);
    let mut runs = Vec::new();
    let mut expected = vec![0u8; (32 * block_size) as usize];
    for i in 0..16u64 {
        let offset = i * block_size * 2;
        let data = vec![b'A' + u8::try_from(i).unwrap(); 100];
        expected[offset as usize..offset as usize + 100].copy_from_slice(&data);
        runs.push((offset, data.into()));
    }
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 32 * block_size,
            runs,
        },
    };
    let ino = writer.write_file("/fragmented.bin", file).unwrap();
    writer.finish().unwrap();
    (dev, ino, expected)
}

#[test]
fn e2fsck_accepts_fragmented_file() {
    let (dev, _, _) = build_fragmented_image();
    e2fsck_image(&dev, "fragmented");
}

#[test]
fn debugfs_reads_back_smoke() {
    assert_debugfs("smoke");
}

#[test]
fn debugfs_reads_back_dirs() {
    assert_debugfs("dirs");
}

#[test]
fn debugfs_reads_back_symlinks() {
    assert_debugfs("symlinks");
}

#[test]
fn debugfs_reads_back_many_files() {
    assert_debugfs("many-files");
}

#[test]
fn debugfs_reads_back_xattrs() {
    assert_debugfs("xattrs");
}

#[test]
fn debugfs_reads_back_hardlinks() {
    assert_debugfs("hardlinks");
}

#[test]
fn debugfs_reads_back_sparse() {
    assert_debugfs("sparse");
}

#[test]
fn debugfs_reads_back_bs_1k() {
    assert_debugfs("bs-1k");
}

#[test]
fn debugfs_reads_back_bs_2k() {
    assert_debugfs("bs-2k");
}

#[test]
fn debugfs_reads_back_inode_256() {
    assert_debugfs("inode-256");
}

#[test]
fn debugfs_reads_back_no_64bit() {
    assert_debugfs("no-64bit");
}

#[test]
fn debugfs_reads_back_no_metacsum() {
    assert_debugfs("no-metacsum");
}

#[test]
fn debugfs_reads_back_fragmented_file() {
    let (dev, ino, expected) = build_fragmented_image();

    // The reader round-trips the file and counts the index block.
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.read_file(ino).unwrap(), expected);
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.block_count, 17 * 8);

    let debugfs_bin = match tool_path("debugfs") {
        Some(p) => p,
        None => {
            println!("skip: debugfs not found; install e2fsprogs to run this test");
            return;
        }
    };
    let mut img_tmp = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut img_tmp, &dump_bytes(&dev)).unwrap();
    img_tmp.flush().unwrap();
    let img_path = img_tmp.path().to_path_buf();

    let dump_tmp = tempfile::NamedTempFile::new().unwrap();
    let dump_path = dump_tmp.path().to_path_buf();
    let out = std::process::Command::new(&debugfs_bin)
        .args([
            "-R",
            &format!("dump /fragmented.bin {}", dump_path.display()),
            img_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "debugfs dump /fragmented.bin failed {} stdout {} stderr {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(&dump_path).unwrap(), expected);
}

use std::io::Write;

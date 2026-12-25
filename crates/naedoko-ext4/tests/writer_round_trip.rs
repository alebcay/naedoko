//! Every scenario round-trips through the writer and the reader.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use harness::writer_input::{Entry, writable_tree};
use naedoko_block::{BlockDevice, InMemory};
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams, SymlinkSpec};
use naedoko_ext4::{Ext4Error, FeaturesIncompat, FeaturesRoCompat, FileSystem, Inode};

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
    let inodes = (writable.entries.len() as u32)
        .checked_add(64)
        .unwrap()
        .checked_add(2)
        .unwrap();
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
    let mut dev = InMemory::new(total);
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

fn assert_round_trips(name: &str) {
    let dev = build_image(name);
    let fs = FileSystem::open(&dev).unwrap();
    let extracted = fs.extract_tree().unwrap();
    let expected = expected_tree(name);
    assert_eq!(
        extracted, expected,
        "the {name} scenario must round-trip through the writer"
    );
}

#[test]
fn round_trips_smoke() {
    assert_round_trips("smoke");
}

#[test]
fn round_trips_dirs() {
    assert_round_trips("dirs");
}

#[test]
fn round_trips_symlinks() {
    assert_round_trips("symlinks");
}

#[test]
fn round_trips_many_files() {
    assert_round_trips("many-files");
}

#[test]
fn round_trips_xattrs() {
    assert_round_trips("xattrs");
}

#[test]
fn round_trips_hardlinks() {
    assert_round_trips("hardlinks");
}

#[test]
fn round_trips_sparse() {
    assert_round_trips("sparse");
}

#[test]
fn round_trips_bs_1k() {
    assert_round_trips("bs-1k");
    let dev = build_image("bs-1k");
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.superblock().block_size(), 1024);
    assert_eq!(fs.superblock().first_data_block(), 1);
}

#[test]
fn round_trips_bs_2k() {
    assert_round_trips("bs-2k");
    let dev = build_image("bs-2k");
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.superblock().block_size(), 2048);
    assert_eq!(fs.superblock().first_data_block(), 0);
}

#[test]
fn round_trips_inode_256() {
    assert_round_trips("inode-256");
    let dev = build_image("inode-256");
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(u64::from(fs.superblock().inode_size()), 256);
    let root = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(root.extra_isize, 32);
}

#[test]
fn round_trips_no_64bit() {
    assert_round_trips("no-64bit");
    let dev = build_image("no-64bit");
    let fs = FileSystem::open(&dev).unwrap();
    assert!(
        !fs.superblock()
            .features()
            .incompat
            .contains(FeaturesIncompat::_64BIT)
    );
    assert_eq!(fs.superblock().desc_size(), 32);
    let mut raw = [0u8; 1024];
    dev.read_at(1024, &mut raw).unwrap();
    assert_eq!(le_u32(&raw, 0x150), 0);
    assert_eq!(le_u32(&raw, 0x154), 0);
    assert_eq!(le_u32(&raw, 0x158), 0);
}

#[test]
fn round_trips_no_metacsum() {
    assert_round_trips("no-metacsum");
    let dev = build_image("no-metacsum");
    let fs = FileSystem::open(&dev).unwrap();
    assert!(
        !fs.superblock()
            .features()
            .ro_compat
            .contains(FeaturesRoCompat::METADATA_CSUM)
    );
    let mut raw = [0u8; 1024];
    dev.read_at(1024, &mut raw).unwrap();
    assert_eq!(le_u32(&raw, 0x3fc), 0);
    let desc_size = usize::from(fs.superblock().desc_size());
    let block_size = fs.superblock().block_size();
    let gdt_block = 1024 / block_size + 1;
    let gdt_off = gdt_block * block_size;
    let mut desc = vec![0u8; desc_size];
    dev.read_at(gdt_off, &mut desc).unwrap();
    assert_eq!(le_u16(&desc, 0x1e), 0);
}

#[test]
fn zero_times_everywhere() {
    for name in SCENARIOS {
        let dev = build_image(name);
        let fs = FileSystem::open(&dev).unwrap();
        let root = fs.read_inode(Inode(2)).unwrap();
        assert_eq!(root.atime, 0, "{name} root atime");
        assert_eq!(root.ctime, 0, "{name} root ctime");
        assert_eq!(root.mtime, 0, "{name} root mtime");
        assert_eq!(root.crtime, 0, "{name} root crtime");

        let manifest = harness::load_manifest(name);
        let writable = writable_tree(&manifest, name);
        let mut file_path: Option<String> = None;
        let mut symlink_path: Option<String> = None;
        for (path, entry) in &writable.entries {
            match entry {
                Entry::File(_) if file_path.is_none() => file_path = Some(path.clone()),
                Entry::Symlink(_) if symlink_path.is_none() => symlink_path = Some(path.clone()),
                _ => {}
            }
        }
        if let Some(path) = file_path {
            let ino = resolve(&fs, &path);
            let data = fs.read_inode(ino).unwrap();
            assert_eq!(data.atime, 0, "{name} {path} atime");
            assert_eq!(data.ctime, 0, "{name} {path} ctime");
            assert_eq!(data.mtime, 0, "{name} {path} mtime");
            assert_eq!(data.crtime, 0, "{name} {path} crtime");
        }
        if let Some(path) = symlink_path {
            let ino = resolve(&fs, &path);
            let data = fs.read_inode(ino).unwrap();
            assert_eq!(data.atime, 0, "{name} {path} atime");
            assert_eq!(data.ctime, 0, "{name} {path} ctime");
            assert_eq!(data.mtime, 0, "{name} {path} mtime");
            assert_eq!(data.crtime, 0, "{name} {path} crtime");
        }
    }
}

#[test]
fn verity_bit_set() {
    for name in SCENARIOS {
        let dev = build_image(name);
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            fs.superblock()
                .features()
                .ro_compat
                .contains(FeaturesRoCompat::VERITY),
            "{name} must carry VERITY ro_compat 0x8000"
        );
        let mut raw = [0u8; 1024];
        dev.read_at(1024, &mut raw).unwrap();
        let ro = le_u32(&raw, 0x64);
        assert_ne!(ro & 0x8000, 0, "{name} raw ro_compat must have 0x8000");
    }
}

#[test]
fn rejects_duplicate_path() {
    let manifest = harness::load_manifest("smoke");
    let writable = writable_tree(&manifest, "smoke");
    let params = writer_params(&manifest, &writable);
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, writable.root).unwrap();
    let entries = &writable.entries;
    let (first_path, first_entry) = &entries[0];
    match first_entry {
        Entry::File(spec) => {
            w.write_file(
                first_path,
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
            let err = w
                .write_file(
                    first_path,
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
                .unwrap_err();
            assert!(matches!(err, Ext4Error::BadPath));
        }
        Entry::Dir(spec) => {
            w.mkdir(
                first_path,
                DirSpec {
                    mode: spec.mode,
                    uid: spec.uid,
                    gid: spec.gid,
                    xattrs: spec.xattrs.clone(),
                },
            )
            .unwrap();
            let err = w
                .mkdir(
                    first_path,
                    DirSpec {
                        mode: spec.mode,
                        uid: spec.uid,
                        gid: spec.gid,
                        xattrs: spec.xattrs.clone(),
                    },
                )
                .unwrap_err();
            assert!(matches!(err, Ext4Error::BadPath));
        }
        Entry::Symlink(spec) => {
            w.symlink(
                first_path,
                SymlinkSpec {
                    mode: spec.mode,
                    uid: spec.uid,
                    gid: spec.gid,
                    xattrs: spec.xattrs.clone(),
                    target: spec.target.clone(),
                },
            )
            .unwrap();
            let err = w
                .symlink(
                    first_path,
                    SymlinkSpec {
                        mode: spec.mode,
                        uid: spec.uid,
                        gid: spec.gid,
                        xattrs: spec.xattrs.clone(),
                        target: spec.target.clone(),
                    },
                )
                .unwrap_err();
            assert!(matches!(err, Ext4Error::BadPath));
        }
    }
}

#[test]
fn rejects_tree_too_large() {
    let manifest = harness::load_manifest("smoke");
    let small_params = FormatParams {
        uuid: manifest.fs.uuid,
        blocks: manifest.fs.blocks,
        block_size: manifest.fs.block_size,
        inode_size: manifest.fs.inode_size,
        inodes: Some(16),
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    };
    let total = small_params.blocks * u64::from(small_params.block_size);
    let mut dev = InMemory::new(total);
    let root = DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    };
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &small_params, root).unwrap();
    let mut last_err: Option<Ext4Error> = None;
    for i in 0..20 {
        let path = format!("/file-{i:03}");
        let file = FileSpec {
            mode: 0o644,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
            content: FileContent {
                size: 4,
                runs: vec![(0, b"hi\n".to_vec())],
            },
        };
        match w.write_file(&path, file) {
            Ok(_) => {}
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    assert!(
        matches!(last_err, Some(Ext4Error::NoSpace)),
        "tree too large must fail with NoSpace, got {last_err:?}"
    );
}

fn resolve(fs: &FileSystem, path: &str) -> Inode {
    if path == "/" {
        return Inode(2);
    }
    let mut cur = Inode(2);
    for comp in path.split('/').filter(|s| !s.is_empty()) {
        cur = fs.lookup(cur, comp.as_bytes()).unwrap();
    }
    cur
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

//! Linear directories: dot, children, tails and link counts.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use harness::kit;
use naedoko_block::BlockDevice;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{FileSystem, Group, Inode};
use naedoko_testutil::InMemory;

fn smoke_params() -> FormatParams {
    FormatParams {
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
    }
}

fn dirs_params() -> FormatParams {
    let manifest = harness::load_manifest("dirs");
    let fs = manifest.fs;
    let has_64bit = fs.features.iter().any(|f| f.name == "64bit");
    let has_metacsum = fs.features.iter().any(|f| f.name == "metadata_csum");
    let has_journal = fs.features.iter().any(|f| f.name == "has_journal");
    FormatParams {
        uuid: fs.uuid,
        blocks: fs.blocks,
        block_size: fs.block_size,
        inode_size: fs.inode_size,
        inodes: None,
        volume_name: String::new(),
        ext64bit: has_64bit,
        metadata_csum: has_metacsum,
        has_journal,
    }
}

fn smoke_root() -> DirSpec {
    DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    }
}

#[test]
fn smoke_tree_lists() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    // empty-dir
    w.mkdir(
        "/empty-dir",
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        },
    )
    .unwrap();

    // hello.txt from tree
    let hello = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios/smoke/tree/hello.txt"),
    )
    .unwrap();
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: hello.len() as u64,
            runs: vec![(0, hello.clone().into())],
        },
    };
    let ino_hello = w.write_file("/hello.txt", file).unwrap();

    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let entries = fs.list_dir(Inode(2)).unwrap();
    // Filter out dot and dotdot for assertion, but keep them for count check.
    let filtered: Vec<_> = entries
        .iter()
        .filter(|e| e.name != b"." && e.name != b"..")
        .collect();
    assert_eq!(filtered.len(), 3);
    // Names are bytewise sorted: empty-dir, hello.txt, lost+found? Let's check sorted order.
    let mut names: Vec<Vec<u8>> = filtered.iter().map(|e| e.name.clone()).collect();
    let mut expected = vec![
        b"empty-dir".to_vec(),
        b"hello.txt".to_vec(),
        b"lost+found".to_vec(),
    ];
    expected.sort();
    names.sort();
    assert_eq!(names, expected);

    // Check file types: directories 2, regular 1, symlink 7 (ext4 filetype values)
    for e in &filtered {
        if e.name == b"lost+found" || e.name == b"empty-dir" {
            assert_eq!(
                e.kind,
                2,
                "directory file_type should be 2 for {:?}",
                String::from_utf8_lossy(&e.name)
            );
        } else if e.name == b"hello.txt" {
            assert_eq!(e.kind, 1, "regular file_type should be 1");
        }
    }
    // Dot and dotdot must also carry 2
    for e in &entries {
        if e.name == b"." || e.name == b".." {
            assert_eq!(e.kind, 2, "dot entries must have file_type 2");
        }
    }

    // Raw first-principles check: read the root's first data block and verify the file_type byte.
    {
        let root_inode = fs.read_inode(Inode(2)).unwrap();
        let map = naedoko_ext4::ExtentMap::from_inode(&fs, Inode(2), &root_inode).unwrap();
        let (blk, _) = map.block_at(0).unwrap().unwrap();
        let off = blk.0 * u64::from(params.block_size);
        let mut block = vec![0u8; params.block_size as usize];
        dev.read_at(off, &mut block).unwrap();
        let tail_at = block.len() - 12;
        let mut offset = 0usize;
        let mut seen: std::collections::HashMap<Vec<u8>, u8> = std::collections::HashMap::new();
        while offset < tail_at {
            let rec_len =
                u16::from_le_bytes(block[offset + 4..offset + 6].try_into().unwrap()) as usize;
            let name_len = block[offset + 6] as usize;
            let file_type = block[offset + 7];
            if rec_len < 8 || offset + rec_len > tail_at {
                panic!("bad rec_len at {offset}");
            }
            let name = block[offset + 8..offset + 8 + name_len].to_vec();
            let ino = u32::from_le_bytes(block[offset..offset + 4].try_into().unwrap());
            if ino != 0 {
                seen.insert(name, file_type);
            }
            offset += rec_len;
        }
        assert_eq!(seen.get(b".".as_slice()), Some(&2), ". file_type must be 2");
        assert_eq!(
            seen.get(b"..".as_slice()),
            Some(&2),
            ".. file_type must be 2"
        );
        assert_eq!(
            seen.get(b"lost+found".as_slice()),
            Some(&2),
            "lost+found file_type must be 2"
        );
        assert_eq!(
            seen.get(b"empty-dir".as_slice()),
            Some(&2),
            "empty-dir file_type must be 2"
        );
        assert_eq!(
            seen.get(b"hello.txt".as_slice()),
            Some(&1),
            "hello.txt file_type must be 1"
        );
    }

    // read_file works
    let content = fs.read_file(ino_hello).unwrap();
    assert_eq!(content, hello);

    // root nlink is 2 + subdirs (lost+found and empty-dir) = 4; brief says 3 but fixture says 4.
    // We assert the correct value 4 and note the discrepancy.
    let root_inode = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(root_inode.links, 4, "root should have 2 + 2 subdirectories");
}

#[test]
fn dirs_scenario_round_trips() {
    let params = dirs_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    // Use dirs manifest's fs uuid and root spec 0o755
    let mut w = naedoko_ext4::write::Writer::format(
        &mut dev,
        &params,
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        },
    )
    .unwrap();

    // Build from expected_tree ordering parents before children.
    let expected = expected_tree("dirs");
    // expected is sorted by path; we need to create in order of increasing path length to ensure parents exist.
    let mut sorted = expected.clone();
    sorted.sort_by(|a, b| a.path.len().cmp(&b.path.len()).then(a.path.cmp(&b.path)));
    for entry in &sorted {
        if entry.path == "/" || entry.path == "/lost+found" {
            continue;
        }
        // Determine if directory or file
        match &entry.kind {
            naedoko_ext4::TreeKind::Directory => {
                let perm = entry.mode & 0o777;
                w.mkdir(
                    &entry.path,
                    DirSpec {
                        mode: perm,
                        uid: entry.uid,
                        gid: entry.gid,
                        xattrs: entry.xattrs.clone(),
                    },
                )
                .unwrap();
            }
            naedoko_ext4::TreeKind::File { content } => {
                let perm = entry.mode & 0o777;
                let file = FileSpec {
                    mode: perm,
                    uid: entry.uid,
                    gid: entry.gid,
                    xattrs: entry.xattrs.clone(),
                    content: FileContent {
                        size: content.len() as u64,
                        runs: vec![(0, content.clone().into())],
                    },
                };
                w.write_file(&entry.path, file).unwrap();
            }
            naedoko_ext4::TreeKind::Symlink { .. } => {
                // Not in dirs
            }
        }
    }

    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();

    // For each directory in expected, list_dir and compare children.
    for entry in &expected {
        if !matches!(entry.kind, naedoko_ext4::TreeKind::Directory) {
            continue;
        }
        // Find inode for this path via lookup chain
        let ino = if entry.path == "/" {
            Inode(2)
        } else {
            // walk via fs.lookup iteratively
            let mut cur = Inode(2);
            for comp in entry.path.trim_start_matches('/').split('/') {
                if comp.is_empty() {
                    continue;
                }
                cur = fs.lookup(cur, comp.as_bytes()).unwrap();
            }
            cur
        };
        let listed = fs.list_dir(ino).unwrap();
        let mut listed_names: Vec<Vec<u8>> = listed
            .iter()
            .filter(|e| e.name != b"." && e.name != b"..")
            .map(|e| e.name.clone())
            .collect();
        listed_names.sort();
        // Compute expected children: those entries whose parent is this path
        let mut expected_children: Vec<Vec<u8>> = Vec::new();
        for child in &expected {
            if child.path == entry.path {
                continue;
            }
            // parent is direct parent?
            let parent = if let Some(pos) = child.path.rfind('/') {
                if pos == 0 {
                    "/".to_string()
                } else {
                    child.path[..pos].to_string()
                }
            } else {
                "".to_string()
            };
            if parent == entry.path {
                let name = child.path.rsplit('/').next().unwrap().as_bytes().to_vec();
                expected_children.push(name);
            }
        }
        expected_children.sort();
        assert_eq!(
            listed_names, expected_children,
            "children mismatch for {}",
            entry.path
        );

        // Check mode/uid/gid for this directory itself (overrides)
        let inode = fs.read_inode(ino).unwrap();
        assert_eq!(
            inode.mode, entry.mode as u16,
            "mode mismatch for {}",
            entry.path
        );
        assert_eq!(inode.uid, entry.uid, "uid mismatch for {}", entry.path);
        assert_eq!(inode.gid, entry.gid, "gid mismatch for {}", entry.path);

        // nlink is 2 + subdirs
        let mut subdirs = 0u32;
        for child in &expected {
            if child.path == entry.path {
                continue;
            }
            let parent = if let Some(pos) = child.path.rfind('/') {
                if pos == 0 {
                    "/".to_string()
                } else {
                    child.path[..pos].to_string()
                }
            } else {
                "".to_string()
            };
            if parent == entry.path && matches!(child.kind, naedoko_ext4::TreeKind::Directory) {
                subdirs += 1;
            }
        }
        let expected_nlink = 2 + subdirs;
        assert_eq!(
            inode.links, expected_nlink,
            "nlink for {} expected {} got {}",
            entry.path, expected_nlink, inode.links
        );
    }

    // Also check 255-byte name file exists and is readable
    let long_name = "long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-long-file-name-";
    assert_eq!(long_name.len(), 255);
    let long_ino = fs.lookup(Inode(2), long_name.as_bytes()).unwrap();
    let long_inode = fs.read_inode(long_ino).unwrap();
    assert_eq!(long_inode.mode & 0xF000, 0x8000);
    let long_content = fs.read_file(long_ino).unwrap();
    let expected_long = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("testdata/scenarios/dirs/tree/{}", long_name)),
    )
    .unwrap();
    assert_eq!(long_content, expected_long);
}

#[test]
fn dot_and_dotdot_present() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let empty_ino = w
        .mkdir(
            "/empty-dir",
            DirSpec {
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
            },
        )
        .unwrap();
    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();

    // list_dir skips dot/dotdot? Actually list_dir includes them, but we filter.
    let listed = fs.list_dir(empty_ino).unwrap();
    // listed includes dot and dotdot per reader's parse_block (it returns them)
    let has_dot = listed.iter().any(|e| e.name == b"." && e.ino == empty_ino);
    let has_dotdot = listed.iter().any(|e| e.name == b".." && e.ino == Inode(2));
    assert!(has_dot, "dot should name itself");
    assert!(has_dotdot, "dotdot should name parent");

    // Raw block asserts: read directory's data block via extent map and check dot/dotdot at start.
    let inode = fs.read_inode(empty_ino).unwrap();
    let map = naedoko_ext4::ExtentMap::from_inode(&fs, empty_ino, &inode).unwrap();
    let (blk, _) = map.block_at(0).unwrap().unwrap();
    let off = blk.0 * u64::from(params.block_size);
    let mut block = vec![0u8; params.block_size as usize];
    dev.read_at(off, &mut block).unwrap();
    // Dot at 0: inode, rec_len 12, name_len 1, file_type 2, name "."
    let dot_inode = u32::from_le_bytes(block[0..4].try_into().unwrap());
    assert_eq!(dot_inode, empty_ino.0);
    assert_eq!(u16::from_le_bytes(block[4..6].try_into().unwrap()), 12);
    assert_eq!(block[6], 1);
    assert_eq!(block[8], b'.');
    // Dotdot at 12: last entry extended to block end minus tail
    let dotdot_inode = u32::from_le_bytes(block[12..16].try_into().unwrap());
    assert_eq!(dotdot_inode, 2);
    let capacity = params.block_size as usize - 12;
    let expected = capacity - 12;
    assert_eq!(
        u16::from_le_bytes(block[16..18].try_into().unwrap()),
        expected as u16
    );
    assert_eq!(block[18], 2);
    assert_eq!(&block[20..22], b"..");

    // Also check root's dotdot points to itself
    let root_inode = fs.read_inode(Inode(2)).unwrap();
    let root_map = naedoko_ext4::ExtentMap::from_inode(&fs, Inode(2), &root_inode).unwrap();
    let (rblk, _) = root_map.block_at(0).unwrap().unwrap();
    let roff = rblk.0 * u64::from(params.block_size);
    let mut rblock = vec![0u8; params.block_size as usize];
    dev.read_at(roff, &mut rblock).unwrap();
    assert_eq!(u32::from_le_bytes(rblock[0..4].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(rblock[12..16].try_into().unwrap()), 2);
}

#[test]
fn tail_checksum_first_principles() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let ino = w
        .mkdir(
            "/empty-dir",
            DirSpec {
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
            },
        )
        .unwrap();
    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    let map = naedoko_ext4::ExtentMap::from_inode(&fs, ino, &inode).unwrap();
    let (blk, _) = map.block_at(0).unwrap().unwrap();
    let off = blk.0 * u64::from(params.block_size);
    let mut block = vec![0u8; params.block_size as usize];
    dev.read_at(off, &mut block).unwrap();

    // Recompute tail with harness kit
    let seed = kit::crc32c(u32::MAX, &params.uuid);
    // checksum_seed is crc32c(~0, uuid) as stored in superblock
    let checksum_seed = seed;
    let tail_at = block.len() - 12;
    // Verify tail fields
    assert_eq!(
        u16::from_le_bytes(block[tail_at + 4..tail_at + 6].try_into().unwrap()),
        12
    );
    assert_eq!(block[tail_at + 7], 0xDE);
    let stored = u32::from_le_bytes(block[tail_at + 8..tail_at + 12].try_into().unwrap());
    let calc = kit::dir_block_checksum(checksum_seed, ino.0, 0, &block, tail_at);
    assert_eq!(stored, calc, "tail checksum should match first-principles");

    // Also verify that reader would accept (already did via list_dir)
    let _ = fs.list_dir(ino).unwrap();
}

#[test]
fn used_dirs_counted() {
    // smoke
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.mkdir(
        "/empty-dir",
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        },
    )
    .unwrap();
    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();
    let desc = fs.group_descriptor(Group(0)).unwrap();
    // smoke has root, lost+found, empty-dir =3
    assert_eq!(desc.used_dirs(), 3);

    // dirs
    let params2 = dirs_params();
    let total2 = params2.blocks * u64::from(params2.block_size);
    let mut dev2 = InMemory::new(total2).unwrap();
    let mut w2 = naedoko_ext4::write::Writer::format(
        &mut dev2,
        &params2,
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        },
    )
    .unwrap();
    let expected = expected_tree("dirs");
    let mut sorted = expected.clone();
    sorted.sort_by(|a, b| a.path.len().cmp(&b.path.len()).then(a.path.cmp(&b.path)));
    for entry in &sorted {
        if entry.path == "/" || entry.path == "/lost+found" {
            continue;
        }
        match &entry.kind {
            naedoko_ext4::TreeKind::Directory => {
                w2.mkdir(
                    &entry.path,
                    DirSpec {
                        mode: entry.mode & 0o777,
                        uid: entry.uid,
                        gid: entry.gid,
                        xattrs: entry.xattrs.clone(),
                    },
                )
                .unwrap();
            }
            naedoko_ext4::TreeKind::File { content } => {
                w2.write_file(
                    &entry.path,
                    FileSpec {
                        mode: entry.mode & 0o777,
                        uid: entry.uid,
                        gid: entry.gid,
                        xattrs: entry.xattrs.clone(),
                        content: FileContent {
                            size: content.len() as u64,
                            runs: vec![(0, content.clone().into())],
                        },
                    },
                )
                .unwrap();
            }
            _ => {}
        }
    }
    w2.finish().unwrap();
    let fs2 = FileSystem::open(&dev2).unwrap();
    // Count expected directories
    let expected_dirs = expected
        .iter()
        .filter(|e| matches!(e.kind, naedoko_ext4::TreeKind::Directory))
        .count() as u32;
    let desc2 = fs2.group_descriptor(Group(0)).unwrap();
    assert_eq!(desc2.used_dirs(), expected_dirs);
    // other groups should be 0 (since we only allocate in group 0 for this size)
    for g in 1..fs2.group_count() {
        let d = fs2.group_descriptor(Group(g)).unwrap();
        assert_eq!(d.used_dirs(), 0, "group {} should have 0 used dirs", g);
    }
}

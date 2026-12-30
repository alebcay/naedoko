//! Symlink writer round-trips through the reader oracle.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use naedoko_testutil::InMemory;
use naedoko_ext4::write::{DirSpec, FormatParams, SymlinkSpec};
use naedoko_ext4::{FileSystem, Inode};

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

fn smoke_root() -> DirSpec {
    DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    }
}

fn repeated(pattern: &str, len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        out.push_str(pattern);
    }
    out.truncate(len);
    out
}

#[test]
fn fast_and_slow_round_trip() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let targets = [
        ("/a", repeated("a", 1)),
        ("/b", repeated("b", 59)),
        ("/c", repeated("c", 60)),
        ("/d", repeated("d", 61)),
    ];
    for (path, target) in &targets {
        let spec = SymlinkSpec {
            mode: 0o777,
            uid: 1000,
            gid: 1000,
            xattrs: Vec::new(),
            target: target.clone(),
        };
        w.symlink(path, spec).unwrap();
    }
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();

    // 1-byte fast symlink: no extents.
    let a_ino = fs.lookup(Inode(2), b"a").unwrap();
    let a_inode = fs.read_inode(a_ino).unwrap();
    assert_eq!(a_inode.size, 1);
    assert_eq!(a_inode.flags & 0x80000, 0);
    assert_eq!(a_inode.block_count, 0);
    assert_eq!(fs.read_symlink(a_ino).unwrap(), b"a");

    // 59-byte fast symlink: no extents.
    let b_ino = fs.lookup(Inode(2), b"b").unwrap();
    let b_inode = fs.read_inode(b_ino).unwrap();
    assert_eq!(b_inode.size, 59);
    assert_eq!(b_inode.flags & 0x80000, 0);
    assert_eq!(b_inode.block_count, 0);
    assert_eq!(
        fs.read_symlink(b_ino).unwrap(),
        repeated("b", 59).as_bytes()
    );

    // 60-byte slow symlink: one extent, 8 sectors.
    let c_ino = fs.lookup(Inode(2), b"c").unwrap();
    let c_inode = fs.read_inode(c_ino).unwrap();
    assert_eq!(c_inode.size, 60);
    assert_eq!(c_inode.flags & 0x80000, 0x80000);
    assert_eq!(c_inode.block_count, 8);
    assert_eq!(
        fs.read_symlink(c_ino).unwrap(),
        repeated("c", 60).as_bytes()
    );

    // 61-byte slow symlink: one extent, 8 sectors.
    let d_ino = fs.lookup(Inode(2), b"d").unwrap();
    let d_inode = fs.read_inode(d_ino).unwrap();
    assert_eq!(d_inode.size, 61);
    assert_eq!(d_inode.flags & 0x80000, 0x80000);
    assert_eq!(d_inode.block_count, 8);
    assert_eq!(
        fs.read_symlink(d_ino).unwrap(),
        repeated("d", 61).as_bytes()
    );

    // Parent dirent file type 7 for all.
    let entries = fs.list_dir(Inode(2)).unwrap();
    for (name, _ino) in [("a", a_ino), ("b", b_ino), ("c", c_ino), ("d", d_ino)] {
        let e = entries.iter().find(|e| e.name == name.as_bytes()).unwrap();
        assert_eq!(e.kind, 7, "symlink {name} should have file type 7");
    }
}

#[test]
fn symlinks_scenario_round_trips() {
    let m = harness::load_manifest("symlinks");
    let params = FormatParams {
        uuid: m.fs.uuid,
        blocks: m.fs.blocks,
        block_size: m.fs.block_size,
        inode_size: m.fs.inode_size,
        inodes: None,
        volume_name: String::new(),
        ext64bit: m.fs.features.iter().any(|f| f.name == "64bit"),
        metadata_csum: m.fs.features.iter().any(|f| f.name == "metadata_csum"),
        has_journal: m.fs.features.iter().any(|f| f.name == "has_journal"),
    };
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let root = DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    };
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, root).unwrap();

    let expected = expected_tree("symlinks");
    for entry in &expected {
        if entry.path == "/" || entry.path == "/lost+found" {
            continue;
        }
        match &entry.kind {
            naedoko_ext4::TreeKind::Directory => {
                let spec = DirSpec {
                    mode: entry.mode & 0o777,
                    uid: entry.uid,
                    gid: entry.gid,
                    xattrs: entry.xattrs.clone(),
                };
                w.mkdir(&entry.path, spec).unwrap();
            }
            naedoko_ext4::TreeKind::File { content } => {
                let file_content = naedoko_ext4::write::FileContent {
                    size: content.len() as u64,
                    runs: if content.is_empty() {
                        Vec::new()
                    } else {
                        vec![(0, content.clone().into())]
                    },
                };
                let spec = naedoko_ext4::write::FileSpec {
                    mode: entry.mode & 0o777,
                    uid: entry.uid,
                    gid: entry.gid,
                    xattrs: entry.xattrs.clone(),
                    content: file_content,
                };
                w.write_file(&entry.path, spec).unwrap();
            }
            naedoko_ext4::TreeKind::Symlink { target } => {
                let spec = SymlinkSpec {
                    mode: entry.mode & 0o777,
                    uid: entry.uid,
                    gid: entry.gid,
                    xattrs: entry.xattrs.clone(),
                    target: target.clone(),
                };
                w.symlink(&entry.path, spec).unwrap();
            }
        }
    }
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    // Verify the tree round-trips aside from xattrs which are task 12.
    let extracted = fs.extract_tree().unwrap();
    assert_eq!(extracted.len(), expected.len(), "extracted tree size");
    for (got, exp) in extracted.iter().zip(expected.iter()) {
        assert_eq!(got.path, exp.path);
        assert_eq!(got.kind, exp.kind);
        assert_eq!(got.mode, exp.mode);
        assert_eq!(got.uid, exp.uid);
        assert_eq!(got.gid, exp.gid);
        assert_eq!(got.nlink, exp.nlink);
    }

    // Every symlink appears with file type 7 in its parent.
    for entry in &expected {
        if let naedoko_ext4::TreeKind::Symlink { target: _ } = &entry.kind {
            let parent_path = if let Some(idx) = entry.path.rfind('/') {
                if idx == 0 { "/" } else { &entry.path[..idx] }
            } else {
                "/"
            };
            let name = entry.path.rsplit('/').next().unwrap().as_bytes();
            let parent_ino = if parent_path == "/" {
                Inode(2)
            } else {
                fs.lookup(Inode(2), parent_path.trim_start_matches('/').as_bytes())
                    .unwrap_or_else(|_| {
                        // For nested, walk via lookup chaining
                        let mut cur = Inode(2);
                        for comp in parent_path.trim_start_matches('/').split('/') {
                            cur = fs.lookup(cur, comp.as_bytes()).unwrap();
                        }
                        cur
                    })
            };
            let entries = fs.list_dir(parent_ino).unwrap();
            let e = entries.iter().find(|e| e.name == name).unwrap();
            assert_eq!(e.kind, 7, "symlink {} should have file type 7", entry.path);
            // Also verify target round-trips
            let ino = fs.lookup(parent_ino, name).unwrap();
            let got = fs.read_symlink(ino).unwrap();
            if let naedoko_ext4::TreeKind::Symlink { target } = &entry.kind {
                assert_eq!(got, target.as_bytes(), "symlink {} target", entry.path);
            }
        }
    }

    // The long pattern target from the manifest is 4095 bytes, one block.
    let slow = &m.symlinks[0];
    let slow_ino = fs
        .lookup(Inode(2), slow.path.trim_start_matches('/').as_bytes())
        .unwrap();
    let slow_inode = fs.read_inode(slow_ino).unwrap();
    assert_eq!(slow_inode.size, slow.length);
    assert_eq!(slow_inode.flags & 0x80000, 0x80000);
    assert_eq!(slow_inode.block_count, 8);
    let expected_target = repeated(&slow.pattern, slow.length as usize);
    assert_eq!(
        fs.read_symlink(slow_ino).unwrap(),
        expected_target.as_bytes()
    );
}

#[test]
fn symlink_rejects_bad_paths() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    // Valid symlink to set up duplicate case.
    let spec = |target: String| SymlinkSpec {
        mode: 0o777,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        target,
    };
    w.symlink("/ok", spec("target".to_string())).unwrap();

    // Duplicate path.
    let err = w.symlink("/ok", spec("other".to_string())).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));

    // Missing parent.
    let err = w
        .symlink("/nope/link", spec("target".to_string()))
        .unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));

    // NUL target.
    let mut nul = String::from("a");
    nul.push('\0');
    nul.push('b');
    let err = w.symlink("/nul", spec(nul)).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));

    // Empty target.
    let err = w.symlink("/empty", spec(String::new())).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));
}

#[test]
fn multi_block_slow_symlink_round_trip() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    // About 5000 bytes on 4k blocks: blocks_needed >1, sector count exercised.
    let target = repeated("x", 5000);
    let spec = SymlinkSpec {
        mode: 0o777,
        uid: 1000,
        gid: 1000,
        xattrs: Vec::new(),
        target: target.clone(),
    };
    let ino = w.symlink("/big", spec).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.size, 5000);
    assert_eq!(inode.flags & 0x80000, 0x80000);
    // 5000 bytes on 4k blocks => 2 blocks => 2*8 sectors.
    assert_eq!(inode.block_count, 16);
    assert_eq!(fs.read_symlink(ino).unwrap(), target.as_bytes());

    // File type 7 in parent.
    let entries = fs.list_dir(Inode(2)).unwrap();
    let e = entries.iter().find(|e| e.name == b"big").unwrap();
    assert_eq!(e.kind, 7);
}

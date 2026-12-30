//! File content and extent trees: smoke, empty, deep and bad-path handling.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use naedoko_testutil::InMemory;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{ExtentMap, FileSystem, Inode};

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

fn hello_bytes() -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios/smoke/tree/hello.txt"),
    )
    .unwrap()
}

#[test]
fn round_trips_smoke_file() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let bytes = hello_bytes();
    let file = FileSpec {
        mode: 0o644,
        uid: 1000,
        gid: 1000,
        xattrs: Vec::new(),
        content: FileContent {
            size: bytes.len() as u64,
            runs: vec![(0, bytes.clone().into())],
        },
    };
    let ino = w.write_file("/hello.txt", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let data = fs.read_inode(ino).unwrap();
    assert_eq!(data.size, bytes.len() as u64);
    assert_eq!(data.mode, 0o100644);
    assert_eq!(fs.read_file(ino).unwrap(), bytes);
}

#[test]
fn empty_file_reads_empty() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 0,
            runs: vec![],
        },
    };
    let ino = w.write_file("/empty.txt", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.size, 0);
    let content = fs.read_file(ino).unwrap();
    assert!(content.is_empty());
    // Empty file should have empty extent header in i_block
    assert_eq!(inode.block[0..2], 0xF30Au16.to_le_bytes());
    assert_eq!(u16::from_le_bytes(inode.block[2..4].try_into().unwrap()), 0);
    assert_eq!(u16::from_le_bytes(inode.block[4..6].try_into().unwrap()), 4);
}

#[test]
fn deep_tree_round_trips() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    // 12 runs each at separate logical block with gaps, each 100 bytes, create 12 extents
    // This exceeds root max 4, forcing depth-1 index tree.
    let block_size = params.block_size as u64;
    let mut runs = Vec::new();
    let size = 24 * block_size;
    let mut expected_bytes = vec![0u8; size as usize];
    for i in 0..12u64 {
        let offset = i * block_size * 2;
        let data = vec![b'X' + i as u8; 100];
        for (j, b) in data.iter().enumerate() {
            expected_bytes[offset as usize + j] = *b;
        }
        runs.push((offset, data.into()));
    }
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent { size, runs },
    };
    let ino = w.write_file("/deep.bin", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let content = fs.read_file(ino).unwrap();
    assert_eq!(content.len() as u64, size);
    assert_eq!(content, expected_bytes);

    // Verify extent map is depth 1 and walks with checksums
    let inode = fs.read_inode(ino).unwrap();
    // i_blocks counts the 12 data blocks plus the extent index block.
    assert_eq!(inode.block_count, 13 * u64::from(params.block_size) / 512);
    let map = ExtentMap::from_inode(&fs, ino, &inode).unwrap();
    for i in 0..12u64 {
        let logical = i * 2;
        let result = map.block_at(logical).unwrap();
        assert!(result.is_some(), "logical block {logical} should map");
        assert!(!result.unwrap().1, "logical {logical} should be written");
        assert!(map.block_at(logical + 1).unwrap().is_none());
    }
}

#[test]
fn setuid_mode_round_trips() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let file = FileSpec {
        mode: 0o4755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 6,
            runs: vec![(0, b"setuid".to_vec().into())],
        },
    };
    let ino = w.write_file("/setuid.bin", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    // The setuid bit survives the write: mode 0104755.
    assert_eq!(inode.mode, 0o104755);
}

#[test]
fn rejects_overlapping_runs() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 100,
            runs: vec![(0, vec![1; 60].into()), (50, vec![2; 60].into())],
        },
    };
    let err = w.write_file("/bad.txt", file).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));
}

#[test]
fn rejects_bad_paths() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let ok_file = || FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 5,
            runs: vec![(0, b"hello".to_vec().into())],
        },
    };

    // Relative path
    let err = w.write_file("hello.txt", ok_file()).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));

    // Empty component (double slash)
    let err = w.write_file("/a//b.txt", ok_file()).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));

    // 256-byte name (one over limit)
    let long_name = "a".repeat(256);
    let err = w
        .write_file(&format!("/{long_name}"), ok_file())
        .unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));

    // Duplicate path
    w.write_file("/once.txt", ok_file()).unwrap();
    let err = w.write_file("/once.txt", ok_file()).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::BadPath));
}

#[test]
fn node_checksums_verified_by_reader() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    // Create file that forces index node to test checksums, with gaps to create 12 extents.
    let block_size = params.block_size as u64;
    let mut runs = Vec::new();
    for i in 0..12u64 {
        let offset = i * block_size * 2;
        let data = vec![b'A' + (i as u8 % 26); 100];
        runs.push((offset, data.into()));
    }
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 24 * block_size,
            runs,
        },
    };
    let ino = w.write_file("/checked.bin", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    // This will verify checksums internally
    let map = ExtentMap::from_inode(&fs, ino, &inode).unwrap();
    // Walking every block should succeed (verifies node checksums)
    let content = fs.read_file(ino).unwrap();
    assert_eq!(content.len() as u64, 24 * block_size);
    for i in 0..12u64 {
        let logical = i * 2;
        let _ = map.block_at(logical).unwrap();
        let _ = map.block_at(logical + 1).unwrap();
    }
}

#[test]
fn dense_file_larger_than_one_group_round_trips() {
    // A dense file of 10000 blocks on 1024-byte blocks spans more than
    // one group: 8192 blocks per group and roughly 8176 usable after
    // the metadata. The writer splits the run into one extent per
    // chunk instead of failing with NoSpace while free blocks remain,
    // and the reader returns the bytes unchanged.
    let mut params = smoke_params();
    params.blocks = 20000;
    params.block_size = 1024;
    params.inodes = Some(64);
    params.has_journal = false;
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let blocks: u64 = 10000;
    let content: Vec<u8> = (0..blocks * 1024).map(|i| (i % 251) as u8).collect();
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: blocks * 1024,
            runs: vec![(0, content.clone().into())],
        },
    };
    let written = w.write_file("/big.bin", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let ino = fs.lookup(Inode(2), b"big.bin").unwrap();
    assert_eq!(ino, written);
    assert_eq!(fs.read_file(ino).unwrap(), content);
}

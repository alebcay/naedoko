//! Hard links share one inode and increment its link count.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use naedoko_block::BlockDevice;
use naedoko_testutil::InMemory;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{Ext4Error, FileSystem, Inode};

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

#[test]
fn hardlinks_scenario_round_trips() {
    let m = harness::load_manifest("hardlinks");
    let params = FormatParams {
        uuid: m.fs.uuid,
        blocks: m.fs.blocks,
        block_size: m.fs.block_size,
        inode_size: m.fs.inode_size,
        inodes: None,
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    };
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let root_xattrs: Vec<(Vec<u8>, Vec<u8>)> = m
        .xattrs
        .iter()
        .filter(|x| x.path == "/")
        .map(|x| (x.name.as_bytes().to_vec(), x.value.clone()))
        .collect();
    let root = DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: root_xattrs,
    };
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, root).unwrap();

    for group in &m.hardlinks {
        let rep = &group.paths[0];
        let tree_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios/hardlinks/tree")
            .join(rep.trim_start_matches('/'));
        let content = std::fs::read(&tree_path).unwrap();
        let xattrs: Vec<(Vec<u8>, Vec<u8>)> = m
            .xattrs
            .iter()
            .filter(|x| x.path == *rep)
            .map(|x| (x.name.as_bytes().to_vec(), x.value.clone()))
            .collect();
        let file = FileSpec {
            mode: 0o644,
            uid: 0,
            gid: 0,
            xattrs,
            content: FileContent {
                size: content.len() as u64,
                runs: vec![(0, content.clone().into())],
            },
        };
        let ino = w.write_file(rep, file).unwrap();
        for member in &group.paths[1..] {
            let got = w.link(ino, member).unwrap();
            assert_eq!(got, ino);
        }
    }
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    for group in &m.hardlinks {
        let mut shared = None;
        let rep = &group.paths[0];
        let tree_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios/hardlinks/tree")
            .join(rep.trim_start_matches('/'));
        let expected_content = std::fs::read(&tree_path).unwrap();
        let expected_xattrs: Vec<(Vec<u8>, Vec<u8>)> = m
            .xattrs
            .iter()
            .filter(|x| x.path == *rep)
            .map(|x| (x.name.as_bytes().to_vec(), x.value.clone()))
            .collect();
        for path in &group.paths {
            let ino = resolve(&fs, path);
            match shared {
                None => shared = Some(ino),
                Some(first) => assert_eq!(first, ino, "{path} must name group's inode"),
            }
            let data = fs.read_inode(ino).unwrap();
            assert_eq!(data.links as usize, group.paths.len(), "{path} link count");
            assert_eq!(
                fs.read_file(ino).unwrap(),
                expected_content,
                "{path} content"
            );
            let mut sorted_expected = expected_xattrs.clone();
            sorted_expected.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(fs.xattrs(ino).unwrap(), sorted_expected, "{path} xattrs");
        }
    }
}

#[test]
fn link_rejects_directory() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let err = w.link(Inode(2), "/x").unwrap_err();
    assert!(matches!(err, Ext4Error::IsADirectory));
    let dir_ino = w
        .mkdir(
            "/dir",
            DirSpec {
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
            },
        )
        .unwrap();
    let err = w.link(dir_ino, "/link-dir").unwrap_err();
    assert!(matches!(err, Ext4Error::IsADirectory));
}

#[test]
fn too_many_links_fails() {
    let params = FormatParams {
        uuid: [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ],
        blocks: 32768,
        block_size: 4096,
        inode_size: 512,
        inodes: None,
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: false,
    };
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 3,
            runs: vec![(0, b"hi\n".to_vec().into())],
        },
    };
    let base = w.write_file("/orig", file).unwrap();
    // Create 65534 additional names for a total of 65535 (the maximum link count).
    // The original file plus 65534 links reaches 65535, the limit.
    for i in 0..65534 {
        let path = format!("/link-{i:05}");
        let got = w.link(base, &path).unwrap();
        assert_eq!(got, base);
    }
    let err = w.link(base, "/overflow").unwrap_err();
    assert!(matches!(err, Ext4Error::TooManyLinks));
    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();
    let ino = resolve(&fs, "/orig");
    assert_eq!(fs.read_inode(ino).unwrap().links, 65535);
    assert_eq!(fs.read_file(ino).unwrap(), b"hi\n");
}

#[test]
fn nlink_checksum_updates() {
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
            size: 5,
            runs: vec![(0, b"hello".to_vec().into())],
        },
    };
    let base = w.write_file("/a.txt", file).unwrap();
    w.link(base, "/b.txt").unwrap();
    w.link(base, "/c.txt").unwrap();
    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();
    let ino = resolve(&fs, "/a.txt");
    let data = fs.read_inode(ino).unwrap();
    assert_eq!(data.links, 3);
    // Recompute checksum first-principles to prove rewrite covered it.
    let block_size = u64::from(params.block_size);
    let gdt_block = 1024 / block_size + 1;
    let gdt_off = gdt_block * block_size;
    let mut desc = vec![0u8; 64];
    dev.read_at(gdt_off, &mut desc).unwrap();
    let lo = u32::from_le_bytes(desc[0x8..0xc].try_into().unwrap());
    let hi = u32::from_le_bytes(desc[0x28..0x2c].try_into().unwrap());
    let table_block = u64::from(lo) | (u64::from(hi) << 32);
    let table_off = table_block * block_size;
    let inode_size = usize::from(params.inode_size);
    let idx = (ino.0 - 1) as usize;
    let rec_off = table_off + idx as u64 * inode_size as u64;
    let mut rec = vec![0u8; inode_size];
    dev.read_at(rec_off, &mut rec).unwrap();
    let seed = harness::kit::crc32c(u32::MAX, &params.uuid);
    let generation = u32::from_le_bytes(rec[0x64..0x68].try_into().unwrap());
    let has_hi = 128 + 32 >= 0x84;
    let calc = harness::kit::inode_checksum(seed, ino.0, generation, &rec, has_hi);
    let stored_lo = u16::from_le_bytes(rec[0x7c..0x7e].try_into().unwrap());
    let stored_hi = u16::from_le_bytes(rec[0x82..0x84].try_into().unwrap());
    let stored = u32::from(stored_lo) | (u32::from(stored_hi) << 16);
    assert_eq!(stored, calc);
    assert_eq!(fs.read_file(ino).unwrap(), b"hello");
}

#[test]
fn root_xattrs_survive() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let label = b"system_u:object_r:container_file_t:s0:c1022,c1023\0".to_vec();
    let root = DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: vec![(b"security.selinux".to_vec(), label.clone())],
    };
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, root).unwrap();
    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();
    let list = fs.xattrs(Inode(2)).unwrap();
    assert_eq!(list, vec![(b"security.selinux".to_vec(), label)]);
}

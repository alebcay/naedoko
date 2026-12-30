//! Extended attributes round-trip through the writer.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::SELINUX_LABEL;
use naedoko_block::BlockDevice;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{FileSystem, Inode};
use naedoko_testutil::InMemory;

fn params_from_manifest() -> FormatParams {
    let m = harness::load_manifest("xattrs");
    FormatParams {
        uuid: m.fs.uuid,
        blocks: m.fs.blocks,
        block_size: m.fs.block_size,
        inode_size: m.fs.inode_size,
        inodes: None,
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    }
}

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
fn small_list_stays_ibody() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: vec![(b"security.selinux".to_vec(), SELINUX_LABEL.to_vec())],
        content: FileContent {
            size: 3,
            runs: vec![(0, b"hi\n".to_vec().into())],
        },
    };
    let ino = w.write_file("/a.txt", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let list = fs.xattrs(ino).unwrap();
    assert_eq!(
        list,
        vec![(b"security.selinux".to_vec(), SELINUX_LABEL.to_vec())]
    );
    let data = fs.read_inode(ino).unwrap();
    assert_eq!(data.file_acl, 0);
}

#[test]
fn xattrs_scenario_round_trips() {
    let params = params_from_manifest();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let m = harness::load_manifest("xattrs");
    // Root xattrs for "/"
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

    // Collect unique paths that are files (xattrs scenario has only files at root)
    let mut paths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for x in &m.xattrs {
        if x.path != "/" {
            paths.insert(x.path.clone());
        }
    }
    for path in paths {
        let xattrs: Vec<(Vec<u8>, Vec<u8>)> = m
            .xattrs
            .iter()
            .filter(|x| x.path == path)
            .map(|x| (x.name.as_bytes().to_vec(), x.value.clone()))
            .collect();
        let tree_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios/xattrs/tree")
            .join(path.trim_start_matches('/'));
        let content = std::fs::read(&tree_path).unwrap();
        let file = FileSpec {
            mode: 0o644,
            uid: 0,
            gid: 0,
            xattrs,
            content: FileContent {
                size: content.len() as u64,
                runs: vec![(0, content.into())],
            },
        };
        w.write_file(&path, file).unwrap();
    }
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    // Verify each path's xattrs exactly match manifest grouping.
    let mut unique_paths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for x in &m.xattrs {
        unique_paths.insert(x.path.clone());
    }
    for path in unique_paths {
        let expected: Vec<(Vec<u8>, Vec<u8>)> = m
            .xattrs
            .iter()
            .filter(|x| x.path == path)
            .map(|x| (x.name.as_bytes().to_vec(), x.value.clone()))
            .collect();
        let ino = resolve(&fs, &path);
        let list = fs.xattrs(ino).unwrap();
        // The writer sorts by name; manifest order for this scenario already sorted.
        let mut sorted_expected = expected.clone();
        sorted_expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(list, sorted_expected, "xattrs for {path}");
        if path == "/external.bin" {
            let data = fs.read_inode(ino).unwrap();
            assert_ne!(data.file_acl, 0, "external.bin should spill to block");
        }
        if path == "/ibody.txt" {
            let data = fs.read_inode(ino).unwrap();
            assert_eq!(data.file_acl, 0, "ibody.txt should stay inline");
        }
    }
}

#[test]
fn empty_list_writes_no_header() {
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
    assert_eq!(fs.xattrs(ino).unwrap(), Vec::new());

    // Raw record should have no magic in extra area.
    let block_size = u64::from(params.block_size);
    let gdt_off = 1024u64 / block_size + 1;
    let gdt_base = gdt_off * block_size;
    let mut desc = [0u8; 64];
    dev.read_at(gdt_base, &mut desc).unwrap();
    let lo = u32::from_le_bytes(desc[0x8..0xc].try_into().unwrap());
    let hi = u32::from_le_bytes(desc[0x28..0x2c].try_into().unwrap());
    let table_block = u64::from(lo) | (u64::from(hi) << 32);
    let table_off = table_block * block_size;
    let inode_size = usize::from(params.inode_size);
    let idx = (ino.0 - 1) as usize;
    let rec_off = table_off + idx as u64 * inode_size as u64;
    let mut rec = vec![0u8; inode_size];
    dev.read_at(rec_off, &mut rec).unwrap();
    let ibody_start = 128 + 32;
    let area = &rec[ibody_start..];
    let magic = 0xEA02_0000u32.to_le_bytes();
    assert!(
        !area.windows(4).any(|w| w == magic),
        "empty list must not contain xattr magic"
    );
}

#[test]
fn names_use_prefix_indices() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: vec![
            (b"security.selinux".to_vec(), b"a".to_vec()),
            (b"trusted.foo".to_vec(), b"b".to_vec()),
            (b"user.bar".to_vec(), b"c".to_vec()),
        ],
        content: FileContent {
            size: 0,
            runs: vec![],
        },
    };
    let ino = w.write_file("/pref.txt", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let list = fs.xattrs(ino).unwrap();
    // Sorted order: security < trusted < user
    assert_eq!(
        list,
        vec![
            (b"security.selinux".to_vec(), b"a".to_vec()),
            (b"trusted.foo".to_vec(), b"b".to_vec()),
            (b"user.bar".to_vec(), b"c".to_vec()),
        ]
    );
    // Raw check of prefix indices.
    let block_size = u64::from(params.block_size);
    let gdt_off = 1024u64 / block_size + 1;
    let gdt_base = gdt_off * block_size;
    let mut desc = [0u8; 64];
    dev.read_at(gdt_base, &mut desc).unwrap();
    let lo = u32::from_le_bytes(desc[0x8..0xc].try_into().unwrap());
    let hi = u32::from_le_bytes(desc[0x28..0x2c].try_into().unwrap());
    let table_block = u64::from(lo) | (u64::from(hi) << 32);
    let table_off = table_block * block_size;
    let inode_size = usize::from(params.inode_size);
    let idx = (ino.0 - 1) as usize;
    let rec_off = table_off + idx as u64 * inode_size as u64;
    let mut rec = vec![0u8; inode_size];
    dev.read_at(rec_off, &mut rec).unwrap();
    let ibody_start = 128 + 32;
    assert_eq!(
        u32::from_le_bytes(rec[ibody_start..ibody_start + 4].try_into().unwrap()),
        0xEA02_0000,
        "magic"
    );
    // Entry1: e_name_index at offset ibody_start+4+1
    assert_eq!(rec[ibody_start + 4 + 1], 6, "security prefix index");
    // Entry2 offset: entry1 len = (16+7+3)&!3=24
    let e2 = ibody_start + 4 + 24;
    assert_eq!(rec[e2 + 1], 4, "trusted prefix index");
    let e3 = e2 + 20; // trusted entry len 20
    assert_eq!(rec[e3 + 1], 1, "user prefix index");
}

#[test]
fn oversized_xattrs_fail_badpath_without_leak() {
    let params = smoke_params();
    let block_size = params.block_size as usize;
    let total = params.blocks * u64::from(params.block_size);
    let huge_value = vec![0xAB; block_size];
    let mut dev_fail = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev_fail, &params, smoke_root()).unwrap();
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: vec![(b"user.overflow".to_vec(), huge_value)],
        content: FileContent {
            size: 0,
            runs: vec![],
        },
    };
    let err = w.write_file("/oversized.txt", file).unwrap_err();
    assert!(
        matches!(err, naedoko_ext4::Ext4Error::BadPath),
        "oversized list should fail BadPath, got {err:?}"
    );
    // No block leaked: finish still produces a valid image with exact accounting.
    w.finish().unwrap();
    let fs_fail = FileSystem::open(&dev_fail).unwrap();
    let mut dev_clean = InMemory::new(total).unwrap();
    let w2 = naedoko_ext4::write::Writer::format(&mut dev_clean, &params, smoke_root()).unwrap();
    w2.finish().unwrap();
    let fs_clean = FileSystem::open(&dev_clean).unwrap();
    let gd_fail = fs_fail.group_descriptor(naedoko_ext4::Group(0)).unwrap();
    let gd_clean = fs_clean.group_descriptor(naedoko_ext4::Group(0)).unwrap();
    assert_eq!(
        gd_fail.free_blocks(),
        gd_clean.free_blocks(),
        "block accounting leaked"
    );
    assert_eq!(
        gd_fail.free_inodes(),
        gd_clean.free_inodes(),
        "inode accounting leaked"
    );
    assert!(matches!(
        fs_fail.lookup(Inode(2), b"oversized.txt"),
        Err(naedoko_ext4::Ext4Error::NotFound)
    ));
}

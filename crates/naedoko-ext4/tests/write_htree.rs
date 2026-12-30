//! Htree directories: indexed layout for large directories.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use harness::kit;
use naedoko_block::BlockDevice;
use naedoko_testutil::InMemory;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{FileSystem, Inode};

// Local dirhash copy for the collision search, mirroring src/write/dirhash.rs.
fn dirhash(name: &[u8], seed: &[u32; 4]) -> (u32, u32) {
    let mut state = if *seed == [0, 0, 0, 0] {
        [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
    } else {
        *seed
    };
    let mut offset = 0usize;
    while offset < name.len() {
        let remaining = &name[offset..];
        let mut input = [0u32; 8];
        hash_words(remaining, &mut input, false);
        half_md4_transform(&mut state, &input);
        let chunk = core::cmp::min(remaining.len(), 32);
        let Some(next) = offset.checked_add(chunk) else {
            break;
        };
        offset = next;
    }
    let raw_major = state[1];
    let minor = state[2];
    let mut major = raw_major & !1;
    if major == 0xfffffffe {
        major = 0xfffffffc;
    }
    (major, minor)
}
fn hash_words(name: &[u8], out: &mut [u32], unsigned: bool) {
    let mut pad = name.len() as u32;
    pad |= pad.wrapping_shl(8);
    pad |= pad.wrapping_shl(16);
    let limit = match out.len().checked_mul(4) {
        Some(v) => v,
        None => usize::MAX,
    };
    let trunc = core::cmp::min(name.len(), limit);
    let mut remaining = &name[..trunc];
    for slot in out.iter_mut() {
        let mut word = pad;
        let n = core::cmp::min(remaining.len(), 4);
        if n == 4 {
            word = 0;
        }
        for &b in &remaining[..n] {
            let hb = hash_byte(b, unsigned);
            word = word.wrapping_shl(8).wrapping_add(hb);
        }
        *slot = word;
        if n <= remaining.len() {
            remaining = &remaining[n..];
        } else {
            remaining = &[];
        }
    }
}
fn hash_byte(b: u8, unsigned: bool) -> u32 {
    if unsigned {
        u32::from(b)
    } else {
        i32::from(b as i8) as u32
    }
}
fn f(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (!x & z)
}
fn g(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (x & z) | (y & z)
}
fn h(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}
#[allow(clippy::type_complexity)]
fn half_md4_transform(state: &mut [u32; 4], input: &[u32; 8]) {
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    type Round = (fn(u32, u32, u32) -> u32, u32, [usize; 8], [u32; 4]);
    let rounds: [Round; 3] = [
        (f, 0, [0, 1, 2, 3, 4, 5, 6, 7], [3, 7, 11, 19]),
        (g, 0x5a827999, [1, 3, 5, 7, 0, 2, 4, 6], [3, 5, 9, 13]),
        (h, 0x6ed9eba1, [3, 7, 2, 6, 1, 5, 0, 4], [3, 9, 11, 15]),
    ];
    for (func, constant, indices, rots) in rounds {
        for (i, &idx) in indices.iter().enumerate() {
            let word = input[idx].wrapping_add(constant);
            let rot = rots[i % 4];
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add(func(b, c, d))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                1 => {
                    d = d
                        .wrapping_add(func(a, b, c))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                2 => {
                    c = c
                        .wrapping_add(func(d, a, b))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                3 => {
                    b = b
                        .wrapping_add(func(c, d, a))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                _ => unreachable!(),
            }
        }
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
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

fn many_files_params() -> FormatParams {
    let manifest = harness::load_manifest("many-files");
    let fs = manifest.fs;
    let has_64bit = fs.features.iter().any(|f| f.name == "64bit");
    let has_metacsum = fs.features.iter().any(|f| f.name == "metadata_csum");
    let has_journal = fs.features.iter().any(|f| f.name == "has_journal");
    FormatParams {
        uuid: fs.uuid,
        blocks: fs.blocks,
        block_size: fs.block_size,
        inode_size: fs.inode_size,
        inodes: Some(4096),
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
fn many_files_round_trips() {
    let params = many_files_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let expected = expected_tree("many-files");
    let mut sorted = expected.clone();
    sorted.sort_by(|a, b| a.path.len().cmp(&b.path.len()).then(a.path.cmp(&b.path)));
    for entry in &sorted {
        if entry.path == "/" || entry.path == "/lost+found" {
            continue;
        }
        match &entry.kind {
            naedoko_ext4::TreeKind::Directory => {
                w.mkdir(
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
                w.write_file(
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

    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let entries = fs.list_dir(Inode(2)).unwrap();
    // Root should have dot, dotdot, lost+found and 1200 files
    assert_eq!(
        entries.len(),
        1203,
        "many-files root should have 1203 entries"
    );
    // Check INDEX flag set
    let root_inode = fs.read_inode(Inode(2)).unwrap();
    assert!(
        root_inode.flags & 0x1000 != 0,
        "root should have INDEX flag, got {:08x}",
        root_inode.flags
    );
    // Check that data blocks are leaf blocks, not a linear dirent block
    // Root's first block should be dx_root, not linear: dotdot rec_len is block_size-12
    let map = naedoko_ext4::ExtentMap::from_inode(&fs, Inode(2), &root_inode).unwrap();
    let (blk, _) = map.block_at(0).unwrap().unwrap();
    let off = blk.0 * u64::from(params.block_size);
    let mut block = vec![0u8; params.block_size as usize];
    dev.read_at(off, &mut block).unwrap();
    // dx_root has dot at 0 with rec_len 12 and dotdot at 12 with rec_len block_size-12
    let dotdot_rec_len = u16::from_le_bytes(block[16..18].try_into().unwrap());
    assert_eq!(
        dotdot_rec_len,
        (params.block_size - 12) as u16,
        "dx_root dotdot rec_len should be block_size-12"
    );
    // Verify a sample file reads correctly
    let sample_name = "file-0042.txt";
    let ino = fs.lookup(Inode(2), sample_name.as_bytes()).unwrap();
    let content = fs.read_file(ino).unwrap();
    let want = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "testdata/scenarios/many-files/tree/{}",
            sample_name
        )),
    )
    .unwrap();
    assert_eq!(content, want, "sample file should match");
}

#[test]
fn collision_names_share_a_leaf() {
    let params = smoke_params();
    let seed = naedoko_ext4::write::hash_seed(&params.uuid);
    // Search short names until two share major hash
    let mut seen: std::collections::BTreeMap<u32, Vec<u8>> = std::collections::BTreeMap::new();
    let mut pair: Option<(Vec<u8>, Vec<u8>)> = None;
    for i in 0..100000 {
        let name = format!("a{i}").into_bytes();
        let (major, _) = dirhash(&name, &seed);
        if let Some(prev) = seen.get(&major) {
            pair = Some((prev.clone(), name.clone()));
            break;
        } else {
            seen.insert(major, name);
        }
    }
    let (a, b) = pair.expect("should find colliding names within 100k");

    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    // Create a directory to hold the colliding files, with enough filler to force htree
    w.mkdir(
        "/testdir",
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        },
    )
    .unwrap();
    // Add filler to exceed one block: 300 files
    for i in 0..300 {
        let name = format!("/testdir/filler-{i:04}");
        w.write_file(
            &name,
            FileSpec {
                mode: 0o644,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
                content: FileContent {
                    size: 1,
                    runs: vec![(0, vec![b'x'].into())],
                },
            },
        )
        .unwrap();
    }
    // Now write colliding names
    for name in [&a, &b] {
        let path = format!("/testdir/{}", String::from_utf8_lossy(name));
        w.write_file(
            &path,
            FileSpec {
                mode: 0o644,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
                content: FileContent {
                    size: 1,
                    runs: vec![(0, vec![b'y'].into())],
                },
            },
        )
        .unwrap();
    }

    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let dir_ino = fs.lookup(Inode(2), b"testdir").unwrap();
    let entries = fs.list_dir(dir_ino).unwrap();
    assert!(
        entries.iter().any(|e| e.name == a),
        "should contain first colliding name"
    );
    assert!(
        entries.iter().any(|e| e.name == b),
        "should contain second colliding name"
    );

    // Check that directory is indexed
    let inode = fs.read_inode(dir_ino).unwrap();
    assert!(
        inode.flags & 0x1000 != 0,
        "testdir should be indexed, flags {:08x}",
        inode.flags
    );
    let map = naedoko_ext4::ExtentMap::from_inode(&fs, dir_ino, &inode).unwrap();
    let block_count = (inode.size / u64::from(params.block_size)) as usize;
    let mut leaf_blocks: Vec<Vec<naedoko_ext4::RawDirEntry>> = Vec::new();
    for logical in 1..block_count as u64 {
        if let Some((phys, _)) = map.block_at(logical).unwrap() {
            let off = phys.0 * u64::from(params.block_size);
            let mut block = vec![0u8; params.block_size as usize];
            dev.read_at(off, &mut block).unwrap();
            let mut entries_in_block = Vec::new();
            let tail_at = block.len() - 12;
            let mut off2 = 0usize;
            while off2 < tail_at {
                let rec_len =
                    u16::from_le_bytes(block[off2 + 4..off2 + 6].try_into().unwrap()) as usize;
                if rec_len < 8 {
                    break;
                }
                let ino = u32::from_le_bytes(block[off2..off2 + 4].try_into().unwrap());
                if ino != 0 {
                    let name_len = block[off2 + 6] as usize;
                    let name = block[off2 + 8..off2 + 8 + name_len].to_vec();
                    entries_in_block.push(name);
                }
                off2 += rec_len;
                if off2 >= tail_at {
                    break;
                }
            }
            leaf_blocks.push(
                entries_in_block
                    .into_iter()
                    .map(|n| naedoko_ext4::RawDirEntry {
                        name: n,
                        ino: Inode(0),
                        kind: 0,
                    })
                    .collect(),
            );
        }
    }
    let mut found = false;
    for leaf in &leaf_blocks {
        let has_a = leaf.iter().any(|e| e.name == a);
        let has_b = leaf.iter().any(|e| e.name == b);
        if has_a && has_b {
            found = true;
            break;
        }
    }
    assert!(found, "colliding names should share a leaf block");
}

#[test]
fn small_dirs_stay_linear() {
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
    let root_inode = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(
        root_inode.flags & 0x1000,
        0,
        "small root should not have INDEX flag"
    );
    // Raw block should be linear dirent block, not dx_root: dotdot rec_len is not block_size-12
    let map = naedoko_ext4::ExtentMap::from_inode(&fs, Inode(2), &root_inode).unwrap();
    let (blk, _) = map.block_at(0).unwrap().unwrap();
    let off = blk.0 * u64::from(params.block_size);
    let mut block = vec![0u8; params.block_size as usize];
    dev.read_at(off, &mut block).unwrap();
    let dotdot_rec_len = u16::from_le_bytes(block[16..18].try_into().unwrap());
    // Linear block's last entry (dotdot or later) extends to capacity, not block_size-12
    // For smoke root with 3 entries + dot/dotdot =5 entries, dotdot rec_len should be 12, not block_size-12
    // Check that it's not dx_root
    assert_ne!(
        dotdot_rec_len,
        (params.block_size - 12) as u16,
        "small dir should not have dx_root dotdot rec_len"
    );
}

#[test]
fn dx_checksum_first_principles() {
    let params = many_files_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let expected = expected_tree("many-files");
    let mut sorted = expected.clone();
    sorted.sort_by(|a, b| a.path.len().cmp(&b.path.len()).then(a.path.cmp(&b.path)));
    for entry in &sorted {
        if entry.path == "/" || entry.path == "/lost+found" {
            continue;
        }
        if let naedoko_ext4::TreeKind::File { content } = &entry.kind {
            w.write_file(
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
    }
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let root_inode = fs.read_inode(Inode(2)).unwrap();
    let map = naedoko_ext4::ExtentMap::from_inode(&fs, Inode(2), &root_inode).unwrap();
    let (blk, _) = map.block_at(0).unwrap().unwrap();
    let off = blk.0 * u64::from(params.block_size);
    let mut block = vec![0u8; params.block_size as usize];
    dev.read_at(off, &mut block).unwrap();

    let checksum_seed = kit::crc32c(u32::MAX, &params.uuid);
    let count = kit::le_u16(&block, 32 + 2) as usize;
    let limit = kit::le_u16(&block, 32) as usize;
    let tail_at = 32 + limit * 8;
    assert_eq!(tail_at + 8, block.len(), "tail should be at end");
    let stored = kit::le_u32(&block, tail_at + 4);
    let calc = kit::dx_block_checksum(checksum_seed, 2, 0, &block, 32, count);
    assert_eq!(
        stored, calc,
        "dx tail checksum should match first-principles"
    );
}

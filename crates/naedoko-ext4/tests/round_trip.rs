//! The round trip: `extract_tree` returns the tree each fixture was
//! built from, and a truncated image never returns a tree at all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use naedoko_block::InMemory;
use naedoko_ext4::{Ext4Error, ExtentMap, FileSystem, Group, Inode, TreeEntry};
use std::collections::{BTreeMap, BTreeSet};

/// The scenarios the phase has committed so far.
const SCENARIOS: [&str; 7] = [
    "smoke",
    "sparse",
    "dirs",
    "symlinks",
    "many-files",
    "xattrs",
    "hardlinks",
];

/// The extents flag in `i_flags`: 0x80000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const EXTENTS_FLAG: u32 = 0x80000;

/// The mode bits that name a file's type: the `i_mode` table's
/// "mutually-exclusive file types" run from 0x1000 to 0xC000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_TYPE_MASK: u16 = 0xF000;

/// The `i_mode` type of a directory: S_IFDIR, 0x4000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_DIR: u16 = 0x4000;

/// Opens the scenario's fixture and extracts its tree.
fn extracted(name: &str) -> Vec<TreeEntry> {
    let dev: InMemory = InMemory::with_data(harness::load_fixture(name));
    let fs = FileSystem::open(&dev).unwrap();
    fs.extract_tree().unwrap()
}

/// Asserts the scenario's extraction equals its derived tree.
fn assert_round_trips(name: &str) {
    assert_eq!(
        extracted(name),
        expected_tree(name),
        "the {name} scenario must round-trip"
    );
}

#[test]
fn round_trips_smoke() {
    assert_round_trips("smoke");
}

#[test]
fn round_trips_sparse() {
    assert_round_trips("sparse");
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
fn truncation_sweep_never_panics() {
    // The smoke fixture always runs; every scenario runs under
    // NAEDOKO_FULL_REGRESSION=1.
    let full = std::env::var_os("NAEDOKO_FULL_REGRESSION").is_some_and(|v| v == "1");
    for name in SCENARIOS {
        if name != "smoke" && !full {
            continue;
        }
        sweep(name);
    }
}

/// Mutates one dirent of the smoke root's first directory block in a
/// copy of the fixture, stores a fresh tail checksum over the mutated
/// bytes, and extracts the tree. The mutation receives the whole
/// 4096-byte block and the target record's block offset, so its
/// offsets are block-relative: the name at +8, name_len at +6, the
/// inode at +0.
fn extract_with_mutated_dirent(
    data: &[u8],
    target: &[u8],
    mutate: impl FnOnce(&mut [u8], usize),
) -> Result<Vec<TreeEntry>, Ext4Error> {
    let dev = InMemory::with_data(data.to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    let generation = fs.read_inode(Inode(2)).unwrap().generation;
    let bs = usize::try_from(fs.superblock().block_size()).unwrap();

    // The root's first directory block, from its own extent map.
    let root = fs.read_inode(Inode(2)).unwrap();
    let (physical, _) = ExtentMap::from_inode(&fs, Inode(2), &root)
        .and_then(|map| map.block_at(0))
        .unwrap()
        .unwrap();
    let base = usize::try_from(physical.0).unwrap() * bs;

    let mut data = data.to_vec();
    // Walk the block's records to the target entry: the records
    // advance by each rec_len
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>);
    // the checksum tail at the block's end is data, not a record.
    let mut at = base;
    let mut record = None;
    while at < base + bs - 12 {
        let rec_len = harness::kit::le_u16(&data, at + 4) as usize;
        assert!(rec_len >= 8, "the record at byte {at} is malformed");
        let name_len = data[at + 6] as usize;
        if &data[at + 8..at + 8 + name_len] == target {
            record = Some(at - base);
        }
        at += rec_len;
    }
    let record =
        record.unwrap_or_else(|| panic!("the root must list {}", String::from_utf8_lossy(target)));
    mutate(&mut data[base..base + bs], record);

    // A fresh tail checksum, so the mutation reaches the walk's rule
    // and not the block's checksum rule.
    let calc = harness::kit::dir_block_checksum(
        harness::kit::SMOKE_SEED,
        2,
        generation,
        &data[base..base + bs],
        bs - 12,
    );
    harness::kit::put(&mut data, base + bs - 4, &calc.to_le_bytes());

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    fs.extract_tree()
}

#[test]
fn rejects_a_directory_reached_twice() {
    // A dirent that points at a directory the walk already extracted
    // makes one inode appear under two paths. The format gives a
    // directory one parent, and the walk must refuse the shape rather
    // than follow it forever: extraction fails with BadDirectory.
    let result = extract_with_mutated_dirent(
        &harness::load_fixture("smoke"),
        b"empty-dir",
        |block, at| {
            harness::kit::put(block, at, &2u32.to_le_bytes());
        },
    );
    assert!(matches!(result, Err(Ext4Error::BadDirectory)));
}

#[test]
fn rejects_a_name_the_vfs_cannot_store() {
    // A name the VFS cannot address is a record no conformant creator
    // writes: `/` separates path components and NUL ends every kernel
    // filename string (kernel fs/namei.c), and an empty name is no
    // name at all. Each shape must fail the walk with BadDirectory,
    // never become an entry's path.
    let data = harness::load_fixture("smoke");
    // A separator inside the name: "empty-dir" becomes "empty/dir",
    // which under the root would build a path that names nothing.
    assert!(matches!(
        extract_with_mutated_dirent(&data, b"empty-dir", |block, at| {
            block[at + 8 + 5] = b'/';
        }),
        Err(Ext4Error::BadDirectory)
    ));
    // A NUL inside the name: "empty\0dir", which no path can carry.
    assert!(matches!(
        extract_with_mutated_dirent(&data, b"empty-dir", |block, at| {
            block[at + 8 + 5] = 0;
        }),
        Err(Ext4Error::BadDirectory)
    ));
    // An empty name: name_len zeroed, so the record names nothing.
    assert!(matches!(
        extract_with_mutated_dirent(&data, b"empty-dir", |block, at| {
            block[at + 6] = 0;
        }),
        Err(Ext4Error::BadDirectory)
    ));
}

/// Cuts the scenario's fixture at every boundary the helper derives
/// and asserts each cut fails the extraction.
///
/// Every boundary sits where a structure the walk itself reads begins,
/// so no cut can leave the whole tree readable: the inode table blocks
/// all lie below the data blocks the root directory needs, and each
/// later boundary names a structure a reachable inode claims.
fn sweep(name: &str) {
    let data = harness::load_fixture(name);
    for (cut, want_truncated) in boundaries(&data) {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let result = FileSystem::open(&dev).and_then(|fs| fs.extract_tree());
        if want_truncated {
            assert!(
                matches!(result, Err(Ext4Error::Truncated)),
                "a device cut at byte {cut} of {name} must fail with Truncated"
            );
        } else {
            assert!(
                result.is_err(),
                "a device cut at byte {cut} of {name} must fail"
            );
        }
    }
}

/// Derives the truncation boundaries of `data` from the reader's own
/// parsed structures, with each cut mapped to whether it must fail
/// with `Truncated` in particular.
///
/// The byte offsets come from the parsed superblock, the parsed group
/// descriptors, the parsed inode records and the parsed extent maps,
/// never from the fixture's bytes, so regenerating a fixture cannot
/// move a structure past the sweep.
fn boundaries(data: &[u8]) -> BTreeMap<usize, bool> {
    let dev = InMemory::with_data(data.to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    let bs = usize::try_from(sb.block_size()).unwrap();

    let mut cuts: BTreeMap<usize, bool> = BTreeMap::new();
    // A boundary marked `truncated` must fail with Truncated; any
    // other boundary must fail at all. The superblock sweep meets both
    // shapes (a cut before the magic is NotExt4), so it asserts only
    // failure.
    let mark = |cuts: &mut BTreeMap<usize, bool>, at: usize, truncated: bool| {
        let set = cuts.get(&at).copied().unwrap_or(false) | truncated;
        cuts.insert(at, set);
    };

    // The superblock: 1024 bytes at byte 1024
    // (<https://docs.kernel.org/filesystems/ext4/super.html>), so the
    // region ends at byte 2048. Every 64-byte boundary from 0 through
    // it cuts the image inside or short of the superblock.
    for at in (0..=2048usize).step_by(64) {
        mark(&mut cuts, at, false);
    }

    // Each group descriptor. The descriptors form "a single table that
    // follows the superblock in the first block group"
    // (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>): the
    // block after the block that holds the superblock's first byte.
    let gdt = (1024 / bs + 1) * bs;
    let desc_size = usize::from(sb.desc_size());
    // Each inode table block. The table spans the group's
    // s_inodes_per_group records of s_inode_size bytes, rounded up to
    // whole blocks (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
    let inode_size = usize::from(sb.inode_size());
    let per_block = bs / inode_size;
    let table_blocks = (sb.inodes_per_group() as usize).div_ceil(per_block);
    for group in 0..sb.group_count() {
        let at = gdt + group as usize * desc_size;
        mark(&mut cuts, at, true);
        let table =
            usize::try_from(fs.group_descriptor(Group(group)).unwrap().inode_table().0).unwrap();
        for block in 0..table_blocks {
            mark(&mut cuts, (table + block) * bs, true);
        }
    }

    // The first data block, s_first_data_block: 0 on this geometry, so
    // the cut falls before the superblock and only failure is
    // asserted (<https://docs.kernel.org/filesystems/ext4/super.html>).
    mark(&mut cuts, sb.first_data_block() as usize * bs, false);

    // The root directory's first data block, from its own extent map.
    let root = fs.read_inode(Inode(2)).unwrap();
    if let Ok(Some((physical, _))) =
        ExtentMap::from_inode(&fs, Inode(2), &root).and_then(|map| map.block_at(0))
    {
        mark(&mut cuts, usize::try_from(physical.0).unwrap() * bs, true);
    }

    // Every reachable inode: the external xattr block its i_file_acl
    // names, and the first extent index block its tree claims.
    let mut stack = vec![Inode(2)];
    let mut seen = BTreeSet::new();
    while let Some(ino) = stack.pop() {
        if !seen.insert(ino) {
            continue;
        }
        let inode = fs.read_inode(ino).unwrap();
        if inode.file_acl != 0 {
            mark(
                &mut cuts,
                usize::try_from(inode.file_acl).unwrap() * bs,
                true,
            );
        }
        // The extent root in i_block: eh_magic u16 at 0, eh_depth u16
        // at 6 (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
        // A depth of one or more names interior index entries; the
        // first sits at offset 12, its child block number widening
        // from ei_leaf_lo u32 at 16 and ei_leaf_hi u16 at 20 the way
        // the kernel's ext4_idx_pblock widens it.
        if inode.flags & EXTENTS_FLAG != 0 {
            let magic = u16::from_le_bytes([inode.block[0], inode.block[1]]);
            let depth = u16::from_le_bytes([inode.block[6], inode.block[7]]);
            if magic == 0xF30A && depth >= 1 {
                let lo = u32::from_le_bytes(inode.block[16..20].try_into().unwrap());
                let hi = u16::from_le_bytes(inode.block[20..22].try_into().unwrap());
                let block = u64::from(lo) | (u64::from(hi) << 32);
                mark(&mut cuts, usize::try_from(block).unwrap() * bs, true);
            }
        }
        if inode.mode & MODE_TYPE_MASK == MODE_DIR {
            for entry in fs.list_dir(ino).unwrap() {
                if entry.name != b"." && entry.name != b".." {
                    stack.push(entry.ino);
                }
            }
        }
    }
    cuts
}

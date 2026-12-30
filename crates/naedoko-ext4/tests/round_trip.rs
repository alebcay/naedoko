//! The round trip: `extract_tree` returns the tree each fixture was
//! built from, a truncated image fails where the walk claims bytes
//! past the cut, and corrupt records fail with the error that names
//! them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use naedoko_ext4::{Ext4Error, ExtentMap, FileSystem, Inode, TreeEntry};
use naedoko_testutil::InMemory;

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
        harness::truncation::sweep(name);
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

#[test]
fn rejects_a_symlink_target_the_vfs_cannot_store() {
    // The same VFS rule applies to a symlink's target: the kernel
    // resolves a target as a path, and every path is a NUL-terminated
    // byte string (kernel fs/namei.c), so a target holding a NUL names
    // one path up to the NUL and gibberish past it. No conformant
    // creator writes one — ext4_symlink stores the target the VFS
    // handed it (kernel fs/ext4/namei.c), and the VFS cannot hand it a
    // string with a NUL inside — so the walk must refuse the shape
    // with BadInode, not return a target no path can carry.
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let manifest = harness::load_manifest("symlinks");
    // The symlinks fixture's checksum seed: crc32c(~0, s_uuid), the
    // value mke2fs computed.
    let seed = harness::kit::crc32c(u32::MAX, &manifest.fs.uuid);
    let table = harness::kit::table_start(&fs);
    let fast = fs.lookup(Inode(2), b"fast-link").unwrap();

    let mut data = harness::load_fixture("symlinks");
    // The fast link's target sits in i_block at record offset 0x28
    // (<https://docs.kernel.org/filesystems/ext4/inodes.html>): a NUL
    // replaces its sixth byte, inside the 59 the size claims.
    let base = table + (fast.0 as usize - 1) * harness::kit::SMOKE_INODE_SIZE;
    data[base + 0x28 + 5] = 0;
    harness::kit::rechecksum_with(seed, &mut data, table, fast.0);

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    // `read_symlink` keeps the raw bytes — the reader-level API makes
    // no narrowing — so the walk is where the shape must fail.
    assert_eq!(fs.read_symlink(fast).unwrap()[5], 0);
    assert!(matches!(fs.extract_tree(), Err(Ext4Error::BadInode)));
}

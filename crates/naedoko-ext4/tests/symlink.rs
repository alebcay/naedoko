//! Symlink targets: the fast path from `i_block`, the slow path through
//! the extent map, and rejection of malformed symlink inodes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{self, SMOKE_INODE_SIZE, put, rechecksum_with, table_start};
use naedoko_testutil::InMemory;
use naedoko_ext4::{Ext4Error, ExtentMap, FileSystem, Inode};

/// The symlinks fixture's block size: the manifest's `[fs]` block_size.
const BS: usize = 4096;

/// The extents flag in `i_flags`: 0x80000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const EXTENTS_FLAG: u32 = 0x80000;

/// The target texts the scenario commits. fast-link holds a 59-byte
/// target, the largest a fast symlink stores in `i_block`;
/// boundary-link holds a 60-byte target, the smallest a data block
/// holds; multi-block-target.txt holds 4200 bytes, past one block.
const FAST_PATTERN: &str = "naedoko-fast-target-";
const FAST_LEN: usize = 59;
const BOUNDARY_PATTERN: &str = "naedoko-boundary-link-";
const BOUNDARY_LEN: usize = 60;
const MULTI_BLOCK_PATTERN: &str = "naedoko-multi-block-";
const MULTI_BLOCK_LEN: usize = 4200;

/// The pattern repeated to `len` bytes: the recipe the generator uses
/// for the `[[symlink]]` record's target.
fn repeated(pattern: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(pattern.as_bytes());
    }
    out.truncate(len);
    out
}

/// The symlinks fixture's checksum seed: crc32c(~0, s_uuid), derived
/// from the manifest's UUID the same way mke2fs computes it.
fn seed() -> u32 {
    let m = harness::load_manifest("symlinks");
    kit::crc32c(u32::MAX, &m.fs.uuid)
}

/// Mutates one inode record in a copy of the fixture, stores a fresh
/// checksum, and reads the symlink back. The mutation receives the
/// 512-byte record, so its offsets are record offsets: `i_size_lo` at
/// 0x04, `i_flags` at 0x20, `i_block` at 0x28
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
fn read_mutated(
    data: &[u8],
    table: usize,
    seed: u32,
    ino: u32,
    mutate: impl FnOnce(&mut [u8]),
) -> Result<Vec<u8>, Ext4Error> {
    let mut data = data.to_vec();
    let base = table + (ino as usize - 1) * SMOKE_INODE_SIZE;
    mutate(&mut data[base..base + SMOKE_INODE_SIZE]);
    rechecksum_with(seed, &mut data, table, ino);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    fs.read_symlink(Inode(ino))
}

#[test]
fn fast_symlink_target_from_iblock() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let fast = fs.lookup(Inode(2), b"fast-link").unwrap();
    let inode = fs.read_inode(fast).unwrap();
    // "The target of a symbolic link will be stored in this field
    // [i_block] if the target string is less than 60 bytes long"
    // (<https://docs.kernel.org/filesystems/ext4/ifork.html>): 59
    // bytes is the largest such target, and the size equals the
    // target's length.
    assert_eq!(inode.size, FAST_LEN as u64);
    // A fast symlink has no data blocks and no extent map: both the
    // kernel and e2fsprogs clear the extents flag when they write one
    // (kernel fs/ext4/namei.c, e2fsprogs lib/ext2fs/symlink.c).
    assert_eq!(inode.flags & EXTENTS_FLAG, 0);
    assert_eq!(inode.block_count, 0);
    // The target sits in i_block itself, and both creators write the
    // NUL terminator right past it: the kernel's memcpy copies
    // strlen + 1 bytes, e2fsprogs uses strcpy (kernel fs/ext4/namei.c,
    // e2fsprogs lib/ext2fs/symlink.c).
    let size = usize::try_from(inode.size).unwrap();
    assert_eq!(&inode.block[..size], &repeated(FAST_PATTERN, FAST_LEN)[..]);
    assert_eq!(inode.block[size], 0);
    assert_eq!(
        fs.read_symlink(fast).unwrap(),
        repeated(FAST_PATTERN, FAST_LEN)
    );
    // The root's listing types the link a symlink: file_type 7
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    let entries = fs.list_dir(Inode(2)).unwrap();
    let entry = entries
        .iter()
        .find(|entry| entry.name == b"fast-link")
        .unwrap();
    assert_eq!(entry.kind, 7);
    assert_eq!(entry.ino, fast);
}

#[test]
fn slow_symlink_target_from_extents() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let m = harness::load_manifest("symlinks");
    let slow = fs.lookup(Inode(2), b"slow-link").unwrap();
    let inode = fs.read_inode(slow).unwrap();
    // The manifest's [[symlink]] record: 4095 bytes, the longest slow
    // target any conformant creator writes.
    assert_eq!(inode.size, m.symlinks[0].length);
    // A slow symlink is extent-backed like any file: the extents flag
    // is set and the target's one data block counts eight 512-byte
    // sectors.
    assert_eq!(inode.flags & EXTENTS_FLAG, EXTENTS_FLAG);
    assert_eq!(inode.block_count, 8);
    let target = fs.read_symlink(slow).unwrap();
    let expected = repeated(&m.symlinks[0].pattern, m.symlinks[0].length as usize);
    assert_eq!(target, expected);
    // The slow path is the file path: the same bytes through the same
    // extent map.
    assert_eq!(fs.read_file(slow).unwrap(), target);
}

#[test]
fn boundary_target_of_sixty_bytes_is_slow() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let boundary = fs.lookup(Inode(2), b"boundary-link").unwrap();
    let inode = fs.read_inode(boundary).unwrap();
    // The boundary the kernel documentation names: a target of less
    // than 60 bytes fits in i_block, so 60 bytes is already a data
    // block. The size equals the target's length here as well.
    assert_eq!(inode.size, BOUNDARY_LEN as u64);
    assert_eq!(inode.block_count, 8);
    assert_eq!(
        fs.read_symlink(boundary).unwrap(),
        repeated(BOUNDARY_PATTERN, BOUNDARY_LEN)
    );
}

#[test]
fn rejects_a_fast_symlink_of_size_zero() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let seed = seed();
    let data = harness::load_fixture("symlinks");
    let table = table_start(&fs);
    let fast = fs.lookup(Inode(2), b"fast-link").unwrap();
    // A symlink with no target names nothing: the kernel refuses the
    // shape at inode read ("invalid fast symlink length", kernel
    // fs/ext4/inode.c), and e2fsck's pass 1 marks size zero invalid
    // (e2fsck pass1.c, e2fsck_pass1_check_symlink).
    let result = read_mutated(&data, table, seed, fast.0, |record| {
        put(record, 0x04, &0u32.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadInode)));
}

#[test]
fn rejects_a_fast_symlink_claiming_a_size_beyond_its_block() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let seed = seed();
    let data = harness::load_fixture("symlinks");
    let table = table_start(&fs);
    let fast = fs.lookup(Inode(2), b"fast-link").unwrap();
    // Sixty bytes or more cannot live in i_block: the size forces the
    // slow path, whose extent map the fast link's i_block does not
    // hold, and whose extents flag the fast link does not carry.
    for size in [60u32, 4095] {
        let result = read_mutated(&data, table, seed, fast.0, |record| {
            put(record, 0x04, &size.to_le_bytes());
        });
        assert!(
            matches!(result, Err(Ext4Error::BadInode)),
            "a fast symlink claiming a size of {size} must fail BadInode"
        );
    }
}

#[test]
fn rejects_a_fast_symlink_with_the_extents_flag() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let seed = seed();
    let data = harness::load_fixture("symlinks");
    let table = table_start(&fs);
    let fast = fs.lookup(Inode(2), b"fast-link").unwrap();
    let slow = fs.lookup(Inode(2), b"slow-link").unwrap();
    // No conformant creator sets the extents flag on a fast symlink,
    // and e2fsck's pass 1 refuses the shape (e2fsck pass1.c,
    // e2fsck_pass1_check_symlink): a size under 60 whose i_block
    // claims an extent header is a slow link shrunk corrupt, not a
    // fast link.
    let result = read_mutated(&data, table, seed, fast.0, |record| {
        let flags = kit::le_u32(record, 0x20);
        put(record, 0x20, &(flags | EXTENTS_FLAG).to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadInode)));
    // The same shape reached from the other side: the slow link
    // shrunk below 60 keeps its extents flag and the extent header in
    // its i_block, so the size classifies it fast while i_block holds
    // no target.
    let result = read_mutated(&data, table, seed, slow.0, |record| {
        put(record, 0x04, &59u32.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadInode)));
}

#[test]
fn device_cut_inside_the_slow_target_returns_truncated() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let data = harness::load_fixture("symlinks");
    let slow = fs.lookup(Inode(2), b"slow-link").unwrap();
    // The slow link's data block, from its own extent map: the number
    // debugfs -R "blocks /slow-link" prints (1582 in the committed
    // fixture).
    let inode = fs.read_inode(slow).unwrap();
    let map = ExtentMap::from_inode(&fs, slow, &inode).unwrap();
    let (physical, _unwritten) = map.block_at(0).unwrap().unwrap();
    let start = physical.0 as usize * BS;
    for cut in [start, start + 1, start + 2047, start + BS - 1] {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.read_symlink(slow), Err(Ext4Error::Truncated)),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }
    // A cut at the block's last byte keeps the whole target readable:
    // nothing the slow path needs lies above it.
    let dev = InMemory::with_data(data[..start + BS].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.read_symlink(slow).unwrap().len(), 4095);
}

#[test]
fn rejects_reading_a_symlink_from_a_non_symlink() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    // The root is a directory and multi-block-target.txt a regular
    // file: neither names a symlink inode.
    assert!(matches!(
        fs.read_symlink(Inode(2)),
        Err(Ext4Error::BadInode)
    ));
    let file = fs.lookup(Inode(2), b"multi-block-target.txt").unwrap();
    assert!(matches!(fs.read_symlink(file), Err(Ext4Error::BadInode)));
}

#[test]
fn reads_a_multiblock_slow_symlink() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("symlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let seed = seed();
    let mut data = harness::load_fixture("symlinks");
    let table = table_start(&fs);
    let file = fs.lookup(Inode(2), b"multi-block-target.txt").unwrap();
    // A target past one block is a shape the format allows and the
    // kernel reads, but no corpus creator can write: e2fsprogs caps a
    // slow symlink under the block size and e2fsck's pass 1 requires
    // exactly one data block. The test flips a committed regular file
    // into a symlink in memory, so its 4200 bytes become a target that
    // spans two data blocks.
    let base = table + (file.0 as usize - 1) * SMOKE_INODE_SIZE;
    // S_IFLNK | 0777: the mode every creator writes on a symlink.
    put(&mut data, base, &(0o120777u16).to_le_bytes());
    rechecksum_with(seed, &mut data, table, file.0);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(
        fs.read_symlink(file).unwrap(),
        repeated(MULTI_BLOCK_PATTERN, MULTI_BLOCK_LEN)
    );
    // The target spans two blocks: the bytes past 4096 come from the
    // second block of the file's extent.
    assert_eq!(
        fs.read_symlink(file).unwrap()[BS..],
        repeated(MULTI_BLOCK_PATTERN, MULTI_BLOCK_LEN)[BS..]
    );
}

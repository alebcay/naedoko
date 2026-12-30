//! htree directories: the dx_root and dx_node traversal, the dot and
//! dotdot fake dirents, and rejection of malformed index blocks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{self, le_u16, le_u32, put};
use naedoko_testutil::InMemory;
use naedoko_ext4::{Ext4Error, ExtentMap, FileSystem, Inode, RawDirEntry};
use std::path::PathBuf;

/// The many-files fixture's block size: the manifest's `[fs]` block_size.
const BS: usize = 4096;

/// The many-files fixture's root directory data block: physical block 4,
/// the number debugfs -R "blocks /" prints. The reindexed root is inode
/// 2, spans ten logical blocks, and its first block holds the `dx_root`;
/// debugfs -R "stat /" prints Flags 0x81000, the extents and INDEX bits
/// together. Everything here is pinned by the committed fixture.
const ROOT_BLOCK: usize = 4;

/// The offset of the countlimit within a `dx_root`: the fake dot record
/// (12 bytes), the fake dotdot record (12 bytes), then the 8-byte
/// `dx_root_info`
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
const ROOT_COUNTLIMIT: usize = 0x20;

/// The offset of the countlimit within a `dx_node`: right after the
/// 8-byte fake dirent. The kernel's `struct dx_node` lays the entries
/// out this way (fs/ext4/namei.h); the documentation's dx_node table
/// places them two bytes further on, a divergence the committed
/// fixture's bytes settle in the kernel's favor.
const NODE_COUNTLIMIT: usize = 0x8;

/// The entry capacity of the many-files dx_root: limit 507, the value
/// debugfs -R "htree_dump /" prints. (4096 - 12 - 12 - 8 - 8) / 8: the
/// dot and dotdot records, the tree info, and the `dx_tail`.
const ROOT_LIMIT: u16 = 507;

/// The entry capacity of a dx_node at this block size: (4096 - 8 - 8) /
/// 8, the fake dirent and the `dx_tail`.
const NODE_LIMIT: u16 = 510;

/// The many-files fixture's dx entries in use: count 9, the value
/// debugfs -R "htree_dump /" prints, one per leaf block.
const COUNT: u16 = 9;

/// Returns the committed `testdata/scenarios/many-files/tree`
/// directory, the oracle each file's content reads back against.
fn many_tree() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/scenarios/many-files/tree")
}

/// Returns the many-files fixture's checksum seed, crc32c(~0, s_uuid),
/// as mke2fs computed it from the manifest's UUID.
fn seed() -> u32 {
    kit::crc32c(u32::MAX, &harness::load_manifest("many-files").fs.uuid)
}

/// Lists the many-files root on a copy of `data`.
fn list_root(data: Vec<u8>) -> Result<Vec<RawDirEntry>, Ext4Error> {
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    fs.list_dir(Inode(2))
}

/// Mutates the many-files dx_root block in a copy of `data`, stores a
/// fresh dx_tail checksum over the mutated bytes, and lists the root.
/// The mutations keep limit and count valid, so the listing reaches the
/// checksum and must carry a matching one.
fn list_mutated_dx_root(
    data: &[u8],
    mutate: impl FnOnce(&mut [u8]),
) -> Result<Vec<RawDirEntry>, Ext4Error> {
    let mut data = data.to_vec();
    let base = ROOT_BLOCK * BS;
    mutate(&mut data[base..base + BS]);
    let count = usize::from(le_u16(&data, base + ROOT_COUNTLIMIT + 2));
    let calc = kit::dx_block_checksum(seed(), 2, 0, &data[base..base + BS], ROOT_COUNTLIMIT, count);
    put(&mut data, base + BS - 4, &calc.to_le_bytes());
    list_root(data)
}

/// Returns the entry named `name`, or panics when it is absent.
fn named<'a>(entries: &'a [RawDirEntry], name: &[u8]) -> &'a RawDirEntry {
    entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("no entry named {}", String::from_utf8_lossy(name)))
}

/// Collects one leaf block's entries the way the reader's per-block
/// walk does: advance by `rec_len`, stop before the 12-byte checksum
/// tail, skip inode-zero records. Checksums are the reader's job; the
/// scan only needs the entries.
fn collect_leaf_entries(block: &[u8]) -> Vec<RawDirEntry> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < BS - 12 {
        let rec_len = usize::from(le_u16(block, off + 4));
        assert!(rec_len >= 8, "the leaf walk must hold whole records");
        assert!(
            off + rec_len <= BS - 12,
            "the leaf walk must stay in the block"
        );
        if le_u32(block, off) != 0 {
            let name_len = usize::from(block[off + 6]);
            out.push(RawDirEntry {
                name: block[off + 8..off + 8 + name_len].to_vec(),
                ino: Inode(le_u32(block, off)),
                kind: block[off + 7],
            });
        }
        off += rec_len;
    }
    out
}

/// Returns whether a directory block that is not the first one hides an
/// interior index node: a first record that is unused and spans the
/// whole block, the trick that "is (ab)used to fool the old linear-scan
/// algorithm into skipping over those blocks containing the interior
/// tree node data" (<https://docs.kernel.org/filesystems/ext4/directory.html>).
fn hides_index_node(block: &[u8]) -> bool {
    le_u32(block, 0) == 0 && usize::from(le_u16(block, 4)) == BS
}

#[test]
fn loads_the_many_files_manifest() {
    let m = harness::load_manifest("many-files");
    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.block_size, 4096);
    assert_eq!(m.fs.inode_size, 512);
    // reindex = true is what made e2fsck rebuild the root as an htree.
    assert!(m.fs.reindex);
    assert_eq!(m.fs.features.len(), 12);
    assert_eq!(
        m.fs.uuid,
        [
            0x5e, 0x1f, 0x8a, 0x3c, 0x9d, 0x2b, 0x4c, 0x7e, 0xb1, 0xa6, 0x3f, 0x8d, 0x5c, 0x2e,
            0x7b, 0x9a
        ]
    );
    assert_eq!(
        m.fs.hash_seed,
        [
            0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
            0x22, 0x33
        ]
    );
    assert!(m.overrides.is_empty());
    assert!(m.xattrs.is_empty());
    assert!(m.hardlinks.is_empty());
    assert!(m.sparse.is_empty());
    assert!(m.symlinks.is_empty());
}

#[test]
fn lists_all_1200_files() {
    let dev = InMemory::with_data(harness::load_fixture("many-files"));
    let fs = FileSystem::open(&dev).unwrap();
    let entries = fs.list_dir(Inode(2)).unwrap();
    // The root holds dot, dotdot, lost+found and the 1200 files.
    assert_eq!(entries.len(), 1203);
    // Dot and dotdot come from the dx_root's fake dirents, and the image
    // root is its own parent.
    assert_eq!(named(&entries, b".").ino, Inode(2));
    assert_eq!(named(&entries, b"..").ino, Inode(2));
    assert_eq!(named(&entries, b".").kind, 2);
    assert_eq!(named(&entries, b"..").kind, 2);
    assert_eq!(named(&entries, b"lost+found").kind, 2);

    // Every file resolves through lookup and reads back its own
    // content from the committed tree: the listing proves the name
    // exists, lookup proves it resolves, the read proves the right
    // inode sat behind it in the right leaf.
    for i in 0..1200u32 {
        let name = format!("file-{i:04}.txt");
        let ino = fs.lookup(Inode(2), name.as_bytes()).unwrap();
        assert_eq!(named(&entries, name.as_bytes()).ino, ino);
        assert_eq!(named(&entries, name.as_bytes()).kind, 1);
        let want = std::fs::read(many_tree().join(&name)).unwrap();
        assert_eq!(
            fs.read_file(ino).unwrap(),
            want,
            "{name} must read back its own content"
        );
    }
    assert!(matches!(
        fs.lookup(Inode(2), b"missing.txt"),
        Err(Ext4Error::NotFound)
    ));
}

#[test]
fn dot_entries_replaced_by_dx_root() {
    let dev = InMemory::with_data(harness::load_fixture("many-files"));
    let fs = FileSystem::open(&dev).unwrap();
    // "The root of the tree always lives in the first data block of the
    // directory. By ext2 custom, the '.' and '..' entries must appear at
    // the beginning of this first block, so they are put here as two
    // struct ext4_dir_entry_2s and not stored in the tree"
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    let raw = fs.read_file(Inode(2)).unwrap();
    assert_eq!(raw.len(), 10 * BS);
    let root = &raw[..BS];

    // The fake dot record: this directory's own inode, a 12-byte record.
    assert_eq!(le_u32(root, 0), 2);
    assert_eq!(le_u16(root, 4), 12);
    assert_eq!(root[6], 1); // name_len
    assert_eq!(root[7], 2); // file_type: directory
    assert_eq!(&root[8..12], b".\0\0\0");

    // The fake dotdot record: the parent's inode (the image root is its
    // own parent), and "block_size - 12. The record length is long
    // enough to cover all htree data"
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    assert_eq!(le_u32(root, 12), 2);
    assert_eq!(le_u16(root, 16), (BS - 12) as u16);
    assert_eq!(root[18], 2); // name_len
    assert_eq!(root[19], 2); // file_type: directory
    assert_eq!(&root[20..24], b"..\0\0");

    // The dx_root_info: reserved_zero zero, hash_version 1 (half MD4,
    // the value debugfs htree_dump prints), info_length 8,
    // indirect_levels 0, unused_flags 0.
    assert_eq!(le_u32(root, 24), 0);
    assert_eq!(root[28], 1);
    assert_eq!(root[29], 8);
    assert_eq!(root[30], 0);
    assert_eq!(root[31], 0);

    // The countlimit: limit 507, the block's whole entry capacity under
    // metadata_csum, and count 9, one entry per leaf block. The entries
    // name the leaves in logical-block order, the numbers debugfs
    // htree_dump prints.
    assert_eq!(le_u16(root, ROOT_COUNTLIMIT), ROOT_LIMIT);
    assert_eq!(le_u16(root, ROOT_COUNTLIMIT + 2), COUNT);
    for (i, expect) in (1..=9u32).enumerate() {
        let at = ROOT_COUNTLIMIT + i * 8 + 4;
        assert_eq!(
            le_u32(root, at) & 0x0FFF_FFFF,
            expect,
            "entry {i} names leaf {expect}"
        );
    }

    // The dx_tail: the last 8 bytes of the block, dt_reserved zero and
    // a checksum that matches the bytes from first principles.
    assert_eq!(le_u32(root, BS - 8), 0);
    let calc = kit::dx_block_checksum(seed(), 2, 0, root, ROOT_COUNTLIMIT, usize::from(COUNT));
    assert_eq!(le_u32(root, BS - 4), calc);

    // The reader returns dot and dotdot from these fake dirents, and
    // exactly once each: the leaves hold no dot records of their own.
    let entries = fs.list_dir(Inode(2)).unwrap();
    assert_eq!(entries.iter().filter(|e| e.name == b".").count(), 1);
    assert_eq!(entries.iter().filter(|e| e.name == b"..").count(), 1);
}

#[test]
fn indexed_listing_matches_a_linear_scan_of_the_blocks() {
    let dev = InMemory::with_data(harness::load_fixture("many-files"));
    let fs = FileSystem::open(&dev).unwrap();
    let indexed = fs.list_dir(Inode(2)).unwrap();

    // The same listing through a test-side linear scan, the walk the old
    // ext2 algorithm runs: read every block, skip the ones that hide
    // index nodes, parse the rest as leaves, and take dot and dotdot
    // from the first block's records.
    let raw = fs.read_file(Inode(2)).unwrap();
    let mut linear = Vec::new();
    for (i, block) in raw.chunks(BS).enumerate() {
        if i == 0 {
            // The dx_root: dot and dotdot are its two leading records.
            for (at, len) in [(0usize, 1usize), (12, 2)] {
                if le_u32(block, at) != 0 {
                    linear.push(RawDirEntry {
                        name: block[at + 8..at + 8 + len].to_vec(),
                        ino: Inode(le_u32(block, at)),
                        kind: block[at + 7],
                    });
                }
            }
        } else if !hides_index_node(block) {
            linear.extend(collect_leaf_entries(block));
        }
    }
    assert_eq!(indexed, linear);
}

#[test]
fn the_smoke_root_stays_linear_and_the_many_files_root_is_indexed() {
    // The reader picks the walk the way the kernel's is_dx does: the
    // dir_index feature and the inode's INDEX flag together
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>). The
    // smoke root carries the feature but not the flag: the linear walk.
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    assert!(fs.read_inode(Inode(2)).unwrap().flags & 0x1000 == 0);
    assert_eq!(fs.list_dir(Inode(2)).unwrap().len(), 5);

    // The many-files root carries both: the htree walk.
    let dev = InMemory::with_data(harness::load_fixture("many-files"));
    let fs = FileSystem::open(&dev).unwrap();
    assert!(fs.read_inode(Inode(2)).unwrap().flags & 0x1000 != 0);
    assert_eq!(fs.list_dir(Inode(2)).unwrap().len(), 1203);
}

#[test]
fn rejects_dx_count_beyond_block() {
    let data = harness::load_fixture("many-files");
    // The count sits at dx_root offset 0x22. A count past the limit
    // names entries the block cannot hold: 508 fills the block to its
    // last byte and leaves the dx_tail none, 600 runs past the block
    // end, and u16::MAX runs far past it. The reader checks limit and
    // count before the checksum, so no fresh checksum is needed.
    for bad in [ROOT_LIMIT + 1, 600, u16::MAX] {
        let mut data = data.clone();
        put(
            &mut data,
            ROOT_BLOCK * BS + ROOT_COUNTLIMIT + 2,
            &bad.to_le_bytes(),
        );
        assert!(
            matches!(list_root(data), Err(Ext4Error::BadDirectory)),
            "count {bad} must fail BadDirectory"
        );
    }
}

#[test]
fn rejects_dx_count_zero() {
    let data = harness::load_fixture("many-files");
    // "The root of the tree always lives in the first data block" and
    // must name at least one child: a count of zero is an empty index.
    let mut data = data.clone();
    put(
        &mut data,
        ROOT_BLOCK * BS + ROOT_COUNTLIMIT + 2,
        &0u16.to_le_bytes(),
    );
    assert!(matches!(list_root(data), Err(Ext4Error::BadDirectory)));
}

#[test]
fn rejects_indirect_levels_past_one() {
    let data = harness::load_fixture("many-files");
    // The kernel refuses indirect_levels >= EXT4_HTREE_LEVEL_COMPAT (2)
    // unless the largedir feature is set (kernel fs/ext4/namei.c,
    // dx_probe), and the reader refuses largedir at open, so a supported
    // filesystem holds at most one level of interior nodes. The
    // documentation's "cannot be larger than 2" is looser than the
    // kernel; the kernel governs.
    let mut data = data.clone();
    put(&mut data, ROOT_BLOCK * BS + 0x1E, &2u8.to_le_bytes());
    assert!(matches!(list_root(data), Err(Ext4Error::BadDirectory)));
}

#[test]
fn rejects_leaf_block_referenced_twice() {
    let data = harness::load_fixture("many-files");
    // Entry 0 names leaf 1 (its block at 0x24) and entry 1 names leaf 2
    // (at 0x2C). Pointing entry 1 at leaf 1 collects the same leaf
    // twice, a shape no conformant creator writes.
    let result = list_mutated_dx_root(&data, |root| {
        put(root, 0x2C, &1u32.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadDirectory)));
}

#[test]
fn rejects_an_entry_pointing_at_the_root_block() {
    let data = harness::load_fixture("many-files");
    // A child that points at block 0 loops the tree back to its root;
    // the kernel refuses it as a cycle ("tree cycle block %u points
    // back to block %u", kernel fs/ext4/namei.c).
    let result = list_mutated_dx_root(&data, |root| {
        put(root, 0x2C, &0u32.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadDirectory)));
}

#[test]
fn rejects_an_entry_pointing_past_the_directory() {
    let data = harness::load_fixture("many-files");
    // The directory spans ten logical blocks; a block number past its
    // size names nothing it holds. The kernel refuses the same shape
    // ("Attempting to read directory block (%u) that is past i_size").
    let result = list_mutated_dx_root(&data, |root| {
        put(root, 0x2C, &100u32.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadDirectory)));
}

/// Rebuilds the many-files fixture's tree in memory with one level of
/// interior nodes: logical leaf 9 becomes a dx_node that names leaves 1
/// through 8, and the dx_root gains indirect_levels 1 and points its
/// only entry at the node. Returns the mutated image and the entries
/// that the old leaf 9 held, which the new tree no longer reaches.
fn rebuild_two_level(data: &[u8]) -> (Vec<u8>, Vec<RawDirEntry>) {
    let dev = InMemory::with_data(data.to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(inode.generation, 0);
    let map = ExtentMap::from_inode(&fs, Inode(2), &inode).unwrap();
    let lost = collect_leaf_entries(&fs.read_file(Inode(2)).unwrap()[9 * BS..10 * BS]);

    let mut data = data.to_vec();
    // The node block: a fake dirent that is unused and spans the whole
    // block, the countlimit at 8, and eight entries naming leaves 1..8.
    // The entry hashes stay zero: the traversal ignores them, and the
    // format assigns them no meaning a listing reads.
    let (node_block, _) = map.block_at(9).unwrap().unwrap();
    let node = usize::try_from(node_block.0).unwrap() * BS;
    data[node..node + BS].fill(0);
    put(&mut data, node + 4, &(BS as u16).to_le_bytes());
    put(&mut data, node + NODE_COUNTLIMIT, &NODE_LIMIT.to_le_bytes());
    put(&mut data, node + NODE_COUNTLIMIT + 2, &8u16.to_le_bytes());
    for i in 0..8usize {
        put(
            &mut data,
            node + NODE_COUNTLIMIT + 4 + i * 8,
            &((i + 1) as u32).to_le_bytes(),
        );
    }
    let calc = kit::dx_block_checksum(seed(), 2, 0, &data[node..node + BS], NODE_COUNTLIMIT, 8);
    put(&mut data, node + BS - 4, &calc.to_le_bytes());

    // The root gains the level and points its one entry at the node.
    let root_base = ROOT_BLOCK * BS;
    put(&mut data, root_base + 0x1E, &1u8.to_le_bytes());
    put(
        &mut data,
        root_base + ROOT_COUNTLIMIT + 2,
        &1u16.to_le_bytes(),
    );
    put(
        &mut data,
        root_base + ROOT_COUNTLIMIT + 4,
        &9u32.to_le_bytes(),
    );
    let calc = kit::dx_block_checksum(
        seed(),
        2,
        0,
        &data[root_base..root_base + BS],
        ROOT_COUNTLIMIT,
        1,
    );
    put(&mut data, root_base + BS - 4, &calc.to_le_bytes());
    (data, lost)
}

#[test]
fn a_synthetic_dx_node_level_lists_through_index_blocks() {
    let data = harness::load_fixture("many-files");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let indexed = fs.list_dir(Inode(2)).unwrap();

    // The committed tree is one level deep: the root points straight at
    // its nine leaves. No corpus creator the generator can run builds a
    // small directory with interior nodes, so the test rebuilds the
    // tree in memory and walks the node level.
    let (data, lost) = rebuild_two_level(&data);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let entries = fs.list_dir(Inode(2)).unwrap();

    // The new tree reaches every leaf the old one did except the block
    // that became the node, and collects them in the same order.
    let expected: Vec<RawDirEntry> = indexed
        .iter()
        .filter(|e| !lost.iter().any(|l| l.name == e.name))
        .cloned()
        .collect();
    assert_eq!(entries, expected);

    // A surviving name resolves through the node level and reads back
    // its own content from the committed tree.
    let survivor = expected
        .iter()
        .find(|e| e.name.starts_with(b"file-"))
        .unwrap();
    let ino = fs.lookup(Inode(2), &survivor.name).unwrap();
    assert_eq!(ino, survivor.ino);
    let name = String::from_utf8(survivor.name.clone()).unwrap();
    assert_eq!(
        fs.read_file(ino).unwrap(),
        std::fs::read(many_tree().join(&name)).unwrap()
    );
}

#[test]
fn rejects_an_index_block_referenced_twice() {
    let data = harness::load_fixture("many-files");
    // On the two-level tree, a second root entry naming the same node
    // walks the node twice: the collected leaves repeat, so the walk
    // rejects the tree.
    let (mut data, _) = rebuild_two_level(&data);
    // count 2: the slot 1 entry at 0x28 names the node again.
    let base = ROOT_BLOCK * BS;
    put(&mut data, base + ROOT_COUNTLIMIT + 2, &2u16.to_le_bytes());
    put(
        &mut data,
        base + ROOT_COUNTLIMIT + 8 + 4,
        &9u32.to_le_bytes(),
    );
    let calc = kit::dx_block_checksum(seed(), 2, 0, &data[base..base + BS], ROOT_COUNTLIMIT, 2);
    put(&mut data, base + BS - 4, &calc.to_le_bytes());
    assert!(matches!(list_root(data), Err(Ext4Error::BadDirectory)));
}

#[test]
fn device_cut_inside_an_index_block_returns_truncated() {
    let data = harness::load_fixture("many-files");
    // The dx_root block is the first structure the listing reads, but
    // not the only one: cuts inside it end the image inside whichever
    // structure the walk meets next, and the error is Truncated every
    // time, never a panic.
    let start = ROOT_BLOCK * BS;
    for cut in [start, start + 1, start + 2047, start + BS - 1] {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.list_dir(Inode(2)), Err(Ext4Error::Truncated)),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }

    // A cut inside a leaf the index names fails the same way: the
    // reader reads the directory's whole content before it walks the
    // tree. The block is the first leaf, physical 1747, the number
    // debugfs -R "blocks /" prints.
    let leaf = 1747 * BS;
    for cut in [leaf, leaf + 1, leaf + 2047, leaf + BS - 1] {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.list_dir(Inode(2)), Err(Ext4Error::Truncated)),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }
    // A cut at the last leaf's final byte keeps the whole listing
    // readable: nothing the walk needs lies above it.
    let end = 2788 * BS + BS;
    let dev = InMemory::with_data(data[..end].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.list_dir(Inode(2)).unwrap().len(), 1203);
}

//! Deep extent trees and sparse files: index-node traversal against synthetic fixtures and the sparse scenario.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{SMOKE_SEED, extent_block_checksum, put, rechecksum, table_start};
use naedoko_testutil::InMemory;
use naedoko_ext4::{Block, Ext4Error, ExtentMap, FileSystem, Inode};

/// The block size of both fixtures: the manifests' `[fs]` block_size.
const BLOCK_SIZE: usize = 4096;

/// The `eh_max` of a full block-sized node: (4096 - 12) / 12 = 340
/// entries, the kernel's `ext4_ext_space_block`
/// (fs/ext4/extents.c). With the header this reaches byte 4092, and
/// the checksum tail fills the block's last four bytes.
const NODE_MAX: u16 = 340;

/// Unallocated inode 3 in the smoke fixture: its record holds no
/// fields but the stored checksum, the scratch space every synthetic
/// tree below is written into.
const SCRATCH_INO: u32 = 3;

/// The smoke fixture's tail blocks are zero: the synthetic trees
/// write their nodes and data there.
const SCRATCH_BLOCK: usize = 4080;

/// The byte offset of a node's checksum tail: 12 bytes of header plus
/// `eh_max` 12-byte entry slots (kernel fs/ext4/ext4_extents.h,
/// `EXT4_EXTENT_TAIL_OFFSET`).
const TAIL_AT: usize = 12 + 12 * NODE_MAX as usize;

/// The bytes `Fixture::data_block` writes: the pattern repeated to a
/// full block.
fn filled(pattern: &[u8]) -> Vec<u8> {
    (0..BLOCK_SIZE)
        .map(|i| pattern[i % pattern.len()])
        .collect()
}

/// A synthetic-tree builder over the smoke fixture: node blocks and
/// data go into the zero tail blocks, the root goes into the scratch
/// inode, and every checksum the reader verifies is recomputed after
/// each write, the house pattern. Test-support code, not production.
struct Fixture {
    data: Vec<u8>,
    table: usize,
    next_block: usize,
}

impl Fixture {
    /// Loads the smoke fixture and proves the scratch space is empty.
    fn new() -> Fixture {
        let data = harness::load_fixture("smoke");
        let dev = InMemory::with_data(data.clone());
        let fs = FileSystem::open(&dev).unwrap();
        let table = table_start(&fs);
        // The scratch record holds no fields but the checksum, so it
        // is a clean slate: mode zero, no extents flag, an empty
        // i_block, no extended area.
        let record = harness::kit::smoke_record(&data, table, SCRATCH_INO);
        assert_eq!(harness::kit::le_u16(record, 0x00), 0);
        assert_eq!(harness::kit::le_u32(record, 0x20), 0);
        assert!(record[0x28..0x64].iter().all(|&b| b == 0));
        assert_eq!(harness::kit::le_u16(record, 0x80), 0);
        // The scratch blocks are untouched.
        let start = SCRATCH_BLOCK * BLOCK_SIZE;
        assert!(data[start..][..16 * BLOCK_SIZE].iter().all(|&b| b == 0));
        Fixture {
            data,
            table,
            next_block: SCRATCH_BLOCK,
        }
    }

    /// Claims the next scratch block.
    fn block(&mut self) -> u64 {
        let block = self.next_block as u64;
        self.next_block += 1;
        block
    }

    /// Writes an index node into the block `block`: a header at
    /// `depth` and one 12-byte `ext4_extent_index` entry per tuple,
    /// then a fresh tail checksum.
    fn index_node_at(&mut self, block: u64, depth: u16, entries: &[(u32, u64)]) {
        let at = block as usize * BLOCK_SIZE;
        let node = &mut self.data[at..at + BLOCK_SIZE];
        put(node, 0, &0xF30Au16.to_le_bytes()); // eh_magic
        put(node, 2, &(entries.len() as u16).to_le_bytes()); // eh_entries
        put(node, 4, &NODE_MAX.to_le_bytes()); // eh_max
        put(node, 6, &depth.to_le_bytes()); // eh_depth
        put(node, 8, &0u32.to_le_bytes()); // eh_generation
        for (i, &(ei_block, leaf)) in entries.iter().enumerate() {
            let e = 12 + i * 12;
            put(node, e, &ei_block.to_le_bytes()); // ei_block
            put(node, e + 4, &(leaf as u32).to_le_bytes()); // ei_leaf_lo
            put(node, e + 8, &((leaf >> 32) as u16).to_le_bytes()); // ei_leaf_hi
            put(node, e + 10, &0u16.to_le_bytes()); // ei_unused
        }
        let csum = extent_block_checksum(SMOKE_SEED, SCRATCH_INO, 0, node, TAIL_AT);
        put(node, TAIL_AT, &csum.to_le_bytes());
    }

    /// Writes an index node into a fresh scratch block and returns
    /// the block's number.
    fn index_node(&mut self, depth: u16, entries: &[(u32, u64)]) -> u64 {
        let block = self.block();
        self.index_node_at(block, depth, entries);
        block
    }

    /// Writes a leaf node into a fresh scratch block: one 12-byte
    /// `ext4_extent` entry per (ee_block, ee_len, physical) tuple,
    /// then a fresh tail checksum.
    fn leaf_node(&mut self, entries: &[(u32, u16, u64)]) -> u64 {
        let block = self.block();
        let at = block as usize * BLOCK_SIZE;
        let node = &mut self.data[at..at + BLOCK_SIZE];
        put(node, 0, &0xF30Au16.to_le_bytes()); // eh_magic
        put(node, 2, &(entries.len() as u16).to_le_bytes()); // eh_entries
        put(node, 4, &NODE_MAX.to_le_bytes()); // eh_max
        put(node, 6, &0u16.to_le_bytes()); // eh_depth: a leaf
        put(node, 8, &0u32.to_le_bytes()); // eh_generation
        for (i, &(ee_block, ee_len, physical)) in entries.iter().enumerate() {
            let e = 12 + i * 12;
            put(node, e, &ee_block.to_le_bytes()); // ee_block
            put(node, e + 4, &ee_len.to_le_bytes()); // ee_len
            put(node, e + 6, &((physical >> 32) as u16).to_le_bytes()); // ee_start_hi
            put(node, e + 8, &(physical as u32).to_le_bytes()); // ee_start_lo
        }
        let csum = extent_block_checksum(SMOKE_SEED, SCRATCH_INO, 0, node, TAIL_AT);
        put(node, TAIL_AT, &csum.to_le_bytes());
        block
    }

    /// Writes a data block filled with `pattern` and returns its
    /// number. Data blocks carry no checksum.
    fn data_block(&mut self, pattern: &[u8]) -> u64 {
        let block = self.block();
        let at = block as usize * BLOCK_SIZE;
        self.data[at..at + BLOCK_SIZE].copy_from_slice(&filled(pattern));
        block
    }

    /// Writes the tree root into the scratch inode's record: mode
    /// 0644, one link, the extents flag, the size, and an index node
    /// in `i_block` at `depth`, then a fresh inode checksum. The root
    /// holds four entries, the inode tree's capacity (the kernel's
    /// `ext4_ext_space_root_idx`).
    fn root_index(&mut self, size: u64, depth: u16, entries: &[(u32, u64)]) {
        let base = self.table + (SCRATCH_INO as usize - 1) * harness::kit::SMOKE_INODE_SIZE;
        let record = &mut self.data[base..base + harness::kit::SMOKE_INODE_SIZE];
        put(record, 0x00, &0o100644u16.to_le_bytes()); // i_mode
        put(record, 0x04, &(size as u32).to_le_bytes()); // i_size_lo
        put(record, 0x1A, &1u16.to_le_bytes()); // i_links_count
        put(record, 0x20, &0x80000u32.to_le_bytes()); // i_flags: extents
        put(record, 0x28, &0xF30Au16.to_le_bytes()); // eh_magic
        put(record, 0x2A, &(entries.len() as u16).to_le_bytes()); // eh_entries
        put(record, 0x2C, &4u16.to_le_bytes()); // eh_max: root capacity
        put(record, 0x2E, &depth.to_le_bytes()); // eh_depth
        put(record, 0x30, &0u32.to_le_bytes()); // eh_generation
        for (i, &(ei_block, leaf)) in entries.iter().enumerate() {
            let e = 0x34 + i * 12;
            put(record, e, &ei_block.to_le_bytes()); // ei_block
            put(record, e + 4, &(leaf as u32).to_le_bytes()); // ei_leaf_lo
            put(record, e + 8, &((leaf >> 32) as u16).to_le_bytes()); // ei_leaf_hi
        }
        rechecksum(&mut self.data, self.table, SCRATCH_INO);
    }
}

/// The bytes a manifest run declares: its pattern repeated to the
/// length, or the bytes of its source file under the scenario's
/// `tree/`.
fn run_bytes(run: &harness::SparseRun) -> Vec<u8> {
    match &run.content {
        harness::SparseContent::Pattern(text) => {
            text.bytes().cycle().take(run.length as usize).collect()
        }
        harness::SparseContent::Source(name) => {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/scenarios/sparse/tree")
                .join(name);
            let bytes = std::fs::read(path).unwrap();
            assert_eq!(bytes.len() as u64, run.length);
            bytes
        }
    }
}

#[test]
fn sparse_file_reads_zero_holes() {
    let m = harness::load_manifest("sparse");
    let dev = InMemory::with_data(harness::load_fixture("sparse"));
    let fs = FileSystem::open(&dev).unwrap();

    // /sparse.bin is inode 13, the number debugfs -R "stat
    // /sparse.bin" prints on the committed fixture (Mode: 0644, Size:
    // 4194304, EXTENTS: (0-2):1579-1581, (1023):1582): the two data
    // runs are the only extents, and the hole between them is true
    // absence, no unwritten extents.
    let content = fs.read_file(Inode(13)).unwrap();
    let file = &m.sparse[0];
    assert_eq!(file.path, "/sparse.bin");
    assert_eq!(content.len() as u64, file.size);

    // Both data runs read back exactly.
    for run in &file.runs {
        let expected = run_bytes(run);
        let at = run.offset as usize;
        assert_eq!(&content[at..at + run.length as usize], &expected[..]);
    }

    // The middle reads as zeros.
    let hole = file.runs[0].offset + file.runs[0].length..file.runs[1].offset;
    assert_eq!(hole, 12_288..4_190_208);
    let hole = hole.start as usize..hole.end as usize;
    assert!(content[hole].iter().all(|&b| b == 0));

    // The map resolves the two runs and no more: logical block 3
    // begins the hole and 1023 is the tail run's block.
    let inode = fs.read_inode(Inode(13)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(13), &inode).unwrap();
    let (head, _) = map.block_at(0).unwrap().unwrap();
    let (tail, _) = map.block_at(1023).unwrap().unwrap();
    assert!(map.block_at(2).unwrap().is_some());
    assert_eq!(map.block_at(3).unwrap(), None);
    assert_eq!(map.block_at(1022).unwrap(), None);
    assert_ne!(head, tail);
}

#[test]
fn synthetic_depth_one_and_five_walk() {
    // Depth 1: the root indexes one leaf holding two extents with a
    // hole between them.
    let mut f = Fixture::new();
    let a = f.data_block(b"depth-one-A");
    let b = f.data_block(b"depth-one-B");
    let leaf = f.leaf_node(&[(0, 1, a), (5, 1, b)]);
    f.root_index(6 * BLOCK_SIZE as u64, 1, &[(0, leaf)]);

    let dev = InMemory::with_data(f.data);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(SCRATCH_INO)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(SCRATCH_INO), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), Some((Block(a), false)));
    assert_eq!(map.block_at(1).unwrap(), None);
    assert_eq!(map.block_at(5).unwrap(), Some((Block(b), false)));

    let content = fs.read_file(Inode(SCRATCH_INO)).unwrap();
    assert_eq!(content.len(), 6 * BLOCK_SIZE);
    assert_eq!(&content[..BLOCK_SIZE], &filled(b"depth-one-A")[..]);
    assert!(content[BLOCK_SIZE..5 * BLOCK_SIZE].iter().all(|&x| x == 0));
    assert_eq!(&content[5 * BLOCK_SIZE..], &filled(b"depth-one-B")[..]);

    // Depth 5: a chain of single-index nodes, the format's deepest
    // tree. The docs: "The extent tree can be at most 5 levels deep"
    // (<https://docs.kernel.org/filesystems/ext4/ifork.html>); the
    // walk must descend all five to find the leaf.
    let mut f = Fixture::new();
    let data = f.data_block(b"depth-five");
    let mut child = f.leaf_node(&[(0, 1, data)]);
    for depth in 1..=4 {
        child = f.index_node(depth, &[(0, child)]);
    }
    f.root_index(BLOCK_SIZE as u64, 5, &[(0, child)]);

    let dev = InMemory::with_data(f.data);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(SCRATCH_INO)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(SCRATCH_INO), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), Some((Block(data), false)));
    assert_eq!(
        fs.read_file(Inode(SCRATCH_INO)).unwrap(),
        filled(b"depth-five")
    );
}

#[test]
fn synthetic_depth_two_walk() {
    // A middle depth proves the recursion is general: root(2),
    // index(1), leaf(0), with a hole between the leaf's two extents.
    let mut f = Fixture::new();
    let a = f.data_block(b"depth-two-A");
    let b = f.data_block(b"depth-two-B");
    let leaf = f.leaf_node(&[(0, 1, a), (2, 1, b)]);
    let mid = f.index_node(1, &[(0, leaf)]);
    f.root_index(3 * BLOCK_SIZE as u64, 2, &[(0, mid)]);

    let dev = InMemory::with_data(f.data);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(SCRATCH_INO)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(SCRATCH_INO), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), Some((Block(a), false)));
    assert_eq!(map.block_at(1).unwrap(), None);
    assert_eq!(map.block_at(2).unwrap(), Some((Block(b), false)));

    let content = fs.read_file(Inode(SCRATCH_INO)).unwrap();
    assert_eq!(content.len(), 3 * BLOCK_SIZE);
    assert_eq!(&content[..BLOCK_SIZE], &filled(b"depth-two-A")[..]);
    assert!(content[BLOCK_SIZE..2 * BLOCK_SIZE].iter().all(|&x| x == 0));
    assert_eq!(&content[2 * BLOCK_SIZE..], &filled(b"depth-two-B")[..]);
}

#[test]
fn rejects_depth_beyond_five() {
    // "The extent tree can be at most 5 levels deep"
    // (<https://docs.kernel.org/filesystems/ext4/ifork.html>; kernel
    // fs/ext4/ext4_extents.h: EXT4_MAX_EXTENT_DEPTH 5). A root one
    // past it fails before any node block is read.
    let mut f = Fixture::new();
    let data = f.data_block(b"unwalked");
    let leaf = f.leaf_node(&[(0, 1, data)]);
    let idx = f.index_node(1, &[(0, leaf)]);
    for depth in [6u16, u16::MAX] {
        f.root_index(BLOCK_SIZE as u64, depth, &[(0, idx)]);
        let dev = InMemory::with_data(f.data.clone());
        let fs = FileSystem::open(&dev).unwrap();
        let inode = fs.read_inode(Inode(SCRATCH_INO)).unwrap();
        assert!(
            matches!(
                ExtentMap::from_inode(&fs, Inode(SCRATCH_INO), &inode),
                Err(Ext4Error::BadExtent)
            ),
            "eh_depth {depth} must fail BadExtent"
        );
    }
}

#[test]
fn rejects_index_node_pointing_to_itself() {
    // An index block that points to itself would loop a walk that
    // trusted the pointer. The per-node depth invariant breaks the
    // loop: as its own child the block must claim depth 0, and it
    // claims 1 (kernel fs/ext4/extents.c, __ext4_ext_check:
    // "unexpected eh_depth"). The tail checksum is fresh, so the
    // structural check is what fires.
    let mut f = Fixture::new();
    let block = f.block();
    f.index_node_at(block, 1, &[(0, block)]);
    f.root_index(BLOCK_SIZE as u64, 1, &[(0, block)]);

    let dev = InMemory::with_data(f.data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.read_file(Inode(SCRATCH_INO)),
        Err(Ext4Error::BadExtent)
    ));
}

#[test]
fn corrupt_index_pointers_fail_cleanly() {
    // An ei_leaf can name anything; each of these fails with an
    // error and none panics. Past the device the read is cut short,
    // the boot block and a zero block are no extent header.
    for (leaf, what) in [
        (100_000u64, Ext4Error::Truncated),
        (0, Ext4Error::BadExtent),
        (4090, Ext4Error::BadExtent),
    ] {
        let mut f = Fixture::new();
        f.root_index(BLOCK_SIZE as u64, 1, &[(0, leaf)]);
        let dev = InMemory::with_data(f.data);
        let fs = FileSystem::open(&dev).unwrap();
        let error = fs
            .read_file(Inode(SCRATCH_INO))
            .expect_err("the pointer must fail");
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&what),
            "ei_leaf {leaf} must fail {what:?}, got {error:?}"
        );
    }
}

/// Stores a fresh tail checksum over the node block at byte `at`: the
/// house pattern after a mutation, so a structural rejection is not
/// masked by a checksum failure.
fn rechecksum_node(data: &mut [u8], at: usize) {
    let node = &mut data[at..at + BLOCK_SIZE];
    let csum = extent_block_checksum(SMOKE_SEED, SCRATCH_INO, 0, node, TAIL_AT);
    put(node, TAIL_AT, &csum.to_le_bytes());
}

#[test]
fn rejects_malformed_child_nodes() {
    // The kernel's __ext4_ext_check rules generalized to block-sized
    // nodes (kernel fs/ext4/extents.c): eh_max past the block
    // capacity ("too large eh_max"), and eh_max of zero ("invalid
    // eh_max"). The mutations keep fresh tail checksums, so the
    // structural checks are what fire.
    let mut f = Fixture::new();
    let data = f.data_block(b"unwalked");
    let leaf = f.leaf_node(&[(0, 1, data)]);
    f.root_index(BLOCK_SIZE as u64, 1, &[(0, leaf)]);
    let valid = f.data;
    let leaf_at = leaf as usize * BLOCK_SIZE;

    for (what, eh_max) in [
        ("eh_max one past the block capacity", NODE_MAX + 1),
        ("eh_max of zero", 0),
    ] {
        let mut broken = valid.clone();
        put(&mut broken, leaf_at + 4, &eh_max.to_le_bytes());
        rechecksum_node(&mut broken, leaf_at);
        let dev = InMemory::with_data(broken);
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.read_file(Inode(SCRATCH_INO)), Err(Ext4Error::BadExtent)),
            "{what} must fail BadExtent"
        );
    }

    // An interior node with no entries: "eh_entries is 0 but eh_depth
    // is > 0" (kernel fs/ext4/extents.c, __ext4_ext_check). A root at
    // depth 2 over an empty depth-1 index block.
    let mut f = Fixture::new();
    let empty = f.index_node(1, &[]);
    f.root_index(BLOCK_SIZE as u64, 2, &[(0, empty)]);
    let dev = InMemory::with_data(f.data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.read_file(Inode(SCRATCH_INO)),
        Err(Ext4Error::BadExtent)
    ));
}

#[test]
fn rejects_child_that_disagrees_with_its_index() {
    // The first entry of a child must carry the logical block its
    // parent index names (kernel fs/ext4/extents.c,
    // ext4_valid_extent_entries: "The logical block in the first
    // entry should equal to the number in the index block"). The leaf
    // starts at logical 0 while its index says 10.
    let mut f = Fixture::new();
    let data = f.data_block(b"unwalked");
    let leaf = f.leaf_node(&[(0, 1, data)]);
    f.root_index(BLOCK_SIZE as u64, 1, &[(10, leaf)]);

    let dev = InMemory::with_data(f.data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.read_file(Inode(SCRATCH_INO)),
        Err(Ext4Error::BadExtent)
    ));
}

#[test]
fn rejects_stale_node_checksum() {
    // A leaf whose bytes changed after its tail checksum was stored
    // fails ChecksumMismatch: the reader verifies non-root nodes the
    // way the kernel's ext4_extent_block_csum_verify does.
    let mut f = Fixture::new();
    let data = f.data_block(b"stale-checksum");
    let leaf = f.leaf_node(&[(0, 1, data)]);
    f.root_index(BLOCK_SIZE as u64, 1, &[(0, leaf)]);
    // Flip one byte of the extent's physical block and leave the tail
    // stale.
    let leaf_at = leaf as usize * BLOCK_SIZE;
    f.data[leaf_at + 12 + 8] ^= 0xFF; // ee_start_lo of the first entry

    let dev = InMemory::with_data(f.data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.read_file(Inode(SCRATCH_INO)),
        Err(Ext4Error::ChecksumMismatch)
    ));
}

#[test]
fn device_cut_inside_an_index_block_returns_truncated() {
    let mut f = Fixture::new();
    let data = f.data_block(b"cut");
    let leaf = f.leaf_node(&[(0, 1, data)]);
    let idx = f.index_node(1, &[(0, leaf)]);
    f.root_index(BLOCK_SIZE as u64, 2, &[(0, idx)]);
    let full = f.data;
    let idx_at = idx as usize * BLOCK_SIZE;

    // Every cut inside the index block ends the image inside a
    // structure the tree claims. The index block is the walk's first
    // node read, after the root in the inode.
    for cut in [idx_at, idx_at + 1, idx_at + BLOCK_SIZE - 1] {
        let dev = InMemory::with_data(full[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.read_file(Inode(SCRATCH_INO)), Err(Ext4Error::Truncated)),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }

    // A cut past the index block's last byte keeps every claimed
    // block: the file reads in full.
    let dev = InMemory::with_data(full[..idx_at + BLOCK_SIZE].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.read_file(Inode(SCRATCH_INO)).unwrap(), filled(b"cut"));
}

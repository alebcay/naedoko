//! The journal spans block groups when no single group holds it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_block::BlockDevice;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{ExtentMap, FileSystem, Inode};
use naedoko_testutil::InMemory;

#[test]
fn journal_spans_groups_when_no_run_holds_it() {
    // 16384 blocks of 1024 bytes form 2 groups of 8192. Requesting
    // 16384 inodes forces an inode table of 4096 blocks per group, so
    // each group holds 4092 usable blocks while the size-capped
    // journal needs 4096: no contiguous run can hold it. This is the
    // 10 GiB subject's wall with the default inode count, where the
    // capped journal is 32768 blocks and every group reserves
    // metadata. The format must split the journal across groups
    // instead of failing with NoSpace.
    let params = FormatParams {
        uuid: [0u8; 16],
        blocks: 16384,
        block_size: 1024,
        inode_size: 512,
        inodes: Some(16384),
        volume_name: "journal".to_string(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    };
    let mut dev = InMemory::new(16 * 1024 * 1024).unwrap();
    {
        let mut writer = naedoko_ext4::write::Writer::format(
            &mut dev,
            &params,
            DirSpec {
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
            },
        )
        .unwrap();
        writer
            .write_file(
                "/f",
                FileSpec {
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    xattrs: Vec::new(),
                    content: FileContent {
                        size: 5,
                        runs: vec![(0, b"hello".to_vec().into())],
                    },
                },
            )
            .unwrap();
        writer.finish().unwrap();
    }

    let fs = FileSystem::open(&dev).unwrap();
    let journal = fs.read_inode(Inode(8)).unwrap();
    assert_eq!(journal.size, 4 * 1024 * 1024);
    let map = ExtentMap::from_inode(&fs, Inode(8), &journal).unwrap();
    // The journal superblock, with the jbd2 magic, sits at the first
    // extent's physical start.
    let (start, _unwritten) = map.block_at(0).unwrap().expect("journal block 0 mapped");
    let mut magic = [0u8; 4];
    dev.read_at(start.0 * 1024, &mut magic).unwrap();
    assert_eq!(u32::from_be_bytes(magic), 0xC03B_3998);
    // The last journal block maps too: the tree covers the whole run.
    assert!(map.block_at(4095).unwrap().is_some());
}

#[test]
fn journal_i_blocks_counts_index_nodes() {
    // A 1024-byte block size with a large filesystem forces the journal
    // to chunk into more than 4 extents, so the extent tree needs
    // index nodes. The old code counted data blocks alone
    // (`j_bytes / 512`); the fixed code counts data plus nodes via
    // `extent::blocks_512`. This diverges from the Go anchor at
    // `internal/ext4/ext4.go:2783` which omits the nodes, and is
    // documented at the divergence site in `write/mod.rs`. A focused
    // unit test in `write/extent.rs` pins the same i_blocks wiring
    // with a small custom runs set; this device test is the
    // end-to-end path.
    //
    // Geometry: 606208 blocks of 1024 bytes = 592 MiB (74 groups of
    // 8192). The journal for this size is 18944 blocks (blocks/32)
    // within the 4 MiB–128 MiB clamp, and with 8192 inodes per group
    // the usable run per group is ~4094 blocks, so the journal splits
    // into 5 extents and needs one index node. At 4096-byte blocks the
    // journal never exceeds 2 extents, so the golden digest is
    // unchanged. Blocks is a multiple of blocks_per_group to avoid a
    // short last group whose inode table would not fit.
    //
    // Why 592 MiB is the floor: with 1024-byte blocks every non-backup
    // group's metadata is 2 bitmap blocks + a 4096-block inode table
    // (8192 inodes × 512 bytes), leaving 8192 − 4098 = 4094 usable
    // blocks per group. Four contiguous 4094-block runs hold 16376
    // blocks; the journal needs >16376 to spill into a fifth extent
    // and trigger an index node. Journal blocks are blocks/32 in the
    // [4 MiB, 128 MiB] clamp, so the floor is 16377 × 32 ≈ 524064
    // blocks ≈ 512 MiB of geometry; 592 MiB is the first multiple of
    // 8192 past that which keeps the last group full. Shrinking by
    // forcing fragmentation on a smaller device does not help because
    // the first-fit allocator already fragments at the group boundary;
    // the geometry is the binding constraint. The unit test in
    // `write/extent.rs` covers the wiring at small scale.
    let blocks: u64 = 606_208;
    let block_size: u32 = 1024;
    let groups = blocks.div_ceil(u64::from(block_size * 8));
    let inodes = u32::try_from(groups * u64::from(block_size * 8)).unwrap();
    let params = FormatParams {
        uuid: [0u8; 16],
        blocks,
        block_size,
        inode_size: 512,
        inodes: Some(inodes),
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    };
    let total = blocks * u64::from(block_size);
    let mut dev = InMemory::new(total).unwrap();
    let writer = naedoko_ext4::write::Writer::format(
        &mut dev,
        &params,
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        },
    )
    .unwrap();
    writer.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let journal = fs.read_inode(Inode(8)).unwrap();
    let j_blocks = journal.size / u64::from(block_size);
    assert_eq!(j_blocks, 18944, "journal blocks for this geometry");
    // The extent tree for 5 extents needs one index node: 5 > 4 root
    // capacity, and node_max for 1024 bytes is 84.
    let sectors_per_block = u64::from(block_size / 512);
    let expected_nodes = 1;
    let expected_blocks_512 = (j_blocks + expected_nodes as u64) * sectors_per_block;
    assert_eq!(
        journal.block_count, expected_blocks_512,
        "journal i_blocks must count data plus index nodes"
    );
}

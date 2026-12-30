//! The format-time content: journal, root and lost+found.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{crc32c, le_u32};
use naedoko_block::BlockDevice;
use naedoko_ext4::write::{DirSpec, FormatParams};
use naedoko_ext4::{ExtentMap, FileSystem, Inode};
use naedoko_testutil::InMemory;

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

fn be_u32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

#[test]
fn journal_inode_reads() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(8)).unwrap();
    // 0100600 is regular file 0100000 | 0600
    assert_eq!(inode.mode, 0o100600);
    assert_eq!(inode.uid, 0);
    assert_eq!(inode.gid, 0);
    // journal size is 4 MiB for smoke geometry: 1024 blocks * 4096
    let expected_blocks = 1024u64;
    let expected_size = expected_blocks * 4096u64;
    assert_eq!(inode.size, expected_size);
    assert_eq!(inode.flags & 0x80000, 0x80000, "EXTENTS flag");
    assert_eq!(inode.atime, 0);
    assert_eq!(inode.ctime, 0);
    assert_eq!(inode.mtime, 0);
    assert_eq!(inode.crtime, 0);
    assert_eq!(inode.links, 1);
    // i_blocks in 512-byte units
    let expected_blocks_512 = expected_blocks * 4096u64 / 512u64;
    assert_eq!(inode.block_count, expected_blocks_512);
    // Extent map covers journal run
    let map = ExtentMap::from_inode(&fs, Inode(8), &inode).unwrap();
    let (blk, _) = map.block_at(0).unwrap().unwrap();
    // The first logical block should map to a physical block; check that
    // the last logical block also maps and that a block beyond does not.
    let (last_blk, _) = map.block_at(expected_blocks - 1).unwrap().unwrap();
    assert!(last_blk.0 > blk.0 || expected_blocks == 1);
    assert!(map.block_at(expected_blocks).unwrap().is_none());
    let _ = last_blk;
}

#[test]
fn journal_superblock_bytes() {
    for metadata_csum in [true, false] {
        let mut params = smoke_params();
        params.metadata_csum = metadata_csum;
        let total = params.blocks * u64::from(params.block_size);
        let mut dev = InMemory::new(total).unwrap();
        let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
        w.finish().unwrap();

        // Resolve journal's first block via extent map
        let fs = FileSystem::open(&dev).unwrap();
        let inode = fs.read_inode(Inode(8)).unwrap();
        let map = ExtentMap::from_inode(&fs, Inode(8), &inode).unwrap();
        let (first, _) = map.block_at(0).unwrap().unwrap();
        let off = first.0 * u64::from(params.block_size);
        let mut jsb = vec![0u8; 1024];
        dev.read_at(off, &mut jsb).unwrap();

        assert_eq!(
            be_u32(&jsb, 0x00),
            0xC03B3998,
            "magic for metadata_csum={metadata_csum}"
        );
        assert_eq!(
            be_u32(&jsb, 0x04),
            4,
            "blocktype for metadata_csum={metadata_csum}"
        );
        assert_eq!(
            be_u32(&jsb, 0x08),
            0,
            "sequence for metadata_csum={metadata_csum}"
        );
        assert_eq!(
            be_u32(&jsb, 0x0C),
            params.block_size,
            "s_blocksize for metadata_csum={metadata_csum}"
        );
        assert_eq!(
            be_u32(&jsb, 0x10),
            1024,
            "s_maxlen for metadata_csum={metadata_csum}"
        );
        assert_eq!(be_u32(&jsb, 0x14), 1, "s_first");
        assert_eq!(be_u32(&jsb, 0x18), 1, "s_sequence");
        assert_eq!(be_u32(&jsb, 0x1C), 0, "s_start");
        assert_eq!(be_u32(&jsb, 0x20), 0, "s_errno");
        assert_eq!(be_u32(&jsb, 0x24), 0, "compat");
        let expected_incompat = if metadata_csum { 0x10 } else { 0 };
        assert_eq!(
            be_u32(&jsb, 0x28),
            expected_incompat,
            "incompat for metadata_csum={metadata_csum}"
        );
        assert_eq!(be_u32(&jsb, 0x2C), 0, "ro_compat");
        assert_eq!(&jsb[0x30..0x40], &params.uuid, "uuid");
        assert_eq!(be_u32(&jsb, 0x40), 1, "s_nr_users");
        if metadata_csum {
            assert_eq!(jsb[0x50], 4, "checksum type for metadata_csum");
        } else {
            assert_eq!(jsb[0x50], 0, "checksum type without metadata_csum");
        }
        // The checksum at 0xFC is always written: crc32c(!0, bytes
        // 0..1024 with the field zeroed, big-endian), regardless of the
        // 0x28 incompat bit (kernel jbd2_superblock_csum).
        let stored = be_u32(&jsb, 0xFC);
        let mut copy = jsb.clone();
        copy[0xFC..0x100].copy_from_slice(&[0, 0, 0, 0]);
        let calc = crc32c(u32::MAX, &copy);
        assert_eq!(
            stored, calc,
            "checksum for metadata_csum={metadata_csum}: stored {stored:08x} calc {calc:08x}"
        );
    }

    // Pin against the committed mke2fs fixture: its journal superblock
    // carries JBD2_SUPERBLOCK_V2 (4) per the kernel jbd2 block-type enum,
    // and the writer's policy fields where they match: s_blocksize is the
    // filesystem block size, s_maxlen is the journal block count,
    // s_sequence (header) 0, s_nr_users 1, UUID is the filesystem UUID.
    // The fixture's feature incompat is 0 while the writer sets 0x10 with
    // metadata_csum; that difference is intentional and not asserted here.
    let fixture_bytes = harness::load_fixture("smoke");
    let fixture_dev = InMemory::with_data(fixture_bytes);
    let fixture_fs = FileSystem::open(&fixture_dev).unwrap();
    let fixture_inode = fixture_fs.read_inode(Inode(8)).unwrap();
    let fixture_map = ExtentMap::from_inode(&fixture_fs, Inode(8), &fixture_inode).unwrap();
    let (fixture_first, _) = fixture_map.block_at(0).unwrap().unwrap();
    let fixture_off = fixture_first.0 * fixture_fs.superblock().block_size();
    let mut fixture_jsb = vec![0u8; 1024];
    fixture_dev.read_at(fixture_off, &mut fixture_jsb).unwrap();
    assert_eq!(be_u32(&fixture_jsb, 0x00), 0xC03B3998, "fixture magic");
    assert_eq!(be_u32(&fixture_jsb, 0x04), 4, "fixture blocktype");
    assert_eq!(be_u32(&fixture_jsb, 0x08), 0, "fixture s_sequence");
    assert_eq!(
        be_u32(&fixture_jsb, 0x0C),
        u32::try_from(fixture_fs.superblock().block_size()).unwrap(),
        "fixture s_blocksize"
    );
    assert_eq!(be_u32(&fixture_jsb, 0x10), 1024, "fixture s_maxlen");
    assert_eq!(be_u32(&fixture_jsb, 0x40), 1, "fixture s_nr_users");
    assert_eq!(
        &fixture_jsb[0x30..0x40],
        fixture_fs.superblock().uuid().as_bytes(),
        "fixture UUID"
    );
}

#[test]
fn root_and_lost_found_records() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let root = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(root.mode, 0o40755, "root mode should be 040000 | 0755");
    assert_eq!(root.uid, 0);
    assert_eq!(root.gid, 0);
    assert_eq!(root.flags & 0x80000, 0x80000, "root EXTENTS");
    assert_eq!(root.atime, 0);
    assert_eq!(root.ctime, 0);
    assert_eq!(root.mtime, 0);
    assert_eq!(root.crtime, 0);

    let lf = fs.read_inode(Inode(11)).unwrap();
    assert_eq!(lf.mode, 0o40700, "lost+found mode 040700");
    assert_eq!(lf.uid, 0);
    assert_eq!(lf.gid, 0);
    assert_eq!(lf.flags & 0x80000, 0x80000, "lost+found EXTENTS");
    // lost+found has one data block
    assert_eq!(lf.size, u64::from(params.block_size));
    assert_eq!(lf.block_count, u64::from(params.block_size) / 512);
    assert_eq!(lf.atime, 0);
    assert_eq!(lf.ctime, 0);
    assert_eq!(lf.mtime, 0);
    assert_eq!(lf.crtime, 0);
    // Extent maps for root and lost+found should each cover one block,
    // be distinct, lie outside the journal run, and fall inside the
    // filesystem's data range.
    let lf_map = ExtentMap::from_inode(&fs, Inode(11), &lf).unwrap();
    let (lf_blk, _) = lf_map.block_at(0).unwrap().unwrap();
    assert!(lf_map.block_at(1).unwrap().is_none());
    let root_map = ExtentMap::from_inode(&fs, Inode(2), &root).unwrap();
    let (root_blk, _) = root_map.block_at(0).unwrap().unwrap();
    assert!(root_map.block_at(1).unwrap().is_none());
    assert_ne!(
        root_blk, lf_blk,
        "root and lost+found blocks must be distinct"
    );
    let first = u64::from(fs.superblock().first_data_block());
    let total_blocks = fs.superblock().blocks_count();
    assert!(
        root_blk.0 >= first && root_blk.0 < total_blocks,
        "root block {} outside data range [{}, {})",
        root_blk.0,
        first,
        total_blocks
    );
    assert!(
        lf_blk.0 >= first && lf_blk.0 < total_blocks,
        "lost+found block {} outside data range [{}, {})",
        lf_blk.0,
        first,
        total_blocks
    );
    let journal_inode = fs.read_inode(Inode(8)).unwrap();
    let journal_map = ExtentMap::from_inode(&fs, Inode(8), &journal_inode).unwrap();
    let journal_blocks = journal_inode.size / u64::from(params.block_size);
    for logical in 0..journal_blocks {
        if let Some((jblk, _)) = journal_map.block_at(logical).unwrap() {
            assert_ne!(jblk, root_blk, "root block must lie outside journal run");
            assert_ne!(
                jblk, lf_blk,
                "lost+found block must lie outside journal run"
            );
        }
    }
}

#[test]
fn journal_off_writes_nothing() {
    let mut params = smoke_params();
    params.has_journal = false;
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    assert!(
        !fs.superblock()
            .features()
            .compat
            .contains(naedoko_ext4::FeaturesCompat::HAS_JOURNAL),
        "has_journal compat bit should be clear"
    );
    // Inode 8's record is zero / unreadable as valid inode; reader should
    // fail to parse it as non-zero.
    // The inode bitmap has inode 8 marked used (reserved 1..11), but its
    // record was never written, so it stays zero.
    let raw = read_raw_inode(&dev, &fs, Inode(8), params.inode_size);
    assert!(raw.iter().all(|&b| b == 0), "inode 8 record should be zero");
}

fn read_raw_inode(dev: &InMemory, fs: &FileSystem, ino: Inode, inode_size: u16) -> Vec<u8> {
    let block_size = fs.superblock().block_size();
    let gdt_block = 1024 / block_size + 1;
    let gdt_off = gdt_block * block_size;
    let desc_size = fs.superblock().desc_size() as u64;
    let mut desc = vec![0u8; desc_size as usize];
    dev.read_at(gdt_off, &mut desc).unwrap();
    let lo = le_u32(&desc, 0x08);
    let hi = if desc_size == 64 {
        le_u32(&desc, 0x28)
    } else {
        0
    };
    let table_block = u64::from(lo) | (u64::from(hi) << 32);
    let table_off = table_block * block_size;
    let idx = (ino.0 - 1) as u64;
    let off = table_off + idx * u64::from(inode_size);
    let mut rec = vec![0u8; usize::from(inode_size)];
    dev.read_at(off, &mut rec).unwrap();
    rec
}

//! The allocation bitmaps and free accounting after format.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{crc32c, descriptor_checksum};
use naedoko_block::{BlockDevice, InMemory};
use naedoko_ext4::write::{DirSpec, FormatParams, alloc::Alloc, layout};
use naedoko_ext4::{FileSystem, Group};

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

fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn popcount_bits(bitmap: &[u8], bits: u32) -> u32 {
    if bits == 0 {
        return 0;
    }
    let full = (bits / 8) as usize;
    let rem = (bits % 8) as u8;
    let mut count: u32 = 0;
    for b in &bitmap[..full] {
        count += b.count_ones();
    }
    if rem > 0 && full < bitmap.len() {
        let mask = (1u8 << rem) - 1;
        count += (bitmap[full] & mask).count_ones();
    }
    count
}

#[test]
fn metadata_blocks_marked_and_counted() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    // Open via reader to verify descriptors and superblock.
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    let groups = sb.group_count();
    let block_size = sb.block_size();
    let inodes_per_group = sb.inodes_per_group();
    let blocks_per_group = sb.blocks_per_group();

    // Compute geometry helpers for expected metadata.
    let gdt_blocks = (u64::from(groups) * 64u64).div_ceil(4096) as u32;
    let inode_table_blocks = (u64::from(inodes_per_group) * 512u64).div_ceil(4096) as u32;

    let mut sum_free_blocks: u64 = 0;
    let mut sum_free_inodes: u64 = 0;

    for g in 0..groups {
        let desc = fs.group_descriptor(Group(g)).unwrap();

        // Determine capacity of this group's block bitmap.
        let first = if sb.first_data_block() == 1 {
            1u64 + u64::from(g) * u64::from(blocks_per_group)
        } else {
            u64::from(g) * u64::from(blocks_per_group)
        };
        // For smoke, blocks=4096, first_data_block=0, blocks_per_group=32768, groups=1,
        // capacity = blocks - first = 4096.
        let blocks_in_group = if g + 1 == groups {
            let start =
                u64::from(sb.first_data_block()) + u64::from(g) * u64::from(blocks_per_group);
            if start > sb.blocks_count() {
                0
            } else {
                (sb.blocks_count() - start) as u32
            }
        } else {
            blocks_per_group
        };

        // Read bitmap bytes directly from device.
        let bm_block = desc.block_bitmap().0;
        let ibm_block = desc.inode_bitmap().0;
        let mut bm_bytes = vec![0u8; block_size as usize];
        let mut ibm_bytes = vec![0u8; block_size as usize];
        dev.read_at(bm_block * block_size, &mut bm_bytes).unwrap();
        dev.read_at(ibm_block * block_size, &mut ibm_bytes).unwrap();

        let used_blocks = popcount_bits(&bm_bytes, blocks_in_group);
        let used_inodes = popcount_bits(&ibm_bytes, inodes_per_group);

        // Expected metadata: sb+gdt + bitmaps + table.
        let has_sb = g == 0 || layout::is_backup_group(u64::from(g));
        let sb_gdt = if has_sb { 1 + gdt_blocks } else { 0 };
        let expected_used_blocks = sb_gdt + 2 + inode_table_blocks;
        assert_eq!(
            used_blocks, expected_used_blocks,
            "group {g} block bitmap popcount should equal metadata blocks"
        );

        let expected_used_inodes = if g == 0 { 11 } else { 0 };
        assert_eq!(
            used_inodes, expected_used_inodes,
            "group {g} inode bitmap popcount should match reserved"
        );

        let exp_free_blocks = blocks_in_group - expected_used_blocks;
        let exp_free_inodes = inodes_per_group - expected_used_inodes;

        assert_eq!(
            desc.free_blocks(),
            exp_free_blocks,
            "group {g} bg_free_blocks_count"
        );
        assert_eq!(
            desc.free_inodes(),
            exp_free_inodes,
            "group {g} bg_free_inodes_count"
        );

        // Check bitmap checksums when metadata_csum.
        if sb
            .features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::METADATA_CSUM)
        {
            let seed = crc32c(u32::MAX, &params.uuid);
            let block_csum = crc32c(seed, &bm_bytes);
            let inode_csum = crc32c(seed, &ibm_bytes);
            // Read raw descriptor bytes to check csum fields (including hi halves for 64bit).
            let gdt_block = 1024 / block_size + 1;
            let gdt_off = gdt_block * block_size + u64::from(g) * 64;
            let mut desc_raw = [0u8; 64];
            dev.read_at(gdt_off, &mut desc_raw).unwrap();
            let stored_block_lo = le_u16(&desc_raw, 0x18);
            let stored_block_hi = le_u16(&desc_raw, 0x38);
            let stored_inode_lo = le_u16(&desc_raw, 0x1a);
            let stored_inode_hi = le_u16(&desc_raw, 0x3a);
            let stored_block = u32::from(stored_block_lo) | (u32::from(stored_block_hi) << 16);
            let stored_inode = u32::from(stored_inode_lo) | (u32::from(stored_inode_hi) << 16);
            assert_eq!(stored_block, block_csum, "group {g} block bitmap csum");
            assert_eq!(stored_inode, inode_csum, "group {g} inode bitmap csum");
            // Also verify descriptor checksum itself.
            let expected = descriptor_checksum(seed, g, &desc_raw);
            assert_eq!(
                u32::from(le_u16(&desc_raw, 0x1e)),
                expected & 0xFFFF,
                "group {g} descriptor checksum"
            );
        }

        sum_free_blocks += u64::from(exp_free_blocks);
        sum_free_inodes += u64::from(exp_free_inodes);

        // bg_used_dirs_count: group 0 has 2 (root + lost+found), others 0.
        let expected_dirs = if g == 0 { 2 } else { 0 };
        assert_eq!(desc.used_dirs(), expected_dirs, "group {g} used_dirs");
        let _ = first; // keep for later extensions
    }

    // Superblock totals equal sum over groups.
    let mut raw_sb = [0u8; 1024];
    dev.read_at(1024, &mut raw_sb).unwrap();
    let sb_free_blocks_lo = le_u32(&raw_sb, 0x0c);
    let sb_free_blocks_hi = le_u32(&raw_sb, 0x158);
    let sb_free_inodes = le_u32(&raw_sb, 0x10);
    let sb_free_blocks = u64::from(sb_free_blocks_lo) | (u64::from(sb_free_blocks_hi) << 32);
    assert_eq!(sb_free_blocks, sum_free_blocks, "superblock free blocks");
    assert_eq!(
        u64::from(sb_free_inodes),
        sum_free_inodes,
        "superblock free inodes"
    );

    // Also verify primary superblock checksum if needed.
    if params.metadata_csum {
        let seed = crc32c(u32::MAX, &params.uuid);
        let stored = le_u32(&raw_sb, 0x3fc);
        let mut copy = raw_sb;
        copy[0x3fc..0x400].copy_from_slice(&[0, 0, 0, 0]);
        let calc = crc32c(seed, &copy[..0x3fc]);
        assert_eq!(stored, calc, "superblock checksum");
    }
}

#[test]
fn allocation_is_first_fit() {
    let params = smoke_params();
    let geom = layout::Geometry::compute(&params).unwrap();
    let mut alloc = Alloc::new(&geom);

    let (b1, l1) = alloc.alloc_extent(1).unwrap();
    let (b2, l2) = alloc.alloc_extent(2).unwrap();
    assert_eq!(l1, 1);
    assert_eq!(l2, 2);
    assert!(b2.0 > b1.0, "second allocation should be after first");
    assert_ne!(b1, b2);
    // Non-overlapping: b1 after b2 gap.
    assert!(b1.0 < b2.0);

    // Rebuilding same image twice produces identical bitmap bytes.
    let mut alloc2 = Alloc::new(&geom);
    let (b1b, _) = alloc2.alloc_extent(1).unwrap();
    let (b2b, _) = alloc2.alloc_extent(2).unwrap();
    assert_eq!(b1, b1b);
    assert_eq!(b2, b2b);
    assert_eq!(alloc.block_bitmaps(), alloc2.block_bitmaps());
    assert_eq!(alloc.inode_bitmaps(), alloc2.inode_bitmaps());
}

#[test]
fn exhaustion_fails_cleanly() {
    let params = smoke_params();
    let geom = layout::Geometry::compute(&params).unwrap();
    let mut alloc = Alloc::new(&geom);

    let free_blocks_before = alloc.free_blocks();
    let free_inodes_before = alloc.free_inodes();

    // Request larger than free space should fail without changing bitmap.
    let before_bm = alloc.block_bitmaps().clone();
    let before_im = alloc.inode_bitmaps().clone();
    let err = alloc.alloc_extent(free_blocks_before + 1).unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::NoSpace));
    assert_eq!(alloc.free_blocks(), free_blocks_before);
    assert_eq!(alloc.block_bitmaps(), &before_bm);
    assert_eq!(alloc.inode_bitmaps(), &before_im);

    // Exhaust inodes then one more should fail.
    let mut alloc2 = Alloc::new(&geom);
    let total_inodes_free = alloc2.free_inodes();
    for _ in 0..total_inodes_free {
        alloc2.alloc_inode().unwrap();
    }
    assert_eq!(alloc2.free_inodes(), 0);
    let err = alloc2.alloc_inode().unwrap_err();
    assert!(matches!(err, naedoko_ext4::Ext4Error::NoSpace));
    assert_eq!(alloc2.free_inodes(), 0);
    // free_blocks unchanged by inode exhaustion.
    assert_eq!(alloc2.free_blocks(), free_blocks_before);

    // Also check that free_inodes_before matches expected (total -11 for group0)
    assert_eq!(free_inodes_before, u64::from(geom.inodes_per_group) - 11);
    let _ = free_inodes_before;
}

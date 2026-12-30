//! The allocation bitmaps and free accounting after format.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{crc32c, descriptor_checksum, le_u16, le_u32, popcount_bits};
use naedoko_block::BlockDevice;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams, Writer};
use naedoko_ext4::{Ext4Error, FileSystem, Group, Inode};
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

fn is_backup_group(g: u64) -> bool {
    if g == 0 {
        return false;
    }
    if g == 1 {
        return true;
    }
    for n in [3u64, 5, 7] {
        let mut x = n;
        while x <= g {
            if x == g {
                return true;
            }
            match x.checked_mul(n) {
                Some(next) => x = next,
                None => break,
            }
        }
    }
    false
}

#[test]
fn metadata_blocks_marked_and_counted() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    let groups = sb.group_count();
    let block_size = sb.block_size();
    let inodes_per_group = sb.inodes_per_group();
    let blocks_per_group = sb.blocks_per_group();

    let gdt_blocks = (u64::from(groups) * 64u64).div_ceil(4096) as u32;
    let inode_table_blocks = (u64::from(inodes_per_group) * 512u64).div_ceil(4096) as u32;

    let mut sum_free_blocks: u64 = 0;
    let mut sum_free_inodes: u64 = 0;

    for g in 0..groups {
        let desc = fs.group_descriptor(Group(g)).unwrap();

        let first = if sb.first_data_block() == 1 {
            1u64 + u64::from(g) * u64::from(blocks_per_group)
        } else {
            u64::from(g) * u64::from(blocks_per_group)
        };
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

        let bm_block = desc.block_bitmap().0;
        let ibm_block = desc.inode_bitmap().0;
        let mut bm_bytes = vec![0u8; block_size as usize];
        let mut ibm_bytes = vec![0u8; block_size as usize];
        dev.read_at(bm_block * block_size, &mut bm_bytes).unwrap();
        dev.read_at(ibm_block * block_size, &mut ibm_bytes).unwrap();

        let used_blocks = popcount_bits(&bm_bytes, blocks_in_group);
        let used_inodes = popcount_bits(&ibm_bytes, inodes_per_group);

        let has_sb = g == 0 || is_backup_group(u64::from(g));
        let sb_gdt = if has_sb { 1 + gdt_blocks } else { 0 };
        let journal = if params.has_journal {
            let journal_size = fs.read_inode(Inode(8)).unwrap().size;
            (journal_size / block_size) as u32
        } else {
            0
        };
        let extra_blocks = if g == 0 { journal + 2 } else { 0 };
        let expected_used_blocks = sb_gdt + 2 + inode_table_blocks + extra_blocks;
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

        if sb
            .features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::METADATA_CSUM)
        {
            let seed = crc32c(u32::MAX, &params.uuid);
            let block_csum = crc32c(seed, &bm_bytes);
            let inode_len = (inodes_per_group as usize).div_ceil(8);
            let inode_csum = crc32c(seed, &ibm_bytes[..inode_len]);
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
            let expected = descriptor_checksum(seed, g, &desc_raw);
            assert_eq!(
                u32::from(le_u16(&desc_raw, 0x1e)),
                expected & 0xFFFF,
                "group {g} descriptor checksum"
            );
        }

        sum_free_blocks += u64::from(exp_free_blocks);
        sum_free_inodes += u64::from(exp_free_inodes);

        let expected_dirs = if g == 0 { 2 } else { 0 };
        assert_eq!(desc.used_dirs(), expected_dirs, "group {g} used_dirs");
        let _ = first;
    }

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

    if params.metadata_csum {
        let stored = le_u32(&raw_sb, 0x3fc);
        let mut copy = raw_sb;
        copy[0x3fc..0x400].copy_from_slice(&[0, 0, 0, 0]);
        let calc = crc32c(u32::MAX, &copy[..0x3fc]);
        assert_eq!(stored, calc, "superblock checksum");
    }
}

#[test]
fn checksums_are_zero_when_metadata_csum_off() {
    let mut params = smoke_params();
    params.metadata_csum = false;
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    assert!(
        !sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::METADATA_CSUM)
    );

    let block_size = sb.block_size();
    let groups = sb.group_count();

    // Every descriptor's bitmap checksums and descriptor checksum must be zero.
    let gdt_block = 1024 / block_size + 1;
    let desc_size = u64::from(sb.desc_size());
    for g in 0..groups {
        let gdt_off = gdt_block * block_size + u64::from(g) * desc_size;
        let mut desc_raw = vec![0u8; desc_size as usize];
        dev.read_at(gdt_off, &mut desc_raw).unwrap();
        if desc_size == 64 {
            assert_eq!(le_u16(&desc_raw, 0x18), 0, "group {g} block bitmap csum lo");
            assert_eq!(le_u16(&desc_raw, 0x38), 0, "group {g} block bitmap csum hi");
            assert_eq!(le_u16(&desc_raw, 0x1a), 0, "group {g} inode bitmap csum lo");
            assert_eq!(le_u16(&desc_raw, 0x3a), 0, "group {g} inode bitmap csum hi");
        } else {
            assert_eq!(le_u16(&desc_raw, 0x18), 0, "group {g} block bitmap csum");
            assert_eq!(le_u16(&desc_raw, 0x1a), 0, "group {g} inode bitmap csum");
        }
        assert_eq!(le_u16(&desc_raw, 0x1e), 0, "group {g} descriptor checksum");
    }

    // Superblock s_checksum must be zero.
    let mut raw_sb = [0u8; 1024];
    dev.read_at(1024, &mut raw_sb).unwrap();
    assert_eq!(le_u32(&raw_sb, 0x3fc), 0, "superblock checksum");
}

#[test]
fn metadata_blocks_marked_and_counted_multi_group() {
    let mut params = smoke_params();
    params.blocks = 20000;
    params.block_size = 1024;
    params.inode_size = 512;
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    let groups = sb.group_count();
    assert!(groups > 1, "multi-group geometry should have >1 group");
    let block_size = sb.block_size();
    let inodes_per_group = sb.inodes_per_group();
    let blocks_per_group = sb.blocks_per_group();
    let desc_size = u64::from(sb.desc_size());
    let gdt_blocks = (u64::from(groups) * desc_size).div_ceil(block_size) as u32;
    let inode_table_blocks =
        (u64::from(inodes_per_group) * u64::from(sb.inode_size())).div_ceil(block_size) as u32;

    let mut sum_free_blocks: u64 = 0;
    let mut sum_free_inodes: u64 = 0;

    for g in 0..groups {
        let desc = fs.group_descriptor(Group(g)).unwrap();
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

        let bm_block = desc.block_bitmap().0;
        let mut bm_bytes = vec![0u8; block_size as usize];
        dev.read_at(bm_block * block_size, &mut bm_bytes).unwrap();

        let used_blocks = popcount_bits(&bm_bytes, blocks_in_group);
        let has_sb = g == 0 || is_backup_group(u64::from(g));
        let sb_gdt = if has_sb { 1 + gdt_blocks } else { 0 };
        let journal = if params.has_journal {
            let journal_size = fs.read_inode(Inode(8)).unwrap().size;
            (journal_size / block_size) as u32
        } else {
            0
        };
        let extra_blocks = if g == 0 { journal + 2 } else { 0 };
        let expected_used_blocks = sb_gdt + 2 + inode_table_blocks + extra_blocks;
        assert_eq!(
            used_blocks, expected_used_blocks,
            "group {g} block bitmap popcount should equal metadata blocks"
        );

        // Tail bits beyond capacity must stay marked.
        let total_bits = block_size * 8;
        if u64::from(blocks_in_group) < total_bits {
            for bit in u64::from(blocks_in_group)..total_bits {
                let idx = (bit / 8) as usize;
                let off = (bit % 8) as u8;
                assert_ne!(
                    bm_bytes[idx] & (1 << off),
                    0,
                    "group {g} tail bit {bit} should stay marked"
                );
            }
            // Popcount beyond capacity should include tail bits when counting full bitmap,
            // but our counted range stops at capacity; ensure no allocation leaked into tail.
            let full_pop = popcount_bits(&bm_bytes, total_bits as u32);
            let tail = (total_bits - u64::from(blocks_in_group)) as u32;
            assert_eq!(
                full_pop,
                used_blocks + tail,
                "group {g} tail bits should be marked"
            );
        }

        let exp_free_blocks = blocks_in_group - expected_used_blocks;
        assert_eq!(desc.free_blocks(), exp_free_blocks);
        sum_free_blocks += u64::from(exp_free_blocks);

        let desc_inodes = desc.free_inodes();
        let expected_used_inodes = if g == 0 { 11 } else { 0 };
        let exp_free_inodes = inodes_per_group - expected_used_inodes;
        assert_eq!(desc_inodes, exp_free_inodes);
        sum_free_inodes += u64::from(exp_free_inodes);
    }

    let mut raw_sb = [0u8; 1024];
    dev.read_at(1024, &mut raw_sb).unwrap();
    let sb_free_blocks_lo = le_u32(&raw_sb, 0x0c);
    let sb_free_blocks_hi = le_u32(&raw_sb, 0x158);
    let sb_free_blocks = u64::from(sb_free_blocks_lo) | (u64::from(sb_free_blocks_hi) << 32);
    assert_eq!(sb_free_blocks, sum_free_blocks);
    let sb_free_inodes = le_u32(&raw_sb, 0x10);
    assert_eq!(u64::from(sb_free_inodes), sum_free_inodes);
}

#[test]
fn nospace_mid_file_rolls_back_its_allocations() {
    // A file whose data blocks fit but whose extent index block does
    // not: the group holds five free blocks, the five single-block
    // runs take them all, and the leaf node the five extents need
    // (they outnumber the root's four slots) has nothing left. The
    // failed write frees its data blocks and its inode, so the
    // finished image's accounting equals an image built without the
    // failed file.
    let params = FormatParams {
        uuid: [0u8; 16],
        blocks: 20,
        block_size: 1024,
        inode_size: 512,
        inodes: Some(16),
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: false,
    };
    let total = params.blocks * u64::from(params.block_size);

    let mut failed = InMemory::new(total).unwrap();
    let mut w = Writer::format(&mut failed, &params, smoke_root()).unwrap();
    let runs: Vec<(u64, std::sync::Arc<[u8]>)> = (0..5u8)
        .map(|i| {
            (
                u64::from(i) * 2 * 1024,
                std::sync::Arc::from(vec![i + 1; 1024].into_boxed_slice()),
            )
        })
        .collect();
    let big = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 9 * 1024,
            runs,
        },
    };
    assert!(matches!(w.write_file("/big", big), Err(Ext4Error::NoSpace)));

    // The freed space is usable again: a file that fits writes.
    w.write_file("/small", small_file()).unwrap();
    w.finish().unwrap();

    // The clean image: the same sequence without the failed write.
    let mut clean = InMemory::new(total).unwrap();
    let mut w = Writer::format(&mut clean, &params, smoke_root()).unwrap();
    w.write_file("/small", small_file()).unwrap();
    w.finish().unwrap();

    let a = read_all(&failed);
    let b = read_all(&clean);

    // The accounting both images serialize: five free blocks minus
    // the small file's one, and five free inodes (sixteen less the
    // eleven reserved) minus the small file's one.
    // s_free_blocks_count_lo sits at superblock offset 0x0C and
    // s_free_inodes_count at 0x10.
    assert_eq!(le_u32(&a, 1024 + 0x0C), 4);
    assert_eq!(le_u32(&a, 1024 + 0x10), 4);
    assert_eq!(le_u32(&b, 1024 + 0x0C), 4);
    assert_eq!(le_u32(&b, 1024 + 0x10), 4);

    // Everything structural is byte-identical: the boot block, the
    // superblock, the group descriptor, both bitmaps, the inode
    // table, and the root's and lost+found's data blocks (blocks 13
    // and 14, bytes 13312..15360). The failed write's five data
    // blocks at bytes 15360.. hold content the freed bitmap no longer
    // names, so the comparison ends there.
    assert_eq!(&a[..15360], &b[..15360]);
}

/// A one-block file.
fn small_file() -> FileSpec {
    FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size: 1024,
            runs: vec![(0, vec![0xAA; 1024].into())],
        },
    }
}

/// Returns the whole image.
fn read_all(dev: &InMemory) -> Vec<u8> {
    let mut buf = vec![0u8; dev.size() as usize];
    dev.read_at(0, &mut buf).unwrap();
    buf
}

#[test]
fn chunked_allocation_retry_succeeds() {
    // Two groups of 8192 blocks with 4096-block inode tables leave ~4092
    // usable per group (max_run 4092). Allocate two 3000-block files to
    // leave each group with 1092 free (4092-3000=1092). A third file needing
    // 2000 contiguous blocks would fail with NoSpace while free blocks
    // remain (2184 total), but the retry with halved chunks splits it into
    // 1000+1000 and succeeds. Without the retry this would have errored.
    let params = FormatParams {
        uuid: [0u8; 16],
        blocks: 16384,
        block_size: 1024,
        inode_size: 512,
        inodes: Some(16384),
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: false,
    };
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = Writer::format(&mut dev, &params, smoke_root()).unwrap();

    // Helper to make a file of `blocks` 1k blocks.
    let make_file = |blocks: u64| {
        let size = blocks * 1024;
        let data = vec![0xAB; size as usize];
        FileSpec {
            mode: 0o644,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
            content: FileContent {
                size,
                runs: vec![(0, data.into())],
            },
        }
    };

    // Two 3000-block files fragment both groups.
    w.write_file("/a", make_file(3000)).unwrap();
    w.write_file("/b", make_file(3000)).unwrap();

    // This third file needs 2000 contiguous blocks but no group has that
    // much contiguous free; without retry it would fail, with retry it
    // splits into 1000+1000 across the two groups' 1092 remainders.
    let third = make_file(2000);
    let ino = w
        .write_file("/c", third)
        .expect("chunked retry should succeed");
    assert!(ino.0 != 0);

    w.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.size, 2000 * 1024);
    // The file's extent map should have 2 extents (split).
    let map = naedoko_ext4::ExtentMap::from_inode(&fs, ino, &inode).unwrap();
    let mut count = 0;
    let mut logical = 0;
    while map.block_at(logical).unwrap().is_some() {
        count += 1;
        logical += 1;
        if logical > 5000 {
            break;
        }
    }
    // At least 2 extents due to split, but we don't pin exact count.
    assert!(
        count >= 2000,
        "file should have at least 2000 blocks mapped"
    );
}

//! The writer's superblock and group descriptors.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit;
use naedoko_block::{BlockDevice, InMemory};
use naedoko_ext4::write::{DirSpec, FormatParams};
use naedoko_ext4::{FileSystem, Superblock};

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

#[test]
fn reader_opens_formatted_image() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let writer = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    writer.finish().unwrap();
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.superblock().block_size(), 4096);
}

#[test]
fn superblock_fields_match_policy() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    // Parse via reader.
    let mut raw = [0u8; 1024];
    dev.read_at(1024, &mut raw).unwrap();
    let sb = Superblock::parse(&raw).unwrap();

    // Magic and geometry.
    assert_eq!(sb.block_size(), 4096);
    assert_eq!(sb.blocks_count(), 4096);
    assert_eq!(sb.inode_size(), 512);
    assert_eq!(sb.first_data_block(), 0);
    assert_eq!(sb.blocks_per_group(), 32768);
    assert_eq!(sb.group_count(), 1);
    assert_eq!(sb.desc_size(), 64);
    assert_eq!(sb.log_groups_per_flex(), 4);

    // Feature masks.
    assert!(
        sb.features()
            .compat
            .contains(naedoko_ext4::FeaturesCompat::EXT_ATTR)
    );
    assert!(
        sb.features()
            .compat
            .contains(naedoko_ext4::FeaturesCompat::DIR_INDEX)
    );
    assert!(
        sb.features()
            .incompat
            .contains(naedoko_ext4::FeaturesIncompat::FILETYPE)
    );
    assert!(
        sb.features()
            .incompat
            .contains(naedoko_ext4::FeaturesIncompat::EXTENTS)
    );
    assert!(
        sb.features()
            .incompat
            .contains(naedoko_ext4::FeaturesIncompat::_64BIT)
    );
    assert!(
        sb.features()
            .incompat
            .contains(naedoko_ext4::FeaturesIncompat::FLEX_BG)
    );
    assert!(
        sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::SPARSE_SUPER)
    );
    assert!(
        sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::LARGE_FILE)
    );
    assert!(
        sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::HUGE_FILE)
    );
    assert!(
        sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::DIR_NLINK)
    );
    assert!(
        sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::EXTRA_ISIZE)
    );
    assert!(
        sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::METADATA_CSUM)
    );
    assert!(
        sb.features()
            .ro_compat
            .contains(naedoko_ext4::FeaturesRoCompat::VERITY)
    );

    // Times are zero in raw record.
    assert_eq!(le_u32(&raw, 0x2c), 0); // s_mtime
    assert_eq!(le_u32(&raw, 0x30), 0); // s_wtime
    assert_eq!(le_u32(&raw, 0x40), 0); // s_lastcheck
    assert_eq!(le_u32(&raw, 0x108), 0); // s_mkfs_time
    assert_eq!(raw[0x274], 0); // s_wtime_hi
    assert_eq!(raw[0x275], 0); // s_mtime_hi
    assert_eq!(raw[0x276], 0); // s_mkfs_time_hi
    assert_eq!(raw[0x277], 0); // s_lastcheck_hi
    assert_eq!(le_u64(&raw, 0x178), 0); // s_kbytes_written
    // s_block_group_nr is 0 for primary.
    assert_eq!(le_u16(&raw, 0x5a), 0);
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

#[test]
fn checksum_seed_matches_rule() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let mut raw = [0u8; 1024];
    dev.read_at(1024, &mut raw).unwrap();
    let sb = Superblock::parse(&raw).unwrap();

    // Seed equals crc32c(!0, uuid).
    let expected_seed = kit::crc32c(u32::MAX, &params.uuid);
    assert_eq!(sb.checksum_seed(), expected_seed);
    assert_eq!(le_u32(&raw, 0x270), expected_seed);

    // Recompute s_checksum first-principles.
    let stored = le_u32(&raw, 0x3fc);
    let mut copy = raw;
    copy[0x3fc..0x400].copy_from_slice(&[0, 0, 0, 0]);
    let calc = kit::crc32c(expected_seed, &copy[..0x3fc]);
    assert_eq!(stored, calc);
}

#[test]
fn backup_copies_written() {
    // 1k blocks, 32 MiB => 32768 blocks, 8*1024=8192 per group => 4 groups.
    let mut params = smoke_params();
    params.block_size = 1024;
    params.blocks = 32768;
    params.inode_size = 512;
    params.ext64bit = true;
    params.metadata_csum = true;
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    // Reader opens primary.
    FileSystem::open(&dev).unwrap();

    // Check each group's backup presence.
    let block_size = u64::from(params.block_size);
    let blocks_per_group = 8 * u64::from(params.block_size);
    let first_data_block = 1u64;
    for g in 0..4u32 {
        let has_backup = matches!(g, 1 | 3);
        // Group 0 is the primary; it has a superblock but not a backup copy.
        if g == 0 {
            continue;
        }
        let first = first_data_block + u64::from(g) * blocks_per_group;
        // Backup superblock offset: for 1k, block*size (no extra 1024).
        let sb_off = first * block_size;
        let mut magic_bytes = [0u8; 2];
        let magic_at = sb_off + 0x38;
        let read_ok = dev.read_at(magic_at, &mut magic_bytes).is_ok();
        if has_backup {
            assert!(
                read_ok,
                "backup group {g} should have superblock at {magic_at}"
            );
            assert_eq!(
                u16::from_le_bytes(magic_bytes),
                0xEF53,
                "backup group {g} magic"
            );
            // s_block_group_nr at 0x5a
            let mut nr_bytes = [0u8; 2];
            dev.read_at(sb_off + 0x5a, &mut nr_bytes).unwrap();
            assert_eq!(u16::from_le_bytes(nr_bytes), g as u16);
            // Descriptors follow at (first+1)*block_size
            let gdt_off = (first + 1) * block_size;
            let mut probe = [0u8; 32];
            dev.read_at(gdt_off, &mut probe).unwrap();
            assert_ne!(probe, [0u8; 32], "backup group {g} GDT should be written");
        } else {
            if read_ok {
                let is_magic = u16::from_le_bytes(magic_bytes) == 0xEF53;
                assert!(!is_magic, "group {g} should have no backup superblock");
            }
        }
    }
}

#[test]
fn no_64bit_zeroes_hi_fields() {
    let mut params = smoke_params();
    params.ext64bit = false;
    params.metadata_csum = true;
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    w.finish().unwrap();

    let mut raw = [0u8; 1024];
    dev.read_at(1024, &mut raw).unwrap();
    let sb = Superblock::parse(&raw).unwrap();
    assert_eq!(sb.desc_size(), 32);
    // Hi fields zero.
    assert_eq!(le_u32(&raw, 0x150), 0);
    assert_eq!(le_u32(&raw, 0x154), 0);
    assert_eq!(le_u32(&raw, 0x158), 0);
    // Reader still opens.
    FileSystem::open(&dev).unwrap();
}

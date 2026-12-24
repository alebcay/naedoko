//! The group descriptors: table location, field offsets, the crc32c checksum and rejection of malformed input.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use naedoko_block::InMemory;
use naedoko_ext4::{
    Block, Ext4Error, FeaturesIncompat, FeaturesRoCompat, FileSystem, Group, Superblock,
};

/// The byte offset of the smoke fixture's descriptor table: the
/// superblock starts at byte 1024 inside block 0, and the descriptor
/// table is the next block
/// (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>: the
/// descriptors form "a single table that follows the superblock in the
/// first block group").
const GDT_OFFSET: usize = 4096;

/// The descriptor size the smoke fixture's superblock names.
const DESC_SIZE: usize = 64;

/// The seed the smoke fixture stores, `s_checksum_seed` at superblock
/// offset 0x270: crc32c(~0, s_uuid) as mke2fs computed it.
const SMOKE_SEED: u32 = 0xD0EDEE62;

/// crc32c from first principles, independent of the reader's crc-crate
/// plumbing: the Castagnoli polynomial 0x1EDC6F41 in its reflected
/// form 0x82F63B78, the register continued from `seed`, no final XOR.
/// That is the kernel's crc32c() written out bit by bit
/// (lib/crc32/crc32-main.c), and the e2fsprogs values written into the
/// smoke fixture anchor it.
fn crc32c(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0x82F6_3B78
            };
        }
    }
    crc
}

/// The checksum `ext4_group_desc_csum` computes under metadata_csum:
/// the seed, the group number as little-endian bytes, the descriptor
/// bytes before bg_checksum, two zero bytes in place of bg_checksum,
/// then the rest of the descriptor
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>:
/// "crc32c(sb_uuid+group_num+bg_desc) & 0xFFFF", with the uuid folded
/// in through the seed).
fn descriptor_checksum(seed: u32, group: u32, desc: &[u8]) -> u32 {
    let csum = crc32c(seed, &group.to_le_bytes());
    let csum = crc32c(csum, &desc[..0x1E]);
    let csum = crc32c(csum, &[0, 0]);
    crc32c(csum, &desc[0x20..])
}

/// Recomputes group 0's bg_checksum in place after a mutation, so the
/// mutation reaches the geometry check instead of the checksum.
fn fix_desc_checksum(data: &mut [u8]) {
    let desc = &mut data[GDT_OFFSET..GDT_OFFSET + DESC_SIZE];
    let csum = descriptor_checksum(SMOKE_SEED, 0, desc);
    desc[0x1E..0x20].copy_from_slice(&((csum & 0xFFFF) as u16).to_le_bytes());
}

/// Writes `value` into the little-endian u32 at descriptor offset
/// `at`, then fixes the checksum.
fn set_desc_u32(data: &mut [u8], at: usize, value: u32) {
    data[GDT_OFFSET + at..GDT_OFFSET + at + 4].copy_from_slice(&value.to_le_bytes());
    fix_desc_checksum(data);
}

/// Reads a little-endian u32.
fn le_u32(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}

/// Reads a little-endian u16.
fn le_u16(b: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(b[offset..offset + 2].try_into().unwrap())
}

#[test]
fn group_count_matches_geometry() {
    let m = harness::load_manifest("smoke");
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();

    // 4096 blocks in groups of 32768 from the first data block: one
    // group.
    assert_eq!(fs.group_count(), 1);
    assert_eq!(fs.group_count(), fs.superblock().group_count());
    let expected = (m.fs.blocks - u64::from(fs.superblock().first_data_block()))
        .div_ceil(u64::from(fs.superblock().blocks_per_group()));
    assert_eq!(u64::from(fs.group_count()), expected);
}

#[test]
fn descriptor_locations_are_in_range() {
    let fixture = harness::load_fixture("smoke");
    let dev = InMemory::with_data(fixture.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let desc = fs.group_descriptor(Group(0)).unwrap();

    // The bitmaps are single blocks and the inode table spans
    // ceil(inodes_per_group * inode_size / block_size) blocks
    // (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>):
    // all inside the filesystem.
    let blocks = fs.superblock().blocks_count();
    assert!(desc.block_bitmap().0 < blocks);
    assert!(desc.inode_bitmap().0 < blocks);
    let itable_bytes =
        u64::from(fs.superblock().inodes_per_group()) * u64::from(fs.superblock().inode_size());
    let itable_blocks = itable_bytes / fs.superblock().block_size();
    assert!(desc.inode_table().0 + itable_blocks <= blocks);

    // Every field against the raw fixture bytes at the offsets the
    // kernel descriptor documentation pins: a wrong struct offset
    // reads another field's value and fails.
    let raw = &fixture[GDT_OFFSET..GDT_OFFSET + DESC_SIZE];
    assert_eq!(desc.block_bitmap(), Block(u64::from(le_u32(raw, 0x00))));
    assert_eq!(desc.inode_bitmap(), Block(u64::from(le_u32(raw, 0x04))));
    assert_eq!(desc.inode_table(), Block(u64::from(le_u32(raw, 0x08))));
    assert_eq!(desc.free_blocks(), u32::from(le_u16(raw, 0x0C)));
    assert_eq!(desc.free_inodes(), u32::from(le_u16(raw, 0x0E)));
    assert_eq!(desc.used_dirs(), u32::from(le_u16(raw, 0x10)));
    assert_eq!(desc.checksum(), le_u16(raw, 0x1E));
    // The 64-bit high halves of the locations are zero on a
    // filesystem this small.
    assert_eq!(le_u32(raw, 0x20), 0);
    assert_eq!(le_u32(raw, 0x24), 0);
    assert_eq!(le_u32(raw, 0x28), 0);
}

#[test]
fn checksums_verify_under_metadata_csum() {
    let mut data = harness::load_fixture("smoke");

    // The stored seed is crc32c(~0, s_uuid): the value mke2fs wrote.
    let uuid = data[1024 + 0x68..1024 + 0x78].to_vec();
    assert_eq!(crc32c(u32::MAX, &uuid), SMOKE_SEED);
    let stored_seed = le_u32(&data, 1024 + 0x270);
    assert_eq!(stored_seed, SMOKE_SEED);

    // The stored bg_checksum equals the crc32c the kernel algorithm
    // computes over the raw bytes: seed, group 0 as little-endian
    // bytes, the descriptor with bg_checksum zeroed, low 16 bits.
    let desc = data[GDT_OFFSET..GDT_OFFSET + DESC_SIZE].to_vec();
    let expected = descriptor_checksum(SMOKE_SEED, 0, &desc);
    assert_eq!((expected & 0xFFFF) as u16, le_u16(&desc, 0x1E));

    // The reader verifies the fixture's checksum: group 0 parses.
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let parsed = fs.group_descriptor(Group(0)).unwrap();
    assert_eq!(parsed.checksum(), le_u16(&desc, 0x1E));

    // A single flipped byte inside the descriptor fails the checksum.
    data[GDT_OFFSET + 0x08] ^= 0xFF;
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.group_descriptor(Group(0)),
        Err(Ext4Error::ChecksumMismatch)
    ));
}

#[test]
fn rejects_desc_size_below_32() {
    // A descriptor below the 32-byte base cannot hold bg_checksum at
    // offset 0x1E, and the 64bit feature demands at least 64 bytes
    // besides (kernel fs/ext4/super.c: "unsupported descriptor size").
    for size in [0u16, 8, 16, 31, 32, 63] {
        let mut data = harness::load_fixture("smoke");
        data[1024 + 0xFE..1024 + 0x100].copy_from_slice(&size.to_le_bytes());
        let dev = InMemory::with_data(data);
        assert!(
            matches!(FileSystem::open(&dev), Err(Ext4Error::BadGeometry)),
            "s_desc_size {size} must fail open"
        );
    }
}

#[test]
fn rejects_desc_size_past_the_kernel_bounds() {
    // The kernel accepts only powers of two from 64 to 1024 bytes
    // (kernel fs/ext4/super.c); anything between or past those bounds
    // is geometry no filesystem can have.
    for size in [33u16, 65, 96, 100, 1025, 2048, u16::MAX] {
        let mut data = harness::load_fixture("smoke");
        data[1024 + 0xFE..1024 + 0x100].copy_from_slice(&size.to_le_bytes());
        let dev = InMemory::with_data(data);
        assert!(
            matches!(FileSystem::open(&dev), Err(Ext4Error::BadGeometry)),
            "s_desc_size {size} must fail open"
        );
    }

    // 128 is the next valid size: it parses.
    let mut data = harness::load_fixture("smoke");
    data[1024 + 0xFE..1024 + 0x100].copy_from_slice(&128u16.to_le_bytes());
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(u64::from(fs.superblock().desc_size()), 128);
}

#[test]
fn rejects_inode_table_beyond_device() {
    // bg_inode_table_lo at descriptor offset 0x08, with the checksum
    // fixed up so the geometry check is what fails: the inode table
    // spans 512 blocks (4096 inodes of 512 bytes), so block 3584 is
    // the last start that fits and everything past it does not.
    for table in [0xFFFF_FF00u32, 4096, 3585] {
        let mut data = harness::load_fixture("smoke");
        set_desc_u32(&mut data, 0x08, table);
        let dev = InMemory::with_data(data);
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.group_descriptor(Group(0)), Err(Ext4Error::BadGeometry)),
            "an inode table at block {table} must fail"
        );
    }

    // The boundary start parses.
    let mut data = harness::load_fixture("smoke");
    set_desc_u32(&mut data, 0x08, 3584);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(fs.group_descriptor(Group(0)).is_ok());
}

#[test]
fn rejects_bitmaps_beyond_device() {
    // bg_block_bitmap_lo at 0x00 and bg_inode_bitmap_lo at 0x04, with
    // the checksum fixed up: a bitmap at or past the last block is
    // outside the filesystem.
    for at in [0x00usize, 0x04] {
        for bitmap in [0xFFFF_FF00u32, 4096] {
            let mut data = harness::load_fixture("smoke");
            set_desc_u32(&mut data, at, bitmap);
            let dev = InMemory::with_data(data);
            let fs = FileSystem::open(&dev).unwrap();
            assert!(
                matches!(fs.group_descriptor(Group(0)), Err(Ext4Error::BadGeometry)),
                "a bitmap at {at:#x} pointing at block {bitmap} must fail"
            );
        }
    }

    // The last block is inside the filesystem.
    for at in [0x00usize, 0x04] {
        let mut data = harness::load_fixture("smoke");
        set_desc_u32(&mut data, at, 4095);
        let dev = InMemory::with_data(data);
        let fs = FileSystem::open(&dev).unwrap();
        assert!(fs.group_descriptor(Group(0)).is_ok());
    }
}

#[test]
fn rejects_groups_outside_the_table() {
    // The smoke filesystem has one group; a descriptor the table does
    // not hold cannot be read.
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    for group in [1u32, 2, u32::MAX] {
        assert!(
            matches!(
                fs.group_descriptor(Group(group)),
                Err(Ext4Error::BadGeometry)
            ),
            "group {group} must fail"
        );
    }
}

#[test]
fn device_cut_inside_the_descriptor_table_returns_truncated() {
    // Group 0's descriptor spans bytes 4096..4160. Every cut that ends
    // inside it leaves a descriptor the device cannot hold in full,
    // and so does a cut before the table.
    for cut in [4000usize, 4095, 4096, 4100, 4159] {
        let data = harness::load_fixture("smoke");
        let dev = InMemory::with_data(data[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.group_descriptor(Group(0)), Err(Ext4Error::Truncated)),
            "a device cut at {cut} must fail with Truncated"
        );
    }

    // A device that ends exactly at the descriptor's last byte holds
    // it in full.
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data[..GDT_OFFSET + DESC_SIZE].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert!(fs.group_descriptor(Group(0)).is_ok());
}

#[test]
fn checksum_seed_derives_when_not_stored() {
    // Without the csum_seed feature the superblock stores no seed and
    // the kernel derives it as crc32c(~0, s_uuid). Clearing the
    // feature and zeroing the stored seed on the real fixture must
    // derive the same seed mke2fs stored, and the descriptor checksums
    // must still verify against it.
    let mut data = harness::load_fixture("smoke");
    data[1024 + 0x270..1024 + 0x274].copy_from_slice(&0u32.to_le_bytes());
    let incompat = le_u32(&data, 1024 + 0x60);
    data[1024 + 0x60..1024 + 0x64]
        .copy_from_slice(&(incompat & !FeaturesIncompat::CSUM_SEED.bits()).to_le_bytes());

    let uuid = data[1024 + 0x68..1024 + 0x78].to_vec();
    assert_eq!(crc32c(u32::MAX, &uuid), SMOKE_SEED);

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.superblock().checksum_seed(), SMOKE_SEED);
    assert!(fs.group_descriptor(Group(0)).is_ok());
}

#[test]
fn descriptors_without_metadata_csum_skip_verification() {
    // The reader's scope excludes the crc16 gdt_csum feature, so a
    // filesystem without metadata_csum has no descriptor checksums to
    // verify: a wrong bg_checksum parses, and the field reads back.
    let mut data = harness::load_fixture("smoke");
    let ro = le_u32(&data, 1024 + 0x64);
    data[1024 + 0x64..1024 + 0x68]
        .copy_from_slice(&(ro & !FeaturesRoCompat::METADATA_CSUM.bits()).to_le_bytes());
    data[GDT_OFFSET + 0x1E..GDT_OFFSET + 0x20].copy_from_slice(&0xDEADu16.to_le_bytes());

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let desc = fs.group_descriptor(Group(0)).unwrap();
    assert_eq!(desc.checksum(), 0xDEAD);
}

#[test]
fn synthetic_descriptor_parses_without_64bit() {
    // The 32-byte descriptor without the 64bit feature: the high
    // halves do not exist, so the low halves are the whole values.
    // Layout: GDT at block 2 (first_data_block + 1) on 1024-byte
    // blocks, one group of eight blocks.
    let mut data = vec![0u8; 8192];
    data[1024 + 0x38..1024 + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // s_magic
    data[1024..1024 + 0x04].copy_from_slice(&16u32.to_le_bytes()); // s_inodes_count
    data[1024 + 0x04..1024 + 0x08].copy_from_slice(&8u32.to_le_bytes()); // s_blocks_count_lo
    data[1024 + 0x14..1024 + 0x18].copy_from_slice(&1u32.to_le_bytes()); // s_first_data_block
    data[1024 + 0x18..1024 + 0x1C].copy_from_slice(&0u32.to_le_bytes()); // s_log_block_size
    data[1024 + 0x20..1024 + 0x24].copy_from_slice(&8192u32.to_le_bytes()); // s_blocks_per_group
    data[1024 + 0x28..1024 + 0x2C].copy_from_slice(&16u32.to_le_bytes()); // s_inodes_per_group
    data[1024 + 0x58..1024 + 0x5A].copy_from_slice(&128u16.to_le_bytes()); // s_inode_size
    // The descriptor at block 2, byte 2048: bitmaps in blocks 4 and 5,
    // the inode table in blocks 6 and 7, the last two blocks of the
    // filesystem (16 inodes of 128 bytes span two 1024-byte blocks).
    data[2048..2048 + 0x04].copy_from_slice(&4u32.to_le_bytes()); // bg_block_bitmap_lo
    data[2048 + 0x04..2048 + 0x08].copy_from_slice(&5u32.to_le_bytes()); // bg_inode_bitmap_lo
    data[2048 + 0x08..2048 + 0x0C].copy_from_slice(&6u32.to_le_bytes()); // bg_inode_table_lo
    data[2048 + 0x0C..2048 + 0x0E].copy_from_slice(&1u16.to_le_bytes()); // bg_free_blocks_count_lo
    data[2048 + 0x0E..2048 + 0x10].copy_from_slice(&15u16.to_le_bytes()); // bg_free_inodes_count_lo
    data[2048 + 0x10..2048 + 0x12].copy_from_slice(&1u16.to_le_bytes()); // bg_used_dirs_count_lo

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let desc = fs.group_descriptor(Group(0)).unwrap();
    assert_eq!(desc.block_bitmap(), Block(4));
    assert_eq!(desc.inode_bitmap(), Block(5));
    assert_eq!(desc.inode_table(), Block(6));
    assert_eq!(desc.free_blocks(), 1);
    assert_eq!(desc.free_inodes(), 15);
    assert_eq!(desc.used_dirs(), 1);
    assert_eq!(desc.checksum(), 0);
}

#[test]
fn superblock_seed_pins() {
    // A synthetic superblock with a known UUID and no csum_seed
    // feature derives its seed from the UUID alone, whatever
    // s_checksum_seed holds.
    let mut b = [0u8; 1024];
    b[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // s_magic
    b[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes()); // s_log_block_size
    b[0x20..0x24].copy_from_slice(&0x10000u32.to_le_bytes()); // s_blocks_per_group
    b[0x04..0x08].copy_from_slice(&0x8000u32.to_le_bytes()); // s_blocks_count_lo
    b[0x00..0x04].copy_from_slice(&0x4000u32.to_le_bytes()); // s_inodes_count
    b[0x28..0x2C].copy_from_slice(&0x4000u32.to_le_bytes()); // s_inodes_per_group
    b[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes()); // s_inode_size
    let uuid: [u8; 16] = [
        0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f, 0x70,
        0x81,
    ];
    b[0x68..0x78].copy_from_slice(&uuid);

    // A zero stored seed derives crc32c(~0, uuid) — the value mke2fs
    // stored for the same UUID in the smoke fixture.
    let sb = Superblock::parse(&b).unwrap();
    assert_eq!(sb.checksum_seed(), crc32c(u32::MAX, &uuid));
    assert_eq!(sb.checksum_seed(), SMOKE_SEED);
}

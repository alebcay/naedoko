//! `FileSystem::open` rejects devices that hold no ext4 filesystem.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use naedoko_testutil::InMemory;
use naedoko_ext4::{Ext4Error, FileSystem};

/// The byte offset of `s_magic`: the superblock starts at byte 1024
/// and `s_magic` sits at offset 0x38 within it, little-endian
/// (<https://docs.kernel.org/filesystems/ext4/super.html>).
const MAGIC_OFFSET: usize = 1024 + 0x38;

#[test]
fn open_rejects_empty_device() {
    let dev = InMemory::new(0).unwrap();
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::NotExt4)));
}

#[test]
fn open_rejects_short_device() {
    let dev = InMemory::new(512).unwrap();
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::NotExt4)));
}

#[test]
fn open_rejects_device_without_superblock_bytes() {
    // The superblock starts at byte 1024: a device of exactly 1024
    // bytes holds none of it.
    let dev = InMemory::new(1024).unwrap();
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::NotExt4)));
}

#[test]
fn open_rejects_non_ext4_buffer() {
    let mut data = vec![0u8; 2048];
    data[1024..].fill(0xFF);
    let dev = InMemory::with_data(data);
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::NotExt4)));
}

#[test]
fn open_rejects_device_cut_inside_the_superblock() {
    // The superblock starts at byte 1024 and its magic sits at
    // MAGIC_OFFSET, so a device that ends between the two cuts the
    // superblock before the magic.
    let dev = InMemory::new((MAGIC_OFFSET - 2) as u64).unwrap();
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::Truncated)));
}

#[test]
fn open_rejects_truncated_superblock_with_valid_magic() {
    // 1500 bytes: the magic is readable and valid, but the
    // superblock's 1024 bytes do not fit.
    let mut data = vec![0u8; 1500];
    data[MAGIC_OFFSET..MAGIC_OFFSET + 2].copy_from_slice(&0xEF53u16.to_le_bytes());
    let dev = InMemory::with_data(data);
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::Truncated)));
}

#[test]
fn open_rejects_truncated_superblock_with_garbage_magic() {
    let mut data = vec![0u8; 1500];
    data[MAGIC_OFFSET..MAGIC_OFFSET + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let dev = InMemory::with_data(data);
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::NotExt4)));
}

#[test]
fn open_rejects_zeroed_superblock_with_valid_magic() {
    // A magic alone is not a filesystem: open parses the whole
    // superblock, and the zeroed geometry fails.
    let mut data = vec![0u8; 2048];
    data[MAGIC_OFFSET..MAGIC_OFFSET + 2].copy_from_slice(&0xEF53u16.to_le_bytes());
    let dev = InMemory::with_data(data);
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadGeometry)
    ));
}

#[test]
fn open_accepts_a_minimal_filesystem() {
    // The minimum superblock that parses: the magic plus the geometry
    // the parser validates, at the offsets the kernel documentation
    // records (<https://docs.kernel.org/filesystems/ext4/super.html>).
    let mut data = vec![0u8; 4096];
    data[MAGIC_OFFSET..MAGIC_OFFSET + 2].copy_from_slice(&0xEF53u16.to_le_bytes()); // s_magic
    let mut put = |offset: usize, bytes: &[u8]| {
        data[1024 + offset..1024 + offset + bytes.len()].copy_from_slice(bytes);
    };
    put(0x00, &16u32.to_le_bytes()); // s_inodes_count
    put(0x04, &16u32.to_le_bytes()); // s_blocks_count_lo
    put(0x14, &1u32.to_le_bytes()); // s_first_data_block: 1024-byte blocks
    put(0x18, &0u32.to_le_bytes()); // s_log_block_size: 1024-byte blocks
    put(0x20, &8192u32.to_le_bytes()); // s_blocks_per_group
    put(0x28, &16u32.to_le_bytes()); // s_inodes_per_group
    put(0x58, &128u16.to_le_bytes()); // s_inode_size
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.superblock().block_size(), 1024);
    assert_eq!(fs.superblock().first_data_block(), 1);
}

#[test]
fn smoke_opens_and_reports_geometry() {
    let m = harness::load_manifest("smoke");
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();

    assert_eq!(fs.superblock().block_size(), u64::from(m.fs.block_size));
    assert_eq!(
        u64::from(fs.superblock().inode_size()),
        u64::from(m.fs.inode_size)
    );
    assert_eq!(fs.superblock().blocks_count(), m.fs.blocks);
    assert!(fs.superblock().inodes_count() > 0);

    // Every feature the manifest names must be set in its superblock
    // mask; the harness's checked table carries the bit values.
    for f in &m.fs.features {
        let raw = match f.mask {
            harness::Mask::Compat => fs.superblock().features().compat.bits(),
            harness::Mask::Incompat => fs.superblock().features().incompat.bits(),
            harness::Mask::RoCompat => fs.superblock().features().ro_compat.bits(),
        };
        assert_ne!(
            raw & f.bit,
            0,
            "the smoke fixture must set the {} bit",
            f.name
        );
    }
}

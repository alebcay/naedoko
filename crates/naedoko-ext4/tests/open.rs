//! `FileSystem::open` rejects devices that hold no ext4 filesystem.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use naedoko_block::InMemory;
use naedoko_ext4::{Ext4Error, FileSystem};

/// The byte offset of `s_magic`: the superblock starts at byte 1024
/// and `s_magic` sits at offset 0x38 within it, little-endian
/// (<https://docs.kernel.org/filesystems/ext4/super.html>).
const MAGIC_OFFSET: usize = 1024 + 0x38;

#[test]
fn open_rejects_empty_device() {
    let dev = InMemory::new(0);
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::NotExt4)));
}

#[test]
fn open_rejects_short_device() {
    let dev = InMemory::new(512);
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
    let dev = InMemory::new((MAGIC_OFFSET - 2) as u64);
    assert!(matches!(FileSystem::open(&dev), Err(Ext4Error::Truncated)));
}

#[test]
fn open_accepts_ext4_magic() {
    let mut data = vec![0u8; 2048];
    data[MAGIC_OFFSET..MAGIC_OFFSET + 2].copy_from_slice(&0xEF53u16.to_le_bytes());
    let dev = InMemory::with_data(data);
    assert!(FileSystem::open(&dev).is_ok());
}

#[test]
fn smoke_opens_and_reports_geometry() {
    let m = harness::load_manifest("smoke");
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();

    assert_eq!(fs.block_size().unwrap(), u64::from(m.fs.block_size));
    assert_eq!(
        u64::from(fs.inode_size().unwrap()),
        u64::from(m.fs.inode_size)
    );
    assert_eq!(fs.blocks_count().unwrap(), m.fs.blocks);
    assert!(fs.inodes_count().unwrap() > 0);

    // Every feature the manifest names must be set in its superblock
    // mask; the harness's checked table carries the bit values.
    for f in &m.fs.features {
        let raw = match f.mask {
            harness::Mask::Compat => fs.feature_compat().unwrap(),
            harness::Mask::Incompat => fs.feature_incompat().unwrap(),
            harness::Mask::RoCompat => fs.feature_ro_compat().unwrap(),
        };
        assert_ne!(
            raw & f.bit,
            0,
            "the smoke fixture must set the {} bit",
            f.name
        );
    }
}

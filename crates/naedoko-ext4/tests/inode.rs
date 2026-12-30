//! The inode parser: field offsets, the crc32c checksum under metadata_csum, and rejection of malformed input.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{
    SMOKE_INODE_SIZE, SMOKE_SEED, crc32c, descriptor_checksum, inode_checksum, le_u16, le_u32, put,
    reseal_superblock, smoke_record, table_start,
};
use naedoko_testutil::InMemory;
use naedoko_ext4::{Ext4Error, FileSystem, Inode};

#[test]
fn root_inode_matches_manifest() {
    let m = harness::load_manifest("smoke");
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();

    // debugfs -R "stat <2>" on the committed fixture prints: Type:
    // directory, Mode: 0755, User: 0, Group: 0, Size: 4096, Links: 4,
    // Blockcount: 8, Flags: 0x80000 (extents), Size of extra inode
    // fields: 32, Inode checksum: 0xdb3d682b.
    let root = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(
        u64::from(fs.superblock().inode_size()),
        u64::from(m.fs.inode_size)
    );
    assert_eq!(root.mode, 0o40755);
    assert_eq!(root.uid, 0);
    assert_eq!(root.gid, 0);
    assert_eq!(root.size, 4096);
    assert_eq!(root.links, 4);
    assert_eq!(root.block_count, 8);
    // EXTENTS_FL; the manifest names the extent feature.
    assert_eq!(root.flags, 0x80000);
    assert_eq!(root.generation, 0);
    assert_eq!(u64::from(root.extra_isize), 32);

    // Every field against the raw fixture bytes at the offsets the
    // kernel inode documentation pins
    // (<https://docs.kernel.org/filesystems/ext4/inodes.html>): a
    // wrong struct offset reads another field's value and fails.
    let table = table_start(&fs);
    let raw = smoke_record(&data, table, 2);
    assert_eq!(root.mode, le_u16(raw, 0x00));
    assert_eq!(
        root.uid,
        u32::from(le_u16(raw, 0x02)) | (u32::from(le_u16(raw, 0x78)) << 16)
    );
    assert_eq!(
        root.gid,
        u32::from(le_u16(raw, 0x18)) | (u32::from(le_u16(raw, 0x7A)) << 16)
    );
    assert_eq!(
        root.size,
        u64::from(le_u32(raw, 0x04)) | (u64::from(le_u32(raw, 0x6C)) << 32)
    );
    assert_eq!(root.links, u32::from(le_u16(raw, 0x1A)));
    assert_eq!(
        root.block_count,
        u64::from(le_u32(raw, 0x1C)) | (u64::from(le_u16(raw, 0x74)) << 32)
    );
    assert_eq!(root.flags, le_u32(raw, 0x20));
    assert_eq!(&root.block[..], &raw[0x28..0x64]);
    assert_eq!(root.generation, le_u32(raw, 0x64));
    assert_eq!(root.extra_isize, le_u16(raw, 0x80));
    // Times: the fixture's own seconds, never a wall-clock assertion
    // (zero times are a phase-3b writer concern).
    assert_eq!(root.atime, i64::from(le_u32(raw, 0x08) as i32));
    assert_eq!(root.ctime, i64::from(le_u32(raw, 0x0C) as i32));
    assert_eq!(root.mtime, i64::from(le_u32(raw, 0x10) as i32));
    assert_eq!(root.crtime, i64::from(le_u32(raw, 0x90) as i32));
    assert_eq!(root.atime, root.ctime);

    // hello.txt: inode 14, the number debugfs -R "stat /hello.txt"
    // prints (Mode: 0644, Size: 114, Links: 1). mke2fs -d packs the
    // source tree, so the inode's size is the committed tree file's
    // size.
    let hello = fs.read_inode(Inode(14)).unwrap();
    let source = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios/smoke/tree/hello.txt"),
    )
    .unwrap();
    assert_eq!(hello.mode, 0o100644);
    assert_eq!(hello.size, source.len() as u64);
    assert_eq!(hello.links, 1);
    assert_eq!(hello.uid, 0);
    assert_eq!(hello.gid, 0);
    assert_eq!(hello.flags, 0x80000);
    // One 4096-byte block is eight 512-byte sectors.
    assert_eq!(hello.block_count, 8);
    assert_eq!(u64::from(hello.extra_isize), 32);
}

#[test]
fn lost_plus_found_exists() {
    let data = harness::load_fixture("smoke");
    // s_first_ino at superblock offset 0x54: the first non-reserved
    // inode, "Usually this is the lost+found directory"
    // (<https://docs.kernel.org/filesystems/ext4/special_inodes.html>).
    assert_eq!(le_u32(&data, 1024 + 0x54), 11);

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    // debugfs -R "stat <11>" prints: Type: directory, Mode: 0700,
    // Size: 16384, Links: 2, Inode checksum: 0xd2aabe16.
    let lpf = fs.read_inode(Inode(11)).unwrap();
    assert_eq!(lpf.mode, 0o40700);
    assert_eq!(lpf.uid, 0);
    assert_eq!(lpf.gid, 0);
    // mke2fs sizes lost+found at 16 KiB.
    assert_eq!(lpf.size, 16384);
    assert_eq!(lpf.links, 2);
    assert_eq!(lpf.flags, 0x80000);
    assert_eq!(u64::from(lpf.extra_isize), 32);
}

#[test]
fn inode_checksum_verifies() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);

    // mke2fs stored exactly the checksum the kernel algorithm
    // computes: a directory (the root, inode 2), lost+found (inode 11)
    // and a regular file (hello.txt, inode 14), each with
    // i_extra_isize 32, so the stored value is the full 32 bits.
    for ino in [2u32, 11, 14] {
        let record = smoke_record(&data, table, ino);
        assert!(
            le_u16(record, 0x80) >= 4,
            "inode {ino} must hold i_checksum_hi"
        );
        let calc = inode_checksum(SMOKE_SEED, ino, le_u32(record, 0x64), record, true);
        assert_eq!(
            le_u16(record, 0x7C),
            calc as u16,
            "inode {ino} i_checksum_lo"
        );
        assert_eq!(
            le_u16(record, 0x82),
            (calc >> 16) as u16,
            "inode {ino} i_checksum_hi"
        );
    }

    // The reader verifies the same bytes: both a directory and a
    // regular file parse.
    assert!(fs.read_inode(Inode(2)).is_ok());
    assert!(fs.read_inode(Inode(14)).is_ok());

    // The unallocated reserved inodes carry a low-16-bit checksum
    // only: i_extra_isize is zero, so i_checksum_hi is covered as data
    // and the stored bytes at 0x82 are zero.
    let record = smoke_record(&data, table, 3);
    assert_eq!(le_u16(record, 0x80), 0);
    let calc = inode_checksum(SMOKE_SEED, 3, le_u32(record, 0x64), record, false);
    assert_eq!(le_u16(record, 0x7C), calc as u16);
    let unused = fs.read_inode(Inode(3)).unwrap();
    assert_eq!(unused.mode, 0);
    assert_eq!(u64::from(unused.extra_isize), 0);

    // A single flipped byte inside the base structure fails the file's
    // checksum, and a flip inside the root's extended area — where the
    // security.selinux ibody attribute debugfs stat prints lives —
    // fails the directory's: the checksum spans the whole record.
    for (ino, at) in [(14u32, 0x04usize), (2, 0xB0)] {
        let mut broken = data.clone();
        let offset = table + (ino as usize - 1) * SMOKE_INODE_SIZE + at;
        broken[offset] ^= 0xFF;
        let dev = InMemory::with_data(broken);
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.read_inode(Inode(ino)), Err(Ext4Error::ChecksumMismatch)),
            "a flipped byte at {at:#x} of inode {ino} must fail the checksum"
        );
    }
}

#[test]
fn rejects_inode_number_zero() {
    // "There is no inode 0"
    // (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(fs.read_inode(Inode(0)), Err(Ext4Error::BadInode)));
}

#[test]
fn rejects_inode_beyond_count() {
    let mut data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    // The smoke fixture has s_inodes_count 4096 inodes.
    assert_eq!(fs.superblock().inodes_count(), 4096);

    // A number past the count names nothing.
    for ino in [4097u32, 8192, u32::MAX] {
        assert!(
            matches!(fs.read_inode(Inode(ino)), Err(Ext4Error::BadInode)),
            "inode {ino} must fail"
        );
    }

    // The last legal number is unused and zero on the fixture, so the
    // test writes the checksum it would need and reads it back: the
    // boundary itself parses.
    let table = table_start(&fs);
    let at = table + 4095 * SMOKE_INODE_SIZE;
    let record = data[at..at + SMOKE_INODE_SIZE].to_vec();
    let calc = inode_checksum(SMOKE_SEED, 4096, le_u32(&record, 0x64), &record, false);
    put(&mut data, at + 0x7C, &(calc as u16).to_le_bytes());
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let last = fs.read_inode(Inode(4096)).unwrap();
    assert_eq!(last.mode, 0);
    assert_eq!(u64::from(last.extra_isize), 0);
}

#[test]
fn device_cut_inside_the_inode_table_returns_truncated() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);

    // Inode 2's record spans table+512 .. table+1024. Every cut that
    // ends inside it — and a cut before the table — leaves a record
    // the device cannot hold in full.
    let start = table + 512;
    for cut in [100_000, start - 1, start, start + 1, start + 511] {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.read_inode(Inode(2)), Err(Ext4Error::Truncated)),
            "a device cut at {cut} must fail with Truncated"
        );
    }

    // A device that ends exactly at the record's last byte holds inode
    // 2 in full, and inode 3 — the next record — is cut.
    let dev = InMemory::with_data(data[..start + 512].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert!(fs.read_inode(Inode(2)).is_ok());
    assert!(matches!(fs.read_inode(Inode(3)), Err(Ext4Error::Truncated)));
}

#[test]
fn rejects_bad_extra_isize() {
    // The kernel refuses an i_extra_isize that is not a multiple of
    // four or that reaches past the record (fs/ext4/inode.c: "iget:
    // bad extra_isize"), before it verifies the checksum. 36 passes
    // validation and fails the checksum instead, which pins the order.
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let at = table_start(&fs) + SMOKE_INODE_SIZE + 0x80; // inode 2's i_extra_isize

    for extra in [1u16, 2, 33, 385, 512] {
        let mut broken = data.clone();
        put(&mut broken, at, &extra.to_le_bytes());
        let dev = InMemory::with_data(broken);
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.read_inode(Inode(2)), Err(Ext4Error::BadInode)),
            "i_extra_isize {extra} must fail BadInode"
        );
    }

    let mut shifted = data.clone();
    put(&mut shifted, at, &36u16.to_le_bytes());
    let dev = InMemory::with_data(shifted);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.read_inode(Inode(2)),
        Err(Ext4Error::ChecksumMismatch)
    ));
}

#[test]
fn rejects_size_beyond_the_extent_format() {
    // ee_block is a 32-bit logical block number
    // (<https://docs.kernel.org/filesystems/ext4/ifork.html>), so a
    // file spans at most 2^32 blocks: a size past 2^32 * block_size
    // bytes names blocks no extent can address. Inode 3 is
    // unallocated and its record is zero apart from its checksum, a
    // clean scratch space; the checksum is recomputed so the size rule
    // is what fires.
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    assert_eq!(fs.superblock().block_size(), 4096);
    let base = table + 2 * SMOKE_INODE_SIZE;

    // The exact boundary parses: 2^32 blocks of 4096 bytes, i_size_high
    // 4096 and i_size_lo zero.
    let mut bounded = data.clone();
    put(&mut bounded, base + 0x6C, &4096u32.to_le_bytes()); // i_size_high
    let record = bounded[base..base + SMOKE_INODE_SIZE].to_vec();
    let calc = inode_checksum(SMOKE_SEED, 3, le_u32(&record, 0x64), &record, false);
    put(&mut bounded, base + 0x7C, &(calc as u16).to_le_bytes()); // i_checksum_lo
    let dev = InMemory::with_data(bounded);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(3)).unwrap();
    assert_eq!(inode.size, 1 << 44);

    // One byte past the boundary names block 2^32: BadInode.
    let mut past = data.clone();
    put(&mut past, base + 0x6C, &4096u32.to_le_bytes()); // i_size_high
    put(&mut past, base + 0x04, &1u32.to_le_bytes()); // i_size_lo
    let record = past[base..base + SMOKE_INODE_SIZE].to_vec();
    let calc = inode_checksum(SMOKE_SEED, 3, le_u32(&record, 0x64), &record, false);
    put(&mut past, base + 0x7C, &(calc as u16).to_le_bytes()); // i_checksum_lo
    let dev = InMemory::with_data(past);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(
        matches!(fs.read_inode(Inode(3)), Err(Ext4Error::BadInode)),
        "a size one past 2^32 blocks must fail BadInode"
    );
}

/// A device whose size dwarfs any allocation: reads below 8 KiB come
/// from the image bytes and every other read returns zeros. The
/// crafted image below names a 2 ^ 63-byte block size, so the group
/// descriptor sits at byte 2 ^ 63 and only a device this large holds
/// it. The device is memory-backed: nothing touches the host
/// filesystem, and no byte past the image is ever read into memory.
struct HugeDevice {
    image: Vec<u8>,
}

impl HugeDevice {
    /// The size covers the descriptor read at byte 2 ^ 63 and nothing
    /// else needs: the superblock at 1024, the descriptor at 2 ^ 63
    /// and the inode records below 1024.
    fn size_of() -> u64 {
        (1 << 63) + 65536
    }
}

impl naedoko_block::BlockDevice for HugeDevice {
    fn size(&self) -> u64 {
        Self::size_of()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let len = u64::try_from(buf.len())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "length"))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "range"))?;
        if end > self.size() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "read past the device",
            ));
        }
        buf.fill(0);
        let image_len = self.image.len() as u64;
        if offset < image_len {
            let from = offset as usize;
            let to = end.min(image_len) as usize;
            buf[..to - from].copy_from_slice(&self.image[from..to]);
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        let len = u64::try_from(buf.len())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "length"))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "range"))?;
        if end > self.size() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "write past the device",
            ));
        }
        Ok(())
    }
}

/// A whole image with a 2 ^ 63-byte block size and an inode whose
/// size is 2 ^ 63 bytes: the reader accepts both (the log-block-size
/// bound is 53 and the size bound overflows to none), but no host can
/// materialize the file. Without metadata_csum no checksum is
/// verified, and the all-zero group descriptor at byte 2 ^ 63 places
/// the inode table at block 0, so inode 2's record is the 512 bytes
/// before the superblock.
fn huge_claim_image() -> HugeDevice {
    let mut image = vec![0u8; 8192];
    // The superblock at byte 1024. Every offset is pinned against
    // <https://docs.kernel.org/filesystems/ext4/super.html>.
    put(&mut image, 1024 + 0x38, &0xEF53u16.to_le_bytes()); // s_magic
    put(&mut image, 1024, &16u32.to_le_bytes()); // s_inodes_count
    put(&mut image, 1024 + 0x04, &8u32.to_le_bytes()); // s_blocks_count_lo
    put(&mut image, 1024 + 0x18, &53u32.to_le_bytes()); // s_log_block_size: 2^63-byte blocks
    put(&mut image, 1024 + 0x20, &8u32.to_le_bytes()); // s_blocks_per_group
    put(&mut image, 1024 + 0x28, &16u32.to_le_bytes()); // s_inodes_per_group
    put(&mut image, 1024 + 0x58, &512u16.to_le_bytes()); // s_inode_size
    // No feature the reader refuses: no 64bit, no metadata_csum.
    put(&mut image, 1024 + 0x60, &0u32.to_le_bytes()); // s_feature_incompat
    put(&mut image, 1024 + 0x64, &0u32.to_le_bytes()); // s_feature_ro_compat

    // Inode 2's record at byte 512: the descriptor's inode table is
    // block 0 and the record starts at (2 - 1) * 512.
    let base = 512;
    put(&mut image, base, &0o100644u16.to_le_bytes()); // i_mode: a regular file
    put(&mut image, base + 0x04, &0u32.to_le_bytes()); // i_size_lo
    put(&mut image, base + 0x6C, &0x8000_0000u32.to_le_bytes()); // i_size_high: size 2^63
    put(&mut image, base + 0x1A, &1u16.to_le_bytes()); // i_links_count
    put(&mut image, base + 0x20, &0x80000u32.to_le_bytes()); // i_flags: extents
    // i_block at 0x28: an empty extent root the reader accepts.
    put(&mut image, base + 0x28, &0xF30Au16.to_le_bytes()); // eh_magic
    put(&mut image, base + 0x2A, &0u16.to_le_bytes()); // eh_entries
    put(&mut image, base + 0x2C, &4u16.to_le_bytes()); // eh_max: the root's four slots
    put(&mut image, base + 0x2E, &0u16.to_le_bytes()); // eh_depth: a leaf
    HugeDevice { image }
}

#[test]
fn read_file_fails_materialize_on_a_size_no_host_can_hold() {
    // The inode parses: the reader accepts a 2 ^ 63-byte block size
    // and the size bound, 2 ^ 32 blocks, overflows to none at that
    // block size, so the 2 ^ 63-byte claim is a size the format
    // names. read_file must refuse to materialize it with a named
    // error instead of aborting the process, and it must do so
    // without allocating: 2 ^ 63 bytes past isize::MAX fails the
    // reservation itself on every host, whatever the memory.
    let dev = huge_claim_image();
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(inode.size, 1 << 63);
    assert!(
        matches!(fs.read_file(Inode(2)), Err(Ext4Error::MaterializeFailed)),
        "a size no host can hold must fail read_file with MaterializeFailed"
    );
}

/// A synthetic filesystem with 256-byte inode records and metadata_csum
/// on: 1024-byte blocks, one group of 16 inodes whose table starts at
/// block 6, no csum_seed feature (the seed derives from the zero
/// UUID), and a valid group-descriptor checksum. Every offset is
/// pinned against <https://docs.kernel.org/filesystems/ext4/super.html>
/// and <https://docs.kernel.org/filesystems/ext4/group_descr.html>.
fn synthetic_256() -> Vec<u8> {
    let mut data = vec![0u8; 10 * 1024];
    put(&mut data, 1024 + 0x38, &0xEF53u16.to_le_bytes()); // s_magic
    put(&mut data, 1024, &16u32.to_le_bytes()); // s_inodes_count
    put(&mut data, 1024 + 0x04, &10u32.to_le_bytes()); // s_blocks_count_lo
    put(&mut data, 1024 + 0x14, &1u32.to_le_bytes()); // s_first_data_block: 1k blocks start at 1
    put(&mut data, 1024 + 0x18, &0u32.to_le_bytes()); // s_log_block_size: 1024-byte blocks
    put(&mut data, 1024 + 0x20, &8192u32.to_le_bytes()); // s_blocks_per_group
    put(&mut data, 1024 + 0x28, &16u32.to_le_bytes()); // s_inodes_per_group
    put(&mut data, 1024 + 0x58, &256u16.to_le_bytes()); // s_inode_size
    put(&mut data, 1024 + 0x64, &0x400u32.to_le_bytes()); // s_feature_ro_compat: metadata_csum
    put(&mut data, 1024 + 0x175, &[1u8]); // s_checksum_type: crc32c
    // The group descriptor at block 2, byte 2048: bitmaps in blocks 4
    // and 5, the inode table in blocks 6..10 — the last four blocks of
    // the filesystem (16 inodes of 256 bytes).
    put(&mut data, 2048, &4u32.to_le_bytes()); // bg_block_bitmap_lo
    put(&mut data, 2048 + 0x04, &5u32.to_le_bytes()); // bg_inode_bitmap_lo
    put(&mut data, 2048 + 0x08, &6u32.to_le_bytes()); // bg_inode_table_lo
    let seed = crc32c(u32::MAX, &[0u8; 16]); // crc32c(~0, the zero s_uuid)
    let csum = descriptor_checksum(seed, 0, &data[2048..2048 + 32]);
    put(&mut data, 2048 + 0x1E, &(csum as u16).to_le_bytes()); // bg_checksum
    // The parser verifies the superblock's own checksum under
    // metadata_csum, so the synthetic image seals it the same way.
    reseal_superblock(&mut data);
    data
}

#[test]
fn checksum_position_adjusts_on_256_byte_inodes() {
    let seed = crc32c(u32::MAX, &[0u8; 16]);
    // Inode 1's record starts at block 6.
    let base = 6 * 1024;

    // No extended fields: i_extra_isize is zero, so i_checksum_hi is
    // covered as data — the bytes stored at 0x82 enter the checksum —
    // and only the low 16 bits are compared.
    let mut data = synthetic_256();
    put(&mut data, base, &0o100600u16.to_le_bytes()); // i_mode
    put(&mut data, base + 0x04, &1000u32.to_le_bytes()); // i_size_lo
    put(&mut data, base + 0x1A, &1u16.to_le_bytes()); // i_links_count
    put(&mut data, base + 0x64, &0xDEAD_BEEFu32.to_le_bytes()); // i_generation
    put(&mut data, base + 0x82, &0xBEEFu16.to_le_bytes()); // i_checksum_hi: data on this record
    let calc = inode_checksum(seed, 1, 0xDEAD_BEEF, &data[base..base + 256], false);
    put(&mut data, base + 0x7C, &(calc as u16).to_le_bytes()); // i_checksum_lo

    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(1)).unwrap();
    assert_eq!(inode.mode, 0o100600);
    assert_eq!(inode.size, 1000);
    assert_eq!(inode.links, 1);
    assert_eq!(inode.generation, 0xDEAD_BEEF);
    assert_eq!(u64::from(inode.extra_isize), 0);
    assert_eq!(
        (inode.atime, inode.ctime, inode.mtime, inode.crtime),
        (0, 0, 0, 0)
    );

    // The checksum spans the whole 256-byte record even with no
    // extended field: a flipped byte in the record's tail fails it.
    data[base + 0xF0] ^= 0xFF;
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.read_inode(Inode(1)),
        Err(Ext4Error::ChecksumMismatch)
    ));

    // With i_extra_isize 32 the checksum is the full 32 bits:
    // i_checksum_hi is zeroed during the computation, and the extended
    // time words widen the seconds past 2038
    // (<https://docs.kernel.org/filesystems/ext4/inodes.html>, Inode
    // Timestamps).
    let mut data = synthetic_256();
    put(&mut data, base + 0x80, &32u16.to_le_bytes()); // i_extra_isize
    put(&mut data, base + 0x0C, &1000u32.to_le_bytes()); // i_ctime
    put(&mut data, base + 0x84, &0x7FFF_FFFFu32.to_le_bytes()); // i_ctime_extra: nsec bits, epoch bits 3
    put(&mut data, base + 0x90, &0xFFFF_FFFCu32.to_le_bytes()); // i_crtime: (i32)-4
    put(&mut data, base + 0x94, &1u32.to_le_bytes()); // i_crtime_extra: epoch bits 1
    let calc = inode_checksum(seed, 1, 0, &data[base..base + 256], true);
    put(&mut data, base + 0x7C, &(calc as u16).to_le_bytes()); // i_checksum_lo
    put(&mut data, base + 0x82, &((calc >> 16) as u16).to_le_bytes()); // i_checksum_hi

    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(1)).unwrap();
    // 1000 + 3 * 2^32: the epoch bits of i_ctime_extra, its
    // nanoseconds dropped.
    assert_eq!(inode.ctime, 1000 + 3 * 4_294_967_296);
    // (i32)-4 + 1 * 2^32: the base seconds are a signed value.
    assert_eq!(inode.crtime, 4_294_967_296 - 4);

    // Corrupting only i_checksum_hi fails the 32-bit comparison.
    data[base + 0x82] ^= 0xFF;
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.read_inode(Inode(1)),
        Err(Ext4Error::ChecksumMismatch)
    ));

    // Without metadata_csum there is no inode checksum to verify: the
    // reader parses the record whatever the stored value says.
    let mut data = synthetic_256();
    put(&mut data, base, &0o100600u16.to_le_bytes());
    put(&mut data, base + 0x7C, &0xDEADu16.to_le_bytes()); // i_checksum_lo: never verified
    let ro = le_u32(&data, 1024 + 0x64);
    put(&mut data, 1024 + 0x64, &(ro & !0x400).to_le_bytes()); // clear metadata_csum
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(1)).unwrap();
    assert_eq!(inode.mode, 0o100600);
}

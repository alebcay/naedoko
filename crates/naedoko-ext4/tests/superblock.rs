//! The superblock parser: geometry, feature masks, pinned offsets and rejection of malformed input.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use naedoko_ext4::{
    Ext4Error, FeaturesCompat, FeaturesIncompat, FeaturesRoCompat, FileSystem, Superblock,
};
use naedoko_testutil::InMemory;

/// A zeroed superblock carrying the magic and the minimum geometry the
/// parser accepts, so a single-field write stays valid. Every offset
/// below is pinned against the kernel superblock documentation:
/// <https://docs.kernel.org/filesystems/ext4/super.html>.
fn synthetic() -> [u8; 1024] {
    let mut b = [0u8; 1024];
    b[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // s_magic
    b[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes()); // s_log_block_size: 2048-byte blocks
    b[0x20..0x24].copy_from_slice(&0x10000u32.to_le_bytes()); // s_blocks_per_group
    b[0x04..0x08].copy_from_slice(&0x8000u32.to_le_bytes()); // s_blocks_count_lo
    b[0x00..0x04].copy_from_slice(&0x4000u32.to_le_bytes()); // s_inodes_count
    b[0x28..0x2C].copy_from_slice(&0x4000u32.to_le_bytes()); // s_inodes_per_group
    b[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes()); // s_inode_size
    b
}

/// The smoke fixture as a device, with `bytes` written at superblock
/// offset `offset`.
fn fixture_with(offset: usize, bytes: &[u8]) -> InMemory {
    let mut data = harness::load_fixture("smoke");
    let at = 1024 + offset;
    data[at..at + bytes.len()].copy_from_slice(bytes);
    InMemory::with_data(data)
}

/// The smoke fixture as a device, with `bits` OR-ed into the 32-bit
/// feature field at superblock offset `offset`.
fn fixture_with_bits(offset: usize, bits: u32) -> InMemory {
    let mut data = harness::load_fixture("smoke");
    let at = 1024 + offset;
    let field = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    data[at..at + 4].copy_from_slice(&(field | bits).to_le_bytes());
    InMemory::with_data(data)
}

/// Reads a little-endian u32 at superblock offset `offset`.
fn le_u32(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}

/// Reads a little-endian u16 at superblock offset `offset`.
fn le_u16(b: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(b[offset..offset + 2].try_into().unwrap())
}

#[test]
fn parses_smoke_geometry() {
    let m = harness::load_manifest("smoke");
    let fixture = harness::load_fixture("smoke");
    let sb = Superblock::parse(fixture[1024..2048].try_into().unwrap()).unwrap();

    assert_eq!(sb.block_size(), u64::from(m.fs.block_size));
    assert_eq!(u64::from(sb.inode_size()), u64::from(m.fs.inode_size));
    assert_eq!(sb.blocks_count(), m.fs.blocks);
    assert!(sb.inodes_count() > 0);

    // Every feature the manifest names must be set in its superblock
    // mask; the harness's checked table carries the bit values.
    for f in &m.fs.features {
        let raw = match f.mask {
            harness::Mask::Compat => sb.features().compat.bits(),
            harness::Mask::Incompat => sb.features().incompat.bits(),
            harness::Mask::RoCompat => sb.features().ro_compat.bits(),
        };
        assert_ne!(
            raw & f.bit,
            0,
            "the smoke fixture must set the {} bit",
            f.name
        );
    }

    // The four bits Fedora 41's mke2fs sets beyond the manifest's
    // twelve: ext_attr and orphan_file in compat, filetype and
    // metadata_csum_seed in incompat.
    assert!(sb.features().compat.contains(FeaturesCompat::EXT_ATTR));
    assert!(sb.features().compat.contains(FeaturesCompat::ORPHAN_FILE));
    assert!(sb.features().incompat.contains(FeaturesIncompat::FILETYPE));
    assert!(sb.features().incompat.contains(FeaturesIncompat::CSUM_SEED));

    assert_eq!(sb.uuid().as_bytes(), &m.fs.uuid);
    let seed: [u32; 4] = core::array::from_fn(|i| {
        u32::from_le_bytes(m.fs.hash_seed[i * 4..i * 4 + 4].try_into().unwrap())
    });
    assert_eq!(sb.hash_seed(), seed);

    // 4096 blocks of 4096 bytes in groups of 32768: one group.
    assert_eq!(sb.group_count(), 1);
    // 4096-byte blocks put the first data block at 0.
    assert_eq!(sb.first_data_block(), 0);
    // The 64bit feature sets the descriptor size to 64.
    assert_eq!(sb.desc_size(), 64);
    // metadata_csum_seed stores the seed in the superblock: the value
    // read from the committed fixture.
    assert_eq!(sb.checksum_seed(), 0xD0EDEE62);
    // mke2fs sizes a flex group at 2^4 = 16 block groups.
    assert_eq!(sb.log_groups_per_flex(), 4);
}

/// Every field the parser reads, pinned against
/// <https://docs.kernel.org/filesystems/ext4/super.html>.
///
/// Each pin writes a distinctive value into a zeroed superblock that
/// carries the minimum valid geometry, parses it and reads the value
/// back through the public accessors: a wrong struct offset reads
/// another field's value and fails. The smoke fixture block at the end
/// byte-verifies the same fields against real image bytes, so a wrong
/// offset fails even when the synthetic writes alone would not catch
/// it.
#[test]
fn offsets_match_kernel_docs() {
    // s_inodes_count at 0x0.
    let mut b = synthetic();
    b[0x00..0x04].copy_from_slice(&0x13572468u32.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().inodes_count(), 0x13572468);

    // s_blocks_count_lo at 0x4. Without the 64bit feature the high
    // half at 0x150 is ignored.
    let mut b = synthetic();
    b[0x04..0x08].copy_from_slice(&0x2468ACE0u32.to_le_bytes());
    b[0x150..0x154].copy_from_slice(&0x99999999u32.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().blocks_count(), 0x2468ACE0);

    // s_blocks_count_hi at 0x150 adds the high 32 bits when the 64bit
    // incompat feature is set (0x80 at 0x60); s_desc_size at 0xFE must
    // then be at least 64.
    let mut b = synthetic();
    b[0x04..0x08].copy_from_slice(&0x2468ACE0u32.to_le_bytes());
    b[0x150..0x154].copy_from_slice(&2u32.to_le_bytes());
    b[0x60..0x64].copy_from_slice(&FeaturesIncompat::_64BIT.bits().to_le_bytes());
    b[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
    let sb = Superblock::parse(&b).unwrap();
    assert_eq!(sb.blocks_count(), 0x2468ACE0 + (2u64 << 32));
    assert_eq!(sb.desc_size(), 64);

    // Without the 64bit feature the descriptor size is 32 whatever
    // s_desc_size holds.
    let mut b = synthetic();
    b[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().desc_size(), 32);

    // s_first_data_block at 0x14.
    let mut b = synthetic();
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().first_data_block(), 1);

    // s_log_block_size at 0x18: the block size is 2 ^ (10 + value).
    let mut b = synthetic();
    b[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().block_size(), 4096);

    // s_blocks_per_group at 0x20.
    let mut b = synthetic();
    b[0x20..0x24].copy_from_slice(&0x12345678u32.to_le_bytes());
    assert_eq!(
        Superblock::parse(&b).unwrap().blocks_per_group(),
        0x12345678
    );

    // s_inodes_per_group at 0x28.
    let mut b = synthetic();
    b[0x28..0x2C].copy_from_slice(&0x00C0FFEEu32.to_le_bytes());
    assert_eq!(
        Superblock::parse(&b).unwrap().inodes_per_group(),
        0x00C0FFEE
    );

    // s_magic at 0x38: the magic in place parses, and 0xEF53 written
    // into the neighbouring s_max_mnt_count at 0x36 does not make a
    // superblock.
    assert!(Superblock::parse(&synthetic()).is_ok());
    let mut b = synthetic();
    b[0x36..0x38].copy_from_slice(&0xEF53u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&0u16.to_le_bytes());
    assert!(matches!(Superblock::parse(&b), Err(Ext4Error::NotExt4)));

    // s_inode_size at 0x58.
    let mut b = synthetic();
    b[0x58..0x5A].copy_from_slice(&512u16.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().inode_size(), 512);

    // s_feature_compat at 0x5C.
    let mut b = synthetic();
    let compat = FeaturesCompat::HAS_JOURNAL
        .union(FeaturesCompat::EXT_ATTR)
        .union(FeaturesCompat::ORPHAN_FILE);
    b[0x5C..0x60].copy_from_slice(&compat.bits().to_le_bytes());
    let f = Superblock::parse(&b).unwrap().features();
    assert!(f.compat.contains(FeaturesCompat::HAS_JOURNAL));
    assert!(f.compat.contains(FeaturesCompat::EXT_ATTR));
    assert!(f.compat.contains(FeaturesCompat::ORPHAN_FILE));
    assert_eq!(f.compat.bits(), 0x100C);

    // s_feature_incompat at 0x60.
    let mut b = synthetic();
    let incompat = FeaturesIncompat::FILETYPE
        .union(FeaturesIncompat::EXTENTS)
        .union(FeaturesIncompat::FLEX_BG)
        .union(FeaturesIncompat::CSUM_SEED);
    b[0x60..0x64].copy_from_slice(&incompat.bits().to_le_bytes());
    let f = Superblock::parse(&b).unwrap().features();
    assert!(f.incompat.contains(FeaturesIncompat::FILETYPE));
    assert!(f.incompat.contains(FeaturesIncompat::EXTENTS));
    assert!(f.incompat.contains(FeaturesIncompat::FLEX_BG));
    assert!(f.incompat.contains(FeaturesIncompat::CSUM_SEED));
    assert_eq!(f.incompat.bits(), 0x2242);

    // s_feature_ro_compat at 0x64: METADATA_CSUM is 0x400 and VERITY
    // is 0x8000, both read-only compatible. Under metadata_csum the
    // checksum algorithm must be crc32c: s_checksum_type at 0x175
    // holds 1, the value mke2fs writes.
    let mut b = synthetic();
    let ro = FeaturesRoCompat::SPARSE_SUPER
        .union(FeaturesRoCompat::LARGE_FILE)
        .union(FeaturesRoCompat::HUGE_FILE)
        .union(FeaturesRoCompat::DIR_NLINK)
        .union(FeaturesRoCompat::EXTRA_ISIZE)
        .union(FeaturesRoCompat::METADATA_CSUM)
        .union(FeaturesRoCompat::VERITY);
    b[0x64..0x68].copy_from_slice(&ro.bits().to_le_bytes());
    b[0x175] = 1;
    // Under metadata_csum the parser verifies the superblock's own
    // checksum, so the synthetic block carries the one its bytes
    // name. The synthetic block is a bare 1024-byte superblock, so
    // the reseal writes at its start.
    let csum = harness::kit::crc32c(u32::MAX, &b[..0x3FC]);
    b[0x3FC..0x400].copy_from_slice(&csum.to_le_bytes());
    let f = Superblock::parse(&b).unwrap().features();
    assert!(f.ro_compat.contains(FeaturesRoCompat::METADATA_CSUM));
    assert!(f.ro_compat.contains(FeaturesRoCompat::VERITY));
    assert_eq!(f.ro_compat.bits(), 0x846B);

    // s_uuid at 0x68.
    let mut b = synthetic();
    let uuid: [u8; 16] = core::array::from_fn(|i| (i + 1) as u8);
    b[0x68..0x78].copy_from_slice(&uuid);
    assert_eq!(Superblock::parse(&b).unwrap().uuid().as_bytes(), &uuid);

    // s_hash_seed at 0xEC, four little-endian u32 words.
    let mut b = synthetic();
    b[0xEC..0xFC].copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    assert_eq!(
        Superblock::parse(&b).unwrap().hash_seed(),
        [0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C]
    );

    // s_log_groups_per_flex at 0x174, one byte.
    let mut b = synthetic();
    b[0x174] = 0x05;
    assert_eq!(Superblock::parse(&b).unwrap().log_groups_per_flex(), 0x05);

    // s_checksum_seed at 0x270: under the csum_seed feature the stored
    // value is the seed; without it the kernel derives the seed as
    // crc32c(~0, s_uuid) (kernel fs/ext4/super.c precomputes
    // s_csum_seed that way, and the kernel-docs superblock page says
    // of the field: "This value is crc32c(~0, $orig_fs_uuid)").
    let mut b = synthetic();
    b[0x60..0x64].copy_from_slice(&FeaturesIncompat::CSUM_SEED.bits().to_le_bytes());
    b[0x270..0x274].copy_from_slice(&0xFEEDFACEu32.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().checksum_seed(), 0xFEEDFACE);

    // Without the feature the field is ignored and the seed comes from
    // the UUID. The smoke fixture's UUID derives 0xD0EDEE62 — the value
    // mke2fs stored in its superblock — so the derivation is pinned
    // against e2fsprogs' own crc32c.
    let mut b = synthetic();
    let uuid: [u8; 16] = [
        0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f, 0x70,
        0x81,
    ];
    b[0x68..0x78].copy_from_slice(&uuid);
    b[0x270..0x274].copy_from_slice(&0xFEEDFACEu32.to_le_bytes());
    assert_eq!(Superblock::parse(&b).unwrap().checksum_seed(), 0xD0EDEE62);

    // The smoke fixture: the raw bytes at every documented offset agree
    // with what the parser read from them.
    let fixture = harness::load_fixture("smoke");
    let raw = &fixture[1024..2048];
    let sb = Superblock::parse(raw.try_into().unwrap()).unwrap();
    assert_eq!(u64::from(le_u32(raw, 0x00)), sb.inodes_count());
    assert_eq!(
        u64::from(le_u32(raw, 0x04)) | (u64::from(le_u32(raw, 0x150)) << 32),
        sb.blocks_count()
    );
    assert_eq!(u64::from(le_u16(raw, 0x58)), u64::from(sb.inode_size()));
    assert_eq!(le_u32(raw, 0x14), sb.first_data_block());
    assert_eq!(1024u64 << le_u32(raw, 0x18), sb.block_size());
    assert_eq!(le_u32(raw, 0x20), sb.blocks_per_group());
    assert_eq!(le_u32(raw, 0x28), sb.inodes_per_group());
    assert_eq!(le_u32(raw, 0x5C), sb.features().compat.bits());
    assert_eq!(le_u32(raw, 0x60), sb.features().incompat.bits());
    assert_eq!(le_u32(raw, 0x64), sb.features().ro_compat.bits());
    assert_eq!(u32::from(le_u16(raw, 0xFE)), u32::from(sb.desc_size()));
    assert_eq!(&raw[0x68..0x78], sb.uuid().as_bytes());
    for (i, word) in sb.hash_seed().iter().enumerate() {
        assert_eq!(*word, le_u32(raw, 0xEC + i * 4));
    }
    assert_eq!(raw[0x174], sb.log_groups_per_flex());
    assert_eq!(le_u32(raw, 0x270), sb.checksum_seed());
}

#[test]
fn rejects_unknown_incompat_features() {
    // ENCRYPT (0x10000), INLINE_DATA (0x8000) and META_BG (0x10) are
    // out of the reader's scope, and a bit the kernel documentation
    // does not name is refused with them
    // (<https://docs.kernel.org/filesystems/ext4/super.html>).
    for bits in [
        FeaturesIncompat::ENCRYPT.bits(),
        FeaturesIncompat::INLINE_DATA.bits(),
        FeaturesIncompat::META_BG.bits(),
        1 << 18,
    ] {
        let dev = fixture_with_bits(0x60, bits);
        assert!(
            matches!(FileSystem::open(&dev), Err(Ext4Error::BadFeatureSet)),
            "incompat bits {bits:#x} must fail open"
        );
    }
}

#[test]
fn rejects_bigalloc() {
    // bigalloc is ro_compat 0x200 and out of the reader's scope: file
    // extents would count clusters, not blocks.
    let dev = fixture_with_bits(0x64, FeaturesRoCompat::BIGALLOC.bits());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadFeatureSet)
    ));
}

#[test]
fn rejects_bits_outside_the_supported_sets() {
    // Documented bits outside the corpus and the writer: compat
    // SPARSE_SUPER2 (0x200) and ro_compat PROJECT (0x2000).
    let dev = fixture_with_bits(0x5C, FeaturesCompat::SPARSE_SUPER2.bits());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadFeatureSet)
    ));
    let dev = fixture_with_bits(0x64, FeaturesRoCompat::PROJECT.bits());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadFeatureSet)
    ));
}

#[test]
fn rejects_zero_blocks_per_group() {
    let dev = fixture_with(0x20, &0u32.to_le_bytes());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadGeometry)
    ));
}

#[test]
fn rejects_group_count_overflow() {
    // 2^64 blocks in groups of 32768: the group count cannot hold in
    // the u32 a group number carries.
    let mut data = harness::load_fixture("smoke");
    data[1024 + 0x04..1024 + 0x08].copy_from_slice(&u32::MAX.to_le_bytes());
    data[1024 + 0x150..1024 + 0x154].copy_from_slice(&u32::MAX.to_le_bytes());
    let dev = InMemory::with_data(data);
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadGeometry)
    ));
}

#[test]
fn group_count_covers_only_the_data_blocks() {
    // The groups divide the data blocks, from s_first_data_block
    // onward (<https://docs.kernel.org/filesystems/ext4/super.html>:
    // the field is "First data block"). A 1024-byte-block filesystem
    // keeps block 0 in use for the boot sector
    // (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>:
    // "block 0 is marked in use and the superblock goes in block 1"),
    // so 8193 blocks hold 8192 data blocks: one group, where dividing
    // all 8193 blocks would round up to a phantom second group.
    let mut b = synthetic();
    b[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // s_log_block_size: 1024-byte blocks
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // s_first_data_block
    b[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes()); // s_blocks_per_group
    b[0x04..0x08].copy_from_slice(&8193u32.to_le_bytes()); // s_blocks_count_lo
    assert_eq!(Superblock::parse(&b).unwrap().group_count(), 1);

    // Without the boot block the same block count makes two groups:
    // the first data block is what the count turns on.
    let mut b = synthetic();
    b[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes()); // s_blocks_per_group
    b[0x04..0x08].copy_from_slice(&8193u32.to_le_bytes()); // s_blocks_count_lo
    assert_eq!(Superblock::parse(&b).unwrap().group_count(), 2);
}

#[test]
fn rejects_first_data_block_at_or_past_the_end() {
    // s_first_data_block at 0x14 against s_blocks_count_lo at 0x4: a
    // first data block at or past the end of the filesystem leaves no
    // data block to group.
    for first in [0x8000u32, 0x8001] {
        let mut b = synthetic();
        b[0x14..0x18].copy_from_slice(&first.to_le_bytes());
        assert!(
            matches!(Superblock::parse(&b), Err(Ext4Error::BadGeometry)),
            "s_first_data_block {first} must fail parse"
        );
    }
}

#[test]
fn rejects_zero_first_data_block_on_1k_blocks() {
    // s_first_data_block "must be at least 1 for 1k-block filesystems"
    // (<https://docs.kernel.org/filesystems/ext4/super.html>): block 0
    // is in use for the boot sector
    // (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>).
    let mut b = synthetic();
    b[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // s_log_block_size: 1024-byte blocks
    assert!(matches!(Superblock::parse(&b), Err(Ext4Error::BadGeometry)));
}

#[test]
fn rejects_zero_counts() {
    // A filesystem has inodes and blocks, and it spreads its inodes
    // over groups: s_inodes_count at 0x0, s_blocks_count_lo at 0x4 and
    // s_inodes_per_group at 0x28.
    for off in [0x00, 0x04, 0x28] {
        let dev = fixture_with(off, &0u32.to_le_bytes());
        assert!(
            matches!(FileSystem::open(&dev), Err(Ext4Error::BadGeometry)),
            "a zero field at {off:#x} must fail open"
        );
    }
}

#[test]
fn rejects_impossible_block_size() {
    // 1024 << 54 does not hold in a u64.
    let dev = fixture_with(0x18, &54u32.to_le_bytes());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadGeometry)
    ));
}

#[test]
fn rejects_impossible_inode_size() {
    // The base inode structure is 128 bytes, and an inode record is at
    // most the block size
    // (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
    let dev = fixture_with(0x58, &127u16.to_le_bytes());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadGeometry)
    ));
    let dev = fixture_with(0x58, &4097u16.to_le_bytes());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadGeometry)
    ));
}

#[test]
fn rejects_short_desc_size_with_64bit() {
    // The 64bit feature requires descriptors of at least 64 bytes.
    let dev = fixture_with(0xFE, &32u16.to_le_bytes());
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::BadGeometry)
    ));
}

#[test]
fn rejects_non_crc32c_checksum_type() {
    // s_checksum_type at 0x175: "The only valid value is 1 (crc32c)"
    // (<https://docs.kernel.org/filesystems/ext4/super.html>). The
    // smoke fixture stores 1, and anything else under metadata_csum
    // names a checksum algorithm the reader cannot interpret.
    let dev = fixture_with(0x175, &[1u8]);
    assert!(FileSystem::open(&dev).is_ok());
    for value in [0u8, 2, 255] {
        let dev = fixture_with(0x175, &[value]);
        assert!(
            matches!(FileSystem::open(&dev), Err(Ext4Error::BadFeatureSet)),
            "s_checksum_type {value} must fail open"
        );
    }

    // Without metadata_csum the field names nothing and the kernel
    // ignores it.
    let mut data = harness::load_fixture("smoke");
    let at = 1024 + 0x64;
    let ro = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    data[at..at + 4].copy_from_slice(&(ro & !FeaturesRoCompat::METADATA_CSUM.bits()).to_le_bytes());
    let dev = InMemory::with_data(data);
    assert!(FileSystem::open(&dev).is_ok());
}

#[test]
fn verifies_the_metadata_csum_superblock_checksum() {
    // Under metadata_csum the superblock carries its own crc32c over
    // the 1020 bytes before s_checksum, seeded from !0 and not from
    // the UUID-derived seed: the writer writes exactly that, and a
    // byte flipped anywhere under the coverage breaks it. The check
    // runs last, so the flip must land where no earlier gate fires:
    // s_volume_name, which nothing validates.
    let mut data = harness::load_fixture("smoke");
    let unmodified = data.clone();
    data[1024 + 0x78] ^= 0xFF; // s_volume_name
    let dev = InMemory::with_data(data);
    assert!(matches!(
        FileSystem::open(&dev),
        Err(Ext4Error::ChecksumMismatch)
    ));

    // The unmodified image still opens.
    let dev = InMemory::with_data(unmodified.clone());
    assert!(FileSystem::open(&dev).is_ok());

    // Recomputing the checksum over the flipped bytes makes the
    // image parse again: the mismatch, not the flip, is what fails.
    let mut repaired = unmodified;
    repaired[1024 + 0x78] ^= 0xFF;
    harness::kit::reseal_superblock(&mut repaired);
    let dev = InMemory::with_data(repaired);
    assert!(FileSystem::open(&dev).is_ok());

    // Without metadata_csum the field names nothing and no
    // verification runs: the flipped byte parses.
    let mut plain = harness::load_fixture("no-metacsum");
    plain[1024 + 0x78] ^= 0xFF;
    let dev = InMemory::with_data(plain);
    assert!(FileSystem::open(&dev).is_ok());
}

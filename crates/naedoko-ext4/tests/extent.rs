//! The depth-0 extent tree: header and entry layouts, file content reads, and rejection of malformed trees.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{SMOKE_INODE_SIZE, le_u16, le_u32, put, rechecksum, smoke_record, table_start};
use naedoko_testutil::InMemory;
use naedoko_ext4::{Block, Ext4Error, ExtentMap, FileSystem, Inode};

/// The committed source tree's hello.txt: the content the fixture must
/// read back.
fn hello_source() -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios/smoke/tree/hello.txt"),
    )
    .unwrap()
}

/// The first extent's physical block, widened from `ee_start_lo` and
/// `ee_start_hi` as the kernel's ext4_ext_pblock does
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
fn physical_of(raw: &[u8]) -> u64 {
    u64::from(le_u32(raw, 0x3C)) | (u64::from(le_u16(raw, 0x3A)) << 32)
}

/// Mutates hello.txt's record in a copy of `data`, stores a fresh
/// checksum, and reads the file back. The mutation receives the
/// 512-byte record, so its offsets are record offsets: i_block at
/// 0x28, the extent header at 0x28, the first extent at 0x34.
fn read_hello(
    data: &[u8],
    table: usize,
    mutate: impl FnOnce(&mut [u8]),
) -> Result<Vec<u8>, Ext4Error> {
    let mut data = data.to_vec();
    let base = table + 13 * SMOKE_INODE_SIZE;
    mutate(&mut data[base..base + SMOKE_INODE_SIZE]);
    rechecksum(&mut data, table, 14);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    fs.read_file(Inode(14))
}

#[test]
fn reads_smoke_file_content() {
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    // hello.txt is inode 14, the number debugfs -R "stat /hello.txt"
    // prints (Mode: 0644, Size: 114). mke2fs -d packs the committed
    // source tree, so the file's content is tree/hello.txt.
    let content = fs.read_file(Inode(14)).unwrap();
    assert_eq!(content, hello_source());
    assert_eq!(content.len(), 114);
}

#[test]
fn header_magic_is_f30a() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    let raw = smoke_record(&data, table, 14);

    // eh_magic sits at i_block[0], 0xF30A little-endian
    // (<https://docs.kernel.org/filesystems/ext4/ifork.html>), and the
    // header's fields follow it: one valid entry, room for the four
    // extents the inode tree holds, a leaf at depth zero.
    assert_eq!(&raw[0x28..0x2A], &[0x0A, 0xF3]);
    assert_eq!(le_u16(raw, 0x28), 0xF30A);
    assert_eq!(le_u16(raw, 0x2A), 1);
    assert_eq!(le_u16(raw, 0x2C), 4);
    assert_eq!(le_u16(raw, 0x2E), 0);
    // The entry: ee_block, ee_len, ee_start_hi, ee_start_lo.
    assert_eq!(le_u32(raw, 0x34), 0);
    assert_eq!(le_u16(raw, 0x38), 1);
    assert_eq!(le_u16(raw, 0x3A), 0);
    let phys = physical_of(raw);

    // The reader resolves the same tree.
    let inode = fs.read_inode(Inode(14)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(14), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), Some((Block(phys), false)));
    assert_eq!(map.block_at(1).unwrap(), None);
}

#[test]
fn unwritten_extents_read_as_zero() {
    let mut data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    let phys = physical_of(smoke_record(&data, table, 14));

    // Set the unwritten bit on hello.txt's extent: ee_len 1 becomes
    // 0x8001, an unwritten extent of one block.
    let base = table + 13 * SMOKE_INODE_SIZE;
    assert_eq!(le_u16(&data[base..], 0x38), 1);
    put(&mut data, base + 0x38, &0x8001u16.to_le_bytes());
    rechecksum(&mut data, table, 14);

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(14)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(14), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), Some((Block(phys), true)));
    let content = fs.read_file(Inode(14)).unwrap();
    assert_eq!(content.len(), 114);
    assert!(content.iter().all(|&b| b == 0));
}

#[test]
fn rejects_ee_len_zero() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);

    // An extent of zero length covers nothing: "We allow neither:
    // zero length, overflow/wrap-around" (kernel fs/ext4/extents.c,
    // ext4_valid_extent).
    let result = read_hello(&data, table, |record| {
        put(record, 0x38, &0u16.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadExtent)));
}

#[test]
fn ee_len_8000_is_an_initialized_extent() {
    // ee_len 0x8000 is not an unwritten extent of zero length: it is
    // the special case of an initialized extent of 32768 blocks, the
    // largest an initialized extent covers
    // (<https://docs.kernel.org/filesystems/ext4/ifork.html>; kernel
    // fs/ext4/ext4_extents.h: "Extent with ee_len of 0x8000 is treated
    // as an initialized extent"). The file still reads its bytes.
    let mut data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    let phys = physical_of(smoke_record(&data, table, 14));

    let base = table + 13 * SMOKE_INODE_SIZE;
    put(&mut data, base + 0x38, &0x8000u16.to_le_bytes());
    rechecksum(&mut data, table, 14);

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(14)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(14), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), Some((Block(phys), false)));
    assert_eq!(fs.read_file(Inode(14)).unwrap(), hello_source());
}

#[test]
fn rejects_logical_blocks_out_of_order() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    let bs = usize::try_from(fs.superblock().block_size()).unwrap();
    let raw = smoke_record(&data, table, 14);
    let phys = physical_of(raw);
    let start = phys as usize * bs;
    let base = table + 13 * SMOKE_INODE_SIZE;

    // A second extent in order: logical block 1 maps to the same
    // physical block, and the size grows to two blocks. The content is
    // the data block twice, read through two extents.
    let mut grown = data.clone();
    put(&mut grown, base + 0x04, &((bs * 2) as u32).to_le_bytes()); // i_size_lo
    put(&mut grown, base + 0x2A, &2u16.to_le_bytes()); // eh_entries
    put(&mut grown, base + 0x40, &1u32.to_le_bytes()); // ee_block of extent 2
    put(&mut grown, base + 0x44, &1u16.to_le_bytes()); // ee_len of extent 2
    put(&mut grown, base + 0x46, &0u16.to_le_bytes()); // ee_start_hi of extent 2
    put(
        &mut grown,
        base + 0x48,
        &u32::try_from(phys).unwrap().to_le_bytes(),
    ); // ee_start_lo
    rechecksum(&mut grown, table, 14);

    let dev = InMemory::with_data(grown.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(14)).unwrap();
    let map = ExtentMap::from_inode(&fs, Inode(14), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), Some((Block(phys), false)));
    assert_eq!(map.block_at(1).unwrap(), Some((Block(phys), false)));
    assert_eq!(map.block_at(2).unwrap(), None);
    let mut expected = data[start..start + bs].to_vec();
    expected.extend_from_slice(&data[start..start + bs]);
    assert_eq!(fs.read_file(Inode(14)).unwrap(), expected);

    // A second extent that starts before the first one ends is out of
    // order (kernel fs/ext4/extents.c, ext4_valid_extent_entries:
    // "Check for overlapping extents").
    let mut broken = grown.clone();
    put(&mut broken, base + 0x40, &0u32.to_le_bytes());
    rechecksum(&mut broken, table, 14);
    let dev = InMemory::with_data(broken);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(
        matches!(fs.read_file(Inode(14)), Err(Ext4Error::BadExtent)),
        "a second extent at logical block 0 must fail BadExtent"
    );

    // A second extent that starts inside a two-block first extent
    // overlaps it.
    let mut broken = grown.clone();
    put(&mut broken, base + 0x38, &2u16.to_le_bytes());
    rechecksum(&mut broken, table, 14);
    let dev = InMemory::with_data(broken);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(
        matches!(fs.read_file(Inode(14)), Err(Ext4Error::BadExtent)),
        "a second extent inside the first must fail BadExtent"
    );
}

#[test]
fn blocks_past_the_last_extent_read_as_zero() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    let bs = usize::try_from(fs.superblock().block_size()).unwrap();
    let start = physical_of(smoke_record(&data, table, 14)) as usize * bs;

    // Grow the file past its one extent: the second block lies past
    // the last extent and reads as zeros, a hole in a sparse file.
    let content = read_hello(&data, table, |record| {
        put(record, 0x04, &((bs * 2) as u32).to_le_bytes());
    })
    .unwrap();
    assert_eq!(content.len(), bs * 2);
    assert_eq!(&content[..bs], &data[start..start + bs]);
    assert!(content[bs..].iter().all(|&b| b == 0));
}

#[test]
fn reads_empty_file() {
    // The smoke fixture holds no empty file — its tree is one file and
    // one empty directory — so the test writes the inode mke2fs would
    // give one: mode 0644, one link, the extents flag, size zero, and
    // a valid empty extent header in i_block. Inode 3 is unallocated
    // and its record is zero bytes, a clean scratch space.
    let mut data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    // A clean scratch space: inode 3 is unallocated, so only its
    // stored checksum is not zero.
    let record = smoke_record(&data, table, 3);
    assert_eq!(le_u16(record, 0x00), 0); // i_mode
    assert_eq!(le_u32(record, 0x20), 0); // i_flags
    assert!(record[0x28..0x64].iter().all(|&b| b == 0)); // i_block
    assert_eq!(le_u16(record, 0x80), 0); // i_extra_isize

    let base = table + 2 * SMOKE_INODE_SIZE;
    put(&mut data, base, &0o100644u16.to_le_bytes()); // i_mode at 0x00
    put(&mut data, base + 0x1A, &1u16.to_le_bytes()); // i_links_count
    put(&mut data, base + 0x20, &0x80000u32.to_le_bytes()); // i_flags: extents
    // i_size stays zero; i_block holds the empty extent header.
    put(&mut data, base + 0x28, &0xF30Au16.to_le_bytes()); // eh_magic
    put(&mut data, base + 0x2A, &0u16.to_le_bytes()); // eh_entries
    put(&mut data, base + 0x2C, &4u16.to_le_bytes()); // eh_max
    rechecksum(&mut data, table, 3);

    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(3)).unwrap();
    assert_eq!(inode.size, 0);
    let map = ExtentMap::from_inode(&fs, Inode(3), &inode).unwrap();
    assert_eq!(map.block_at(0).unwrap(), None);
    let content = fs.read_file(Inode(3)).unwrap();
    assert!(content.is_empty());
}

#[test]
fn rejects_inodes_without_the_extents_flag() {
    // "The inode must have the extents flag (0x80000) flag set for this
    // feature to be in use"
    // (<https://docs.kernel.org/filesystems/ext4/ifork.html>). The old
    // direct/indirect block map is out of the reader's scope, so an
    // inode without the flag fails BadInode. Inode 3 is unallocated:
    // its flags are zero and its i_block is no extent header.
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(Inode(3)).unwrap();
    assert_eq!(inode.flags & 0x80000, 0);
    assert!(matches!(
        ExtentMap::from_inode(&fs, Inode(3), &inode),
        Err(Ext4Error::BadInode)
    ));
    assert!(matches!(fs.read_file(Inode(3)), Err(Ext4Error::BadInode)));
}

#[test]
fn rejects_wrong_header_magic() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);

    for magic in [0xF30Bu16, 0xEF53, 0] {
        let result = read_hello(&data, table, |record| {
            put(record, 0x28, &magic.to_le_bytes());
        });
        assert!(
            matches!(result, Err(Ext4Error::BadExtent)),
            "eh_magic {magic:#x} must fail BadExtent"
        );
    }
}

#[test]
fn rejects_header_counts_beyond_the_root_capacity() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);

    // The kernel refuses a root whose eh_max is zero or names more
    // entries than the four the inode tree holds, and an eh_entries
    // count that passes eh_max (kernel fs/ext4/extents.c,
    // __ext4_ext_check: "invalid eh_max", "too large eh_max",
    // "invalid eh_entries").
    for (what, entries, max) in [
        ("eh_max of zero", 1u16, 0u16),
        ("eh_max beyond the root capacity", 1, 5),
        ("eh_entries beyond eh_max", 5, 4),
    ] {
        let result = read_hello(&data, table, |record| {
            put(record, 0x2A, &entries.to_le_bytes());
            put(record, 0x2C, &max.to_le_bytes());
        });
        assert!(
            matches!(result, Err(Ext4Error::BadExtent)),
            "{what} must fail BadExtent"
        );
    }
}

#[test]
fn device_cut_inside_the_extent_data_block_returns_truncated() {
    let data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = table_start(&fs);
    let bs = fs.superblock().block_size();
    let raw = smoke_record(&data, table, 14);
    let start = physical_of(raw) * bs;

    // Every cut inside the extent's data block ends the image inside a
    // structure the metadata claims.
    for cut in [start, start + 1, start + 2047, start + bs - 1] {
        let dev = InMemory::with_data(data[..cut as usize].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.read_file(Inode(14)), Err(Ext4Error::Truncated)),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }

    // A cut past the block's last byte keeps the file fully readable.
    let dev = InMemory::with_data(data[..(start + bs) as usize].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.read_file(Inode(14)).unwrap(), hello_source());
}

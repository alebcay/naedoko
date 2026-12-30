//! The geometry matrix: five variants of the smoke and dirs trees,
//! each pinning one geometry delta the other scenarios do not hold.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::expected::expected_tree;
use naedoko_ext4::{
    Ext4Error, FeaturesIncompat, FeaturesRoCompat, FileSystem, Group, Inode, TreeEntry,
};
use naedoko_testutil::InMemory;

/// The five geometry variants.
const VARIANTS: [&str; 5] = ["bs-1k", "bs-2k", "inode-256", "no-64bit", "no-metacsum"];

/// Opens the scenario's fixture and extracts its tree.
fn extracted(name: &str) -> Vec<TreeEntry> {
    let dev: InMemory = InMemory::with_data(harness::load_fixture(name));
    let fs = FileSystem::open(&dev).unwrap();
    fs.extract_tree().unwrap()
}

/// Asserts the scenario's extraction equals its derived tree.
fn assert_round_trips(name: &str) {
    assert_eq!(
        extracted(name),
        expected_tree(name),
        "the {name} scenario must round-trip"
    );
}

#[test]
fn round_trips_bs_1k() {
    assert_round_trips("bs-1k");
}

#[test]
fn round_trips_bs_2k() {
    assert_round_trips("bs-2k");
}

#[test]
fn round_trips_inode_256() {
    assert_round_trips("inode-256");
}

#[test]
fn round_trips_no_64bit() {
    assert_round_trips("no-64bit");
}

#[test]
fn round_trips_no_metacsum() {
    // Without metadata_csum the checksums are simply absent, and the
    // extraction must succeed with no verification to skip into: the
    // legacy gdt_csum-era crc16 path is not implemented, and the
    // manifest's caret keeps the feature off the image.
    assert_round_trips("no-metacsum");
}

#[test]
fn bs_1k_keeps_the_first_data_block_and_two_groups() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("bs-1k"));
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    // 1024-byte blocks keep block 0 in use for the boot sector: the
    // first data block "must be at least 1 for 1k-block filesystems"
    // (<https://docs.kernel.org/filesystems/ext4/super.html>), so the
    // superblock's own block is the first data block and the
    // group-descriptor table starts in block 2.
    assert_eq!(sb.block_size(), 1024);
    assert_eq!(sb.first_data_block(), 1);
    assert_eq!(sb.blocks_count(), 16384);
    assert_eq!(sb.blocks_per_group(), 8192);
    // The data blocks, from the first data block to the end, in
    // groups of 8192: two groups.
    assert_eq!(sb.group_count(), 2);
    // The descriptor of the second group reads and verifies: the
    // table covers every group, one 64-byte descriptor per group.
    assert_eq!(sb.desc_size(), 64);
    assert_eq!(fs.group_descriptor(Group(1)).unwrap().used_dirs(), 0);
}

#[test]
fn bs_2k_spans_two_groups_without_a_boot_block() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("bs-2k"));
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    // 2048-byte blocks hold the superblock's first byte in block 0,
    // so the first data block is 0 and the descriptor table starts in
    // block 1.
    assert_eq!(sb.block_size(), 2048);
    assert_eq!(sb.first_data_block(), 0);
    assert_eq!(sb.blocks_count(), 18432);
    assert_eq!(sb.blocks_per_group(), 16384);
    assert_eq!(sb.group_count(), 2);
    assert_eq!(fs.group_descriptor(Group(1)).unwrap().used_dirs(), 0);
}

#[test]
fn inode_256_keeps_the_extended_fields_at_the_smaller_size() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("inode-256"));
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    assert_eq!(u64::from(sb.inode_size()), 256);
    // The 256-byte record still holds the extended fields past the
    // 128-byte base structure, and mke2fs writes i_extra_isize 32:
    // i_checksum_hi and the extra time words are present, exactly as
    // on the 512-byte records, and the inode-body xattr area shrinks
    // to 256 - (128 + 32) = 96 bytes. The staging label the root
    // carries proves the smaller area parses: 50 bytes of value in a
    // 96-byte area.
    let root = fs.read_inode(Inode(2)).unwrap();
    assert_eq!(u64::from(root.extra_isize), 32);
    let xattrs = fs.xattrs(Inode(2)).unwrap();
    assert!(xattrs.iter().any(|(name, value)| {
        name.as_slice() == b"security.selinux"
            && value.as_slice() == harness::expected::SELINUX_LABEL
    }));
}

#[test]
fn the_override_record_reaches_the_extracted_entry() {
    // inode-256 carries the corpus's one [[override]] record: exact
    // mode and owner no checkout can hold, written by the generator's
    // debugfs `sif` fixup. The extracted entry must carry them, which
    // pins the [[override]] semantics against a real image.
    let tree = extracted("inode-256");
    let hello = tree
        .iter()
        .find(|entry| entry.path == "/hello.txt")
        .unwrap();
    assert_eq!(hello.mode, 0o100600);
    assert_eq!(hello.uid, 1000);
    assert_eq!(hello.gid, 1000);
    assert_eq!(hello.nlink, 1);
}

#[test]
fn no_64bit_keeps_the_base_descriptor_size() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("no-64bit"));
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    assert!(!sb.features().incompat.contains(FeaturesIncompat::_64BIT));
    // Without the feature the descriptor is "only 32 bytes long and
    // therefore ends at bg_checksum"
    // (<https://docs.kernel.org/filesystems/ext4/group_descr.html>).
    assert_eq!(sb.desc_size(), 32);
    // The block count reads from s_blocks_count_lo alone: the
    // manifest's 4096 blocks fit the 32-bit field.
    assert_eq!(sb.blocks_count(), 4096);
    assert_eq!(sb.group_count(), 1);
    // The descriptor still verifies under metadata_csum: the crc32c
    // over the 32 bytes covers the whole record, because the high
    // halves the 64-bit form adds are absent.
    assert!(fs.group_descriptor(Group(0)).is_ok());
}

#[test]
fn no_metacsum_carries_no_checksum_features() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("no-metacsum"));
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    assert!(
        !sb.features()
            .ro_compat
            .contains(FeaturesRoCompat::METADATA_CSUM)
    );
    // The legacy gdt_csum bit is off too: the reader does not
    // implement the crc16 era, and the manifest names no such feature.
    assert!(!sb.features().ro_compat.contains(FeaturesRoCompat::GDT_CSUM));
}

#[test]
fn skips_inode_checksums_without_metadata_csum() {
    // The root's i_generation feeds nothing else the walk reads: its
    // bytes reach only the crc32c the metadata_csum feature gates.
    // Corrupting them in the no-metacsum fixture must leave the
    // extraction untouched, and the same corruption in the inode-256
    // fixture — metadata_csum on — must fail the record's checksum.
    for name in ["no-metacsum", "inode-256"] {
        let mut data = harness::load_fixture(name);
        let dev = InMemory::with_data(data.clone());
        let fs = FileSystem::open(&dev).unwrap();
        let table = harness::kit::table_start(&fs);
        let inode_size = usize::from(fs.superblock().inode_size());
        // Inode numbers are 1-based, so the root's record starts one
        // inode_size past the table, and i_generation sits at record
        // offset 0x64 (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
        data[table + inode_size + 0x64] ^= 0xFF;
        let dev = InMemory::with_data(data);
        let result = FileSystem::open(&dev).and_then(|fs| fs.extract_tree());
        if name == "no-metacsum" {
            assert_eq!(result.unwrap(), extracted(name));
        } else {
            assert!(
                matches!(result, Err(Ext4Error::ChecksumMismatch)),
                "the corrupted {name} record must fail its checksum"
            );
        }
    }
}

#[test]
fn a_cut_no_claimed_structure_needs_leaves_the_tree_readable() {
    // bs-1k holds two block groups, and flex_bg packs group 1's
    // bitmaps and inode table into group 0's blocks, so everything the
    // walk reads lies below the root's data blocks. Group 1's own
    // blocks hold the backup superblock, the backup descriptor table
    // and the journal — nothing the walk claims, because no dirent
    // reaches an inode past group 0's table and the journal inode is
    // never followed. A cut at group 1's first block must therefore
    // extract the whole tree, and the byte before the walk's last
    // claimed byte must fail with Truncated: the claimed-set rule the
    // sweep asserts at every derived boundary, pinned here at both of
    // its arms.
    let data = harness::load_fixture("bs-1k");
    let (tree, claimed) = harness::truncation::extract_claiming(&data);
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    let bs = usize::try_from(sb.block_size()).unwrap();
    let group1 = (sb.first_data_block() as usize + sb.blocks_per_group() as usize) * bs;
    assert!(
        !harness::truncation::claimed_past(&claimed, group1),
        "nothing the walk reads may lie in group 1"
    );
    let dev = InMemory::with_data(data[..group1].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.extract_tree().unwrap(), tree);

    let last = claimed.iter().map(|&(_, end)| end).max().unwrap() as usize;
    let dev = InMemory::with_data(data[..last - 1].to_vec());
    let result = FileSystem::open(&dev).and_then(|fs| fs.extract_tree());
    assert!(matches!(result, Err(Ext4Error::Truncated)));
}

#[test]
fn truncation_sweep_over_the_variants() {
    // Every variant runs under NAEDOKO_FULL_REGRESSION=1, the shared
    // helper asserting the claimed-set rule at every derived boundary.
    let full = std::env::var_os("NAEDOKO_FULL_REGRESSION").is_some_and(|v| v == "1");
    if !full {
        return;
    }
    for name in VARIANTS {
        harness::truncation::sweep(name);
    }
}

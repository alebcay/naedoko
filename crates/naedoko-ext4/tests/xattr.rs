//! Extended attributes: the inode-body area, the external xattr block,
//! and rejection of malformed entries.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{crc32c, le_u16, le_u32, put, rechecksum_with, xattr_block_checksum};
use naedoko_testutil::InMemory;
use naedoko_ext4::{Ext4Error, FileSystem, Inode, XattrList};
use std::path::PathBuf;

/// The xattrs fixture's block size: the manifest's `[fs]` block_size.
const BS: usize = 4096;

/// The xattrs fixture's inode record size: the manifest's `[fs]`
/// inode_size.
const INODE_SIZE: usize = 512;

/// The offset of the ibody area within an inode record: the 128-byte
/// base structure plus `i_extra_isize` 32, the value every allocated
/// inode on the fixture carries. "The first place where extended
/// attributes can be found is between the end of each inode entry and
/// the beginning of the next inode entry"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
const IBODY: usize = 128 + 32;

/// The size of the ibody area: the 512-byte record less the area's
/// start. "if inode.i_extra_isize = 28 and sb.inode_size = 256, then
/// there are 256 - (128 + 28) = 100 bytes available for in-inode
/// extended attribute storage"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>).
const IBODY_SIZE: usize = INODE_SIZE - IBODY;

/// The fixed size of an `ext4_xattr_entry` before its name
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>: the
/// four fields end where `e_name` begins at 0x10).
const ENTRY_SIZE: usize = 16;

/// ibody.txt's inode number, the number debugfs -R "stat /ibody.txt"
/// prints.
const IBODY_TXT: Inode = Inode(14);

/// external.bin's inode number, the number debugfs -R "stat
/// /external.bin" prints.
const EXTERNAL: Inode = Inode(13);

/// lost+found's inode number, s_first_ino
/// (<https://docs.kernel.org/filesystems/ext4/special_inodes.html>).
/// debugfs ea_list prints nothing for it: mke2fs builds it without the
/// staging container's security label.
const LOST_FOUND: Inode = Inode(11);

/// The external xattr block external.bin's `i_file_acl` names, the
/// number debugfs -R "stat /external.bin" prints as "File ACL: 1581".
const XATTR_BLOCK: usize = 1581;

/// The byte offset of the external xattr block.
const XATTR_BLOCK_AT: usize = XATTR_BLOCK * BS;

/// The `e_hash` the external block's blob entry carries. e2fsprogs
/// writes hashes for block entries only; the ibody entries on the same
/// inode carry zero, the shape the format asks for ("The kernel
/// doesn't update the hash for in-inode attributes, so for that case
/// this value must be zero",
/// <https://docs.kernel.org/filesystems/ext4/attributes.html>). The
/// reader returns hashes to no one: the kernel uses them to speed
/// lookups up and never validates them.
const BLOB_HASH: u32 = 0x9521_41D5;

/// Returns the xattrs scenario's committed source tree.
fn tree() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/scenarios/xattrs/tree")
}

/// Returns the xattrs fixture's checksum seed: crc32c(~0, s_uuid), the
/// value mke2fs stored at superblock offset 0x270. Pinned: 0xB0923AEC.
fn seed() -> u32 {
    let seed = crc32c(u32::MAX, &harness::load_manifest("xattrs").fs.uuid);
    assert_eq!(seed, 0xB092_3AEC);
    seed
}

/// Reads the committed xattrs fixture.
fn data() -> Vec<u8> {
    harness::load_fixture("xattrs")
}

/// Returns the byte offset of `ino`'s inode record in the fixture.
fn record_at(data: &[u8], ino: Inode) -> usize {
    let dev = InMemory::with_data(data.to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    harness::kit::table_start(&fs) + (ino.0 as usize - 1) * INODE_SIZE
}

/// Lists `ino`'s extended attributes on a copy of `data`.
fn xattrs(data: Vec<u8>, ino: Inode) -> Result<XattrList, Ext4Error> {
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    fs.xattrs(ino)
}

/// Returns the manifest record named `name` on `path`.
fn manifest_xattr(path: &str, name: &str) -> Vec<u8> {
    harness::load_manifest("xattrs")
        .xattrs
        .iter()
        .find(|x| x.path == path && x.name == name)
        .map(|x| x.value.clone())
        .unwrap_or_else(|| panic!("the manifest names no {name} on {path}"))
}

/// Stores a fresh checksum over `broken`'s mutated xattr block, so the
/// mutation reaches the rule it breaks instead of the checksum.
fn rechecksum_block(broken: &mut [u8]) {
    let calc = xattr_block_checksum(
        seed(),
        XATTR_BLOCK as u64,
        &broken[XATTR_BLOCK_AT..XATTR_BLOCK_AT + BS],
    );
    put(broken, XATTR_BLOCK_AT + 0x10, &calc.to_le_bytes());
}

/// The 50-byte staging label every staged file carries:
/// "system_u:object_r:container_file_t:s0:c1022,c1023" plus the
/// trailing NUL, the value debugfs -R "ea_get / security.selinux"
/// prints on the fixture.
fn selinux() -> Vec<u8> {
    manifest_xattr("/", "security.selinux")
}

/// The 14-byte user.note value, with a NUL and a newline inside to
/// prove the value travels byte-exact.
fn note() -> Vec<u8> {
    manifest_xattr("/ibody.txt", "user.note")
}

/// The 4000-byte user.blob value, recomputed from first principles:
/// byte i is (i * 0x9E3779B1 mod 2^32) >> 24, a multiplicative hash of
/// the byte's index, so every byte pins its own position.
fn blob() -> Vec<u8> {
    (0..4000u32)
        .map(|i| (i.wrapping_mul(0x9E37_79B1) >> 24) as u8)
        .collect()
}

#[test]
fn loads_the_xattrs_manifest() {
    let m = harness::load_manifest("xattrs");
    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.block_size, 4096);
    assert_eq!(m.fs.inode_size, 512);
    assert!(!m.fs.reindex);
    assert_eq!(m.fs.features.len(), 12);
    assert_eq!(
        m.fs.uuid,
        [
            0x5a, 0x3e, 0x7c, 0x1d, 0x9b, 0x2f, 0x4e, 0x86, 0xa5, 0xd0, 0x7c, 0x8f, 0x1b, 0x3e,
            0x6a, 0x2d
        ]
    );
    assert_eq!(
        m.fs.hash_seed,
        [
            0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
            0x99, 0x88
        ]
    );
    assert_eq!(m.overrides.len(), 0);
    assert_eq!(m.hardlinks.len(), 0);
    assert_eq!(m.sparse.len(), 0);
    assert_eq!(m.symlinks.len(), 0);

    // The five records in file order: the staging label pinned on the
    // three staged paths, then the two attributes the scenario exists
    // for.
    assert_eq!(m.xattrs.len(), 5);
    assert_eq!(m.xattrs[0].path, "/");
    assert_eq!(m.xattrs[0].name, "security.selinux");
    assert_eq!(m.xattrs[1].path, "/ibody.txt");
    assert_eq!(m.xattrs[1].name, "security.selinux");
    assert_eq!(m.xattrs[2].path, "/ibody.txt");
    assert_eq!(m.xattrs[2].name, "user.note");
    assert_eq!(m.xattrs[3].path, "/external.bin");
    assert_eq!(m.xattrs[3].name, "security.selinux");
    assert_eq!(m.xattrs[4].path, "/external.bin");
    assert_eq!(m.xattrs[4].name, "user.blob");

    // The label: 50 bytes, the 49-character context plus the trailing
    // NUL debugfs ea_get prints.
    assert_eq!(selinux().len(), 50);
    assert_eq!(
        selinux(),
        b"system_u:object_r:container_file_t:s0:c1022,c1023\0".to_vec()
    );
    // The note holds a NUL and a newline, the bytes an argv value
    // cannot carry.
    assert_eq!(note(), b"nae\0doko\nibody".to_vec());
    // The blob is the pinned 4000-byte hash chain.
    assert_eq!(blob().len(), 4000);
    assert_eq!(blob(), manifest_xattr("/external.bin", "user.blob"));
    assert_eq!(
        &blob()[..8],
        &[0x00, 0x9e, 0x3c, 0xda, 0x78, 0x17, 0xb5, 0x53]
    );
    assert_eq!(
        &blob()[3984..],
        &[
            0x3f, 0xdd, 0x7b, 0x19, 0xb8, 0x56, 0xf4, 0x92, 0x31, 0xcf, 0x6d, 0x0b, 0xa9, 0x48,
            0xe6, 0x84
        ]
    );
}

#[test]
fn ibody_xattrs_round_trip() {
    let data = data();
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let at = record_at(&data, IBODY_TXT);

    // Two small pairs, both fitting the 352-byte ibody area, in the
    // stored order: the doc needs no sort order inside an inode, and
    // e2fsprogs keeps the order it wrote them in.
    let list = fs.xattrs(IBODY_TXT).unwrap();
    assert_eq!(
        list,
        vec![
            (b"security.selinux".to_vec(), selinux()),
            (b"user.note".to_vec(), note()),
        ]
    );
    // The names carry no NUL: on disk the name is the stored bytes
    // only, and the full name is the prefix the index names plus them.
    for (name, _) in &list {
        assert!(!name.contains(&0), "the API name {name:?} must hold no NUL");
    }

    // The raw bytes at the offsets the kernel documentation pins
    // (<https://docs.kernel.org/filesystems/ext4/attributes.html>): the
    // ibody header, then the entry array.
    assert_eq!(le_u32(&data, at + IBODY), 0xEA02_0000);
    // The security.selinux entry at IBODY + 4: e_name_len 7,
    // e_name_index 6 ("security."), e_value_offs 296 relative to the
    // first entry, e_value_inum 0, e_value_size 50, e_hash 0.
    assert_eq!(data[at + IBODY + 4], 7);
    assert_eq!(data[at + IBODY + 5], 6);
    assert_eq!(le_u16(&data, at + IBODY + 6), 296);
    assert_eq!(le_u32(&data, at + IBODY + 8), 0);
    assert_eq!(le_u32(&data, at + IBODY + 12), 50);
    assert_eq!(le_u32(&data, at + IBODY + 16), 0);
    // The name "selinux", and the byte after it zero: the entry's
    // 4-rounding padding. The name itself "Does not include trailing
    // NULL" — the zero is the padding e2fsprogs leaves, and the NUL a
    // C string would carry sits there without belonging to the name.
    assert_eq!(&data[at + IBODY + 20..at + IBODY + 27], b"selinux");
    assert_eq!(data[at + IBODY + 27], 0);
    // The user.note entry at IBODY + 28: e_name_len 4 (a multiple of
    // four, so the entry's 4-rounded length leaves no padding byte),
    // e_name_index 1 ("user."), e_value_offs 280.
    assert_eq!(data[at + IBODY + 28], 4);
    assert_eq!(data[at + IBODY + 29], 1);
    assert_eq!(le_u16(&data, at + IBODY + 30), 280);
    assert_eq!(le_u32(&data, at + IBODY + 32), 0);
    assert_eq!(le_u32(&data, at + IBODY + 36), 14);
    assert_eq!(le_u32(&data, at + IBODY + 40), 0);
    assert_eq!(&data[at + IBODY + 44..at + IBODY + 48], b"note");
    // "The first four fields of the ext4_xattr_entry are set to zero
    // to mark the end of the key list": the marker at IBODY + 48.
    assert_eq!(le_u32(&data, at + IBODY + 48), 0);

    // The values grow from the record's end: e2fsprogs rounds each
    // size up to four, so the 14-byte note sits 16 bytes below the
    // 52-byte-rounded label. Both offsets count from the first entry
    // at IBODY + 4.
    assert_eq!(&data[at + IBODY + 4 + 280..at + IBODY + 4 + 294], &note());
    assert_eq!(
        &data[at + IBODY + 4 + 296..at + IBODY + 4 + 346],
        &selinux()
    );

    // The file's own data is untouched: the listing read the record,
    // nothing else.
    assert_eq!(
        fs.read_file(IBODY_TXT).unwrap(),
        std::fs::read(tree().join("ibody.txt")).unwrap()
    );

    // The root directory carries the staging label alone, the one pair
    // mke2fs packed from the staging root's own label.
    assert_eq!(
        fs.xattrs(Inode(2)).unwrap(),
        vec![(b"security.selinux".to_vec(), selinux())]
    );
}

#[test]
fn external_block_xattrs_round_trip() {
    let data = data();
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let at = record_at(&data, EXTERNAL);

    // The ibody pairs come first, the block's after them, the order
    // the kernel's listxattr returns (kernel fs/ext4/xattr.c,
    // ext4_listxattr): the label stays in the inode body and the
    // 4000-byte value lives in the external block.
    assert_eq!(
        fs.xattrs(EXTERNAL).unwrap(),
        vec![
            (b"security.selinux".to_vec(), selinux()),
            (b"user.blob".to_vec(), blob()),
        ]
    );

    // The inode points at the external block: i_file_acl_lo at 0x68,
    // l_i_file_acl_high at 0x76, widened the way the kernel widens it
    // under the 64bit feature (kernel fs/ext4/inode.c).
    assert_eq!(le_u32(&data, at + 0x68), XATTR_BLOCK as u32);
    assert_eq!(le_u16(&data, at + 0x76), 0);

    // The block header: h_magic, h_refcount 1, h_blocks 1, h_hash 0
    // (e2fsprogs leaves it zero; the kernel uses it to find attributes
    // and never validates it), the checksum, and the reserved words
    // zero.
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT), 0xEA02_0000);
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x04), 1);
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x08), 1);
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x0C), 0);
    assert_eq!(
        xattr_block_checksum(
            seed(),
            XATTR_BLOCK as u64,
            &data[XATTR_BLOCK_AT..XATTR_BLOCK_AT + BS]
        ),
        le_u32(&data, XATTR_BLOCK_AT + 0x10)
    );
    assert_eq!(
        &data[XATTR_BLOCK_AT + 0x14..XATTR_BLOCK_AT + 0x20],
        &[0u8; 12]
    );

    // The blob entry at 0x20: e_name_len 4, e_name_index 1, the value
    // offset 96 relative to the block start, e_value_inum 0,
    // e_value_size 4000, and the hash e2fsprogs writes for block
    // entries.
    assert_eq!(data[XATTR_BLOCK_AT + 0x20], 4);
    assert_eq!(data[XATTR_BLOCK_AT + 0x21], 1);
    assert_eq!(le_u16(&data, XATTR_BLOCK_AT + 0x22), 96);
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x24), 0);
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x28), 4000);
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x2C), BLOB_HASH);
    assert_eq!(&data[XATTR_BLOCK_AT + 0x30..XATTR_BLOCK_AT + 0x34], b"blob");
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x34), 0);

    // The value: the block's last 4000 bytes, the hash chain byte for
    // byte.
    assert_eq!(&data[XATTR_BLOCK_AT + 96..XATTR_BLOCK_AT + BS], &blob());

    // The file's own data still reads back: the external block is
    // metadata, not content.
    assert_eq!(
        fs.read_file(EXTERNAL).unwrap(),
        std::fs::read(tree().join("external.bin")).unwrap()
    );
}

#[test]
fn external_block_checksum_verifies() {
    let data = data();

    // mke2fs stored exactly the checksum the kernel algorithm
    // computes: the seed, the block number as a little-endian u64,
    // then the block with h_checksum zeroed.
    let calc = xattr_block_checksum(
        seed(),
        XATTR_BLOCK as u64,
        &data[XATTR_BLOCK_AT..XATTR_BLOCK_AT + BS],
    );
    assert_eq!(le_u32(&data, XATTR_BLOCK_AT + 0x10), calc);

    // A single flipped value byte fails the checksum: the value area
    // is covered.
    let mut broken = data.clone();
    broken[XATTR_BLOCK_AT + 200] ^= 0xFF;
    assert!(matches!(
        xattrs(broken, EXTERNAL),
        Err(Ext4Error::ChecksumMismatch)
    ));

    // Recomputed, the flip reaches the caller through the value: the
    // checksum pins the bytes, not the shape.
    let mut flipped = data.clone();
    flipped[XATTR_BLOCK_AT + 200] ^= 0xFF;
    rechecksum_block(&mut flipped);
    let list = xattrs(flipped, EXTERNAL).unwrap();
    assert_eq!(list[1].0, b"user.blob".to_vec());
    assert_eq!(list[1].1.len(), 4000);
    assert_eq!(list[1].1[104], blob()[104] ^ 0xFF);
}

#[test]
fn rejects_value_offset_out_of_block() {
    let data = data();

    // The blob entry's e_value_offs at block offset 0x22. The kernel
    // refuses an offset that names a point past the area
    // ("e_value out of bounds"), one that reaches into the entry array
    // ("overlapping e_value"), and one whose value does not fit the
    // bytes left (kernel fs/ext4/xattr.c, check_xattrs). Every
    // mutation carries a fresh checksum, so the offset rule is what
    // fires.
    for bad in [40u16, 100, 2000, 4096, u16::MAX] {
        let mut broken = data.clone();
        put(&mut broken, XATTR_BLOCK_AT + 0x22, &bad.to_le_bytes());
        rechecksum_block(&mut broken);
        assert!(
            matches!(xattrs(broken, EXTERNAL), Err(Ext4Error::BadXattr)),
            "e_value_offs {bad} must fail BadXattr"
        );
    }

    // The same rule in the ibody, where offsets count from the first
    // entry: the label's 50 bytes no longer fit the 48 left past 300.
    let mut broken = data.clone();
    let at = record_at(&data, EXTERNAL) + IBODY + 6;
    put(&mut broken, at, &300u16.to_le_bytes());
    let table = record_at(&data, Inode(1));
    rechecksum_with(seed(), &mut broken, table, EXTERNAL.0);
    assert!(matches!(xattrs(broken, EXTERNAL), Err(Ext4Error::BadXattr)));
}

#[test]
fn rejects_entries_past_header_end() {
    let data = data();

    // A chain of minimum-size entries that climbs past the end of the
    // 352-byte ibody area: each fake is a 16-byte entry with a nonzero
    // first u32 (e_value_offs 1, so it is no terminator), an empty
    // name and a zero size, so every rule passes until the walk steps
    // off the area's last byte and the next entry's terminator no
    // longer fits. The inode checksum is recomputed: the record's
    // bytes are what changed.
    let mut broken = data.clone();
    let base = record_at(&data, EXTERNAL) + IBODY;
    let mut at = 28; // where the terminator sat: the entry above ends at 4 + 24
    while at + ENTRY_SIZE <= IBODY_SIZE {
        broken[base + at..base + at + ENTRY_SIZE].fill(0);
        put(&mut broken, base + at + 2, &1u16.to_le_bytes());
        at += ENTRY_SIZE;
    }
    let table = record_at(&data, Inode(1));
    rechecksum_with(seed(), &mut broken, table, EXTERNAL.0);
    assert!(matches!(xattrs(broken, EXTERNAL), Err(Ext4Error::BadXattr)));
}

#[test]
fn rejects_a_name_with_a_nul_inside() {
    let data = data();
    // The blob entry's e_name_len stretched to 255: the name then
    // spans the terminator's zero bytes, and the kernel refuses a name
    // that holds a NUL inside its e_name_len bytes ("bad e_name
    // length", kernel fs/ext4/xattr.c).
    let mut broken = data.clone();
    broken[XATTR_BLOCK_AT + 0x20] = 255;
    rechecksum_block(&mut broken);
    assert!(matches!(xattrs(broken, EXTERNAL), Err(Ext4Error::BadXattr)));
}

#[test]
fn rejects_unknown_name_index() {
    let data = data();
    // The label entry's e_name_index changed from 6 ("security.") to
    // 5, an index the documented name-index table names no prefix for.
    // The reader refuses the entry rather than return a guessed name;
    // the kernel's own list skips such entries (fs/ext4/xattr.c,
    // ext4_xattr_handler finds no handler), a divergence this
    // reader's strictness chooses on purpose.
    let mut broken = data.clone();
    let at = record_at(&data, IBODY_TXT) + IBODY + 5;
    broken[at] = 5;
    let table = record_at(&data, Inode(1));
    rechecksum_with(seed(), &mut broken, table, IBODY_TXT.0);
    assert!(matches!(
        xattrs(broken, IBODY_TXT),
        Err(Ext4Error::BadXattr)
    ));
}

#[test]
fn rejects_external_value_inode_reference() {
    let data = data();
    // e_value_inum: "Zero indicates the value is in the same block as
    // this entry"
    // (<https://docs.kernel.org/filesystems/ext4/attributes.html>). A
    // nonzero value needs the ea_inode feature, which the reader
    // refuses at open, so the entry names a value nothing can read.
    let mut broken = data.clone();
    put(&mut broken, XATTR_BLOCK_AT + 0x24, &1u32.to_le_bytes());
    rechecksum_block(&mut broken);
    assert!(matches!(xattrs(broken, EXTERNAL), Err(Ext4Error::BadXattr)));
}

#[test]
fn rejects_bad_block_header() {
    let data = data();
    // "Number of disk blocks used" is 1, and the magic is 0xEA020000:
    // the kernel refuses both wrong ("invalid header", kernel
    // fs/ext4/xattr.c, check_xattrs), before the checksum. Each
    // mutation carries a fresh checksum, so the header rule is what
    // fires.
    for (at, value) in [(0x00usize, 0u32), (0x08, 2u32)] {
        let mut broken = data.clone();
        put(&mut broken, XATTR_BLOCK_AT + at, &value.to_le_bytes());
        rechecksum_block(&mut broken);
        assert!(
            matches!(xattrs(broken, EXTERNAL), Err(Ext4Error::BadXattr)),
            "the header word at {at:#x} must fail BadXattr"
        );
    }
}

#[test]
fn device_cut_inside_the_external_block_returns_truncated() {
    let data = data();
    // The inode record sits far below the xattr block, so a device cut
    // anywhere inside the block leaves the inode readable and the
    // block claim unverifiable: Truncated, never a panic.
    for cut in [
        XATTR_BLOCK_AT,
        XATTR_BLOCK_AT + 1,
        XATTR_BLOCK_AT + 2047,
        XATTR_BLOCK_AT + BS - 1,
    ] {
        assert!(
            matches!(
                xattrs(data[..cut].to_vec(), EXTERNAL),
                Err(Ext4Error::Truncated)
            ),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }
    // The block's last byte keeps the whole listing readable.
    let list = xattrs(data[..XATTR_BLOCK_AT + BS].to_vec(), EXTERNAL).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].1.len(), 4000);
}

#[test]
fn a_plain_inode_returns_an_empty_list() {
    let dev = InMemory::with_data(data());
    let fs = FileSystem::open(&dev).unwrap();
    // lost+found: mke2fs built it without the staging label, so its
    // ibody area holds no magic and i_file_acl is zero. An empty list,
    // not an error.
    assert_eq!(fs.xattrs(LOST_FOUND).unwrap(), Vec::new());
    // An unallocated reserved inode: i_extra_isize zero, so the kernel
    // never reads an ibody magic at all (fs/ext4/inode.c,
    // ext4_iget_extra_inode runs only on a nonzero i_extra_isize).
    assert!(fs.read_inode(Inode(3)).is_ok());
    assert_eq!(fs.xattrs(Inode(3)).unwrap(), Vec::new());
}

#[test]
fn the_smoke_fixture_carries_the_staging_label_too() {
    // The staging container's label reached the committed smoke
    // fixture as well: its hello.txt holds the same 50-byte
    // security.selinux, the fact the inode checksum tests saw in the
    // root's extended area. Pinned here through the reader, so the
    // expected-tree derivation has one place that records it.
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(
        fs.xattrs(Inode(14)).unwrap(),
        vec![(b"security.selinux".to_vec(), selinux())]
    );
}

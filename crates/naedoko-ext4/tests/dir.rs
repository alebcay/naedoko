//! Linear directory listings and lookup: the dirent walk, the checksum
//! tail, and rejection of malformed records.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{self, SMOKE_SEED, le_u16, le_u32, put, reseal_superblock};
use naedoko_ext4::{Ext4Error, FileSystem, Inode, RawDirEntry};
use naedoko_testutil::InMemory;
use std::path::PathBuf;

/// The smoke fixture's block size: the manifest's `[fs]` block_size.
const BS: usize = 4096;

/// The smoke fixture's root directory data block: physical block 4,
/// the number debugfs -R "blocks /" prints. The root directory is
/// inode 2, the number debugfs -R "stat /" prints; both are pinned by
/// the committed fixture.
const SMOKE_ROOT_BLOCK: usize = 4;

/// The byte offset of the checksum tail within a full directory
/// block: the tail is 12 bytes and sits at the block's end
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
const TAIL_AT: usize = BS - 12;

/// Returns the committed `testdata/scenarios/dirs/tree` directory.
fn dirs_tree() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/scenarios/dirs/tree")
}

/// Mutates the smoke fixture's root directory block in a copy of
/// `data`, stores a fresh tail checksum over the mutated bytes, and
/// lists the root. The mutation receives the whole 4096-byte block, so
/// its offsets are block offsets: the dot entry at 0, the checksum
/// tail at 4084.
fn list_mutated_root(
    data: &[u8],
    mutate: impl FnOnce(&mut [u8]),
) -> Result<Vec<RawDirEntry>, Ext4Error> {
    let dev = InMemory::with_data(data.to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    let generation = fs.read_inode(Inode(2)).unwrap().generation;
    let mut data = data.to_vec();
    let base = SMOKE_ROOT_BLOCK * BS;
    mutate(&mut data[base..base + BS]);
    let calc = kit::dir_block_checksum(SMOKE_SEED, 2, generation, &data[base..base + BS], TAIL_AT);
    put(&mut data, base + BS - 4, &calc.to_le_bytes());
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    fs.list_dir(Inode(2))
}

/// Returns the names of `entries`, in the order the reader returned.
fn names(entries: &[RawDirEntry]) -> Vec<&[u8]> {
    entries.iter().map(|e| e.name.as_slice()).collect()
}

/// Returns the entry named `name`, or panics when it is absent.
fn named<'a>(entries: &'a [RawDirEntry], name: &[u8]) -> &'a RawDirEntry {
    entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("no entry named {}", String::from_utf8_lossy(name)))
}

#[test]
fn loads_the_dirs_manifest() {
    let m = harness::load_manifest("dirs");
    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.block_size, 4096);
    assert_eq!(m.fs.inode_size, 512);
    assert!(!m.fs.reindex);
    assert_eq!(m.fs.features.len(), 12);
    assert_eq!(
        m.fs.uuid,
        [
            0x4d, 0x8e, 0x6f, 0x2a, 0x3c, 0x5b, 0x4a, 0x71, 0x9b, 0x2d, 0x8e, 0x7f, 0x1a, 0x3c,
            0x5b, 0x6d
        ]
    );
    assert_eq!(
        m.fs.hash_seed,
        [
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x00, 0x11
        ]
    );
    assert!(m.overrides.is_empty());
    assert!(m.xattrs.is_empty());
    assert!(m.hardlinks.is_empty());
    assert!(m.sparse.is_empty());
}

#[test]
fn lists_smoke_root() {
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.superblock().block_size(), BS as u64);
    let entries = fs.list_dir(Inode(2)).unwrap();
    // The root holds five entries: dot, dotdot, lost+found, empty-dir
    // and hello.txt, the names debugfs -R "ls -l /" prints. Dot and
    // dotdot are returned like any other entry.
    assert_eq!(entries.len(), 5);
    let names = names(&entries);
    for expected in [
        &b"."[..],
        &b".."[..],
        &b"hello.txt"[..],
        &b"empty-dir"[..],
        &b"lost+found"[..],
    ] {
        assert!(names.contains(&expected), "the root must list {expected:?}");
    }
    // The file_type codes the kernel documentation records: 1 is a
    // regular file, 2 is a directory
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    for entry in &entries {
        match entry.name.as_slice() {
            b"hello.txt" => {
                assert_eq!(entry.kind, 1);
                // hello.txt is inode 14, the number debugfs -R
                // "stat /hello.txt" prints.
                assert_eq!(entry.ino, Inode(14));
            }
            _ => assert_eq!(entry.kind, 2),
        }
    }
    // The root is its own parent: dot and dotdot both name inode 2.
    assert_eq!(named(&entries, b".").ino, Inode(2));
    assert_eq!(named(&entries, b"..").ino, Inode(2));
    // lookup agrees with the listing.
    assert_eq!(fs.lookup(Inode(2), b"hello.txt").unwrap(), Inode(14));
    assert_eq!(fs.lookup(Inode(2), b".").unwrap(), Inode(2));
    assert_eq!(fs.lookup(Inode(2), b"..").unwrap(), Inode(2));
}

#[test]
fn lists_the_empty_directory() {
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    let empty = fs.lookup(Inode(2), b"empty-dir").unwrap();
    let entries = fs.list_dir(empty).unwrap();
    // An empty directory holds only dot and dotdot.
    assert_eq!(names(&entries), [b".".as_slice(), b"..".as_slice()]);
    assert_eq!(named(&entries, b".").ino, empty);
    assert_eq!(named(&entries, b"..").ino, Inode(2));
}

#[test]
fn lists_lost_and_found_skipping_its_unused_entries() {
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    let lpf = fs.lookup(Inode(2), b"lost+found").unwrap();
    // lost+found is inode 11, the number debugfs -R "stat
    // /lost+found" prints, and spans four blocks.
    assert_eq!(lpf, Inode(11));
    assert_eq!(fs.read_inode(lpf).unwrap().size, 16384);
    let raw = fs.read_file(lpf).unwrap();
    assert_eq!(raw.len(), 16384);

    // What mke2fs writes in the extension blocks: one unused entry
    // that spans the block up to the checksum tail, with inode 0 and
    // name_len 0. "Unused directory entries are signified by
    // inode = 0"
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    let generation = fs.read_inode(lpf).unwrap().generation;
    for block in 1..4 {
        let at = block * BS;
        assert_eq!(le_u32(&raw[at..], 0), 0); // inode 0: unused
        assert_eq!(le_u16(&raw[at..], 4), (BS - 12) as u16); // rec_len to the tail
        assert_eq!(raw[at + 6], 0); // name_len
        assert_eq!(raw[at + 7], 0); // file_type
        // The tail marker and its checksum, verified from first
        // principles.
        assert_eq!(
            &raw[at + TAIL_AT..at + BS - 4],
            &[0, 0, 0, 0, 0x0c, 0, 0, 0xDE][..]
        );
        let calc = kit::dir_block_checksum(SMOKE_SEED, 11, generation, &raw[at..at + BS], TAIL_AT);
        assert_eq!(&raw[at + BS - 4..at + BS], &calc.to_le_bytes());
    }

    // The listing skips the unused entries: only dot and dotdot.
    let entries = fs.list_dir(lpf).unwrap();
    assert_eq!(names(&entries), [b".".as_slice(), b"..".as_slice()]);
}

#[test]
fn deep_paths_resolve() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("dirs"));
    let fs = FileSystem::open(&dev).unwrap();
    // Walk the fifty-deep chain: each directory holds dot, dotdot and
    // its child, and each step resolves through lookup.
    let mut dir = fs.lookup(Inode(2), b"d01").unwrap();
    for depth in 2..=50 {
        let entries = fs.list_dir(dir).unwrap();
        assert_eq!(entries.len(), 3, "each chain directory holds three entries");
        let child = format!("d{depth:02}");
        assert_eq!(named(&entries, child.as_bytes()).kind, 2);
        dir = fs.lookup(dir, child.as_bytes()).unwrap();
    }
    let entries = fs.list_dir(dir).unwrap();
    assert_eq!(entries.len(), 3);
    let leaf = fs.lookup(dir, b"leaf.txt").unwrap();
    assert_eq!(named(&entries, b"leaf.txt").kind, 1);

    // The leaf reads back the committed source tree's file.
    let mut path = dirs_tree();
    for depth in 1..=50 {
        path.push(format!("d{depth:02}"));
    }
    path.push("leaf.txt");
    assert_eq!(fs.read_file(leaf).unwrap(), std::fs::read(&path).unwrap());
}

#[test]
fn long_name_resolves() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("dirs"));
    let fs = FileSystem::open(&dev).unwrap();
    // "file names cannot be longer than 255 bytes"
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>): the
    // longest name the format holds is exactly 255 bytes.
    let name = "long-file-name-".repeat(17);
    assert_eq!(name.len(), 255);
    let ino = fs.lookup(Inode(2), name.as_bytes()).unwrap();
    let content = fs.read_file(ino).unwrap();
    assert_eq!(content, std::fs::read(dirs_tree().join(&name)).unwrap());
    // The listing carries the whole name and the regular-file type.
    let entries = fs.list_dir(Inode(2)).unwrap();
    let entry = named(&entries, name.as_bytes());
    assert_eq!(entry.kind, 1);
    assert_eq!(entry.ino, ino);
}

#[test]
fn lists_a_multi_block_directory() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("dirs"));
    let fs = FileSystem::open(&dev).unwrap();
    let wide = fs.lookup(Inode(2), b"wide").unwrap();
    // Twenty records of 208 bytes plus dot and dotdot pass the 4060
    // bytes the first block holds after the tail: two blocks.
    assert_eq!(fs.read_inode(wide).unwrap().size, 8192);
    let entries = fs.list_dir(wide).unwrap();
    assert_eq!(entries.len(), 22);

    for i in 0..20u32 {
        let name = format!("wide-{i:02}-") + &"w".repeat(192);
        let entry = named(&entries, name.as_bytes());
        assert_eq!(entry.kind, 1);
        // lookup resolves names in the second block as well: the walk
        // covers the full extent map, not only the first block.
        let ino = fs.lookup(wide, name.as_bytes()).unwrap();
        assert_eq!(ino, entry.ino);
        assert_eq!(
            fs.read_file(ino).unwrap(),
            format!("wide file {i:02}\n").as_bytes()
        );
    }

    // The second block starts with an entry, not dot and dotdot: the
    // last record opens the block and its rec_len covers the rest up
    // to the checksum tail.
    let raw = fs.read_file(wide).unwrap();
    assert_eq!(raw.len(), 8192);
    let second = &raw[BS..];
    let last_name = "wide-19-".to_string() + &"w".repeat(192);
    assert_eq!(&second[8..8 + 200], last_name.as_bytes());
    assert_eq!(second[6], 200); // name_len
    assert_eq!(second[7], 1); // file_type: regular file
    assert_eq!(le_u16(second, 4), (BS - 12) as u16); // rec_len to the tail
    assert_eq!(
        &second[TAIL_AT..BS - 4],
        &[0, 0, 0, 0, 0x0c, 0, 0, 0xDE][..]
    );
}

#[test]
fn checksum_tail_is_not_an_entry() {
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    // The raw tail bytes exist at the block's end: a 12-byte
    // ext4_dir_entry_tail with inode 0, rec_len 12, name_len 0 and
    // file_type 0xDE
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>),
    // followed by the checksum.
    let raw = fs.read_file(Inode(2)).unwrap();
    assert_eq!(raw.len(), BS);
    assert_eq!(&raw[TAIL_AT..BS - 4], &[0, 0, 0, 0, 0x0c, 0, 0, 0xDE][..]);
    let generation = fs.read_inode(Inode(2)).unwrap().generation;
    let calc = kit::dir_block_checksum(SMOKE_SEED, 2, generation, &raw, TAIL_AT);
    assert_eq!(&raw[BS - 4..BS], &calc.to_le_bytes());

    // The listing excludes the tail: every returned entry has a name
    // and a real file type.
    let entries = fs.list_dir(Inode(2)).unwrap();
    assert_eq!(entries.len(), 5);
    assert!(entries.iter().all(|e| !e.name.is_empty()));
    assert!(entries.iter().all(|e| e.kind != 0xDE));
}

#[test]
fn rejects_a_corrupt_directory_block_checksum() {
    let mut data = harness::load_fixture("smoke");
    let base = SMOKE_ROOT_BLOCK * BS;
    // Flip bits in the stored checksum itself: the entry bytes are
    // untouched, so only the verification can fail.
    data[base + BS - 4] ^= 0xFF;
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.list_dir(Inode(2)),
        Err(Ext4Error::ChecksumMismatch)
    ));
}

#[test]
fn rejects_a_broken_tail_marker() {
    // The tail's file_type byte must be 0xDE, its rec_len must be 12,
    // its inode must be zero and its name_len must be zero; any other
    // marker is a malformed directory block.
    for (what, at, bytes) in [
        ("file_type", BS - 5, [1u8].as_slice()),
        ("name_len", BS - 6, [1u8].as_slice()),
        ("rec_len", BS - 8, [0u8, 0].as_slice()),
        ("inode", BS - 12, [1u8, 0, 0, 0].as_slice()),
    ] {
        let mut data = harness::load_fixture("smoke");
        let base = SMOKE_ROOT_BLOCK * BS;
        put(&mut data, base + at, bytes);
        let dev = InMemory::with_data(data);
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.list_dir(Inode(2)), Err(Ext4Error::BadDirectory)),
            "a tail with a wrong {what} must fail BadDirectory"
        );
    }
}

#[test]
fn rejects_rec_len_below_eight() {
    let data = harness::load_fixture("smoke");
    // A record shorter than the 8-byte ext4_dir_entry_2 header holds
    // no entry at all. The dot entry's rec_len sits at block offset 4.
    for bad in [0u16, 4, 7] {
        let result = list_mutated_root(&data, |block| {
            put(block, 4, &bad.to_le_bytes());
        });
        assert!(
            matches!(result, Err(Ext4Error::BadDirectory)),
            "rec_len {bad} must fail BadDirectory"
        );
    }
}

#[test]
fn rejects_rec_len_past_block_end() {
    let data = harness::load_fixture("smoke");
    // A record that reaches past the entries' end of the block: the
    // checksum tail owns the last 12 bytes, so rec_len must stop
    // there. 4093 and 4094 end inside the tail, 4096 ends past the
    // whole block, and all three walk past where a record may end.
    for bad in [0x0FFDu16, 0x0FFE, 0x1000] {
        let result = list_mutated_root(&data, |block| {
            put(block, 4, &bad.to_le_bytes());
        });
        assert!(
            matches!(result, Err(Ext4Error::BadDirectory)),
            "rec_len {bad} must fail BadDirectory"
        );
    }
}

#[test]
fn rejects_a_name_longer_than_its_record() {
    let data = harness::load_fixture("smoke");
    // The name must fit inside its own record: the dot entry claims a
    // 20-byte name inside its 12-byte record.
    let result = list_mutated_root(&data, |block| {
        put(block, 6, &20u8.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadDirectory)));
}

#[test]
fn skips_a_dirent_inode_zero_in_listing() {
    let data = harness::load_fixture("smoke");
    // An entry whose inode is zero is unused and the listing skips
    // it: hello.txt's dirent sits at block offset 64.
    let entries = list_mutated_root(&data, |block| {
        put(block, 64, &0u32.to_le_bytes());
    })
    .unwrap();
    assert_eq!(entries.len(), 4);
    assert!(!names(&entries).contains(&b"hello.txt".as_slice()));
    // The unused entries mke2fs itself writes, in lost+found's
    // extension blocks, are pinned by
    // lists_lost_and_found_skipping_its_unused_entries.
}

#[test]
fn rejects_dirent_inode_past_the_inode_count() {
    let data = harness::load_fixture("smoke");
    // An entry that names an inode the filesystem does not have.
    let result = list_mutated_root(&data, |block| {
        put(block, 64, &u32::MAX.to_le_bytes());
    });
    assert!(matches!(result, Err(Ext4Error::BadDirectory)));
}

#[test]
fn device_cut_inside_a_directory_block_returns_truncated() {
    // The smoke fixture's root data block lies below its inode table,
    // so cuts there end the image inside whichever structure the walk
    // meets first: the error is Truncated every time, never a panic.
    let data = harness::load_fixture("smoke");
    let start = SMOKE_ROOT_BLOCK * BS;
    for cut in [start, start + 1, start + 2047, start + BS - 1] {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.list_dir(Inode(2)), Err(Ext4Error::Truncated)),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }

    // The dirs fixture's wide directory isolates the block itself: its
    // inode record and its first block lie below the cut, so the walk
    // parses the first block whole and meets the cut inside the
    // second. The block numbers are the ones debugfs -R
    // "blocks /wide" prints.
    let data = harness::load_fixture("dirs");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let wide = fs.lookup(Inode(2), b"wide").unwrap();
    let second = 1652 * BS;
    for cut in [second, second + 1, second + 2047, second + BS - 1] {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let fs = FileSystem::open(&dev).unwrap();
        assert!(
            matches!(fs.list_dir(wide), Err(Ext4Error::Truncated)),
            "a device cut at byte {cut} must fail with Truncated"
        );
    }
    // A cut at the second block's last byte keeps the whole listing
    // readable: nothing the walk needs lies above it.
    let dev = InMemory::with_data(data[..second + BS].to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    assert_eq!(fs.list_dir(wide).unwrap().len(), 22);
}

#[test]
fn rejects_a_partial_final_directory_block() {
    let mut data = harness::load_fixture("smoke");
    let dev = InMemory::with_data(data.clone());
    let fs = FileSystem::open(&dev).unwrap();
    let table = kit::table_start(&fs);
    // A directory's bytes are whole filesystem blocks: every conformant
    // creator grows a directory one block at a time, and a size that
    // ends inside a block leaves a final block whose records cannot be
    // walked. i_size_lo sits at inode offset 0x04
    // (<https://docs.kernel.org/filesystems/ext4/inodes.html>); the
    // root is inode 2, one record into the table.
    let record = table + kit::SMOKE_INODE_SIZE;
    put(&mut data, record + 0x04, &(BS as u32 + 1).to_le_bytes());
    kit::rechecksum(&mut data, table, 2);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.list_dir(Inode(2)),
        Err(Ext4Error::BadDirectory)
    ));
    // The same directory one byte smaller fails the same way: the check
    // rejects the partial final block, not the size change itself. A
    // size of 4095 ends inside the first block.
    let mut data = harness::load_fixture("smoke");
    put(&mut data, record + 0x04, &(BS as u32 - 1).to_le_bytes());
    kit::rechecksum(&mut data, table, 2);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.list_dir(Inode(2)),
        Err(Ext4Error::BadDirectory)
    ));
}

#[test]
fn rejects_listing_a_non_directory() {
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    // hello.txt is a regular file: its bytes are not directory
    // records, and listing it must not parse them as such.
    assert!(matches!(
        fs.list_dir(Inode(14)),
        Err(Ext4Error::BadDirectory)
    ));
    assert!(matches!(
        fs.lookup(Inode(14), b"hello.txt"),
        Err(Ext4Error::BadDirectory)
    ));
}

#[test]
fn rejects_a_directory_listing_without_the_filetype_feature() {
    let mut data = harness::load_fixture("smoke");
    // Without the filetype feature the entries are ext4_dir_entry
    // records, whose layout the reader does not parse: "By default the
    // filesystem uses struct ext4_dir_entry_2 for directory entries
    // unless the 'filetype' feature flag is not set"
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    // s_feature_incompat sits at superblock offset 0x60 and holds the
    // filetype bit 0x2
    // (<https://docs.kernel.org/filesystems/ext4/super.html>).
    let at = 1024 + 0x60;
    let bits = le_u32(&data, at);
    put(&mut data, at, &(bits & !0x2).to_le_bytes());
    // The mutation lands inside the superblock checksum's coverage,
    // so the field is resealed before the image is opened.
    reseal_superblock(&mut data);
    let dev = InMemory::with_data(data);
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.list_dir(Inode(2)),
        Err(Ext4Error::BadDirectory)
    ));
}

#[test]
fn lookup_reports_a_missing_name() {
    let dev = InMemory::with_data(harness::load_fixture("smoke"));
    let fs = FileSystem::open(&dev).unwrap();
    assert!(matches!(
        fs.lookup(Inode(2), b"missing.txt"),
        Err(Ext4Error::NotFound)
    ));
    // A name longer than the format's 255-byte maximum matches nothing.
    assert!(matches!(
        fs.lookup(Inode(2), &vec![b'x'; 256]),
        Err(Ext4Error::NotFound)
    ));
}

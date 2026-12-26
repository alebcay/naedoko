//! The smoke-fixture kit: the checksum and record helpers the
//! mutation tests share.
//!
//! The harness compiles into every test binary, and each binary uses a
//! subset of this kit, so an unused helper here is expected and
//! allowed. Everything the reader verifies has a first-principles
//! twin in this kit, independent of the reader's own plumbing: the
//! e2fsprogs values written into the fixtures anchor both.

#![allow(dead_code)]

use naedoko_ext4::{FileSystem, Group};

/// The checksum seed the smoke fixture stores at superblock offset
/// 0x270: crc32c(~0, s_uuid) as mke2fs computed it.
pub const SMOKE_SEED: u32 = 0xD0EDEE62;

/// The smoke fixture's inode record size: the manifest's `[fs]`
/// inode_size.
pub const SMOKE_INODE_SIZE: usize = 512;

/// crc32c from first principles, independent of the reader's crc-crate
/// plumbing: the Castagnoli polynomial 0x1EDC6F41 in its reflected
/// form 0x82F63B78, the register continued from `seed`, no final XOR.
/// That is the kernel's crc32c() written out bit by bit
/// (lib/crc32/crc32-main.c), and the e2fsprogs values written into the
/// smoke fixture anchor it.
pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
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

/// Reseals the superblock checksum of a whole image after a test
/// mutation: crc32c(!0, sb[..0x3FC]) written at s_checksum, the rule
/// the parser enforces under metadata_csum. The superblock starts at
/// byte 1024.
pub fn reseal_superblock(data: &mut [u8]) {
    let csum = crc32c(u32::MAX, &data[1024..1024 + 0x3FC]);
    data[1024 + 0x3FC..1024 + 0x400].copy_from_slice(&csum.to_le_bytes());
}

/// The checksum the kernel's `ext4_inode_csum` computes under
/// metadata_csum (fs/ext4/inode.c): crc32c over the seed, the inode
/// number and the generation as little-endian u32s, then the record's
/// bytes with `i_checksum_lo` zeroed — and `i_checksum_hi` zeroed too
/// when `has_hi` says the extended area holds it. The inode
/// documentation sums the rule up as "calculated against the FS UUID,
/// the inode number, and the inode structure itself"
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
pub fn inode_checksum(seed: u32, ino: u32, generation: u32, record: &[u8], has_hi: bool) -> u32 {
    let csum = crc32c(seed, &ino.to_le_bytes());
    let csum = crc32c(csum, &generation.to_le_bytes());
    let csum = crc32c(csum, &record[..0x7C]);
    let csum = crc32c(csum, &[0, 0]);
    if record.len() < 0x82 {
        return crc32c(csum, &record[0x7E..]);
    }
    let csum = crc32c(csum, &record[0x7E..0x82]);
    if has_hi {
        let csum = crc32c(csum, &[0, 0]);
        crc32c(csum, &record[0x84..])
    } else {
        crc32c(csum, &record[0x82..])
    }
}

/// The checksum `ext4_group_desc_csum` computes under metadata_csum
/// (<https://docs.kernel.org/filesystems/ext4/group_descr.html>): the
/// seed, the group number, the descriptor bytes before `bg_checksum`,
/// two zero bytes in its place, then the rest of the descriptor.
pub fn descriptor_checksum(seed: u32, group: u32, desc: &[u8]) -> u32 {
    let csum = crc32c(seed, &group.to_le_bytes());
    let csum = crc32c(csum, &desc[..0x1E]);
    let csum = crc32c(csum, &[0, 0]);
    crc32c(csum, &desc[0x20..])
}

/// The checksum a non-root extent-tree node stores in its tail under
/// metadata_csum: crc32c over the seed, the inode number and the
/// generation as little-endian u32s, then the node's bytes up to the
/// tail. The tail sits after the `eh_max` entry slots —
/// `EXT4_EXTENT_TAIL_OFFSET` is `sizeof(ext4_extent_header) +
/// sizeof(ext4_extent) * eh_max` (kernel fs/ext4/ext4_extents.h), and
/// with `eh_max` at the block capacity the tail is the block's last
/// four bytes
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
pub fn extent_block_checksum(
    seed: u32,
    ino: u32,
    generation: u32,
    node: &[u8],
    tail_at: usize,
) -> u32 {
    let csum = crc32c(seed, &ino.to_le_bytes());
    let csum = crc32c(csum, &generation.to_le_bytes());
    crc32c(csum, &node[..tail_at])
}

/// The checksum a directory leaf block stores in its
/// `ext4_dir_entry_tail` under metadata_csum
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>: "The
/// leaf directory block checksum is calculated against the FS UUID (or
/// the checksum seed, if that feature is enabled for the fs), the
/// directory's inode number, the directory's inode generation number,
/// and the entire directory entry block up to (but not including) the
/// fake directory entry"): crc32c over the seed, the inode number and
/// the generation as little-endian u32s, then the block's bytes up to
/// the tail at `tail_at`.
pub fn dir_block_checksum(
    seed: u32,
    ino: u32,
    generation: u32,
    block: &[u8],
    tail_at: usize,
) -> u32 {
    let csum = crc32c(seed, &ino.to_le_bytes());
    let csum = crc32c(csum, &generation.to_le_bytes());
    crc32c(csum, &block[..tail_at])
}

/// The checksum an htree index block stores in its `dx_tail` under
/// metadata_csum: crc32c over the per-inode seed, the block's bytes from
/// its start through the `count` `dx_entry` slots in use, the tail's
/// reserved word, and four zero bytes in place of the checksum (kernel
/// fs/ext4/namei.c, `ext4_dx_csum`; the directory documentation sums the
/// rule up as "calculated against the FS UUID, the htree index header
/// (dx_root or dx_node), all of the htree indices (dx_entry) that are in
/// use, and the tail block (dx_tail) with the dt_checksum initially set
/// to 0", <https://docs.kernel.org/filesystems/ext4/directory.html>).
/// `count_offset` is where the block's countlimit sits, 32 in a `dx_root`
/// and 8 in a `dx_node`; the tail is the block's last eight bytes.
pub fn dx_block_checksum(
    seed: u32,
    ino: u32,
    generation: u32,
    block: &[u8],
    count_offset: usize,
    count: usize,
) -> u32 {
    let csum = crc32c(seed, &ino.to_le_bytes());
    let csum = crc32c(csum, &generation.to_le_bytes());
    let csum = crc32c(csum, &block[..count_offset + count * 8]);
    let tail_at = block.len() - 8;
    let csum = crc32c(csum, &block[tail_at..tail_at + 4]);
    crc32c(csum, &[0, 0, 0, 0])
}

/// The checksum an external xattr block stores in `h_checksum` under
/// metadata_csum: crc32c over the seed, the block number as a
/// little-endian u64, then the block's bytes with `h_checksum` zeroed
/// — the bytes before it, four zero bytes in its place, and the rest
/// of the block (kernel fs/ext4/xattr.c, `ext4_xattr_block_csum`;
/// the attributes documentation sums the rule up as "calculated
/// against the FS UUID, the 64-bit block number of the extended
/// attribute block, and the entire block (header + entries)",
/// <https://docs.kernel.org/filesystems/ext4/attributes.html>). The
/// checksums page omits the block number from its ingredient list
/// (<https://docs.kernel.org/filesystems/ext4/checksums.html>); the
/// kernel and e2fsprogs both fold it in, and the committed fixtures'
/// bytes settle the question.
pub fn xattr_block_checksum(seed: u32, block_nr: u64, block: &[u8]) -> u32 {
    let csum = crc32c(seed, &block_nr.to_le_bytes());
    let csum = crc32c(csum, &block[..0x10]);
    let csum = crc32c(csum, &[0, 0, 0, 0]);
    crc32c(csum, &block[0x14..])
}

/// Counts the set bits among the first `bits` of `bitmap`.
///
/// Bits beyond `bits` are ignored; a bitmap shorter than the counted
/// range counts only the bytes it holds.
pub fn popcount_bits(bitmap: &[u8], bits: u32) -> u32 {
    if bits == 0 {
        return 0;
    }
    let full = (bits / 8) as usize;
    let rem = (bits % 8) as u8;
    let mut count: u32 = 0;
    for b in &bitmap[..full] {
        count += b.count_ones();
    }
    if rem > 0 && full < bitmap.len() {
        let mask = (1u8 << rem) - 1;
        count += (bitmap[full] & mask).count_ones();
    }
    count
}

/// Reads a little-endian u16 at `at`.
pub fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

/// Reads a little-endian u32 at `at`.
pub fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Writes `bytes` into `data` at `at`.
pub fn put(data: &mut [u8], at: usize, bytes: &[u8]) {
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

/// The byte offset of the smoke fixture's inode table, from the
/// reader's own group descriptor.
pub fn table_start(fs: &FileSystem) -> usize {
    let block = fs.group_descriptor(Group(0)).unwrap().inode_table().0;
    usize::try_from(block * fs.superblock().block_size()).unwrap()
}

/// The smoke fixture's record of `ino`.
pub fn smoke_record(data: &[u8], table: usize, ino: u32) -> &[u8] {
    &data[table + (ino as usize - 1) * SMOKE_INODE_SIZE..][..SMOKE_INODE_SIZE]
}

/// Stores a fresh checksum over the record of `ino`, exactly where the
/// reader verifies it: `i_checksum_lo` always, `i_checksum_hi` when
/// `i_extra_isize` says the extended area holds it.
pub fn rechecksum(data: &mut [u8], table: usize, ino: u32) {
    rechecksum_with(SMOKE_SEED, data, table, ino);
}

/// Stores a fresh checksum over the record of `ino` on a fixture whose
/// checksum seed is `seed`: crc32c(~0, s_uuid) as mke2fs computed it.
/// The smoke fixture passes [`SMOKE_SEED`]; a scenario test derives its
/// own seed from the manifest's UUID.
pub fn rechecksum_with(seed: u32, data: &mut [u8], table: usize, ino: u32) {
    let at = table + (ino as usize - 1) * SMOKE_INODE_SIZE;
    let record = &data[at..at + SMOKE_INODE_SIZE];
    let has_hi = 0x80 + usize::from(le_u16(record, 0x80)) >= 0x84;
    let calc = inode_checksum(seed, ino, le_u32(record, 0x64), record, has_hi);
    put(data, at + 0x7C, &(calc as u16).to_le_bytes());
    if has_hi {
        put(data, at + 0x82, &((calc >> 16) as u16).to_le_bytes());
    }
}

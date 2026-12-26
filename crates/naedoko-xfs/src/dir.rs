//! Directory encoding: shortform, single-block XDB3 and leaf XDD3/XDF3.
//!
//! Ports `internal/disk/xfs_dir.go` (dir formats, entry layouts, bests)
//! and `xfs_layout.go:116-149` (`dirEntryLists`), `294-453` (`layoutDir`)
//! and `455-472` (`splitLeafEven`). The module produces block buffers
//! and in-inode payloads; allocation and device writing land in task 6.

#![allow(missing_docs)]

use crate::XfsError;
use crate::format::{
    BLOCK_SIZE, DIR_ADDR_SHIFT, DIR3_BLOCK_MAGIC, DIR3_DATA_MAGIC, DIR3_FREE_MAGIC,
    DIR3_LEAF1_MAGIC, DIR3_LEAFN_MAGIC, DIR3_NODE_MAGIC,
};

// ---------------------------------------------------------------------------
// Constants that mirror `xfs_dir.go`
// ---------------------------------------------------------------------------

/// First entry offset in a shortform directory past `.` and `..` data entries.
pub const SF_OFFSET_BASE: u64 = 96;

/// Maximum bests per XDF3 free-index block: `(4096-64)/2`.
pub const DIR_FREE_BESTS_MAX: usize = (BLOCK_SIZE - 64) / 2;

/// Maximum entries per LEAFN block: `(4096-64)/8`.
pub const DIR_LEAF_N_MAX: usize = (BLOCK_SIZE - 64) / 8;

/// Tail reserve for LEAF1: bestcount BE32.
pub const DIR_LEAF1_TAIL_RESERVE: usize = 4;

/// Error sentinel for shortform/block overflow, mirroring `errorDirTooBig`.
#[derive(Debug, Clone)]
pub struct DirTooBigError(pub String);

impl std::fmt::Display for DirTooBigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for DirTooBigError {}

// ---------------------------------------------------------------------------
// Low-level endian helpers
// ---------------------------------------------------------------------------

fn put_be16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_be32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
}
fn put_le32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Entry types
// ---------------------------------------------------------------------------

/// One directory entry for encoding, mirroring `xfsDirEntry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name.
    pub name: String,
    /// Inode number.
    pub ino: u64,
    /// Filetype byte.
    pub ftype: u8,
}

/// Placement of an entry inside the data blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirPlacement {
    /// Data block index (0-based) within the directory.
    pub db: u64,
    /// Offset within that block.
    pub offset: u64,
}

/// Leaf entry: hash and compressed address, mirroring `dirLeafEntry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirLeafEntry {
    /// Hash of the name.
    pub hash: u32,
    /// Compressed address `(db * 4096 + offset) >> 3`.
    pub addr: u32,
}

// ---------------------------------------------------------------------------
// Hash and size helpers, mirroring `xfs_dir.go`
// ---------------------------------------------------------------------------

/// Computes the XFS directory hash, rolling 7-bit rotate.
#[must_use]
pub fn dir_hash(name: &str) -> u32 {
    let mut h: u32 = 0;
    for &b in name.as_bytes() {
        h = h.rotate_left(7) ^ u32::from(b);
    }
    h
}

/// On-disk size of a data-block entry: `round_up(ino8+namelen1+name+ftype1+tag2,8)`.
#[must_use]
pub fn dir_data_entsize(name_len: usize) -> usize {
    (name_len + 12 + 7) & !7
}

/// On-disk size of a shortform entry: `namelen1+offset2+name+ftype1+ino4or8`.
#[must_use]
pub fn sf_entsize(name_len: usize, i8: bool) -> usize {
    let mut n = name_len + 4;
    if i8 {
        n += 8;
    } else {
        n += 4;
    }
    n
}

/// Total size of a shortform directory.
#[must_use]
pub fn sf_size(entries: &[DirEntry], i8: bool) -> usize {
    let mut size = 2; // count + i8count
    if i8 {
        size += 8;
    } else {
        size += 4;
    }
    for e in entries {
        size += sf_entsize(e.name.len(), i8);
    }
    size
}

// ---------------------------------------------------------------------------
// Shortform directory, mirroring `encodeShortformDir` and `sfOffsetBase`
// ---------------------------------------------------------------------------

/// Encodes a shortform directory, selecting 4- or 8-byte inode fields.
#[must_use]
pub fn encode_shortform_dir(entries: &[DirEntry], parent: u64) -> Vec<u8> {
    let mut i8 = parent > 0xffff_ffff;
    for e in entries {
        if e.ino > 0xffff_ffff {
            i8 = true;
            break;
        }
    }
    let total = sf_size(entries, i8);
    let mut sf = Vec::with_capacity(total);
    sf.push(entries.len() as u8);
    sf.push(if i8 { 1 } else { 0 });
    if i8 {
        sf.extend_from_slice(&parent.to_be_bytes());
    } else {
        sf.extend_from_slice(&(parent as u32).to_be_bytes());
    }
    let mut offset: u64 = SF_OFFSET_BASE;
    for e in entries {
        sf.push(e.name.len() as u8);
        sf.extend_from_slice(&(offset as u16).to_be_bytes());
        sf.extend_from_slice(e.name.as_bytes());
        sf.push(e.ftype);
        if i8 {
            sf.extend_from_slice(&e.ino.to_be_bytes());
        } else {
            sf.extend_from_slice(&(e.ino as u32).to_be_bytes());
        }
        offset += dir_data_entsize(e.name.len()) as u64;
    }
    debug_assert_eq!(sf.len(), total);
    sf
}

/// Decodes a shortform directory, mirroring `decodeShortformDir`.
#[allow(clippy::unwrap_used)]
pub fn decode_shortform_dir(b: &[u8]) -> Result<(u64, Vec<DirEntry>), XfsError> {
    if b.len() < 3 {
        return Err(XfsError::BadDir {
            path: "shortform dir too small".to_string(),
        });
    }
    let count = b[0] as usize;
    let i8 = b[1] != 0;
    let mut off = 2usize;
    let parent = if i8 {
        if b.len() < off + 8 {
            return Err(XfsError::BadDir {
                path: "shortform dir truncated at parent".to_string(),
            });
        }
        let v = u64::from_be_bytes(b[off..off + 8].try_into().unwrap());
        off += 8;
        v
    } else {
        if b.len() < off + 4 {
            return Err(XfsError::BadDir {
                path: "shortform dir truncated at parent".to_string(),
            });
        }
        let v = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
        off += 4;
        u64::from(v)
    };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        if off + 3 > b.len() {
            return Err(XfsError::BadDir {
                path: format!("shortform entry {i} truncated"),
            });
        }
        let name_len = b[off] as usize;
        off += 3; // namelen + offset
        if off + name_len > b.len() {
            return Err(XfsError::BadDir {
                path: format!("shortform entry {i} name truncated"),
            });
        }
        let name = String::from_utf8_lossy(&b[off..off + name_len]).to_string();
        off += name_len;
        if off >= b.len() {
            return Err(XfsError::BadDir {
                path: format!("shortform entry {i} ftype truncated"),
            });
        }
        let ftype = b[off];
        off += 1;
        let ino = if i8 {
            if off + 8 > b.len() {
                return Err(XfsError::BadDir {
                    path: format!("shortform entry {i} ino truncated"),
                });
            }
            let v = u64::from_be_bytes(b[off..off + 8].try_into().unwrap());
            off += 8;
            v
        } else {
            if off + 4 > b.len() {
                return Err(XfsError::BadDir {
                    path: format!("shortform entry {i} ino truncated"),
                });
            }
            let v = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
            off += 4;
            u64::from(v)
        };
        out.push(DirEntry { name, ino, ftype });
    }
    Ok((parent, out))
}

// ---------------------------------------------------------------------------
// Directory block headers and CRC, mirroring `xfs_dir.go`
// ---------------------------------------------------------------------------

/// Renders the shared v3 directory block header, 48 bytes.
#[must_use]
pub fn encode_dir3_blk_hdr(magic: u32, blkno_bytes: u64, owner: u64, uuid: [u8; 16]) -> Vec<u8> {
    let mut b = vec![0u8; 48];
    put_be32(&mut b, 0x00, magic);
    // crc at 0x04 zeroed
    put_be64(&mut b, 0x08, blkno_bytes);
    // lsn at 0x10 =0
    b[0x18..0x28].copy_from_slice(&uuid);
    put_be64(&mut b, 0x28, owner);
    b
}

/// Finalizes a DIR3 block: CRC at offset 4 LE.
pub fn finalize_dir3_block(block: &mut [u8]) {
    let mut zeroed = block.to_vec();
    zeroed[4..8].copy_from_slice(&[0, 0, 0, 0]);
    let crc = crate::format::crc32c(&zeroed);
    put_le32(block, 4, crc);
}

/// Renders the XDD3/XDB3 header: 48-byte block header + bestfree[3] + pad, 64 bytes.
#[must_use]
pub fn encode_dir3_data_hdr(
    magic: u32,
    blkno_bytes: u64,
    owner: u64,
    uuid: [u8; 16],
    bestfree: [[u16; 2]; 3],
) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    let hdr = encode_dir3_blk_hdr(magic, blkno_bytes, owner, uuid);
    b[..48].copy_from_slice(&hdr);
    for (i, bf) in bestfree.iter().enumerate() {
        put_be16(&mut b, 0x30 + i * 4, bf[0]);
        put_be16(&mut b, 0x32 + i * 4, bf[1]);
    }
    // pad at 0x3c =0
    b
}

/// Finalizes a DA3 block: CRC at offset 12 LE.
pub fn finalize_da3_block(block: &mut [u8]) {
    let mut zeroed = block.to_vec();
    zeroed[12..16].copy_from_slice(&[0, 0, 0, 0]);
    let crc = crate::format::crc32c(&zeroed);
    put_le32(block, 12, crc);
}

// ---------------------------------------------------------------------------
// Data entry encoding, mirroring `encodeDirDataEntry` and `encodeDirDataUnused`
// ---------------------------------------------------------------------------

/// Renders one active data-block entry at `offset`.
#[must_use]
pub fn encode_dir_data_entry(entry: &DirEntry, offset: usize) -> Vec<u8> {
    let size = dir_data_entsize(entry.name.len());
    let mut b = vec![0u8; size];
    put_be64(&mut b, 0, entry.ino);
    b[8] = entry.name.len() as u8;
    b[9..9 + entry.name.len()].copy_from_slice(entry.name.as_bytes());
    b[9 + entry.name.len()] = entry.ftype;
    put_be16(&mut b, size - 2, offset as u16);
    b
}

/// Renders the free-space marker for a data block.
#[must_use]
pub fn encode_dir_data_unused(offset: usize, length: usize) -> Vec<u8> {
    let mut b = vec![0u8; length];
    put_be16(&mut b, 0, 0xffff);
    put_be16(&mut b, 2, length as u16);
    put_be16(&mut b, length - 2, offset as u16);
    b
}

// ---------------------------------------------------------------------------
// Packed data blocks, mirroring `packDirDataBlocks` and `finishDirDataBlock`
// ---------------------------------------------------------------------------

/// One packed XDD3 data block, mirroring `dirDataBlock`.
#[derive(Clone, Debug)]
pub struct DirDataBlock {
    /// 4 KiB buffer with CRC finalized.
    pub data: Vec<u8>,
    /// Bestfree entries.
    pub bestfree: [[u16; 2]; 3],
    /// Dblock index within the directory.
    pub firstdb: u64,
}

/// Packs entries into XDD3 data blocks, returning blocks and placements.
pub fn pack_dir_data_blocks(
    entries: &[DirEntry],
    owner: u64,
    uuid: [u8; 16],
    abs_block_base: u64,
) -> Result<(Vec<DirDataBlock>, Vec<DirPlacement>), XfsError> {
    let mut blocks: Vec<DirDataBlock> = Vec::new();
    let mut placements = vec![DirPlacement { db: 0, offset: 0 }; entries.len()];
    let mut cur = DirDataBlock {
        data: vec![0u8; BLOCK_SIZE],
        bestfree: [[0, 0]; 3],
        firstdb: 0,
    };
    let mut cur_index: usize = 0;
    let mut off: usize = 64;
    for (i, e) in entries.iter().enumerate() {
        let size = dir_data_entsize(e.name.len());
        if 64 + size > BLOCK_SIZE {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "directory entry {:?} does not fit a data block: encoded size {size} bytes",
                    e.name
                ),
            });
        }
        if off + size > BLOCK_SIZE {
            let finished = finish_dir_data_block(
                cur,
                cur_index,
                off,
                owner,
                uuid,
                abs_block_base,
                DIR3_DATA_MAGIC,
            );
            blocks.push(finished);
            cur = DirDataBlock {
                data: vec![0u8; BLOCK_SIZE],
                bestfree: [[0, 0]; 3],
                firstdb: 0,
            };
            cur_index += 1;
            off = 64;
        }
        let entry_bytes = encode_dir_data_entry(e, off);
        cur.data[off..off + size].copy_from_slice(&entry_bytes);
        placements[i] = DirPlacement {
            db: cur_index as u64,
            offset: off as u64,
        };
        off += size;
    }
    let finished = finish_dir_data_block(
        cur,
        cur_index,
        off,
        owner,
        uuid,
        abs_block_base,
        DIR3_DATA_MAGIC,
    );
    blocks.push(finished);
    Ok((blocks, placements))
}

fn finish_dir_data_block(
    mut b: DirDataBlock,
    index: usize,
    end_off: usize,
    owner: u64,
    uuid: [u8; 16],
    abs_block_base: u64,
    magic: u32,
) -> DirDataBlock {
    b.firstdb = index as u64;
    b.bestfree = [[0, 0]; 3];
    let free = BLOCK_SIZE - end_off;
    if free >= 8 {
        let unused = encode_dir_data_unused(end_off, free);
        b.data[end_off..].copy_from_slice(&unused);
        b.bestfree[0] = [end_off as u16, free as u16];
    }
    let blkno_bytes = (abs_block_base + index as u64) * 8;
    let hdr = encode_dir3_data_hdr(magic, blkno_bytes, owner, uuid, b.bestfree);
    b.data[..64].copy_from_slice(&hdr);
    finalize_dir3_block(&mut b.data);
    b
}

/// Extracts bestfree lengths from packed data blocks, mirroring `dirBestfrees`.
#[must_use]
pub fn dir_bestfrees(blocks: &[DirDataBlock]) -> Vec<u16> {
    blocks.iter().map(|b| b.bestfree[0][1]).collect()
}

// ---------------------------------------------------------------------------
// Leaf entries, bests and capacity
// ---------------------------------------------------------------------------

/// Maps entries to leaf entries sorted by hash, mirroring `leafEntriesFor`.
#[must_use]
pub fn leaf_entries_for(entries: &[DirEntry], placements: &[DirPlacement]) -> Vec<DirLeafEntry> {
    let mut out: Vec<DirLeafEntry> = entries
        .iter()
        .zip(placements.iter())
        .map(|(e, p)| DirLeafEntry {
            hash: dir_hash(&e.name),
            addr: ((p.db * BLOCK_SIZE as u64 + p.offset) >> DIR_ADDR_SHIFT) as u32,
        })
        .collect();
    out.sort_by_key(|e| e.hash);
    out
}

/// LEAF1 capacity: `(4096-64-4-2*ndata)/8`, may be negative.
#[must_use]
pub fn leaf1_capacity(ndata: usize) -> isize {
    let total = BLOCK_SIZE as isize - 64 - DIR_LEAF1_TAIL_RESERVE as isize - 2 * ndata as isize;
    total / 8
}

// ---------------------------------------------------------------------------
// Block-format single-block directory, mirroring `encodeDirBlockFormat`
// ---------------------------------------------------------------------------

/// Encodes a complete single-block XDB3 directory.
///
/// Returns an error when the directory does not fit one block.
pub fn encode_dir_block_format(
    entries: &[DirEntry],
    owner: u64,
    uuid: [u8; 16],
    abs_block: u64,
) -> Result<Vec<u8>, XfsError> {
    let mut b = vec![0u8; BLOCK_SIZE];
    let mut place = vec![0usize; entries.len()];
    let mut off = 64usize;
    for (i, e) in entries.iter().enumerate() {
        let pace = dir_data_entsize(e.name.len());
        if off + pace > BLOCK_SIZE {
            return Err(XfsError::InvalidGeometry {
                detail: "directory too big for shortform/block format".to_string(),
            });
        }
        let entry_bytes = encode_dir_data_entry(e, off);
        b[off..off + pace].copy_from_slice(&entry_bytes);
        place[i] = off;
        off += pace;
    }
    let data_end = off;
    // Sort indices by hash
    let mut sorted: Vec<(usize, u32)> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (i, dir_hash(&e.name)))
        .collect();
    sorted.sort_by_key(|a| a.1);
    let leaf_bytes = 8 * sorted.len();
    let leaf_start = BLOCK_SIZE - 8 - leaf_bytes;
    if leaf_start < data_end {
        return Err(XfsError::InvalidGeometry {
            detail: "directory too big for shortform/block format".to_string(),
        });
    }
    let mut bestfree = [[0u16; 2]; 3];
    if leaf_start - data_end >= 8 {
        let free_len = leaf_start - data_end;
        let unused = encode_dir_data_unused(data_end, free_len);
        b[data_end..leaf_start].copy_from_slice(&unused);
        bestfree[0] = [data_end as u16, free_len as u16];
    }
    for (i, (idx, hash)) in sorted.iter().enumerate() {
        let addr = (place[*idx] >> DIR_ADDR_SHIFT) as u32;
        put_be32(&mut b, leaf_start + i * 8, *hash);
        put_be32(&mut b, leaf_start + i * 8 + 4, addr);
    }
    let hdr = encode_dir3_data_hdr(DIR3_BLOCK_MAGIC, abs_block * 8, owner, uuid, bestfree);
    b[..64].copy_from_slice(&hdr);
    put_be32(&mut b, BLOCK_SIZE - 8, entries.len() as u32);
    put_be32(&mut b, BLOCK_SIZE - 4, 0);
    finalize_dir3_block(&mut b);
    Ok(b)
}

// ---------------------------------------------------------------------------
// Leaf blocks, mirroring `encodeDirLeafBlock`
// ---------------------------------------------------------------------------

/// Encodes a DA3 leaf block (LEAF1 or LEAFN).
#[allow(clippy::too_many_arguments, clippy::collapsible_if)]
pub fn encode_dir_leaf_block(
    entries: &[DirLeafEntry],
    blkno_bytes: u64,
    owner: u64,
    uuid: [u8; 16],
    forw: u32,
    back: u32,
    is_leaf1: bool,
    bests: Option<&[u16]>,
) -> Result<Vec<u8>, XfsError> {
    let mut tail = 0usize;
    if is_leaf1 {
        let n = bests.map(|b| b.len()).unwrap_or(0);
        tail = 4 + 2 * n;
    }
    if 64 + entries.len() * 8 + tail > BLOCK_SIZE {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "directory leaf block overflow: {} entries plus a {tail}-byte tail need {} bytes of one block",
                entries.len(),
                64 + entries.len() * 8 + tail
            ),
        });
    }
    let mut b = vec![0u8; BLOCK_SIZE];
    put_be32(&mut b, 0, forw);
    put_be32(&mut b, 4, back);
    if is_leaf1 {
        put_be16(&mut b, 8, DIR3_LEAF1_MAGIC);
    } else {
        put_be16(&mut b, 8, DIR3_LEAFN_MAGIC);
    }
    put_be16(&mut b, 10, 0);
    put_be64(&mut b, 16, blkno_bytes);
    // lsn 24 =0
    b[32..48].copy_from_slice(&uuid);
    put_be64(&mut b, 48, owner);
    put_be16(&mut b, 56, entries.len() as u16);
    put_be16(&mut b, 58, 0);
    put_be32(&mut b, 60, 0);
    for (i, e) in entries.iter().enumerate() {
        put_be32(&mut b, 64 + i * 8, e.hash);
        put_be32(&mut b, 64 + i * 8 + 4, e.addr);
    }
    if is_leaf1 {
        if let Some(bests) = bests {
            let base = BLOCK_SIZE - 4 - 2 * bests.len();
            for (i, v) in bests.iter().enumerate() {
                put_be16(&mut b, base + i * 2, *v);
            }
            put_be32(&mut b, BLOCK_SIZE - 4, bests.len() as u32);
        }
    }
    finalize_da3_block(&mut b);
    Ok(b)
}

// ---------------------------------------------------------------------------
// Free index blocks, mirroring `encodeDirFreeBlock`
// ---------------------------------------------------------------------------

/// Encodes an XDF3 free-index block.
pub fn encode_dir_free_block(
    firstdb: u32,
    bests: &[u16],
    blkno_bytes: u64,
    owner: u64,
    uuid: [u8; 16],
) -> Result<Vec<u8>, XfsError> {
    if bests.len() > DIR_FREE_BESTS_MAX {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "free index block overflow: {} bests exceed the {}-entry block",
                bests.len(),
                DIR_FREE_BESTS_MAX
            ),
        });
    }
    let mut b = vec![0u8; BLOCK_SIZE];
    put_be32(&mut b, 0, DIR3_FREE_MAGIC);
    put_be64(&mut b, 8, blkno_bytes);
    // lsn 16=0
    b[24..40].copy_from_slice(&uuid);
    put_be64(&mut b, 40, owner);
    put_be32(&mut b, 48, firstdb);
    put_be32(&mut b, 52, bests.len() as u32);
    put_be32(&mut b, 56, bests.len() as u32);
    put_be32(&mut b, 60, 0);
    for (i, v) in bests.iter().enumerate() {
        put_be16(&mut b, 64 + i * 2, *v);
    }
    finalize_dir3_block(&mut b);
    Ok(b)
}

// ---------------------------------------------------------------------------
// Node block, mirroring `encodeDirNodeBlock` (kept for completeness, but
// not used in task 5 — task 6 owns node btree). The function is still
// useful for threshold arithmetic validation.
// ---------------------------------------------------------------------------

/// Encodes a DA3 node block.
pub fn encode_dir_node_block(
    keys: &[DirLeafEntry],
    befores: &[u32],
    blkno_bytes: u64,
    owner: u64,
    uuid: [u8; 16],
    level: u16,
) -> Result<Vec<u8>, XfsError> {
    if 64 + keys.len() * 8 > BLOCK_SIZE {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "directory node block overflow: {} keys exceed one block",
                keys.len()
            ),
        });
    }
    let mut b = vec![0u8; BLOCK_SIZE];
    put_be16(&mut b, 8, DIR3_NODE_MAGIC);
    put_be16(&mut b, 10, 0);
    put_be64(&mut b, 16, blkno_bytes);
    b[32..48].copy_from_slice(&uuid);
    put_be64(&mut b, 48, owner);
    put_be16(&mut b, 56, keys.len() as u16);
    put_be16(&mut b, 58, level);
    put_be32(&mut b, 60, 0);
    for i in 0..keys.len() {
        put_be32(&mut b, 64 + i * 8, keys[i].hash);
        put_be32(&mut b, 64 + i * 8 + 4, befores[i]);
    }
    finalize_da3_block(&mut b);
    Ok(b)
}

// ---------------------------------------------------------------------------
// Even leaf splits, mirroring `splitLeafEven`
// ---------------------------------------------------------------------------

/// Splits `entries` (already hash-sorted) into `n` even chunks.
#[must_use]
pub fn split_leaf_even(entries: Vec<DirLeafEntry>, n: usize) -> Vec<Vec<DirLeafEntry>> {
    let n = if n == 0 { 1 } else { n };
    let base = entries.len() / n;
    let rem = entries.len() % n;
    let mut chunks: Vec<Vec<DirLeafEntry>> = Vec::with_capacity(n);
    let mut off = 0usize;
    for i in 0..n {
        let mut sz = base;
        if i < rem {
            sz += 1;
        }
        let chunk = entries[off..off + sz].to_vec();
        chunks.push(chunk);
        off += sz;
    }
    chunks
}

// ---------------------------------------------------------------------------
// Threshold helper, mirroring `layoutDir` shortform vs block vs leaf logic
// ---------------------------------------------------------------------------

/// Directory format choice, mirroring the Go `layoutDir` thresholds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirFormatChoice {
    /// Fits in the inode's data fork as shortform.
    Shortform,
    /// Fits in a single XDB3 block.
    Block,
    /// Needs LEAF1 (multi-block data + single leaf).
    Leaf,
    /// Needs NODE (multi-leaf + free index beyond leaf1 capacity).
    Node,
}

/// Chooses the format for `full_entries` given `fork_bytes` and `uuid`/`owner`.
///
/// Mirrors `layoutDir` threshold arithmetic without allocation: shortform
/// check via `sf.len() <= fork`, block via `encode_dir_block_format` with
/// absolute base 0, leaf via `leaf1_capacity`. Callers that need real
/// block numbers replace the `0` base with the allocator's result.
#[must_use]
pub fn choose_dir_format(
    sf_entries: &[DirEntry],
    full_entries: &[DirEntry],
    parent: u64,
    fork_bytes: usize,
    owner: u64,
    uuid: [u8; 16],
) -> DirFormatChoice {
    let sf = encode_shortform_dir(sf_entries, parent);
    if sf.len() <= fork_bytes {
        return DirFormatChoice::Shortform;
    }
    if encode_dir_block_format(full_entries, owner, uuid, 0).is_ok() {
        return DirFormatChoice::Block;
    }
    // Count data blocks via size pass
    let packed = pack_dir_data_blocks(full_entries, owner, uuid, 0);
    if let Ok((blocks, _)) = packed {
        let ndata = blocks.len();
        let n_ent = full_entries.len();
        let c = leaf1_capacity(ndata);
        if c > 0 && (n_ent as isize) <= c {
            return DirFormatChoice::Leaf;
        }
    }
    DirFormatChoice::Node
}

// ---------------------------------------------------------------------------
// Helpers for directory entry lists, mirroring `dirEntryLists`
// ---------------------------------------------------------------------------

/// Builds the SF list (children only) and full list (`.`, `..`, children)
/// for a directory given its children and parent inode.
#[must_use]
pub fn dir_entry_lists(
    children: &[DirEntry],
    self_ino: u64,
    parent_ino: u64,
) -> (Vec<DirEntry>, Vec<DirEntry>) {
    let sf_entries = children.to_vec();
    let mut full = Vec::with_capacity(2 + children.len());
    full.push(DirEntry {
        name: ".".to_string(),
        ino: self_ino,
        ftype: crate::format::FT_DIR,
    });
    full.push(DirEntry {
        name: "..".to_string(),
        ino: parent_ino,
        ftype: crate::format::FT_DIR,
    });
    full.extend(sf_entries.clone());
    (sf_entries, full)
}

// ---------------------------------------------------------------------------
// Tests — ports of Go `xfs_test.go` directory assertions
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::plan::plan;
    use crate::spec::{DirSpec, EntrySpec, FileSpec, XfsSpec};
    use std::collections::BTreeMap;

    fn uuid() -> uuid::Uuid {
        uuid::Uuid::parse_str("12345678-1234-4abc-8def-1234567890ab").unwrap()
    }

    fn verify_dir3_crc(block: &[u8]) -> bool {
        let stored = u32::from_le_bytes(block[4..8].try_into().unwrap());
        let mut zeroed = block.to_vec();
        zeroed[4..8].copy_from_slice(&[0, 0, 0, 0]);
        crate::format::crc32c(&zeroed) == stored
    }

    fn verify_da3_crc(block: &[u8]) -> bool {
        let stored = u32::from_le_bytes(block[12..16].try_into().unwrap());
        let mut zeroed = block.to_vec();
        zeroed[12..16].copy_from_slice(&[0, 0, 0, 0]);
        crate::format::crc32c(&zeroed) == stored
    }

    #[test]
    fn shortform_dir_basic() {
        // Port of `TestXFSImageShortformDir` :348 — `/etc` with 2 entries is shortform LOCAL
        let entries = vec![
            EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/etc", 0o750, 0, 1000)),
            EntrySpec::File(FileSpec::new(
                "/etc/passwd",
                0o640,
                0,
                1000,
                b"root:x:0:0:root:/root:/bin/bash\n".to_vec(),
            )),
            EntrySpec::File(FileSpec::new(
                "/etc/hostname",
                0o644,
                0,
                0,
                b"testbox\n".to_vec(),
            )),
        ];
        let spec = XfsSpec::new(64 * 1024 * 1024, uuid(), entries);
        let planned = plan(&spec).expect("plan");
        let root_ino = planned.by_path["/"];
        // For /etc, children are passwd and hostname
        let sf_entries = vec![
            DirEntry {
                name: "passwd".to_string(),
                ino: planned.by_path["/etc/passwd"],
                ftype: crate::format::FT_REG_FILE,
            },
            DirEntry {
                name: "hostname".to_string(),
                ino: planned.by_path["/etc/hostname"],
                ftype: crate::format::FT_REG_FILE,
            },
        ];
        let sf = encode_shortform_dir(&sf_entries, root_ino);
        assert!(!sf.is_empty(), "shortform payload must be non-empty");
        // Fork with xattr security.selinux still fits
        let mut xattrs = BTreeMap::new();
        xattrs.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0".to_vec(),
        );
        let fork = crate::plan::data_fork_bytes(&xattrs).expect("fork");
        assert!(
            sf.len() <= fork,
            "shortform with xattr must fit fork: {} <= {fork}",
            sf.len()
        );
        // Decode round-trip
        let (parent, decoded) = decode_shortform_dir(&sf).expect("decode");
        assert_eq!(parent, root_ino);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].name, "passwd");
        // Threshold choice is shortform
        let full = {
            let mut v = vec![
                DirEntry {
                    name: ".".to_string(),
                    ino: planned.by_path["/etc"],
                    ftype: crate::format::FT_DIR,
                },
                DirEntry {
                    name: "..".to_string(),
                    ino: root_ino,
                    ftype: crate::format::FT_DIR,
                },
            ];
            v.extend(sf_entries.clone());
            v
        };
        let choice = choose_dir_format(
            &sf_entries,
            &full,
            root_ino,
            fork,
            planned.by_path["/etc"],
            *uuid().as_bytes(),
        );
        assert_eq!(
            choice,
            DirFormatChoice::Shortform,
            "etc should be shortform"
        );
    }

    #[test]
    fn empty_dir_shortform() {
        // Port of `TestXFSImageEmptyDir` :367 — `/empty` has no children, still shortform
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Dir(DirSpec::new("/empty", 0o755, 0, 0)),
            ],
        );
        let planned = plan(&spec).expect("plan");
        let empty_ino = planned.by_path["/empty"];
        let parent = planned.by_path["/"];
        let sf = encode_shortform_dir(&[], parent);
        assert_eq!(sf[0], 0, "empty dir count 0");
        assert!(sf.len() >= 6, "empty dir payload at least 6 bytes");
        // Verify it fits fork without xattrs
        let fork = crate::plan::data_fork_bytes(&BTreeMap::new()).expect("fork");
        assert!(sf.len() <= fork);
        let choice = choose_dir_format(
            &[],
            &[
                DirEntry {
                    name: ".".to_string(),
                    ino: empty_ino,
                    ftype: crate::format::FT_DIR,
                },
                DirEntry {
                    name: "..".to_string(),
                    ino: parent,
                    ftype: crate::format::FT_DIR,
                },
            ],
            parent,
            fork,
            empty_ino,
            *uuid().as_bytes(),
        );
        assert_eq!(choice, DirFormatChoice::Shortform);
    }

    #[test]
    fn block_format_dir() {
        // Port of `TestXFSImageBlockFormatDir` :309 — 40 entries fits block XDB3
        let mut entries = vec![
            EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/many", 0o755, 0, 0)),
        ];
        for i in 0..40 {
            entries.push(EntrySpec::File(FileSpec::new(
                format!("/many/file{i:02}"),
                0o644,
                0,
                0,
                b"content".to_vec(),
            )));
        }
        let spec = XfsSpec::new(64 * 1024 * 1024, uuid(), entries);
        let planned = plan(&spec).expect("plan");
        let many_ino = planned.by_path["/many"];
        let root_ino = planned.by_path["/"];
        let mut full = vec![
            DirEntry {
                name: ".".to_string(),
                ino: many_ino,
                ftype: crate::format::FT_DIR,
            },
            DirEntry {
                name: "..".to_string(),
                ino: root_ino,
                ftype: crate::format::FT_DIR,
            },
        ];
        for i in 0..40 {
            full.push(DirEntry {
                name: format!("file{i:02}"),
                ino: 1000 + i as u64,
                ftype: crate::format::FT_REG_FILE,
            });
        }
        let block = encode_dir_block_format(&full, many_ino, *uuid().as_bytes(), 100)
            .expect("block format should fit 40 entries");
        assert_eq!(block.len(), 4096, "block is 4096 bytes");
        let magic = u32::from_be_bytes(block[0..4].try_into().unwrap());
        assert_eq!(magic, crate::format::DIR3_BLOCK_MAGIC, "XDB3 magic");
        assert!(verify_dir3_crc(&block), "XDB3 CRC");
        // Choice should be Block, not Shortform
        // SF entries are 40 files
        let sf_entries: Vec<DirEntry> = (0..40)
            .map(|i| DirEntry {
                name: format!("file{i:02}"),
                ino: 1000 + i as u64,
                ftype: crate::format::FT_REG_FILE,
            })
            .collect();
        let fork = crate::plan::data_fork_bytes(&BTreeMap::new()).expect("fork");
        let choice = choose_dir_format(
            &sf_entries,
            &full,
            root_ino,
            fork,
            many_ino,
            *uuid().as_bytes(),
        );
        assert_eq!(
            choice,
            DirFormatChoice::Block,
            "40 entries should be block format"
        );
    }

    #[test]
    fn pack_dir_data_blocks_rejects_oversize_entry() {
        // Port of `TestPackDirDataBlocksRejectsOversizeEntry` :756
        let entries = vec![DirEntry {
            name: "x".repeat(5000),
            ino: 1,
            ftype: crate::format::FT_REG_FILE,
        }];
        let err = pack_dir_data_blocks(&entries, 1, *uuid().as_bytes(), 0)
            .expect_err("oversize must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("does not fit") || msg.contains("fit"),
            "error must mention fit, got {msg}"
        );
    }

    #[test]
    fn leaf_format_dir() {
        // Port of leaf case of `TestXFSImageNodeFormatDir` :253 — many entries need leaf
        let mut entries = vec![
            EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr/bin", 0o755, 0, 0)),
        ];
        for i in 0..200 {
            entries.push(EntrySpec::File(FileSpec::new(
                format!("/usr/bin/file{i:04}"),
                0o644,
                0,
                0,
                b"content".to_vec(),
            )));
        }
        let spec = XfsSpec::new(64 * 1024 * 1024, uuid(), entries);
        let planned = plan(&spec).expect("plan");
        let bin_ino = planned.by_path["/usr/bin"];
        let usr_ino = planned.by_path["/usr"];
        let mut full = vec![
            DirEntry {
                name: ".".to_string(),
                ino: bin_ino,
                ftype: crate::format::FT_DIR,
            },
            DirEntry {
                name: "..".to_string(),
                ino: usr_ino,
                ftype: crate::format::FT_DIR,
            },
        ];
        for i in 0..200 {
            full.push(DirEntry {
                name: format!("file{i:04}"),
                ino: 1000 + i as u64,
                ftype: crate::format::FT_REG_FILE,
            });
        }
        let (blocks, placements) =
            pack_dir_data_blocks(&full, bin_ino, *uuid().as_bytes(), 50).expect("pack leaf data");
        assert!(!blocks.is_empty(), "leaf needs data blocks");
        // Verify data block CRCs and headers
        for b in &blocks {
            assert!(verify_dir3_crc(&b.data), "XDD3 CRC");
            let magic = u32::from_be_bytes(b.data[0..4].try_into().unwrap());
            assert_eq!(magic, crate::format::DIR3_DATA_MAGIC, "XDD3 magic");
        }
        let leaf_entries = leaf_entries_for(&full, &placements);
        for w in leaf_entries.windows(2) {
            assert!(w[0].hash <= w[1].hash, "leaf entries sorted by hash");
        }
        let ndata = blocks.len();
        let cap = leaf1_capacity(ndata);
        assert!(cap > 0, "leaf1 capacity positive for {ndata} data blocks");
        assert!((full.len() as isize) <= cap, "200+2 entries fits leaf1");
        let bests = dir_bestfrees(&blocks);
        let leaf = encode_dir_leaf_block(
            &leaf_entries,
            100 * 8,
            bin_ino,
            *uuid().as_bytes(),
            0,
            0,
            true,
            Some(&bests),
        )
        .expect("leaf1 encode");
        assert_eq!(leaf.len(), 4096);
        let magic = u16::from_be_bytes(leaf[8..10].try_into().unwrap());
        assert_eq!(magic, crate::format::DIR3_LEAF1_MAGIC, "leaf1 magic");
        assert!(verify_da3_crc(&leaf), "leaf1 CRC");
        // Free index
        let free_block = encode_dir_free_block(0, &bests, 200 * 8, bin_ino, *uuid().as_bytes())
            .expect("free block");
        assert_eq!(free_block.len(), 4096);
        let fmagic = u32::from_be_bytes(free_block[0..4].try_into().unwrap());
        assert_eq!(fmagic, crate::format::DIR3_FREE_MAGIC);
        assert!(verify_dir3_crc(&free_block), "free CRC");
        // Check bests mapping: free block firstdb 0 covers 0..2016, etc.
        let firstdb = u32::from_be_bytes(free_block[48..52].try_into().unwrap());
        assert_eq!(firstdb, 0);
        // Choice should be Leaf
        let sf_entries: Vec<DirEntry> = (0..200)
            .map(|i| DirEntry {
                name: format!("file{i:04}"),
                ino: 1000 + i as u64,
                ftype: crate::format::FT_REG_FILE,
            })
            .collect();
        let fork = crate::plan::data_fork_bytes(&BTreeMap::new()).expect("fork");
        let choice = choose_dir_format(
            &sf_entries,
            &full,
            usr_ino,
            fork,
            bin_ino,
            *uuid().as_bytes(),
        );
        assert_eq!(choice, DirFormatChoice::Leaf, "200 entries should be leaf");
    }

    #[test]
    fn threshold_shortform_block_boundary() {
        // Pin shortform/block threshold: find n where sf just fits vs just exceeds
        let root_ino = 128u64;
        let fork = crate::plan::data_fork_bytes(&BTreeMap::new()).expect("fork");
        // With 8-byte names like "file000", sf_entsize = 8+4+4=16 for 4-byte ino
        // Start with small names to get precise threshold
        let make_entries = |n: usize| {
            (0..n)
                .map(|i| DirEntry {
                    name: format!("f{i:03}"),
                    ino: 1000 + i as u64,
                    ftype: crate::format::FT_REG_FILE,
                })
                .collect::<Vec<_>>()
        };
        // Find threshold by brute force: sf_size <= fork vs > fork
        let mut threshold = None;
        for n in 0..100 {
            let sf = make_entries(n);
            let sz = encode_shortform_dir(&sf, root_ino).len();
            if sz > fork {
                threshold = Some(n);
                break;
            }
        }
        let thr = threshold.expect("threshold must exist within 100");
        // n-1 should be shortform, n should be block
        let sf_prev = make_entries(thr - 1);
        let full_prev: Vec<DirEntry> = {
            let mut v = vec![
                DirEntry {
                    name: ".".to_string(),
                    ino: 100,
                    ftype: crate::format::FT_DIR,
                },
                DirEntry {
                    name: "..".to_string(),
                    ino: root_ino,
                    ftype: crate::format::FT_DIR,
                },
            ];
            v.extend(sf_prev.clone());
            v
        };
        let c_prev = choose_dir_format(
            &sf_prev,
            &full_prev,
            root_ino,
            fork,
            100,
            *uuid().as_bytes(),
        );
        assert_eq!(
            c_prev,
            DirFormatChoice::Shortform,
            "threshold-1 should be shortform"
        );

        let sf_thr = make_entries(thr);
        let full_thr: Vec<DirEntry> = {
            let mut v = vec![
                DirEntry {
                    name: ".".to_string(),
                    ino: 100,
                    ftype: crate::format::FT_DIR,
                },
                DirEntry {
                    name: "..".to_string(),
                    ino: root_ino,
                    ftype: crate::format::FT_DIR,
                },
            ];
            v.extend(sf_thr.clone());
            v
        };
        let c_thr = choose_dir_format(&sf_thr, &full_thr, root_ino, fork, 100, *uuid().as_bytes());
        assert_eq!(c_thr, DirFormatChoice::Block, "threshold should be block");
    }

    #[test]
    fn threshold_block_leaf_boundary() {
        // Pin block/leaf threshold: block fits up to some n, beyond needs leaf
        let owner = 200u64;
        let root_ino = 128u64;
        // Use small names to maximize block packing; test up to ~200 entries
        let make_full = |n: usize| {
            let mut v = vec![
                DirEntry {
                    name: ".".to_string(),
                    ino: owner,
                    ftype: crate::format::FT_DIR,
                },
                DirEntry {
                    name: "..".to_string(),
                    ino: root_ino,
                    ftype: crate::format::FT_DIR,
                },
            ];
            for i in 0..n {
                v.push(DirEntry {
                    name: format!("file{i:04}"),
                    ino: 1000 + i as u64,
                    ftype: crate::format::FT_REG_FILE,
                });
            }
            v
        };
        // Find smallest n where block no longer fits
        let mut thr = None;
        for n in 0..500 {
            let full = make_full(n);
            if encode_dir_block_format(&full, owner, *uuid().as_bytes(), 0).is_err() {
                thr = Some(n);
                break;
            }
        }
        let thr = thr.expect("block/leaf threshold must exist");
        // thr-1 fits block, thr is leaf
        let fork = crate::plan::data_fork_bytes(&BTreeMap::new()).expect("fork");
        let sf_prev: Vec<DirEntry> = (0..thr - 1)
            .map(|i| DirEntry {
                name: format!("file{i:04}"),
                ino: 1000 + i as u64,
                ftype: crate::format::FT_REG_FILE,
            })
            .collect();
        let full_prev = make_full(thr - 1);
        let c_prev = choose_dir_format(
            &sf_prev,
            &full_prev,
            root_ino,
            fork,
            owner,
            *uuid().as_bytes(),
        );
        assert_eq!(
            c_prev,
            DirFormatChoice::Block,
            "block threshold-1 should be block"
        );

        let sf_thr: Vec<DirEntry> = (0..thr)
            .map(|i| DirEntry {
                name: format!("file{i:04}"),
                ino: 1000 + i as u64,
                ftype: crate::format::FT_REG_FILE,
            })
            .collect();
        let full_thr = make_full(thr);
        let c_thr = choose_dir_format(
            &sf_thr,
            &full_thr,
            root_ino,
            fork,
            owner,
            *uuid().as_bytes(),
        );
        assert_eq!(
            c_thr,
            DirFormatChoice::Leaf,
            "block threshold should be leaf"
        );
    }

    #[test]
    fn shortform_with_xattr_coexistence() {
        // Binding requirement: directory carrying xattrs (security.selinux) proves attr fork coexists with shortform data fork
        let mut xattrs = BTreeMap::new();
        xattrs.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0".to_vec(),
        );
        let fork = crate::plan::data_fork_bytes(&xattrs).expect("fork with selinux");
        // /etc with 2 entries and selinux xattr
        let sf_entries = vec![
            DirEntry {
                name: "passwd".to_string(),
                ino: 131,
                ftype: crate::format::FT_REG_FILE,
            },
            DirEntry {
                name: "hostname".to_string(),
                ino: 132,
                ftype: crate::format::FT_REG_FILE,
            },
        ];
        let sf = encode_shortform_dir(&sf_entries, 128);
        assert!(sf.len() <= fork, "shortform with selinux xattr must fit");
        // Simulate inode encoding: data fork local + attr fork tail
        let params = crate::inode::InodeParams {
            path: "/etc".to_string(),
            ino: 131,
            mode: crate::inode::st_mode_for_entry(true, false, 0o750),
            nlink: 2,
            uid: 0,
            gid: 1000,
            format: crate::format::FMT_LOCAL,
            size: sf.len() as u64,
            nblocks: 0,
            extents: vec![],
            local_data: sf.clone(),
            xattrs: xattrs.clone(),
        };
        let bytes = crate::inode::encode_inode(&params, uuid()).expect("dir with xattr encode");
        // Verify inode CRC
        {
            let stored = u32::from_le_bytes(
                bytes[crate::format::INODE_CRC_OFFSET..crate::format::INODE_CRC_OFFSET + 4]
                    .try_into()
                    .unwrap(),
            );
            let mut zeroed = bytes;
            zeroed[crate::format::INODE_CRC_OFFSET..crate::format::INODE_CRC_OFFSET + 4]
                .copy_from_slice(&[0, 0, 0, 0]);
            assert_eq!(crate::format::crc32c(&zeroed), stored, "dir inode CRC");
        }
        // Verify attr fork at tail still present
        let forkoff = bytes[0x52];
        assert_ne!(forkoff, 0, "forkoff nonzero with xattr");
        // Data fork contains sf
        let data_fork =
            &bytes[crate::format::DATA_FORK_OFFSET..crate::format::DATA_FORK_OFFSET + sf.len()];
        assert_eq!(data_fork, sf.as_slice(), "shortform payload in data fork");
    }

    #[test]
    fn dir_addr_shift_is_3() {
        assert_eq!(
            crate::format::DIR_ADDR_SHIFT,
            3,
            "dir addr shift 3 (8-byte units)"
        );
        // Verify address encoding: (db*4096+offset)>>3
        let p = DirPlacement { db: 1, offset: 64 };
        let addr = ((p.db * BLOCK_SIZE as u64 + p.offset) >> DIR_ADDR_SHIFT) as u32;
        assert_eq!(addr, (4096 + 64) >> 3);
    }

    #[test]
    fn split_leaf_even_determinism() {
        // Even leaf splits are deterministic and even
        let entries: Vec<DirLeafEntry> =
            (0..10).map(|i| DirLeafEntry { hash: i, addr: i }).collect();
        let chunks = split_leaf_even(entries.clone(), 3);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), 4); // 10/3=3 rem1 => 4,3,3
        assert_eq!(chunks[1].len(), 3);
        assert_eq!(chunks[2].len(), 3);
        // Reconstruct preserves order and hash stability
        let mut flat: Vec<DirLeafEntry> = Vec::new();
        for c in chunks {
            flat.extend(c);
        }
        assert_eq!(flat, entries);
    }

    #[test]
    fn bests_free_index_tracks_free_space() {
        // Bests free index tracks free space in data blocks
        let entries = vec![
            DirEntry {
                name: "a".to_string(),
                ino: 1,
                ftype: crate::format::FT_REG_FILE,
            },
            DirEntry {
                name: "b".to_string(),
                ino: 2,
                ftype: crate::format::FT_REG_FILE,
            },
        ];
        let (blocks, _) = pack_dir_data_blocks(&entries, 100, *uuid().as_bytes(), 0).expect("pack");
        assert_eq!(blocks.len(), 1);
        let bests = dir_bestfrees(&blocks);
        assert_eq!(bests.len(), 1);
        // Free space = 4096 - (64 + 2*entsize("a".len()=1 => (1+12+7)&!7=16) ) => 4096-96=4000
        let expected_free = BLOCK_SIZE - 64 - 2 * dir_data_entsize(1);
        assert_eq!(bests[0] as usize, expected_free);
        // Free block header firstdb ==0*k*DIR_FREE_BESTS_MAX
        let free_block =
            encode_dir_free_block(0, &bests, 0, 100, *uuid().as_bytes()).expect("free");
        let firstdb = u32::from_be_bytes(free_block[48..52].try_into().unwrap());
        assert_eq!(firstdb, 0);
    }
}

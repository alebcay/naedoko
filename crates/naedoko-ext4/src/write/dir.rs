//! The directory materializer: linear and indexed layouts.

use crate::write::inode::InodeTable;
use crate::{Ext4Error, Inode};

/// Aligns `value` up to `align`, which must be a power of two.
fn align_up(value: usize, align: usize) -> Result<usize, Ext4Error> {
    let mask = align.checked_sub(1).ok_or(Ext4Error::BadGeometry)?;
    let add = value.checked_add(mask).ok_or(Ext4Error::BadGeometry)?;
    Ok(add & !mask)
}

/// Returns the base `rec_len` for a name of `name_len` bytes.
fn base_rec_len(name_len: usize) -> Result<usize, Ext4Error> {
    let base = 8usize.checked_add(name_len).ok_or(Ext4Error::BadGeometry)?;
    align_up(base, 4)
}

/// Returns the file-type code for a child inode's mode.
fn file_type_for_mode(mode: u16) -> u8 {
    match mode & 0xF000 {
        0x4000 => 2,
        0x8000 => 1,
        0xA000 => 7,
        _ => 0,
    }
}

/// Reads the i_mode at 0x00 from a buffered inode record.
fn mode_from_record(record: &[u8]) -> Result<u16, Ext4Error> {
    let bytes: [u8; 2] = record
        .get(0x00..0x02)
        .ok_or(Ext4Error::BadGeometry)?
        .try_into()
        .map_err(|_| Ext4Error::BadGeometry)?;
    Ok(u16::from_le_bytes(bytes))
}

/// Returns the leaf block capacity: block size minus the checksum tail when on.
fn leaf_capacity(block_size: u32, metadata_csum: bool) -> Result<usize, Ext4Error> {
    let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
    if metadata_csum {
        bs.checked_sub(crate::dir::TAIL_SIZE)
            .ok_or(Ext4Error::BadGeometry)
    } else {
        Ok(bs)
    }
}

/// Returns the dx_root entry capacity: the block less dot, dotdot, info and tail.
fn root_capacity(block_size: u32, metadata_csum: bool) -> Result<usize, Ext4Error> {
    let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
    let mut space = bs
        .checked_sub(2 * usize::from(crate::dir::DX_DOT_REC_LEN))
        .ok_or(Ext4Error::BadGeometry)?;
    space = space.checked_sub(8).ok_or(Ext4Error::BadGeometry)?;
    if metadata_csum {
        space = space
            .checked_sub(crate::dir::DX_TAIL_SIZE)
            .ok_or(Ext4Error::BadGeometry)?;
    }
    space
        .checked_div(crate::dir::DX_ENTRY_SIZE)
        .ok_or(Ext4Error::BadGeometry)
}

/// Builds the directory blocks for `dir_ino`.
///
/// The children are in `children` (name to inode), ordered bytewise
/// by the BTreeMap. The parent is `parent_ino`. The blocks are sized
/// to `block_size` and carry checksum tails when `metadata_csum` is
/// on. A directory whose entries exceed one data block gets a
/// `dx_root`; smaller directories stay linear.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_blocks(
    dir_ino: Inode,
    parent_ino: Inode,
    children: &std::collections::BTreeMap<Vec<u8>, Inode>,
    inodes: &InodeTable,
    block_size: u32,
    metadata_csum: bool,
    checksum_seed: u32,
    hash_seed: &[u32; 4],
) -> Result<Vec<Vec<u8>>, Ext4Error> {
    // Check whether entries exceed one data block.
    let leaf_cap = leaf_capacity(block_size, metadata_csum)?;
    let mut total = 0usize;
    total = total
        .checked_add(base_rec_len(1)?)
        .ok_or(Ext4Error::BadGeometry)?;
    total = total
        .checked_add(base_rec_len(2)?)
        .ok_or(Ext4Error::BadGeometry)?;
    for (name, child_ino) in children {
        let record = inodes.get(*child_ino).ok_or(Ext4Error::BadGeometry)?;
        let _mode = mode_from_record(record)?;
        let base_len = base_rec_len(name.len())?;
        total = total.checked_add(base_len).ok_or(Ext4Error::BadGeometry)?;
    }
    if total <= leaf_cap {
        return build_linear(
            dir_ino,
            parent_ino,
            children,
            inodes,
            block_size,
            metadata_csum,
            checksum_seed,
        );
    }

    // Indexed path: need to hash children and pack into leaves.
    build_indexed(
        dir_ino,
        parent_ino,
        children,
        inodes,
        block_size,
        metadata_csum,
        checksum_seed,
        hash_seed,
    )
}

/// Builds a linear directory.
fn build_linear(
    dir_ino: Inode,
    parent_ino: Inode,
    children: &std::collections::BTreeMap<Vec<u8>, Inode>,
    inodes: &InodeTable,
    block_size: u32,
    metadata_csum: bool,
    checksum_seed: u32,
) -> Result<Vec<Vec<u8>>, Ext4Error> {
    struct Entry {
        name: Vec<u8>,
        ino: u32,
        file_type: u8,
        base_len: usize,
    }
    let mut entries: Vec<Entry> = Vec::new();
    entries.push(Entry {
        name: b".".to_vec(),
        ino: dir_ino.0,
        file_type: 2,
        base_len: base_rec_len(1)?,
    });
    entries.push(Entry {
        name: b"..".to_vec(),
        ino: parent_ino.0,
        file_type: 2,
        base_len: base_rec_len(2)?,
    });
    for (name, child_ino) in children {
        let record = inodes.get(*child_ino).ok_or(Ext4Error::BadGeometry)?;
        let mode = mode_from_record(record)?;
        let ft = file_type_for_mode(mode);
        let base_len = base_rec_len(name.len())?;
        entries.push(Entry {
            name: name.clone(),
            ino: child_ino.0,
            file_type: ft,
            base_len,
        });
    }
    let capacity = leaf_capacity(block_size, metadata_csum)?;
    let mut blocks_entries: Vec<Vec<Entry>> = Vec::new();
    let mut idx = 0usize;
    while idx < entries.len() {
        let mut sum = 0usize;
        let mut count = 0usize;
        while idx + count < entries.len() {
            let next = sum
                .checked_add(entries[idx + count].base_len)
                .ok_or(Ext4Error::BadGeometry)?;
            if next > capacity {
                break;
            }
            sum = next;
            count = count.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
        }
        if count == 0 {
            return Err(Ext4Error::BadGeometry);
        }
        let mut chunk = Vec::with_capacity(count);
        for i in 0..count {
            let e = &entries[idx + i];
            chunk.push(Entry {
                name: e.name.clone(),
                ino: e.ino,
                file_type: e.file_type,
                base_len: e.base_len,
            });
        }
        blocks_entries.push(chunk);
        idx = idx.checked_add(count).ok_or(Ext4Error::BadGeometry)?;
    }
    let mut out_blocks: Vec<Vec<u8>> = Vec::new();
    for block_entries in blocks_entries {
        let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
        let mut block = vec![0u8; bs];
        let sum_base: usize = block_entries
            .iter()
            .map(|e| e.base_len)
            .try_fold(0usize, |acc, v| {
                acc.checked_add(v).ok_or(Ext4Error::BadGeometry)
            })?;
        let slack = capacity
            .checked_sub(sum_base)
            .ok_or(Ext4Error::BadGeometry)?;
        let mut offset = 0usize;
        for (i, entry) in block_entries.iter().enumerate() {
            let is_last = i + 1 == block_entries.len();
            let rec_len = if is_last {
                entry
                    .base_len
                    .checked_add(slack)
                    .ok_or(Ext4Error::BadGeometry)?
            } else {
                entry.base_len
            };
            let ino_bytes = entry.ino.to_le_bytes();
            block
                .get_mut(offset..offset + 4)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&ino_bytes);
            let rec_bytes = (rec_len as u16).to_le_bytes();
            block
                .get_mut(offset + 4..offset + 6)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&rec_bytes);
            block[offset + 6] = entry.name.len() as u8;
            block[offset + 7] = entry.file_type;
            let name_at = offset.checked_add(8).ok_or(Ext4Error::BadGeometry)?;
            let name_end = name_at
                .checked_add(entry.name.len())
                .ok_or(Ext4Error::BadGeometry)?;
            block
                .get_mut(name_at..name_end)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&entry.name);
            offset = offset.checked_add(rec_len).ok_or(Ext4Error::BadGeometry)?;
        }
        if metadata_csum {
            let tail_at = capacity;
            let mut seed = crate::csum::crc32c(checksum_seed, &dir_ino.0.to_le_bytes());
            seed = crate::csum::crc32c(seed, &0u32.to_le_bytes());
            let csum = crate::csum::crc32c(seed, &block[..tail_at]);
            block
                .get_mut(tail_at..tail_at + 4)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&0u32.to_le_bytes());
            block
                .get_mut(tail_at + 4..tail_at + 6)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&crate::dir::TAIL_REC_LEN.to_le_bytes());
            block[tail_at + 6] = 0;
            block[tail_at + 7] = crate::dir::TAIL_FILE_TYPE;
            block
                .get_mut(tail_at + 8..tail_at + 12)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&csum.to_le_bytes());
        }
        out_blocks.push(block);
    }
    Ok(out_blocks)
}

/// Builds an indexed directory.
#[allow(clippy::too_many_arguments)]
fn build_indexed(
    dir_ino: Inode,
    parent_ino: Inode,
    children: &std::collections::BTreeMap<Vec<u8>, Inode>,
    inodes: &InodeTable,
    block_size: u32,
    metadata_csum: bool,
    checksum_seed: u32,
    hash_seed: &[u32; 4],
) -> Result<Vec<Vec<u8>>, Ext4Error> {
    struct HashedEntry {
        name: Vec<u8>,
        ino: u32,
        file_type: u8,
        base_len: usize,
        major: u32,
    }
    let mut hashed: Vec<HashedEntry> = Vec::new();
    for (name, child_ino) in children {
        let record = inodes.get(*child_ino).ok_or(Ext4Error::BadGeometry)?;
        let mode = mode_from_record(record)?;
        let ft = file_type_for_mode(mode);
        let base_len = base_rec_len(name.len())?;
        let (major, _) = crate::write::dirhash::dirhash(name, hash_seed);
        hashed.push(HashedEntry {
            name: name.clone(),
            ino: child_ino.0,
            file_type: ft,
            base_len,
            major,
        });
    }
    hashed.sort_by(|a, b| a.major.cmp(&b.major).then_with(|| a.name.cmp(&b.name)));

    // Group by major.
    let mut groups: Vec<Vec<HashedEntry>> = Vec::new();
    let mut cur: Vec<HashedEntry> = Vec::new();
    let mut cur_major: Option<u32> = None;
    for entry in hashed {
        if cur_major != Some(entry.major) {
            if !cur.is_empty() {
                groups.push(cur);
                cur = Vec::new();
            }
            cur_major = Some(entry.major);
        }
        cur.push(entry);
    }
    if !cur.is_empty() {
        groups.push(cur);
    }

    let leaf_cap = leaf_capacity(block_size, metadata_csum)?;
    // Check groups fit.
    for group in &groups {
        let sum: usize = group
            .iter()
            .map(|e| e.base_len)
            .try_fold(0usize, |acc, v| {
                acc.checked_add(v).ok_or(Ext4Error::BadGeometry)
            })?;
        if sum > leaf_cap {
            return Err(Ext4Error::NoSpace);
        }
    }
    // Pack groups into leaves greedily.
    let mut leaves: Vec<Vec<HashedEntry>> = Vec::new();
    let mut cur_leaf: Vec<HashedEntry> = Vec::new();
    let mut cur_sum = 0usize;
    for group in groups {
        let group_sum: usize = group
            .iter()
            .map(|e| e.base_len)
            .try_fold(0usize, |acc, v| {
                acc.checked_add(v).ok_or(Ext4Error::BadGeometry)
            })?;
        if !cur_leaf.is_empty() {
            let next = cur_sum
                .checked_add(group_sum)
                .ok_or(Ext4Error::BadGeometry)?;
            if next > leaf_cap {
                leaves.push(cur_leaf);
                cur_leaf = Vec::new();
                cur_sum = 0;
            }
        }
        for e in group {
            cur_sum = cur_sum
                .checked_add(e.base_len)
                .ok_or(Ext4Error::BadGeometry)?;
            cur_leaf.push(e);
        }
    }
    if !cur_leaf.is_empty() {
        leaves.push(cur_leaf);
    }
    if leaves.is_empty() {
        // Directory with no children but still exceeds one block? Should not happen because total>cap implies children not empty.
        // Return single empty leaf? But then root would have 0 count which is invalid. So treat as NoSpace.
        return Err(Ext4Error::NoSpace);
    }

    let root_cap = root_capacity(block_size, metadata_csum)?;
    if leaves.len() > root_cap {
        return Err(Ext4Error::NoSpace);
    }

    // Build leaf blocks.
    let mut leaf_blocks: Vec<Vec<u8>> = Vec::new();
    for leaf_entries in &leaves {
        let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
        let mut block = vec![0u8; bs];
        let sum_base: usize = leaf_entries
            .iter()
            .map(|e| e.base_len)
            .try_fold(0usize, |acc, v| {
                acc.checked_add(v).ok_or(Ext4Error::BadGeometry)
            })?;
        let slack = leaf_cap
            .checked_sub(sum_base)
            .ok_or(Ext4Error::BadGeometry)?;
        let mut offset = 0usize;
        for (i, entry) in leaf_entries.iter().enumerate() {
            let is_last = i + 1 == leaf_entries.len();
            let rec_len = if is_last {
                entry
                    .base_len
                    .checked_add(slack)
                    .ok_or(Ext4Error::BadGeometry)?
            } else {
                entry.base_len
            };
            let ino_bytes = entry.ino.to_le_bytes();
            block
                .get_mut(offset..offset + 4)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&ino_bytes);
            let rec_bytes = (rec_len as u16).to_le_bytes();
            block
                .get_mut(offset + 4..offset + 6)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&rec_bytes);
            block[offset + 6] = entry.name.len() as u8;
            block[offset + 7] = entry.file_type;
            let name_at = offset.checked_add(8).ok_or(Ext4Error::BadGeometry)?;
            let name_end = name_at
                .checked_add(entry.name.len())
                .ok_or(Ext4Error::BadGeometry)?;
            block
                .get_mut(name_at..name_end)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&entry.name);
            offset = offset.checked_add(rec_len).ok_or(Ext4Error::BadGeometry)?;
        }
        if metadata_csum {
            let tail_at = leaf_cap;
            let mut seed = crate::csum::crc32c(checksum_seed, &dir_ino.0.to_le_bytes());
            seed = crate::csum::crc32c(seed, &0u32.to_le_bytes());
            let csum = crate::csum::crc32c(seed, &block[..tail_at]);
            block
                .get_mut(tail_at..tail_at + 4)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&0u32.to_le_bytes());
            block
                .get_mut(tail_at + 4..tail_at + 6)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&crate::dir::TAIL_REC_LEN.to_le_bytes());
            block[tail_at + 6] = 0;
            block[tail_at + 7] = crate::dir::TAIL_FILE_TYPE;
            block
                .get_mut(tail_at + 8..tail_at + 12)
                .ok_or(Ext4Error::BadGeometry)?
                .copy_from_slice(&csum.to_le_bytes());
        }
        leaf_blocks.push(block);
    }

    // Build root block.
    let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
    let mut root = vec![0u8; bs];

    // Dot at 0.
    root.get_mut(0..4)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&dir_ino.0.to_le_bytes());
    root.get_mut(4..6)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&12u16.to_le_bytes());
    root[6] = 1;
    root[7] = 2;
    root.get_mut(8..9)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(b".");

    // Dotdot at 12.
    root.get_mut(12..16)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&parent_ino.0.to_le_bytes());
    let dotdot_len = (bs as u16).checked_sub(12).ok_or(Ext4Error::BadGeometry)?;
    root.get_mut(16..18)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&dotdot_len.to_le_bytes());
    root[18] = 2;
    root[19] = 2;
    root.get_mut(20..22)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(b"..");

    // Info at DX_ROOT_INFO_OFFSET (24).
    root.get_mut(24..28)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&0u32.to_le_bytes());
    root[28] = 1;
    root[29] = 8;
    root[30] = 0;
    root[31] = 0;

    // Countlimit at DX_ROOT_COUNTLIMIT_OFFSET (32).
    let limit = root_cap as u16;
    let count = leaves.len() as u16;
    root.get_mut(32..34)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&limit.to_le_bytes());
    root.get_mut(34..36)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&count.to_le_bytes());

    // DX entries.
    // First leaf's block at 36.
    let first_block: u32 = 1;
    root.get_mut(36..40)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&first_block.to_le_bytes());
    for (idx, leaf) in leaves.iter().enumerate().skip(1) {
        let offset = crate::dir::DX_ROOT_COUNTLIMIT_OFFSET
            .checked_add(
                idx.checked_mul(crate::dir::DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let hash = leaf.first().ok_or(Ext4Error::BadGeometry)?.major;
        let block_num = (idx as u32).checked_add(1).ok_or(Ext4Error::BadGeometry)?;
        root.get_mut(offset..offset + 4)
            .ok_or(Ext4Error::BadGeometry)?
            .copy_from_slice(&hash.to_le_bytes());
        root.get_mut(offset + 4..offset + 8)
            .ok_or(Ext4Error::BadGeometry)?
            .copy_from_slice(&block_num.to_le_bytes());
    }

    if metadata_csum {
        let tail_at = crate::dir::DX_ROOT_COUNTLIMIT_OFFSET
            .checked_add(
                (limit as usize)
                    .checked_mul(crate::dir::DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let count_offset = crate::dir::DX_ROOT_COUNTLIMIT_OFFSET;
        let covered_end = count_offset
            .checked_add(
                (count as usize)
                    .checked_mul(crate::dir::DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let mut seed = crate::csum::crc32c(checksum_seed, &dir_ino.0.to_le_bytes());
        seed = crate::csum::crc32c(seed, &0u32.to_le_bytes());
        let mut csum = crate::csum::crc32c(seed, &root[..covered_end]);
        csum = crate::csum::crc32c(csum, &0u32.to_le_bytes());
        csum = crate::csum::crc32c(csum, &[0, 0, 0, 0]);
        root.get_mut(tail_at..tail_at + 4)
            .ok_or(Ext4Error::BadGeometry)?
            .copy_from_slice(&0u32.to_le_bytes());
        root.get_mut(tail_at + 4..tail_at + 8)
            .ok_or(Ext4Error::BadGeometry)?
            .copy_from_slice(&csum.to_le_bytes());
    }

    let mut out = Vec::new();
    out.push(root);
    out.extend(leaf_blocks);
    Ok(out)
}

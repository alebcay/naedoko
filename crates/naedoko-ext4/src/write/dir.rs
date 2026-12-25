//! The linear directory layout and its materializer.
//!
//! A linear directory is a series of blocks where each block holds a
//! linear array of `ext4_dir_entry_2` records ending in a checksum
//! tail. The first block starts with `.` and `..`; later blocks hold
//! the remaining children. Each record's `rec_len` is the aligned
//! header plus name size, except the last record of each block
//! which extends to the block end minus the tail. The tail carries
//! `crc32c` over the seed, inode number, generation and block bytes.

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
///
/// The mapping follows the ext4 filetype values: 1 regular, 2
/// directory, 7 symlink. The mode's type bits name the file kind.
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

/// Builds the directory blocks for `dir_ino`.
///
/// The children are in `children` (name to inode), ordered bytewise
/// by the BTreeMap. The parent is `parent_ino`. The blocks are sized
/// to `block_size` and carry checksum tails when `metadata_csum` is
/// on.
pub(crate) fn build_blocks(
    dir_ino: Inode,
    parent_ino: Inode,
    children: &std::collections::BTreeMap<Vec<u8>, Inode>,
    inodes: &InodeTable,
    block_size: u32,
    metadata_csum: bool,
    checksum_seed: u32,
) -> Result<Vec<Vec<u8>>, Ext4Error> {
    // Collect entries in order: dot, dotdot, then children sorted.
    struct Entry {
        name: Vec<u8>,
        ino: u32,
        file_type: u8,
        base_len: usize,
    }

    let mut entries: Vec<Entry> = Vec::new();

    // Dot.
    entries.push(Entry {
        name: b".".to_vec(),
        ino: dir_ino.0,
        file_type: 2,
        base_len: base_rec_len(1)?,
    });
    // Dotdot.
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

    let capacity = if metadata_csum {
        let tail = crate::dir::TAIL_SIZE;
        let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
        bs.checked_sub(tail).ok_or(Ext4Error::BadGeometry)?
    } else {
        usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?
    };

    // Partition entries into blocks greedily.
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

    // Build each block's bytes.
    let mut out_blocks: Vec<Vec<u8>> = Vec::new();
    for block_entries in blocks_entries {
        let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
        let mut block = vec![0u8; bs];

        // Compute sum base for slack.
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

            // Write dirent header.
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
            // Compute checksum over block[..tail_at]
            let mut seed = crate::csum::crc32c(checksum_seed, &dir_ino.0.to_le_bytes());
            seed = crate::csum::crc32c(seed, &0u32.to_le_bytes());
            let csum = crate::csum::crc32c(seed, &block[..tail_at]);

            // Tail: 0, rec_len 12, 0, 0xDE, csum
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

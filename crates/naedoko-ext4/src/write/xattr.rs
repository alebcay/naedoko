//! Xattr emission: ibody area and external block.

use crate::write::FormatParams;
use crate::write::alloc::Alloc;
use crate::write::layout::Geometry;
use crate::xattr::{BLOCK_HEADER_SIZE, ENTRY_SIZE, H_CHECKSUM_OFFSET, XATTR_MAGIC};
use crate::{Ext4Error, XattrList};
use naedoko_block::BlockDevice;

/// The inode body offset: 128 + i_extra_isize 32.
const IBODY_START: usize = 128 + 32;

/// Header size for ibody area.
const IBODY_HEADER: usize = 4;

/// One sorted entry with prefix index and suffix.
struct Sorted {
    name: Vec<u8>,
    value: Vec<u8>,
    index: u8,
    suffix: Vec<u8>,
}

/// Returns the prefix index and suffix for `name`.
///
/// The longest matching prefix from the documented table wins; the
/// empty prefix always matches so every name finds one. A name that
/// contains a NUL is invalid per the reader's check.
fn split_name(name: &[u8]) -> Result<(u8, Vec<u8>), Ext4Error> {
    if name.contains(&0) {
        return Err(Ext4Error::BadPath);
    }
    let mut best_index: u8 = 0;
    let mut best_len: usize = 0;
    for idx in 0u8..=255 {
        if let Some(prefix) = crate::xattr::name_prefix(idx)
            && name.starts_with(prefix)
            && prefix.len() > best_len
        {
            best_len = prefix.len();
            best_index = idx;
        }
    }
    let suffix = name.get(best_len..).ok_or(Ext4Error::BadPath)?.to_vec();
    if suffix.len() > 255 {
        return Err(Ext4Error::BadPath);
    }
    Ok((best_index, suffix))
}

/// Returns the sorted entries from `xattrs` or BadPath if malformed.
fn sorted_entries(xattrs: &XattrList) -> Result<Vec<Sorted>, Ext4Error> {
    let mut out = Vec::with_capacity(xattrs.len());
    for (name, value) in xattrs {
        let (index, suffix) = split_name(name)?;
        out.push(Sorted {
            name: name.clone(),
            value: value.clone(),
            index,
            suffix,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Returns the total bytes needed for `sorted` with `header` size.
fn needed_bytes(header: usize, sorted: &[Sorted]) -> Result<usize, Ext4Error> {
    let mut total = header;
    for s in sorted {
        let entry_len = ENTRY_SIZE
            .checked_add(s.suffix.len())
            .ok_or(Ext4Error::BadPath)?;
        let aligned = entry_len
            .checked_next_multiple_of(4)
            .ok_or(Ext4Error::BadPath)?;
        total = total.checked_add(aligned).ok_or(Ext4Error::BadPath)?;
    }
    total = total.checked_add(4).ok_or(Ext4Error::BadPath)?;
    for s in sorted {
        if s.value.is_empty() {
            continue;
        }
        let padded = s
            .value
            .len()
            .checked_next_multiple_of(4)
            .ok_or(Ext4Error::BadPath)?;
        total = total.checked_add(padded).ok_or(Ext4Error::BadPath)?;
    }
    Ok(total)
}

/// Builds the area bytes for `sorted`.
///
/// `area_size` is the whole area length, `value_base` the offset the
/// reader uses for value offsets (4 for ibody, 0 for block),
/// `entries_start` the first entry offset, `header` the header bytes
/// to copy at 0.
fn build_area(
    sorted: &[Sorted],
    area_size: usize,
    value_base: usize,
    entries_start: usize,
    header: &[u8],
) -> Result<Vec<u8>, Ext4Error> {
    let mut area = vec![0u8; area_size];
    area.get_mut(0..header.len())
        .ok_or(Ext4Error::BadPath)?
        .copy_from_slice(header);

    // Compute value offsets.
    let mut cursor = area_size;
    let mut offs: Vec<usize> = Vec::with_capacity(sorted.len());
    for s in sorted {
        if s.value.is_empty() {
            offs.push(0);
        } else {
            let padded = s
                .value
                .len()
                .checked_next_multiple_of(4)
                .ok_or(Ext4Error::BadPath)?;
            cursor = cursor.checked_sub(padded).ok_or(Ext4Error::BadPath)?;
            offs.push(cursor);
        }
    }

    // Write entries.
    let mut cur = entries_start;
    for (i, s) in sorted.iter().enumerate() {
        let value_off = if s.value.is_empty() {
            0u16
        } else {
            let abs = offs[i];
            let rel = abs.checked_sub(value_base).ok_or(Ext4Error::BadPath)?;
            u16::try_from(rel).map_err(|_| Ext4Error::BadPath)?
        };
        let entry_len = ENTRY_SIZE
            .checked_add(s.suffix.len())
            .ok_or(Ext4Error::BadPath)?;
        let aligned = entry_len
            .checked_next_multiple_of(4)
            .ok_or(Ext4Error::BadPath)?;
        if cur.checked_add(aligned).ok_or(Ext4Error::BadPath)? > area.len() {
            return Err(Ext4Error::BadPath);
        }
        let end = cur.checked_add(ENTRY_SIZE).ok_or(Ext4Error::BadPath)?;
        if end > area.len() {
            return Err(Ext4Error::BadPath);
        }
        area[cur] = s.suffix.len() as u8;
        area[cur + 1] = s.index;
        area[cur + 2..cur + 4].copy_from_slice(&value_off.to_le_bytes());
        area[cur + 4..cur + 8].copy_from_slice(&0u32.to_le_bytes());
        area[cur + 8..cur + 12].copy_from_slice(&(s.value.len() as u32).to_le_bytes());
        area[cur + 12..cur + 16].copy_from_slice(&0u32.to_le_bytes());
        if !s.suffix.is_empty() {
            let dst_end = cur
                .checked_add(ENTRY_SIZE)
                .and_then(|v| v.checked_add(s.suffix.len()))
                .ok_or(Ext4Error::BadPath)?;
            if dst_end > area.len() {
                return Err(Ext4Error::BadPath);
            }
            area[cur + ENTRY_SIZE..dst_end].copy_from_slice(&s.suffix);
        }
        cur = cur.checked_add(aligned).ok_or(Ext4Error::BadPath)?;
    }

    // Write values.
    for (i, s) in sorted.iter().enumerate() {
        if s.value.is_empty() {
            continue;
        }
        let off = offs[i];
        let end = off.checked_add(s.value.len()).ok_or(Ext4Error::BadPath)?;
        if end > area.len() {
            return Err(Ext4Error::BadPath);
        }
        area[off..end].copy_from_slice(&s.value);
    }

    Ok(area)
}

/// Builds the ibody area for `sorted` with `area_size`.
fn build_ibody(sorted: &[Sorted], area_size: usize) -> Result<Vec<u8>, Ext4Error> {
    let header = XATTR_MAGIC.to_le_bytes();
    build_area(sorted, area_size, 4, 4, &header)
}

/// Computes the hash of an xattr entry as e2fsprogs does:
/// `hash = (hash << 5) ^ (hash >> 27) ^ byte` for name bytes, then for
/// value in little-endian 32-bit chunks with shift 16.
fn xattr_entry_hash(name: &[u8], value: &[u8]) -> u32 {
    const NAME_SHIFT: u32 = 5;
    const VALUE_SHIFT: u32 = 16;
    let mut hash: u32 = 0;
    for &b in name {
        hash = (hash << NAME_SHIFT) ^ (hash >> (32 - NAME_SHIFT)) ^ u32::from(b);
    }
    if !value.is_empty() {
        let chunks = value.len().div_ceil(4);
        for i in 0..chunks {
            let mut chunk: u32 = 0;
            for j in 0..4 {
                let idx = i * 4 + j;
                if idx < value.len() {
                    chunk |= u32::from(value[idx]) << (j * 8);
                }
            }
            hash = (hash << VALUE_SHIFT) ^ (hash >> (32 - VALUE_SHIFT)) ^ chunk;
        }
    }
    hash
}

/// Builds the external block for `sorted`.
///
/// The block header is magic, refcount 1, blocks 1, hash 0, reserved
/// zero; checksum is filled after if needed.
fn build_block(
    sorted: &[Sorted],
    block_size: usize,
    block_nr: u64,
    seed: u32,
    metadata_csum: bool,
) -> Result<Vec<u8>, Ext4Error> {
    let mut header = vec![0u8; BLOCK_HEADER_SIZE];
    header[0..4].copy_from_slice(&XATTR_MAGIC.to_le_bytes());
    header[4..8].copy_from_slice(&1u32.to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    header[12..16].copy_from_slice(&0u32.to_le_bytes());
    // h_checksum at 16..20 stays 0 for now
    let mut block = build_area(sorted, block_size, 0, BLOCK_HEADER_SIZE, &header)?;
    // Fill e_hash for external block entries.
    let mut cur = BLOCK_HEADER_SIZE;
    for s in sorted {
        let h = xattr_entry_hash(&s.suffix, &s.value);
        block[cur + 12..cur + 16].copy_from_slice(&h.to_le_bytes());
        let entry_len = ENTRY_SIZE + s.suffix.len();
        let aligned = entry_len.next_multiple_of(4);
        cur += aligned;
        if cur >= block.len() {
            break;
        }
        if block[cur] == 0 && block[cur + 1] == 0 {
            break;
        }
    }
    if metadata_csum {
        let mut csum = crate::csum::crc32c(seed, &block_nr.to_le_bytes());
        csum = crate::csum::crc32c(csum, &block[..H_CHECKSUM_OFFSET]);
        csum = crate::csum::crc32c(csum, &[0, 0, 0, 0]);
        csum = crate::csum::crc32c(csum, &block[H_CHECKSUM_OFFSET + 4..]);
        block[H_CHECKSUM_OFFSET..H_CHECKSUM_OFFSET + 4].copy_from_slice(&csum.to_le_bytes());
    }
    Ok(block)
}

fn needed_or_empty(header: usize, slice: &[Sorted]) -> Result<usize, Ext4Error> {
    if slice.is_empty() {
        Ok(0)
    } else {
        needed_bytes(header, slice)
    }
}

/// Checks that `xattrs` can fit in the inode body plus one external block.
///
/// The check mirrors `prepare` without allocating, so a failing call
/// leaves the bitmaps untouched.
pub(crate) fn check_fits(xattrs: &XattrList, geometry: &Geometry) -> Result<(), Ext4Error> {
    if xattrs.is_empty() {
        return Ok(());
    }
    let sorted = sorted_entries(xattrs)?;
    let inode_size = usize::from(geometry.inode_size);
    let ibody_size = inode_size
        .checked_sub(IBODY_START)
        .ok_or(Ext4Error::BadGeometry)?;
    let block_size = usize::try_from(geometry.block_size).map_err(|_| Ext4Error::BadGeometry)?;
    for n in (0..=sorted.len()).rev() {
        let p_need = needed_or_empty(IBODY_HEADER, &sorted[..n])?;
        let s_need = needed_or_empty(BLOCK_HEADER_SIZE, &sorted[n..])?;
        if p_need <= ibody_size && s_need <= block_size {
            return Ok(());
        }
    }
    Err(Ext4Error::BadPath)
}

/// Prepares xattrs for an inode: returns ibody bytes if inline and file_acl block number.
///
/// When the list is empty, no header is written and file_acl stays zero.
/// When the list fits the ibody area, that area is returned. Otherwise the
/// entries spill to an external block: the prefix that fits the ibody stays
/// there and the suffix moves to one block. A list too large for either
/// placement fails with BadPath.
pub(crate) fn prepare(
    xattrs: &XattrList,
    geometry: &Geometry,
    params: &FormatParams,
    alloc: &mut Alloc,
    device: &mut dyn BlockDevice,
) -> Result<(Option<Vec<u8>>, u64), Ext4Error> {
    if xattrs.is_empty() {
        return Ok((None, 0));
    }
    let sorted = sorted_entries(xattrs)?;
    let inode_size = usize::from(geometry.inode_size);
    let ibody_size = inode_size
        .checked_sub(IBODY_START)
        .ok_or(Ext4Error::BadGeometry)?;
    let block_size = usize::try_from(geometry.block_size).map_err(|_| Ext4Error::BadGeometry)?;

    // Find the largest prefix that fits the ibody while the suffix fits the block.
    let mut chosen = None;
    for n in (0..=sorted.len()).rev() {
        let prefix = &sorted[..n];
        let suffix = &sorted[n..];
        let p_need = needed_or_empty(IBODY_HEADER, prefix)?;
        let s_need = needed_or_empty(BLOCK_HEADER_SIZE, suffix)?;
        if p_need <= ibody_size && s_need <= block_size {
            chosen = Some(n);
            break;
        }
    }
    let n = chosen.ok_or(Ext4Error::BadPath)?;
    let prefix = &sorted[..n];
    let suffix = &sorted[n..];

    let ibody = if prefix.is_empty() {
        None
    } else {
        Some(build_ibody(prefix, ibody_size)?)
    };
    let file_acl = if suffix.is_empty() {
        0
    } else {
        let (blk, len) = alloc.alloc_extent(1)?;
        if len != 1 {
            return Err(Ext4Error::BadGeometry);
        }
        let seed = if params.metadata_csum {
            crate::csum::crc32c(u32::MAX, &params.uuid)
        } else {
            0
        };
        let block = build_block(suffix, block_size, blk.0, seed, params.metadata_csum)?;
        let off = blk
            .0
            .checked_mul(u64::from(geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)?;
        device.write_at(off, &block)?;
        blk.0
    };
    Ok((ibody, file_acl))
}

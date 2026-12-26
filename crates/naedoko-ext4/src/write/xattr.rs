//! Xattr emission: ibody area and external block.

use crate::write::alloc::{Alloc, Allocations};
use crate::write::inode::EXTRA_ISIZE;
use crate::write::layout::Geometry;
use crate::xattr::{BLOCK_HEADER_SIZE, ENTRY_SIZE, H_CHECKSUM_OFFSET, PREFIXES, XATTR_MAGIC};
use crate::{Ext4Error, XattrList, csum};
use naedoko_block::BlockDevice;

/// The inode body offset: the 128-byte base structure plus the fixed
/// `i_extra_isize` of 32.
const IBODY_START: usize = crate::superblock::BASE_INODE_SIZE as usize + EXTRA_ISIZE as usize;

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
    let mut best = (0u8, 0usize);
    for (index, prefix) in PREFIXES {
        if name.starts_with(prefix) && prefix.len() > best.1 {
            best = (index, prefix.len());
        }
    }
    let suffix = name.get(best.1..).ok_or(Ext4Error::BadPath)?.to_vec();
    if suffix.len() > 255 {
        return Err(Ext4Error::BadPath);
    }
    Ok((best.0, suffix))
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

/// Returns the largest entry count whose prefix fits the ibody area
/// while the entries past it fit one external block: the split the
/// two placements define.
fn split_point(
    sorted: &[Sorted],
    ibody_size: usize,
    block_size: usize,
) -> Result<usize, Ext4Error> {
    for n in (0..=sorted.len()).rev() {
        let prefix_need = needed_or_empty(IBODY_HEADER, &sorted[..n])?;
        let suffix_need = needed_or_empty(BLOCK_HEADER_SIZE, &sorted[n..])?;
        if prefix_need <= ibody_size && suffix_need <= block_size {
            return Ok(n);
        }
    }
    Err(Ext4Error::BadPath)
}

/// Builds the area bytes for `sorted`.
///
/// `area_size` is the whole area length, `value_base` the offset the
/// reader uses for value offsets (4 for ibody, 0 for block),
/// `entries_start` the first entry offset, `header` the header bytes
/// to copy at 0, and `with_hash` whether the entries carry their
/// `e_hash`: the external block computes them, the ibody area leaves
/// them zero.
fn build_area(
    sorted: &[Sorted],
    area_size: usize,
    value_base: usize,
    entries_start: usize,
    header: &[u8],
    with_hash: bool,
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
        // e_value_inum stays zero: the reader refuses the ea_inode
        // feature, so no value lives in another inode.
        area[cur + 4..cur + 8].copy_from_slice(&0u32.to_le_bytes());
        area[cur + 8..cur + 12].copy_from_slice(&(s.value.len() as u32).to_le_bytes());
        let hash = if with_hash {
            xattr_entry_hash(&s.suffix, &s.value)
        } else {
            0
        };
        area[cur + 12..cur + 16].copy_from_slice(&hash.to_le_bytes());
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
    build_area(sorted, area_size, 4, 4, &header, false)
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
    for chunk in value.chunks(4) {
        let mut word: u32 = 0;
        for (j, &b) in chunk.iter().enumerate() {
            word |= u32::from(b) << (j * 8);
        }
        hash = (hash << VALUE_SHIFT) ^ (hash >> (32 - VALUE_SHIFT)) ^ word;
    }
    hash
}

/// Builds the external block for `sorted`.
///
/// The block header is magic, refcount 1, blocks 1; `h_hash` stays
/// zero because the kernel never validates it. Under `metadata_csum`
/// the checksum covers the seed, the block number as a little-endian
/// u64, and the whole block with `h_checksum` zeroed (kernel
/// fs/ext4/xattr.c, `ext4_xattr_block_csum`).
fn build_block(
    sorted: &[Sorted],
    block_size: usize,
    block_nr: u64,
    checksum: Option<u32>,
) -> Result<Vec<u8>, Ext4Error> {
    let mut header = vec![0u8; BLOCK_HEADER_SIZE];
    header[0..4].copy_from_slice(&XATTR_MAGIC.to_le_bytes());
    header[4..8].copy_from_slice(&1u32.to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    let mut block = build_area(sorted, block_size, 0, BLOCK_HEADER_SIZE, &header, true)?;
    if let Some(seed) = checksum {
        let csum = csum::crc32c(seed, &block_nr.to_le_bytes());
        let csum = csum::crc32c(csum, &block[..H_CHECKSUM_OFFSET]);
        let csum = csum::crc32c(csum, &[0, 0, 0, 0]);
        let csum = csum::crc32c(csum, &block[H_CHECKSUM_OFFSET + 4..]);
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
    let ibody_size = usize::from(geometry.inode_size)
        .checked_sub(IBODY_START)
        .ok_or(Ext4Error::BadGeometry)?;
    let block_size = usize::try_from(geometry.block_size).map_err(|_| Ext4Error::BadGeometry)?;
    split_point(&sorted, ibody_size, block_size)?;
    Ok(())
}

/// Prepares xattrs for an inode: returns ibody bytes if inline and file_acl block number.
///
/// When the list is empty, no header is written and file_acl stays zero.
/// When the list fits the ibody area, that area is returned. Otherwise the
/// entries spill to an external block: the prefix that fits the ibody stays
/// there and the suffix moves to one block. A list too large for either
/// placement fails with BadPath. The external block is tracked in `undo`,
/// so a caller whose later steps fail frees it with the rest of its
/// allocations.
pub(crate) fn prepare(
    xattrs: &XattrList,
    geometry: &Geometry,
    checksum: Option<u32>,
    alloc: &mut Alloc,
    undo: &mut Allocations,
    device: &mut dyn BlockDevice,
) -> Result<(Option<Vec<u8>>, u64), Ext4Error> {
    if xattrs.is_empty() {
        return Ok((None, 0));
    }
    let sorted = sorted_entries(xattrs)?;
    let ibody_size = usize::from(geometry.inode_size)
        .checked_sub(IBODY_START)
        .ok_or(Ext4Error::BadGeometry)?;
    let block_size = usize::try_from(geometry.block_size).map_err(|_| Ext4Error::BadGeometry)?;

    let n = split_point(&sorted, ibody_size, block_size)?;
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
        let (blk, _) = alloc.alloc_extent(1)?;
        undo.track_extent(blk, 1);
        let block = build_block(suffix, block_size, blk.0, checksum)?;
        let off = blk
            .0
            .checked_mul(u64::from(geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)?;
        device.write_at(off, &block)?;
        blk.0
    };
    Ok((ibody, file_acl))
}

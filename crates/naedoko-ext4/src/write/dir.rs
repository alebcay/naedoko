//! The directory materializer: linear and indexed layouts.
//!
//! Input contracts: a directory whose entries fit one data block stays
//! linear; a larger one gets a single-level htree (`dx_root` plus
//! leaves). One major-hash group must fit one leaf block: a group
//! whose packed size exceeds the leaf capacity fails with `NoSpace`,
//! which a cheap offline 32-bit half-MD4 collision set (~150 names)
//! can trigger. Similarly, `leaves.len() > root_capacity` fails with
//! `NoSpace` (around 75k entries at 4096 bytes, fewer with checksums).
//! The kernel uses multi-level htrees; this writer pins
//! `indirect_levels = 0` and documents the limits instead of
//! implementing them.

use crate::dir::{
    DIRENT_HEADER_SIZE, DX_DOT_REC_LEN, DX_ENTRY_SIZE, DX_ROOT_COUNTLIMIT_OFFSET, DX_TAIL_SIZE,
    TAIL_FILE_TYPE, TAIL_REC_LEN, TAIL_SIZE,
};
use crate::write::inode::InodeTable;
use crate::{Ext4Error, Inode, MODE_DIR, MODE_REG, MODE_SYMLINK, MODE_TYPE_MASK, csum};
use std::collections::BTreeMap;

/// The dirent file-type code of a regular file
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>: the
/// file-type codes, 1 for EXT4_FT_REG_FILE).
const FT_REGULAR: u8 = 1;

/// The dirent file-type code of a directory.
const FT_DIRECTORY: u8 = 2;

/// The dirent file-type code of a symlink.
const FT_SYMLINK: u8 = 7;

/// The context the materializer carries: the records the file types
/// come from and the constants the blocks are built with.
pub(crate) struct DirCtx<'a> {
    /// The buffered inode records.
    pub(crate) inodes: &'a InodeTable,
    /// The block size in bytes.
    pub(crate) block_size: u32,
    /// The checksum seed under `metadata_csum`; `None` names a
    /// filesystem whose blocks carry no checksums.
    pub(crate) checksum: Option<u32>,
    /// The htree hash seed.
    pub(crate) hash_seed: [u32; 4],
}

/// One entry the materializer places: its name, its target and its
/// aligned base record length.
#[derive(Clone, Copy)]
struct Entry<'a> {
    name: &'a [u8],
    ino: u32,
    file_type: u8,
    base_len: usize,
}

/// One hashed child of an indexed directory.
#[derive(Clone, Copy)]
struct Hashed<'a> {
    entry: Entry<'a>,
    major: u32,
}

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
    match mode & MODE_TYPE_MASK {
        MODE_DIR => FT_DIRECTORY,
        MODE_REG => FT_REGULAR,
        MODE_SYMLINK => FT_SYMLINK,
        _ => 0,
    }
}

/// Collects the children into entries with their file types and base
/// lengths, in the bytewise name order of `children`.
fn child_entries<'a>(
    children: &'a BTreeMap<Vec<u8>, Inode>,
    inodes: &InodeTable,
) -> Result<Vec<Entry<'a>>, Ext4Error> {
    let mut out = Vec::with_capacity(children.len());
    for (name, ino) in children {
        let mode = inodes.get(*ino).ok_or(Ext4Error::BadGeometry)?.mode();
        out.push(Entry {
            name,
            ino: ino.0,
            file_type: file_type_for_mode(mode),
            base_len: base_rec_len(name.len())?,
        });
    }
    Ok(out)
}

/// Builds the directory blocks for `dir_ino`.
///
/// The children are in `children` (name to inode), ordered bytewise
/// by the BTreeMap. The parent is `parent_ino`. A directory whose
/// entries fit one data block stays linear; a larger one gets a
/// `dx_root` and hashed leaves.
pub(crate) fn build_blocks(
    dir_ino: Inode,
    parent_ino: Inode,
    children: &BTreeMap<Vec<u8>, Inode>,
    ctx: &DirCtx<'_>,
) -> Result<Vec<Vec<u8>>, Ext4Error> {
    let entries = child_entries(children, ctx.inodes)?;
    // Dot and dotdot plus the children: the total decides the form.
    let mut total = base_rec_len(1)?
        .checked_add(base_rec_len(2)?)
        .ok_or(Ext4Error::BadGeometry)?;
    for entry in &entries {
        total = total
            .checked_add(entry.base_len)
            .ok_or(Ext4Error::BadGeometry)?;
    }
    if total <= leaf_capacity(ctx.block_size, ctx.checksum.is_some())? {
        build_linear(dir_ino, parent_ino, entries, ctx)
    } else {
        build_indexed(dir_ino, parent_ino, entries, ctx)
    }
}

/// Builds a linear directory: `.` and `..` first, then the children in
/// name order, every record's `rec_len` its aligned base length and
/// the last one extended to the checksum tail.
fn build_linear(
    dir_ino: Inode,
    parent_ino: Inode,
    children: Vec<Entry<'_>>,
    ctx: &DirCtx<'_>,
) -> Result<Vec<Vec<u8>>, Ext4Error> {
    let mut entries = Vec::with_capacity(children.len() + 2);
    entries.push(Entry {
        name: b".",
        ino: dir_ino.0,
        file_type: FT_DIRECTORY,
        base_len: base_rec_len(1)?,
    });
    entries.push(Entry {
        name: b"..",
        ino: parent_ino.0,
        file_type: FT_DIRECTORY,
        base_len: base_rec_len(2)?,
    });
    entries.extend(children);

    let capacity = leaf_capacity(ctx.block_size, ctx.checksum.is_some())?;
    let mut blocks = Vec::new();
    let mut at = 0;
    while at < entries.len() {
        // The run of entries one block holds; the caller's dispatch
        // keeps the whole set inside one block's capacity, so the
        // first entry always fits.
        let mut end = at;
        let mut sum = 0usize;
        while end < entries.len() {
            let next = sum
                .checked_add(entries[end].base_len)
                .ok_or(Ext4Error::BadGeometry)?;
            if next > capacity {
                break;
            }
            sum = next;
            end += 1;
        }
        if end == at {
            return Err(Ext4Error::BadGeometry);
        }
        blocks.push(write_leaf_block(&entries[at..end], dir_ino, ctx)?);
        at = end;
    }
    Ok(blocks)
}

/// Builds an indexed directory: the `dx_root` block first, then the
/// leaves its map names, every child hashed into its leaf.
fn build_indexed(
    dir_ino: Inode,
    parent_ino: Inode,
    children: Vec<Entry<'_>>,
    ctx: &DirCtx<'_>,
) -> Result<Vec<Vec<u8>>, Ext4Error> {
    // The children, hashed and sorted by (major, name).
    let mut hashed: Vec<Hashed<'_>> = Vec::with_capacity(children.len());
    for entry in children {
        let (major, _) = crate::write::dirhash::dirhash(entry.name, &ctx.hash_seed);
        hashed.push(Hashed { entry, major });
    }
    hashed.sort_by(|a, b| {
        a.major
            .cmp(&b.major)
            .then_with(|| a.entry.name.cmp(b.entry.name))
    });

    let leaf_cap = leaf_capacity(ctx.block_size, ctx.checksum.is_some())?;
    // Each major-hash group with its packed size. Names that share a
    // major hash share a leaf, so one group must fit one block.
    let mut groups: Vec<(&[Hashed<'_>], usize)> = Vec::new();
    for group in hashed.chunk_by(|a, b| a.major == b.major) {
        let sum: usize = group.iter().try_fold(0usize, |acc, e| {
            acc.checked_add(e.entry.base_len)
                .ok_or(Ext4Error::BadGeometry)
        })?;
        if sum > leaf_cap {
            return Err(Ext4Error::NoSpace);
        }
        groups.push((group, sum));
    }
    // Pack whole groups into leaves greedily: a leaf holds as many
    // whole groups as fit, and each leaf records the major hash of
    // its first entry for the root's map.
    let mut leaves: Vec<(u32, Vec<Entry<'_>>)> = Vec::new();
    let mut cur: Vec<Entry<'_>> = Vec::new();
    let mut cur_major = 0u32;
    let mut cur_sum = 0usize;
    for &(group, group_sum) in &groups {
        if !cur.is_empty()
            && cur_sum
                .checked_add(group_sum)
                .ok_or(Ext4Error::BadGeometry)?
                > leaf_cap
        {
            leaves.push((cur_major, core::mem::take(&mut cur)));
            cur_sum = 0;
        }
        if cur.is_empty() {
            cur_major = group[0].major;
        }
        cur_sum = cur_sum
            .checked_add(group_sum)
            .ok_or(Ext4Error::BadGeometry)?;
        cur.extend(group.iter().map(|hashed| hashed.entry));
    }
    if !cur.is_empty() {
        leaves.push((cur_major, cur));
    }
    // The dispatch sent a directory with children here, so at least
    // one leaf exists; none means no conformant layout does.
    if leaves.is_empty() {
        return Err(Ext4Error::NoSpace);
    }

    let root_cap = root_capacity(ctx.block_size, ctx.checksum.is_some())?;
    if leaves.len() > root_cap {
        return Err(Ext4Error::NoSpace);
    }

    let mut leaf_blocks = Vec::with_capacity(leaves.len());
    for (_, entries) in &leaves {
        leaf_blocks.push(write_leaf_block(entries, dir_ino, ctx)?);
    }
    let root = write_dx_root(dir_ino, parent_ino, &leaves, ctx)?;

    let mut out = Vec::with_capacity(leaves.len() + 1);
    out.push(root);
    out.extend(leaf_blocks);
    Ok(out)
}

/// Writes one leaf block: the entries in order, the last record
/// extended over the slack, and the checksum tail under
/// `metadata_csum`.
fn write_leaf_block(
    entries: &[Entry<'_>],
    dir_ino: Inode,
    ctx: &DirCtx<'_>,
) -> Result<Vec<u8>, Ext4Error> {
    let bs = usize::try_from(ctx.block_size).map_err(|_| Ext4Error::BadGeometry)?;
    let capacity = leaf_capacity(ctx.block_size, ctx.checksum.is_some())?;
    let mut block = vec![0u8; bs];
    let sum: usize = entries.iter().try_fold(0usize, |acc, e| {
        acc.checked_add(e.base_len).ok_or(Ext4Error::BadGeometry)
    })?;
    let slack = capacity.checked_sub(sum).ok_or(Ext4Error::BadGeometry)?;
    let mut offset = 0usize;
    for (i, entry) in entries.iter().enumerate() {
        // The last record covers the block's slack, so a linear walk
        // lands on the tail and never past it.
        let rec_len = if i + 1 == entries.len() {
            entry
                .base_len
                .checked_add(slack)
                .ok_or(Ext4Error::BadGeometry)?
        } else {
            entry.base_len
        };
        write_dirent(
            &mut block,
            offset,
            entry.name,
            entry.ino,
            entry.file_type,
            rec_len,
        )?;
        offset = offset.checked_add(rec_len).ok_or(Ext4Error::BadGeometry)?;
    }
    if let Some(seed) = ctx.checksum {
        write_dirent_tail(&mut block, capacity, seed, dir_ino.0)?;
    }
    Ok(block)
}

/// Writes the `dx_root` block: the fake dot and dotdot records, the
/// `dx_root_info`, the countlimit, the map of leaf blocks and the
/// `dx_tail`.
fn write_dx_root(
    dir_ino: Inode,
    parent_ino: Inode,
    leaves: &[(u32, Vec<Entry<'_>>)],
    ctx: &DirCtx<'_>,
) -> Result<Vec<u8>, Ext4Error> {
    let bs = usize::try_from(ctx.block_size).map_err(|_| Ext4Error::BadGeometry)?;
    let mut root = vec![0u8; bs];

    // "By ext2 custom, the '.' and '..' entries must appear at the
    // beginning of this first block"
    // (<https://docs.kernel.org/filesystems/ext4/directory.html>): dot
    // holds 12 bytes, dotdot the block's remainder.
    write_dirent(
        &mut root,
        0,
        b".",
        dir_ino.0,
        FT_DIRECTORY,
        usize::from(DX_DOT_REC_LEN),
    )?;
    let dotdot_len = bs
        .checked_sub(usize::from(DX_DOT_REC_LEN))
        .ok_or(Ext4Error::BadGeometry)?;
    write_dirent(
        &mut root,
        usize::from(DX_DOT_REC_LEN),
        b"..",
        parent_ino.0,
        FT_DIRECTORY,
        dotdot_len,
    )?;

    // The dx_root_info at 24: the reserved word stays zero, the hash
    // version is half-MD4, the info length 8, no interior levels.
    root[28] = 1;
    root[29] = 8;
    root[30] = 0;
    root[31] = 0;

    // The countlimit overlays the first dx_entry at 32: the entries in
    // use, starting with the one it overlays. The first leaf's block
    // number takes the entry's block field.
    let limit = u16::try_from(root_capacity(ctx.block_size, ctx.checksum.is_some())?)
        .map_err(|_| Ext4Error::BadGeometry)?;
    let count = u16::try_from(leaves.len()).map_err(|_| Ext4Error::BadGeometry)?;
    root[32..34].copy_from_slice(&limit.to_le_bytes());
    root[34..36].copy_from_slice(&count.to_le_bytes());
    root[36..40].copy_from_slice(&1u32.to_le_bytes());
    for (idx, (major, _)) in leaves.iter().enumerate().skip(1) {
        let offset = DX_ROOT_COUNTLIMIT_OFFSET
            .checked_add(
                idx.checked_mul(DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let block_num = u32::try_from(idx)
            .map_err(|_| Ext4Error::BadGeometry)?
            .checked_add(1)
            .ok_or(Ext4Error::BadGeometry)?;
        let entry = root
            .get_mut(offset..offset + DX_ENTRY_SIZE)
            .ok_or(Ext4Error::BadGeometry)?;
        entry[..4].copy_from_slice(&major.to_le_bytes());
        entry[4..8].copy_from_slice(&block_num.to_le_bytes());
    }

    if let Some(seed) = ctx.checksum {
        // The tail sits after the limit's entry slots; its checksum
        // covers the block's bytes through the count entries in use,
        // the reserved word, and four zero bytes in its own place
        // (kernel fs/ext4/namei.c, ext4_dx_csum).
        let tail_at = DX_ROOT_COUNTLIMIT_OFFSET
            .checked_add(
                usize::from(limit)
                    .checked_mul(DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let covered_end = DX_ROOT_COUNTLIMIT_OFFSET
            .checked_add(
                usize::from(count)
                    .checked_mul(DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let covered = root.get(..covered_end).ok_or(Ext4Error::BadGeometry)?;
        let seed = csum::inode_checksum_seed(seed, dir_ino.0, 0);
        let mut csum = csum::crc32c(seed, covered);
        csum = csum::crc32c(csum, &0u32.to_le_bytes());
        csum = csum::crc32c(csum, &[0, 0, 0, 0]);
        let tail = root
            .get_mut(tail_at..tail_at + DX_TAIL_SIZE)
            .ok_or(Ext4Error::BadGeometry)?;
        // dt_reserved stays zero.
        tail[0..4].copy_from_slice(&0u32.to_le_bytes());
        tail[4..8].copy_from_slice(&csum.to_le_bytes());
    }
    Ok(root)
}

/// Writes one `ext4_dir_entry_2` record at `at`.
fn write_dirent(
    block: &mut [u8],
    at: usize,
    name: &[u8],
    ino: u32,
    file_type: u8,
    rec_len: usize,
) -> Result<(), Ext4Error> {
    let name_len = u8::try_from(name.len()).map_err(|_| Ext4Error::BadGeometry)?;
    let rec = u16::try_from(rec_len).map_err(|_| Ext4Error::BadGeometry)?;
    let header_end = at
        .checked_add(DIRENT_HEADER_SIZE)
        .ok_or(Ext4Error::BadGeometry)?;
    let header = block
        .get_mut(at..header_end)
        .ok_or(Ext4Error::BadGeometry)?
        .try_into()
        .map_err(|_| Ext4Error::BadGeometry)?;
    let header: &mut [u8; DIRENT_HEADER_SIZE] = header;
    header[..4].copy_from_slice(&ino.to_le_bytes());
    header[4..6].copy_from_slice(&rec.to_le_bytes());
    header[6] = name_len;
    header[7] = file_type;
    let name_end = header_end
        .checked_add(name.len())
        .ok_or(Ext4Error::BadGeometry)?;
    block
        .get_mut(header_end..name_end)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(name);
    Ok(())
}

/// Writes the checksum tail at `tail_at`, the block's last 12 bytes
/// under `metadata_csum` (kernel fs/ext4/namei.c, `ext4_dirent_csum`).
fn write_dirent_tail(
    block: &mut [u8],
    tail_at: usize,
    seed: u32,
    ino: u32,
) -> Result<(), Ext4Error> {
    let covered = block.get(..tail_at).ok_or(Ext4Error::BadGeometry)?;
    let csum = csum::crc32c(csum::inode_checksum_seed(seed, ino, 0), covered);
    let tail_end = tail_at
        .checked_add(TAIL_SIZE)
        .ok_or(Ext4Error::BadGeometry)?;
    let tail = block
        .get_mut(tail_at..tail_end)
        .ok_or(Ext4Error::BadGeometry)?
        .try_into()
        .map_err(|_| Ext4Error::BadGeometry)?;
    let tail: &mut [u8; TAIL_SIZE] = tail;
    // det_reserved_zero1 and det_reserved_zero2 stay zero.
    tail[0..4].copy_from_slice(&0u32.to_le_bytes());
    tail[4..6].copy_from_slice(&TAIL_REC_LEN.to_le_bytes());
    tail[6] = 0;
    tail[7] = TAIL_FILE_TYPE;
    tail[8..12].copy_from_slice(&csum.to_le_bytes());
    Ok(())
}

/// Returns the leaf block capacity: block size minus the checksum
/// tail when on.
fn leaf_capacity(block_size: u32, metadata_csum: bool) -> Result<usize, Ext4Error> {
    let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
    if metadata_csum {
        bs.checked_sub(TAIL_SIZE).ok_or(Ext4Error::BadGeometry)
    } else {
        Ok(bs)
    }
}

/// Returns the dx_root entry capacity: the block less dot, dotdot,
/// info and tail.
fn root_capacity(block_size: u32, metadata_csum: bool) -> Result<usize, Ext4Error> {
    let bs = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
    let mut space = bs
        .checked_sub(2 * usize::from(DX_DOT_REC_LEN))
        .ok_or(Ext4Error::BadGeometry)?;
    space = space.checked_sub(8).ok_or(Ext4Error::BadGeometry)?;
    if metadata_csum {
        space = space
            .checked_sub(DX_TAIL_SIZE)
            .ok_or(Ext4Error::BadGeometry)?;
    }
    space
        .checked_div(DX_ENTRY_SIZE)
        .ok_or(Ext4Error::BadGeometry)
}

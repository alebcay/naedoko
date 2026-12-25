//! The inode-record writer: buffered records and their checksum.

use crate::write::layout::Geometry;
use crate::{Ext4Error, Inode, XattrList};
use std::collections::BTreeMap;

/// The spec for a fresh inode: the fields the writer stores.
///
/// The mode, uid, gid, links, flags, i_block, size and blocks_512
/// map directly to the on-disk inode. Xattrs are stored now and
/// emitted in task 12.
pub struct NewInode {
    /// `i_mode`: file type and permission bits, for example `0o100644`.
    pub mode: u16,
    /// `i_uid` and `l_i_uid_high`: owner id, widened.
    pub uid: u32,
    /// `i_gid` and `l_i_gid_high`: group id, widened.
    pub gid: u32,
    /// `i_links_count`.
    pub links: u16,
    /// `i_flags`.
    pub flags: u32,
    /// `i_block`: 60-byte block map area.
    pub i_block: [u8; 60],
    /// `i_size_lo` and `i_size_high`: file size in bytes.
    pub size: u64,
    /// `i_blocks_lo` and `l_i_blocks_high`: 512-byte sector count.
    pub blocks_512: u64,
    /// Creation-time extended attributes; stored now, emitted in task 12.
    pub xattrs: XattrList,
}

/// Buffered inode records: one entry per allocated inode.
pub(crate) struct InodeTable {
    /// Map from inode number to raw record bytes.
    records: BTreeMap<u32, Vec<u8>>,
}

impl InodeTable {
    /// Creates an empty table.
    pub(crate) fn new(_geometry: &Geometry) -> Self {
        Self {
            records: BTreeMap::new(),
        }
    }

    /// Inserts a record for `ino`.
    pub(crate) fn insert(&mut self, ino: Inode, record: Vec<u8>) {
        self.records.insert(ino.0, record);
    }

    /// Returns the records map.
    pub(crate) fn records(&self) -> &BTreeMap<u32, Vec<u8>> {
        &self.records
    }

    /// Returns a record's raw bytes, if buffered.
    #[allow(dead_code)]
    pub(crate) fn get(&self, ino: Inode) -> Option<&Vec<u8>> {
        self.records.get(&ino.0)
    }
}

/// Builds the raw inode record bytes for `ino` from `spec`.
///
/// The record is a zeroed `inode_size`-byte buffer with fields at the
/// reader's offsets. All time fields and generation are zero;
/// `i_extra_isize` is 32. When `metadata_csum` is on, the checksum
/// pair is computed with the reader's `inode_checksum`; otherwise it
/// stays zero.
pub(crate) fn build_record(
    spec: &NewInode,
    ino: Inode,
    geometry: &Geometry,
    params: &crate::write::FormatParams,
    checksum_seed: u32,
) -> Result<Vec<u8>, Ext4Error> {
    let inode_size = usize::from(geometry.inode_size);
    let mut record = vec![0u8; inode_size];

    // i_mode at 0x00.
    record[0x00..0x02].copy_from_slice(&spec.mode.to_le_bytes());
    // i_uid lo at 0x02, hi at 0x78.
    let uid_lo = (spec.uid & 0xFFFF) as u16;
    let uid_hi = ((spec.uid >> 16) & 0xFFFF) as u16;
    record[0x02..0x04].copy_from_slice(&uid_lo.to_le_bytes());
    record[0x78..0x7A].copy_from_slice(&uid_hi.to_le_bytes());
    // i_size_lo at 0x04, i_size_high at 0x6C.
    let size_lo = (spec.size & 0xFFFF_FFFF) as u32;
    let size_hi = (spec.size >> 32) as u32;
    record[0x04..0x08].copy_from_slice(&size_lo.to_le_bytes());
    record[0x6C..0x70].copy_from_slice(&size_hi.to_le_bytes());
    // i_gid lo at 0x18, hi at 0x7A.
    let gid_lo = (spec.gid & 0xFFFF) as u16;
    let gid_hi = ((spec.gid >> 16) & 0xFFFF) as u16;
    record[0x18..0x1A].copy_from_slice(&gid_lo.to_le_bytes());
    record[0x7A..0x7C].copy_from_slice(&gid_hi.to_le_bytes());
    // i_links_count at 0x1A.
    record[0x1A..0x1C].copy_from_slice(&spec.links.to_le_bytes());
    // i_blocks_lo at 0x1C, hi at 0x74.
    let blocks_lo = (spec.blocks_512 & 0xFFFF_FFFF) as u32;
    let blocks_hi = ((spec.blocks_512 >> 32) & 0xFFFF) as u16;
    record[0x1C..0x20].copy_from_slice(&blocks_lo.to_le_bytes());
    record[0x74..0x76].copy_from_slice(&blocks_hi.to_le_bytes());
    // i_flags at 0x20.
    record[0x20..0x24].copy_from_slice(&spec.flags.to_le_bytes());
    // i_block at 0x28.
    record[0x28..0x64].copy_from_slice(&spec.i_block);
    // i_generation at 0x64 stays 0 (buffer already zero).
    // i_file_acl_lo at 0x68 stays 0 (xattrs deferred to task 12).
    // Times: i_atime 0x08, i_ctime 0x0C, i_mtime 0x10, i_dtime 0x14
    // all remain zero as the brief requires.
    // i_extra_isize at 0x80 = 32 for both inode sizes.
    record[0x80..0x82].copy_from_slice(&32u16.to_le_bytes());

    // Checksum: zeroed pair when metadata_csum is off; otherwise
    // computed with the reader's rule. The record length is
    // inode_size, which for 256 still holds the high half because
    // 128+32 >= 0x84.
    if params.metadata_csum {
        let has_hi = inode_has_hi(32, inode_size);
        let csum = crate::inode::inode_checksum(checksum_seed, ino.0, 0, &record, has_hi);
        record[0x7C..0x7E].copy_from_slice(&(csum as u16).to_le_bytes());
        if has_hi {
            record[0x82..0x84].copy_from_slice(&((csum >> 16) as u16).to_le_bytes());
        }
    }

    Ok(record)
}

/// Returns whether a record of `inode_size` with `extra_isize` holds
/// `i_checksum_hi`: the kernel's `EXT4_FITS_IN_INODE` test.
fn inode_has_hi(extra_isize: u16, inode_size: usize) -> bool {
    // The high half sits at 0x82 with size 2; it fits when
    // 128 + extra_isize >= 0x82+2.
    if inode_size < crate::inode::I_CHECKSUM_HI_OFFSET + 2 {
        return false;
    }
    let base = crate::superblock::BASE_INODE_SIZE as usize;
    base + usize::from(extra_isize) >= crate::inode::I_CHECKSUM_HI_OFFSET + 2
}

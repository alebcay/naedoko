//! The inode-record writer: buffered records and their checksum.

use crate::write::layout::Geometry;
use crate::{Ext4Error, Inode, XattrList};
use std::collections::BTreeMap;

/// The spec for a fresh inode: the fields the writer stores.
///
/// The mode, uid, gid, links, flags, i_block, size and blocks_512
/// map directly to the on-disk inode. The xattrs are placed by
/// [`prepare`](crate::write::xattr) into the ibody area or an external
/// block before the record is built.
pub(crate) struct NewInode {
    /// `i_mode`: file type and permission bits, for example `0o100644`.
    pub(crate) mode: u16,
    /// `i_uid` and `l_i_uid_high`: owner id, widened.
    pub(crate) uid: u32,
    /// `i_gid` and `l_i_gid_high`: group id, widened.
    pub(crate) gid: u32,
    /// `i_links_count`.
    pub(crate) links: u16,
    /// `i_flags`.
    pub(crate) flags: u32,
    /// `i_block`: 60-byte block map area.
    pub(crate) i_block: [u8; 60],
    /// `i_size_lo` and `i_size_high`: file size in bytes.
    pub(crate) size: u64,
    /// `i_blocks_lo` and `l_i_blocks_high`: 512-byte sector count.
    pub(crate) blocks_512: u64,
    /// Creation-time extended attributes, placed at record build.
    pub(crate) xattrs: XattrList,
}

/// The `i_extra_isize` every written inode records: the recorded
/// semantics fix it at 32 for both inode sizes.
pub(crate) const EXTRA_ISIZE: u16 = 32;

/// Buffered inode records: one entry per allocated inode.
pub(crate) struct InodeTable {
    /// Map from inode number to raw record bytes.
    records: BTreeMap<u32, Vec<u8>>,
}

impl InodeTable {
    /// Creates an empty table.
    pub(crate) fn new() -> Self {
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
    pub(crate) fn get(&self, ino: Inode) -> Option<&[u8]> {
        self.records.get(&ino.0).map(|record| record.as_slice())
    }
}

/// Builds the raw inode record bytes for `ino` from `spec`.
///
/// The record is a zeroed `inode_size`-byte buffer with fields at the
/// reader's offsets. All time fields and generation are zero;
/// `i_extra_isize` is 32. When checksums are on the record's checksum
/// pair is computed with the reader's `inode_checksum`; otherwise it
/// stays zero.
pub(crate) fn build_record(
    spec: &NewInode,
    ino: Inode,
    geometry: &Geometry,
    params: &crate::write::FormatParams,
    checksum: Option<u32>,
) -> Result<Vec<u8>, Ext4Error> {
    build_record_with(spec, ino, geometry, params, checksum, None, 0)
}

/// Builds the record with explicit xattr placement.
///
/// `ibody` is the area bytes to copy at 128+32 (or None for empty) and
/// `file_acl` the external block number.
pub(crate) fn build_record_with(
    spec: &NewInode,
    ino: Inode,
    geometry: &Geometry,
    params: &crate::write::FormatParams,
    checksum: Option<u32>,
    ibody: Option<&[u8]>,
    file_acl: u64,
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
    let mut blocks_512 = spec.blocks_512;
    if file_acl != 0 {
        blocks_512 = blocks_512
            .checked_add(u64::from(geometry.block_size) / 512)
            .ok_or(Ext4Error::BadGeometry)?;
    }
    let blocks_lo = (blocks_512 & 0xFFFF_FFFF) as u32;
    let blocks_hi = ((blocks_512 >> 32) & 0xFFFF) as u16;
    record[0x1C..0x20].copy_from_slice(&blocks_lo.to_le_bytes());
    record[0x74..0x76].copy_from_slice(&blocks_hi.to_le_bytes());
    // i_flags at 0x20.
    record[0x20..0x24].copy_from_slice(&spec.flags.to_le_bytes());
    // i_block at 0x28.
    record[0x28..0x64].copy_from_slice(&spec.i_block);
    // i_generation at 0x64 stays zero: the buffer already is.
    // i_file_acl from the xattr placement.
    let file_acl_lo = (file_acl & 0xFFFF_FFFF) as u32;
    record[0x68..0x6C].copy_from_slice(&file_acl_lo.to_le_bytes());
    if params.ext64bit {
        let file_acl_hi = ((file_acl >> 32) & 0xFFFF) as u16;
        record[0x76..0x78].copy_from_slice(&file_acl_hi.to_le_bytes());
    }
    // The time fields stay zero: the recorded semantics pin every
    // inode-creation time to the epoch.
    // i_extra_isize at 0x80 is 32 for both inode sizes.
    record[0x80..0x82].copy_from_slice(&EXTRA_ISIZE.to_le_bytes());
    if let Some(area) = ibody {
        let start: usize = 128 + usize::from(EXTRA_ISIZE);
        let end = start
            .checked_add(area.len())
            .ok_or(Ext4Error::BadGeometry)?;
        if end > record.len() {
            return Err(Ext4Error::BadGeometry);
        }
        record[start..end].copy_from_slice(area);
    }

    // The checksum pair: zero when checksums are off, otherwise
    // computed with the reader's rule. The record length is
    // inode_size, which for 256 still holds the high half because
    // 128 + 32 >= 0x84.
    if let Some(seed) = checksum {
        let has_hi = inode_has_hi(EXTRA_ISIZE, inode_size);
        let csum = crate::inode::inode_checksum(seed, ino.0, 0, &record, has_hi);
        record[0x7C..0x7E].copy_from_slice(&(csum as u16).to_le_bytes());
        if has_hi {
            record[0x82..0x84].copy_from_slice(&((csum >> 16) as u16).to_le_bytes());
        }
    }

    Ok(record)
}

/// Returns whether a record of `inode_size` with `extra_isize` holds
/// `i_checksum_hi`: the record must reach the field, and the
/// kernel's `EXT4_FITS_IN_INODE` test must place it inside the
/// extended area (kernel fs/ext4/ext4.h).
pub(crate) fn inode_has_hi(extra_isize: u16, inode_size: usize) -> bool {
    inode_size >= crate::inode::I_CHECKSUM_HI_OFFSET + 2
        && crate::inode::fits(extra_isize, crate::inode::I_CHECKSUM_HI_OFFSET, 2)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::write::{DirSpec, FormatParams};
    use crate::{FileSystem, Group, Inode};
    use naedoko_block::{BlockDevice, InMemory};

    fn smoke_params() -> FormatParams {
        FormatParams {
            uuid: [
                0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f,
                0x70, 0x81,
            ],
            blocks: 4096,
            block_size: 4096,
            inode_size: 512,
            inodes: None,
            volume_name: String::new(),
            ext64bit: true,
            metadata_csum: true,
            has_journal: true,
        }
    }

    fn smoke_root() -> DirSpec {
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        }
    }

    fn empty_extent_block() -> [u8; 60] {
        let mut b = [0u8; 60];
        // Extent header: magic 0xF30A, entries 0, max 4, depth 0, generation 0.
        b[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
        b[2..4].copy_from_slice(&0u16.to_le_bytes());
        b[4..6].copy_from_slice(&4u16.to_le_bytes());
        b[6..8].copy_from_slice(&0u16.to_le_bytes());
        b[8..12].copy_from_slice(&0u32.to_le_bytes());
        b
    }

    fn le_u16(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
    }

    fn le_u32(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn load_fixture(name: &str) -> Vec<u8> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/scenarios")
            .join(name)
            .join(format!("{name}.img"));
        std::fs::read(&path).unwrap()
    }

    #[test]
    fn reader_reads_written_inode() {
        let params = smoke_params();
        let total = params.blocks * u64::from(params.block_size);
        let mut dev = InMemory::new(total);
        let mut w = crate::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

        let spec = NewInode {
            mode: 0o100644,
            uid: 1000,
            gid: 1000,
            links: 1,
            flags: 0x80000,
            i_block: empty_extent_block(),
            size: 7,
            blocks_512: 8,
            xattrs: Vec::new(),
        };
        let ino = w.write_inode(spec).unwrap();
        w.finish().unwrap();

        let fs = FileSystem::open(&dev).unwrap();
        let data = fs.read_inode(ino).unwrap();
        assert_eq!(data.mode, 0o100644);
        assert_eq!(data.uid, 1000);
        assert_eq!(data.gid, 1000);
        assert_eq!(data.size, 7);
        assert_eq!(data.links, 1);
        assert_eq!(data.flags, 0x80000);
        assert_eq!(data.block, empty_extent_block());
        assert_eq!(data.blocks_512(), 8);
        // Times and generation are zero.
        assert_eq!(data.atime, 0);
        assert_eq!(data.ctime, 0);
        assert_eq!(data.mtime, 0);
        assert_eq!(data.crtime, 0);
        assert_eq!(data.generation, 0);
        assert_eq!(data.extra_isize, 32);

        // Raw bytes spot-checks: time fields and generation are zero.
        let block_size = u64::from(params.block_size);
        let table_block = {
            let gdt_off = 1024u64 / block_size + 1;
            let gdt_base = gdt_off * block_size;
            // Descriptor 0 is 64 bytes, inode table at 0x8.
            let mut desc = [0u8; 64];
            dev.read_at(gdt_base, &mut desc).unwrap();
            let lo = u32::from_le_bytes(desc[0x8..0xc].try_into().unwrap());
            let hi = u32::from_le_bytes(desc[0x28..0x2c].try_into().unwrap());
            u64::from(lo) | (u64::from(hi) << 32)
        };
        let table_off = table_block * block_size;
        let inode_size = usize::from(params.inode_size);
        // First written inode is 12 (reserved 1..11).
        assert_eq!(ino, Inode(12));
        let idx = 11usize; // (12-1)
        let rec_off = table_off + idx as u64 * inode_size as u64;
        let mut rec = vec![0u8; inode_size];
        dev.read_at(rec_off, &mut rec).unwrap();
        assert_eq!(le_u32(&rec, 0x08), 0, "i_atime");
        assert_eq!(le_u32(&rec, 0x0c), 0, "i_ctime");
        assert_eq!(le_u32(&rec, 0x10), 0, "i_mtime");
        assert_eq!(le_u32(&rec, 0x14), 0, "i_dtime");
        assert_eq!(le_u32(&rec, 0x64), 0, "i_generation");
        assert_eq!(le_u16(&rec, 0x80), 32, "i_extra_isize");
        assert_eq!(le_u32(&rec, 0x04), 7, "i_size_lo");
        assert_eq!(le_u32(&rec, 0x6c), 0, "i_size_high");
    }

    trait InodeExt {
        fn blocks_512(&self) -> u64;
    }

    impl InodeExt for crate::InodeData {
        fn blocks_512(&self) -> u64 {
            self.block_count
        }
    }

    #[test]
    fn checksum_rule_covers_extra_fields() {
        for inode_size in [512u16, 256u16] {
            let mut params = smoke_params();
            params.inode_size = inode_size;
            let total = params.blocks * u64::from(params.block_size);
            let mut dev = InMemory::new(total);
            let mut w = crate::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
            let spec = NewInode {
                mode: 0o100644,
                uid: 1000,
                gid: 1000,
                links: 1,
                flags: 0x80000,
                i_block: empty_extent_block(),
                size: 7,
                blocks_512: 8,
                xattrs: Vec::new(),
            };
            let ino = w.write_inode(spec).unwrap();
            w.finish().unwrap();

            // Raw record from device.
            let block_size = u64::from(params.block_size);
            let table_block = {
                let gdt_off = 1024u64 / block_size + 1;
                let gdt_base = gdt_off * block_size;
                let desc_size = if params.ext64bit { 64 } else { 32 };
                let mut desc = vec![0u8; desc_size];
                dev.read_at(gdt_base, &mut desc).unwrap();
                let lo = u32::from_le_bytes(desc[0x8..0xc].try_into().unwrap());
                if desc_size == 64 {
                    let hi = u32::from_le_bytes(desc[0x28..0x2c].try_into().unwrap());
                    u64::from(lo) | (u64::from(hi) << 32)
                } else {
                    u64::from(lo)
                }
            };
            let table_off = table_block * block_size;
            let inode_size_usize = usize::from(inode_size);
            let idx = (ino.0 - 1) as usize;
            let rec_off = table_off + idx as u64 * inode_size_usize as u64;
            let mut rec = vec![0u8; inode_size_usize];
            dev.read_at(rec_off, &mut rec).unwrap();

            // Verify i_extra_isize is 32.
            assert_eq!(
                le_u16(&rec, 0x80),
                32,
                "i_extra_isize should be 32 for inode_size {inode_size}"
            );

            // Recompute checksum first-principles with pair zeroed.
            let seed = crate::csum::crc32c(u32::MAX, &params.uuid);
            let generation = le_u32(&rec, 0x64);
            let has_hi = {
                // Fits test: 128 + 32 >= 0x82+2 for both sizes.
                128 + 32 >= 0x82 + 2
            };
            let stored_lo = le_u16(&rec, 0x7c);
            let stored_hi = if has_hi { le_u16(&rec, 0x82) } else { 0 };
            let stored = u32::from(stored_lo) | (u32::from(stored_hi) << 16);
            let calc = crate::inode::inode_checksum(seed, ino.0, generation, &rec, has_hi);
            assert_eq!(
                stored, calc,
                "checksum should match recomputed value for inode_size {inode_size}"
            );

            // Also verify reader accepts it.
            let fs = FileSystem::open(&dev).unwrap();
            let parsed = fs.read_inode(ino).unwrap();
            assert_eq!(parsed.extra_isize, 32);
        }
    }

    #[test]
    fn inode_256_keeps_extra_isize() {
        let mut params = smoke_params();
        params.inode_size = 256;
        let total = params.blocks * u64::from(params.block_size);
        let mut dev = InMemory::new(total);
        let mut w = crate::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
        let spec = NewInode {
            mode: 0o100644,
            uid: 1000,
            gid: 1000,
            links: 1,
            flags: 0x80000,
            i_block: empty_extent_block(),
            size: 7,
            blocks_512: 8,
            xattrs: Vec::new(),
        };
        let ino = w.write_inode(spec).unwrap();
        w.finish().unwrap();

        let fs = FileSystem::open(&dev).unwrap();
        let data = fs.read_inode(ino).unwrap();
        assert_eq!(data.extra_isize, 32);
        assert_eq!(data.atime, 0);
        assert_eq!(data.crtime, 0);

        // Cross-check committed inode-256 fixture.
        let fixture = load_fixture("inode-256");
        let fdev = InMemory::with_data(fixture.clone());
        let ffs = FileSystem::open(&fdev).unwrap();
        let root = ffs.read_inode(Inode(2)).unwrap();
        assert_eq!(root.extra_isize, 32);

        // Raw bytes: i_extra_isize at 0x80 is 32.
        let block_size = 4096u64;
        let gdt_base = 4096u64; // 1024/4096+1 =1, *4096
        let mut desc = [0u8; 64];
        fdev.read_at(gdt_base, &mut desc).unwrap();
        let lo = u32::from_le_bytes(desc[0x8..0xc].try_into().unwrap());
        let hi = u32::from_le_bytes(desc[0x28..0x2c].try_into().unwrap());
        let table_block = u64::from(lo) | (u64::from(hi) << 32);
        let table_off = table_block * block_size;
        let mut rec = [0u8; 256];
        fdev.read_at(table_off + 256, &mut rec).unwrap(); // inode 2 at index 1
        assert_eq!(le_u16(&rec, 0x80), 32);
        let _ = ffs.group_descriptor(Group(0)).unwrap();
    }

    #[test]
    fn no_metacsum_writes_zero_checksum() {
        let mut params = smoke_params();
        params.metadata_csum = false;
        let total = params.blocks * u64::from(params.block_size);
        let mut dev = InMemory::new(total);
        let mut w = crate::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
        let spec = NewInode {
            mode: 0o100644,
            uid: 1000,
            gid: 1000,
            links: 1,
            flags: 0x80000,
            i_block: empty_extent_block(),
            size: 7,
            blocks_512: 8,
            xattrs: Vec::new(),
        };
        let ino = w.write_inode(spec).unwrap();
        w.finish().unwrap();

        // Raw bytes: checksum pair is zero.
        let block_size = u64::from(params.block_size);
        let table_block = {
            let gdt_off = 1024u64 / block_size + 1;
            let gdt_base = gdt_off * block_size;
            let mut desc = [0u8; 32];
            dev.read_at(gdt_base, &mut desc).unwrap();
            u64::from(u32::from_le_bytes(desc[0x8..0xc].try_into().unwrap()))
        };
        let table_off = table_block * block_size;
        let inode_size = usize::from(params.inode_size);
        let idx = (ino.0 - 1) as usize;
        let rec_off = table_off + idx as u64 * inode_size as u64;
        let mut rec = vec![0u8; inode_size];
        dev.read_at(rec_off, &mut rec).unwrap();
        assert_eq!(
            le_u16(&rec, 0x7c),
            0,
            "i_checksum_lo should be 0 without metacsum"
        );
        assert_eq!(
            le_u16(&rec, 0x82),
            0,
            "i_checksum_hi should be 0 without metacsum"
        );
        assert_eq!(le_u16(&rec, 0x80), 32, "i_extra_isize still 32");

        // Reader still parses.
        let fs = FileSystem::open(&dev).unwrap();
        let data = fs.read_inode(ino).unwrap();
        assert_eq!(data.mode, 0o100644);
        assert_eq!(data.extra_isize, 32);
        assert_eq!(data.atime, 0);
    }
}

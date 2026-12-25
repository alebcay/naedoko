//! The inode-record writer: buffered records and their checksum.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::kit::{crc32c, inode_checksum};
use naedoko_block::{BlockDevice, InMemory};
use naedoko_ext4::write::{DirSpec, FormatParams};
use naedoko_ext4::{FileSystem, Group, Inode};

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

#[test]
fn reader_reads_written_inode() {
    let params = smoke_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total);
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();

    let spec = naedoko_ext4::write::inode::NewInode {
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

impl InodeExt for naedoko_ext4::InodeData {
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
        let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
        let spec = naedoko_ext4::write::inode::NewInode {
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
        let seed = crc32c(u32::MAX, &params.uuid);
        let generation = le_u32(&rec, 0x64);
        let has_hi = {
            // Fits test: 128 + 32 >= 0x82+2 for both sizes.
            128 + 32 >= 0x82 + 2
        };
        let stored_lo = le_u16(&rec, 0x7c);
        let stored_hi = if has_hi { le_u16(&rec, 0x82) } else { 0 };
        let stored = u32::from(stored_lo) | (u32::from(stored_hi) << 16);
        let calc = inode_checksum(seed, ino.0, generation, &rec, has_hi);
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
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let spec = naedoko_ext4::write::inode::NewInode {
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
    let fixture = harness::load_fixture("inode-256");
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
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root()).unwrap();
    let spec = naedoko_ext4::write::inode::NewInode {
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

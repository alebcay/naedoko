//! The ext4 reader and writer.
//!
//! The reader walks an ext4 filesystem on a
//! [`BlockDevice`](naedoko_block::BlockDevice) and rejects every
//! malformed structure it meets with [`Ext4Error`]: it never panics
//! and never guesses. The format reference is the kernel ext4
//! documentation at <https://docs.kernel.org/filesystems/ext4/>.
//!
//! The kernel ignores unknown compat and ro_compat bits at mount; this
//! reader rejects any bit outside the `SUPPORTED` sets of
//! [`FeaturesCompat`], [`FeaturesIncompat`] and [`FeaturesRoCompat`],
//! and those three consts form the single change point.
//!
//! This crate is public verification API. Its consumers are the crate's
//! own test suite which checks the writer against this reader as oracle,
//! and the readback tests in `naedoko/tests`. The `pub` on the reader
//! and its types is deliberate and not a demotion candidate.
// demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant
#![allow(dead_code)]
#![allow(unused_imports)] // demoted re-exports retained for internal use; unused after demotion but kept for documentation

mod csum;
mod dir;
mod error;
mod extent;
mod group;
mod inode;
mod superblock;
mod ty;
mod walk;
mod xattr;

pub mod write;

pub use dir::RawDirEntry;
pub use error::Ext4Error;
pub use extent::ExtentMap;
pub use group::GroupDesc;
pub use inode::InodeData;
pub use superblock::{Features, FeaturesCompat, FeaturesIncompat, FeaturesRoCompat, Superblock};
pub use ty::{Block, Group, Inode};
pub use walk::{TreeEntry, TreeKind};

use extent::EXTENTS_FLAG;
use naedoko_block::BlockDevice;
use superblock::EXT4_MAGIC;

/// The extended attributes of one inode: name and value pairs, both
/// byte strings.
///
/// The names are the full on-disk names — the prefix `e_name_index`
/// names plus the stored bytes — with no NUL inside: on disk the name
/// "Does not include trailing NULL"
/// (<https://docs.kernel.org/filesystems/ext4/attributes.html>), and
/// the API adds none. The values are the stored bytes verbatim, binary
/// or text.
pub type XattrList = Vec<(Vec<u8>, Vec<u8>)>;

/// The mode bits that name a file's type: the `i_mode` table's
/// "mutually-exclusive file types" run from 0x1000 to 0xC000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_TYPE_MASK: u16 = 0xF000;

/// The `i_mode` type of a directory: S_IFDIR, 0x4000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_DIR: u16 = 0x4000;

/// The `i_mode` type of a regular file: S_IFREG, 0x8000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_REG: u16 = 0x8000;

/// The `i_mode` type of a symlink: S_IFLNK, 0xA000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_SYMLINK: u16 = 0xA000;

/// The exclusive bound of the fast-symlink size: a target "will be
/// stored in this field [i_block] if the target string is less than 60
/// bytes long" (<https://docs.kernel.org/filesystems/ext4/ifork.html>),
/// so a size below 60 names a target inside the 60-byte `i_block` and
/// a size of 60 or more names one in the data blocks.
pub(crate) const FAST_SYMLINK_LIMIT: u64 = 60;

/// The byte offset of the superblock: the first 1024 bytes of the
/// device are reserved for boot sectors and partition tables, and the
/// superblock starts right after them.
const SUPERBLOCK_OFFSET: u64 = 1024;

/// The superblock's size in bytes
/// (<https://docs.kernel.org/filesystems/ext4/super.html>: "Total size
/// of the superblock is 1024 bytes").
const SUPERBLOCK_SIZE: u64 = 1024;

/// The offset of `s_magic` within the superblock.
const S_MAGIC_OFFSET: u64 = 0x38;

/// The size of `s_magic`: a little-endian 16-bit field.
const MAGIC_SIZE: usize = 2;

/// An ext4 filesystem open on a block device.
///
/// The filesystem borrows the device it reads, and every structure it
/// parses comes from that device.
///
/// Public verification API consumed by the crate's own test suite and
/// the readback tests in `naedoko/tests`.
pub struct FileSystem<'a> {
    device: &'a dyn BlockDevice,
    superblock: Superblock,
}

impl<'a> FileSystem<'a> {
    /// Opens the ext4 filesystem on `device`.
    ///
    /// The superblock starts at byte 1024 and spans 1024 bytes, and
    /// `s_magic` sits at superblock offset 0x38. A device of 1024
    /// bytes or less holds no superblock bytes and fails with
    /// [`Ext4Error::NotExt4`]; so does a device whose readable magic
    /// is not 0xEF53. A device that ends inside the superblock fails
    /// with [`Ext4Error::Truncated`]: after a valid magic, when the
    /// superblock's bytes do not fit, and before the magic whenever
    /// the device ends before it. A superblock that names an
    /// unsupported feature fails with [`Ext4Error::BadFeatureSet`],
    /// impossible geometry fails with [`Ext4Error::BadGeometry`], and
    /// a device read failure fails with [`Ext4Error::Io`].
    pub fn open(device: &'a dyn BlockDevice) -> Result<FileSystem<'a>, Ext4Error> {
        let size = device.size();
        if size <= SUPERBLOCK_OFFSET {
            return Err(Ext4Error::NotExt4);
        }
        // The magic decides whenever the device reaches it.
        if size >= SUPERBLOCK_OFFSET + S_MAGIC_OFFSET + MAGIC_SIZE as u64 {
            let mut raw = [0u8; MAGIC_SIZE];
            device.read_at(SUPERBLOCK_OFFSET + S_MAGIC_OFFSET, &mut raw)?;
            if u16::from_le_bytes(raw) != EXT4_MAGIC {
                return Err(Ext4Error::NotExt4);
            }
        }
        // The device ends inside the superblock: after a valid magic
        // the filesystem is cut short, and before the magic the
        // superblock is cut before it can be told apart from ext4.
        if size < SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE {
            return Err(Ext4Error::Truncated);
        }
        let mut bytes = [0u8; SUPERBLOCK_SIZE as usize];
        device.read_at(SUPERBLOCK_OFFSET, &mut bytes)?;
        let superblock = Superblock::parse(&bytes)?;
        Ok(FileSystem { device, superblock })
    }

    /// Returns the parsed superblock.
    pub fn superblock(&self) -> &Superblock {
        &self.superblock
    }

    /// Returns the number of block groups: the data blocks, from the
    /// first data block to the end of the filesystem, divided into
    /// groups of `s_blocks_per_group` blocks, rounded up.
    pub fn group_count(&self) -> u32 {
        self.superblock.group_count()
    }

    /// Reads and verifies the descriptor of `group`.
    ///
    /// The descriptors form "a single table that follows the
    /// superblock in the first block group"
    /// (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>):
    /// the block after the block that holds the superblock's first
    /// byte, block 2 on 1024-byte blocks and block 1 on every larger
    /// size. Without `meta_bg` — which the reader refuses at open —
    /// that primary table covers every group, one descriptor of
    /// `desc_size` bytes per group.
    ///
    /// A group number at or past [`FileSystem::group_count`] fails
    /// with [`Ext4Error::BadGeometry`], as does a descriptor whose
    /// bitmaps or inode table reach past the end of the filesystem. A
    /// device that ends inside the descriptor fails with
    /// [`Ext4Error::Truncated`], and under `metadata_csum` a checksum
    /// that does not match the descriptor's bytes fails with
    /// [`Ext4Error::ChecksumMismatch`]. A device read failure fails
    /// with [`Ext4Error::Io`].
    pub fn group_descriptor(&self, group: Group) -> Result<GroupDesc, Ext4Error> {
        let sb = &self.superblock;
        if group.0 >= sb.group_count() {
            return Err(Ext4Error::BadGeometry);
        }
        // The superblock starts at byte 1024; the table is the next
        // block: floor(SUPERBLOCK_OFFSET / block_size) + 1.
        let gdt_block = SUPERBLOCK_OFFSET / sb.block_size() + 1;
        let desc_size = u64::from(sb.desc_size());
        let start = gdt_block
            .checked_mul(sb.block_size())
            .ok_or(Ext4Error::BadGeometry)?;
        let offset = group
            .offset_in(start, desc_size)
            .ok_or(Ext4Error::BadGeometry)?;
        let end = offset
            .checked_add(desc_size)
            .ok_or(Ext4Error::BadGeometry)?;
        if end > self.device.size() {
            return Err(Ext4Error::Truncated);
        }
        let mut bytes = [0u8; superblock::MAX_DESC_SIZE as usize];
        self.device
            .read_at(offset, &mut bytes[..desc_size as usize])?;
        GroupDesc::parse(sb, group, &bytes[..desc_size as usize])
    }

    /// Reads and verifies the inode numbered `ino`.
    ///
    /// The inode lives in the block group named by
    /// `(ino - 1) / s_inodes_per_group`, at index
    /// `(ino - 1) % s_inodes_per_group` of that group's inode table
    /// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
    /// "There is no inode 0", and a number above `s_inodes_count`
    /// names nothing: both fail with [`Ext4Error::BadInode`]. A record
    /// whose `i_extra_isize` is not a multiple of four or reaches past
    /// the record fails with [`Ext4Error::BadInode`] as well, as does
    /// a size past the 2^32 logical blocks the extent format
    /// addresses, and under `metadata_csum` a checksum that does not
    /// match the record's bytes fails with
    /// [`Ext4Error::ChecksumMismatch`]. A device that ends inside the
    /// record fails with [`Ext4Error::Truncated`], a group the
    /// descriptor table does not hold fails with
    /// [`Ext4Error::BadGeometry`], and a device read failure fails
    /// with [`Ext4Error::Io`].
    pub fn read_inode(&self, ino: Inode) -> Result<InodeData, Ext4Error> {
        self.inode_and_record(ino).map(|(inode, _)| inode)
    }

    /// Reads the raw `s_inode_size` record of the inode `ino`.
    ///
    /// The geometry errors are the ones [`FileSystem::read_inode`]
    /// documents: a number no inode table holds fails with
    /// [`Ext4Error::BadInode`], an inode-table offset that overflows
    /// or reaches past the device fails with
    /// [`Ext4Error::BadGeometry`] or [`Ext4Error::Truncated`], and a
    /// device read failure fails with [`Ext4Error::Io`].
    fn inode_record(&self, ino: Inode) -> Result<Vec<u8>, Ext4Error> {
        let sb = &self.superblock;
        if ino.0 == 0 || u64::from(ino.0) > sb.inodes_count() {
            return Err(Ext4Error::BadInode);
        }
        let index = ino.0 - 1;
        let desc = self.group_descriptor(Group(index / sb.inodes_per_group()))?;
        let within = u64::from(index % sb.inodes_per_group())
            .checked_mul(u64::from(sb.inode_size()))
            .ok_or(Ext4Error::BadGeometry)?;
        let offset = desc
            .inode_table()
            .byte_offset(sb.block_size())
            .and_then(|start| start.checked_add(within))
            .ok_or(Ext4Error::BadGeometry)?;
        let end = offset
            .checked_add(u64::from(sb.inode_size()))
            .ok_or(Ext4Error::BadGeometry)?;
        if end > self.device.size() {
            return Err(Ext4Error::Truncated);
        }
        let mut record = vec![0u8; usize::from(sb.inode_size())];
        self.device.read_at(offset, &mut record)?;
        Ok(record)
    }

    /// Reads the inode `ino` with its raw record: the parsed data and
    /// the `s_inode_size` bytes it came from, for the callers that
    /// read both the fields and the bytes behind them.
    fn inode_and_record(&self, ino: Inode) -> Result<(InodeData, Vec<u8>), Ext4Error> {
        let record = self.inode_record(ino)?;
        let inode = InodeData::parse(&self.superblock, ino, &record)?;
        Ok((inode, record))
    }

    /// Reads the data of the inode numbered `ino`.
    ///
    /// The inode's extent tree maps its logical blocks to the device's
    /// physical blocks (<https://docs.kernel.org/filesystems/ext4/ifork.html>):
    /// a depth-zero root holds its extents in the inode itself, and a
    /// deeper tree is walked one node block per level. The returned
    /// bytes number exactly the inode's size: a block inside an
    /// unwritten extent reads as zeros, and so does a block no extent
    /// covers, a hole in a sparse file. An inode of size zero returns
    /// no bytes.
    ///
    /// An inode without the extents flag (0x80000) in its `i_flags`
    /// uses the old direct/indirect block map, which the reader does
    /// not follow: it fails with [`Ext4Error::BadInode`], as does a
    /// size past the 2^32 logical blocks the extent format addresses.
    /// A malformed tree or node fails with [`Ext4Error::BadExtent`],
    /// and under `metadata_csum` a node whose checksum does not match
    /// fails with [`Ext4Error::ChecksumMismatch`]. A device that ends
    /// inside a block the tree claims fails with
    /// [`Ext4Error::Truncated`], under `metadata_csum` a checksum that
    /// does not match the inode's record fails with
    /// [`Ext4Error::ChecksumMismatch`], and a device read failure fails
    /// with [`Ext4Error::Io`]. The whole file is materialized in
    /// memory, and a size the host cannot allocate fails with
    /// [`Ext4Error::MaterializeFailed`] instead of aborting the
    /// process: a sparse file may be far larger than the device, so
    /// the size alone is never a bound.
    pub fn read_file(&self, ino: Inode) -> Result<Vec<u8>, Ext4Error> {
        let inode = self.read_inode(ino)?;
        let map = ExtentMap::from_inode(self, ino, &inode)?;
        let size = inode.size;
        if size == 0 {
            return Ok(Vec::new());
        }
        let block_size = self.superblock.block_size();
        // The block buffer is allocated at the first read: the bounds
        // check below then proves the device holds a whole block, so
        // the allocation never passes the image's own size.
        let block_capacity = usize::try_from(block_size).map_err(|_| Ext4Error::BadGeometry)?;
        let mut block = Vec::new();
        // The eager reservation is capped at the device's size: a
        // sparse file can be far larger than the image, and the Vec
        // grows on demand past the cap. try_reserve keeps a huge
        // claim from aborting the process: the reservation fails
        // with MaterializeFailed instead.
        let mut content = Vec::new();
        content
            .try_reserve(
                usize::try_from(size.min(self.device.size()))
                    .map_err(|_| Ext4Error::MaterializeFailed)?,
            )
            .map_err(|_| Ext4Error::MaterializeFailed)?;
        for logical in 0..size.div_ceil(block_size) {
            // The bytes this block contributes: the whole block, or
            // the size's remainder in the last one.
            let file_offset = logical.checked_mul(block_size).ok_or(Ext4Error::BadInode)?;
            let take = usize::try_from((size - file_offset).min(block_size))
                .map_err(|_| Ext4Error::BadInode)?;
            match map.block_at(logical)? {
                Some((physical, false)) => {
                    let offset = physical
                        .byte_offset(block_size)
                        .ok_or(Ext4Error::BadGeometry)?;
                    let end = offset
                        .checked_add(block_size)
                        .ok_or(Ext4Error::BadGeometry)?;
                    if end > self.device.size() {
                        return Err(Ext4Error::Truncated);
                    }
                    block.resize(block_capacity, 0);
                    self.device.read_at(offset, &mut block)?;
                    content
                        .try_reserve(take)
                        .map_err(|_| Ext4Error::MaterializeFailed)?;
                    content.extend_from_slice(&block[..take]);
                }
                // A hole in a sparse file and a block inside an
                // unwritten extent both read as zeros. The length is
                // reserved first: try_reserve fails with
                // MaterializeFailed instead of letting the resize
                // abort the process.
                _ => {
                    let new_len = content
                        .len()
                        .checked_add(take)
                        .ok_or(Ext4Error::MaterializeFailed)?;
                    content
                        .try_reserve(take)
                        .map_err(|_| Ext4Error::MaterializeFailed)?;
                    content.resize(new_len, 0);
                }
            }
        }
        Ok(content)
    }

    /// Lists the entries of the directory inode `ino`.
    ///
    /// "A directory is a series of data blocks and each block contains
    /// a linear array of directory entries"
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>): on
    /// a directory without the INDEX flag, or on a filesystem without
    /// the `dir_index` feature — together the kernel's `is_dx` — the
    /// walk reads every data block the inode's extent map covers and
    /// advances by each record's `rec_len` until the block ends. On an
    /// indexed directory the first block is a `dx_root` and the walk
    /// instead traverses the hashed tree, collecting every leaf block
    /// it names, on however many levels of `dx_node` blocks the tree
    /// holds. The entries come back in the order the blocks hold them,
    /// dot and dotdot included, and the checksum tails under
    /// `metadata_csum` are never among them: they are data, verified
    /// as the bytes they are. An entry whose inode is zero is unused
    /// and the listing skips it.
    ///
    /// A directory's bytes are whole filesystem blocks: a size that
    /// ends inside a block leaves a final block whose records cannot
    /// be walked, and the listing rejects it. An inode whose `i_mode`
    /// type is not a directory (0x4000), and a filesystem without the
    /// `filetype` feature, whose `ext4_dir_entry` records the reader
    /// does not parse, fail with [`Ext4Error::BadDirectory`], as do
    /// the malformed records and index blocks the walks reject. Under
    /// `metadata_csum` a directory block whose tail checksum does not
    /// match fails with [`Ext4Error::ChecksumMismatch`]. The errors of
    /// [`FileSystem::read_inode`] and [`FileSystem::read_file`] pass
    /// through, among them the device cut inside a data block.
    pub fn list_dir(&self, ino: Inode) -> Result<Vec<RawDirEntry>, Ext4Error> {
        let inode = self.read_inode(ino)?;
        if inode.mode & MODE_TYPE_MASK != MODE_DIR {
            return Err(Ext4Error::BadDirectory);
        }
        if !self
            .superblock
            .features()
            .incompat
            .contains(FeaturesIncompat::FILETYPE)
        {
            return Err(Ext4Error::BadDirectory);
        }
        let content = self.read_file(ino)?;
        let block_size = usize::try_from(self.superblock.block_size())
            // A block size past the address space cannot occur: the
            // superblock validation bounds it by the device's size.
            .map_err(|_| Ext4Error::BadGeometry)?;
        // A directory's bytes are whole blocks in every filesystem the
        // reader meets: a size that ends inside a block names a partial
        // final block, and no walk can read its records.
        if !content.len().is_multiple_of(block_size) {
            return Err(Ext4Error::BadDirectory);
        }
        let mut entries = Vec::new();
        if inode.flags & dir::INDEX_FLAG != 0
            && self
                .superblock
                .features()
                .compat
                .contains(FeaturesCompat::DIR_INDEX)
        {
            dir::list_indexed(
                &self.superblock,
                ino,
                inode.generation,
                &content,
                &mut entries,
            )?;
        } else {
            for block in content.chunks(block_size) {
                dir::parse_block(&self.superblock, ino, inode.generation, block, &mut entries)?;
            }
        }
        Ok(entries)
    }

    /// Returns the inode that `name` names inside the directory
    /// `dir`.
    ///
    /// The scan is linear over the directory's collected entries: an
    /// indexed directory narrows nothing to one leaf, because hash
    /// computation is a writer concern this reader does not carry. A
    /// name no entry carries fails with [`Ext4Error::NotFound`]; a
    /// directory the listing cannot walk fails with the error
    /// [`FileSystem::list_dir`] reports, among them
    /// [`Ext4Error::BadDirectory`] when `dir` names no directory.
    pub fn lookup(&self, dir: Inode, name: &[u8]) -> Result<Inode, Ext4Error> {
        for entry in self.list_dir(dir)? {
            if entry.name == name {
                return Ok(entry.ino);
            }
        }
        Err(Ext4Error::NotFound)
    }

    /// Reads the target of the symlink inode `ino`.
    ///
    /// "The target of a symbolic link will be stored in this field
    /// [i_block] if the target string is less than 60 bytes long.
    /// Otherwise, either extents or block maps will be used to
    /// allocate data blocks to store the link target"
    /// (<https://docs.kernel.org/filesystems/ext4/ifork.html>): a
    /// target shorter than 60 bytes comes back straight from the
    /// inode's `i_block`, and a longer one reads through the extent
    /// map like any file's data. The target's size equals its length,
    /// so the returned bytes number exactly `i_size`.
    ///
    /// An inode whose `i_mode` type is not a symlink (0xA000) fails
    /// with [`Ext4Error::BadInode`], as does a fast symlink of size
    /// zero — the kernel refuses the same shape at inode read
    /// ("invalid fast symlink length", kernel fs/ext4/inode.c) — and a
    /// fast symlink with the extents flag set, a shape no conformant
    /// creator writes and e2fsck's pass 1 refuses (kernel
    /// fs/ext4/namei.c clears the flag; e2fsck pass1.c). The errors of
    /// [`FileSystem::read_inode`] and [`FileSystem::read_file`] pass
    /// through, among them [`Ext4Error::BadInode`] for a slow symlink
    /// without the extents flag, whose indirect block map the reader
    /// does not follow, and [`Ext4Error::Truncated`] for a device cut
    /// inside a data block the target claims.
    pub fn read_symlink(&self, ino: Inode) -> Result<Vec<u8>, Ext4Error> {
        let inode = self.read_inode(ino)?;
        if inode.mode & MODE_TYPE_MASK != MODE_SYMLINK {
            return Err(Ext4Error::BadInode);
        }
        if inode.size < FAST_SYMLINK_LIMIT {
            // A target is a byte string on disk, not text: the kernel
            // stores the bytes readlink(2) returns and validates no
            // encoding. The reader returns the raw bytes for the same
            // reason — a String would force a reject-or-lossy choice
            // the format never asks for.
            if inode.size == 0 {
                return Err(Ext4Error::BadInode);
            }
            if inode.flags & EXTENTS_FLAG != 0 {
                return Err(Ext4Error::BadInode);
            }
            // The size is under 60, so it always fits a usize; the
            // checked conversion keeps the method panic-free all the
            // same.
            let size = usize::try_from(inode.size).map_err(|_| Ext4Error::BadInode)?;
            Ok(inode.block[..size].to_vec())
        } else {
            self.read_file(ino)
        }
    }

    /// Lists the extended attributes of the inode `ino`.
    ///
    /// "There are two places where extended attributes can be found"
    /// (<https://docs.kernel.org/filesystems/ext4/attributes.html>):
    /// the inode body — "between the end of each inode entry and the
    /// beginning of the next inode entry", past the 128-byte base
    /// structure and `i_extra_isize` — and "the block pointed to by
    /// inode.i_file_acl". The listing reads the ibody pairs first and
    /// the block's after them, the order the kernel's listxattr
    /// returns them in (kernel fs/ext4/xattr.c, `ext4_listxattr`).
    /// Each pair is the attribute's full name — the prefix its
    /// `e_name_index` names plus the stored bytes — and its value,
    /// both byte strings: "Keys are generally assumed to be ASCIIZ
    /// strings, whereas values can be strings or binary data", and
    /// the reader returns exactly the stored bytes of each. An inode
    /// that holds none anywhere returns an empty list.
    ///
    /// The listing rejects what the kernel's `check_xattrs` refuses
    /// (kernel fs/ext4/xattr.c) with [`Ext4Error::BadXattr`]: an entry
    /// whose successor's marker does not fit its area, a name holding
    /// a NUL inside its `e_name_len` bytes, a value offset past the
    /// area or reaching into the entry array, a value whose size or
    /// 4-rounded size does not fit, a name index the documented table
    /// names no prefix for, a nonzero `e_value_inum`, whose ea_inode
    /// feature the reader refuses at open, and an external block whose
    /// magic or block count is wrong, or whose number the filesystem
    /// does not hold. Under `metadata_csum` an external block whose
    /// `h_checksum` does not match its bytes fails with
    /// [`Ext4Error::ChecksumMismatch`]. A device that ends inside the
    /// external block fails with [`Ext4Error::Truncated`], and the
    /// errors of [`FileSystem::read_inode`] pass through.
    pub fn xattrs(&self, ino: Inode) -> Result<XattrList, Ext4Error> {
        let (inode, record) = self.inode_and_record(ino)?;
        let mut out = Vec::new();
        xattr::list_ibody(&inode, &record, &mut out)?;
        xattr::list_block(&self.superblock, self.device, inode.file_acl, &mut out)?;
        Ok(out)
    }
}

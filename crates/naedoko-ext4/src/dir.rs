//! Directory blocks: [`RawDirEntry`], the per-block walk over the
//! `rec_len` chain, and the hashed-tree index blocks — `dx_root` and
//! `dx_node` — that replace the walk on an indexed directory.

use crate::csum;
use crate::superblock::{FeaturesRoCompat, Superblock};
use crate::{Ext4Error, Inode};
use std::collections::BTreeSet;
use zerocopy::FromBytes;
use zerocopy::byteorder::little_endian::{U16, U32};

/// The size of an `ext4_dir_entry_2` header: a 32-bit inode, a 16-bit
/// `rec_len`, an 8-bit `name_len` and an 8-bit `file_type`
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>). A
/// record shorter than its own header holds no entry, and the walk
/// rejects it.
pub(crate) const DIRENT_HEADER_SIZE: usize = 8;

/// The file-type code the checksum tail carries: 0xDE, "File type,
/// which must be 0xDE"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
pub(crate) const TAIL_FILE_TYPE: u8 = 0xDE;

/// The size of the checksum tail, `struct ext4_dir_entry_tail`: four
/// reserved bytes, a 16-bit `rec_len`, an 8-bit name length, an 8-bit
/// file type and a 32-bit checksum
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
pub(crate) const TAIL_SIZE: usize = 12;

/// The `rec_len` the checksum tail must carry: 12, the tail's own
/// size (<https://docs.kernel.org/filesystems/ext4/directory.html>).
pub(crate) const TAIL_REC_LEN: u16 = 12;

/// The INDEX flag in `i_flags`, 0x1000, "hash-indexed directory"
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>): set on a
/// directory whose first block holds a `dx_root` and whose entries the
/// reader collects through the hashed tree.
pub(crate) const INDEX_FLAG: u32 = 0x1000;

/// The size of a `dx_entry`: a 32-bit hash and a 32-bit block
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
pub(crate) const DX_ENTRY_SIZE: usize = 8;

/// The size of a `dx_tail`: a 32-bit reserved word and a 32-bit
/// checksum
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
pub(crate) const DX_TAIL_SIZE: usize = 8;

/// The `dx_root_info.info_length` the format defines: "Length of the
/// tree information, 0x8"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>). The
/// `dx_entry` array starts right after it, at block offset 32.
const DX_INFO_LENGTH: u8 = 8;

/// The `dx_root.dot.rec_len`: 12, "Length of this record"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>). The dot
/// record is 12 bytes, so the fake dotdot record starts right after it.
pub(crate) const DX_DOT_REC_LEN: u16 = 12;

/// The offset of the `dx_root_info` within a `dx_root`: the 12-byte dot
/// record plus the 12-byte dotdot record
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
pub(crate) const DX_ROOT_INFO_OFFSET: usize = 24;

/// The offset of the countlimit within a `dx_root`: the 8-byte
/// `dx_root_info` ends here, and "the first dx_entry" overlays it, its
/// hash field holding `limit` and `count`
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
pub(crate) const DX_ROOT_COUNTLIMIT_OFFSET: usize = 32;

/// The offset of the countlimit within a `dx_node`: right after the
/// 8-byte fake dirent. The kernel's `struct dx_node` lays the entries
/// out this way (fs/ext4/namei.h), and the block's last eight bytes
/// hold the `dx_tail` only under that layout. The directory
/// documentation's dx_node table places the entries two bytes further
/// on, at 0x12; the kernel and every image the ecosystem writes are the
/// authority.
pub(crate) const DX_NODE_COUNTLIMIT_OFFSET: usize = 8;

/// The most `indirect_levels` a supported filesystem holds. The kernel
/// refuses `indirect_levels >= EXT4_HTREE_LEVEL_COMPAT` (2) unless the
/// largedir feature is set (kernel fs/ext4/namei.c, dx_probe; kernel
/// fs/ext4/ext4.h), and the reader refuses largedir at open, so one
/// level of interior nodes is the deepest tree it can meet. The
/// directory documentation's "cannot be larger than 2" is looser than
/// the kernel; the kernel governs.
pub(crate) const MAX_INDIRECT_LEVELS: u8 = 1;

// The dirent, the tail and the index-block structures are zerocopy
// structs for the same reason as the superblock: one declaration per
// documented field fixes the layout at compile time, and the const size
// assertions below prove each is complete. Every documented field sits
// at an offset that matches its natural alignment, so #[repr(C)]
// reproduces the documented layouts with no implicit padding. The field
// names and offsets follow
// https://docs.kernel.org/filesystems/ext4/directory.html.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDirent {
    inode: U32,
    rec_len: U16,
    // name_len and file_type are single bytes: no endianness to
    // choose, so plain u8 serves where the other fields wrap a
    // little-endian integer.
    name_len: u8,
    file_type: u8,
}

const _: () = assert!(core::mem::size_of::<RawDirent>() == DIRENT_HEADER_SIZE);

#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDirEntryTail {
    det_reserved_zero1: U32,
    det_rec_len: U16,
    det_reserved_zero2: u8,
    det_reserved_ft: u8,
    det_checksum: U32,
}

const _: () = assert!(core::mem::size_of::<RawDirEntryTail>() == TAIL_SIZE);

/// `struct dx_root_info`: the tree's own header, 8 bytes at the dotdot
/// record's end (<https://docs.kernel.org/filesystems/ext4/directory.html>).
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDxRootInfo {
    reserved_zero: U32,
    hash_version: u8,
    info_length: u8,
    indirect_levels: u8,
    unused_flags: u8,
}

const _: () = assert!(core::mem::size_of::<RawDxRootInfo>() == DX_INFO_LENGTH as usize);

/// `struct dx_countlimit`: the `limit` and `count` fields that overlay
/// the first `dx_entry` of an index block
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDxCountlimit {
    limit: U16,
    count: U16,
}

const _: () = assert!(core::mem::size_of::<RawDxCountlimit>() == 4);

/// `struct dx_entry`: a hash and the logical block it leads to
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDxEntry {
    hash: U32,
    block: U32,
}

const _: () = assert!(core::mem::size_of::<RawDxEntry>() == DX_ENTRY_SIZE);

/// `struct dx_tail`: the checksum record an index block ends with under
/// `metadata_csum`
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C)]
struct RawDxTail {
    dt_reserved: U32,
    dt_checksum: U32,
}

const _: () = assert!(core::mem::size_of::<RawDxTail>() == DX_TAIL_SIZE);

/// One entry of a directory, as the reader parsed it from a data block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawDirEntry {
    /// The entry's name: "File name" of up to
    /// `EXT4_NAME_LEN` bytes
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>),
    /// at most 255.
    pub name: Vec<u8>,
    /// `inode`: "Number of the inode that this directory entry points
    /// to" (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    pub ino: Inode,
    /// `file_type`: the file type code of the entry, for example 1
    /// for a regular file and 2 for a directory
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>).
    /// The code comes from the dirent, not the inode: the inode's
    /// `i_mode` stays the authority on the file's type.
    pub kind: u8,
}

/// Parses the entries of one directory leaf block into `entries`.
///
/// A directory is "a series of data blocks and each block contains a
/// linear array of directory entries"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>): the
/// walk advances by each record's `rec_len` and stops where the entries
/// end. The block is one whole filesystem block; the listing rejects a
/// directory whose size ends inside a block before it gets here. Under
/// `metadata_csum` the block ends in a checksum tail, "a phony
/// `struct ext4_dir_entry` placed at the end of each leaf block to hold
/// the checksum": the tail is verified first and the walk then stops 12
/// bytes before the block's end, so the tail is never returned as an
/// entry.
///
/// The walk fails with [`Ext4Error::BadDirectory`] when the block is
/// not a whole filesystem block, when a record is shorter than the
/// 8-byte entry minimum, when a record reaches past the entries' end of
/// the block, when a record's name does not fit inside it, or when an
/// entry names an inode the filesystem does not have. An entry whose
/// inode is zero is unused, "signified by inode = 0", and the walk
/// skips it without returning it. Under `metadata_csum` a tail whose
/// marker fields do not match fails with [`Ext4Error::BadDirectory`]
/// and a checksum that does not match the block's bytes fails with
/// [`Ext4Error::ChecksumMismatch`].
pub(crate) fn parse_block(
    sb: &Superblock,
    ino: Inode,
    generation: u32,
    block: &[u8],
    entries: &mut Vec<RawDirEntry>,
) -> Result<(), Ext4Error> {
    let block_size = usize::try_from(sb.block_size()).map_err(|_| Ext4Error::BadGeometry)?;
    // A directory block is a whole filesystem block: the caller rejects
    // a directory whose size ends inside a block, and anything shorter
    // cannot hold the records the walk reads.
    if block.len() != block_size {
        return Err(Ext4Error::BadDirectory);
    }
    // The entries end where the checksum tail begins under
    // metadata_csum, and where the block ends otherwise.
    let walk_end = if sb
        .features()
        .ro_compat
        .contains(FeaturesRoCompat::METADATA_CSUM)
    {
        verify_tail(sb, ino, generation, block)?;
        block_size - TAIL_SIZE
    } else {
        block_size
    };

    let mut offset = 0usize;
    while offset < walk_end {
        let Some(header) = block.get(offset..offset + DIRENT_HEADER_SIZE) else {
            // A block whose last record is cut short inside its
            // header names no entry the format can hold.
            return Err(Ext4Error::BadDirectory);
        };
        let raw = RawDirent::read_from_bytes(header).map_err(|_| Ext4Error::BadDirectory)?;
        let rec_len = usize::from(raw.rec_len.get());
        // A record shorter than its own header cannot hold the fields
        // the walk has just read.
        if rec_len < DIRENT_HEADER_SIZE {
            return Err(Ext4Error::BadDirectory);
        }
        let end = offset.checked_add(rec_len).ok_or(Ext4Error::BadDirectory)?;
        if end > walk_end {
            return Err(Ext4Error::BadDirectory);
        }
        let name_len = usize::from(raw.name_len);
        if DIRENT_HEADER_SIZE + name_len > rec_len {
            return Err(Ext4Error::BadDirectory);
        }
        let inode = raw.inode.get();
        if u64::from(inode) > sb.inodes_count() {
            return Err(Ext4Error::BadDirectory);
        }
        if inode != 0 {
            // The bounds checks above prove the name fits inside the
            // record and the record inside the block; get keeps the
            // slice panic-free all the same.
            let name = block
                .get(offset + DIRENT_HEADER_SIZE..offset + DIRENT_HEADER_SIZE + name_len)
                .ok_or(Ext4Error::BadDirectory)?
                .to_vec();
            entries.push(RawDirEntry {
                name,
                ino: Inode(inode),
                kind: raw.file_type,
            });
        }
        offset = end;
    }
    Ok(())
}

/// Verifies the checksum tail at the end of a full directory block
/// under `metadata_csum`.
///
/// The tail is the last 12 bytes of the block, and its marker fields
/// must name it: an inode of zero, a `rec_len` of 12, a name length of
/// zero and the file-type code 0xDE, "to fool old software into
/// ignoring an apparently empty directory entry"
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>). The
/// checksum is "calculated against the FS UUID (or the checksum seed,
/// if that feature is enabled for the fs), the directory's inode
/// number, the directory's inode generation number, and the entire
/// directory entry block up to (but not including) the fake directory
/// entry": crc32c over the seed, the inode number and the generation
/// as little-endian u32s, then the block's bytes before the tail.
fn verify_tail(
    sb: &Superblock,
    ino: Inode,
    generation: u32,
    block: &[u8],
) -> Result<(), Ext4Error> {
    let tail_at = block
        .len()
        .checked_sub(TAIL_SIZE)
        .ok_or(Ext4Error::BadDirectory)?;
    let raw =
        RawDirEntryTail::read_from_bytes(block.get(tail_at..).ok_or(Ext4Error::BadDirectory)?)
            .map_err(|_| Ext4Error::BadDirectory)?;
    if raw.det_reserved_zero1.get() != 0
        || raw.det_rec_len.get() != TAIL_REC_LEN
        || raw.det_reserved_zero2 != 0
        || raw.det_reserved_ft != TAIL_FILE_TYPE
    {
        return Err(Ext4Error::BadDirectory);
    }
    let mut seed = csum::crc32c(sb.checksum_seed(), &ino.0.to_le_bytes());
    seed = csum::crc32c(seed, &generation.to_le_bytes());
    if csum::crc32c(seed, &block[..tail_at]) != raw.det_checksum.get() {
        return Err(Ext4Error::ChecksumMismatch);
    }
    Ok(())
}

/// Walks the hashed tree of an indexed directory and parses every leaf
/// block into `entries`.
///
/// "The root of the tree always lives in the first data block of the
/// directory" as a `dx_root`, and under it "the blocks pointed to by
/// the root node's map are interior nodes" — `dx_node` blocks — with
/// "Leaf nodes" holding the entries
/// (<https://docs.kernel.org/filesystems/ext4/directory.html>). The
/// walk validates every index block it meets, verifies its `dx_tail`
/// under `metadata_csum`, and collects each entry's block exactly once:
/// dot and dotdot come from the `dx_root`'s two fake dirent records,
/// and every leaf is parsed by [`parse_block`]. The entry hashes stay
/// unread: a full traversal needs no hash, and hash computation is a
/// writer concern.
///
/// The walk fails with [`Ext4Error::BadDirectory`] when the `dx_root`'s
/// fake dot or dotdot record carries another length than the format
/// defines, when its `dx_root_info` is not the 8-byte structure with a
/// zero reserved word, when its `indirect_levels` passes the one level
/// a filesystem without largedir holds, when a `dx_node`'s first record
/// is not the unused whole-block fake dirent, when either block's
/// `limit` misses its entry capacity or its `count` is zero or passes
/// the limit, when an entry names a block the directory does not hold,
/// and when any block is named twice: a leaf referenced again, an index
/// that loops, or the root itself. The visited set also bounds the walk
/// to one pass per block, so no index cycle can loop it. Under
/// `metadata_csum` an index block whose tail checksum does not match
/// its bytes fails with [`Ext4Error::ChecksumMismatch`]. The limit and
/// count are checked before the checksum, so a mutation of either
/// fails as a malformed count even though it also breaks the checksum.
pub(crate) fn list_indexed(
    sb: &Superblock,
    ino: Inode,
    generation: u32,
    content: &[u8],
    entries: &mut Vec<RawDirEntry>,
) -> Result<(), Ext4Error> {
    let mut tree = Htree {
        sb,
        ino,
        generation,
        content,
        block_size: usize::try_from(sb.block_size()).map_err(|_| Ext4Error::BadGeometry)?,
        entries: Vec::new(),
        visited: BTreeSet::new(),
    };
    tree.root()?;
    entries.append(&mut tree.entries);
    Ok(())
}

/// The traversal of one indexed directory: the state the walk carries
/// from block to block.
struct Htree<'a> {
    /// The superblock the directory lives under.
    sb: &'a Superblock,
    /// The directory's inode number and generation: the `dx_tail`
    /// checksum folds both in.
    ino: Inode,
    generation: u32,
    /// The directory's whole content: every block the index can name.
    content: &'a [u8],
    /// The block size in bytes.
    block_size: usize,
    /// The entries the walk has collected.
    entries: Vec<RawDirEntry>,
    /// Every block the walk has collected, the root included: a block
    /// named twice fails the walk, and the set bounds it to one pass
    /// per block, so no index cycle can loop it.
    visited: BTreeSet<u64>,
}

impl Htree<'_> {
    /// Parses the `dx_root` and descends into every entry's block.
    fn root(&mut self) -> Result<(), Ext4Error> {
        let Some(bytes) = self.content.get(..self.block_size) else {
            return Err(Ext4Error::BadDirectory);
        };

        // "By ext2 custom, the '.' and '..' entries must appear at the
        // beginning of this first block, so they are put here as two
        // struct ext4_dir_entry_2s and not stored in the tree"
        // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
        // Their record lengths are what identify the block as a dx_root:
        // dot holds 12 bytes and dotdot "block_size - 12. The record
        // length is long enough to cover all htree data" — the kernel's
        // get_dx_countlimit reads the same two lengths to find the
        // countlimit (kernel fs/ext4/namei.c).
        let dot = read_dirent(bytes, 0)?;
        if dot.rec_len.get() != DX_DOT_REC_LEN {
            return Err(Ext4Error::BadDirectory);
        }
        let dotdot = read_dirent(bytes, usize::from(DX_DOT_REC_LEN))?;
        if usize::from(dotdot.rec_len.get()) != self.block_size - usize::from(DX_DOT_REC_LEN) {
            return Err(Ext4Error::BadDirectory);
        }

        // The dx_root_info follows the two records: a zero reserved
        // word, then the tree's own header. The kernel's
        // get_dx_countlimit refuses a root whose info is not the
        // documented 8-byte structure; the reader does the same. The
        // hash_version and unused_flags it carries are lookup concerns
        // — the kernel's dx_probe validates them before it computes
        // hashes — and a full traversal computes none.
        let info = RawDxRootInfo::read_from_bytes(
            bytes
                .get(DX_ROOT_INFO_OFFSET..DX_ROOT_INFO_OFFSET + usize::from(DX_INFO_LENGTH))
                .ok_or(Ext4Error::BadDirectory)?,
        )
        .map_err(|_| Ext4Error::BadDirectory)?;
        if info.reserved_zero.get() != 0 || info.info_length != DX_INFO_LENGTH {
            return Err(Ext4Error::BadDirectory);
        }
        if info.indirect_levels > MAX_INDIRECT_LEVELS {
            return Err(Ext4Error::BadDirectory);
        }

        // Dot and dotdot are entries like any other, and come first.
        self.push_root_entry(&dot, bytes, 0)?;
        self.push_root_entry(&dotdot, bytes, usize::from(DX_DOT_REC_LEN))?;

        // The countlimit, validated as a whole before the walk
        // descends: the entries in use are exactly `count`, starting
        // with the one the countlimit overlays.
        let countlimit = self.countlimit(bytes, DX_ROOT_COUNTLIMIT_OFFSET, self.root_capacity())?;
        // The root itself is a collected block: an entry that names
        // block 0 loops the tree back to its start.
        self.visited.insert(0);
        for i in 0..usize::from(countlimit.count.get()) {
            let child = self.entry_block(bytes, DX_ROOT_COUNTLIMIT_OFFSET, i)?;
            self.descend(child, 1, info.indirect_levels)?;
        }
        Ok(())
    }

    /// Parses one `dx_node` and descends into every entry's block.
    ///
    /// "Interior nodes of an htree are recorded as struct dx_node":
    /// a zeroed fake dirent header whose `rec_len` covers the whole
    /// block, hiding the node from a linear walk
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>;
    /// kernel fs/ext4/namei.c, is_dx_internal_node reads the same two
    /// fields).
    fn node(&mut self, bytes: &[u8], depth: usize, levels: u8) -> Result<(), Ext4Error> {
        let fake = read_dirent(bytes, 0)?;
        if fake.inode.get() != 0 || usize::from(fake.rec_len.get()) != self.block_size {
            return Err(Ext4Error::BadDirectory);
        }
        let countlimit = self.countlimit(bytes, DX_NODE_COUNTLIMIT_OFFSET, self.node_capacity())?;
        for i in 0..usize::from(countlimit.count.get()) {
            let child = self.entry_block(bytes, DX_NODE_COUNTLIMIT_OFFSET, i)?;
            self.descend(child, depth + 1, levels)?;
        }
        Ok(())
    }

    /// Descends into the child at directory logical block `block`,
    /// `depth` blocks below the root: a leaf when the depth passes the
    /// tree's levels, a `dx_node` otherwise.
    fn descend(&mut self, block: u64, depth: usize, levels: u8) -> Result<(), Ext4Error> {
        // A block the directory does not hold names nothing it can
        // return: the kernel refuses the same shape ("Attempting to
        // read directory block (%u) that is past i_size", kernel
        // fs/ext4/namei.c).
        if block >= self.block_count() {
            return Err(Ext4Error::BadDirectory);
        }
        // A block named twice is a tree no conformant creator writes:
        // the kernel catches the loops it can meet on a lookup path
        // ("tree cycle block %u points back to block %u", kernel
        // fs/ext4/namei.c), and the listing catches every repeat.
        if !self.visited.insert(block) {
            return Err(Ext4Error::BadDirectory);
        }
        let start = block as usize * self.block_size;
        let Some(bytes) = self.content.get(start..start + self.block_size) else {
            return Err(Ext4Error::BadDirectory);
        };
        if depth > usize::from(levels) {
            parse_block(self.sb, self.ino, self.generation, bytes, &mut self.entries)
        } else {
            self.node(bytes, depth, levels)
        }
    }

    /// Validates the countlimit at `count_offset` and returns it.
    ///
    /// `limit` is "Maximum number of dx_entries that can follow this
    /// header, plus 1 for the header itself"
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>): the
    /// kernel pins it to the block's entry capacity, `dx_root_limit` or
    /// `dx_node_limit` (kernel fs/ext4/namei.h, and dx_probe's check),
    /// and it is what places the `dx_tail`. `count` is the entries in
    /// use; zero names no child, and past the limit it names entries
    /// the block cannot hold. The `dx_tail` is verified once the counts
    /// hold: its checksum covers the entries in use.
    fn countlimit(
        &self,
        bytes: &[u8],
        count_offset: usize,
        limit: usize,
    ) -> Result<RawDxCountlimit, Ext4Error> {
        let raw = RawDxCountlimit::read_from_bytes(
            bytes
                .get(count_offset..count_offset + 4)
                .ok_or(Ext4Error::BadDirectory)?,
        )
        .map_err(|_| Ext4Error::BadDirectory)?;
        if usize::from(raw.limit.get()) != limit {
            return Err(Ext4Error::BadDirectory);
        }
        if raw.count.get() == 0 || usize::from(raw.count.get()) > limit {
            return Err(Ext4Error::BadDirectory);
        }
        self.verify_dx_tail(bytes, count_offset, &raw, limit)?;
        Ok(raw)
    }

    /// Verifies an index block's `dx_tail` under `metadata_csum`.
    ///
    /// "If metadata checksums are enabled, the last 8 bytes of the
    /// directory block (precisely the length of one dx_entry) are used
    /// to store a struct dx_tail", which the validated `limit` places
    /// at `count_offset` plus its entry capacity
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>). The
    /// checksum is "calculated against the FS UUID, the htree index
    /// header (dx_root or dx_node), all of the htree indices (dx_entry)
    /// that are in use, and the tail block (dx_tail) with the
    /// dt_checksum initially set to 0" — the per-inode seed under the
    /// UUID, the block's bytes through the `count` entries in use, the
    /// tail's reserved word, and four zero bytes in the checksum's
    /// place (kernel fs/ext4/namei.c, ext4_dx_csum).
    fn verify_dx_tail(
        &self,
        bytes: &[u8],
        count_offset: usize,
        countlimit: &RawDxCountlimit,
        limit: usize,
    ) -> Result<(), Ext4Error> {
        if !self
            .sb
            .features()
            .ro_compat
            .contains(FeaturesRoCompat::METADATA_CSUM)
        {
            return Ok(());
        }
        let tail_at = count_offset
            .checked_add(
                limit
                    .checked_mul(DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadDirectory)?,
            )
            .ok_or(Ext4Error::BadDirectory)?;
        let tail = RawDxTail::read_from_bytes(
            bytes
                .get(tail_at..tail_at + DX_TAIL_SIZE)
                .ok_or(Ext4Error::BadDirectory)?,
        )
        .map_err(|_| Ext4Error::BadDirectory)?;
        // count <= limit keeps the covered range at or before the tail.
        let covered_end = count_offset
            .checked_add(usize::from(countlimit.count.get()) * DX_ENTRY_SIZE)
            .ok_or(Ext4Error::BadDirectory)?;
        let Some(covered) = bytes.get(..covered_end) else {
            return Err(Ext4Error::BadDirectory);
        };
        let mut seed = csum::crc32c(self.sb.checksum_seed(), &self.ino.0.to_le_bytes());
        seed = csum::crc32c(seed, &self.generation.to_le_bytes());
        let mut csum = csum::crc32c(seed, covered);
        csum = csum::crc32c(csum, &tail.dt_reserved.get().to_le_bytes());
        csum = csum::crc32c(csum, &[0, 0, 0, 0]);
        if csum != tail.dt_checksum.get() {
            return Err(Ext4Error::ChecksumMismatch);
        }
        Ok(())
    }

    /// Returns the block number that entry `i` of the countlimit at
    /// `count_offset` names.
    ///
    /// "Block number (within the directory file, not filesystem blocks)
    /// of the next node in the htree"
    /// (<https://docs.kernel.org/filesystems/ext4/directory.html>): the
    /// low 28 bits of the field, the high four masked off as the
    /// kernel's dx_get_block does ("Future: use high four bits of block
    /// for coalesce-on-delete flags. Mask them off for now", kernel
    /// fs/ext4/namei.h).
    fn entry_block(&self, bytes: &[u8], count_offset: usize, i: usize) -> Result<u64, Ext4Error> {
        let at = count_offset
            .checked_add(
                i.checked_mul(DX_ENTRY_SIZE)
                    .ok_or(Ext4Error::BadDirectory)?,
            )
            .ok_or(Ext4Error::BadDirectory)?;
        let raw = RawDxEntry::read_from_bytes(
            bytes
                .get(at..at + DX_ENTRY_SIZE)
                .ok_or(Ext4Error::BadDirectory)?,
        )
        .map_err(|_| Ext4Error::BadDirectory)?;
        Ok(u64::from(raw.block.get() & 0x0FFF_FFFF))
    }

    /// Turns one of the `dx_root`'s two fake dirent records into a
    /// listing entry, bound like any dirent: the name inside its
    /// record, the inode inside the filesystem, an inode of zero
    /// skipped like an unused record.
    fn push_root_entry(
        &mut self,
        raw: &RawDirent,
        bytes: &[u8],
        at: usize,
    ) -> Result<(), Ext4Error> {
        let rec_len = usize::from(raw.rec_len.get());
        let name_len = usize::from(raw.name_len);
        if DIRENT_HEADER_SIZE + name_len > rec_len {
            return Err(Ext4Error::BadDirectory);
        }
        let inode = raw.inode.get();
        if u64::from(inode) > self.sb.inodes_count() {
            return Err(Ext4Error::BadDirectory);
        }
        if inode != 0 {
            let name = bytes
                .get(at + DIRENT_HEADER_SIZE..at + DIRENT_HEADER_SIZE + name_len)
                .ok_or(Ext4Error::BadDirectory)?
                .to_vec();
            self.entries.push(RawDirEntry {
                name,
                ino: Inode(inode),
                kind: raw.file_type,
            });
        }
        Ok(())
    }

    /// The number of whole blocks the directory holds.
    fn block_count(&self) -> u64 {
        (self.content.len() / self.block_size) as u64
    }

    /// The `dx_entry` capacity of a `dx_root`: the block less the two
    /// fake dirent records, the 8-byte `dx_root_info`, and the `dx_tail`
    /// under `metadata_csum` — the kernel's `dx_root_limit` (kernel
    /// fs/ext4/namei.h).
    fn root_capacity(&self) -> usize {
        let mut space =
            self.block_size - 2 * usize::from(DX_DOT_REC_LEN) - usize::from(DX_INFO_LENGTH);
        if self.csum_on() {
            space -= DX_TAIL_SIZE;
        }
        space / DX_ENTRY_SIZE
    }

    /// The `dx_entry` capacity of a `dx_node`: the block less the 8-byte
    /// fake dirent, and the `dx_tail` under `metadata_csum` — the
    /// kernel's `dx_node_limit` (kernel fs/ext4/namei.h).
    fn node_capacity(&self) -> usize {
        let mut space = self.block_size - DIRENT_HEADER_SIZE;
        if self.csum_on() {
            space -= DX_TAIL_SIZE;
        }
        space / DX_ENTRY_SIZE
    }

    /// Whether the filesystem verifies metadata checksums.
    fn csum_on(&self) -> bool {
        self.sb
            .features()
            .ro_compat
            .contains(FeaturesRoCompat::METADATA_CSUM)
    }
}

/// Reads the 8-byte dirent header at `at`.
fn read_dirent(block: &[u8], at: usize) -> Result<RawDirent, Ext4Error> {
    RawDirent::read_from_bytes(
        block
            .get(at..at + DIRENT_HEADER_SIZE)
            .ok_or(Ext4Error::BadDirectory)?,
    )
    .map_err(|_| Ext4Error::BadDirectory)
}

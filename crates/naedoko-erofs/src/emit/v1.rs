//! The composefs 0.10.0 Epoch1 (format V1) EROFS writer.
//!
//! Byte-faithful port of `mkfs_erofs_inner` and its callees (composefs
//! 0.10.0 `src/erofs/writer.rs`): the composefs-header + EROFS-superblock
//! image (`write_erofs`, `writer.rs:1774-1842`), the BFS inode collector
//! with hardlink deferral (`collect_tree`, `writer.rs:1391-1603`), the
//! shared-xattr pass (`share_xattrs`, `writer.rs:1690-1772`), the Epoch1
//! data-block fixups (`fixup_epoch1_data_blocks`,
//! `writer.rs:2022-2079`), and the two-pass layout/emit structure
//! (`writer.rs:1844-2217`). Every rule this port implements is pinned in
//! `docs/composefs-parity.md` ("The EROFS serialization (format V1)").
//!
//! The old ostree-mode emitter (`layout` + `render`) stays byte-identical;
//! this module serves `emit_native` only.
//!
//! The writer is deterministic: nothing depends on wall-clock time or
//! memory layout.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ErofsError;
use crate::emit::collect::{CollectedKind, CollectedNode};
use crate::format::{BLOCK_SIZE, COMPACT_INODE_SIZE, DIRENT_SIZE, EXTENDED_INODE_SIZE};
use crate::xxh32::xxh32;
use zerocopy::IntoBytes as _;

/// One EROFS inode slot in bytes (`writer.rs:120`).
const INODE_SLOT_SIZE: usize = COMPACT_INODE_SIZE;
/// Xattr values are addressed in 4-byte words (`writer.rs:123`).
const XATTR_WORD_SIZE: usize = size_of::<u32>();
/// Size of the inode xattr header (`writer.rs:126`).
const INODE_XATTR_HEADER_SIZE: usize = 12;
/// Seed for the xattr name filter bloom hash (`format.rs:627`).
const XATTR_FILTER_SEED: u32 = 0x25BB_E08F;
/// `feature_compat` bits the V1 writer sets (`format.rs:452-455`).
const FEATURE_COMPAT_MTIME: u32 = 0x0000_0002;
const FEATURE_COMPAT_XATTR_FILTER: u32 = 0x0000_0004;
/// Composefs header version (`format.rs:274`).
const COMPOSEFS_HEADER_VERSION: u32 = 1;
/// Composefs format version for V1 (`format.rs:279`).
const COMPOSEFS_VERSION_V1: u32 = 1;
/// Composefs header ACL flag (`format.rs:426`).
const COMPOSEFS_FLAGS_HAS_ACL: u32 = 1 << 0;
/// Data layout values as written into `i_format` (`format.rs:78-81`).
const INODE_DATALAYOUT_FLAT_PLAIN: u16 = 0;
const INODE_DATALAYOUT_FLAT_INLINE: u16 = 4;
const INODE_DATALAYOUT_CHUNK_BASED: u16 = 8;
/// Dirent file types (`format.rs:136-151`).
const FILE_TYPE_REGULAR: u8 = 1;
const FILE_TYPE_DIRECTORY: u8 = 2;
const FILE_TYPE_CHARACTER_DEVICE: u8 = 3;
const FILE_TYPE_SYMLINK: u8 = 7;
/// Mode type bits.
const S_IFREG: u16 = 0x8000;
const S_IFCHR: u16 = 0x2000;
const S_IFDIR: u16 = 0x4000;
const S_IFLNK: u16 = 0xa000;
/// Chunk indexes that stay inline; more than this moves the chunk table
/// to a data block (`writer.rs:800`).
const LCFS_MAX_NONINLINE_CHUNKS: usize = 1024;

/// Standard xattr name prefixes indexed by EROFS `name_index`
/// (`format.rs:688`). Index 0 is the raw fallback: the full name is the
/// suffix. V1 skips index 5 (`lustre.`): C mkcomposefs 1.0.8 has no such
/// prefix, so those names fall through to index 0 (`writer.rs:469-475`).
const XATTR_PREFIXES: [&[u8]; 7] = [
    b"",
    b"user.",
    b"system.posix_acl_access",
    b"system.posix_acl_default",
    b"trusted.",
    b"lustre.",
    b"security.",
];

/// Xattr indexes that carry POSIX ACL data (`format.rs:642-644`).
const XATTR_INDEX_POSIX_ACL_ACCESS: u8 = 2;
const XATTR_INDEX_POSIX_ACL_DEFAULT: u8 = 3;

// ---------------------------------------------------------------------------
// Tree model: one stat per composefs leaf
// ---------------------------------------------------------------------------

/// The kind a serialized inode takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InodeKind {
    Directory,
    InlineFile,
    ExternalFile,
    Symlink,
    CharacterDevice,
}

impl InodeKind {
    fn file_type(self) -> u8 {
        match self {
            InodeKind::Directory => FILE_TYPE_DIRECTORY,
            InodeKind::InlineFile | InodeKind::ExternalFile => FILE_TYPE_REGULAR,
            InodeKind::Symlink => FILE_TYPE_SYMLINK,
            InodeKind::CharacterDevice => FILE_TYPE_CHARACTER_DEVICE,
        }
    }

    fn mode_type_bits(self) -> u16 {
        match self {
            InodeKind::Directory => S_IFDIR,
            InodeKind::InlineFile | InodeKind::ExternalFile => S_IFREG,
            InodeKind::Symlink => S_IFLNK,
            InodeKind::CharacterDevice => S_IFCHR,
        }
    }
}

/// One xattr, split into the EROFS prefix index and the name suffix.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct XAttr {
    prefix: u8,
    suffix: Vec<u8>,
    value: Vec<u8>,
}

impl XAttr {
    /// Compare by the full key name (prefix string + suffix), then by
    /// value length, then by value bytes (`writer.rs:347-371`).
    fn cmp_by_full_key(&self, other: &Self) -> std::cmp::Ordering {
        let self_key = XATTR_PREFIXES[self.prefix as usize]
            .iter()
            .chain(self.suffix.iter());
        let other_key = XATTR_PREFIXES[other.prefix as usize]
            .iter()
            .chain(other.suffix.iter());
        self_key
            .cmp(other_key)
            .then_with(|| self.value.len().cmp(&other.value.len()))
            .then_with(|| self.value.cmp(&other.value))
    }
}

/// The xattrs attached to one inode: local entries plus references into
/// the shared table (`writer.rs:373-378`).
#[derive(Clone, Default)]
struct InodeXAttrs {
    shared: Vec<usize>,
    local: Vec<XAttr>,
    filter: u32,
}

impl InodeXAttrs {
    /// Maps a name to its EROFS prefix index and suffix, updating the
    /// filter bloom (`writer.rs:468-487`).
    fn add(&mut self, name: &[u8], value: &[u8]) -> Result<(), ErofsError> {
        for (idx, prefix) in XATTR_PREFIXES.iter().enumerate().rev() {
            // V1 compatibility: C mkcomposefs v1.0.8 has no `lustre.`
            // prefix, so index 5 is skipped and such names use the raw
            // fallback (writer.rs:469-475).
            if idx == 5 {
                continue;
            }
            if let Some(suffix) = name.strip_prefix(*prefix) {
                let bit = xxh32(suffix, XATTR_FILTER_SEED + idx as u32) % 32;
                self.filter |=
                    1u32.checked_shl(bit)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: "xattr filter bit overflow".to_string(),
                        })?;
                self.local.push(XAttr {
                    prefix: idx as u8,
                    suffix: suffix.to_vec(),
                    value: value.to_vec(),
                });
                return Ok(());
            }
        }
        Err(ErofsError::InvalidStructure {
            detail: format!(
                "xattr name {:?} matched no prefix (empty prefix always matches)",
                String::from_utf8_lossy(name)
            ),
        })
    }

    /// The serialized byte size of the ibody block (`writer.rs:462-466`),
    /// measured with the same count-only sink the layout pass uses.
    fn byte_size(&self) -> usize {
        let mut probe = ScratchOutput { len: 0 };
        // The write cannot fail: the probe accepts every byte.
        let _ = self.write(&mut probe);
        probe.len
    }

    /// Writes the ibody block: header (when any xattr exists), shared
    /// references, then local entries (`writer.rs:489-511`).
    fn write(&self, out: &mut dyn Output) -> Result<(), ErofsError> {
        if self.filter != 0 {
            out.write(&self.filter_name_filter().to_le_bytes());
            out.write(&[self.shared.len() as u8, 0, 0, 0, 0, 0, 0, 0]);
            for idx in &self.shared {
                let xattr_ref = out.get_xattr_v1(*idx)?;
                out.write(&xattr_ref.to_le_bytes());
            }
            for attr in &self.local {
                attr.write(out)?;
            }
        }
        Ok(())
    }

    fn filter_name_filter(&self) -> u32 {
        !self.filter
    }
}

impl XAttr {
    /// One shared-table entry: header, suffix, value, padded to a 4-byte
    /// word (`writer.rs:447-457`). Also the local-entry encoding.
    fn write(&self, out: &mut dyn Output) -> Result<(), ErofsError> {
        let value_size =
            u16::try_from(self.value.len()).map_err(|_| ErofsError::InvalidStructure {
                detail: format!("xattr value length {} exceeds u16", self.value.len()),
            })?;
        out.write(&[
            u8::try_from(self.suffix.len()).map_err(|_| ErofsError::InvalidStructure {
                detail: "xattr name length exceeds u8".to_string(),
            })?,
            self.prefix,
        ]);
        out.write(&value_size.to_le_bytes());
        out.write(&self.suffix);
        out.write(&self.value);
        let rec = 4usize
            .checked_add(self.suffix.len())
            .and_then(|v| v.checked_add(self.value.len()))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "xattr entry size overflow".to_string(),
            })?;
        let pad = rec.next_multiple_of(XATTR_WORD_SIZE) - rec;
        out.write(&[0u8; 3][..pad]);
        Ok(())
    }
}

/// One directory entry under construction.
struct DirEnt {
    name: Vec<u8>,
    inode: InodeRef,
    file_type: u8,
}

/// Reference to an inode in a directory entry: resolved, or deferred
/// until the canonical hardlink occurrence has been processed
/// (`writer.rs:384-393`).
#[derive(Clone)]
enum InodeRef {
    Known(usize),
    Deferred(String),
}

/// A directory's split entries: full 4096-byte blocks plus an inline
/// tail of at most 2048 bytes (`writer.rs:514-573`).
struct Directory {
    blocks: Vec<Vec<DirEnt>>,
    inline: Vec<DirEnt>,
    size: u64,
    nlink: usize,
}

impl Directory {
    /// Splits the sorted entries into blocks and a tail
    /// (`from_entries`, `writer.rs:515-573`).
    fn from_entries(entries: Vec<DirEnt>) -> Result<Self, ErofsError> {
        let mut blocks: Vec<Vec<DirEnt>> = Vec::new();
        let mut rest: Vec<DirEnt> = Vec::new();
        let mut n_bytes: u64 = 0;
        let mut nlink: usize = 0;
        for entry in entries {
            let entry_size: u64 = (DIRENT_SIZE + entry.name.len()).try_into().map_err(|_| {
                ErofsError::InvalidStructure {
                    detail: "dirent size overflow".to_string(),
                }
            })?;
            if entry_size > BLOCK_SIZE {
                return Err(ErofsError::InvalidStructure {
                    detail: format!("dirent name of {} bytes exceeds a block", entry.name.len()),
                });
            }
            if entry.file_type == FILE_TYPE_DIRECTORY {
                nlink += 1;
            }
            n_bytes =
                n_bytes
                    .checked_add(entry_size)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: "dirent block size overflow".to_string(),
                    })?;
            if n_bytes <= BLOCK_SIZE {
                rest.push(entry);
            } else {
                // Won't fit: store the existing entries in a block and
                // start over with this entry.
                blocks.push(std::mem::take(&mut rest));
                rest.push(entry);
                n_bytes = entry_size;
            }
        }
        // Don't store more than 2048 bytes of tail data.
        if n_bytes > BLOCK_SIZE / 2 {
            blocks.push(std::mem::take(&mut rest));
            n_bytes = 0;
        }
        let size = BLOCK_SIZE
            .checked_mul(blocks.len() as u64)
            .and_then(|v| v.checked_add(n_bytes))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "directory size overflow".to_string(),
            })?;
        Ok(Self {
            blocks,
            inline: rest,
            size,
            nlink,
        })
    }

    /// Writes one dirent block: all headers first, then all names
    /// (`write_block`, `writer.rs:575-603`).
    fn write_block(&self, out: &mut dyn Output, block: &[DirEnt]) -> Result<(), ErofsError> {
        let mut nameofs = DIRENT_SIZE * block.len();
        for entry in block {
            let inode_idx = match entry.inode {
                InodeRef::Known(idx) => idx,
                InodeRef::Deferred(_) => {
                    return Err(ErofsError::InvalidStructure {
                        detail: "unresolved dirent at write time".to_string(),
                    });
                }
            };
            let nid = out.get_nid(inode_idx)?;
            out.write(&nid.to_le_bytes());
            let nameoff = u16::try_from(nameofs).map_err(|_| ErofsError::InvalidStructure {
                detail: "dirent name offset exceeds u16".to_string(),
            })?;
            out.write(&nameoff.to_le_bytes());
            out.write(&[entry.file_type, 0]);
            nameofs += entry.name.len();
        }
        for entry in block {
            out.write(&entry.name);
        }
        Ok(())
    }

    fn write_inline(&self, out: &mut dyn Output) -> Result<(), ErofsError> {
        self.write_block(out, &self.inline)
    }

    fn write_blocks(&self, out: &mut dyn Output) -> Result<(), ErofsError> {
        for block in &self.blocks {
            if !out.len().is_multiple_of(BLOCK_SIZE as usize) {
                return Err(ErofsError::InvalidStructure {
                    detail: "directory block not block-aligned".to_string(),
                });
            }
            self.write_block(out, block)?;
            out.pad(BLOCK_SIZE as usize);
        }
        Ok(())
    }

    /// The inode metadata of a directory (`writer.rs:624-641`).
    fn inode_meta(&self, block_offset: usize) -> InodeMeta {
        let blkaddr: u32 = (block_offset / BLOCK_SIZE as usize) as u32;
        let (layout, i_u) = if self.inline.is_empty() {
            (INODE_DATALAYOUT_FLAT_PLAIN, blkaddr)
        } else if !self.blocks.is_empty() {
            (INODE_DATALAYOUT_FLAT_INLINE, blkaddr)
        } else {
            (INODE_DATALAYOUT_FLAT_INLINE, 0)
        };
        InodeMeta {
            layout,
            i_u,
            size: self.size,
            nlink: self.nlink,
        }
    }
}

/// A leaf's content and its Epoch1 data-block split.
enum LeafContent {
    /// Inline regular file data (the pipeline marks files at or below
    /// [`INLINE_CONTENT_MAX_V0`] bytes inline).
    InlineFile(Vec<u8>),
    /// External file: content lives in the object store; the image
    /// carries chunk indexes and the metacopy/redirect xattrs.
    ExternalFile {
        size: u64,
    },
    Symlink(Vec<u8>),
    /// Character device with `rdev` (the 256 whiteout stubs use 0).
    CharacterDevice {
        rdev: u32,
    },
}

struct Leaf {
    content: LeafContent,
    nlink: usize,
    /// Epoch1: number of full data blocks (`writer.rs:423-426`).
    n_data_blocks: u32,
    /// Epoch1: inline tail size (`writer.rs:427-429`).
    inline_tail_size: usize,
}

impl Leaf {
    /// Epoch1 initial block split (`collect_leaf`, `writer.rs:1242-1282`).
    fn new(content: LeafContent, nlink: usize) -> Result<Self, ErofsError> {
        let (n_data_blocks, inline_tail_size) = match &content {
            LeafContent::InlineFile(data) => {
                if data.is_empty() {
                    (0, 0)
                } else {
                    let block_size = BLOCK_SIZE as usize;
                    let mut n_blocks = data.len() / block_size;
                    let mut tail = data.len() % block_size;
                    if tail > block_size / 2 {
                        n_blocks += 1;
                        tail = 0;
                    }
                    (n_blocks as u32, tail)
                }
            }
            LeafContent::Symlink(target) => (0, target.len()),
            LeafContent::ExternalFile { size } if *size > 0 => {
                (0, compute_chunk_count(*size) as usize * 4)
            }
            LeafContent::ExternalFile { .. } | LeafContent::CharacterDevice { .. } => (0, 0),
        };
        Ok(Self {
            content,
            nlink,
            n_data_blocks,
            inline_tail_size,
        })
    }

    /// The inode metadata of a leaf (`writer.rs:691-750`).
    fn inode_meta(&self, block_offset: usize) -> InodeMeta {
        let blkaddr = (block_offset / BLOCK_SIZE as usize) as u32;
        let (layout, i_u, size) = match &self.content {
            LeafContent::InlineFile(data) => {
                let len = data.len() as u64;
                if data.is_empty() {
                    (INODE_DATALAYOUT_FLAT_PLAIN, 0, len)
                } else if self.n_data_blocks > 0 {
                    if self.inline_tail_size > 0 {
                        (INODE_DATALAYOUT_FLAT_INLINE, blkaddr, len)
                    } else {
                        (INODE_DATALAYOUT_FLAT_PLAIN, blkaddr, len)
                    }
                } else {
                    (INODE_DATALAYOUT_FLAT_INLINE, 0, len)
                }
            }
            LeafContent::ExternalFile { size } => {
                let chunk_format = compute_chunk_format(*size);
                let i_u = if self.n_data_blocks > 0 {
                    (blkaddr & 0xFFFF_0000) | chunk_format
                } else {
                    chunk_format
                };
                (INODE_DATALAYOUT_CHUNK_BASED, i_u, *size)
            }
            LeafContent::Symlink(target) => {
                if self.n_data_blocks > 0 {
                    (INODE_DATALAYOUT_FLAT_PLAIN, blkaddr, target.len() as u64)
                } else {
                    (INODE_DATALAYOUT_FLAT_INLINE, 0, target.len() as u64)
                }
            }
            LeafContent::CharacterDevice { rdev } => (INODE_DATALAYOUT_FLAT_PLAIN, *rdev, 0),
        };
        InodeMeta {
            layout,
            i_u,
            size,
            nlink: self.nlink,
        }
    }

    /// Writes the inline tail: file bytes, chunk indexes or the symlink
    /// target (`writer.rs:752-773`).
    fn write_inline(&self, out: &mut dyn Output) -> Result<(), ErofsError> {
        match &self.content {
            LeafContent::InlineFile(data) => {
                let tail_start =
                    data.len()
                        .checked_sub(self.inline_tail_size)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: "inline tail exceeds data".to_string(),
                        })?;
                out.write(&data[tail_start..]);
            }
            LeafContent::ExternalFile { .. } => {
                let n_chunks = self.inline_tail_size / 4;
                for _ in 0..n_chunks {
                    out.write(&[0xff, 0xff, 0xff, 0xff]);
                }
            }
            LeafContent::Symlink(target) if self.n_data_blocks == 0 => {
                out.write(target);
            }
            _ => {}
        }
        Ok(())
    }

    /// Writes the data blocks of a promoted leaf (`writer.rs:775-808`).
    fn write_data_blocks(&self, out: &mut dyn Output) -> Result<(), ErofsError> {
        if self.n_data_blocks == 0 {
            return Ok(());
        }
        let block_size = BLOCK_SIZE as usize;
        match &self.content {
            LeafContent::InlineFile(data) => {
                for i in 0..self.n_data_blocks as usize {
                    let start =
                        i.checked_mul(block_size)
                            .ok_or_else(|| ErofsError::InvalidStructure {
                                detail: "data block offset overflow".to_string(),
                            })?;
                    let end = start
                        .checked_add(block_size)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: "data block end overflow".to_string(),
                        })?
                        .min(data.len());
                    if start < data.len() {
                        out.write(&data[start..end]);
                    }
                    out.pad(block_size);
                }
            }
            LeafContent::Symlink(target) => {
                let len = target.len().min(block_size);
                out.write(&target[..len]);
                out.pad(block_size);
            }
            LeafContent::ExternalFile { .. } => {
                // The chunk index table moved out of the inode.
                for _ in 0..LCFS_MAX_NONINLINE_CHUNKS {
                    out.write(&[0xff, 0xff, 0xff, 0xff]);
                }
            }
            LeafContent::CharacterDevice { .. } => {}
        }
        Ok(())
    }
}

enum InodeContent {
    Directory(Directory),
    Leaf(Leaf),
}

struct Inode {
    kind: InodeKind,
    mode_perm: u16,
    uid: u32,
    gid: u32,
    mtime_sec: u64,
    mtime_nsec: u32,
    xattrs: InodeXAttrs,
    content: InodeContent,
    path: String,
}

struct InodeMeta {
    layout: u16,
    i_u: u32,
    size: u64,
    nlink: usize,
}

impl Inode {
    fn inode_mode(&self) -> u16 {
        self.kind.mode_type_bits() | self.mode_perm
    }

    /// Compact when mtime equals the tree minimum, nlink/uid/gid fit u16
    /// and size fits u32 (`writer.rs:842-874`).
    fn fits_in_compact(&self, min_mtime: (u64, u32), size: u64, nlink: usize) -> bool {
        if self.mtime_sec != min_mtime.0 || self.mtime_nsec != min_mtime.1 {
            return false;
        }
        if nlink > u16::MAX as usize {
            return false;
        }
        if self.uid > u16::MAX as u32 || self.gid > u16::MAX as u32 {
            return false;
        }
        size <= u32::MAX as u64
    }

    fn chunk_inline_tail_size(&self) -> usize {
        match &self.content {
            InodeContent::Leaf(leaf) => leaf.inline_tail_size,
            _ => 0,
        }
    }

    /// The inline-tail padding rules (`pad_inline_tail_v1`,
    /// `writer.rs:885-949`).
    fn pad_inline_tail_v1(
        &self,
        out: &mut dyn Output,
        inode_and_xattr_size: u64,
        size: u64,
    ) -> Result<(), ErofsError> {
        let block_size = BLOCK_SIZE;
        let current_pos = u64::try_from(out.len()).map_err(|_| ErofsError::InvalidStructure {
            detail: "image position overflow".to_string(),
        })?;
        let inline_size = size % block_size;
        if self.kind == InodeKind::Symlink {
            // Pad the inode start to a block boundary when inode +
            // xattrs + target would cross into a new block (old kernels
            // reject a symlink that straddles blocks).
            let total_size = inode_and_xattr_size
                .checked_add(inline_size)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "symlink total size overflow".to_string(),
                })?;
            if current_pos % block_size + total_size > block_size
                && let Some(pad_size) = bytes_to_block_boundary(current_pos)
            {
                out.write_zeros(pad_size as usize);
            }
        } else {
            // Pad the tail region so it does not straddle a block
            // boundary: the padding precedes the inode, rounded up to
            // 32-byte slots.
            let inline_start = current_pos
                .checked_add(inode_and_xattr_size)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "inline start overflow".to_string(),
                })?;
            if let Some(block_remainder) = bytes_to_block_boundary(inline_start)
                && block_remainder < inline_size
            {
                let pad_size = (block_remainder.div_ceil(INODE_SLOT_SIZE as u64)
                    * INODE_SLOT_SIZE as u64) as usize;
                out.write_zeros(pad_size);
            }
        }
        Ok(())
    }

    /// Writes one inode (`write_inode`, `writer.rs:970-1136`).
    fn write_inode(
        &self,
        out: &mut dyn Output,
        idx: usize,
        min_mtime: (u64, u32),
    ) -> Result<(), ErofsError> {
        let meta = match &self.content {
            InodeContent::Directory(dir) => dir.inode_meta(out.get_block_start(idx)),
            InodeContent::Leaf(leaf) => leaf.inode_meta(out.get_block_start(idx)),
        };
        let InodeMeta {
            layout,
            i_u: u,
            size,
            nlink,
        } = meta;

        let xattr_size = self.xattrs.byte_size();
        let use_compact = self.fits_in_compact(min_mtime, size, nlink);
        let inode_header_size = if use_compact {
            COMPACT_INODE_SIZE
        } else {
            EXTENDED_INODE_SIZE
        };

        out.pad(INODE_SLOT_SIZE);

        // Epoch1 promoted symlinks: target moved to a data block; still
        // pad the inode start using the pre-promotion total size
        // (writer.rs:999-1017).
        let is_promoted_symlink =
            self.kind == InodeKind::Symlink && layout == INODE_DATALAYOUT_FLAT_PLAIN;
        if is_promoted_symlink {
            let current_pos: u64 =
                out.len()
                    .try_into()
                    .map_err(|_| ErofsError::InvalidStructure {
                        detail: "image position overflow".to_string(),
                    })?;
            let original_total_size = (inode_header_size + xattr_size) as u64 + size;
            let pos_block = current_pos / BLOCK_SIZE;
            let end_block = (current_pos + original_total_size - 1) / BLOCK_SIZE;
            if pos_block != end_block
                && let Some(pad_size) = bytes_to_block_boundary(current_pos)
            {
                out.write_zeros(pad_size as usize);
            }
        }

        // Promoted chunk-based: the chunk table moved to a data block;
        // pad the inode start (writer.rs:1019-1030).
        let is_promoted_chunk_based = self.kind == InodeKind::ExternalFile
            && self.chunk_inline_tail_size() == 0
            && matches!(&self.content, InodeContent::Leaf(leaf) if leaf.n_data_blocks > 0);
        if is_promoted_chunk_based {
            let current_pos: u64 =
                out.len()
                    .try_into()
                    .map_err(|_| ErofsError::InvalidStructure {
                        detail: "image position overflow".to_string(),
                    })?;
            if let Some(pad_size) = bytes_to_block_boundary(current_pos) {
                out.write_zeros(pad_size as usize);
            }
        }

        // Chunk-based inodes with an inline chunk table get the same
        // tail padding as FlatInline data (writer.rs:1032-1049).
        if self.kind == InodeKind::ExternalFile && self.chunk_inline_tail_size() > 0 {
            let current_pos: u64 =
                out.len()
                    .try_into()
                    .map_err(|_| ErofsError::InvalidStructure {
                        detail: "image position overflow".to_string(),
                    })?;
            let non_tail_size = (inode_header_size + xattr_size) as u64;
            let tail_size = self.chunk_inline_tail_size() as u64;
            let inline_start = current_pos.checked_add(non_tail_size).ok_or_else(|| {
                ErofsError::InvalidStructure {
                    detail: "chunk table inline start overflow".to_string(),
                }
            })?;
            if let Some(block_remainder) = bytes_to_block_boundary(inline_start)
                && block_remainder < tail_size
            {
                let pad_size = (block_remainder.div_ceil(INODE_SLOT_SIZE as u64)
                    * INODE_SLOT_SIZE as u64) as usize;
                out.write_zeros(pad_size);
            }
        }

        if layout == INODE_DATALAYOUT_FLAT_INLINE {
            let inode_and_xattr_size: u64 =
                (inode_header_size + xattr_size).try_into().map_err(|_| {
                    ErofsError::InvalidStructure {
                        detail: "inode and xattr size overflow".to_string(),
                    }
                })?;
            self.pad_inline_tail_v1(out, inode_and_xattr_size, size)?;
        }

        let xattr_icount: u16 = match xattr_size {
            0 => 0,
            n => {
                let word_count = n.checked_sub(INODE_XATTR_HEADER_SIZE).ok_or_else(|| {
                    ErofsError::InvalidStructure {
                        detail: "non-empty xattr block smaller than its header".to_string(),
                    }
                })? / XATTR_WORD_SIZE;
                u16::try_from(1 + word_count).map_err(|_| ErofsError::InvalidStructure {
                    detail: "xattr icount exceeds u16".to_string(),
                })?
            }
        };

        out.note_inode();

        if use_compact {
            let format = layout;
            // V1 uses the BFS index as `i_ino` (writer.rs:1080-1091).
            let ino = idx as u32;
            out.write(&format.to_le_bytes());
            out.write(&xattr_icount.to_le_bytes());
            out.write(&self.inode_mode().to_le_bytes());
            out.write(&(nlink as u16).to_le_bytes());
            let size32 = u32::try_from(size).map_err(|_| ErofsError::FileTooLarge {
                path: self.path.clone(),
                size,
            })?;
            out.write(&size32.to_le_bytes());
            out.write(&[0u8; 4]); // reserved
            out.write(&u.to_le_bytes());
            out.write(&ino.to_le_bytes());
            out.write(&(self.uid as u16).to_le_bytes());
            out.write(&(self.gid as u16).to_le_bytes());
            out.write(&[0u8; 4]); // reserved2
        } else {
            let format = layout | 1;
            let ino = idx as u32;
            out.write(&format.to_le_bytes());
            out.write(&xattr_icount.to_le_bytes());
            out.write(&self.inode_mode().to_le_bytes());
            out.write(&[0u8; 2]); // reserved
            out.write(&size.to_le_bytes());
            out.write(&u.to_le_bytes());
            out.write(&ino.to_le_bytes());
            out.write(&self.uid.to_le_bytes());
            out.write(&self.gid.to_le_bytes());
            out.write(&self.mtime_sec.to_le_bytes());
            out.write(&self.mtime_nsec.to_le_bytes());
            out.write(&(nlink as u32).to_le_bytes());
            out.write(&[0u8; 16]); // reserved2
        }

        self.xattrs.write(out)?;
        match &self.content {
            InodeContent::Directory(dir) => dir.write_inline(out)?,
            InodeContent::Leaf(leaf) => leaf.write_inline(out)?,
        };
        out.pad(INODE_SLOT_SIZE);
        Ok(())
    }

    fn write_blocks(&self, out: &mut dyn Output) -> Result<(), ErofsError> {
        match &self.content {
            InodeContent::Directory(dir) => dir.write_blocks(out),
            InodeContent::Leaf(leaf) => leaf.write_data_blocks(out),
        }
    }
}

/// Returns the number of bytes from `pos` to the next block boundary, or
/// `None` at a boundary (`writer.rs:139-150`).
fn bytes_to_block_boundary(pos: u64) -> Option<u64> {
    let offset = pos % BLOCK_SIZE;
    if offset == 0 {
        return None;
    }
    Some(BLOCK_SIZE - offset)
}

/// Chunk bits for a file size: `ilog2(size - 1) + 1`, clamped to
/// [12, 43] (`writer.rs:654-678`).
fn compute_chunk_bitsize(file_size: u64) -> u32 {
    const BLOCK_BITS: u32 = 12;
    const CHUNK_FORMAT_BLKBITS_MASK: u32 = 0x001F;
    let mut chunkbits = if file_size > 1 {
        64 - (file_size - 1).leading_zeros()
    } else {
        1
    };
    if chunkbits < BLOCK_BITS {
        chunkbits = BLOCK_BITS;
    }
    if chunkbits - BLOCK_BITS > CHUNK_FORMAT_BLKBITS_MASK {
        chunkbits = CHUNK_FORMAT_BLKBITS_MASK + BLOCK_BITS;
    }
    chunkbits
}

/// The `i_u` chunk-format field for chunk-based inodes
/// (`writer.rs:680-682`).
fn compute_chunk_format(file_size: u64) -> u32 {
    compute_chunk_bitsize(file_size) - 12
}

/// Number of chunks covering the file (`writer.rs:684-688`).
fn compute_chunk_count(file_size: u64) -> u32 {
    let chunkbits = compute_chunk_bitsize(file_size);
    let chunksize = 1u64 << chunkbits;
    (file_size.div_ceil(chunksize)) as u32
}

// ---------------------------------------------------------------------------
// Two-pass output
// ---------------------------------------------------------------------------

/// Offsets recorded by the layout pass and consumed by the emit pass
/// (`writer.rs:1844-1859`).
#[derive(Default)]
struct Layout {
    inodes: Vec<usize>,
    inodes_end: Option<usize>,
    xattrs: Vec<usize>,
    blocks: Vec<usize>,
    end: Option<usize>,
}

/// The shared sink both passes write into: the first pass only counts,
/// the second pass produces the bytes (`writer.rs:225-333`).
trait Output {
    fn note_inode(&mut self);
    fn note_inodes_end(&mut self);
    fn note_xattr(&mut self);
    fn note_block(&mut self);
    fn note_end(&mut self);
    fn get_inode_offset(&self, idx: usize) -> Option<usize>;
    fn get_inodes_end(&self) -> Option<usize>;
    fn get_xattr_offset(&self, idx: usize) -> Option<usize>;
    fn get_block_offset(&self, idx: usize) -> Option<usize>;
    fn get_end(&self) -> Option<usize>;
    fn write(&mut self, data: &[u8]);
    fn pad(&mut self, alignment: usize);
    fn len(&self) -> usize;
    fn write_zeros(&mut self, n: usize) {
        let zeros = [0u8; 1024];
        let mut remaining = n;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            self.write(&zeros[..chunk]);
            remaining -= chunk;
        }
    }

    /// Node id for inode `idx`, or 0 in the layout pass (`writer.rs:280-286`).
    fn get_nid(&self, idx: usize) -> Result<u64, ErofsError> {
        match self.get_inode_offset(idx) {
            Some(offset) => {
                debug_assert_eq!(offset % INODE_SLOT_SIZE, 0);
                Ok((offset / INODE_SLOT_SIZE) as u64)
            }
            None => Ok(0),
        }
    }

    /// Shared xattr reference (V1), or 0 in the layout pass
    /// (`writer.rs:289-304`).
    fn get_xattr_v1(&self, idx: usize) -> Result<u32, ErofsError> {
        let (Some(absolute_offset), Some(inodes_end)) =
            (self.get_xattr_offset(idx), self.get_inodes_end())
        else {
            return Ok(0);
        };
        let offset_within_block = inodes_end % BLOCK_SIZE as usize;
        let xattr_offset_from_inodes_end =
            absolute_offset.checked_sub(inodes_end).ok_or_else(|| {
                ErofsError::InvalidStructure {
                    detail: "shared xattr offset precedes the inode table end".to_string(),
                }
            })?;
        let raw_ref = (offset_within_block + xattr_offset_from_inodes_end) / XATTR_WORD_SIZE;
        u32::try_from(raw_ref).map_err(|_| ErofsError::InvalidStructure {
            detail: "xattr reference index exceeds u32::MAX".to_string(),
        })
    }

    /// Byte offset of inode `idx`'s block data, 0 in the layout pass
    /// (`writer.rs:317-320`).
    fn get_block_start(&self, idx: usize) -> usize {
        self.get_block_offset(idx).unwrap_or(0)
    }

    /// Block index of the V1 xattr region (`writer.rs:322-326`).
    fn get_xattr_blkaddr(&self) -> u32 {
        self.get_inodes_end()
            .map_or(0, |end| (end / BLOCK_SIZE as usize) as u32)
    }

    /// Total image size in blocks (`writer.rs:328-332`).
    fn get_block_count(&self) -> u32 {
        self.get_end()
            .map_or(0, |end| (end / BLOCK_SIZE as usize) as u32)
    }
}

/// The layout pass (`FirstPass`, `writer.rs:1861-1940`).
struct FirstPass {
    offset: usize,
    layout: Layout,
}

impl FirstPass {
    fn round_up(&self, n: usize, align: usize) -> Option<usize> {
        n.div_ceil(align).checked_mul(align)
    }
}

impl Output for FirstPass {
    fn note_inode(&mut self) {
        self.layout.inodes.push(self.offset);
    }
    fn note_inodes_end(&mut self) {
        self.layout.inodes_end = Some(self.offset);
    }
    fn note_xattr(&mut self) {
        self.layout.xattrs.push(self.offset);
    }
    fn note_block(&mut self) {
        self.layout.blocks.push(self.offset);
    }
    fn note_end(&mut self) {
        self.layout.end = Some(self.offset);
    }
    fn get_inode_offset(&self, _idx: usize) -> Option<usize> {
        None
    }
    fn get_inodes_end(&self) -> Option<usize> {
        None
    }
    fn get_xattr_offset(&self, _idx: usize) -> Option<usize> {
        None
    }
    fn get_block_offset(&self, _idx: usize) -> Option<usize> {
        None
    }
    fn get_end(&self) -> Option<usize> {
        None
    }
    fn write(&mut self, data: &[u8]) {
        self.offset += data.len();
    }
    fn pad(&mut self, alignment: usize) {
        if let Some(next) = self.round_up(self.offset, alignment) {
            self.offset = next;
        }
    }
    fn len(&self) -> usize {
        self.offset
    }
}

/// The emit pass (`SecondPass`, `writer.rs:1869-1992`).
struct SecondPass<'a> {
    output: Vec<u8>,
    layout: &'a Layout,
    inodes_end: Option<usize>,
    end: Option<usize>,
}

impl Output for SecondPass<'_> {
    fn note_inode(&mut self) {}
    fn note_inodes_end(&mut self) {
        self.inodes_end = Some(self.output.len());
    }
    fn note_xattr(&mut self) {}
    fn note_block(&mut self) {}
    fn note_end(&mut self) {
        self.end = Some(self.output.len());
    }
    fn get_inode_offset(&self, idx: usize) -> Option<usize> {
        self.layout.inodes.get(idx).copied()
    }
    fn get_inodes_end(&self) -> Option<usize> {
        self.layout.inodes_end
    }
    fn get_xattr_offset(&self, idx: usize) -> Option<usize> {
        self.layout.xattrs.get(idx).copied()
    }
    fn get_block_offset(&self, idx: usize) -> Option<usize> {
        self.layout.blocks.get(idx).copied()
    }
    fn get_end(&self) -> Option<usize> {
        self.layout.end
    }
    fn write(&mut self, data: &[u8]) {
        self.output.extend_from_slice(data);
    }
    fn pad(&mut self, alignment: usize) {
        let next = self.output.len().div_ceil(alignment) * alignment;
        self.output.resize(next, 0);
    }
    fn len(&self) -> usize {
        self.output.len()
    }
}

/// A count-only sink for [`InodeXAttrs::byte_size`], mirroring the
/// layout pass's counting behavior (`FirstPass::default()` in
/// `writer.rs:462-466`).
struct ScratchOutput {
    len: usize,
}

impl Output for ScratchOutput {
    fn note_inode(&mut self) {}
    fn note_inodes_end(&mut self) {}
    fn note_xattr(&mut self) {}
    fn note_block(&mut self) {}
    fn note_end(&mut self) {}
    fn get_inode_offset(&self, _idx: usize) -> Option<usize> {
        None
    }
    fn get_inodes_end(&self) -> Option<usize> {
        None
    }
    fn get_xattr_offset(&self, _idx: usize) -> Option<usize> {
        None
    }
    fn get_block_offset(&self, _idx: usize) -> Option<usize> {
        None
    }
    fn get_end(&self) -> Option<usize> {
        None
    }
    fn write(&mut self, data: &[u8]) {
        self.len += data.len();
    }
    fn pad(&mut self, alignment: usize) {
        self.len = self.len.div_ceil(alignment) * alignment;
    }
    fn len(&self) -> usize {
        self.len
    }
}

// ---------------------------------------------------------------------------
// Collection: BFS inode order with hardlink deferral
// ---------------------------------------------------------------------------

/// Builds one inode from a node (`push_inode`, `writer.rs:1155-1222`):
/// writer-added overlay xattrs first, then the tree's own xattrs, then
/// the leaf's Epoch1 block split.
fn push_inode(
    inodes: &mut Vec<Inode>,
    nodes: &[CollectedNode],
    idx: usize,
    nlink: usize,
) -> Result<usize, ErofsError> {
    let node = &nodes[idx];
    let mut xattrs = InodeXAttrs::default();
    let (kind, content) = match node.kind {
        CollectedKind::Dir => (InodeKind::Directory, None),
        CollectedKind::File => match &node.file_content {
            Some(crate::emit::model::FileContent::Bytes(b)) => (
                InodeKind::InlineFile,
                Some(LeafContent::InlineFile(b.clone())),
            ),
            Some(crate::emit::model::FileContent::FsVerityObject { size, .. }) => (
                InodeKind::ExternalFile,
                Some(LeafContent::ExternalFile { size: *size }),
            ),
            Some(crate::emit::model::FileContent::Object { .. }) | None => {
                return Err(ErofsError::InvalidStructure {
                    detail: format!(
                        "node {}: native emission requires inline bytes or an fs-verity object",
                        node.path
                    ),
                });
            }
        },
        CollectedKind::Symlink => {
            let target =
                node.symlink_target
                    .clone()
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("symlink {} missing target", node.path),
                    })?;
            (
                InodeKind::Symlink,
                Some(LeafContent::Symlink(target.into_bytes())),
            )
        }
        // The 256 overlay whiteout stubs (and only those reach the
        // native writer): character devices with rdev 0.
        CollectedKind::Whiteout => (
            InodeKind::CharacterDevice,
            Some(LeafContent::CharacterDevice { rdev: 0 }),
        ),
    };
    // Writer-added xattrs come first: metacopy + redirect for
    // external files (`writer.rs:1162-1198`).
    if let InodeKind::ExternalFile = kind
        && let Some(crate::emit::model::FileContent::FsVerityObject { hash, .. }) =
            &node.file_content
    {
        let od = crate::digest::ObjectDigest::from_hex(hash)
            .map_err(|_| ErofsError::BadObjectHash { hash: hash.clone() })?;
        let mc = crate::metacopy::OverlayMetacopy::new(&od);
        xattrs.add(b"trusted.overlay.metacopy", mc.as_bytes())?;
        xattrs.add(b"trusted.overlay.redirect", &od.redirect_value())?;
    }
    // The tree's own xattrs, already in name-byte order.
    for (name, value) in &node.xattrs {
        xattrs.add(name.as_bytes(), value)?;
    }
    let inode = Inode {
        kind,
        mode_perm: node.mode,
        uid: node.uid,
        gid: node.gid,
        mtime_sec: node.mtime_sec,
        mtime_nsec: node.mtime_nsec,
        xattrs,
        content: match content {
            Some(leaf_content) => InodeContent::Leaf(Leaf::new(leaf_content, nlink)?),
            None => InodeContent::Directory(Directory {
                blocks: Vec::new(),
                inline: Vec::new(),
                size: 0,
                nlink: 0,
            }),
        },
        path: node.path.clone(),
    };
    inodes.push(inode);
    Ok(inodes.len() - 1)
}

/// The collected, write-ready inode list plus the shared xattr table.
struct CollectedImage {
    inodes: Vec<Inode>,
    xattrs: Vec<XAttr>,
    min_mtime: (u64, u32),
    header_flags: u32,
}

/// Builds the inode list from the bytewise-sorted collected nodes.
///
/// Mirrors `InodeCollector::collect_tree` (`writer.rs:1391-1603`): the
/// root is inode 0, directories allocate their children breadth-first in
/// name order, and hardlinked leaves get one inode at their canonical
/// (first in DFS order) occurrence; later occurrences reuse it
/// (`writer.rs:1470-1504`). Deferred references resolve after the BFS.
fn collect_image(nodes: &[CollectedNode]) -> Result<CollectedImage, ErofsError> {
    if nodes.is_empty() {
        return Err(ErofsError::InvalidStructure {
            detail: "no nodes to emit".to_string(),
        });
    }
    let by_path: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.path.as_str(), i))
        .collect();
    let root_idx = *by_path
        .get("/")
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: "deployment root \"/\" not found".to_string(),
        })?;

    // Children of each directory, sorted by name bytes. The nodes arrive
    // bytewise-sorted by path, so within one parent the full-path order
    // equals the name order.
    let mut children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if node.path == "/" {
            continue;
        }
        let parent_path =
            naedoko_util::parent_of(&node.path).ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("node {} has no parent", node.path),
            })?;
        let parent_idx =
            *by_path
                .get(parent_path.as_str())
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("node {}: parent {} not found", node.path, parent_path),
                })?;
        if nodes[parent_idx].kind != CollectedKind::Dir {
            return Err(ErofsError::InvalidStructure {
                detail: format!(
                    "node {}: parent {} is not a directory",
                    node.path, parent_path
                ),
            });
        }
        children.entry(parent_idx).or_default().push(idx);
    }

    // Link counts per hardlink key (composefs `nlinks` counts references
    // per leaf, `writer.rs:1669`).
    let mut nlink_map: BTreeMap<&str, usize> = BTreeMap::new();
    for node in nodes {
        if let Some(key) = node.hardlink_key.as_deref() {
            *nlink_map.entry(key).or_default() += 1;
        }
    }

    // The canonical directory of each multi-link key: its first
    // occurrence in DFS sorted order (`find_canonical_dirs`,
    // `writer.rs:1605-1659`). The nodes' BTreeMap path order gives the
    // same per-directory iteration order as the DFS.
    let mut canonical_dirs: BTreeMap<&str, String> = BTreeMap::new();
    {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        // Recursive DFS with forward iteration (depth is capped by the
        // collector's MAX_WALK_DEPTH, already enforced upstream).
        fn dfs<'a>(
            nodes: &'a [CollectedNode],
            children: &BTreeMap<usize, Vec<usize>>,
            dir_idx: usize,
            dir_path: &str,
            nlink_map: &BTreeMap<&'a str, usize>,
            seen: &mut BTreeSet<&'a str>,
            canonical_dirs: &mut BTreeMap<&'a str, String>,
        ) -> Result<(), ErofsError> {
            let Some(kids) = children.get(&dir_idx) else {
                return Ok(());
            };
            for &kid in kids {
                let node = &nodes[kid];
                match node.kind {
                    CollectedKind::Dir => {
                        dfs(
                            nodes,
                            children,
                            kid,
                            &node.path,
                            nlink_map,
                            seen,
                            canonical_dirs,
                        )?;
                    }
                    _ => {
                        if let Some(key) = node.hardlink_key.as_deref()
                            && nlink_map.get(key).copied().unwrap_or(0) > 1
                            && seen.insert(key)
                        {
                            canonical_dirs.insert(key, dir_path.to_string());
                        }
                    }
                }
            }
            Ok(())
        }
        dfs(
            nodes,
            &children,
            root_idx,
            "/",
            &nlink_map,
            &mut seen,
            &mut canonical_dirs,
        )?;
    }

    // The BFS collection state.
    let mut inodes: Vec<Inode> = Vec::with_capacity(nodes.len());
    let mut hardlinks: BTreeMap<String, usize> = BTreeMap::new();
    // dir_entries: (me, parent, entries) per processed directory, in BFS
    // order (`writer.rs:1419-1423`).
    let mut dir_entries: Vec<(usize, usize, Vec<DirEnt>)> = Vec::new();

    // Root inode.
    let root_inode = push_inode(&mut inodes, nodes, root_idx, 0)?;
    let mut queue: VecDeque<(usize, usize, usize)> = VecDeque::new();
    queue.push_back((root_idx, root_inode, root_inode));

    while let Some((dir_idx, parent, me)) = queue.pop_front() {
        let dir_path = nodes[dir_idx].path.clone();
        let mut entries = vec![
            DirEnt {
                name: b".".to_vec(),
                inode: InodeRef::Known(me),
                file_type: FILE_TYPE_DIRECTORY,
            },
            DirEnt {
                name: b"..".to_vec(),
                inode: InodeRef::Known(parent),
                file_type: FILE_TYPE_DIRECTORY,
            },
        ];
        let Some(kids) = children.get(&dir_idx) else {
            dir_entries.push((me, parent, entries));
            continue;
        };
        for &kid in kids {
            let node = &nodes[kid];
            let name = naedoko_util::basename(&node.path).to_string();
            match node.kind {
                CollectedKind::Dir => {
                    let child = push_inode(&mut inodes, nodes, kid, 0)?;
                    queue.push_back((kid, me, child));
                    entries.push(DirEnt {
                        name: name.into_bytes(),
                        inode: InodeRef::Known(child),
                        file_type: FILE_TYPE_DIRECTORY,
                    });
                }
                _ => {
                    // Hardlink deferral (`writer.rs:1470-1504`): the
                    // canonical occurrence (first in DFS order) allocates
                    // the inode; later occurrences reuse it, deferring
                    // until the canonical one has been processed.
                    let key = node.hardlink_key.clone();
                    let is_canonical = match &key {
                        Some(k) => {
                            nlink_map.get(k.as_str()).copied().unwrap_or(0) > 1
                                && canonical_dirs.get(k.as_str()) == Some(&dir_path)
                        }
                        None => true,
                    };
                    // `collect_leaf` (writer.rs:1224-1298): the canonical
                    // occurrence allocates the inode and records it; any
                    // occurrence that arrives after the allocation reuses
                    // it. Two members of one group can sit in the SAME
                    // directory, where both pass the canonical-dir check,
                    // so the reuse must run before the allocation.
                    let nlink = key
                        .as_deref()
                        .and_then(|k| nlink_map.get(k))
                        .copied()
                        .unwrap_or(1);
                    let child_ref = if let (true, Some(&inode_idx)) =
                        (nlink > 1, key.as_deref().and_then(|k| hardlinks.get(k)))
                    {
                        InodeRef::Known(inode_idx)
                    } else if is_canonical {
                        let idx = push_inode(&mut inodes, nodes, kid, nlink)?;
                        if nlink > 1
                            && let Some(k) = &key
                        {
                            hardlinks.insert(k.clone(), idx);
                        }
                        InodeRef::Known(idx)
                    } else if let Some(k) = key {
                        InodeRef::Deferred(k)
                    } else {
                        // Only multi-link leaves defer; a single-link
                        // leaf is always canonical.
                        return Err(ErofsError::InvalidStructure {
                            detail: format!(
                                "node {}: non-canonical occurrence without a hardlink key",
                                nodes[kid].path
                            ),
                        });
                    };
                    let file_type = match child_ref {
                        InodeRef::Known(inode_idx) => inodes[inode_idx].kind.file_type(),
                        InodeRef::Deferred(_) => FILE_TYPE_REGULAR,
                    };
                    entries.push(DirEnt {
                        name: name.into_bytes(),
                        inode: child_ref,
                        file_type,
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        dir_entries.push((me, parent, entries));
    }

    // Post-BFS: resolve deferred references (`writer.rs:1584-1597`).
    for (_me, _parent, entries) in &mut dir_entries {
        for entry in entries.iter_mut() {
            if let InodeRef::Deferred(key) = &entry.inode {
                let inode_idx = *hardlinks.get(key.as_str()).ok_or_else(|| {
                    ErofsError::InvalidStructure {
                        detail: format!(
                            "hardlink key {key:?} never resolved: the canonical occurrence is missing"
                        ),
                    }
                })?;
                entry.inode = InodeRef::Known(inode_idx);
                entry.file_type = inodes[inode_idx].kind.file_type();
            }
        }
    }

    // Build directory contents (`writer.rs:1599-1602`).
    for (me, _parent, entries) in dir_entries {
        inodes[me].content = InodeContent::Directory(Directory::from_entries(entries)?);
    }

    // The root directory gains `trusted.overlay.opaque` = `y`
    // (`writer.rs:2097-2104`).
    if let Some(root_xa) = inodes.first_mut() {
        root_xa.xattrs.add(b"trusted.overlay.opaque", b"y")?;
    }

    // Header flags: the ACL bit is set when any local xattr is a POSIX
    // ACL (`writer.rs:2108-2130`).
    let has_acl = inodes.iter().any(|inode| {
        inode.xattrs.local.iter().any(|x| {
            x.prefix == XATTR_INDEX_POSIX_ACL_ACCESS || x.prefix == XATTR_INDEX_POSIX_ACL_DEFAULT
        })
    });
    let header_flags = if has_acl { COMPOSEFS_FLAGS_HAS_ACL } else { 0 };

    // Share xattrs (`writer.rs:1690-1772`).
    let shared = share_xattrs(&mut inodes);

    // Minimum mtime (`writer.rs:1998-2010`).
    let min_mtime = inodes
        .iter()
        .map(|inode| (inode.mtime_sec, inode.mtime_nsec))
        .reduce(|(a_sec, a_nsec), (b_sec, b_nsec)| {
            if (b_sec, b_nsec) < (a_sec, a_nsec) {
                (b_sec, b_nsec)
            } else {
                (a_sec, a_nsec)
            }
        })
        .unwrap_or((0, 0));

    // Epoch1 data-block fixups (`writer.rs:2022-2079`).
    fixup_epoch1_data_blocks(&mut inodes, min_mtime);

    Ok(CollectedImage {
        inodes,
        xattrs: shared,
        min_mtime,
        header_flags,
    })
}

/// Promotes xattrs used by more than one inode into the shared table
/// (`share_xattrs`, `writer.rs:1690-1772`).
///
/// V1 sorts local xattrs by full key, shares pairs with more than one
/// user, writes the shared table in descending full-key order, and
/// assigns the on-disk position as the reference index.
fn share_xattrs(inodes: &mut [Inode]) -> Vec<XAttr> {
    for inode in inodes.iter_mut() {
        inode.xattrs.local.sort_by(|a, b| a.cmp_by_full_key(b));
    }

    let mut counts: BTreeMap<XAttr, usize> = BTreeMap::new();
    for inode in inodes.iter() {
        for attr in &inode.xattrs.local {
            *counts.entry(attr.clone()).or_insert(0) += 1;
        }
    }
    counts.retain(|_k, v| *v > 1);

    // Descending full-key order on disk; the on-disk position is the
    // reference index (`writer.rs:1718-1745`).
    let mut sorted: Vec<(XAttr, usize)> = counts.into_iter().collect();
    sorted.sort_by(|(a, _), (b, _)| a.cmp_by_full_key(b));
    let n_shared = sorted.len();
    let refs: BTreeMap<XAttr, usize> = sorted
        .iter()
        .enumerate()
        .map(|(i, (k, _))| (k.clone(), n_shared - 1 - i))
        .collect();
    sorted.reverse();
    let shared: Vec<XAttr> = sorted.into_iter().map(|(k, _)| k).collect();

    // Promote shared entries out of the local lists (`writer.rs:1758-1769`).
    for inode in inodes.iter_mut() {
        let mut shared_refs: Vec<usize> = Vec::new();
        inode.xattrs.local.retain(|attr| {
            if let Some(idx) = refs.get(attr) {
                shared_refs.push(*idx);
                false
            } else {
                true
            }
        });
        inode.xattrs.shared = shared_refs;
    }
    shared
}

/// Moves data out of inode bodies when it would not fit
/// (`fixup_epoch1_data_blocks`, `writer.rs:2022-2079`).
fn fixup_epoch1_data_blocks(inodes: &mut [Inode], min_mtime: (u64, u32)) {
    for inode in inodes.iter_mut() {
        // Compute the promotion decision with shared borrows first so the
        // mutation below can take the leaf exclusively.
        let promote = match (&inode.content, inode.kind) {
            (InodeContent::Leaf(leaf), InodeKind::Symlink | InodeKind::ExternalFile)
                if leaf.inline_tail_size > 0 =>
            {
                if inode.kind == InodeKind::Symlink {
                    // Promote the target to a data block when inode
                    // header + xattrs + target would fill a block
                    // (writer.rs:2036-2052).
                    let xattr_size = inode.xattrs.byte_size();
                    let use_compact =
                        inode.fits_in_compact(min_mtime, leaf.inline_tail_size as u64, leaf.nlink);
                    let inode_header_size = if use_compact {
                        COMPACT_INODE_SIZE
                    } else {
                        EXTENDED_INODE_SIZE
                    };
                    inode_header_size + xattr_size + leaf.inline_tail_size >= BLOCK_SIZE as usize
                } else {
                    // Promote the chunk index table to a data block when
                    // the table plus the xattr overshoot exceeds a block
                    // (writer.rs:2053-2076).
                    let xattr_size = inode.xattrs.byte_size();
                    let overshoot = xattr_size % INODE_SLOT_SIZE;
                    leaf.inline_tail_size + overshoot > BLOCK_SIZE as usize
                }
            }
            _ => continue,
        };
        if promote {
            let InodeContent::Leaf(leaf) = &mut inode.content else {
                continue;
            };
            if leaf.n_data_blocks == 0 {
                leaf.n_data_blocks = 1;
            } else {
                leaf.n_data_blocks += 1;
            }
            leaf.inline_tail_size = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Image assembly
// ---------------------------------------------------------------------------

/// Writes the composefs header, the EROFS superblock, the inode table,
/// the shared xattr table and the data blocks (`write_erofs`,
/// `writer.rs:1774-1842`).
fn write_erofs_pass(out: &mut dyn Output, image: &CollectedImage) -> Result<(), ErofsError> {
    // Epoch1 sets build_time to the minimum mtime; the image writes the
    // composefs header padded to 1024 bytes (writer.rs:1784-1797).
    let (build_time, build_time_nsec) = image.min_mtime;
    out.write(&crate::format::COMPOSEFS_MAGIC.to_le_bytes());
    out.write(&COMPOSEFS_HEADER_VERSION.to_le_bytes());
    out.write(&image.header_flags.to_le_bytes());
    out.write(&COMPOSEFS_VERSION_V1.to_le_bytes());
    out.write(&[0u8; 16]);
    out.pad(1024);

    // Superblock (writer.rs:1799-1815).
    let root_nid = out.get_nid(0)?;
    let root_nid16 = u16::try_from(root_nid).map_err(|_| ErofsError::InvalidStructure {
        detail: format!("root nid {root_nid} exceeds u16"),
    })?;
    let xattr_blkaddr = out.get_xattr_blkaddr();
    out.write(&crate::format::EROFS_SUPER_MAGIC.to_le_bytes());
    out.write(&0u32.to_le_bytes()); // checksum
    out.write(&(FEATURE_COMPAT_MTIME | FEATURE_COMPAT_XATTR_FILTER).to_le_bytes());
    out.write(&[12u8, 0]); // blkszbits, extslots
    out.write(&root_nid16.to_le_bytes());
    out.write(&(image.inodes.len() as u64).to_le_bytes()); // inos
    out.write(&build_time.to_le_bytes());
    out.write(&build_time_nsec.to_le_bytes());
    out.write(&out.get_block_count().to_le_bytes()); // blocks
    out.write(&0u32.to_le_bytes()); // meta_blkaddr
    out.write(&xattr_blkaddr.to_le_bytes());
    out.write(&[0u8; 16]); // uuid
    out.write(&[0u8; 16]); // volume_name
    out.write(&[0u8; 4 + 2 + 2 + 2 + 1 + 1 + 4 + 8 + 1 + 23]); // incompat..reserved2

    // Inode table (writer.rs:1817-1825).
    for (idx, inode) in image.inodes.iter().enumerate() {
        inode.write_inode(out, idx, image.min_mtime)?;
    }
    out.pad(INODE_SLOT_SIZE);
    out.note_inodes_end();

    // Shared xattr table (writer.rs:1827-1831).
    for xattr in &image.xattrs {
        out.note_xattr();
        xattr.write(out)?;
    }

    // Data blocks (writer.rs:1833-1838).
    out.pad(BLOCK_SIZE as usize);
    for inode in &image.inodes {
        out.note_block();
        inode.write_blocks(out)?;
    }
    out.note_end();
    Ok(())
}

/// Emits the V1 image for the collected nodes.
///
/// The two-pass structure (`mkfs_erofs_inner`, `writer.rs:2199-2216`):
/// a layout pass records every offset, an emit pass writes the bytes
/// from those offsets. Deterministic: the output is a pure function of
/// the collected nodes.
pub(crate) fn write_v1(nodes: &[CollectedNode]) -> Result<Vec<u8>, ErofsError> {
    let image = collect_image(nodes)?;

    let mut first = FirstPass {
        offset: 0,
        layout: Layout::default(),
    };
    write_erofs_pass(&mut first, &image)?;

    let mut second = SecondPass {
        output: Vec::with_capacity(first.layout.end.unwrap_or(0)),
        layout: &first.layout,
        inodes_end: None,
        end: None,
    };
    write_erofs_pass(&mut second, &image)?;
    if second.inodes_end != first.layout.inodes_end || second.end != first.layout.end {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "two-pass divergence: inodes_end first {:?} second {:?}, end first {:?} second {:?}",
                first.layout.inodes_end, second.inodes_end, first.layout.end, second.end
            ),
        });
    }
    Ok(second.output)
}

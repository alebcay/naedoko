//! The ext4 writer: format parameters, entry specs and the hash seed.
//!
//! The writer is a typestate builder over a [`BlockDevice`](naedoko_block::BlockDevice):
//! `format` writes the static metadata, the populate methods buffer
//! entries, and `finish` materializes directories, flushes bitmaps
//! and free counts, then consumes the builder.

use crate::csum;
use crate::extent::{EXTENTS_FLAG, NodeChecksum};
use crate::superblock::{
    FeaturesCompat, FeaturesIncompat, FeaturesRoCompat, MIN_DESC_SIZE_64BIT, RawSuperblock,
};
use crate::write::inode::{InodeRecord, NewInode};
use crate::{Block, Ext4Error, Inode, MODE_DIR, MODE_REG, MODE_SYMLINK, XattrList};
use std::collections::BTreeMap;
use zerocopy::IntoBytes;

pub(crate) mod alloc;
pub(crate) mod dir;
pub(crate) mod dirhash;
pub(crate) mod extent;
pub(crate) mod inode;
pub(crate) mod journal;
pub(crate) mod layout;
pub(crate) mod xattr;

/// The parameters that describe the filesystem `format` creates.
///
/// The block size is 1024, 2048 or 4096 bytes and the inode size is
/// 256 or 512 bytes. `inodes` overrides the default count of one
/// inode per 16 KiB of filesystem when it is `Some`, and `volume_name`
/// becomes `s_volume_name`. The three knobs — `ext64bit`,
/// `metadata_csum` and `has_journal` — control the 64bit,
/// metadata_csum (and csum_seed when it is on) and has_journal
/// features.
///
/// The filesystem size is limited by `s_block_group_nr` (u16): a group
/// number past 65535 fails with `BadGeometry` at the superblock build.
/// The first sparse backup group past that is 78125, about 9.5 TiB at
/// 4096-byte blocks, so `format` supports at most ~9.5 TiB; larger
/// images fail instead of wrapping.
#[derive(Clone)]
pub struct FormatParams {
    /// The filesystem UUID: 16 raw bytes.
    pub uuid: [u8; 16],
    /// The filesystem size in blocks.
    pub blocks: u64,
    /// The block size in bytes: 1024, 2048 or 4096.
    pub block_size: u32,
    /// The inode size in bytes: 256 or 512.
    pub inode_size: u16,
    /// The inode count, or `None` for one inode per 16 KiB of
    /// filesystem.
    pub inodes: Option<u32>,
    /// The volume name: `s_volume_name`.
    pub volume_name: String,
    /// Whether the 64bit feature is on.
    pub ext64bit: bool,
    /// Whether the metadata_csum feature is on.
    pub metadata_csum: bool,
    /// Whether the has_journal feature is on.
    pub has_journal: bool,
}

impl FormatParams {
    /// Validates the geometry that `format` requires.
    ///
    /// A valid filesystem has a non-zero block count, a block size of
    /// 1024, 2048 or 4096 bytes and an inode size of 256 or 512
    /// bytes. Any other value fails with [`Ext4Error::BadGeometry`].
    pub fn validate(&self) -> Result<(), Ext4Error> {
        if self.blocks == 0 {
            return Err(Ext4Error::BadGeometry);
        }
        if !matches!(self.block_size, 1024 | 2048 | 4096) {
            return Err(Ext4Error::BadGeometry);
        }
        if !matches!(self.inode_size, 256 | 512) {
            return Err(Ext4Error::BadGeometry);
        }
        Ok(())
    }
}

/// The spec for a directory entry.
///
/// The `mode` carries the permission bits plus setuid, setgid and
/// sticky, for example `0o755`; the writer ORs in the type bits.
/// `xattrs` are the creation-time extended attributes.
pub struct DirSpec {
    /// The permission bits with setuid, setgid and sticky, without
    /// file type bits.
    pub mode: u32,
    /// The owner user id.
    pub uid: u32,
    /// The owner group id.
    pub gid: u32,
    /// The extended attributes.
    pub xattrs: XattrList,
}

/// The content of a regular file: its size and its data runs.
///
/// Each run is an offset into the file and the bytes that live there.
/// The runs are ordered by offset and do not overlap.
pub struct FileContent {
    /// The file's size in bytes, holes included.
    pub size: u64,
    /// The data runs: `(offset, bytes)`, ordered and non-overlapping.
    /// The bytes are shared: the pipeline hands the tree's content
    /// allocation over without copying, matching the XFS spec.
    pub runs: Vec<(u64, std::sync::Arc<[u8]>)>,
}

/// The spec for a regular file entry.
///
/// The `mode` carries the permission bits plus setuid, setgid and
/// sticky, for example `0o644`; the writer ORs in the type bits.
/// `xattrs` are the creation-time extended attributes and `content`
/// is the file's data.
pub struct FileSpec {
    /// The permission bits with setuid, setgid and sticky, without
    /// file type bits.
    pub mode: u32,
    /// The owner user id.
    pub uid: u32,
    /// The owner group id.
    pub gid: u32,
    /// The extended attributes.
    pub xattrs: XattrList,
    /// The file content.
    pub content: FileContent,
}

/// The spec for a symlink entry.
///
/// The `mode` carries the permission bits plus setuid, setgid and
/// sticky, for example `0o777`; the writer ORs in the type bits.
/// `xattrs` are the creation-time extended attributes and `target`
/// is the symlink target.
pub struct SymlinkSpec {
    /// The permission bits with setuid, setgid and sticky, without
    /// file type bits.
    pub mode: u32,
    /// The owner user id.
    pub uid: u32,
    /// The owner group id.
    pub gid: u32,
    /// The extended attributes.
    pub xattrs: XattrList,
    /// The symlink target.
    pub target: String,
}

/// The buffered directories: inode number to the directory's
/// children, each name mapped to its inode in bytewise name order.
type Dirs = BTreeMap<Inode, BTreeMap<Vec<u8>, Inode>>;

/// The writer: the typestate builder that formats a filesystem and
/// materializes its entries.
///
/// The writer borrows the device it formats and consumes itself at
/// `finish`.
pub struct Writer<'a> {
    device: &'a mut dyn naedoko_block::BlockDevice,
    geometry: layout::Geometry,
    alloc: alloc::Alloc,
    params: FormatParams,
    /// The metadata checksum seed: crc32c(!0, uuid) under
    /// `metadata_csum`, `None` without it. Every checksum the writer
    /// emits continues from this one value.
    checksum: Option<u32>,
    inodes: inode::InodeTable,
    dirs: Dirs,
    parent_of: BTreeMap<Inode, Inode>,
    dir_blocks: BTreeMap<Inode, Vec<Block>>,
    path_to_inode: BTreeMap<String, Inode>,
}

/// Derives the htree hash seed from the filesystem UUID.
///
/// The seed is the first 16 bytes of SHA-256 over the 16 UUID bytes,
/// read as four little-endian `u32` words. Identical UUIDs produce
/// identical seeds, and the writer never depends on wall-clock time.
pub fn hash_seed(uuid: &[u8; 16]) -> [u32; 4] {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(uuid);
    let b = hash.as_slice();
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

/// Returns the metadata checksum seed of `params`: crc32c(!0, uuid)
/// under `metadata_csum`, `None` without it.
fn checksum_seed(params: &FormatParams) -> Option<u32> {
    params
        .metadata_csum
        .then(|| csum::crc32c(u32::MAX, &params.uuid))
}

/// Returns the checksum identity of inode `ino`, whose generation the
/// writer always leaves at zero.
fn node_checksum(checksum: Option<u32>, ino: u32) -> Option<NodeChecksum> {
    checksum.map(|seed| NodeChecksum {
        seed,
        ino,
        generation: 0,
    })
}

/// Writes the extent tree's index blocks to the device.
fn write_nodes(
    device: &mut dyn naedoko_block::BlockDevice,
    block_size: u32,
    nodes: &[(Block, Vec<u8>)],
) -> Result<(), Ext4Error> {
    for (block, data) in nodes {
        let offset = block
            .0
            .checked_mul(u64::from(block_size))
            .ok_or(Ext4Error::BadGeometry)?;
        device.write_at(offset, data)?;
    }
    Ok(())
}

/// Allocates one data block and builds its one-extent tree: the root
/// bytes for the inode plus the tree's index blocks, written to the
/// device. Returns the root bytes and the physical block.
fn write_one_block_extent(
    device: &mut dyn naedoko_block::BlockDevice,
    geometry: &layout::Geometry,
    checksum: Option<u32>,
    ino: u32,
    alloc: &mut alloc::Alloc,
    undo: &mut alloc::Allocations,
) -> Result<([u8; 60], Block), Ext4Error> {
    let (start, len) = alloc.alloc_extent(1)?;
    undo.track_extent(start, len);
    let tree = extent::build_extent_tree(
        &[(0, len, start, true)],
        geometry.block_size,
        node_checksum(checksum, ino),
        alloc,
        undo,
    )?;
    write_nodes(device, geometry.block_size, &tree.nodes)?;
    Ok((tree.i_block, start))
}

/// The largest run one `alloc_extent` call can grant.
///
/// No group composes a run across its boundary, so the bound is the
/// largest usable block count of any group, capped by the extent
/// length limit. Callers split an allocation larger than one group's
/// free run into one extent per chunk with it.
fn max_alloc_run(geometry: &layout::Geometry) -> Result<u32, Ext4Error> {
    let mut max_run: u32 = 0;
    for g in 0..geometry.groups {
        let usable = u32::try_from(layout::usable_blocks(geometry, g)?)
            .map_err(|_| Ext4Error::BadGeometry)?;
        max_run = max_run.max(usable);
    }
    Ok(extent::extent_max_len(true).min(max_run))
}

impl<'a> Writer<'a> {
    /// Formats the filesystem on `device` with the parameters and the
    /// root directory spec.
    ///
    /// The geometry is derived from the parameters and the device must
    /// hold it, otherwise the format fails with
    /// [`Ext4Error::BadGeometry`]. A volume name longer than 16 bytes
    /// fails with [`Ext4Error::BadPath`]. The journal, when enabled,
    /// is allocated in chunks bounded by the largest run one group
    /// can grant: from a few GiB of filesystem up, the size-capped
    /// journal is larger than any group's free run, so it spans
    /// several extents like a file's data runs would.
    pub fn format(
        device: &'a mut dyn naedoko_block::BlockDevice,
        params: &FormatParams,
        root: DirSpec,
    ) -> Result<Writer<'a>, Ext4Error> {
        let geometry = layout::Geometry::compute(params)?;

        // Check that the device can hold the filesystem.
        let total_bytes = geometry
            .blocks
            .checked_mul(u64::from(geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)?;
        if device.size() < total_bytes {
            return Err(Ext4Error::BadGeometry);
        }

        // A bad root xattr list fails before the first device write.
        crate::write::xattr::check_fits(&root.xattrs, &geometry)?;
        let checksum = checksum_seed(params);
        let mut alloc = alloc::Alloc::new(&geometry)?;
        // The format's own allocations land in a scratch tracker: a
        // failed format returns no writer, so the half-written image
        // is abandoned with nothing to keep consistent.
        let mut undo = alloc::Allocations::default();

        // The primary superblock and GDT, with zero free counts:
        // `finish` rewrites both with the final counts.
        let primary_sb = build_superblock(params, &geometry, 0, 0, 0, checksum)?;
        device.write_at(1024, primary_sb.as_bytes())?;
        let gdt_bytes = build_gdt(&geometry, checksum, None)?;
        device.write_at(gdt_offset(&geometry)?, &gdt_bytes)?;

        // Backup copies for the sparse_super groups.
        for g in 0..geometry.groups {
            if !layout::is_backup_group(u64::from(g)) {
                continue;
            }
            let (sb_offset, gdt_off, _) = backup_offsets(&geometry, g)?;
            let backup_sb = build_superblock(params, &geometry, g, 0, 0, checksum)?;
            device.write_at(sb_offset, backup_sb.as_bytes())?;
            device.write_at(gdt_off, &gdt_bytes)?;
        }

        let mut inodes = inode::InodeTable::new();
        let mut dirs = BTreeMap::new();

        // Journal: allocate, zero, write superblock, write inode 8.
        if params.has_journal {
            let j_blocks = journal::journal_blocks(geometry.blocks, geometry.block_size)?;
            // The journal spans several groups on a filesystem of a
            // few GiB and up: no group holds a contiguous run as
            // large as the capped journal (128 MiB is 32768 blocks
            // while every group reserves metadata), so the blocks
            // are allocated in chunks bounded by the largest run
            // one group can grant, exactly like file data runs.
            // Go's `allocateExtents` slow path splits the same way
            // (internal/ext4/ext4.go:2283+).
            let max_run = max_alloc_run(&geometry)?;
            let mut runs: Vec<(u32, u32, Block, bool)> = Vec::new();
            let mut logical: u32 = 0;
            let mut remaining = j_blocks;
            while remaining > 0 {
                let chunk = remaining.min(u64::from(max_run));
                if chunk == 0 {
                    return Err(Ext4Error::NoSpace);
                }
                let mut try_size = chunk;
                let (start, len) = loop {
                    match alloc.alloc_extent(try_size) {
                        Ok(v) => break v,
                        Err(Ext4Error::NoSpace) if try_size > 1 => {
                            try_size /= 2;
                            if try_size == 0 {
                                try_size = 1;
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                };
                runs.push((logical, len, start, true));
                logical = logical.checked_add(len).ok_or(Ext4Error::BadGeometry)?;
                remaining = remaining
                    .checked_sub(u64::from(len))
                    .ok_or(Ext4Error::BadGeometry)?;
            }
            let j_bytes = j_blocks
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            // Zero the journal blocks: the device holds whatever it
            // held before, and an unformatted journal reads as one.
            let chunk = vec![
                0u8;
                usize::try_from(geometry.block_size)
                    .map_err(|_| Ext4Error::BadGeometry)?
            ];
            for (_, len, start, _) in &runs {
                for b in 0..u64::from(*len) {
                    let off = start
                        .0
                        .checked_add(b)
                        .and_then(|v| v.checked_mul(u64::from(geometry.block_size)))
                        .ok_or(Ext4Error::BadGeometry)?;
                    device.write_at(off, &chunk)?;
                }
            }
            let j_off = runs[0]
                .2
                .0
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            let jsb = journal::build_journal_superblock(params, j_blocks)?;
            device.write_at(j_off, &jsb)?;
            let tree = extent::build_extent_tree(
                &runs,
                geometry.block_size,
                node_checksum(checksum, 8),
                &mut alloc,
                &mut undo,
            )?;
            write_nodes(device, geometry.block_size, &tree.nodes)?;
            // The journal's i_blocks counts data blocks plus index
            // blocks. This diverges from the Go anchor at
            // `internal/ext4/ext4.go:2783` which counts data alone;
            // the file, symlink and directory call sites were fixed
            // in 762e83c and the journal was missed. e2fsck reports
            // "i_blocks is X, should be Y" without the nodes. At
            // block_size 4096 the pipeline's only geometry the journal
            // spans at most 2 extents and stays in the root, so the
            // digest is unchanged.
            let blocks_512 = extent::blocks_512(j_blocks, tree.nodes.len(), geometry.block_size)?;
            let spec = NewInode {
                mode: 0o100600,
                uid: 0,
                gid: 0,
                links: 1,
                flags: EXTENTS_FLAG,
                i_block: tree.i_block,
                size: j_bytes,
                blocks_512,
                xattrs: Vec::new(),
            };
            inodes.insert(Inode(8), InodeRecord::from_spec(&spec, None, 0));
        }

        // Root inode 2: mode 040000 | perm bits, one data block.
        let (root_i_block, r_start) =
            write_one_block_extent(device, &geometry, checksum, 2, &mut alloc, &mut undo)?;
        let root_spec = NewInode {
            mode: MODE_DIR | ((root.mode & 0o7777) as u16),
            uid: root.uid,
            gid: root.gid,
            links: 3,
            flags: EXTENTS_FLAG,
            i_block: root_i_block,
            size: u64::from(geometry.block_size),
            blocks_512: u64::from(geometry.block_size) / 512,
            xattrs: root.xattrs.clone(),
        };
        let (ibody, file_acl) = crate::write::xattr::prepare(
            &root_spec.xattrs,
            &geometry,
            checksum,
            &mut alloc,
            &mut undo,
            device,
        )?;
        let record = InodeRecord::from_spec(&root_spec, ibody, file_acl);
        inodes.insert(Inode(2), record);

        // lost+found inode 11: mode 040700, root:root, one block.
        let (lf_i_block, lf_start) =
            write_one_block_extent(device, &geometry, checksum, 11, &mut alloc, &mut undo)?;
        let lf_spec = NewInode {
            mode: 0o40700,
            uid: 0,
            gid: 0,
            links: 2,
            flags: EXTENTS_FLAG,
            i_block: lf_i_block,
            size: u64::from(geometry.block_size),
            blocks_512: u64::from(geometry.block_size) / 512,
            xattrs: Vec::new(),
        };
        inodes.insert(Inode(11), InodeRecord::from_spec(&lf_spec, None, 0));

        // The root holds lost+found; lost+found holds nothing.
        let mut root_entries = BTreeMap::new();
        root_entries.insert(b"lost+found".to_vec(), Inode(11));
        dirs.insert(Inode(2), root_entries);
        dirs.insert(Inode(11), BTreeMap::new());

        let mut parent_of = BTreeMap::new();
        parent_of.insert(Inode(2), Inode(2));
        parent_of.insert(Inode(11), Inode(2));

        let mut dir_blocks = BTreeMap::new();
        dir_blocks.insert(Inode(2), vec![r_start]);
        dir_blocks.insert(Inode(11), vec![lf_start]);

        let mut path_to_inode = BTreeMap::new();
        path_to_inode.insert("/".to_string(), Inode(2));
        path_to_inode.insert("/lost+found".to_string(), Inode(11));

        Ok(Writer {
            device,
            geometry,
            alloc,
            params: params.clone(),
            checksum,
            inodes,
            dirs,
            parent_of,
            dir_blocks,
            path_to_inode,
        })
    }

    /// Writes an inode record from `spec`, allocating an inode number.
    ///
    /// Only the unit tests write a bare inode record: the entry
    /// methods build their records inline because the extent tree
    /// needs the inode number before the record does.
    #[cfg(test)]
    pub(crate) fn write_inode(&mut self, spec: NewInode) -> Result<Inode, Ext4Error> {
        crate::write::xattr::check_fits(&spec.xattrs, &self.geometry)?;
        let mut undo = alloc::Allocations::default();
        let ino = self.alloc.alloc_inode()?;
        undo.track_inode(ino);
        let (ibody, file_acl) = crate::write::xattr::prepare(
            &spec.xattrs,
            &self.geometry,
            self.checksum,
            &mut self.alloc,
            &mut undo,
            self.device,
        )?;
        let record = InodeRecord::from_spec(&spec, ibody, file_acl);
        self.inodes.insert(ino, record);
        Ok(ino)
    }

    /// Resolves the parent directory and the entry name for a new
    /// path.
    ///
    /// The path must be absolute with no empty component, no `.` or
    /// `..`, no NUL, and names at most 255 bytes; it must not exist,
    /// and its parent must be a directory the writer issued. Any
    /// violation fails with [`Ext4Error::BadPath`].
    fn resolve_new_entry(&self, path: &str) -> Result<(Inode, Vec<u8>), Ext4Error> {
        validate_path(path)?;
        if self.path_to_inode.contains_key(path) {
            return Err(Ext4Error::BadPath);
        }
        let parent = self
            .path_to_inode
            .get(&parent_path(path)?)
            .copied()
            .ok_or(Ext4Error::BadPath)?;
        if !self.dirs.contains_key(&parent) {
            return Err(Ext4Error::BadPath);
        }
        Ok((parent, file_name(path)?))
    }

    /// Writes a regular file at `path` with `file` content.
    ///
    /// The path is validated like any entry path. Runs are clipped to
    /// `FileContent.size` and must be ordered and non-overlapping,
    /// otherwise [`Ext4Error::BadPath`]. Each run's blocks are
    /// allocated with `alloc_extent` and written at `write_file` time
    /// with a zero-padded tail; a run longer than the largest run one
    /// group can hold is split into one extent per chunk before
    /// allocation, because `alloc_extent` never grants a run across a
    /// group boundary, and the extent tree builder merges what lands
    /// physically adjacent. `i_size` is `size` and `i_blocks`
    /// counts 512-byte sectors of the allocated data blocks. An empty
    /// file writes the empty extent header in `i_block`.
    pub fn write_file(&mut self, path: &str, file: FileSpec) -> Result<Inode, Ext4Error> {
        self.with_rollback(|writer, undo| writer.write_file_populate(path, &file, undo))
    }

    /// Runs one populate step with a fresh allocation log, freeing
    /// every allocation the step made when it fails: a NoSpace
    /// part-way through leaves no orphaned blocks or inodes for
    /// `finish` to serialize.
    fn with_rollback<F>(&mut self, step: F) -> Result<Inode, Ext4Error>
    where
        F: FnOnce(&mut Self, &mut alloc::Allocations) -> Result<Inode, Ext4Error>,
    {
        let mut undo = alloc::Allocations::default();
        let result = step(self, &mut undo);
        if result.is_err() {
            undo.rollback(&mut self.alloc);
        }
        result
    }

    /// Populates the file at `path`, tracking every allocation in
    /// `undo` for [`Writer::write_file`] to roll back on failure.
    fn write_file_populate(
        &mut self,
        path: &str,
        file: &FileSpec,
        undo: &mut alloc::Allocations,
    ) -> Result<Inode, Ext4Error> {
        let (parent, name) = self.resolve_new_entry(path)?;
        crate::write::xattr::check_fits(&file.xattrs, &self.geometry)?;

        // Validate runs are ordered and non-overlapping, before
        // clipping. Each run's end bounds the next one; the first run
        // has no predecessor and never fails.
        let mut prev_end = 0u64;
        for (off, data) in &file.content.runs {
            let end = off
                .checked_add(data.len() as u64)
                .ok_or(Ext4Error::BadPath)?;
            if *off < prev_end {
                return Err(Ext4Error::BadPath);
            }
            prev_end = end;
        }

        let block_size = u64::from(self.geometry.block_size);

        // The logical blocks that contain data after clipping to size.
        // A block no run touches stays a hole and is not allocated.
        let mut touched: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        for (off, data) in &file.content.runs {
            if *off >= file.content.size {
                continue;
            }
            let take = core::cmp::min(data.len() as u64, file.content.size - *off);
            if take == 0 {
                continue;
            }
            let start = *off;
            let end = start.checked_add(take).ok_or(Ext4Error::BadGeometry)?;
            let first = u32::try_from(start / block_size).map_err(|_| Ext4Error::BadGeometry)?;
            let last = u32::try_from((end - 1) / block_size).map_err(|_| Ext4Error::BadGeometry)?;
            for logical in first..=last {
                touched.insert(logical);
            }
        }

        // Group contiguous logical blocks with data into extents.
        let mut extents_to_alloc: Vec<(u32, u32)> = Vec::new();
        for logical in touched.iter().copied() {
            match extents_to_alloc.last_mut() {
                Some((start, len)) if start.checked_add(*len) == Some(logical) => {
                    *len = len.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
                }
                _ => extents_to_alloc.push((logical, 1)),
            }
        }

        // Allocate the data blocks and write them as they come.
        let mut allocated_extents: Vec<(u32, u32, Block, bool)> = Vec::new();
        let mut total_data_blocks: u64 = 0;
        // The largest run one group can hold: `alloc_extent` never
        // grants a run that spans a group boundary, so a logical run
        // past this size is split into one extent per chunk before
        // allocation instead of failing with NoSpace while the
        // filesystem holds free blocks. A run at or under the bound
        // stays one extent, so every allocation the unsplit path
        // granted is emitted unchanged; the tree builder merges what
        // lands physically adjacent.
        let max_run = max_alloc_run(&self.geometry)?;
        for (log_start, log_len) in extents_to_alloc {
            let mut chunk_start = log_start;
            let mut remaining = log_len;
            while remaining > 0 {
                let chunk = remaining.min(max_run);
                if chunk == 0 {
                    return Err(Ext4Error::NoSpace);
                }
                // On NoSpace, retry with progressively smaller chunks halved
                // down to 1. This only triggers for inputs that error today;
                // benign inputs that fit as one extent allocate identically,
                // so the golden digest is unchanged.
                let mut try_size = chunk;
                let (phys_start, _phys_len) = loop {
                    match self.alloc.alloc_extent(u64::from(try_size)) {
                        Ok(v) => break v,
                        Err(Ext4Error::NoSpace) if try_size > 1 => {
                            try_size /= 2;
                            if try_size == 0 {
                                try_size = 1;
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                };
                let chunk = try_size;
                undo.track_extent(phys_start, chunk);
                allocated_extents.push((chunk_start, chunk, phys_start, true));
                total_data_blocks = total_data_blocks
                    .checked_add(u64::from(chunk))
                    .ok_or(Ext4Error::BadGeometry)?;
                for offset in 0..chunk {
                    let logical = chunk_start
                        .checked_add(offset)
                        .ok_or(Ext4Error::BadGeometry)?;
                    let block_start = u64::from(logical)
                        .checked_mul(block_size)
                        .ok_or(Ext4Error::BadGeometry)?;
                    let block_end = block_start
                        .checked_add(block_size)
                        .ok_or(Ext4Error::BadGeometry)?;
                    // Check if this block is fully covered by a single run.
                    let mut direct: Option<&[u8]> = None;
                    for (off, data) in &file.content.runs {
                        if *off >= file.content.size {
                            continue;
                        }
                        let take = core::cmp::min(data.len() as u64, file.content.size - *off);
                        let run_start = *off;
                        let run_end = run_start.checked_add(take).ok_or(Ext4Error::BadGeometry)?;
                        if block_start >= run_start && block_end <= run_end {
                            let intra = (block_start - run_start) as usize;
                            direct = Some(&data[intra..intra + block_size as usize]);
                            break;
                        }
                    }
                    let phys = phys_start
                        .0
                        .checked_add(u64::from(offset))
                        .ok_or(Ext4Error::BadGeometry)?;
                    let dev_off = phys.checked_mul(block_size).ok_or(Ext4Error::BadGeometry)?;
                    if let Some(slice) = direct {
                        self.device.write_at(dev_off, slice)?;
                    } else {
                        let mut buf = vec![0u8; block_size as usize];
                        for (off, data) in &file.content.runs {
                            if *off >= file.content.size {
                                continue;
                            }
                            let take = core::cmp::min(data.len() as u64, file.content.size - *off)
                                as usize;
                            let data = &data[..take];
                            let run_start = *off;
                            let run_end = run_start
                                .checked_add(take as u64)
                                .ok_or(Ext4Error::BadGeometry)?;
                            if run_end <= block_start || run_start >= block_end {
                                continue;
                            }
                            let overlap_start = run_start.max(block_start);
                            let overlap_end = run_end.min(block_end);
                            let src_off = (overlap_start - run_start) as usize;
                            let dst_off = (overlap_start - block_start) as usize;
                            let len = (overlap_end - overlap_start) as usize;
                            buf[dst_off..dst_off + len]
                                .copy_from_slice(&data[src_off..src_off + len]);
                        }
                        self.device.write_at(dev_off, &buf)?;
                    }
                }
                chunk_start = chunk_start
                    .checked_add(chunk)
                    .ok_or(Ext4Error::BadGeometry)?;
                remaining = remaining.checked_sub(chunk).ok_or(Ext4Error::BadGeometry)?;
            }
        }

        // The inode number comes before the extent tree: node
        // checksums fold it in.
        let ino = self.alloc.alloc_inode()?;
        undo.track_inode(ino);
        let tree = extent::build_extent_tree(
            &allocated_extents,
            self.geometry.block_size,
            node_checksum(self.checksum, ino.0),
            &mut self.alloc,
            undo,
        )?;
        write_nodes(self.device, self.geometry.block_size, &tree.nodes)?;
        // i_blocks counts the data blocks and the tree's index blocks.
        let blocks_512 = extent::blocks_512(
            total_data_blocks,
            tree.nodes.len(),
            self.geometry.block_size,
        )?;

        let spec = NewInode {
            mode: MODE_REG | ((file.mode & 0o7777) as u16),
            uid: file.uid,
            gid: file.gid,
            links: 1,
            flags: EXTENTS_FLAG,
            i_block: tree.i_block,
            size: file.content.size,
            blocks_512,
            xattrs: file.xattrs.clone(),
        };
        let (ibody, file_acl) = crate::write::xattr::prepare(
            &spec.xattrs,
            &self.geometry,
            self.checksum,
            &mut self.alloc,
            undo,
            self.device,
        )?;
        let record = InodeRecord::from_spec(&spec, ibody, file_acl);
        self.inodes.insert(ino, record);

        // Register in the parent directory.
        let parent_map = self.dirs.get_mut(&parent).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name, ino);
        self.path_to_inode.insert(path.to_string(), ino);

        Ok(ino)
    }

    /// Creates a directory at `path` with `dir` metadata.
    ///
    /// The path is validated like any entry path and the parent must
    /// be a directory. The directory starts empty with link count 2
    /// and one data block; the parent's link count grows by one for
    /// the child's `..` entry.
    pub fn mkdir(&mut self, path: &str, dir: DirSpec) -> Result<Inode, Ext4Error> {
        self.with_rollback(|writer, undo| writer.mkdir_populate(path, &dir, undo))
    }

    /// Populates the directory at `path`, tracking every allocation in
    /// `undo` for [`Writer::mkdir`] to roll back on failure.
    fn mkdir_populate(
        &mut self,
        path: &str,
        dir: &DirSpec,
        undo: &mut alloc::Allocations,
    ) -> Result<Inode, Ext4Error> {
        let (parent, name) = self.resolve_new_entry(path)?;
        crate::write::xattr::check_fits(&dir.xattrs, &self.geometry)?;

        // The inode number comes before the data block: node
        // checksums fold it in.
        let ino = self.alloc.alloc_inode()?;
        undo.track_inode(ino);
        let (i_block, blk_start) = write_one_block_extent(
            self.device,
            &self.geometry,
            self.checksum,
            ino.0,
            &mut self.alloc,
            undo,
        )?;

        let spec = NewInode {
            mode: MODE_DIR | ((dir.mode & 0o7777) as u16),
            uid: dir.uid,
            gid: dir.gid,
            links: 2,
            flags: EXTENTS_FLAG,
            i_block,
            size: u64::from(self.geometry.block_size),
            blocks_512: u64::from(self.geometry.block_size) / 512,
            xattrs: dir.xattrs.clone(),
        };
        let (ibody, file_acl) = crate::write::xattr::prepare(
            &spec.xattrs,
            &self.geometry,
            self.checksum,
            &mut self.alloc,
            undo,
            self.device,
        )?;
        let record = InodeRecord::from_spec(&spec, ibody, file_acl);
        self.inodes.insert(ino, record);

        // Register in the directory structures.
        let parent_map = self.dirs.get_mut(&parent).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name, ino);
        self.dirs.insert(ino, BTreeMap::new());
        self.parent_of.insert(ino, parent);
        self.dir_blocks.insert(ino, vec![blk_start]);
        self.path_to_inode.insert(path.to_string(), ino);

        // The parent's link count grows by one for the child's `..`.
        self.increment_links(parent)?;

        Ok(ino)
    }

    /// Creates a symlink at `path` with `spec` target.
    ///
    /// The path is validated like any entry path and the parent must
    /// be a directory. A target of less than 60 bytes
    /// ([`crate::FAST_SYMLINK_LIMIT`]) sits raw in `i_block` with no
    /// extents and no data blocks; a longer target is file content
    /// through the extent path, one extent, `i_size` equal to the
    /// target length. The parent dirent's file type is 7.
    pub fn symlink(&mut self, path: &str, spec: SymlinkSpec) -> Result<Inode, Ext4Error> {
        self.with_rollback(|writer, undo| writer.symlink_populate(path, &spec, undo))
    }

    /// Populates the symlink at `path`, tracking every allocation in
    /// `undo` for [`Writer::symlink`] to roll back on failure.
    fn symlink_populate(
        &mut self,
        path: &str,
        spec: &SymlinkSpec,
        undo: &mut alloc::Allocations,
    ) -> Result<Inode, Ext4Error> {
        let (parent, name) = self.resolve_new_entry(path)?;
        let target_bytes = spec.target.as_bytes();
        if target_bytes.is_empty() {
            return Err(Ext4Error::BadPath);
        }
        if target_bytes.contains(&0) {
            return Err(Ext4Error::BadPath);
        }
        crate::write::xattr::check_fits(&spec.xattrs, &self.geometry)?;

        let ino = if target_bytes.len() < crate::FAST_SYMLINK_LIMIT as usize {
            // A fast symlink: the target sits in i_block, no extents.
            let mut i_block = [0u8; 60];
            i_block[..target_bytes.len()].copy_from_slice(target_bytes);
            let ino = self.alloc.alloc_inode()?;
            undo.track_inode(ino);
            let rec = NewInode {
                mode: MODE_SYMLINK | ((spec.mode & 0o7777) as u16),
                uid: spec.uid,
                gid: spec.gid,
                links: 1,
                flags: 0,
                i_block,
                size: target_bytes.len() as u64,
                blocks_512: 0,
                xattrs: spec.xattrs.clone(),
            };
            let (ibody, file_acl) = crate::write::xattr::prepare(
                &rec.xattrs,
                &self.geometry,
                self.checksum,
                &mut self.alloc,
                undo,
                self.device,
            )?;
            let record = InodeRecord::from_spec(&rec, ibody, file_acl);
            self.inodes.insert(ino, record);
            ino
        } else {
            // A slow symlink: the target is file content through the
            // extent path.
            let block_size = u64::from(self.geometry.block_size);
            let target_len = target_bytes.len() as u64;
            let blocks_needed = target_len
                .checked_add(block_size.checked_sub(1).ok_or(Ext4Error::BadGeometry)?)
                .ok_or(Ext4Error::BadGeometry)?
                / block_size;
            if blocks_needed == 0 {
                return Err(Ext4Error::BadGeometry);
            }
            // Validate before allocating so no blocks are stranded on
            // later failure.
            if self.alloc.free_inodes()? == 0 {
                return Err(Ext4Error::NoSpace);
            }
            if blocks_needed > self.alloc.free_blocks()? {
                return Err(Ext4Error::NoSpace);
            }
            let (phys_start, phys_len) = self.alloc.alloc_extent(blocks_needed)?;
            if u64::from(phys_len) != blocks_needed {
                return Err(Ext4Error::BadGeometry);
            }
            undo.track_extent(phys_start, phys_len);
            // Write the target blocks, zero-padded.
            for idx in 0..blocks_needed {
                let start = idx.checked_mul(block_size).ok_or(Ext4Error::BadGeometry)? as usize;
                let end = core::cmp::min(start + block_size as usize, target_bytes.len());
                let mut buf = vec![0u8; block_size as usize];
                if start < target_bytes.len() {
                    buf[..end - start].copy_from_slice(&target_bytes[start..end]);
                }
                let phys = phys_start
                    .0
                    .checked_add(idx)
                    .ok_or(Ext4Error::BadGeometry)?;
                let off = phys.checked_mul(block_size).ok_or(Ext4Error::BadGeometry)?;
                self.device.write_at(off, &buf)?;
            }
            let ino = self.alloc.alloc_inode()?;
            undo.track_inode(ino);
            let tree = extent::build_extent_tree(
                &[(0, phys_len, phys_start, true)],
                self.geometry.block_size,
                node_checksum(self.checksum, ino.0),
                &mut self.alloc,
                undo,
            )?;
            write_nodes(self.device, self.geometry.block_size, &tree.nodes)?;
            let blocks_512 =
                extent::blocks_512(blocks_needed, tree.nodes.len(), self.geometry.block_size)?;
            let rec = NewInode {
                mode: MODE_SYMLINK | ((spec.mode & 0o7777) as u16),
                uid: spec.uid,
                gid: spec.gid,
                links: 1,
                flags: EXTENTS_FLAG,
                i_block: tree.i_block,
                size: target_len,
                blocks_512,
                xattrs: spec.xattrs.clone(),
            };
            let (ibody, file_acl) = crate::write::xattr::prepare(
                &rec.xattrs,
                &self.geometry,
                self.checksum,
                &mut self.alloc,
                undo,
                self.device,
            )?;
            let record = InodeRecord::from_spec(&rec, ibody, file_acl);
            self.inodes.insert(ino, record);
            ino
        };
        let parent_map = self.dirs.get_mut(&parent).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name, ino);
        self.path_to_inode.insert(path.to_string(), ino);
        Ok(ino)
    }

    /// Creates a hard link at `path` that names `existing`.
    ///
    /// The path is validated like any entry path and the parent must
    /// be a directory. The inode must be one the writer issued and
    /// must not be a directory, otherwise it fails with
    /// [`Ext4Error::IsADirectory`]. A path that already exists fails
    /// with [`Ext4Error::BadPath`], as does an unknown inode. The
    /// inode's `i_links_count` grows by one and its checksum is
    /// recomputed; a count above 65535 fails with
    /// [`Ext4Error::TooManyLinks`].
    pub fn link(&mut self, existing: Inode, path: &str) -> Result<Inode, Ext4Error> {
        let (parent, name) = self.resolve_new_entry(path)?;
        if self.inodes.get(existing).is_none() {
            return Err(Ext4Error::BadPath);
        }
        if self.dirs.contains_key(&existing) {
            return Err(Ext4Error::IsADirectory);
        }
        self.increment_links(existing)?;
        let parent_map = self.dirs.get_mut(&parent).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name, existing);
        self.path_to_inode.insert(path.to_string(), existing);
        Ok(existing)
    }

    /// Grows the link count of `ino` in the buffered inode table.
    ///
    /// The record's checksum is computed at `finish`, from the final
    /// field values.
    fn increment_links(&mut self, ino: Inode) -> Result<(), Ext4Error> {
        self.inodes
            .get_mut(ino)
            .ok_or(Ext4Error::BadGeometry)?
            .add_link()
    }

    /// Finishes the filesystem, flushing the buffered structures.
    pub fn finish(self) -> Result<(), Ext4Error> {
        let Self {
            device,
            geometry,
            mut alloc,
            params,
            checksum,
            mut inodes,
            dirs,
            parent_of,
            mut dir_blocks,
            path_to_inode: _,
        } = self;

        // Materialize every buffered directory: lay out its blocks,
        // allocate any extra blocks, build its extent tree and patch
        // its inode record. The `dirs` map iterates in inode order,
        // which is deterministic. A directory that fails part-way
        // frees what its own materialization allocated, so the free
        // counts the later steps serialize hold no orphans.
        let seed = hash_seed(&params.uuid);
        let mut ctx = FinishCtx {
            device,
            geometry: &geometry,
            checksum,
            seed,
            alloc: &mut alloc,
        };
        for (dir_ino, children) in &dirs {
            let parent_ino = parent_of.get(dir_ino).copied().unwrap_or(*dir_ino);
            let mut blocks = dir_blocks.remove(dir_ino).unwrap_or_default();
            let mut undo = alloc::Allocations::default();
            if let Err(e) = materialize_directory(
                &mut ctx,
                &mut inodes,
                *dir_ino,
                parent_ino,
                children,
                &mut blocks,
                &mut undo,
            ) {
                undo.rollback(&mut *ctx.alloc);
                return Err(e);
            }
        }
        // The ctx's borrows end here: the device moves back out for
        // the tables, bitmaps and superblocks the rest of finish
        // writes.
        let FinishCtx { device, .. } = ctx;

        // Write the inode tables from the buffered records.
        Self::flush_inode_tables(device, &geometry, &params, checksum, &inodes)?;

        // Write the block and inode bitmaps.
        for g in 0..geometry.groups {
            let positions = layout::group_layout(&geometry, g)?;
            let bm_off = positions
                .block_bitmap
                .0
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            device.write_at(bm_off, &alloc.block_bitmaps()[g as usize])?;
            let ibm_off = positions
                .inode_bitmap
                .0
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            device.write_at(ibm_off, &alloc.inode_bitmaps()[g as usize])?;
        }

        // The GDT with the final free counts, then every superblock:
        // the primary first, then each backup.
        let counts = group_counts(&geometry, &alloc, &dirs, checksum)?;
        let gdt_bytes = build_gdt(&geometry, checksum, Some(counts))?;
        device.write_at(gdt_offset(&geometry)?, &gdt_bytes)?;
        for g in 0..geometry.groups {
            if !layout::is_backup_group(u64::from(g)) {
                continue;
            }
            let (_, gdt_off, _) = backup_offsets(&geometry, g)?;
            device.write_at(gdt_off, &gdt_bytes)?;
        }

        let free_blocks = alloc.free_blocks()?;
        let free_inodes =
            u32::try_from(alloc.free_inodes()?).map_err(|_| Ext4Error::BadGeometry)?;
        let primary_sb =
            build_superblock(&params, &geometry, 0, free_blocks, free_inodes, checksum)?;
        device.write_at(1024, primary_sb.as_bytes())?;
        for g in 0..geometry.groups {
            if !layout::is_backup_group(u64::from(g)) {
                continue;
            }
            let (sb_offset, _, _) = backup_offsets(&geometry, g)?;
            let sb = build_superblock(&params, &geometry, g, free_blocks, free_inodes, checksum)?;
            device.write_at(sb_offset, sb.as_bytes())?;
        }

        Ok(())
    }

    /// Writes the buffered inode records into the per-group inode
    /// tables, serializing each record with its checksum.
    fn flush_inode_tables(
        device: &mut dyn naedoko_block::BlockDevice,
        geometry: &layout::Geometry,
        params: &FormatParams,
        checksum: Option<u32>,
        inodes: &inode::InodeTable,
    ) -> Result<(), Ext4Error> {
        let inode_size = usize::from(geometry.inode_size);
        let table_blocks = layout::inode_table_blocks(geometry)?;
        let table_bytes = table_blocks
            .checked_mul(u64::from(geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)? as usize;

        for g in 0..geometry.groups {
            let positions = layout::group_layout(geometry, g)?;
            let table_off = positions
                .inode_table
                .0
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;

            // The group's table buffer: zero, then every buffered
            // record that belongs to this group, serialized in place.
            let mut buf = vec![0u8; table_bytes];
            for (ino_num, record) in inodes.records() {
                let idx = ino_num.checked_sub(1).ok_or(Ext4Error::BadGeometry)?;
                let grp = idx / geometry.inodes_per_group;
                if grp != g {
                    continue;
                }
                let within = idx % geometry.inodes_per_group;
                let byte_off = (within as usize)
                    .checked_mul(inode_size)
                    .ok_or(Ext4Error::BadGeometry)?;
                let end = byte_off
                    .checked_add(inode_size)
                    .ok_or(Ext4Error::BadGeometry)?;
                let slot = buf.get_mut(byte_off..end).ok_or(Ext4Error::BadGeometry)?;
                record.serialize(Inode(*ino_num), geometry, params, checksum, slot)?;
            }
            device.write_at(table_off, &buf)?;
        }
        Ok(())
    }
}

/// Validates an entry path: absolute, no empty component, no `.` or
/// `..`, no NUL, and every name at most 255 bytes.
fn validate_path(path: &str) -> Result<(), Ext4Error> {
    if !path.starts_with('/') {
        return Err(Ext4Error::BadPath);
    }
    if path.contains('\0') {
        return Err(Ext4Error::BadPath);
    }
    // The split's first word is the empty one before the leading
    // slash; the root itself names no entry and fails below.
    for component in path.split('/').skip(1) {
        if component.is_empty() {
            return Err(Ext4Error::BadPath);
        }
        if component == "." || component == ".." {
            return Err(Ext4Error::BadPath);
        }
        if component.len() > 255 {
            return Err(Ext4Error::BadPath);
        }
    }
    Ok(())
}

/// Returns the parent's path of an already validated entry path.
fn parent_path(path: &str) -> Result<String, Ext4Error> {
    let last_slash = path.rfind('/').ok_or(Ext4Error::BadPath)?;
    if last_slash == 0 {
        return Ok("/".to_string());
    }
    Ok(path[..last_slash].to_string())
}

/// Returns the entry name of an already validated path.
fn file_name(path: &str) -> Result<Vec<u8>, Ext4Error> {
    let at = path.rfind('/').ok_or(Ext4Error::BadPath)? + 1;
    Ok(path.as_bytes()[at..].to_vec())
}

/// Returns the byte offset of the primary GDT: the block after the
/// one that holds the superblock's first byte.
fn gdt_offset(geometry: &layout::Geometry) -> Result<u64, Ext4Error> {
    (1024 / u64::from(geometry.block_size) + 1)
        .checked_mul(u64::from(geometry.block_size))
        .ok_or(Ext4Error::BadGeometry)
}

/// Returns the byte offsets of group `g`'s backup superblock and
/// backup GDT, and the group's first block.
///
/// The backup superblock sits at the group's first data block with
/// 1024-byte blocks, and at byte 1024 of that block with larger
/// blocks; the backup GDT follows the superblock's block.
fn backup_offsets(geometry: &layout::Geometry, g: u32) -> Result<(u64, u64, u64), Ext4Error> {
    let first = layout::group_first_block(geometry, g)?;
    let base = first
        .checked_mul(u64::from(geometry.block_size))
        .ok_or(Ext4Error::BadGeometry)?;
    let sb_offset = if geometry.block_size == 1024 {
        base
    } else {
        base.checked_add(1024).ok_or(Ext4Error::BadGeometry)?
    };
    let gdt_off = first
        .checked_add(1)
        .and_then(|v| v.checked_mul(u64::from(geometry.block_size)))
        .ok_or(Ext4Error::BadGeometry)?;
    Ok((sb_offset, gdt_off, first))
}

/// The shared state of `finish`'s directory materialization.
///
/// The device reference outlives the step: `finish` keeps writing to
/// it after the directories are laid out, so its lifetime is its own
/// and the geometry and allocator borrows end when the context drops.
struct FinishCtx<'dev, 'a> {
    /// The device the finished image is written to.
    device: &'dev mut dyn naedoko_block::BlockDevice,
    /// The format geometry.
    geometry: &'a layout::Geometry,
    /// The metadata checksum seed, none without `metadata_csum`.
    checksum: Option<u32>,
    /// The HTREE hash seed.
    seed: [u32; 4],
    /// The allocation bitmaps.
    alloc: &'a mut alloc::Alloc,
}

/// Materializes one buffered directory: lays out its blocks, allocates
/// any extra blocks, builds its extent tree, finalizes its inode
/// record and writes the data blocks.
///
/// Every allocation this step makes is tracked in `undo`, so a failure
/// frees it before `finish` gives up.
fn materialize_directory(
    ctx: &mut FinishCtx<'_, '_>,
    inodes: &mut inode::InodeTable,
    dir_ino: Inode,
    parent_ino: Inode,
    children: &BTreeMap<Vec<u8>, Inode>,
    blocks: &mut Vec<Block>,
    undo: &mut alloc::Allocations,
) -> Result<(), Ext4Error> {
    let dir_ctx = dir::DirCtx {
        inodes,
        block_size: ctx.geometry.block_size,
        checksum: ctx.checksum,
        hash_seed: ctx.seed,
    };
    let blocks_data = dir::build_blocks(dir_ino, parent_ino, children, &dir_ctx)?;
    let needed = blocks_data.len() as u64;
    while blocks.len() < needed as usize {
        let (blk, len) = ctx.alloc.alloc_extent(1)?;
        if len != 1 {
            return Err(Ext4Error::BadGeometry);
        }
        undo.track_extent(blk, len);
        blocks.push(blk);
    }
    // One extent per block: the tree builder merges the run.
    let mut extents: Vec<(u32, u32, Block, bool)> = Vec::with_capacity(blocks_data.len());
    for (idx, phys) in blocks.iter().enumerate() {
        let logical = u32::try_from(idx).map_err(|_| Ext4Error::BadGeometry)?;
        extents.push((logical, 1, *phys, true));
    }
    let tree = extent::build_extent_tree(
        &extents,
        ctx.geometry.block_size,
        node_checksum(ctx.checksum, dir_ino.0),
        ctx.alloc,
        undo,
    )?;
    write_nodes(ctx.device, ctx.geometry.block_size, &tree.nodes)?;
    let size = needed
        .checked_mul(u64::from(ctx.geometry.block_size))
        .ok_or(Ext4Error::BadGeometry)?;
    // i_blocks counts the data blocks and the tree's index blocks.
    let blocks_512 = extent::blocks_512(needed, tree.nodes.len(), ctx.geometry.block_size)?;

    // Update the record with the final size, blocks and i_block; the
    // checksum is computed at flush.
    inodes
        .get_mut(dir_ino)
        .ok_or(Ext4Error::BadGeometry)?
        .finalize_directory(tree.i_block, size, blocks_512, blocks_data.len() > 1);

    // Write the directory data blocks.
    for (idx, block_data) in blocks_data.iter().enumerate() {
        let phys = blocks.get(idx).copied().ok_or(Ext4Error::BadGeometry)?;
        let off = phys
            .0
            .checked_mul(u64::from(ctx.geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)?;
        ctx.device.write_at(off, block_data)?;
    }
    Ok(())
}

/// The per-group free counts and bitmap checksums the final GDT
/// records.
struct GroupCounts {
    free_blocks: Vec<u32>,
    free_inodes: Vec<u32>,
    used_dirs: Vec<u32>,
    block_csums: Vec<u32>,
    inode_csums: Vec<u32>,
}

/// Computes the per-group counts from the allocator's bitmaps and the
/// directory registry.
fn group_counts(
    geometry: &layout::Geometry,
    alloc: &alloc::Alloc,
    dirs: &Dirs,
    checksum: Option<u32>,
) -> Result<GroupCounts, Ext4Error> {
    let groups = geometry.groups as usize;
    let mut free_blocks = Vec::with_capacity(groups);
    let mut free_inodes = Vec::with_capacity(groups);
    let mut used_dirs = vec![0u32; groups];
    let mut block_csums = Vec::with_capacity(groups);
    let mut inode_csums = Vec::with_capacity(groups);

    for g in 0..geometry.groups {
        let capacity = u32::try_from(layout::blocks_in_group(geometry, g)?)
            .map_err(|_| Ext4Error::BadGeometry)?;
        let block_bitmap = &alloc.block_bitmaps()[g as usize];
        let inode_bitmap = &alloc.inode_bitmaps()[g as usize];

        let used_blocks = alloc::popcount_bits(block_bitmap, capacity);
        free_blocks.push(
            capacity
                .checked_sub(used_blocks)
                .ok_or(Ext4Error::BadGeometry)?,
        );
        let used_inodes = alloc::popcount_bits(inode_bitmap, geometry.inodes_per_group);
        free_inodes.push(
            geometry
                .inodes_per_group
                .checked_sub(used_inodes)
                .ok_or(Ext4Error::BadGeometry)?,
        );

        // The bitmap checksums cover the bytes each bitmap uses: the
        // whole block for the block bitmap, the inodes-per-group bits
        // for the inode bitmap (kernel fs/ext4/bitmap.c).
        let (block_csum, inode_csum) = match checksum {
            Some(seed) => {
                let len = (geometry.inodes_per_group as usize).div_ceil(8);
                (
                    csum::crc32c(seed, block_bitmap),
                    csum::crc32c(seed, &inode_bitmap[..len]),
                )
            }
            None => (0, 0),
        };
        block_csums.push(block_csum);
        inode_csums.push(inode_csum);
    }
    // The directories each group's inode table holds.
    for dir_ino in dirs.keys() {
        let idx = dir_ino.0.checked_sub(1).ok_or(Ext4Error::BadGeometry)?;
        let slot =
            usize::try_from(idx / geometry.inodes_per_group).map_err(|_| Ext4Error::BadGeometry)?;
        used_dirs[slot] = used_dirs[slot]
            .checked_add(1)
            .ok_or(Ext4Error::BadGeometry)?;
    }
    Ok(GroupCounts {
        free_blocks,
        free_inodes,
        used_dirs,
        block_csums,
        inode_csums,
    })
}

/// Builds the group descriptor table.
///
/// With `counts`, each descriptor records its group's free counts and
/// bitmap checksums; without them the counts stay zero, the state
/// `format` writes before the allocation is known. The 64bit feature
/// widens every count with its high half.
fn build_gdt(
    geometry: &layout::Geometry,
    checksum: Option<u32>,
    counts: Option<GroupCounts>,
) -> Result<Vec<u8>, Ext4Error> {
    let desc_size = usize::from(geometry.desc_size);
    let wide = desc_size == usize::from(MIN_DESC_SIZE_64BIT);
    let mut out = vec![0u8; geometry.groups as usize * desc_size];
    let counts = counts.as_ref();

    for g in 0..geometry.groups {
        let offset = g as usize * desc_size;
        let desc = out
            .get_mut(
                offset
                    ..offset
                        .checked_add(desc_size)
                        .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let positions = layout::group_layout(geometry, g)?;
        put_desc32(desc, 0x0, 0x20, positions.block_bitmap.0, wide)?;
        put_desc32(desc, 0x4, 0x24, positions.inode_bitmap.0, wide)?;
        put_desc32(desc, 0x8, 0x28, positions.inode_table.0, wide)?;
        let free_blocks = counts.map_or(0, |c| c.free_blocks[g as usize]);
        let free_inodes = counts.map_or(0, |c| c.free_inodes[g as usize]);
        let used_dirs = counts.map_or(0, |c| c.used_dirs[g as usize]);
        let block_csum = counts.map_or(0, |c| c.block_csums[g as usize]);
        let inode_csum = counts.map_or(0, |c| c.inode_csums[g as usize]);
        put_desc16(desc, 0xc, 0x2c, free_blocks, wide)?;
        put_desc16(desc, 0xe, 0x2e, free_inodes, wide)?;
        put_desc16(desc, 0x10, 0x30, used_dirs, wide)?;
        put_desc16(desc, 0x18, 0x38, block_csum, wide)?;
        put_desc16(desc, 0x1a, 0x3a, inode_csum, wide)?;
        if let Some(seed) = checksum {
            let csum = crate::group::descriptor_checksum(seed, g, desc);
            desc[0x1e..0x20].copy_from_slice(&(csum as u16).to_le_bytes());
        }
    }
    Ok(out)
}

/// Writes a descriptor field split into 32-bit halves: the low word
/// at `lo_off`, the high word at `hi_off` under the 64bit feature.
fn put_desc32(
    desc: &mut [u8],
    lo_off: usize,
    hi_off: usize,
    value: u64,
    wide: bool,
) -> Result<(), Ext4Error> {
    let lo = (value & 0xFFFF_FFFF) as u32;
    desc.get_mut(lo_off..lo_off + 4)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&lo.to_le_bytes());
    if wide {
        let hi = ((value >> 32) & 0xFFFF_FFFF) as u32;
        desc.get_mut(hi_off..hi_off + 4)
            .ok_or(Ext4Error::BadGeometry)?
            .copy_from_slice(&hi.to_le_bytes());
    }
    Ok(())
}

/// Writes a descriptor field split into 16-bit halves.
fn put_desc16(
    desc: &mut [u8],
    lo_off: usize,
    hi_off: usize,
    value: u32,
    wide: bool,
) -> Result<(), Ext4Error> {
    let lo = (value & 0xFFFF) as u16;
    desc.get_mut(lo_off..lo_off + 2)
        .ok_or(Ext4Error::BadGeometry)?
        .copy_from_slice(&lo.to_le_bytes());
    if wide {
        let hi = ((value >> 16) & 0xFFFF) as u16;
        desc.get_mut(hi_off..hi_off + 2)
            .ok_or(Ext4Error::BadGeometry)?
            .copy_from_slice(&hi.to_le_bytes());
    }
    Ok(())
}

/// Builds a superblock for `params` and `geometry`.
///
/// `group_nr` names the group the copy belongs to, `free_blocks` and
/// `free_inodes` its free counts. Every time field is the epoch, the
/// determinism rule. Under `metadata_csum` the checksum covers the
/// 1024 bytes before `s_checksum` (kernel fs/ext4/super.c,
/// `ext4_superblock_csum`).
fn build_superblock(
    params: &FormatParams,
    geometry: &layout::Geometry,
    group_nr: u32,
    free_blocks: u64,
    free_inodes: u32,
    checksum: Option<u32>,
) -> Result<RawSuperblock, Ext4Error> {
    use zerocopy::byteorder::little_endian::{U16, U32, U64};

    // The feature policy, from the same bitflags the reader parses.
    let mut compat = FeaturesCompat::EXT_ATTR | FeaturesCompat::DIR_INDEX;
    if params.has_journal {
        compat |= FeaturesCompat::HAS_JOURNAL;
    }
    let mut incompat =
        FeaturesIncompat::FILETYPE | FeaturesIncompat::EXTENTS | FeaturesIncompat::FLEX_BG;
    if params.ext64bit {
        incompat |= FeaturesIncompat::_64BIT;
    }
    if params.metadata_csum {
        incompat |= FeaturesIncompat::CSUM_SEED;
    }
    let mut ro_compat = FeaturesRoCompat::SPARSE_SUPER
        | FeaturesRoCompat::LARGE_FILE
        | FeaturesRoCompat::HUGE_FILE
        | FeaturesRoCompat::DIR_NLINK
        | FeaturesRoCompat::EXTRA_ISIZE
        | FeaturesRoCompat::VERITY;
    if params.metadata_csum {
        ro_compat |= FeaturesRoCompat::METADATA_CSUM;
    }

    let log_block_size = match geometry.block_size {
        1024 => 0,
        2048 => 1,
        4096 => 2,
        _ => return Err(Ext4Error::BadGeometry),
    };

    let blocks = geometry.blocks;
    let blocks_lo = blocks as u32;
    let blocks_hi = (blocks >> 32) as u32;
    if !params.ext64bit && (blocks_hi != 0) {
        return Err(Ext4Error::BadGeometry);
    }

    let free_lo = free_blocks as u32;
    let free_hi = (free_blocks >> 32) as u32;
    if !params.ext64bit && (free_hi != 0) {
        return Err(Ext4Error::BadGeometry);
    }

    let hash_seed_words = hash_seed(&params.uuid);

    // Volume name: zero-padded to 16.
    let vol_bytes = params.volume_name.as_bytes();
    if vol_bytes.len() > 16 {
        return Err(Ext4Error::BadPath);
    }
    let mut volume_name = [0u8; 16];
    volume_name[..vol_bytes.len()].copy_from_slice(vol_bytes);

    let mut raw = RawSuperblock {
        s_inodes_count: U32::new(geometry.total_inodes),
        s_blocks_count_lo: U32::new(blocks_lo),
        s_r_blocks_count_lo: U32::new(0),
        s_free_blocks_count_lo: U32::new(free_lo),
        s_free_inodes_count: U32::new(free_inodes),
        s_first_data_block: U32::new(geometry.first_data_block),
        s_log_block_size: U32::new(log_block_size),
        s_log_cluster_size: U32::new(log_block_size),
        s_blocks_per_group: U32::new(geometry.blocks_per_group),
        s_clusters_per_group: U32::new(geometry.blocks_per_group),
        s_inodes_per_group: U32::new(geometry.inodes_per_group),
        s_mtime: U32::new(0),
        s_wtime: U32::new(0),
        s_mnt_count: U16::new(0),
        s_max_mnt_count: U16::new(0),
        s_magic: U16::new(0xEF53),
        s_state: U16::new(1),
        s_errors: U16::new(1),
        s_minor_rev_level: U16::new(0),
        s_lastcheck: U32::new(0),
        s_checkinterval: U32::new(0),
        s_creator_os: U32::new(0),
        s_rev_level: U32::new(1),
        s_def_resuid: U16::new(0),
        s_def_resgid: U16::new(0),
        s_first_ino: U32::new(11),
        s_inode_size: U16::new(geometry.inode_size),
        s_block_group_nr: U16::new(u16::try_from(group_nr).map_err(|_| Ext4Error::BadGeometry)?),
        s_feature_compat: U32::new(compat.bits()),
        s_feature_incompat: U32::new(incompat.bits()),
        s_feature_ro_compat: U32::new(ro_compat.bits()),
        s_uuid: params.uuid,
        s_volume_name: volume_name,
        s_last_mounted: [0u8; 64],
        s_algorithm_usage_bitmap: U32::new(0),
        s_prealloc_blocks: 0,
        s_prealloc_dir_blocks: 0,
        s_reserved_gdt_blocks: U16::new(0),
        s_journal_uuid: [0u8; 16],
        s_journal_inum: U32::new(if params.has_journal { 8 } else { 0 }),
        s_journal_dev: U32::new(0),
        s_last_orphan: U32::new(0),
        s_hash_seed: [
            U32::new(hash_seed_words[0]),
            U32::new(hash_seed_words[1]),
            U32::new(hash_seed_words[2]),
            U32::new(hash_seed_words[3]),
        ],
        s_def_hash_version: 1,
        s_jnl_backup_type: 0,
        s_desc_size: U16::new(geometry.desc_size),
        s_default_mount_opts: U32::new(0),
        s_first_meta_bg: U32::new(0),
        s_mkfs_time: U32::new(0),
        s_jnl_blocks: [U32::new(0); 17],
        s_blocks_count_hi: U32::new(if params.ext64bit { blocks_hi } else { 0 }),
        s_r_blocks_count_hi: U32::new(0),
        s_free_blocks_count_hi: U32::new(if params.ext64bit { free_hi } else { 0 }),
        s_min_extra_isize: U16::new(32),
        s_want_extra_isize: U16::new(32),
        s_flags: U32::new(0),
        s_raid_stride: U16::new(0),
        s_mmp_interval: U16::new(0),
        s_mmp_block: U64::new(0),
        s_raid_stripe_width: U32::new(0),
        s_log_groups_per_flex: 4,
        s_checksum_type: if params.metadata_csum { 1 } else { 0 },
        s_encryption_level: 0,
        s_reserved_pad: 0,
        s_kbytes_written: U64::new(0),
        s_snapshot_inum: U32::new(0),
        s_snapshot_id: U32::new(0),
        s_snapshot_r_blocks_count: U64::new(0),
        s_snapshot_list: U32::new(0),
        s_error_count: U32::new(0),
        s_first_error_time: U32::new(0),
        s_first_error_ino: U32::new(0),
        s_first_error_block: U64::new(0),
        s_first_error_func: [0u8; 32],
        s_first_error_line: U32::new(0),
        s_last_error_time: U32::new(0),
        s_last_error_ino: U32::new(0),
        s_last_error_line: U32::new(0),
        s_last_error_block: U64::new(0),
        s_last_error_func: [0u8; 32],
        s_mount_opts: [0u8; 64],
        s_usr_quota_inum: U32::new(0),
        s_grp_quota_inum: U32::new(0),
        s_overhead_blocks: U32::new(0),
        s_backup_bgs: [U32::new(0), U32::new(0)],
        s_encrypt_algos: [0u8; 4],
        s_encrypt_pw_salt: [0u8; 16],
        s_lpf_ino: U32::new(0),
        s_prj_quota_inum: U32::new(0),
        s_checksum_seed: U32::new(checksum.unwrap_or(0)),
        s_wtime_hi: 0,
        s_mtime_hi: 0,
        s_mkfs_time_hi: 0,
        s_lastcheck_hi: 0,
        s_first_error_time_hi: 0,
        s_last_error_time_hi: 0,
        s_first_error_errcode: 0,
        s_last_error_errcode: 0,
        s_encoding: U16::new(0),
        s_encoding_flags: U16::new(0),
        s_orphan_file_inum: U32::new(0),
        s_reserved: [0u8; 376],
        s_checksum: U32::new(0),
    };

    if checksum.is_some() {
        let mut bytes = [0u8; 1024];
        bytes.copy_from_slice(raw.as_bytes());
        let csum = csum::crc32c(u32::MAX, &bytes[..0x3FC]);
        raw.s_checksum = U32::new(csum);
    }

    Ok(raw)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn minimal_params() -> FormatParams {
        FormatParams {
            uuid: [0u8; 16],
            blocks: 1 << 31,
            block_size: 4096,
            inode_size: 512,
            inodes: None,
            volume_name: String::new(),
            ext64bit: true,
            metadata_csum: true,
            has_journal: false,
        }
    }

    /// A geometry with more groups than `s_block_group_nr` holds,
    /// built by hand: `Geometry::compute` cannot produce it inside a
    /// test device.
    fn wide_geometry() -> layout::Geometry {
        layout::Geometry {
            groups: 65536,
            blocks_per_group: 32768,
            inodes_per_group: 8192,
            block_size: 4096,
            inode_size: 512,
            blocks: 1 << 31,
            total_inodes: 65536 * 8192,
            first_data_block: 0,
            desc_size: 64,
            gdt_blocks: 1024,
        }
    }

    #[test]
    fn superblock_group_number_must_fit_the_field() {
        let params = minimal_params();
        let geometry = wide_geometry();
        // The field is 16-bit: a group number past 65535 fails instead
        // of wrapping into another group's backup.
        let err = build_superblock(&params, &geometry, 65536, 0, 0, None).unwrap_err();
        assert!(matches!(err, Ext4Error::BadGeometry));
        let sb = build_superblock(&params, &geometry, 65535, 0, 0, None).unwrap();
        assert_eq!(sb.s_block_group_nr.get(), 65535);
    }
}

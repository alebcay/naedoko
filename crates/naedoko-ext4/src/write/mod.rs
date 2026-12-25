//! The ext4 writer: format parameters, entry specs and the hash seed.
//!
//! The writer is a typestate builder over a [`BlockDevice`](naedoko_block::BlockDevice):
//! `format` writes the static metadata, the populate methods buffer entries,
//! and `finish` materializes directories, flushes bitmaps and free counts,
//! then consumes the builder. This scaffold exposes the parameters that
//! `format` takes and the seed that the htree hashes with.

use crate::Ext4Error;
use crate::XattrList;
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
    pub runs: Vec<(u64, Vec<u8>)>,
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
    inodes: inode::InodeTable,
    dirs:
        std::collections::BTreeMap<crate::Inode, std::collections::BTreeMap<Vec<u8>, crate::Inode>>,
    parent_of: std::collections::BTreeMap<crate::Inode, crate::Inode>,
    dir_blocks: std::collections::BTreeMap<crate::Inode, Vec<crate::Block>>,
    paths: std::collections::BTreeSet<String>,
    path_to_inode: std::collections::BTreeMap<String, crate::Inode>,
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

impl<'a> Writer<'a> {
    /// Formats the filesystem on `device` with the parameters and the
    /// root directory spec.
    ///
    /// The geometry is derived from the parameters and the device must
    /// hold it, otherwise the format fails with [`Ext4Error::BadGeometry`].
    /// A volume name longer than 16 bytes fails with [`Ext4Error::BadPath`].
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
        let mut alloc = alloc::Alloc::new(&geometry)?;

        // Build primary superblock with zero free counts; finish will patch.
        let primary_sb = build_superblock(params, &geometry, 0, 0, 0)?;
        let primary_bytes = primary_sb.as_bytes();
        // Primary superblock at byte 1024.
        device.write_at(1024, primary_bytes)?;

        // Build descriptor table (locations only, free counts zero for now).
        let gdt_bytes = build_gdt(params, &geometry)?;

        // Primary GDT: block after the one containing the superblock's first byte.
        let gdt_block = 1024u64 / u64::from(geometry.block_size) + 1;
        let gdt_offset = gdt_block
            .checked_mul(u64::from(geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)?;
        device.write_at(gdt_offset, &gdt_bytes)?;

        // Backup copies for sparse_super groups.
        for g in 0..geometry.groups {
            if g == 0 {
                continue;
            }
            if !layout::is_backup_group(u64::from(g)) {
                continue;
            }
            let first = u64::from(geometry.first_data_block)
                .checked_add(
                    u64::from(g)
                        .checked_mul(u64::from(geometry.blocks_per_group))
                        .ok_or(Ext4Error::BadGeometry)?,
                )
                .ok_or(Ext4Error::BadGeometry)?;
            // Backup superblock: with 1k blocks it starts at the group's
            // first block; with 2k/4k blocks it starts at byte 1024 of the
            // group's first block.
            let sb_offset = if geometry.block_size == 1024 {
                first
                    .checked_mul(u64::from(geometry.block_size))
                    .ok_or(Ext4Error::BadGeometry)?
            } else {
                first
                    .checked_mul(u64::from(geometry.block_size))
                    .and_then(|v| v.checked_add(1024))
                    .ok_or(Ext4Error::BadGeometry)?
            };
            let backup_sb = build_superblock(params, &geometry, g, 0, 0)?;
            device.write_at(sb_offset, backup_sb.as_bytes())?;

            // Backup GDT follows the superblock's block.
            let gdt_off = first
                .checked_add(1)
                .and_then(|v| v.checked_mul(u64::from(geometry.block_size)))
                .ok_or(Ext4Error::BadGeometry)?;
            device.write_at(gdt_off, &gdt_bytes)?;
        }

        let mut inodes = inode::InodeTable::new();
        let mut dirs = std::collections::BTreeMap::<
            crate::Inode,
            std::collections::BTreeMap<Vec<u8>, crate::Inode>,
        >::new();

        // Journal: allocate, zero, write superblock, write inode 8.
        if params.has_journal {
            let j_blocks = journal::journal_blocks(geometry.blocks, geometry.block_size)?;
            let (j_start, j_len) = alloc.alloc_extent(j_blocks)?;
            let j_bytes = j_blocks
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            let j_off = j_start
                .0
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            // Zero journal blocks.
            let chunk = vec![
                0u8;
                usize::try_from(geometry.block_size)
                    .map_err(|_| Ext4Error::BadGeometry)?
            ];
            let blocks_usize = usize::try_from(j_blocks).map_err(|_| Ext4Error::BadGeometry)?;
            for i in 0..blocks_usize {
                let off = j_off
                    .checked_add(
                        u64::try_from(i)
                            .map_err(|_| Ext4Error::BadGeometry)?
                            .checked_mul(u64::from(geometry.block_size))
                            .ok_or(Ext4Error::BadGeometry)?,
                    )
                    .ok_or(Ext4Error::BadGeometry)?;
                device.write_at(off, &chunk)?;
            }
            let jsb = journal::build_journal_superblock(params, j_blocks)?;
            device.write_at(j_off, &jsb)?;
            let checksum = if params.metadata_csum {
                Some((crate::csum::crc32c(u32::MAX, &params.uuid), 8u32, 0u32))
            } else {
                None
            };
            let tree = extent::build_extent_tree(
                &[(0, j_len, j_start, true)],
                geometry.block_size,
                checksum,
                &mut alloc,
            )?;
            for (blk, data) in &tree.nodes {
                let off = blk
                    .0
                    .checked_mul(u64::from(geometry.block_size))
                    .ok_or(Ext4Error::BadGeometry)?;
                device.write_at(off, data)?;
            }
            let i_block = tree.i_block;
            let checksum_seed = if params.metadata_csum {
                crate::csum::crc32c(u32::MAX, &params.uuid)
            } else {
                0
            };
            let spec = inode::NewInode {
                mode: 0o100600,
                uid: 0,
                gid: 0,
                links: 1,
                flags: 0x80000,
                i_block,
                size: j_bytes,
                blocks_512: j_bytes / 512,
                xattrs: Vec::new(),
            };
            let record =
                inode::build_record(&spec, crate::Inode(8), &geometry, params, checksum_seed)?;
            inodes.insert(crate::Inode(8), record);
        }

        // Root inode 2: mode 040000 | perm bits, one data block.
        let r_start: crate::Block;
        {
            let (start, len) = alloc.alloc_extent(1)?;
            r_start = start;
            let checksum = if params.metadata_csum {
                Some((crate::csum::crc32c(u32::MAX, &params.uuid), 2u32, 0u32))
            } else {
                None
            };
            let tree = extent::build_extent_tree(
                &[(0, len, start, true)],
                geometry.block_size,
                checksum,
                &mut alloc,
            )?;
            for (blk, data) in &tree.nodes {
                let off = blk
                    .0
                    .checked_mul(u64::from(geometry.block_size))
                    .ok_or(Ext4Error::BadGeometry)?;
                device.write_at(off, data)?;
            }
            let i_block = tree.i_block;
            let mode = 0x4000u16 | ((root.mode & 0o7777) as u16);
            let checksum_seed = if params.metadata_csum {
                crate::csum::crc32c(u32::MAX, &params.uuid)
            } else {
                0
            };
            let spec = inode::NewInode {
                mode,
                uid: root.uid,
                gid: root.gid,
                links: 3,
                flags: 0x80000,
                i_block,
                size: u64::from(geometry.block_size),
                blocks_512: u64::from(geometry.block_size) / 512,
                xattrs: root.xattrs.clone(),
            };
            let (ibody, file_acl) =
                crate::write::xattr::prepare(&spec.xattrs, &geometry, params, &mut alloc, device)?;
            let record = inode::build_record_with(
                &spec,
                crate::Inode(2),
                &geometry,
                params,
                checksum_seed,
                ibody.as_deref(),
                file_acl,
            )?;
            inodes.insert(crate::Inode(2), record);
        }

        // lost+found inode 11: mode 040700, root:root, one block.
        let lf_start: crate::Block;
        {
            let (start, len) = alloc.alloc_extent(1)?;
            lf_start = start;
            let checksum = if params.metadata_csum {
                Some((crate::csum::crc32c(u32::MAX, &params.uuid), 11u32, 0u32))
            } else {
                None
            };
            let tree = extent::build_extent_tree(
                &[(0, len, start, true)],
                geometry.block_size,
                checksum,
                &mut alloc,
            )?;
            for (blk, data) in &tree.nodes {
                let off = blk
                    .0
                    .checked_mul(u64::from(geometry.block_size))
                    .ok_or(Ext4Error::BadGeometry)?;
                device.write_at(off, data)?;
            }
            let i_block = tree.i_block;
            let checksum_seed = if params.metadata_csum {
                crate::csum::crc32c(u32::MAX, &params.uuid)
            } else {
                0
            };
            let spec = inode::NewInode {
                mode: 0o40700,
                uid: 0,
                gid: 0,
                links: 2,
                flags: 0x80000,
                i_block,
                size: u64::from(geometry.block_size),
                blocks_512: u64::from(geometry.block_size) / 512,
                xattrs: Vec::new(),
            };
            let record =
                inode::build_record(&spec, crate::Inode(11), &geometry, params, checksum_seed)?;
            inodes.insert(crate::Inode(11), record);
        }

        // Dirent registry stub: root contains lost+found, lost+found empty.
        {
            let mut root_entries = std::collections::BTreeMap::new();
            root_entries.insert(b"lost+found".to_vec(), crate::Inode(11));
            dirs.insert(crate::Inode(2), root_entries);
            dirs.insert(crate::Inode(11), std::collections::BTreeMap::new());
        }

        let mut parent_of = std::collections::BTreeMap::new();
        parent_of.insert(crate::Inode(2), crate::Inode(2));
        parent_of.insert(crate::Inode(11), crate::Inode(2));

        let mut dir_blocks = std::collections::BTreeMap::new();
        dir_blocks.insert(crate::Inode(2), vec![r_start]);
        dir_blocks.insert(crate::Inode(11), vec![lf_start]);

        let mut paths = std::collections::BTreeSet::new();
        let mut path_to_inode = std::collections::BTreeMap::new();
        paths.insert("/".to_string());
        paths.insert("/lost+found".to_string());
        path_to_inode.insert("/".to_string(), crate::Inode(2));
        path_to_inode.insert("/lost+found".to_string(), crate::Inode(11));

        Ok(Writer {
            device,
            geometry,
            alloc,
            params: params.clone(),
            inodes,
            dirs,
            parent_of,
            dir_blocks,
            paths,
            path_to_inode,
        })
    }

    /// Writes an inode record from `spec`, allocating an inode number.
    ///
    /// The record is a zeroed `inode_size`-byte buffer with fields at
    /// the reader's offsets; times and generation are zero,
    /// `i_extra_isize` is 32, and the checksum pair uses the reader's
    /// `inode_checksum`. The record stays buffered until `finish` writes
    /// the inode tables. Allocation uses `alloc_inode` and the free
    /// counts stay consistent.
    #[allow(dead_code)]
    pub(crate) fn write_inode(
        &mut self,
        spec: crate::write::inode::NewInode,
    ) -> Result<crate::Inode, Ext4Error> {
        crate::write::xattr::check_fits(&spec.xattrs, &self.geometry)?;
        let ino = self.alloc.alloc_inode()?;
        let checksum_seed = if self.params.metadata_csum {
            crate::csum::crc32c(u32::MAX, &self.params.uuid)
        } else {
            0
        };
        let (ibody, file_acl) = crate::write::xattr::prepare(
            &spec.xattrs,
            &self.geometry,
            &self.params,
            &mut self.alloc,
            self.device,
        )?;
        let record = crate::write::inode::build_record_with(
            &spec,
            ino,
            &self.geometry,
            &self.params,
            checksum_seed,
            ibody.as_deref(),
            file_acl,
        )?;
        self.inodes.insert(ino, record);
        Ok(ino)
    }

    fn xattr_placement(&mut self, xattrs: &XattrList) -> Result<(Option<Vec<u8>>, u64), Ext4Error> {
        crate::write::xattr::prepare(
            xattrs,
            &self.geometry,
            &self.params,
            &mut self.alloc,
            self.device,
        )
    }

    /// Writes a regular file at `path` with `file` content.
    ///
    /// The path must be absolute, with no empty components, no `.` or `..`,
    /// no NUL or `/` inside names, and names at most 255 bytes. Duplicate
    /// paths fail with `BadPath`. Runs are clipped to `FileContent.size`,
    /// must be ordered and non-overlapping else `BadPath`. Each run's
    /// blocks are allocated with `alloc_extent` and written at
    /// `write_file` time with zero-padded tail; `i_size` is `size` and
    /// `i_blocks` counts 512-byte sectors of allocated data blocks. An
    /// empty file writes the empty extent header in `i_block`.
    pub fn write_file(&mut self, path: &str, file: FileSpec) -> Result<crate::Inode, Ext4Error> {
        validate_path(path)?;
        if self.paths.contains(path) {
            return Err(Ext4Error::BadPath);
        }
        // Check parent exists.
        let parent = parent_path(path)?;
        let parent_ino = self
            .path_to_inode
            .get(&parent)
            .copied()
            .ok_or(Ext4Error::BadPath)?;
        if !self.dirs.contains_key(&parent_ino) {
            return Err(Ext4Error::BadPath);
        }
        crate::write::xattr::check_fits(&file.xattrs, &self.geometry)?;

        // Validate runs are ordered and non-overlapping (before clipping).
        let mut prev_end: Option<u64> = None;
        for (off, data) in &file.content.runs {
            let end = off
                .checked_add(data.len() as u64)
                .ok_or(Ext4Error::BadPath)?;
            if let Some(pe) = prev_end
                && *off < pe
            {
                return Err(Ext4Error::BadPath);
            }
            prev_end = Some(match prev_end {
                Some(pe) => pe.max(end),
                None => end,
            });
        }

        // Clip runs to size.
        let mut clipped: Vec<(u64, Vec<u8>)> = Vec::new();
        for (off, data) in file.content.runs {
            if off >= file.content.size {
                continue;
            }
            let avail = file
                .content
                .size
                .checked_sub(off)
                .ok_or(Ext4Error::BadGeometry)?;
            let take = core::cmp::min(data.len() as u64, avail) as usize;
            clipped.push((off, data[..take].to_vec()));
        }

        let block_size = u64::from(self.geometry.block_size);

        // Build logical block buffers for blocks that have data.
        let mut block_buffers: std::collections::BTreeMap<u32, Vec<u8>> =
            std::collections::BTreeMap::new();
        for (off, data) in &clipped {
            let mut data_offset = 0usize;
            let mut cur_off = *off;
            while data_offset < data.len() {
                let logical =
                    u32::try_from(cur_off / block_size).map_err(|_| Ext4Error::BadGeometry)?;
                let intra = (cur_off % block_size) as usize;
                let block_remaining = block_size as usize - intra;
                let to_copy = core::cmp::min(data.len() - data_offset, block_remaining);
                let buf = block_buffers
                    .entry(logical)
                    .or_insert_with(|| vec![0u8; block_size as usize]);
                buf[intra..intra + to_copy]
                    .copy_from_slice(&data[data_offset..data_offset + to_copy]);
                data_offset += to_copy;
                cur_off = cur_off
                    .checked_add(to_copy as u64)
                    .ok_or(Ext4Error::BadGeometry)?;
            }
        }

        // Group contiguous logical blocks that have data into extents to allocate.
        let mut extents_to_alloc: Vec<(u32, u32)> = Vec::new();
        let keys: Vec<u32> = block_buffers.keys().copied().collect();
        let mut i = 0;
        while i < keys.len() {
            let start = keys[i];
            let mut len: u32 = 1;
            while (i + (len as usize) < keys.len()) && keys[i + (len as usize)] == start + len {
                len = len.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
            }
            extents_to_alloc.push((start, len));
            i += len as usize;
        }

        // Allocate data blocks and build mapping.
        let mut allocated_extents: Vec<(u32, u32, crate::Block, bool)> = Vec::new();
        let mut total_data_blocks: u64 = 0;
        for (log_start, log_len) in extents_to_alloc {
            let (phys_start, phys_len) = self.alloc.alloc_extent(u64::from(log_len))?;
            if phys_len != log_len {
                return Err(Ext4Error::BadGeometry);
            }
            allocated_extents.push((log_start, log_len, phys_start, true));
            total_data_blocks = total_data_blocks
                .checked_add(u64::from(log_len))
                .ok_or(Ext4Error::BadGeometry)?;
            // Write data for each logical block in this extent.
            for offset in 0..log_len {
                let logical = log_start
                    .checked_add(offset)
                    .ok_or(Ext4Error::BadGeometry)?;
                if let Some(buf) = block_buffers.get(&logical) {
                    let phys = phys_start
                        .0
                        .checked_add(u64::from(offset))
                        .ok_or(Ext4Error::BadGeometry)?;
                    let dev_off = phys.checked_mul(block_size).ok_or(Ext4Error::BadGeometry)?;
                    self.device.write_at(dev_off, buf)?;
                }
            }
        }

        // Allocate inode early for checksum identity.
        let ino = self.alloc.alloc_inode()?;
        let checksum = if self.params.metadata_csum {
            Some((
                crate::csum::crc32c(u32::MAX, &self.params.uuid),
                ino.0,
                0u32,
            ))
        } else {
            None
        };
        let tree = extent::build_extent_tree(
            &allocated_extents,
            self.geometry.block_size,
            checksum,
            &mut self.alloc,
        )?;
        for (blk, data) in &tree.nodes {
            let off = blk
                .0
                .checked_mul(block_size)
                .ok_or(Ext4Error::BadGeometry)?;
            self.device.write_at(off, data)?;
        }
        let i_block = tree.i_block;
        // i_blocks counts the data blocks and the extent tree's index blocks.
        let nodes_512 = u64::try_from(tree.nodes.len())
            .map_err(|_| Ext4Error::BadGeometry)?
            .checked_mul(block_size / 512)
            .ok_or(Ext4Error::BadGeometry)?;
        let blocks_512 = total_data_blocks
            .checked_mul(block_size / 512)
            .and_then(|v| v.checked_add(nodes_512))
            .ok_or(Ext4Error::BadGeometry)?;

        let mode = 0o100000u16 | ((file.mode & 0o7777) as u16);
        let checksum_seed = if self.params.metadata_csum {
            crate::csum::crc32c(u32::MAX, &self.params.uuid)
        } else {
            0
        };
        let spec = inode::NewInode {
            mode,
            uid: file.uid,
            gid: file.gid,
            links: 1,
            flags: 0x80000,
            i_block,
            size: file.content.size,
            blocks_512,
            xattrs: file.xattrs,
        };
        let (ibody, file_acl) = self.xattr_placement(&spec.xattrs)?;
        let record = inode::build_record_with(
            &spec,
            ino,
            &self.geometry,
            &self.params,
            checksum_seed,
            ibody.as_deref(),
            file_acl,
        )?;
        self.inodes.insert(ino, record);

        // Register in directory structures.
        let name = file_name(path)?;
        let parent_map = self.dirs.get_mut(&parent_ino).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name.clone(), ino);
        self.paths.insert(path.to_string());
        self.path_to_inode.insert(path.to_string(), ino);

        Ok(ino)
    }

    /// Creates a directory at `path` with `dir` metadata.
    ///
    /// The path is validated like a file path and the parent must be a
    /// directory. The directory starts empty with link count 2 and one
    /// data block; the parent's link count grows by one for the child's
    /// `..` entry.
    pub fn mkdir(&mut self, path: &str, dir: DirSpec) -> Result<crate::Inode, Ext4Error> {
        validate_path(path)?;
        if self.paths.contains(path) {
            return Err(Ext4Error::BadPath);
        }
        let parent = parent_path(path)?;
        let parent_ino = self
            .path_to_inode
            .get(&parent)
            .copied()
            .ok_or(Ext4Error::BadPath)?;
        if !self.dirs.contains_key(&parent_ino) {
            return Err(Ext4Error::BadPath);
        }
        crate::write::xattr::check_fits(&dir.xattrs, &self.geometry)?;

        // Allocate inode first for deterministic checksum identity.
        let ino = self.alloc.alloc_inode()?;

        // Allocate one data block for the new directory.
        let (blk_start, blk_len) = self.alloc.alloc_extent(1)?;
        if blk_len != 1 {
            return Err(Ext4Error::BadGeometry);
        }

        let checksum = if self.params.metadata_csum {
            Some((
                crate::csum::crc32c(u32::MAX, &self.params.uuid),
                ino.0,
                0u32,
            ))
        } else {
            None
        };
        let tree = extent::build_extent_tree(
            &[(0, blk_len, blk_start, true)],
            self.geometry.block_size,
            checksum,
            &mut self.alloc,
        )?;
        for (blk, data) in &tree.nodes {
            let off = blk
                .0
                .checked_mul(u64::from(self.geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            self.device.write_at(off, data)?;
        }
        let i_block = tree.i_block;
        let checksum_seed = if self.params.metadata_csum {
            crate::csum::crc32c(u32::MAX, &self.params.uuid)
        } else {
            0
        };
        let mode = 0x4000u16 | ((dir.mode & 0o7777) as u16);
        let spec = inode::NewInode {
            mode,
            uid: dir.uid,
            gid: dir.gid,
            links: 2,
            flags: 0x80000,
            i_block,
            size: u64::from(self.geometry.block_size),
            blocks_512: u64::from(self.geometry.block_size) / 512,
            xattrs: dir.xattrs.clone(),
        };
        let (ibody, file_acl) = self.xattr_placement(&spec.xattrs)?;
        let record = inode::build_record_with(
            &spec,
            ino,
            &self.geometry,
            &self.params,
            checksum_seed,
            ibody.as_deref(),
            file_acl,
        )?;
        self.inodes.insert(ino, record);

        // Register in directory structures.
        let name = file_name(path)?;
        let parent_map = self.dirs.get_mut(&parent_ino).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name.clone(), ino);
        self.dirs.insert(ino, std::collections::BTreeMap::new());
        self.parent_of.insert(ino, parent_ino);
        self.dir_blocks.insert(ino, vec![blk_start]);
        self.paths.insert(path.to_string());
        self.path_to_inode.insert(path.to_string(), ino);

        // Increment parent link count.
        self.increment_links(parent_ino)?;

        Ok(ino)
    }

    /// Creates a symlink at `path` with `spec` target.
    ///
    /// The path is validated like a file path and the parent must be a
    /// directory. A target of less than 60 bytes (`crate::FAST_SYMLINK_LIMIT`) sits raw in `i_block`
    /// with no extents and no data blocks; a longer target is file
    /// content through the extent path, one extent, `i_size` equal to
    /// the target length. The parent dirent's file type is 7.
    pub fn symlink(&mut self, path: &str, spec: SymlinkSpec) -> Result<crate::Inode, Ext4Error> {
        validate_path(path)?;
        if self.paths.contains(path) {
            return Err(Ext4Error::BadPath);
        }
        let parent = parent_path(path)?;
        let parent_ino = self
            .path_to_inode
            .get(&parent)
            .copied()
            .ok_or(Ext4Error::BadPath)?;
        if !self.dirs.contains_key(&parent_ino) {
            return Err(Ext4Error::BadPath);
        }
        let target_bytes = spec.target.as_bytes();
        if target_bytes.is_empty() {
            return Err(Ext4Error::BadPath);
        }
        if target_bytes.contains(&0) {
            return Err(Ext4Error::BadPath);
        }
        crate::write::xattr::check_fits(&spec.xattrs, &self.geometry)?;
        let ino = if target_bytes.len() < crate::FAST_SYMLINK_LIMIT as usize {
            let mut i_block = [0u8; 60];
            i_block[..target_bytes.len()].copy_from_slice(target_bytes);
            let size = target_bytes.len() as u64;
            let ino = self.alloc.alloc_inode()?;
            let checksum_seed = if self.params.metadata_csum {
                crate::csum::crc32c(u32::MAX, &self.params.uuid)
            } else {
                0
            };
            let mode = 0xA000u16 | ((spec.mode & 0o7777) as u16);
            let rec = inode::NewInode {
                mode,
                uid: spec.uid,
                gid: spec.gid,
                links: 1,
                flags: 0,
                i_block,
                size,
                blocks_512: 0,
                xattrs: spec.xattrs.clone(),
            };
            let (ibody, file_acl) = self.xattr_placement(&rec.xattrs)?;
            let record = inode::build_record_with(
                &rec,
                ino,
                &self.geometry,
                &self.params,
                checksum_seed,
                ibody.as_deref(),
                file_acl,
            )?;
            self.inodes.insert(ino, record);
            ino
        } else {
            let block_size = u64::from(self.geometry.block_size);
            let target_len = target_bytes.len() as u64;
            let blocks_needed = target_len
                .checked_add(block_size.checked_sub(1).ok_or(Ext4Error::BadGeometry)?)
                .ok_or(Ext4Error::BadGeometry)?
                / block_size;
            if blocks_needed == 0 {
                return Err(Ext4Error::BadGeometry);
            }
            let blocks_u32 = u32::try_from(blocks_needed).map_err(|_| Ext4Error::BadGeometry)?;
            // Validate before allocating so no blocks are stranded on later failure.
            if self.alloc.free_inodes()? == 0 {
                return Err(Ext4Error::NoSpace);
            }
            if blocks_needed > self.alloc.free_blocks()? {
                return Err(Ext4Error::NoSpace);
            }
            // Allocate data blocks.
            let (phys_start, phys_len) = self.alloc.alloc_extent(blocks_needed)?;
            if phys_len as u64 != blocks_needed {
                return Err(Ext4Error::BadGeometry);
            }
            // Write data blocks.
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
            // Allocate inode for checksum identity.
            let ino = self.alloc.alloc_inode()?;
            let checksum = if self.params.metadata_csum {
                Some((
                    crate::csum::crc32c(u32::MAX, &self.params.uuid),
                    ino.0,
                    0u32,
                ))
            } else {
                None
            };
            let tree = extent::build_extent_tree(
                &[(0, blocks_u32, phys_start, true)],
                self.geometry.block_size,
                checksum,
                &mut self.alloc,
            )?;
            for (blk, data) in &tree.nodes {
                let off = blk
                    .0
                    .checked_mul(block_size)
                    .ok_or(Ext4Error::BadGeometry)?;
                self.device.write_at(off, data)?;
            }
            let i_block = tree.i_block;
            let nodes_512 = u64::try_from(tree.nodes.len())
                .map_err(|_| Ext4Error::BadGeometry)?
                .checked_mul(block_size / 512)
                .ok_or(Ext4Error::BadGeometry)?;
            let blocks_512 = blocks_needed
                .checked_mul(block_size / 512)
                .and_then(|v| v.checked_add(nodes_512))
                .ok_or(Ext4Error::BadGeometry)?;
            let checksum_seed = if self.params.metadata_csum {
                crate::csum::crc32c(u32::MAX, &self.params.uuid)
            } else {
                0
            };
            let mode = 0xA000u16 | ((spec.mode & 0o7777) as u16);
            let rec = inode::NewInode {
                mode,
                uid: spec.uid,
                gid: spec.gid,
                links: 1,
                flags: 0x80000,
                i_block,
                size: target_len,
                blocks_512,
                xattrs: spec.xattrs.clone(),
            };
            let (ibody, file_acl) = self.xattr_placement(&rec.xattrs)?;
            let record = inode::build_record_with(
                &rec,
                ino,
                &self.geometry,
                &self.params,
                checksum_seed,
                ibody.as_deref(),
                file_acl,
            )?;
            self.inodes.insert(ino, record);
            ino
        };
        let name = file_name(path)?;
        let parent_map = self.dirs.get_mut(&parent_ino).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name.clone(), ino);
        self.paths.insert(path.to_string());
        self.path_to_inode.insert(path.to_string(), ino);
        Ok(ino)
    }

    /// Creates a hard link at `path` that names `existing`.
    ///
    /// The path is validated like a file path and the parent must be a
    /// directory. The inode must be one the writer issued and must not
    /// be a directory, otherwise it fails with `IsADirectory`. A path
    /// that already exists fails with `BadPath`, as does an unknown
    /// inode. The inode's `i_links_count` grows by one and its checksum
    /// is recomputed; a count above 65535 fails with `TooManyLinks`.
    pub fn link(&mut self, existing: crate::Inode, path: &str) -> Result<crate::Inode, Ext4Error> {
        validate_path(path)?;
        if self.paths.contains(path) {
            return Err(Ext4Error::BadPath);
        }
        if self.inodes.get(existing).is_none() {
            return Err(Ext4Error::BadPath);
        }
        let parent = parent_path(path)?;
        let parent_ino = self
            .path_to_inode
            .get(&parent)
            .copied()
            .ok_or(Ext4Error::BadPath)?;
        if !self.dirs.contains_key(&parent_ino) {
            return Err(Ext4Error::BadPath);
        }
        if self.dirs.contains_key(&existing) {
            return Err(Ext4Error::IsADirectory);
        }
        let name = file_name(path)?;
        self.increment_links(existing)?;
        let parent_map = self.dirs.get_mut(&parent_ino).ok_or(Ext4Error::BadPath)?;
        parent_map.insert(name, existing);
        self.paths.insert(path.to_string());
        self.path_to_inode.insert(path.to_string(), existing);
        Ok(existing)
    }

    /// Increments the link count of `ino` in the buffered inode table.
    fn increment_links(&mut self, ino: crate::Inode) -> Result<(), Ext4Error> {
        let record = self.inodes.get(ino).ok_or(Ext4Error::BadGeometry)?.clone();
        let links_bytes: [u8; 2] = record
            .get(0x1A..0x1C)
            .ok_or(Ext4Error::BadGeometry)?
            .try_into()
            .map_err(|_| Ext4Error::BadGeometry)?;
        let links = u16::from_le_bytes(links_bytes);
        if links == u16::MAX {
            return Err(Ext4Error::TooManyLinks);
        }
        let new_links = links.checked_add(1).ok_or(Ext4Error::TooManyLinks)?;
        let mut new_record = record.clone();
        new_record[0x1A..0x1C].copy_from_slice(&new_links.to_le_bytes());

        // Recompute checksum.
        let checksum_seed = if self.params.metadata_csum {
            crate::csum::crc32c(u32::MAX, &self.params.uuid)
        } else {
            0
        };
        if self.params.metadata_csum {
            let inode_size = usize::from(self.geometry.inode_size);
            let has_hi = inode_has_hi(32, inode_size);
            // Zero checksum fields before calculation.
            new_record[0x7C..0x7E].copy_from_slice(&[0, 0]);
            if has_hi {
                new_record[0x82..0x84].copy_from_slice(&[0, 0]);
            }
            let generation_bytes: [u8; 4] = new_record
                .get(0x64..0x68)
                .ok_or(Ext4Error::BadGeometry)?
                .try_into()
                .map_err(|_| Ext4Error::BadGeometry)?;
            let generation = u32::from_le_bytes(generation_bytes);
            let csum =
                crate::inode::inode_checksum(checksum_seed, ino.0, generation, &new_record, has_hi);
            new_record[0x7C..0x7E].copy_from_slice(&(csum as u16).to_le_bytes());
            if has_hi {
                new_record[0x82..0x84].copy_from_slice(&((csum >> 16) as u16).to_le_bytes());
            }
        }
        self.inodes.insert(ino, new_record);
        Ok(())
    }

    /// Finishes the filesystem, flushing the buffered structures.
    pub fn finish(self) -> Result<(), Ext4Error> {
        let Self {
            device,
            geometry,
            mut alloc,
            params,
            mut inodes,
            dirs,
            parent_of,
            mut dir_blocks,
            paths: _,
            path_to_inode: _,
        } = self;

        // Materialize every buffered directory: lay out its blocks,
        // allocate any extra blocks, build its extent tree and patch
        // its inode record. The `dirs` map is already sorted by inode
        // number, which is deterministic.
        let checksum_seed = if params.metadata_csum {
            crate::csum::crc32c(u32::MAX, &params.uuid)
        } else {
            0
        };
        let hash_seed = hash_seed(&params.uuid);
        // Collect sorted directory inodes to avoid borrowing issues.
        let dir_inos: Vec<crate::Inode> = dirs.keys().copied().collect();
        for dir_ino in dir_inos {
            let children = dirs.get(&dir_ino).cloned().unwrap_or_default();
            let parent_ino = parent_of.get(&dir_ino).copied().unwrap_or(dir_ino);
            let blocks_data = dir::build_blocks(
                dir_ino,
                parent_ino,
                &children,
                &inodes,
                geometry.block_size,
                params.metadata_csum,
                checksum_seed,
                &hash_seed,
            )?;
            let needed = blocks_data.len() as u64;
            let mut blocks = dir_blocks.get(&dir_ino).cloned().unwrap_or_default();
            if needed > blocks.len() as u64 {
                let extra = needed
                    .checked_sub(blocks.len() as u64)
                    .ok_or(Ext4Error::BadGeometry)?;
                for _ in 0..extra {
                    let (blk, len) = alloc.alloc_extent(1)?;
                    if len != 1 {
                        return Err(Ext4Error::BadGeometry);
                    }
                    blocks.push(blk);
                }
                dir_blocks.insert(dir_ino, blocks.clone());
            }
            // Build extent list for this directory.
            let mut extents: Vec<(u32, u32, crate::Block, bool)> = Vec::new();
            for (idx, _) in blocks_data.iter().enumerate() {
                let logical = u32::try_from(idx).map_err(|_| Ext4Error::BadGeometry)?;
                let phys = blocks.get(idx).copied().ok_or(Ext4Error::BadGeometry)?;
                extents.push((logical, 1, phys, true));
            }
            let checksum = if params.metadata_csum {
                Some((checksum_seed, dir_ino.0, 0u32))
            } else {
                None
            };
            let tree =
                extent::build_extent_tree(&extents, geometry.block_size, checksum, &mut alloc)?;
            for (blk, data) in &tree.nodes {
                let off = blk
                    .0
                    .checked_mul(u64::from(geometry.block_size))
                    .ok_or(Ext4Error::BadGeometry)?;
                device.write_at(off, data)?;
            }
            let i_block = tree.i_block;
            let size = needed
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            // i_blocks counts the data blocks and the extent tree's index blocks.
            let nodes_512 = u64::try_from(tree.nodes.len())
                .map_err(|_| Ext4Error::BadGeometry)?
                .checked_mul(u64::from(geometry.block_size) / 512)
                .ok_or(Ext4Error::BadGeometry)?;
            let blocks_512 = needed
                .checked_mul(u64::from(geometry.block_size) / 512)
                .and_then(|v| v.checked_add(nodes_512))
                .ok_or(Ext4Error::BadGeometry)?;

            // Patch inode record with new size, blocks and i_block.
            let is_indexed = blocks_data.len() > 1;
            patch_dir_inode(
                &mut inodes,
                dir_ino,
                &geometry,
                &params,
                checksum_seed,
                i_block,
                size,
                blocks_512,
                is_indexed,
            )?;

            // Write directory data blocks.
            for (idx, block_data) in blocks_data.iter().enumerate() {
                let phys = blocks.get(idx).copied().ok_or(Ext4Error::BadGeometry)?;
                let off = phys
                    .0
                    .checked_mul(u64::from(geometry.block_size))
                    .ok_or(Ext4Error::BadGeometry)?;
                device.write_at(off, block_data)?;
            }
        }

        // Write inode tables from buffered records.
        Self::flush_inode_tables(device, &geometry, &inodes)?;

        // Write block and inode bitmaps.
        for g in 0..geometry.groups {
            let (bm_block, ibm_block, _) = group_positions(&geometry, g)?;
            let bm_off = bm_block
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            device.write_at(bm_off, &alloc.block_bitmaps()[g as usize])?;
            let ibm_off = ibm_block
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            device.write_at(ibm_off, &alloc.inode_bitmaps()[g as usize])?;
        }

        // Build GDT with free counts and bitmap checksums.
        let gdt_bytes = build_gdt_with_alloc(&params, &geometry, &alloc, &dirs)?;

        // Primary GDT.
        let gdt_block = 1024u64 / u64::from(geometry.block_size) + 1;
        let gdt_offset = gdt_block
            .checked_mul(u64::from(geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)?;
        device.write_at(gdt_offset, &gdt_bytes)?;

        // Backup GDT copies.
        for g in 0..geometry.groups {
            if !layout::is_backup_group(u64::from(g)) {
                continue;
            }
            let first = u64::from(geometry.first_data_block)
                .checked_add(
                    u64::from(g)
                        .checked_mul(u64::from(geometry.blocks_per_group))
                        .ok_or(Ext4Error::BadGeometry)?,
                )
                .ok_or(Ext4Error::BadGeometry)?;
            let gdt_off = first
                .checked_add(1)
                .and_then(|v| v.checked_mul(u64::from(geometry.block_size)))
                .ok_or(Ext4Error::BadGeometry)?;
            device.write_at(gdt_off, &gdt_bytes)?;
        }

        // Write superblocks with correct free counts.
        let free_blocks = alloc.free_blocks()?;
        let free_inodes =
            u32::try_from(alloc.free_inodes()?).map_err(|_| Ext4Error::BadGeometry)?;
        let primary_sb = build_superblock(&params, &geometry, 0, free_blocks, free_inodes)?;
        device.write_at(1024, primary_sb.as_bytes())?;

        for g in 0..geometry.groups {
            if g == 0 {
                continue;
            }
            if !layout::is_backup_group(u64::from(g)) {
                continue;
            }
            let first = u64::from(geometry.first_data_block)
                .checked_add(
                    u64::from(g)
                        .checked_mul(u64::from(geometry.blocks_per_group))
                        .ok_or(Ext4Error::BadGeometry)?,
                )
                .ok_or(Ext4Error::BadGeometry)?;
            let sb_offset = if geometry.block_size == 1024 {
                first
                    .checked_mul(u64::from(geometry.block_size))
                    .ok_or(Ext4Error::BadGeometry)?
            } else {
                first
                    .checked_mul(u64::from(geometry.block_size))
                    .and_then(|v| v.checked_add(1024))
                    .ok_or(Ext4Error::BadGeometry)?
            };
            let sb = build_superblock(&params, &geometry, g, free_blocks, free_inodes)?;
            device.write_at(sb_offset, sb.as_bytes())?;
        }

        Ok(())
    }

    fn flush_inode_tables(
        device: &mut dyn naedoko_block::BlockDevice,
        geometry: &layout::Geometry,
        inodes: &inode::InodeTable,
    ) -> Result<(), Ext4Error> {
        // Build per-group buffers and write them.
        let inode_size = usize::from(geometry.inode_size);
        // Number of table blocks per group.
        let table_blocks = (u64::from(geometry.inodes_per_group)
            .checked_mul(u64::from(geometry.inode_size))
            .ok_or(Ext4Error::BadGeometry)?)
        .div_ceil(u64::from(geometry.block_size));
        let table_bytes = table_blocks
            .checked_mul(u64::from(geometry.block_size))
            .ok_or(Ext4Error::BadGeometry)? as usize;

        for g in 0..geometry.groups {
            let (_, _, table_start) = group_positions(geometry, g)?;
            let table_off = table_start
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;

            // Build group's table buffer: zero, then copy each buffered record
            // that belongs to this group.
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
                if end > buf.len() {
                    return Err(Ext4Error::BadGeometry);
                }
                // Record already sized correctly.
                if record.len() != inode_size {
                    return Err(Ext4Error::BadGeometry);
                }
                buf[byte_off..end].copy_from_slice(record);
            }
            device.write_at(table_off, &buf)?;
        }
        Ok(())
    }
}

fn validate_path(path: &str) -> Result<(), Ext4Error> {
    if !path.starts_with('/') {
        return Err(Ext4Error::BadPath);
    }
    if path.contains('\0') {
        return Err(Ext4Error::BadPath);
    }
    // Split by '/', first element empty for leading slash.
    let parts: Vec<&str> = path.split('/').collect();
    // Check for absolute and no empty components.
    // For "/" parts = ["", ""], second is empty -> BadPath unless path=="/"
    // But "/" is root and should not be used for write_file; still validate as BadPath for our use?
    // We treat "/" as having no file name -> BadPath in caller (duplicate or empty name).
    // Here we just validate components.
    for (idx, comp) in parts.iter().enumerate() {
        if idx == 0 {
            // First empty before leading slash, skip.
            continue;
        }
        if comp.is_empty() {
            return Err(Ext4Error::BadPath);
        }
        if *comp == "." || *comp == ".." {
            return Err(Ext4Error::BadPath);
        }
        if comp.len() > 255 {
            return Err(Ext4Error::BadPath);
        }
        if comp.contains('\0') {
            return Err(Ext4Error::BadPath);
        }
    }
    Ok(())
}

fn parent_path(path: &str) -> Result<String, Ext4Error> {
    // path already validated.
    let last_slash = path.rfind('/').ok_or(Ext4Error::BadPath)?;
    if last_slash == 0 {
        return Ok("/".to_string());
    }
    Ok(path[..last_slash].to_string())
}

fn file_name(path: &str) -> Result<Vec<u8>, Ext4Error> {
    let last_slash = path.rfind('/').ok_or(Ext4Error::BadPath)?;
    let name = &path[last_slash + 1..];
    if name.is_empty() {
        return Err(Ext4Error::BadPath);
    }
    if name.len() > 255 {
        return Err(Ext4Error::BadPath);
    }
    if name.contains('\0') || name.contains('/') {
        return Err(Ext4Error::BadPath);
    }
    Ok(name.as_bytes().to_vec())
}

fn group_positions(geometry: &layout::Geometry, g: u32) -> Result<(u64, u64, u64), Ext4Error> {
    let first = u64::from(geometry.first_data_block)
        .checked_add(
            u64::from(g)
                .checked_mul(u64::from(geometry.blocks_per_group))
                .ok_or(Ext4Error::BadGeometry)?,
        )
        .ok_or(Ext4Error::BadGeometry)?;
    let has_sb = g == 0 || layout::is_backup_group(u64::from(g));
    let gdt_blocks = u64::from(geometry.gdt_blocks);
    let meta = if has_sb {
        1u64.checked_add(gdt_blocks).ok_or(Ext4Error::BadGeometry)?
    } else {
        0
    };
    let bm = first.checked_add(meta).ok_or(Ext4Error::BadGeometry)?;
    let ibm = bm.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
    let it = ibm.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
    Ok((bm, ibm, it))
}

fn build_superblock(
    params: &FormatParams,
    geometry: &layout::Geometry,
    group_nr: u32,
    free_blocks: u64,
    free_inodes: u32,
) -> Result<crate::superblock::RawSuperblock, Ext4Error> {
    use crate::superblock::RawSuperblock;
    use zerocopy::byteorder::little_endian::{U16, U32, U64};

    // Feature masks.
    let mut compat: u32 = 0;
    compat |= 0x8; // EXT_ATTR
    compat |= 0x20; // DIR_INDEX
    if params.has_journal {
        compat |= 0x4; // HAS_JOURNAL
    }
    let mut incompat: u32 = 0;
    incompat |= 0x2; // FILETYPE
    incompat |= 0x40; // EXTENTS
    incompat |= 0x200; // FLEX_BG
    if params.ext64bit {
        incompat |= 0x80; // 64BIT
    }
    if params.metadata_csum {
        incompat |= 0x2000; // CSUM_SEED
    }
    let mut ro_compat: u32 = 0;
    ro_compat |= 0x1; // SPARSE_SUPER
    ro_compat |= 0x2; // LARGE_FILE
    ro_compat |= 0x8; // HUGE_FILE
    ro_compat |= 0x20; // DIR_NLINK
    ro_compat |= 0x40; // EXTRA_ISIZE
    ro_compat |= 0x8000; // VERITY
    if params.metadata_csum {
        ro_compat |= 0x400; // METADATA_CSUM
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

    let checksum_seed = if params.metadata_csum {
        crate::csum::crc32c(u32::MAX, &params.uuid)
    } else {
        0
    };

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
        s_block_group_nr: U16::new(group_nr as u16),
        s_feature_compat: U32::new(compat),
        s_feature_incompat: U32::new(incompat),
        s_feature_ro_compat: U32::new(ro_compat),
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
        s_checksum_seed: U32::new(checksum_seed),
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

    // Compute s_checksum if needed: crc32c(~0, sb[0..0x3FC]).
    if params.metadata_csum {
        let mut bytes = [0u8; 1024];
        bytes.copy_from_slice(raw.as_bytes());
        let csum = crate::csum::crc32c(u32::MAX, &bytes[..0x3FC]);
        raw.s_checksum = U32::new(csum);
    }

    Ok(raw)
}

fn build_gdt(params: &FormatParams, geometry: &layout::Geometry) -> Result<Vec<u8>, Ext4Error> {
    let desc_size = usize::from(geometry.desc_size);
    let mut out = vec![0u8; geometry.groups as usize * desc_size];

    let checksum_seed = if params.metadata_csum {
        crate::csum::crc32c(u32::MAX, &params.uuid)
    } else {
        0
    };

    for g in 0..geometry.groups {
        let offset = g as usize * desc_size;
        let desc = &mut out[offset..offset + desc_size];

        let first_block_of_group = u64::from(geometry.first_data_block)
            .checked_add(
                u64::from(g)
                    .checked_mul(u64::from(geometry.blocks_per_group))
                    .ok_or(Ext4Error::BadGeometry)?,
            )
            .ok_or(Ext4Error::BadGeometry)?;
        let has_sb = g == 0 || layout::is_backup_group(u64::from(g));
        let gdt_blocks = u64::from(geometry.gdt_blocks);
        let meta_blocks = if has_sb {
            1u64.checked_add(gdt_blocks).ok_or(Ext4Error::BadGeometry)?
        } else {
            0
        };

        let block_bitmap = first_block_of_group
            .checked_add(meta_blocks)
            .ok_or(Ext4Error::BadGeometry)?;
        let inode_bitmap = block_bitmap.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
        let inode_table = inode_bitmap.checked_add(1).ok_or(Ext4Error::BadGeometry)?;

        // Encode locations.
        if geometry.desc_size == 64 {
            // 64-bit descriptor.
            let lo = block_bitmap as u32;
            let hi = (block_bitmap >> 32) as u32;
            desc[0x0..0x4].copy_from_slice(&lo.to_le_bytes());
            desc[0x20..0x24].copy_from_slice(&hi.to_le_bytes());

            let lo = inode_bitmap as u32;
            let hi = (inode_bitmap >> 32) as u32;
            desc[0x4..0x8].copy_from_slice(&lo.to_le_bytes());
            desc[0x24..0x28].copy_from_slice(&hi.to_le_bytes());

            let lo = inode_table as u32;
            let hi = (inode_table >> 32) as u32;
            desc[0x8..0xc].copy_from_slice(&lo.to_le_bytes());
            desc[0x28..0x2c].copy_from_slice(&hi.to_le_bytes());

            // free counts are 0, so lo/hi remain 0.

            // bg_flags zero, etc. Already zeroed.

            // Compute checksum.
            if params.metadata_csum {
                let csum = descriptor_checksum(checksum_seed, g, desc);
                desc[0x1e..0x20].copy_from_slice(&(csum as u16).to_le_bytes());
            }
        } else {
            // 32-byte descriptor.
            let lo = block_bitmap as u32;
            desc[0x0..0x4].copy_from_slice(&lo.to_le_bytes());
            let lo = inode_bitmap as u32;
            desc[0x4..0x8].copy_from_slice(&lo.to_le_bytes());
            let lo = inode_table as u32;
            desc[0x8..0xc].copy_from_slice(&lo.to_le_bytes());
            // free counts zero.

            if params.metadata_csum {
                let csum = descriptor_checksum(checksum_seed, g, desc);
                desc[0x1e..0x20].copy_from_slice(&(csum as u16).to_le_bytes());
            }
        }
    }

    Ok(out)
}

fn build_gdt_with_alloc(
    params: &FormatParams,
    geometry: &layout::Geometry,
    alloc: &alloc::Alloc,
    dirs: &std::collections::BTreeMap<
        crate::Inode,
        std::collections::BTreeMap<Vec<u8>, crate::Inode>,
    >,
) -> Result<Vec<u8>, Ext4Error> {
    let desc_size = usize::from(geometry.desc_size);
    let mut out = vec![0u8; geometry.groups as usize * desc_size];

    let checksum_seed = if params.metadata_csum {
        crate::csum::crc32c(u32::MAX, &params.uuid)
    } else {
        0
    };

    for g in 0..geometry.groups {
        let offset = g as usize * desc_size;
        let desc = &mut out[offset..offset + desc_size];

        let (block_bitmap, inode_bitmap, inode_table) = group_positions(geometry, g)?;

        // Counts.
        let blocks_in_group = u32::try_from(alloc::blocks_in_group(geometry, g)?)
            .map_err(|_| Ext4Error::BadGeometry)?;

        let block_bitmap_bytes = &alloc.block_bitmaps()[g as usize];
        let inode_bitmap_bytes = &alloc.inode_bitmaps()[g as usize];

        let used_blocks = alloc::popcount_bits(block_bitmap_bytes, blocks_in_group);
        let free_blocks = blocks_in_group
            .checked_sub(used_blocks)
            .ok_or(Ext4Error::BadGeometry)?;
        let used_inodes = alloc::popcount_bits(inode_bitmap_bytes, geometry.inodes_per_group);
        let free_inodes = geometry
            .inodes_per_group
            .checked_sub(used_inodes)
            .ok_or(Ext4Error::BadGeometry)?;

        // used_dirs: count of directory inodes in this group.
        let mut used_dirs: u32 = 0;
        for dir_ino in dirs.keys() {
            let idx = dir_ino.0.checked_sub(1).ok_or(Ext4Error::BadGeometry)?;
            let grp = idx / geometry.inodes_per_group;
            if grp == g {
                used_dirs = used_dirs.checked_add(1).ok_or(Ext4Error::BadGeometry)?;
            }
        }

        // Bitmap checksums.
        let block_csum = if params.metadata_csum {
            crate::csum::crc32c(checksum_seed, block_bitmap_bytes)
        } else {
            0
        };
        let inode_csum = if params.metadata_csum {
            let len = (geometry.inodes_per_group as usize).div_ceil(8);
            crate::csum::crc32c(checksum_seed, &inode_bitmap_bytes[..len])
        } else {
            0
        };

        if geometry.desc_size == 64 {
            let lo = block_bitmap as u32;
            let hi = (block_bitmap >> 32) as u32;
            desc[0x0..0x4].copy_from_slice(&lo.to_le_bytes());
            desc[0x20..0x24].copy_from_slice(&hi.to_le_bytes());

            let lo = inode_bitmap as u32;
            let hi = (inode_bitmap >> 32) as u32;
            desc[0x4..0x8].copy_from_slice(&lo.to_le_bytes());
            desc[0x24..0x28].copy_from_slice(&hi.to_le_bytes());

            let lo = inode_table as u32;
            let hi = (inode_table >> 32) as u32;
            desc[0x8..0xc].copy_from_slice(&lo.to_le_bytes());
            desc[0x28..0x2c].copy_from_slice(&hi.to_le_bytes());

            desc[0xc..0xe].copy_from_slice(&(free_blocks as u16).to_le_bytes());
            desc[0x2c..0x2e].copy_from_slice(&((free_blocks >> 16) as u16).to_le_bytes());
            desc[0xe..0x10].copy_from_slice(&(free_inodes as u16).to_le_bytes());
            desc[0x2e..0x30].copy_from_slice(&((free_inodes >> 16) as u16).to_le_bytes());
            desc[0x10..0x12].copy_from_slice(&(used_dirs as u16).to_le_bytes());
            desc[0x30..0x32].copy_from_slice(&((used_dirs >> 16) as u16).to_le_bytes());

            // Bitmap checksums: lo at 0x18, hi at 0x38 for block; 0x1A and 0x3A for inode.
            desc[0x18..0x1a].copy_from_slice(&(block_csum as u16).to_le_bytes());
            desc[0x38..0x3a].copy_from_slice(&((block_csum >> 16) as u16).to_le_bytes());
            desc[0x1a..0x1c].copy_from_slice(&(inode_csum as u16).to_le_bytes());
            desc[0x3a..0x3c].copy_from_slice(&((inode_csum >> 16) as u16).to_le_bytes());

            // itable_unused counts: how many inodes not yet used beyond free? For now 0,
            // but we could set to free for correctness. Keep zero; reader doesn't verify.
            // Already zeroed.

            if params.metadata_csum {
                let csum = descriptor_checksum(checksum_seed, g, desc);
                desc[0x1e..0x20].copy_from_slice(&(csum as u16).to_le_bytes());
            }
        } else {
            let lo = block_bitmap as u32;
            desc[0x0..0x4].copy_from_slice(&lo.to_le_bytes());
            let lo = inode_bitmap as u32;
            desc[0x4..0x8].copy_from_slice(&lo.to_le_bytes());
            let lo = inode_table as u32;
            desc[0x8..0xc].copy_from_slice(&lo.to_le_bytes());
            desc[0xc..0xe].copy_from_slice(&(free_blocks as u16).to_le_bytes());
            desc[0xe..0x10].copy_from_slice(&(free_inodes as u16).to_le_bytes());
            desc[0x10..0x12].copy_from_slice(&(used_dirs as u16).to_le_bytes());
            desc[0x18..0x1a].copy_from_slice(&(block_csum as u16).to_le_bytes());
            desc[0x1a..0x1c].copy_from_slice(&(inode_csum as u16).to_le_bytes());
            if params.metadata_csum {
                let csum = descriptor_checksum(checksum_seed, g, desc);
                desc[0x1e..0x20].copy_from_slice(&(csum as u16).to_le_bytes());
            }
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn patch_dir_inode(
    inodes: &mut inode::InodeTable,
    ino: crate::Inode,
    geometry: &layout::Geometry,
    params: &FormatParams,
    checksum_seed: u32,
    new_i_block: [u8; 60],
    new_size: u64,
    new_blocks_512: u64,
    is_indexed: bool,
) -> Result<(), Ext4Error> {
    let old = inodes.get(ino).ok_or(Ext4Error::BadGeometry)?.clone();
    let mut new_record = old.clone();
    // The patched count keeps the external xattr block's sectors.
    let file_acl_lo: [u8; 4] = old
        .get(0x68..0x6C)
        .ok_or(Ext4Error::BadGeometry)?
        .try_into()
        .map_err(|_| Ext4Error::BadGeometry)?;
    let mut file_acl = u64::from(u32::from_le_bytes(file_acl_lo));
    if params.ext64bit {
        let file_acl_hi: [u8; 2] = old
            .get(0x76..0x78)
            .ok_or(Ext4Error::BadGeometry)?
            .try_into()
            .map_err(|_| Ext4Error::BadGeometry)?;
        file_acl |= u64::from(u16::from_le_bytes(file_acl_hi)) << 32;
    }
    let blocks_512 = if file_acl == 0 {
        new_blocks_512
    } else {
        new_blocks_512
            .checked_add(u64::from(geometry.block_size) / 512)
            .ok_or(Ext4Error::BadGeometry)?
    };
    new_record[0x04..0x08].copy_from_slice(&((new_size & 0xFFFF_FFFF) as u32).to_le_bytes());
    new_record[0x6C..0x70].copy_from_slice(&((new_size >> 32) as u32).to_le_bytes());
    new_record[0x1C..0x20].copy_from_slice(&((blocks_512 & 0xFFFF_FFFF) as u32).to_le_bytes());
    new_record[0x74..0x76].copy_from_slice(&(((blocks_512 >> 32) & 0xFFFF) as u16).to_le_bytes());
    new_record[0x28..0x64].copy_from_slice(&new_i_block);
    if is_indexed {
        let flags_bytes: [u8; 4] = new_record
            .get(0x20..0x24)
            .ok_or(Ext4Error::BadGeometry)?
            .try_into()
            .map_err(|_| Ext4Error::BadGeometry)?;
        let flags = u32::from_le_bytes(flags_bytes);
        let new_flags = flags | crate::dir::INDEX_FLAG;
        new_record[0x20..0x24].copy_from_slice(&new_flags.to_le_bytes());
    }
    let inode_size = usize::from(geometry.inode_size);
    let has_hi = inode_has_hi(32, inode_size);
    if params.metadata_csum {
        new_record[0x7C..0x7E].copy_from_slice(&[0, 0]);
        if has_hi {
            new_record[0x82..0x84].copy_from_slice(&[0, 0]);
        }
        let generation_bytes: [u8; 4] = new_record
            .get(0x64..0x68)
            .ok_or(Ext4Error::BadGeometry)?
            .try_into()
            .map_err(|_| Ext4Error::BadGeometry)?;
        let generation = u32::from_le_bytes(generation_bytes);
        let csum =
            crate::inode::inode_checksum(checksum_seed, ino.0, generation, &new_record, has_hi);
        new_record[0x7C..0x7E].copy_from_slice(&(csum as u16).to_le_bytes());
        if has_hi {
            new_record[0x82..0x84].copy_from_slice(&((csum >> 16) as u16).to_le_bytes());
        }
    }
    inodes.insert(ino, new_record);
    Ok(())
}

fn inode_has_hi(extra_isize: u16, inode_size: usize) -> bool {
    if inode_size < crate::inode::I_CHECKSUM_HI_OFFSET + 2 {
        return false;
    }
    let base = crate::superblock::BASE_INODE_SIZE as usize;
    base + usize::from(extra_isize) >= crate::inode::I_CHECKSUM_HI_OFFSET + 2
}

fn descriptor_checksum(seed: u32, group: u32, desc: &[u8]) -> u32 {
    let csum = crate::csum::crc32c(seed, &group.to_le_bytes());
    let csum = crate::csum::crc32c(csum, &desc[..0x1E]);
    let csum = crate::csum::crc32c(csum, &[0, 0]);
    crate::csum::crc32c(csum, &desc[0x20..])
}

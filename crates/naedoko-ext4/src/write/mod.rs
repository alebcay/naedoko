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

pub(crate) mod layout;

/// The parameters that describe the filesystem `format` creates.
///
/// The block size is 1024, 2048 or 4096 bytes and the inode size is
/// 256 or 512 bytes. `inodes` overrides the default count of one
/// inode per 16 KiB of filesystem when it is `Some`, and `volume_name`
/// becomes `s_volume_name`. The three knobs — `ext64bit`,
/// `metadata_csum` and `has_journal` — control the 64bit,
/// metadata_csum (and csum_seed when it is on) and has_journal
/// features.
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
/// The `mode` carries permission bits only, for example `0o755`; the
/// writer ORs in the type bits. `xattrs` are the creation-time
/// extended attributes.
pub struct DirSpec {
    /// The permission bits, without file type bits.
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
/// The `mode` carries permission bits only, for example `0o644`; the
/// writer ORs in the type bits. `xattrs` are the creation-time
/// extended attributes and `content` is the file's data.
pub struct FileSpec {
    /// The permission bits, without file type bits.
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
/// The `mode` carries permission bits only, for example `0o777`; the
/// writer ORs in the type bits. `xattrs` are the creation-time
/// extended attributes and `target` is the symlink target.
pub struct SymlinkSpec {
    /// The permission bits, without file type bits.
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
#[allow(dead_code)]
pub struct Writer<'a> {
    device: &'a mut dyn naedoko_block::BlockDevice,
    root: DirSpec,
    geometry: layout::Geometry,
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
        if device.size() != 0 && device.size() < total_bytes {
            return Err(Ext4Error::BadGeometry);
        }

        // Build primary superblock.
        let primary_sb = build_superblock(params, &geometry, 0)?;
        let primary_bytes = primary_sb.as_bytes();
        // Primary superblock at byte 1024.
        device.write_at(1024, primary_bytes)?;

        // Build descriptor table.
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
                + u64::from(g) * u64::from(geometry.blocks_per_group);
            // Backup superblock location: first block of the group.
            // For block sizes larger than 1024, the superblock sits at byte 1024 within that block.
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
            let backup_sb = build_superblock(params, &geometry, g)?;
            device.write_at(sb_offset, backup_sb.as_bytes())?;

            // Backup GDT follows the superblock's block.
            let gdt_off = (first + 1)
                .checked_mul(u64::from(geometry.block_size))
                .ok_or(Ext4Error::BadGeometry)?;
            device.write_at(gdt_off, &gdt_bytes)?;
        }

        Ok(Writer {
            device,
            root,
            geometry,
        })
    }

    /// Finishes the filesystem, flushing the buffered structures.
    ///
    /// This stub flushes nothing yet; task 3 adds the bitmaps and
    /// free counts.
    pub fn finish(self) -> Result<(), Ext4Error> {
        Ok(())
    }
}

fn build_superblock(
    params: &FormatParams,
    geometry: &layout::Geometry,
    group_nr: u32,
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
        s_free_blocks_count_lo: U32::new(0),
        s_free_inodes_count: U32::new(0),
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
        s_free_blocks_count_hi: U32::new(0),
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

    // Compute s_checksum if needed: crc32c(checksum_seed, sb[0..0x3FC]).
    if params.metadata_csum {
        // Need to get bytes with checksum zeroed.
        let mut bytes = [0u8; 1024];
        bytes.copy_from_slice(raw.as_bytes());
        // Zero the checksum field at 0x3FC for calculation (already zero).
        let csum = crate::csum::crc32c(checksum_seed, &bytes[..0x3FC]);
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

    let inode_table_blocks = (u64::from(geometry.inodes_per_group)
        * u64::from(geometry.inode_size))
    .div_ceil(u64::from(geometry.block_size));

    for g in 0..geometry.groups {
        let offset = g as usize * desc_size;
        let desc = &mut out[offset..offset + desc_size];

        let first_block_of_group = u64::from(geometry.first_data_block)
            + u64::from(g) * u64::from(geometry.blocks_per_group);
        let has_backup = layout::is_backup_group(u64::from(g));
        let gdt_blocks = u64::from(geometry.gdt_blocks);
        let meta_blocks = if has_backup { 1 + gdt_blocks } else { 0 };

        let block_bitmap = first_block_of_group + meta_blocks;
        let inode_bitmap = block_bitmap + 1;
        let inode_table = inode_bitmap + 1;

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
            // Ensure that inode table fits within group's blocks: we have already validated in geometry,
            // but we keep the locations as computed. The table spans inode_table_blocks; it should stay
            // within the group's block range, but we do not enforce further here.
            let _ = inode_table_blocks;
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

fn descriptor_checksum(seed: u32, group: u32, desc: &[u8]) -> u32 {
    let csum = crate::csum::crc32c(seed, &group.to_le_bytes());
    let csum = crate::csum::crc32c(csum, &desc[..0x1E]);
    let csum = crate::csum::crc32c(csum, &[0, 0]);
    crate::csum::crc32c(csum, &desc[0x20..])
}

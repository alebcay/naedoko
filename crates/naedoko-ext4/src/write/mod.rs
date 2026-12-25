//! The ext4 writer: format parameters, entry specs and the hash seed.
//!
//! The writer is a typestate builder over a [`BlockDevice`](naedoko_block::BlockDevice):
//! `format` writes the static metadata, the populate methods buffer entries,
//! and `finish` materializes directories, flushes bitmaps and free counts,
//! then consumes the builder. This scaffold exposes the parameters that
//! `format` takes and the seed that the htree hashes with.

use crate::Ext4Error;
use crate::XattrList;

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

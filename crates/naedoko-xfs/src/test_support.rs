//! Shared helpers for the crate's unit-test modules.
//!
//! Every test module used to carry its own copy of the pinned UUID,
//! the basic spec, the CRC recomputation and the inode slot math.
//! They live here once. The helpers assume the writer's pinned
//! geometry (4096-byte blocks, 512-byte inodes).

use crate::format::{BLOCK_SIZE, INODE_SIZE, INODES_PER_BLOCK, INODES_PER_CHUNK, crc32c};
use crate::spec::{DirSpec, EntrySpec, FileSpec, SymlinkSpec, XfsSpec};

/// The UUID every unit-test fixture pins, so image bytes are
/// reproducible.
pub(crate) fn uuid() -> uuid::Uuid {
    uuid::Uuid::parse_str("12345678-1234-4abc-8def-1234567890ab").unwrap()
}

/// The basic tree the Go test suite plans with: directories, a
/// symlink, a hardlink pair and one extent-format file
/// (`xfsBasicFiles`-shaped, without xattrs).
pub(crate) fn basic_spec() -> XfsSpec {
    let entries = vec![
        EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
        EntrySpec::Dir(DirSpec::new("/etc", 0o750, 0, 1000)),
        EntrySpec::File(FileSpec::new(
            "/etc/passwd",
            0o640,
            0,
            1000,
            b"root:x:0:0:root:/root:/bin/bash\n".to_vec(),
        )),
        EntrySpec::File(FileSpec::new(
            "/etc/hostname",
            0o644,
            0,
            0,
            b"testbox\n".to_vec(),
        )),
        EntrySpec::Dir(DirSpec::new("/empty", 0o755, 0, 0)),
        EntrySpec::Symlink(SymlinkSpec::new("/bin", 0o777, 0, 0, "usr/bin")),
        EntrySpec::Dir(DirSpec::new("/usr", 0o755, 0, 0)),
        EntrySpec::Dir(DirSpec::new("/usr/bin", 0o755, 0, 0)),
        EntrySpec::File(FileSpec::new(
            "/usr/bin/bash",
            0o755,
            0,
            0,
            vec![b'x'; 1100],
        )),
        EntrySpec::File(FileSpec::new(
            "/hardlink-a",
            0o644,
            0,
            0,
            b"shared content".to_vec(),
        )),
        EntrySpec::File(FileSpec::new(
            "/hardlink-b",
            0o644,
            0,
            0,
            b"shared content".to_vec(),
        )),
        EntrySpec::File(FileSpec::new(
            "/bigfile",
            0o644,
            1000,
            1000,
            vec![b'a'; 65536],
        )),
    ];
    XfsSpec::new(64 * 1024 * 1024, uuid(), entries)
}

/// Recomputes a block's CRC-32C over the zeroed CRC window and
/// compares it with the stored value.
pub(crate) fn verify_crc(bytes: &[u8], off: usize) -> bool {
    let stored = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
    let mut zeroed = bytes.to_vec();
    zeroed[off..off + 4].copy_from_slice(&[0, 0, 0, 0]);
    crc32c(&zeroed) == stored
}

/// Byte offset of inode `ino`'s slot inside its 8-block chunk: the
/// chunk region only, which is what `build_inode_chunks` emits.
pub(crate) fn chunk_slot_offset(ino: u64) -> usize {
    let chunk = (ino - 128) / INODES_PER_CHUNK as u64;
    let slot = (ino - 128) % INODES_PER_CHUNK as u64;
    ((chunk * 8 + slot / INODES_PER_BLOCK as u64) * BLOCK_SIZE as u64
        + (slot % INODES_PER_BLOCK as u64) * INODE_SIZE as u64) as usize
}

/// Byte offset of inode `ino`'s slot in the image: the first chunk
/// starts at fs block 16, after the superblock and the AG headers.
pub(crate) fn inode_slot_offset(ino: u64) -> usize {
    16 * BLOCK_SIZE + chunk_slot_offset(ino)
}

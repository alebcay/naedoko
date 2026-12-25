//! crc32c, the ext4 metadata checksum primitive.

use crc::Crc;

/// The CRC-32C algorithm: `crc::CRC_32_ISCSI`, the Castagnoli
/// polynomial.
const CRC32C: Crc<u32> = Crc::<u32>::new(&crc::CRC_32_ISCSI);

/// Continues the crc32c register `seed` over `data`.
///
/// This is the kernel's `crc32c` as `ext4_chksum` calls it
/// (fs/ext4/ext4.h): the raw CRC-32C register, seeded and continued,
/// without the final XOR that the standard CRC-32/ISCSI definition
/// applies. The crc crate models the standard definition: its
/// `finalize` XORs the register with `0xFFFFFFFF` and its
/// `digest_with_initial` bit-reverses the value it is given, so both
/// are undone here. `crc32c(u32::MAX, data)` is the ext4 expression
/// `crc32c(~0, data)`.
pub(crate) fn crc32c(seed: u32, data: &[u8]) -> u32 {
    let mut digest = CRC32C.digest_with_initial(seed.reverse_bits());
    digest.update(data);
    digest.finalize() ^ u32::MAX
}

/// Returns the per-inode seed the node, dirent and xattr checksums
/// continue from: the kernel's `ext4_inode_csum_seed`, the checksum
/// seed folded with the inode number and the inode's generation as
/// little-endian u32s (kernel fs/ext4/inode.c).
pub(crate) fn inode_checksum_seed(seed: u32, ino: u32, generation: u32) -> u32 {
    let csum = crc32c(seed, &ino.to_le_bytes());
    crc32c(csum, &generation.to_le_bytes())
}

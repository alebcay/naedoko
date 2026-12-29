//! Journal size policy and the 1024-byte jbd2 superblock that
//! `format` writes into the first journal block.

use crate::Ext4Error;
use crate::write::FormatParams;

/// Returns the journal block count for `blocks` filesystem blocks of
/// `block_size` bytes: `max(1024, min(102400, blocks/32))` blocks of
/// `block_size`, clamped to [4 MiB, 128 MiB] then recomputed.
pub(crate) fn journal_blocks(blocks: u64, block_size: u32) -> Result<u64, Ext4Error> {
    let raw = blocks / 32;
    let clamped = raw.clamp(1024, 102400);
    let size = clamped
        .checked_mul(u64::from(block_size))
        .ok_or(Ext4Error::BadGeometry)?;
    const MIN: u64 = 4 * 1024 * 1024;
    const MAX: u64 = 128 * 1024 * 1024;
    let size = size.clamp(MIN, MAX);
    size.checked_div(u64::from(block_size))
        .ok_or(Ext4Error::BadGeometry)
}

/// Builds the 1024-byte jbd2 superblock for `params` and
/// `journal_block_count`.
///
/// Big-endian fields: magic 0xC03B3998 at 0x00, block type 4 at 0x04
/// (kernel jbd2 block-type enum `JBD2_SUPERBLOCK_V2`; the smoke fixture
/// confirms), sequence 0 at 0x08, `s_blocksize` at 0x0C, `s_maxlen` at 0x10,
/// `s_first` 1 at 0x14, `s_sequence` 1 at 0x18, `s_start` 0 at 0x1C,
/// `s_errno` 0 at 0x20, compat 0 at 0x24, incompat at 0x28 = 0x10 when
/// metadata_csum else 0, ro_compat 0, UUID at 0x30, `s_nr_users` 1 at
/// 0x40, checksum at 0xFC (crc32c(!0, bytes 0..1024 with the field
/// zeroed, big-endian) always written regardless of the 0x28 incompat
/// bit, per kernel `jbd2_superblock_csum`).
pub(crate) fn build_journal_superblock(
    params: &FormatParams,
    journal_block_count: u64,
) -> Result<Vec<u8>, Ext4Error> {
    let mut out = vec![0u8; 1024];
    out[0x00..0x04].copy_from_slice(&0xC03B3998u32.to_be_bytes());
    out[0x04..0x08].copy_from_slice(&4u32.to_be_bytes());
    out[0x08..0x0C].copy_from_slice(&0u32.to_be_bytes());
    out[0x0C..0x10].copy_from_slice(&params.block_size.to_be_bytes());
    let maxlen = u32::try_from(journal_block_count).map_err(|_| Ext4Error::BadGeometry)?;
    out[0x10..0x14].copy_from_slice(&maxlen.to_be_bytes());
    out[0x14..0x18].copy_from_slice(&1u32.to_be_bytes());
    out[0x18..0x1C].copy_from_slice(&1u32.to_be_bytes());
    out[0x1C..0x20].copy_from_slice(&0u32.to_be_bytes());
    out[0x20..0x24].copy_from_slice(&0u32.to_be_bytes());
    out[0x24..0x28].copy_from_slice(&0u32.to_be_bytes());
    let incompat = if params.metadata_csum { 0x10u32 } else { 0u32 };
    out[0x28..0x2C].copy_from_slice(&incompat.to_be_bytes());
    out[0x2C..0x30].copy_from_slice(&0u32.to_be_bytes());
    out[0x30..0x40].copy_from_slice(&params.uuid);
    out[0x40..0x44].copy_from_slice(&1u32.to_be_bytes());
    if params.metadata_csum {
        out[0x50] = 4; // JBD2_CRC32C_CHKSUM
    }
    // The checksum at 0xFC is always written: crc32c(!0, bytes
    // 0..1024 with the field zeroed, big-endian), regardless of the
    // 0x28 incompat bit (kernel jbd2_superblock_csum). The field is
    // still zero at this point, so the whole block covers it.
    let csum = crate::csum::crc32c(u32::MAX, &out);
    out[0xFC..0x100].copy_from_slice(&csum.to_be_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn params(blocks: u64, block_size: u32, metadata_csum: bool) -> FormatParams {
        FormatParams {
            uuid: [
                0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f,
                0x70, 0x81,
            ],
            blocks,
            block_size,
            inode_size: 512,
            inodes: None,
            volume_name: String::new(),
            ext64bit: true,
            metadata_csum,
            has_journal: true,
        }
    }

    #[test]
    fn smoke_journal_size_is_4mib() {
        assert_eq!(journal_blocks(4096, 4096).unwrap(), 1024);
    }

    #[test]
    fn journal_size_clamps() {
        // Very small filesystem still gets 4 MiB minimum
        let small = journal_blocks(1, 4096).unwrap();
        assert_eq!(small * u64::from(4096u32), 4 * 1024 * 1024);
        // Very large filesystem caps at 128 MiB
        let large = journal_blocks(10_000_000, 4096).unwrap();
        assert_eq!(large * u64::from(4096u32), 128 * 1024 * 1024);
        // 1k block size scaling
        let one_k = journal_blocks(4096, 1024).unwrap();
        assert!(one_k * 1024 >= 4 * 1024 * 1024);
    }

    #[test]
    fn journal_superblock_layout() {
        for metadata_csum in [true, false] {
            let p = params(4096, 4096, metadata_csum);
            let jsb = build_journal_superblock(&p, 1024).unwrap();
            assert_eq!(jsb.len(), 1024);
            assert_eq!(
                u32::from_be_bytes(jsb[0x00..0x04].try_into().unwrap()),
                0xC03B3998
            );
            assert_eq!(u32::from_be_bytes(jsb[0x04..0x08].try_into().unwrap()), 4);
            assert_eq!(u32::from_be_bytes(jsb[0x08..0x0C].try_into().unwrap()), 0);
            assert_eq!(
                u32::from_be_bytes(jsb[0x0C..0x10].try_into().unwrap()),
                4096
            );
            assert_eq!(
                u32::from_be_bytes(jsb[0x10..0x14].try_into().unwrap()),
                1024
            );
            assert_eq!(
                u32::from_be_bytes(jsb[0x28..0x2C].try_into().unwrap()),
                if metadata_csum { 0x10 } else { 0 }
            );
            assert_eq!(&jsb[0x30..0x40], &p.uuid);
            assert_eq!(u32::from_be_bytes(jsb[0x40..0x44].try_into().unwrap()), 1);
            // checksum
            let stored = u32::from_be_bytes(jsb[0xFC..0x100].try_into().unwrap());
            let mut copy = jsb.clone();
            copy[0xFC..0x100].copy_from_slice(&[0, 0, 0, 0]);
            let calc = crate::csum::crc32c(u32::MAX, &copy);
            assert_eq!(stored, calc);
            if metadata_csum {
                assert_eq!(jsb[0x50], 4);
            } else {
                assert_eq!(jsb[0x50], 0);
            }
        }
    }
}

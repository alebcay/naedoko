//! The qcow2 writer and reader.

/// The qcow2 writer.
pub mod write;

/// The qcow2 reader.
pub mod read;

use thiserror::Error;

/// Magic bytes at the start of every qcow2 file.
pub const MAGIC: [u8; 4] = *b"QFI\xfb";

/// Default cluster bits: 16 means 64 KiB clusters.
pub const DEFAULT_CLUSTER_BITS: u32 = 16;

/// Minimum cluster bits.
pub const MIN_CLUSTER_BITS: u32 = 9;

/// Maximum cluster bits.
pub const MAX_CLUSTER_BITS: u32 = 22;

/// Maximum virtual size: 1 << 62 bytes.
pub const MAX_TOTAL_SIZE: u64 = 1 << 62;

const HEADER_SIZE: u64 = 72;
const VERSION: u32 = 2;
const REFCOUNT_TABLE_ENTRY_BYTES: u64 = 8;

/// Errors from qcow2 operations.
#[derive(Debug, Error)]
pub enum Qcow2Error {
    /// Bad magic bytes.
    #[error("bad qcow2 magic {found:?}")]
    BadMagic {
        /// Bytes found.
        found: [u8; 4],
    },
    /// Unsupported version.
    #[error("unsupported qcow2 version {version}")]
    UnsupportedVersion {
        /// Version found.
        version: u32,
    },
    /// Invalid cluster bits.
    #[error("unsupported qcow2 cluster bits {bits}")]
    InvalidClusterBits {
        /// Bits value.
        bits: u32,
    },
    /// Virtual size too large or zero.
    ///
    /// Covers the zero case (`virtual_size == 0`): Go rejects `virtualSize <= 0`
    /// at `internal/disk/qcow2.go:91-93`, so zero maps here.
    #[error("virtual size must be positive and at most 2^62, got {size}")]
    VirtualSizeTooLarge {
        /// Size requested.
        size: u64,
    },
    /// Source too short.
    #[error("source too short: needed {needed} bytes, available {available}")]
    SourceTooShort {
        /// Bytes needed.
        needed: u64,
        /// Bytes available.
        available: u64,
    },
    /// Refcount table out of range.
    #[error("refcount table at {offset} past file size {file_size}")]
    RefcountTableOutOfRange {
        /// Table offset.
        offset: u64,
        /// File size.
        file_size: u64,
    },
    /// L1 table out of range.
    #[error("L1 table at {offset} past file size {file_size}")]
    L1TableOutOfRange {
        /// Table offset.
        offset: u64,
        /// File size.
        file_size: u64,
    },
    /// L2 table out of range.
    #[error("L2 table at {offset} past file size {file_size}")]
    L2TableOutOfRange {
        /// Table offset.
        offset: u64,
        /// File size.
        file_size: u64,
    },
    /// Compressed cluster corrupt.
    #[error("compressed cluster {cluster} is corrupt")]
    CompressedClusterCorrupt {
        /// Cluster index.
        cluster: u64,
    },
    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Placement of qcow2 tables and data for a virtual disk.
///
/// This mirrors `newQCOW2Writer` in `internal/disk/qcow2.go`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Virtual size in bytes.
    pub(crate) virtual_size: u64,
    /// Cluster bits.
    pub(crate) cluster_bits: u32,
    /// Cluster size in bytes (1 << cluster_bits).
    pub(crate) cluster_size: u64,
    /// Number of guest clusters.
    pub(crate) clusters: u64,
    /// Size of the L1 table in entries.
    pub(crate) l1_size: u64,
    /// L1 table clusters.
    pub(crate) l1_clusters: u64,
    /// Offset of the L1 table.
    pub(crate) l1_offset: u64,
    /// Refcount table clusters.
    pub(crate) refcount_table_clusters: u64,
    /// Number of refcount blocks.
    pub(crate) refcount_blocks: u64,
    /// Offset of the refcount table.
    pub(crate) refcount_table_offset: u64,
    /// Offset of the first refcount block.
    pub(crate) refcount_block_offset: u64,
    /// Offset of the first L2 table.
    pub(crate) l2_offset: u64,
    /// Offset of the data region.
    pub(crate) data_offset: u64,
    /// Total file size for a fully allocated image.
    pub(crate) total_size: u64,
    /// First data cluster index in host clusters.
    pub(crate) data_cluster_start: u64,
    /// Header padded to cluster size.
    pub(crate) header_pad: u64,
}

impl Layout {
    /// Returns the 72-byte big-endian v2 header for this layout.
    ///
    /// One place owns all header encoding; callers use this method
    /// rather than assembling bytes themselves.
    pub(crate) fn header_bytes(&self) -> Result<[u8; 72], Qcow2Error> {
        encode_header(self)
    }
}

/// Rounds a virtual size up to a whole cluster count and returns
/// (total_size, clusters); rejects cluster bits and sizes out of range.
pub fn geometry(virtual_size: u64, cluster_bits: u32) -> Result<(u64, u64), Qcow2Error> {
    let layout = layout(virtual_size, cluster_bits)?;
    Ok((layout.total_size, layout.clusters))
}

/// Computes the full qcow2 placement for a virtual disk.
///
/// This carries the private placement math ported from `newQCOW2Writer`
/// in `internal/disk/qcow2.go`: header cluster, refcount table clusters,
/// refcount block count from the cluster total, L1 size, and the
/// host-cluster bump order.
pub(crate) fn layout(virtual_size: u64, cluster_bits: u32) -> Result<Layout, Qcow2Error> {
    if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Err(Qcow2Error::InvalidClusterBits { bits: cluster_bits });
    }
    if virtual_size == 0 || virtual_size > MAX_TOTAL_SIZE {
        return Err(Qcow2Error::VirtualSizeTooLarge { size: virtual_size });
    }

    let cluster_size = 1u64
        .checked_shl(cluster_bits)
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    // clusters = ceil(virtual_size / cluster_size)
    let clusters = div_ceil(virtual_size, cluster_size)
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let header_pad = ceil_to_cluster(HEADER_SIZE, cluster_size)
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let l2_entries_per_cluster = cluster_size / 8;

    // A refcount block is one cluster of two-byte entries.
    let refcounts_per_block = cluster_size / 2;

    let l1_size = div_ceil(clusters, l2_entries_per_cluster)
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let l1_clusters = div_ceil(
        l1_size
            .checked_mul(8)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
        cluster_size,
    )
    .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let l2_clusters = l1_size;

    // Fixpoint: refcount blocks and table clusters depend on the total
    // cluster count, which depends on them. Two iterations are enough
    // for any image size representable here, but loop to be safe.
    let mut blocks_needed: u64 = 1;
    let mut table_clusters: u64 = 1;

    loop {
        let header_clusters = header_pad / cluster_size;
        let total = header_clusters
            .checked_add(table_clusters)
            .and_then(|v| v.checked_add(blocks_needed))
            .and_then(|v| v.checked_add(l1_clusters))
            .and_then(|v| v.checked_add(l2_clusters))
            .and_then(|v| v.checked_add(clusters))
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

        let need_blocks = total
            .checked_add(refcounts_per_block - 1)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?
            / refcounts_per_block;

        let b = need_blocks
            .checked_mul(REFCOUNT_TABLE_ENTRY_BYTES)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

        let need_table = if b > cluster_size {
            div_ceil(b, cluster_size)
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?
        } else {
            1
        };

        if need_blocks == blocks_needed && need_table == table_clusters {
            break;
        }
        blocks_needed = need_blocks;
        table_clusters = need_table;
    }

    let refcount_table_offset = header_pad;
    let refcount_block_offset = refcount_table_offset
        .checked_add(
            table_clusters
                .checked_mul(cluster_size)
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
        )
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let l1_offset = refcount_block_offset
        .checked_add(
            blocks_needed
                .checked_mul(cluster_size)
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
        )
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let l2_offset = l1_offset
        .checked_add(
            l1_clusters
                .checked_mul(cluster_size)
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
        )
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let data_offset = l2_offset
        .checked_add(
            l2_clusters
                .checked_mul(cluster_size)
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
        )
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    let data_cluster_start = data_offset / cluster_size;

    let data_offset_clusters = data_offset / cluster_size;
    let total_clusters = data_offset_clusters
        .checked_add(clusters)
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
    let total_size = total_clusters
        .checked_mul(cluster_size)
        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;

    Ok(Layout {
        virtual_size,
        cluster_bits,
        cluster_size,
        clusters,
        l1_size,
        l1_clusters,
        l1_offset,
        refcount_table_clusters: table_clusters,
        refcount_blocks: blocks_needed,
        refcount_table_offset,
        refcount_block_offset,
        l2_offset,
        data_offset,
        total_size,
        data_cluster_start,
        header_pad,
    })
}

/// Encodes the 72-byte big-endian v2 header.
///
/// This is the single owner of all header encoding: callers do not
/// assemble header bytes themselves.
fn encode_header(layout: &Layout) -> Result<[u8; 72], Qcow2Error> {
    let mut out = [0u8; 72];
    out[0..4].copy_from_slice(&MAGIC);
    out[4..8].copy_from_slice(&VERSION.to_be_bytes());
    // 8..16 backing_file_offset = 0 (already zero)
    // 16..20 backing_file_size = 0
    out[20..24].copy_from_slice(&layout.cluster_bits.to_be_bytes());
    out[24..32].copy_from_slice(&layout.virtual_size.to_be_bytes());
    // 32..36 crypt_method = 0
    let l1_size_u32 =
        u32::try_from(layout.l1_size).map_err(|_| Qcow2Error::VirtualSizeTooLarge {
            size: layout.virtual_size,
        })?;
    out[36..40].copy_from_slice(&l1_size_u32.to_be_bytes());
    out[40..48].copy_from_slice(&layout.l1_offset.to_be_bytes());
    out[48..56].copy_from_slice(&layout.refcount_table_offset.to_be_bytes());
    let refcount_u32 = u32::try_from(layout.refcount_table_clusters).map_err(|_| {
        Qcow2Error::VirtualSizeTooLarge {
            size: layout.virtual_size,
        }
    })?;
    out[56..60].copy_from_slice(&refcount_u32.to_be_bytes());
    // 60..64 nb_snapshots = 0
    // 64..72 snapshots_offset = 0
    Ok(out)
}

fn div_ceil(a: u64, b: u64) -> Option<u64> {
    let sum = a.checked_add(b.checked_sub(1)?)?;
    Some(sum / b)
}

fn ceil_to_cluster(size: u64, cluster_size: u64) -> Option<u64> {
    let clusters = div_ceil(size, cluster_size)?;
    clusters.checked_mul(cluster_size)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn total_size_rounds_up_to_clusters() {
        let (total, clusters) = geometry(65536, DEFAULT_CLUSTER_BITS).unwrap();
        assert!(total > 65536);
        assert_eq!(total % (1u64 << DEFAULT_CLUSTER_BITS), 0);
        assert_eq!(clusters, 1);

        let (total2, clusters2) = geometry(65537, DEFAULT_CLUSTER_BITS).unwrap();
        assert_eq!(clusters2, 2);
        assert!(total2 > total);
        assert_eq!(total2 % (1u64 << DEFAULT_CLUSTER_BITS), 0);
    }

    #[test]
    fn cluster_bits_accepted() {
        assert!(geometry(65536, 9).is_ok());
        assert!(geometry(65536, 22).is_ok());
    }

    #[test]
    fn cluster_bits_rejected() {
        match geometry(65536, 8) {
            Err(Qcow2Error::InvalidClusterBits { bits: 8 }) => {}
            other => panic!("unexpected {other:?}"),
        }
        match geometry(65536, 23) {
            Err(Qcow2Error::InvalidClusterBits { bits: 23 }) => {}
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn virtual_size_too_large() {
        match geometry(MAX_TOTAL_SIZE + 1, DEFAULT_CLUSTER_BITS) {
            Err(Qcow2Error::VirtualSizeTooLarge { size }) => {
                assert_eq!(size, MAX_TOTAL_SIZE + 1);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn header_encodes_exact_bytes() {
        let layout = layout(65536, DEFAULT_CLUSTER_BITS).unwrap();
        let header = layout.header_bytes().unwrap();
        let expected: [u8; 72] = [
            0x51, 0x46, 0x49, 0xfb, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(header, expected);
        assert_eq!(&header[0..4], &MAGIC);
        assert_eq!(u32::from_be_bytes(header[4..8].try_into().unwrap()), 2);
        assert_eq!(
            u32::from_be_bytes(header[20..24].try_into().unwrap()),
            DEFAULT_CLUSTER_BITS
        );
        assert_eq!(
            u64::from_be_bytes(header[24..32].try_into().unwrap()),
            65536
        );
    }
}

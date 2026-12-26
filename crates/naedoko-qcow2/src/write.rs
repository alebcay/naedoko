//! The qcow2 writer.

use crate::{Qcow2Error, layout};
use naedoko_block::BlockDevice;
use std::io;

const COPIED_FLAG: u64 = 1u64 << 63;
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

/// Converts a raw disk image into a sparse qcow2 v2 image. Reads
/// `virtual_size` bytes from `src` cluster by cluster; zero clusters
/// stay unallocated (L2 entry and refcount zero). Memory use: a
/// cluster-sized read buffer, a second cluster-sized zero buffer,
/// O(clusters) allocation-tracking state, and the tables.
pub fn convert_raw<S: BlockDevice + ?Sized, D: BlockDevice + ?Sized>(
    dst: &mut D,
    src: &S,
    virtual_size: u64,
    cluster_bits: u32,
) -> Result<(), Qcow2Error> {
    let lay = layout(virtual_size, cluster_bits)?;
    let cluster_size = lay.cluster_size;
    let clusters = lay.clusters;

    // Pass 1: find which data clusters are non-zero. Streams one cluster at a time.
    let clusters_usize = usize::try_from(clusters).map_err(|e| {
        Qcow2Error::Io(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!("allocation bitmap allocation failed: {e}"),
        ))
    })?;
    let cluster_size_usize = usize::try_from(cluster_size).map_err(|e| {
        Qcow2Error::Io(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!("cluster buffer allocation failed: {e}"),
        ))
    })?;
    let mut allocated = Vec::new();
    allocated.try_reserve(clusters_usize).map_err(|e| {
        Qcow2Error::Io(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!("allocation bitmap allocation failed: {e}"),
        ))
    })?;
    allocated.resize(clusters_usize, false);
    let mut buf = Vec::new();
    buf.try_reserve(cluster_size_usize).map_err(|e| {
        Qcow2Error::Io(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!("cluster buffer allocation failed: {e}"),
        ))
    })?;
    buf.resize(cluster_size_usize, 0);
    let mut zero = Vec::new();
    zero.try_reserve(cluster_size_usize).map_err(|e| {
        Qcow2Error::Io(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!("zero buffer allocation failed: {e}"),
        ))
    })?;
    zero.resize(cluster_size_usize, 0);

    for i in 0..clusters {
        let offset = i
            .checked_mul(cluster_size)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        let remaining = virtual_size
            .checked_sub(offset)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        let want = remaining.min(cluster_size);
        if want == 0 {
            continue;
        }
        let want_usize = usize::try_from(want).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("cluster slice allocation failed: {e}"),
            ))
        })?;
        src.read_at(offset, &mut buf[..want_usize])
            .map_err(|e| map_source_error(e, virtual_size, src.size()))?;
        // Zero out the tail beyond the virtual size so comparison is correct.
        if want_usize < buf.len() {
            buf[want_usize..].fill(0);
        }
        if buf != zero {
            let i_usize = usize::try_from(i).map_err(|e| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("allocation bitmap index allocation failed: {e}"),
                ))
            })?;
            allocated[i_usize] = true;
        }
    }

    // 1. Write header (72 bytes, padded to cluster).
    let header = lay.header_bytes()?;
    dst.write_at(0, &header)?;

    // 2. Write refcount table: 8-byte BE offsets to refcount blocks.
    if lay.refcount_table_clusters > 0 {
        let table_bytes = lay
            .refcount_table_clusters
            .checked_mul(cluster_size)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        let table_bytes_usize = usize::try_from(table_bytes).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("refcount table allocation failed: {e}"),
            ))
        })?;
        let mut table = Vec::new();
        table.try_reserve(table_bytes_usize).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("refcount table allocation failed: {e}"),
            ))
        })?;
        table.resize(table_bytes_usize, 0);
        for block_index in 0..lay.refcount_blocks {
            let off = lay
                .refcount_block_offset
                .checked_add(
                    block_index
                        .checked_mul(cluster_size)
                        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
                )
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
            let block_index_usize = usize::try_from(block_index).map_err(|e| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("refcount table index allocation failed: {e}"),
                ))
            })?;
            let start = block_index_usize.checked_mul(8).ok_or_else(|| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "refcount table index overflow",
                ))
            })?;
            let end = start.checked_add(8).ok_or_else(|| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "refcount table index overflow",
                ))
            })?;
            table[start..end].copy_from_slice(&off.to_be_bytes());
        }
        dst.write_at(lay.refcount_table_offset, &table)?;
    }

    // 3. Write refcount blocks. Metadata clusters and non-zero data clusters get refcount 1.
    let refcounts_per_block = cluster_size / 2;
    let total_clusters = lay.total_size / cluster_size;
    for block_index in 0..lay.refcount_blocks {
        let mut block = Vec::new();
        block.try_reserve(cluster_size_usize).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("refcount block allocation failed: {e}"),
            ))
        })?;
        block.resize(cluster_size_usize, 0);
        for idx in 0..refcounts_per_block {
            let cluster_index = block_index
                .checked_mul(refcounts_per_block)
                .and_then(|v| v.checked_add(idx))
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
            if cluster_index >= total_clusters {
                break;
            }
            let count: u16 = if cluster_index < lay.data_cluster_start {
                1
            } else {
                let guest = cluster_index - lay.data_cluster_start;
                if guest < clusters {
                    let guest_usize = usize::try_from(guest).map_err(|e| {
                        Qcow2Error::Io(io::Error::new(
                            io::ErrorKind::OutOfMemory,
                            format!("allocation bitmap index allocation failed: {e}"),
                        ))
                    })?;
                    if allocated[guest_usize] { 1 } else { 0 }
                } else {
                    0
                }
            };
            let idx_usize = usize::try_from(idx).map_err(|e| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("refcount block index allocation failed: {e}"),
                ))
            })?;
            let start = idx_usize.checked_mul(2).ok_or_else(|| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "refcount block index overflow",
                ))
            })?;
            let end = start.checked_add(2).ok_or_else(|| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "refcount block index overflow",
                ))
            })?;
            block[start..end].copy_from_slice(&count.to_be_bytes());
        }
        let off = lay
            .refcount_block_offset
            .checked_add(
                block_index
                    .checked_mul(cluster_size)
                    .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
            )
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        dst.write_at(off, &block)?;
    }

    // 4. Write L1 table: one 8-byte entry per L1 entry with copied flag.
    {
        let l1_bytes = lay
            .l1_clusters
            .checked_mul(cluster_size)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        let l1_bytes_usize = usize::try_from(l1_bytes).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("l1 table allocation failed: {e}"),
            ))
        })?;
        let mut l1 = Vec::new();
        l1.try_reserve(l1_bytes_usize).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("l1 table allocation failed: {e}"),
            ))
        })?;
        l1.resize(l1_bytes_usize, 0);
        for i in 0..lay.l1_size {
            let l2_off = lay
                .l2_offset
                .checked_add(
                    i.checked_mul(cluster_size)
                        .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
                )
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
            let entry = l2_off | COPIED_FLAG;
            let i_usize = usize::try_from(i).map_err(|e| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("l1 table index allocation failed: {e}"),
                ))
            })?;
            let start = i_usize.checked_mul(8).ok_or_else(|| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "l1 table index overflow",
                ))
            })?;
            let end = start.checked_add(8).ok_or_else(|| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "l1 table index overflow",
                ))
            })?;
            l1[start..end].copy_from_slice(&entry.to_be_bytes());
        }
        dst.write_at(lay.l1_offset, &l1)?;
    }

    // 5. Write L2 tables. Copied flag set on entries that point at a non-zero cluster.
    let l2_entries_per_cluster = cluster_size / 8;
    for l1_index in 0..lay.l1_size {
        let mut l2 = Vec::new();
        l2.try_reserve(cluster_size_usize).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("l2 table allocation failed: {e}"),
            ))
        })?;
        l2.resize(cluster_size_usize, 0);
        for l2_index in 0..l2_entries_per_cluster {
            let guest = l1_index
                .checked_mul(l2_entries_per_cluster)
                .and_then(|v| v.checked_add(l2_index))
                .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
            if guest >= clusters {
                break;
            }
            let guest_usize = usize::try_from(guest).map_err(|e| {
                Qcow2Error::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("allocation bitmap index allocation failed: {e}"),
                ))
            })?;
            if allocated[guest_usize] {
                let raw = lay
                    .data_offset
                    .checked_add(
                        guest
                            .checked_mul(cluster_size)
                            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
                    )
                    .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
                let entry = (raw & OFFSET_MASK) | COPIED_FLAG;
                let l2_index_usize = usize::try_from(l2_index).map_err(|e| {
                    Qcow2Error::Io(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        format!("l2 table index allocation failed: {e}"),
                    ))
                })?;
                let start = l2_index_usize.checked_mul(8).ok_or_else(|| {
                    Qcow2Error::Io(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "l2 table index overflow",
                    ))
                })?;
                let end = start.checked_add(8).ok_or_else(|| {
                    Qcow2Error::Io(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "l2 table index overflow",
                    ))
                })?;
                l2[start..end].copy_from_slice(&entry.to_be_bytes());
            }
        }
        let off = lay
            .l2_offset
            .checked_add(
                l1_index
                    .checked_mul(cluster_size)
                    .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
            )
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        dst.write_at(off, &l2)?;
    }

    // 6. Write data region (only non-zero clusters).
    for guest in 0..clusters {
        let guest_usize = usize::try_from(guest).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("allocation bitmap index allocation failed: {e}"),
            ))
        })?;
        if !allocated[guest_usize] {
            continue;
        }
        let src_off = guest
            .checked_mul(cluster_size)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        let remaining = virtual_size
            .checked_sub(src_off)
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        let want = remaining.min(cluster_size);
        let want_usize = usize::try_from(want).map_err(|e| {
            Qcow2Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("cluster slice allocation failed: {e}"),
            ))
        })?;
        src.read_at(src_off, &mut buf[..want_usize])
            .map_err(|e| map_source_error(e, virtual_size, src.size()))?;
        let dst_off = lay
            .data_offset
            .checked_add(
                guest
                    .checked_mul(cluster_size)
                    .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?,
            )
            .ok_or(Qcow2Error::VirtualSizeTooLarge { size: virtual_size })?;
        dst.write_at(dst_off, &buf[..want_usize])?;
    }

    Ok(())
}

fn map_source_error(err: io::Error, needed: u64, available: u64) -> Qcow2Error {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        Qcow2Error::SourceTooShort { needed, available }
    } else {
        Qcow2Error::Io(err)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::convert_raw;
    use crate::{DEFAULT_CLUSTER_BITS, layout};
    use naedoko_block::{BlockDevice, InMemory, SparseFile};

    fn be_u64_at(dev: &impl BlockDevice, offset: u64) -> u64 {
        let mut buf = [0u8; 8];
        dev.read_at(offset, &mut buf).unwrap();
        u64::from_be_bytes(buf)
    }

    fn be_u16_at(dev: &impl BlockDevice, offset: u64) -> u16 {
        let mut buf = [0u8; 2];
        dev.read_at(offset, &mut buf).unwrap();
        u16::from_be_bytes(buf)
    }

    fn expand_qcow2(dev: &impl BlockDevice, virtual_size: u64, cluster_bits: u32) -> Vec<u8> {
        let cluster_size = 1u64 << cluster_bits;
        let lay = layout(virtual_size, cluster_bits).unwrap();
        let mut out = vec![0u8; virtual_size as usize];
        let l2_entries = cluster_size / 8;
        for guest in 0..lay.clusters {
            let remaining = virtual_size - guest * cluster_size;
            let want = remaining.min(cluster_size) as usize;
            let l1_index = guest / l2_entries;
            let l2_index = guest % l2_entries;
            let l1_off = lay.l1_offset + l1_index * 8;
            let l1_entry = be_u64_at(dev, l1_off);
            let copied_flag = 1u64 << 63;
            let offset_mask = 0x00ff_ffff_ffff_fe00u64;
            if l1_entry & copied_flag == 0 {
                panic!("L1 entry missing copied flag");
            }
            let l2_table_off = l1_entry & offset_mask;
            if l2_table_off == 0 {
                continue;
            }
            let l2_entry_off = l2_table_off + l2_index * 8;
            let l2_entry = be_u64_at(dev, l2_entry_off);
            if l2_entry == 0 {
                continue;
            }
            assert_ne!(l2_entry & copied_flag, 0);
            let data_off = l2_entry & offset_mask;
            let mut buf = vec![0u8; want];
            dev.read_at(data_off, &mut buf).unwrap();
            let out_off = (guest * cluster_size) as usize;
            out[out_off..out_off + want].copy_from_slice(&buf);
        }
        out
    }

    #[test]
    fn sparse_clusters_skipped() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = 2 * 1024 * 1024u64;
        let mut raw = vec![0u8; virtual_size as usize];
        raw[3 * cluster_size as usize..4 * cluster_size as usize].fill(0xAB);
        raw[20 * cluster_size as usize] = 0x01;
        let src = InMemory::with_data(raw.clone());
        let mut dst = InMemory::new(0).unwrap();
        convert_raw(&mut dst, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        let lay = layout(virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        assert_eq!(dst.size(), lay.data_offset + 21 * cluster_size);

        // Header checks.
        let mut header = [0u8; 72];
        dst.read_at(0, &mut header).unwrap();
        assert_eq!(&header[0..4], b"QFI\xfb");
        assert_eq!(u32::from_be_bytes(header[4..8].try_into().unwrap()), 2);

        // L1: each entry should carry copied flag and point to correct L2.
        let copied_flag = 1u64 << 63;
        let offset_mask = 0x00ff_ffff_ffff_fe00u64;
        for i in 0..lay.l1_size {
            let entry = be_u64_at(&dst, lay.l1_offset + i * 8);
            assert_eq!(
                entry & copied_flag,
                copied_flag,
                "L1 {i} missing copied flag"
            );
            assert_eq!(entry & offset_mask, lay.l2_offset + i * cluster_size);
        }

        // L2: zero clusters stay zero, data clusters carry copied flag.
        let l2_entries = cluster_size / 8;
        for guest in 0..lay.clusters {
            let l1_index = guest / l2_entries;
            let l2_index = guest % l2_entries;
            let l2_table_off = lay.l2_offset + l1_index * cluster_size;
            let entry = be_u64_at(&dst, l2_table_off + l2_index * 8);
            if guest == 3 || guest == 20 {
                assert_ne!(entry, 0, "guest cluster {guest} should be allocated");
                assert_eq!(entry & copied_flag, copied_flag);
                assert_eq!(entry & offset_mask, lay.data_offset + guest * cluster_size);
            } else {
                assert_eq!(entry, 0, "guest cluster {guest} should be unallocated");
            }
        }

        // Refcounts: metadata clusters 1, allocated data clusters 1, holes 0.
        let total_clusters = lay.total_size / cluster_size;
        for host in 0..total_clusters {
            let b = host / 32768;
            let idx = host % 32768;
            let off = lay.refcount_block_offset + b * cluster_size + idx * 2;
            let count = be_u16_at(&dst, off);
            let expected = if host < lay.data_cluster_start {
                1
            } else {
                let guest = host - lay.data_cluster_start;
                if guest < lay.clusters && (guest == 3 || guest == 20) {
                    1
                } else {
                    0
                }
            };
            assert_eq!(count, expected, "refcount host {host}");
        }

        // Round-trip via expander.
        let out = expand_qcow2(&dst, virtual_size, DEFAULT_CLUSTER_BITS);
        assert_eq!(out, raw);
    }

    #[test]
    fn all_zero_image_is_small() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = 4 * 1024 * 1024u64;
        let raw = vec![0u8; virtual_size as usize];
        let src = InMemory::with_data(raw.clone());
        let mut dst = InMemory::new(0).unwrap();
        convert_raw(&mut dst, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        let lay = layout(virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        assert_eq!(dst.size(), lay.data_offset);

        // All L2 entries zero.
        let l2_entries = cluster_size / 8;
        for guest in 0..lay.clusters {
            let l1_index = guest / l2_entries;
            let l2_off = lay.l2_offset + l1_index * cluster_size + (guest % l2_entries) * 8;
            let entry = be_u64_at(&dst, l2_off);
            assert_eq!(entry, 0, "guest {guest} should be zero");
        }

        // Refcounts for data clusters zero.
        let total_clusters = lay.total_size / cluster_size;
        for host in lay.data_cluster_start..total_clusters {
            let b = host / 32768;
            let idx = host % 32768;
            let count = be_u16_at(&dst, lay.refcount_block_offset + b * cluster_size + idx * 2);
            assert_eq!(count, 0, "host {host} should be zero");
        }

        let out = expand_qcow2(&dst, virtual_size, DEFAULT_CLUSTER_BITS);
        assert_eq!(out, raw);
    }

    #[test]
    fn thin_round_trip() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = 20 * 1024 * 1024u64;
        let mut raw = vec![0u8; virtual_size as usize];
        // Scatter data at cluster edges to exercise boundary handling.
        raw[0] = 0x11;
        raw[cluster_size as usize - 1] = 0x22;
        raw[cluster_size as usize] = 0x33;
        raw[2 * cluster_size as usize + 100] = 0x44;
        raw[virtual_size as usize - 1] = 0x55;
        let src = InMemory::with_data(raw.clone());
        let mut dst = InMemory::new(0).unwrap();
        convert_raw(&mut dst, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        let out = expand_qcow2(&dst, virtual_size, DEFAULT_CLUSTER_BITS);
        assert_eq!(out, raw);
    }

    #[test]
    fn refcount_growth_past_first_block() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = 5 * 1024 * 1024 * 1024u64;
        let lay = layout(virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        assert_eq!(lay.refcount_blocks, 3);

        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("src.raw");
        let dst_path = dir.path().join("dst.qcow2");
        let mut src = SparseFile::create(&src_path, virtual_size).unwrap();
        // Allocate a couple clusters at the start to force non-zero data.
        let cluster0 = vec![0xAAu8; cluster_size as usize];
        src.write_at(0, &cluster0).unwrap();
        let cluster1 = vec![0xBBu8; cluster_size as usize];
        src.write_at(cluster_size, &cluster1).unwrap();

        let mut dst = SparseFile::create(&dst_path, 0).unwrap();
        convert_raw(&mut dst, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap();

        // Refcount table carries three live block offsets.
        for i in 0..lay.refcount_blocks {
            let entry = be_u64_at(&dst, lay.refcount_table_offset + i * 8);
            assert_eq!(
                entry,
                lay.refcount_block_offset + i * cluster_size,
                "refcount table {i}"
            );
        }
        // Remaining entries zero.
        let table_entries = cluster_size / 8;
        for i in lay.refcount_blocks..table_entries {
            let entry = be_u64_at(&dst, lay.refcount_table_offset + i * 8);
            assert_eq!(entry, 0, "refcount table {i} should be zero");
        }

        // File stays small because most clusters are zero.
        let expected_min = lay.data_offset + 2 * cluster_size;
        assert_eq!(dst.size(), expected_min);
        // Still far smaller than the virtual size.
        assert!(dst.size() < virtual_size);
    }

    #[test]
    fn refcount_layout_at_cluster_bits_9() {
        let cluster_bits = 9;
        let cluster_size = 1u64 << cluster_bits;
        let virtual_size = 300 * cluster_size;
        let mut raw = vec![0u8; virtual_size as usize];
        let data_clusters = [0u64, 7, 200, 299];
        for &c in &data_clusters {
            raw[(c * cluster_size) as usize..((c + 1) * cluster_size) as usize].fill(0x9C);
        }
        let src = InMemory::with_data(raw.clone());
        let mut dst = InMemory::new(0).unwrap();
        convert_raw(&mut dst, &src, virtual_size, cluster_bits).unwrap();
        let lay = layout(virtual_size, cluster_bits).unwrap();

        // A 512-byte refcount block holds 256 entries, so the 310 host
        // clusters need two blocks.
        let refcounts_per_block = cluster_size / 2;
        assert_eq!(refcounts_per_block, 256);
        assert_eq!(lay.refcount_blocks, 2);
        assert_eq!(lay.refcount_table_clusters, 1);
        assert_eq!(dst.size(), lay.total_size);

        // Refcount table: two live block offsets, the rest zero.
        let table_entries = cluster_size / 8;
        for i in 0..table_entries {
            let entry = be_u64_at(&dst, lay.refcount_table_offset + i * 8);
            let want = if i < lay.refcount_blocks {
                lay.refcount_block_offset + i * cluster_size
            } else {
                0
            };
            assert_eq!(entry, want, "refcount table entry {i}");
        }

        // Refcount blocks: metadata clusters and the data clusters carry 1,
        // holes carry 0.
        let total_clusters = lay.total_size / cluster_size;
        for host in 0..total_clusters {
            let b = host / refcounts_per_block;
            let idx = host % refcounts_per_block;
            let off = lay.refcount_block_offset + b * cluster_size + idx * 2;
            let count = be_u16_at(&dst, off);
            let expected = if host < lay.data_cluster_start {
                1
            } else {
                let guest = host - lay.data_cluster_start;
                if guest < lay.clusters && data_clusters.contains(&guest) {
                    1
                } else {
                    0
                }
            };
            assert_eq!(count, expected, "refcount for host cluster {host}");
        }

        // Read back through the reader.
        let reader = crate::read::Qcow2Reader::open(dst).unwrap();
        assert_eq!(reader.virtual_size(), virtual_size);
        let mut out = vec![0u8; virtual_size as usize];
        reader.read_at(0, &mut out).unwrap();
        assert_eq!(out, raw);
    }

    #[test]
    fn short_source_fails_cleanly() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = 2 * cluster_size;
        let raw = vec![0xFFu8; cluster_size as usize];
        let src = InMemory::with_data(raw);
        let mut dst = InMemory::new(0).unwrap();
        let err = convert_raw(&mut dst, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap_err();
        match err {
            crate::Qcow2Error::SourceTooShort { needed, available } => {
                assert_eq!(needed, virtual_size);
                assert_eq!(available, cluster_size);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

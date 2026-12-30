//! The qcow2 reader.
//!
//! This module is public verification API. Its consumers are the
//! pipeline integration tests in `naedoko/tests/{e2e,emit}` and the
//! crate's fuzz reader. The `pub` on its items is deliberate and not a
//! demotion candidate.

use crate::{HEADER_SIZE, MAGIC, Qcow2Error, VERSION, layout, oom, to_usize};
use naedoko_block::BlockDevice;
use std::io::{self, Read};

const COMPRESSED_FLAG: u64 = 1u64 << 62;
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const SECTOR_SIZE: u64 = 512;

/// Reads a qcow2 v2 image through a [`BlockDevice`].
///
/// Validates the header and L1 table at open time; L2 entries load on demand
/// so a hostile header cannot force a per-cluster allocation.
///
/// Public verification API consumed by `naedoko/tests/{e2e,emit}` and
/// the crate's fuzz reader.
pub struct Qcow2Reader<B: BlockDevice> {
    src: B,
    virtual_size: u64,
    cluster_bits: u32,
    cluster_size: u64,
    l1_table: Vec<u64>,
    l2_entries_per_cluster: u64,
    file_size: u64,
}

impl<B: BlockDevice> Qcow2Reader<B> {
    /// Validates the header and the L1 table against the device size.
    ///
    /// L2 entries load on demand; nothing is preallocated per cluster.
    ///
    /// The reader accepts only the exact layout naedoko's writer emits.
    /// The header's L1 size and offset and its refcount table placement
    /// must match the layout recomputed from the virtual size and the
    /// cluster bits. A file with a different but in-bounds placement
    /// fails with [`Qcow2Error::L1TableOutOfRange`] or
    /// [`Qcow2Error::RefcountTableOutOfRange`].
    ///
    /// Public verification API consumed by `naedoko/tests/{e2e,emit}` and
    /// the crate's fuzz reader.
    pub fn open(src: B) -> Result<Self, Qcow2Error> {
        let file_size = src.size();
        if file_size < HEADER_SIZE {
            return Err(Qcow2Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "qcow2 too short",
            )));
        }
        let mut header = [0u8; HEADER_SIZE as usize];
        src.read_at(0, &mut header).map_err(Qcow2Error::Io)?;

        if header[0..4] != MAGIC {
            let mut found = [0u8; 4];
            found.copy_from_slice(&header[0..4]);
            return Err(Qcow2Error::BadMagic { found });
        }

        let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if version != VERSION {
            return Err(Qcow2Error::UnsupportedVersion { version });
        }

        let cluster_bits = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
        let virtual_size = u64::from_be_bytes([
            header[24], header[25], header[26], header[27], header[28], header[29], header[30],
            header[31],
        ]);

        // Validate cluster bits and virtual size via layout; this also
        // rejects zero and >2^62.
        let lay = layout(virtual_size, cluster_bits)?;

        let l1_size = u32::from_be_bytes([header[36], header[37], header[38], header[39]]) as u64;
        let l1_offset = u64::from_be_bytes([
            header[40], header[41], header[42], header[43], header[44], header[45], header[46],
            header[47],
        ]);
        let refcount_table_offset = u64::from_be_bytes([
            header[48], header[49], header[50], header[51], header[52], header[53], header[54],
            header[55],
        ]);
        let refcount_table_clusters =
            u32::from_be_bytes([header[56], header[57], header[58], header[59]]) as u64;

        // Hostile header check: header placement must match recomputed layout.
        // If the header lies about L1 size/offset, reject without allocating
        // per-cluster state.
        if l1_size != lay.l1_size || l1_offset != lay.l1_offset {
            return Err(Qcow2Error::L1TableOutOfRange {
                offset: l1_offset,
                file_size,
            });
        }
        if refcount_table_offset != lay.refcount_table_offset
            || refcount_table_clusters != lay.refcount_table_clusters
        {
            return Err(Qcow2Error::RefcountTableOutOfRange {
                offset: refcount_table_offset,
                file_size,
            });
        }

        // Validate L1 table fits in file.
        let l1_bytes = l1_size
            .checked_mul(8)
            .ok_or(Qcow2Error::L1TableOutOfRange {
                offset: l1_offset,
                file_size,
            })?;
        let l1_end = l1_offset
            .checked_add(l1_bytes)
            .ok_or(Qcow2Error::L1TableOutOfRange {
                offset: l1_offset,
                file_size,
            })?;
        if l1_end > file_size {
            return Err(Qcow2Error::L1TableOutOfRange {
                offset: l1_offset,
                file_size,
            });
        }

        // Validate refcount table fits.
        let cluster_size = lay.cluster_size;
        let refcount_bytes = refcount_table_clusters.checked_mul(cluster_size).ok_or(
            Qcow2Error::RefcountTableOutOfRange {
                offset: refcount_table_offset,
                file_size,
            },
        )?;
        let refcount_end = refcount_table_offset.checked_add(refcount_bytes).ok_or(
            Qcow2Error::RefcountTableOutOfRange {
                offset: refcount_table_offset,
                file_size,
            },
        )?;
        if refcount_end > file_size {
            return Err(Qcow2Error::RefcountTableOutOfRange {
                offset: refcount_table_offset,
                file_size,
            });
        }

        // Read L1 table.
        let l1_size_usize = to_usize(l1_size, "l1 table")?;
        let _l1_bytes_usize = to_usize(l1_bytes, "l1 table")?;
        let mut l1_table = Vec::new();
        l1_table
            .try_reserve(l1_size_usize)
            .map_err(|e| oom("l1 table", e))?;
        l1_table.resize(l1_size_usize, 0);
        if !l1_table.is_empty() {
            let mut buf = [0u8; 8];
            for (idx, entry) in l1_table.iter_mut().enumerate() {
                let off = l1_offset + (idx as u64) * 8;
                src.read_at(off, &mut buf).map_err(Qcow2Error::Io)?;
                *entry = u64::from_be_bytes(buf);
            }
            for &entry in &l1_table {
                let masked = entry & OFFSET_MASK;
                if masked != 0 {
                    if let Some(end) = masked.checked_add(cluster_size) {
                        if end > file_size {
                            return Err(Qcow2Error::L2TableOutOfRange {
                                offset: masked,
                                file_size,
                            });
                        }
                    } else {
                        return Err(Qcow2Error::L2TableOutOfRange {
                            offset: masked,
                            file_size,
                        });
                    }
                }
            }
        }

        let l2_entries_per_cluster = cluster_size / 8;

        Ok(Self {
            src,
            virtual_size,
            cluster_bits,
            cluster_size,
            l1_table,
            l2_entries_per_cluster,
            file_size,
        })
    }

    /// Returns the virtual size of the guest disk in bytes.
    ///
    /// Public verification API consumed by `naedoko/tests/{e2e,emit}` and
    /// the crate's fuzz reader alongside [`Qcow2Reader::open`].
    pub fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    fn read_segment(&self, seg: &mut [u8], cluster_index: u64, in_cluster: u64) -> io::Result<()> {
        let l1_index = cluster_index / self.l2_entries_per_cluster;
        let l2_index = cluster_index % self.l2_entries_per_cluster;

        if l1_index >= self.l1_table.len() as u64 {
            seg.fill(0);
            return Ok(());
        }
        let l1_entry = self.l1_table[l1_index as usize];
        let l2_table_offset = l1_entry & OFFSET_MASK;
        if l2_table_offset == 0 {
            seg.fill(0);
            return Ok(());
        }
        // Validate L2 table still within file (defensive, already checked at open).
        if let Some(end) = l2_table_offset.checked_add(self.cluster_size) {
            if end > self.file_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "L2 table at {l2_table_offset} past file size {}",
                        self.file_size
                    ),
                ));
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "L2 offset overflow",
            ));
        }

        let l2_index_bytes = l2_index
            .checked_mul(8)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "l2 index overflow"))?;
        let l2_entry_offset = l2_table_offset.checked_add(l2_index_bytes).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "l2 entry offset overflow")
        })?;
        if l2_entry_offset + 8 > l2_table_offset + self.cluster_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "L2 entry out of bounds",
            ));
        }
        let mut entry_buf = [0u8; 8];
        self.src.read_at(l2_entry_offset, &mut entry_buf)?;
        let e = u64::from_be_bytes(entry_buf);
        if e == 0 {
            seg.fill(0);
            return Ok(());
        }
        if e & COMPRESSED_FLAG != 0 {
            let mut cluster_buf = vec![0u8; self.cluster_size as usize];
            self.decompress_cluster(&mut cluster_buf, e, cluster_index)
                .map_err(qcow2_error_to_io)?;
            let start = in_cluster as usize;
            let end = start + seg.len();
            seg.copy_from_slice(&cluster_buf[start..end]);
            return Ok(());
        }
        let data_offset = e & OFFSET_MASK;
        let phys_offset = data_offset
            .checked_add(in_cluster)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "data offset overflow"))?;
        if let Some(end) = phys_offset.checked_add(seg.len() as u64) {
            if end > self.file_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("data cluster {cluster_index} out of bounds"),
                ));
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "data read overflow",
            ));
        }
        self.src.read_at(phys_offset, seg)?;
        Ok(())
    }

    fn decompress_cluster(
        &self,
        dst: &mut [u8],
        e: u64,
        cluster_index: u64,
    ) -> Result<(), Qcow2Error> {
        let (offset, end) = compressed_span(e, self.cluster_bits).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("compressed cluster {cluster_index} span overflow"),
            )
        })?;
        if end > self.file_size || offset > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("compressed cluster {cluster_index} out of bounds"),
            )
            .into());
        }
        let span_len = (end - offset) as usize;
        let mut compressed = vec![0u8; span_len];
        self.src.read_at(offset, &mut compressed).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("read compressed cluster {cluster_index}: {err}"),
            )
        })?;
        let mut decoder = flate2::read::DeflateDecoder::new(&compressed[..]);
        decoder
            .read_exact(dst)
            .map_err(|_| Qcow2Error::CompressedClusterCorrupt {
                cluster: cluster_index,
            })?;
        Ok(())
    }
}

/// Carries a read-path `Qcow2Error` through the `io::Error` the
/// `BlockDevice` trait returns: `Io` passes through unchanged, other
/// variants ride inside an `InvalidData` error.
fn qcow2_error_to_io(err: Qcow2Error) -> io::Error {
    match err {
        Qcow2Error::Io(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

impl<B: BlockDevice> BlockDevice for Qcow2Reader<B> {
    fn size(&self) -> u64 {
        self.virtual_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "offset plus length overflows u64",
            )
        })?;
        if end > self.virtual_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("read of bytes {offset}..{end} lies past the end of the device"),
            ));
        }
        let mut cur = offset;
        while cur < end {
            let cluster_index = cur / self.cluster_size;
            let in_cluster = cur % self.cluster_size;
            let cluster_end = (cluster_index + 1)
                .checked_mul(self.cluster_size)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "cluster end overflow")
                })?;
            let seg_end = cluster_end.min(end);
            let seg_len = (seg_end - cur) as usize;
            let buf_off = (cur - offset) as usize;
            let seg = &mut buf[buf_off..buf_off + seg_len];
            self.read_segment(seg, cluster_index, in_cluster)?;
            cur = seg_end;
        }
        Ok(())
    }

    fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Qcow2Reader is read-only",
        ))
    }
}

/// Decodes a compressed-cluster descriptor.
///
/// Returns the byte offset of the deflate stream and the end of the
/// sector-granular span. Mirrors `compressedSpan` in `internal/disk/qcow2.go`.
///
/// The span is capped at `(cluster_size / 512 + 1)` sectors of 512 bytes,
/// so at most `cluster_bits = 22` gives about 8 MiB per compressed-cluster
/// read, and the span is additionally bounded by the file size check.
fn compressed_span(entry: u64, cluster_bits: u32) -> Option<(u64, u64)> {
    let x = 62u32.checked_sub(cluster_bits.checked_sub(8)?)?;
    let x_u64 = x as u64;
    let mask = (1u64.checked_shl(x)?).checked_sub(1)?;
    let offset = entry & mask;
    let sectors = (entry >> x_u64) & ((1u64.checked_shl(62 - x)?).checked_sub(1)?);
    let base = offset & !(SECTOR_SIZE - 1);
    let end = base.checked_add((sectors + 1).checked_mul(SECTOR_SIZE)?)?;
    Some((offset, end))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::Qcow2Reader;
    use super::compressed_span;
    use crate::DEFAULT_CLUSTER_BITS;
    use naedoko_block::BlockDevice;
    use naedoko_testutil::InMemory;

    #[test]
    fn rejects_bad_magic() {
        // Pad to header size so magic check runs, not the short check.
        let mut data = vec![0u8; 100];
        data[0..4].copy_from_slice(b"bad!");
        let dev = InMemory::with_data(data);
        let err = match Qcow2Reader::open(dev) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        match err {
            crate::Qcow2Error::BadMagic { found } => {
                assert_eq!(&found, b"bad!");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_too_short() {
        let data = vec![b'Q', b'F', b'I', 0xfb, 0, 0, 0, 0];
        let dev = InMemory::with_data(data);
        let err = match Qcow2Reader::open(dev) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        match err {
            crate::Qcow2Error::Io(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn reader_read_at() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = 5 * cluster_size + 1;
        let mut raw = vec![0u8; virtual_size as usize];
        raw[..cluster_size as usize].fill(0xA1);
        raw[2 * cluster_size as usize..3 * cluster_size as usize].fill(0xB2);
        raw[4 * cluster_size as usize..5 * cluster_size as usize].fill(0xC3);
        let last = raw.len() - 1;
        raw[last] = 0x5A;

        let src = InMemory::with_data(raw.clone());
        let mut qcow2 = InMemory::new(0).unwrap();
        crate::write::convert_raw(&mut qcow2, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        let reader = Qcow2Reader::open(qcow2).unwrap();
        assert_eq!(reader.virtual_size(), virtual_size);
        assert_eq!(reader.size(), virtual_size);

        struct ReadCase {
            name: &'static str,
            off: u64,
            len: usize,
        }
        let cases = [
            ReadCase {
                name: "start",
                off: 0,
                len: 512,
            },
            ReadCase {
                name: "middle of hole",
                off: cluster_size + 17,
                len: 1000,
            },
            ReadCase {
                name: "last 512 bytes",
                off: virtual_size - 512,
                len: 512,
            },
            ReadCase {
                name: "spanning cluster boundary",
                off: 2 * cluster_size - 100,
                len: 200,
            },
            ReadCase {
                name: "spanning into partial last cluster",
                off: 5 * cluster_size - 5,
                len: 6,
            },
            ReadCase {
                name: "inside unallocated hole",
                off: 3 * cluster_size + 111,
                len: 512,
            },
            ReadCase {
                name: "whole image",
                off: 0,
                len: virtual_size as usize,
            },
        ];
        for tc in &cases {
            let mut buf = vec![0xA5u8; tc.len];
            reader.read_at(tc.off, &mut buf).unwrap();
            let want = &raw[tc.off as usize..tc.off as usize + tc.len];
            assert_eq!(buf, want, "case {}", tc.name);
        }

        // Reads past virtual size error per BlockDevice contract.
        let mut buf = vec![0xA5u8; 512];
        let err = reader.read_at(virtual_size - 10, &mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        let err2 = reader.read_at(virtual_size, &mut buf).unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::UnexpectedEof);
        // Zero-length read at end is ok.
        let mut empty: [u8; 0] = [];
        reader.read_at(virtual_size, &mut empty).unwrap();
        reader.read_at(virtual_size + 100, &mut empty).unwrap();
    }

    #[test]
    fn compressed_cluster() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = 3 * cluster_size;
        let mut raw = vec![0u8; virtual_size as usize];
        let payload = b"compressed payload\n";
        for i in 0..cluster_size as usize {
            raw[i] = payload[i % payload.len()];
        }
        raw[2 * cluster_size as usize..].fill(0xD4);

        let src = InMemory::with_data(raw.clone());
        let mut qcow2 = InMemory::new(0).unwrap();
        crate::write::convert_raw(&mut qcow2, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        let lay = crate::layout(virtual_size, DEFAULT_CLUSTER_BITS).unwrap();

        let mut orig_cluster = vec![0u8; cluster_size as usize];
        qcow2.read_at(lay.data_offset, &mut orig_cluster).unwrap();
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write;
        encoder.write_all(&orig_cluster).unwrap();
        let compressed = encoder.finish().unwrap();
        qcow2.write_at(lay.data_offset, &compressed).unwrap();

        let x = 62 - (DEFAULT_CLUSTER_BITS - 8);
        debug_assert!(x < 64);
        let sectors = (compressed.len() as u64).div_ceil(512);
        let sectors = if sectors == 0 { 1 } else { sectors };
        let mask = 1u64.checked_shl(x).unwrap().checked_sub(1).unwrap();
        let entry = (lay.data_offset & mask)
            | (sectors - 1).checked_shl(x).unwrap()
            | 1u64.checked_shl(62).unwrap();
        let be = entry.to_be_bytes();
        qcow2.write_at(lay.l2_offset, &be).unwrap();

        // Validate compressed_span math matches Go.
        let (off, end) = compressed_span(entry, DEFAULT_CLUSTER_BITS).unwrap();
        assert_eq!(off, lay.data_offset);
        assert!(end >= off + compressed.len() as u64);
        assert_eq!(end % 512, 0);

        let reader = Qcow2Reader::open(qcow2).unwrap();
        // Full image via BlockDevice.
        let mut out = vec![0u8; virtual_size as usize];
        reader.read_at(0, &mut out).unwrap();
        assert_eq!(out, raw);

        // Read spanning compressed cluster, hole, and standard cluster.
        let mut buf = vec![0xA5u8; cluster_size as usize + 64];
        reader.read_at(cluster_size - 32, &mut buf).unwrap();
        let want = &raw[cluster_size as usize - 32..2 * cluster_size as usize + 32];
        assert_eq!(buf, want);

        // The compressed cluster itself, byte for byte.
        let mut buf2 = vec![0xA5u8; cluster_size as usize];
        reader.read_at(0, &mut buf2).unwrap();
        assert_eq!(buf2, raw[..cluster_size as usize]);
    }

    #[test]
    fn corrupt_compressed_cluster_reports_pinned_variant() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let virtual_size = cluster_size;
        let mut raw = vec![0u8; virtual_size as usize];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let src = InMemory::with_data(raw);
        let mut qcow2 = InMemory::new(0).unwrap();
        crate::write::convert_raw(&mut qcow2, &src, virtual_size, DEFAULT_CLUSTER_BITS).unwrap();
        let lay = crate::layout(virtual_size, DEFAULT_CLUSTER_BITS).unwrap();

        // Overwrite the stored cluster with bytes that no deflate stream
        // can start with.
        let garbage = vec![0xFFu8; cluster_size as usize];
        qcow2.write_at(lay.data_offset, &garbage).unwrap();

        let x = 62 - (DEFAULT_CLUSTER_BITS - 8);
        let sectors = (garbage.len() as u64).div_ceil(512);
        let mask = 1u64.checked_shl(x).unwrap().checked_sub(1).unwrap();
        let entry = (lay.data_offset & mask)
            | (sectors - 1).checked_shl(x).unwrap()
            | 1u64.checked_shl(62).unwrap();
        qcow2.write_at(lay.l2_offset, &entry.to_be_bytes()).unwrap();

        let reader = Qcow2Reader::open(qcow2).unwrap();
        let mut buf = vec![0u8; cluster_size as usize];
        let err = reader.read_at(0, &mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let inner = err.into_inner().expect("custom error payload");
        match inner
            .downcast_ref::<crate::Qcow2Error>()
            .expect("Qcow2Error payload")
        {
            crate::Qcow2Error::CompressedClusterCorrupt { cluster } => {
                assert_eq!(*cluster, 0);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn round_trips() {
        for &virtual_size in &[65536u64, 65537, 131072, 196608, 2 * 1024 * 1024] {
            let mut raw = vec![0u8; virtual_size as usize];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = (i * 7 + 13) as u8;
            }
            // Make some holes: zero out every third cluster
            let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
            for c in (0..raw.len() as u64).step_by((cluster_size * 3) as usize) {
                let end = (c + cluster_size).min(virtual_size) as usize;
                raw[c as usize..end].fill(0);
            }
            let src = InMemory::with_data(raw.clone());
            let mut qcow2 = InMemory::new(0).unwrap();
            crate::write::convert_raw(&mut qcow2, &src, virtual_size, DEFAULT_CLUSTER_BITS)
                .unwrap();
            let reader = Qcow2Reader::open(qcow2).unwrap();
            assert_eq!(reader.virtual_size(), virtual_size);
            let mut out = vec![0u8; virtual_size as usize];
            reader.read_at(0, &mut out).unwrap();
            assert_eq!(out, raw, "mismatch for size {virtual_size}");
            // Also test unaligned chunked reads.
            let mut out2 = vec![0u8; virtual_size as usize];
            let mut off = 0u64;
            while off < virtual_size {
                let step = 1000.min((virtual_size - off) as usize);
                reader
                    .read_at(off, &mut out2[off as usize..off as usize + step])
                    .unwrap();
                off += step as u64;
            }
            assert_eq!(out2, raw);
        }
    }

    #[test]
    fn round_trip_fuzz_seeds() {
        let mut state = 42u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };
        for &size in &[
            65536u64,
            65537,
            131072,
            196608,
            20 * 1024 * 1024,
            20 * 1024 * 1024 + 1,
        ] {
            let mut raw = vec![0u8; size as usize];
            for b in &mut raw {
                *b = next();
            }
            let src = InMemory::with_data(raw.clone());
            let mut qcow2 = InMemory::new(0).unwrap();
            crate::write::convert_raw(&mut qcow2, &src, size, DEFAULT_CLUSTER_BITS).unwrap();
            let reader = Qcow2Reader::open(qcow2).unwrap();
            let mut out = vec![0u8; size as usize];
            reader.read_at(0, &mut out).unwrap();
            assert_eq!(out, raw, "mismatch for size {size}");
        }
    }

    #[test]
    fn hostile_header_rejected() {
        let file_size = 4096u64;
        let cluster_bits = DEFAULT_CLUSTER_BITS;
        let virtual_size = 1u64 << 60;
        let mut header = [0u8; 72];
        header[0..4].copy_from_slice(&crate::MAGIC);
        header[4..8].copy_from_slice(&2u32.to_be_bytes());
        header[20..24].copy_from_slice(&cluster_bits.to_be_bytes());
        header[24..32].copy_from_slice(&virtual_size.to_be_bytes());
        let lay = crate::layout(virtual_size, cluster_bits).unwrap();
        header[36..40].copy_from_slice(&(lay.l1_size as u32).to_be_bytes());
        header[40..48].copy_from_slice(&lay.l1_offset.to_be_bytes());
        header[48..56].copy_from_slice(&lay.refcount_table_offset.to_be_bytes());
        header[56..60].copy_from_slice(&(lay.refcount_table_clusters as u32).to_be_bytes());
        let mut data = vec![0u8; file_size as usize];
        data[0..72].copy_from_slice(&header);
        let dev = InMemory::with_data(data);
        let err = match Qcow2Reader::open(dev) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        assert!(
            matches!(err, crate::Qcow2Error::L1TableOutOfRange { .. }),
            "expected L1TableOutOfRange, got {err:?}"
        );
    }
}

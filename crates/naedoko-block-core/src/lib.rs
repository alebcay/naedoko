//! The block-device trait for the naedoko disk writers.
//!
//! This crate holds the [`BlockDevice`] trait that the format crates use to
//! read and write disk images. It is a minimal, `no_std`-compatible seam
//! that the production block device ([`naedoko_block::SparseFile`]) and the
//! in-memory test device ([`naedoko_testutil::InMemory`]) both implement.

use std::io;

/// A random-access block device.
///
/// A device is a byte sequence with a size. Reads and writes cover a
/// complete range: they fill the whole buffer or fail.
pub trait BlockDevice {
    /// Returns the size of the device in bytes.
    fn size(&self) -> u64;

    /// Reads exactly `buf.len()` bytes at `offset` into `buf`.
    ///
    /// The read fails when any part of the range lies past the end of
    /// the device, or when the end offset does not fit in a `u64`.
    /// A zero-length read is a no-op: it returns `Ok(())` without
    /// checking the offset.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Writes exactly `buf.len()` bytes at `offset` from `buf`.
    ///
    /// A write past the end extends the device. The gap between the old
    /// end and the written range reads as zero bytes. The write fails
    /// when the end offset does not fit in a `u64`. A zero-length write
    /// is a no-op: it returns `Ok(())` without checking the offset, and
    /// it never extends the device.
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()>;
}

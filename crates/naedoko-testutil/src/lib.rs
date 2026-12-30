//! Memory-backed block device for tests and fuzz targets.
//!
//! This crate is a dev-only seam: it holds the in-memory [`BlockDevice`]
//! that the workspace's tests and fuzz targets use to exercise the format
//! writers and readers without touching the host filesystem. Production code
//! uses [`naedoko_block::SparseFile`], which stores the image in a sparse
//! host file and backs the produced disk images.

use std::collections::TryReserveError;
use std::io;

use naedoko_block_core::BlockDevice;

/// A memory-backed block device for tests and fuzz targets.
///
/// This is a dev-only seam: production code uses [`naedoko_block::SparseFile`],
/// which stores the image in a sparse host file. `InMemory` keeps the whole
/// image in a `Vec<u8>` so tests and fuzz targets can run without touching
/// the host filesystem.
pub struct InMemory {
    data: Vec<u8>,
}

impl InMemory {
    /// Creates a device of `size` bytes.
    ///
    /// Fails with [`io::ErrorKind::InvalidInput`] when `size` does not fit
    /// in a `usize`, and with [`io::ErrorKind::OutOfMemory`] when the
    /// allocation cannot be reserved.
    pub fn new(size: u64) -> io::Result<InMemory> {
        let n = usize_from_u64(size)?;
        let mut data = Vec::new();
        data.try_reserve(n).map_err(allocation_error)?;
        data.resize(n, 0);
        Ok(InMemory { data })
    }

    /// Creates a device that holds `data`.
    pub fn with_data(data: Vec<u8>) -> InMemory {
        InMemory { data }
    }
}

impl BlockDevice for InMemory {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = read_end(self.size(), offset, buf.len())?;
        let start = usize_from_u64(offset)?;
        let end = usize_from_u64(end)?;
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = range_end(offset, buf.len())?;
        let start = usize_from_u64(offset)?;
        let end_usize = usize_from_u64(end)?;
        if end > self.size() {
            let additional = end_usize - self.data.len();
            self.data
                .try_reserve(additional)
                .map_err(allocation_error)?;
            self.data.resize(end_usize, 0);
        }
        self.data[start..end_usize].copy_from_slice(buf);
        Ok(())
    }
}

/// Returns the exclusive end of the byte range at `offset` that spans
/// `len` bytes, or an error when that end does not fit in a `u64`.
fn range_end(offset: u64, len: usize) -> io::Result<u64> {
    offset.checked_add(len as u64).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "offset plus length overflows u64",
        )
    })
}

fn usize_from_u64(value: u64) -> io::Result<usize> {
    usize::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "device size does not fit the platform",
        )
    })
}

fn allocation_error(err: TryReserveError) -> io::Error {
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        format!("device allocation failed: {err}"),
    )
}

fn read_past_end(offset: u64, end: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!("read of bytes {offset}..{end} lies past the end of the device"),
    )
}

fn read_end(size: u64, offset: u64, len: usize) -> io::Result<u64> {
    let end = range_end(offset, len)?;
    if end > size {
        return Err(read_past_end(offset, end));
    }
    Ok(end)
}

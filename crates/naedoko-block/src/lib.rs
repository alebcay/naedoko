//! The block-device abstraction for the naedoko disk writers.
//!
//! Every format crate reads and writes a disk image through a
//! [`BlockDevice`]. [`SparseFile`] stores the image in a host file
//! and backs the produced disk images.

/// Seekable cursor over a [`BlockDevice`].
pub(crate) mod cursor;

pub use cursor::BlockCursor;

use std::io::{self, Read, Seek, SeekFrom, Write};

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

/// A [`BlockDevice`] that a sparse host file backs.
///
/// Unwritten ranges of the file are holes: they read as zero bytes
/// and consume no disk space. A write past the end grows the file.
pub struct SparseFile {
    file: std::fs::File,
    size: u64,
}

impl SparseFile {
    /// Creates (or truncates) the file at `path` with the given size.
    pub fn create(path: &std::path::Path, size: u64) -> io::Result<SparseFile> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.set_len(size)?;
        Ok(SparseFile { file, size })
    }
}

impl BlockDevice for SparseFile {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        read_end(self.size, offset, buf.len())?;
        // The file offset lives in the kernel, and std implements
        // Read and Seek for &File, so reading needs no exclusive borrow.
        let mut file = &self.file;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = range_end(offset, buf.len())?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        if end > self.size {
            self.size = end;
        }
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

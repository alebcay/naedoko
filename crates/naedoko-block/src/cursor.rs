//! A seekable cursor over a [`BlockDevice`].
//!
//! [`BlockCursor`] bridges the [`BlockDevice`] random-access interface to
//! the standard [`Read`], [`Write`] and [`Seek`] traits that
//! [`gptman`](https://docs.rs/gptman) expects. The device size governs:
//! a seek past the end is allowed, but a subsequent read returns `0`
//! and a subsequent write past the end fails with [`io::ErrorKind::WriteZero`]
//! and does not extend the device.

use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::BlockDevice;

/// A cursor that implements [`Read`], [`Write`] and [`Seek`] over a
/// borrowed [`BlockDevice`].
///
/// The cursor holds a mutable borrow of the device and a position. Seek
/// past the end of the device is allowed, mirroring a sparse file, but
/// reads past the end return `0` and writes past the end fail with
/// [`io::ErrorKind::WriteZero`].
pub struct BlockCursor<'a, D: BlockDevice + ?Sized = dyn BlockDevice> {
    /// The borrowed device.
    pub(crate) dev: &'a mut D,
    pos: u64,
}

impl<'a, D: BlockDevice + ?Sized> BlockCursor<'a, D> {
    /// Creates a cursor at position `0` over `dev`.
    pub fn new(dev: &'a mut D) -> Self {
        Self { dev, pos: 0 }
    }
}

impl<D: BlockDevice + ?Sized> Read for BlockCursor<'_, D> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(available) = remaining(self.pos, self.dev.size()) else {
            return Ok(0);
        };
        let n = clamped_len(buf.len(), available);
        self.dev.read_at(self.pos, &mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<D: BlockDevice + ?Sized> Write for BlockCursor<'_, D> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(available) = remaining(self.pos, self.dev.size()) else {
            return Err(write_zero_error());
        };
        let n = clamped_len(buf.len(), available);
        self.dev.write_at(self.pos, &buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<D: BlockDevice + ?Sized> Seek for BlockCursor<'_, D> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let size = self.dev.size();
        let new_pos: i128 = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => size as i128 + n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
        };
        if new_pos < 0 {
            return Err(invalid_input("seek to negative position"));
        }
        if new_pos > u64::MAX as i128 {
            return Err(invalid_input("seek position overflow"));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}

fn remaining(pos: u64, size: u64) -> Option<u64> {
    if pos >= size { None } else { Some(size - pos) }
}

fn clamped_len(buf_len: usize, available: u64) -> usize {
    // `buf_len as u64` is lossless because `usize` fits in `u64`; the min
    // clamps the operation to what remains in the device.
    std::cmp::min(buf_len as u64, available) as usize
}

fn write_zero_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::WriteZero,
        "write past the end of the device",
    )
}

fn invalid_input(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::InMemory;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn seek_and_read_write_round_trip() {
        let mut dev = InMemory::new(1024).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.write_all(b"hello ").unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 6);
        cursor.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = [0u8; 6];
        cursor.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello ");
        // read_at via device still holds data
        let mut check = [0u8; 6];
        cursor.dev.read_at(0, &mut check).unwrap();
        assert_eq!(&check, b"hello ");
    }

    #[test]
    fn seek_current_and_end() {
        let mut dev = InMemory::new(100).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(10)).unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 10);
        cursor.seek(SeekFrom::Current(5)).unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 15);
        cursor.seek(SeekFrom::Current(-3)).unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 12);
        cursor.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 100);
        cursor.seek(SeekFrom::End(-10)).unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 90);
    }

    #[test]
    fn seek_negative_fails() {
        let mut dev = InMemory::new(100).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        let err = cursor.seek(SeekFrom::Current(-1)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err = cursor.seek(SeekFrom::End(-101)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // position unchanged after failed seek
        assert_eq!(cursor.stream_position().unwrap(), 0);
    }

    #[test]
    fn read_at_eof_returns_zero() {
        let mut dev = InMemory::new(10).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(10)).unwrap();
        let mut buf = [0xFFu8; 4];
        let n = cursor.read(&mut buf).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn read_partial_at_eof() {
        let mut dev = InMemory::with_data(vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(8)).unwrap();
        let mut buf = [0u8; 4];
        let n = cursor.read(&mut buf).unwrap();
        assert_eq!(n, 2);
        assert_eq!(&buf[..2], &[9, 10]);
        // next read at EOF returns 0
        let n = cursor.read(&mut buf).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn write_within_bounds() {
        let mut dev = InMemory::new(10).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        let n = cursor.write(b"abcd").unwrap();
        assert_eq!(n, 4);
        assert_eq!(cursor.stream_position().unwrap(), 4);
        let mut buf = [0u8; 4];
        dev.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"abcd");
        assert_eq!(dev.size(), 10);
    }

    #[test]
    fn write_truncates_at_eof() {
        let mut dev = InMemory::new(10).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(8)).unwrap();
        let n = cursor.write(b"abcd").unwrap();
        assert_eq!(n, 2);
        assert_eq!(cursor.stream_position().unwrap(), 10);
        assert_eq!(cursor.dev.size(), 10);
        let mut buf = [0u8; 2];
        cursor.dev.read_at(8, &mut buf).unwrap();
        assert_eq!(&buf, b"ab");
        // next write past EOF errors
        let err = cursor.write(b"xyz").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(cursor.dev.size(), 10);
    }

    #[test]
    fn seek_past_eof_then_read_returns_zero() {
        let mut dev = InMemory::new(10).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(20)).unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 20);
        let mut buf = [0u8; 4];
        let n = cursor.read(&mut buf).unwrap();
        assert_eq!(n, 0);
        assert_eq!(cursor.stream_position().unwrap(), 20);
    }

    #[test]
    fn seek_past_eof_then_write_extends_nothing() {
        let mut dev = InMemory::with_data(vec![0xAA; 10]);
        let original_size = dev.size();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(20)).unwrap();
        let err = cursor.write(b"hello").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(cursor.dev.size(), original_size);
        // position moved? write returns 0 but position stays at 20 per our impl
        // (no advance on zero write). Check size unchanged.
        assert_eq!(cursor.stream_position().unwrap(), 20);
        // content unchanged
        let mut buf = [0u8; 10];
        cursor.dev.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0xAA; 10]);
    }

    #[test]
    fn seek_past_eof_via_end_and_write() {
        let mut dev = InMemory::new(10).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::End(5)).unwrap();
        assert_eq!(cursor.stream_position().unwrap(), 15);
        let err = cursor.write(b"hi").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(cursor.dev.size(), 10);
    }

    #[test]
    fn empty_read_write_noop() {
        let mut dev = InMemory::new(10).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        // empty read at any position returns 0 without checking bounds
        cursor.seek(SeekFrom::Start(100)).unwrap();
        let n = cursor.read(&mut []).unwrap();
        assert_eq!(n, 0);
        let n = cursor.write(&[]).unwrap();
        assert_eq!(n, 0);
        assert_eq!(cursor.dev.size(), 10);
    }

    #[test]
    fn flush_is_ok() {
        let mut dev = InMemory::new(10).unwrap();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.flush().unwrap();
    }

    #[test]
    fn bounds_read_exact_past_eof_errors_via_truncation() {
        // read_exact should fail with UnexpectedEof when not enough bytes,
        // because read returns 0 at EOF and read_exact will error.
        let mut dev = InMemory::with_data(b"hi".to_vec());
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(1)).unwrap();
        let mut buf = [0u8; 2];
        // only 1 byte available, read returns 1
        let n = cursor.read(&mut buf).unwrap();
        assert_eq!(n, 1);
        // now at EOF, read_exact for 2 should error
        cursor.seek(SeekFrom::Start(0)).unwrap();
        let mut buf2 = [0u8; 5];
        let err = cursor.read_exact(&mut buf2).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn write_all_past_eof_errors() {
        let mut dev = InMemory::with_data(vec![0xAA; 10]);
        let original_size = dev.size();
        let mut cursor = BlockCursor::new(&mut dev);
        cursor.seek(SeekFrom::Start(10)).unwrap();
        let err = cursor.write_all(b"hello").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(cursor.dev.size(), original_size);
        let mut buf = [0u8; 10];
        cursor.dev.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0xAA; 10]);
    }
}

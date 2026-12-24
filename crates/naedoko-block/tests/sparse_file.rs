//! Tests for the sparse file block device.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io;

use naedoko_block::{BlockDevice, SparseFile};

#[test]
fn sparse_file_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let mut dev = SparseFile::create(&dir.path().join("image"), 16).unwrap();

    dev.write_at(3, &[0xA5; 4]).unwrap();

    let mut buf = [0u8; 4];
    dev.read_at(3, &mut buf).unwrap();
    assert_eq!(buf, [0xA5; 4]);

    // The write must not touch the bytes around it.
    let mut around = [0u8; 8];
    dev.read_at(0, &mut around).unwrap();
    assert_eq!(around, [0, 0, 0, 0xA5, 0xA5, 0xA5, 0xA5, 0]);
}

#[test]
fn hole_is_zero() {
    let dir = tempfile::tempdir().unwrap();
    let mut dev = SparseFile::create(&dir.path().join("image"), 2 << 20).unwrap();

    dev.write_at(1 << 20, &[0x42]).unwrap();

    // The head of the file is a hole: it reads as zeros.
    let mut head = [0xFF; 8];
    dev.read_at(0, &mut head).unwrap();
    assert_eq!(head, [0; 8]);

    // The written byte sits at its offset, and the range after it is
    // still a hole.
    let mut at = [0u8; 1];
    dev.read_at(1 << 20, &mut at).unwrap();
    assert_eq!(at, [0x42]);

    let mut after = [0xFF; 8];
    dev.read_at((1 << 20) + 1, &mut after).unwrap();
    assert_eq!(after, [0; 8]);
}

#[test]
fn length_matches_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let dev = SparseFile::create(&path, 1 << 20).unwrap();

    assert_eq!(dev.size(), 1 << 20);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 1 << 20);
}

#[test]
fn create_truncates_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    std::fs::write(&path, [0xFF; 4096]).unwrap();

    let dev = SparseFile::create(&path, 512).unwrap();

    assert_eq!(dev.size(), 512);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 512);

    let mut buf = [0xFF; 512];
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0; 512]);
}

#[test]
fn read_past_end_errors() {
    let dir = tempfile::tempdir().unwrap();
    let dev = SparseFile::create(&dir.path().join("image"), 8).unwrap();
    let mut buf = [0u8; 4];

    // The range starts inside the device but ends past it.
    assert_eq!(
        dev.read_at(6, &mut buf).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );

    // The range starts past the end.
    assert_eq!(
        dev.read_at(10, &mut buf).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );

    // The end offset does not fit in a u64.
    assert_eq!(
        dev.read_at(u64::MAX, &mut buf).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn write_extends_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let mut dev = SparseFile::create(&path, 4).unwrap();

    dev.write_at(8, &[0xA5; 2]).unwrap();

    assert_eq!(dev.size(), 10);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 10);

    // The gap between the old end and the write reads as zeros.
    let mut gap = [0xEE; 4];
    dev.read_at(4, &mut gap).unwrap();
    assert_eq!(gap, [0; 4]);

    let mut tail = [0u8; 2];
    dev.read_at(8, &mut tail).unwrap();
    assert_eq!(tail, [0xA5; 2]);

    // An offset whose end does not fit in a u64 must not wrap into a write.
    assert_eq!(
        dev.write_at(u64::MAX, &[0xA5]).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(dev.size(), 10);
}

#[test]
fn zero_length_ops_are_noops() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let mut dev = SparseFile::create(&path, 4).unwrap();

    // Zero-length reads and writes succeed at any offset, and they
    // never extend the device or the file.
    dev.read_at(100, &mut []).unwrap();
    dev.write_at(100, &[]).unwrap();
    dev.read_at(u64::MAX, &mut []).unwrap();
    dev.write_at(u64::MAX, &[]).unwrap();

    assert_eq!(dev.size(), 4);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 4);
}

#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Tests for the in-memory block device.

use std::io;

use naedoko_block::BlockDevice;
use naedoko_testutil::InMemory;

#[test]
fn roundtrip_write_read() {
    let mut dev = InMemory::with_data(vec![0x11; 16]);
    dev.write_at(3, &[0xA5; 4]).unwrap();

    let mut buf = [0u8; 4];
    dev.read_at(3, &mut buf).unwrap();
    assert_eq!(buf, [0xA5; 4]);

    // The write must not touch the bytes around it.
    let mut around = [0u8; 8];
    dev.read_at(0, &mut around).unwrap();
    assert_eq!(around, [0x11, 0x11, 0x11, 0xA5, 0xA5, 0xA5, 0xA5, 0x11]);
}

#[test]
fn read_past_end_errors() {
    let dev = InMemory::with_data(vec![0; 8]);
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
    let mut dev = InMemory::new(4).unwrap();
    dev.write_at(8, &[0xA5; 2]).unwrap();

    assert_eq!(dev.size(), 10);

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
fn hole_reads_zero() {
    let dev = InMemory::new(64).unwrap();
    assert_eq!(dev.size(), 64);

    // A fresh device reads as zeros; the read spans the whole device,
    // so it also covers the exact end boundary.
    let mut buf = [0xFF; 64];
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0; 64]);
}

#[test]
fn zero_length_ops_are_noops() {
    let mut dev = InMemory::new(4).unwrap();

    // Zero-length reads succeed at any offset, even past the end.
    dev.read_at(100, &mut []).unwrap();
    dev.read_at(u64::MAX, &mut []).unwrap();

    // Zero-length writes succeed at any offset, and they never
    // extend the device.
    dev.write_at(100, &[]).unwrap();
    dev.write_at(u64::MAX, &[]).unwrap();
    assert_eq!(dev.size(), 4);
}

#[test]
fn new_absurd_size_errors() {
    let err = match InMemory::new(u64::MAX) {
        Ok(_) => panic!("expected error for absurd size"),
        Err(e) => e,
    };
    if cfg!(target_pointer_width = "64") {
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
    } else {
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn write_at_absurd_offset_errors_and_unchanged() {
    let mut dev = InMemory::new(4).unwrap();
    let orig_size = dev.size();
    let mut orig_buf = [0u8; 4];
    dev.read_at(0, &mut orig_buf).unwrap();
    let err = dev.write_at(u64::MAX - 1, &[0xA5]).unwrap_err();
    if cfg!(target_pointer_width = "64") {
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
    } else {
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    assert_eq!(dev.size(), orig_size);
    let mut after = [0u8; 4];
    dev.read_at(0, &mut after).unwrap();
    assert_eq!(after, orig_buf);
}

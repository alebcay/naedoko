#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Tests for the in-memory block device.

use naedoko_block::{BlockDevice, InMemory};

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
    assert!(dev.read_at(6, &mut buf).is_err());

    // The range starts past the end.
    assert!(dev.read_at(10, &mut buf).is_err());

    // The end offset does not fit in a u64.
    assert!(dev.read_at(u64::MAX, &mut buf).is_err());
}

#[test]
fn write_extends_size() {
    let mut dev = InMemory::new(4);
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
    assert!(dev.write_at(u64::MAX, &[0xA5]).is_err());
    assert_eq!(dev.size(), 10);
}

#[test]
fn hole_reads_zero() {
    let dev = InMemory::new(64);
    assert_eq!(dev.size(), 64);

    // A fresh device reads as zeros; the read spans the whole device,
    // so it also covers the exact end boundary.
    let mut buf = [0xFF; 64];
    dev.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0; 64]);
}

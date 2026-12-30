//! Fuzzes the qcow2 reader.
//!
//! Arbitrary bytes go through `Qcow2Reader::open`; if open succeeds the
//! whole virtual range is read in 4 KiB chunks and one read past the end
//! is attempted. The reader must not panic; errors are fine. The walk is
//! clamped to 16 MiB as a fuzz-budget bound, not a reader limit.

#![no_main]

use libfuzzer_sys::fuzz_target;
use naedoko_block::BlockDevice;
use naedoko_testutil::InMemory;
use naedoko_qcow2::read::Qcow2Reader;

fuzz_target!(|data: &[u8]| {
    let dev = InMemory::with_data(data.to_vec());
    let Ok(reader) = Qcow2Reader::open(dev) else {
        return;
    };
    let size = reader.virtual_size();
    let limit = size.min(16 * 1024 * 1024);
    let mut offset = 0u64;
    while offset < limit {
        let chunk = (limit - offset).min(4096) as usize;
        let mut buf = vec![0u8; chunk];
        let _ = reader.read_at(offset, &mut buf);
        offset += chunk as u64;
    }
    // One read past the end: must error, must not panic.
    let mut buf = [0u8; 1];
    let _ = reader.read_at(size, &mut buf);
});

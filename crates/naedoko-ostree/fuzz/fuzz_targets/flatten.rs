//! Fuzzes the flatten tar surface.
//!
//! Arbitrary bytes are replayed as one layer tar through `flatten`,
//! gzip-sniffed included. Errors are fine; panics are not. The surface
//! covers name normalization, the UTF-8 name boundary, whiteout and
//! opaque classification, PAX xattrs, hardlink resolution, type
//! transitions, and device rejection.

#![no_main]

use libfuzzer_sys::fuzz_target;
use naedoko_ostree::{LayerSource, flatten};

fuzz_target!(|data: &[u8]| {
    let layer = LayerSource::new("fuzz", Box::new(std::io::Cursor::new(data.to_vec())));
    let _ = flatten(vec![layer]);
});

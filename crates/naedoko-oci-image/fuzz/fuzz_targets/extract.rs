//! Fuzzes the tar validator.
//!
//! Arbitrary bytes are fed through `validate_tar`. Validation must not
//! panic; errors are fine. The target performs no disk writes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use naedoko_oci_image::validate_tar;

fuzz_target!(|data: &[u8]| {
    let _ = validate_tar(data);
});

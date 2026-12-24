//! Fuzzes the GVariant type-string parser.
//!
//! The input bytes are the candidate type string. The parser takes a
//! `&str`, so invalid UTF-8 input is skipped. The parser must not
//! panic; errors are fine.

#![no_main]

use libfuzzer_sys::fuzz_target;
use naedoko_gvariant::Type;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = str::from_utf8(data) else {
        return;
    };
    let _ = Type::parse(s);
});

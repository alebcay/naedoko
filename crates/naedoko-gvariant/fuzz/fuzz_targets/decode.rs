//! Fuzzes the GVariant decoder.
//!
//! The input is `<type>\0<payload>`: the first NUL byte separates the
//! type string from the payload. A type string that does not parse
//! skips the payload. Decoding must not panic; errors are fine.

#![no_main]

use libfuzzer_sys::fuzz_target;
use naedoko_gvariant::{Type, decode};

fuzz_target!(|data: &[u8]| {
    let Some(sep) = data.iter().position(|&b| b == 0) else {
        return;
    };
    let Ok(type_string) = str::from_utf8(&data[..sep]) else {
        return;
    };
    let Ok(ty) = Type::parse(type_string) else {
        return;
    };
    let _ = decode(&ty, &data[sep + 1..]);
});

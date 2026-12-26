//! Fuzzes the EROFS reader.
//!
//! Arbitrary bytes go through `validate` first and then, with the
//! validate errors discarded, through the walk unconditionally:
//! walking even when validate fails covers the walk's own guards.
//! The resolver fails every lookup, so file content that needs a
//! backing store fails loudly instead of touching the host.
//! Errors are fine, panics are bugs.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = naedoko_erofs::verify::validate(data);
    let mut resolve = |_path: &str| {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "fuzz: no backing",
        ))
    };
    let _ = naedoko_erofs::reader::walk(data, "/", &mut resolve);
});

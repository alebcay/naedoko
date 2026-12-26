//! Fuzzes the EROFS reader.
//!
//! Arbitrary bytes go through `validate`; if that succeeds the reader
//! then walks the image with a resolver that fails every lookup. The
//! harness never resolves backing objects, so file content that needs a
//! backing store fails loudly instead of touching the host. Errors are
//! fine, panics are bugs. The walk reads the whole tree.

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

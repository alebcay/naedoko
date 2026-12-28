//! Fuzzes the OSTree object parsers.
//!
//! Arbitrary bytes are fed through `decompress_object`, then through all
//! four parsers. No parser may panic; errors are fine.

#![no_main]

use libfuzzer_sys::fuzz_target;
use naedoko_ostree::{
    decompress_object, parse_commit, parse_dir_meta, parse_dir_tree, parse_xattrs_link,
};

fuzz_target!(|data: &[u8]| {
    let decompressed = match decompress_object(data) {
        Ok(d) => d,
        Err(_) => return,
    };
    let _ = parse_commit(&decompressed);
    let _ = parse_dir_meta(&decompressed);
    let _ = parse_dir_tree(&decompressed);
    let _ = parse_xattrs_link(&decompressed);
});

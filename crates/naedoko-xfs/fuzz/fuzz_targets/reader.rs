//! Fuzzes the XFS reader.
//!
//! Arbitrary bytes are wrapped in an [`InMemory`] block device and run
//! through `verify_image` first, then through `walk_image` unconditionally
//! with errors discarded. The budget and depth machinery bound the walk.
//! Errors are fine, panics are bugs.
//!
//! The seed corpus is a small writer output that exercises all four
//! directory formats (shortform, block, leaf, node) plus hardlinks,
//! xattrs and a multi-chunk inode count. The 400 MiB mkfs fixtures are
//! too large for the corpus; the fuzz budget explores the writer-shaped
//! surface and the oracle suite covers the mkfs-shaped surface.

#![no_main]

use libfuzzer_sys::fuzz_target;
use naedoko_testutil::InMemory;
use naedoko_xfs::verify::{verify_image, walk_image};

fuzz_target!(|data: &[u8]| {
    let dev = InMemory::with_data(data.to_vec());
    let _ = verify_image(&dev);
    let _ = walk_image(&dev);
});

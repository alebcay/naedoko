//! Hostile-image regression tests for the reader walk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod support;

use naedoko_erofs::reader;

#[test]
fn walk_terminates_on_wide_deep_cycle() {
    // Width 100 by depth 512 with shared nids: the pending-task stack holds
    // width x depth tasks whose ancestor chains must share one prefix, not
    // clone a set per edge. The bottom level cycles back to the root, so the
    // walk reports the cycle right after the dive.
    let img = support::build_wide_deep_chain(100, 512);
    let mut resolve = |_p: &str| {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no backing",
        ))
    };
    let err = reader::walk(&img, "/", &mut resolve).expect_err("cycle must be rejected");
    assert!(
        matches!(err, naedoko_erofs::ErofsError::DirentCycle { .. }),
        "want DirentCycle, got {err:?}"
    );
}

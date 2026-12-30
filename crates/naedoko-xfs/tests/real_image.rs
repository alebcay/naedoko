#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Real-image gates ported from Go.
//!
//! Mirrors `internal/disk/xfs_realimage_test.go` (verify plus node count)
//! and `internal/disk/xfsvar_check_test.go` (two-deep `/ostree` and
//! `/boot` listing) through `InMemory::with_data`.

use naedoko_testutil::InMemory;

fn real_image_verifies_inner(path: &str) {
    if path.is_empty() {
        eprintln!("skip: XFS_REAL_IMAGE not set");
        return;
    }
    let data =
        std::fs::read(path).unwrap_or_else(|e| panic!("read XFS_REAL_IMAGE ({}): {e}", path));
    let dev = InMemory::with_data(data);
    naedoko_xfs::verify::verify_image(&dev).unwrap_or_else(|e| panic!("verify_image: {e:?}"));
    let nodes =
        naedoko_xfs::verify::walk_image(&dev).unwrap_or_else(|e| panic!("walk_image: {e:?}"));
    println!("verified {} nodes", nodes.len());
}

#[test]
fn real_image_verifies() {
    let path = std::env::var("XFS_REAL_IMAGE").unwrap_or_default();
    real_image_verifies_inner(&path);
}

#[test]
#[should_panic(expected = "read XFS_REAL_IMAGE")]
fn real_image_verifies_panics_on_unreadable() {
    real_image_verifies_inner("/nonexistent-naedoko-real-image/no.img");
}

fn real_image_var_skeleton_inner(path: &str) {
    if path.is_empty() {
        eprintln!("skip: XFS_REAL_IMAGE not set");
        return;
    }
    let data =
        std::fs::read(path).unwrap_or_else(|e| panic!("read XFS_REAL_IMAGE ({}): {e}", path));
    let dev = InMemory::with_data(data);
    let nodes =
        naedoko_xfs::verify::walk_image(&dev).unwrap_or_else(|e| panic!("walk_image: {e:?}"));
    for p in nodes.keys() {
        if p.starts_with("/ostree") || p == "/boot" {
            let rest = p.trim_start_matches('/');
            if rest.is_empty() {
                continue;
            }
            let depth = rest.matches('/').count();
            if depth <= 2 {
                println!("{p}");
            }
        }
    }
}

#[test]
fn real_image_var_skeleton() {
    let path = std::env::var("XFS_REAL_IMAGE").unwrap_or_default();
    real_image_var_skeleton_inner(&path);
}

#[test]
#[should_panic(expected = "read XFS_REAL_IMAGE")]
fn real_image_var_skeleton_panics_on_unreadable() {
    real_image_var_skeleton_inner("/nonexistent-naedoko-real-image/no.img");
}

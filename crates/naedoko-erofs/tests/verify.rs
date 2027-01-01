//! Ported hostile-image tests for task 6.
//!
//! Mirrors `TestParseRejectsMissingComposefsHeader` (`emit_test.go:651`),
//! `TestParseRejectsTamperedDotDot` (`dotdot_nid_test.go:133`), and the
//! budget suite from `walk_budget_test.go`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod support;

use naedoko_erofs::emit::{DirSpec, EntrySpec, ImageSpec};
use naedoko_erofs::verify;
use std::collections::BTreeMap;

fn selinux_root() -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    m
}

fn empty_root() -> DirSpec {
    DirSpec::new("/", 0o755, 0, 0, selinux_root(), Vec::new())
}

fn fixture_spec() -> ImageSpec {
    let mut root = empty_root();
    root.children.push(EntrySpec::Dir(DirSpec::new(
        "usr",
        0o755,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            b"system_u:object_r:lib_t:s0\x00".to_vec(),
        )]),
        vec![EntrySpec::Dir(DirSpec::new(
            "bin",
            0o755,
            0,
            0,
            BTreeMap::new(),
            vec![],
        ))],
    )));
    root.children.push(EntrySpec::Dir(DirSpec::new(
        "etc",
        0o750,
        0,
        0,
        BTreeMap::new(),
        vec![],
    )));
    ImageSpec {
        prefix: "/".to_string(),
        root,
    }
}

// TestParseRejectsMissingComposefsHeader
#[test]
fn parse_rejects_missing_composefs_header() {
    let spec = fixture_spec();
    let img = naedoko_erofs::emit::emit(&spec).expect("emit fixture");
    // Valid image must parse
    verify::parse(&img).expect("valid image must parse");
    // Zero header must be rejected
    let mut corrupt = img.clone();
    for b in &mut corrupt[0..32] {
        *b = 0;
    }
    let err = verify::parse(&corrupt).expect_err("missing header must be rejected");
    assert!(
        format!("{err:?}").to_lowercase().contains("composefs")
            || format!("{err}").to_lowercase().contains("composefs")
            || matches!(err, naedoko_erofs::ErofsError::MissingComposefsHeader),
        "wrong error for missing header: {err:?}"
    );
}

// Locates the ".." dirent's index inside one dirent block.
fn dotdot_entry(blk: &[u8]) -> Option<usize> {
    let first_nameoff = u16::from_le_bytes(blk[8..10].try_into().unwrap()) as usize;
    let ndirents = first_nameoff / 12;
    for i in 0..ndirents {
        let eoff = i * 12;
        let nameoff = u16::from_le_bytes(blk[eoff + 8..eoff + 10].try_into().unwrap()) as usize;
        let next_off = if i + 1 < ndirents {
            u16::from_le_bytes(blk[(i + 1) * 12 + 8..(i + 1) * 12 + 10].try_into().unwrap())
                as usize
        } else {
            blk.len()
        };
        // The kernel finds the last name with strnlen: names are packed
        // without NULs and the remainder of a padded block is zeroed.
        let pend = if i + 1 == ndirents {
            blk[nameoff..]
                .iter()
                .position(|&b| b == 0)
                .map_or(blk.len(), |hit| nameoff + hit)
        } else {
            next_off
        };
        let name = String::from_utf8_lossy(&blk[nameoff..pend]);
        if name == ".." {
            return Some(i);
        }
    }
    None
}

// TestParseRejectsTamperedDotDot
#[test]
fn parse_rejects_tampered_dotdot() {
    let spec = fixture_spec();
    let mut img = naedoko_erofs::emit::emit(&spec).expect("emit");
    // Find root nid from superblock at 1024+14
    let sb_off = 1024usize;
    let root_nid = u16::from_le_bytes(img[sb_off + 14..sb_off + 16].try_into().unwrap()) as u64;
    // Find ".." block for root
    let pos = (root_nid * 32) as usize;
    let i_format = u16::from_le_bytes(img[pos..pos + 2].try_into().unwrap());
    let i_xattr_icount = u16::from_le_bytes(img[pos + 2..pos + 4].try_into().unwrap());
    let ibody_len = if i_xattr_icount == 0 {
        0
    } else {
        12 + (i_xattr_icount as usize - 1) * 4
    };
    let i_size = u32::from_le_bytes(img[pos + 8..pos + 12].try_into().unwrap()) as u64;
    let i_u = u32::from_le_bytes(img[pos + 16..pos + 20].try_into().unwrap()) as u64;
    let layout = ((i_format >> 1) & 0x7) as u8;
    let (blk_off, entry_idx) = if layout == 2 {
        // FLAT_INLINE: the dirent data follows the inode body.
        let data_off = pos + 32 + ibody_len;
        let blk = &img[data_off..data_off + i_size as usize];
        (data_off, dotdot_entry(blk).expect("no .."))
    } else {
        // FLAT_PLAIN: scan the dirent blocks for the one holding "..".
        let nblocks = i_size.div_ceil(4096);
        let mut found = None;
        for b in 0..nblocks {
            let off = (i_u + b) * 4096;
            let end = if b + 1 == nblocks {
                off + (i_size - b * 4096)
            } else {
                off + 4096
            };
            let blk = &img[off as usize..end as usize];
            if let Some(idx) = dotdot_entry(blk) {
                found = Some((off as usize, idx));
                break;
            }
        }
        found.expect("no .. in plain")
    };
    let nid_off = blk_off + entry_idx * 12;
    // Tamper: point at nonexistent inode 99999
    img[nid_off..nid_off + 8].copy_from_slice(&99999u64.to_le_bytes());

    let err = verify::parse(&img).expect_err("tampered .. must be rejected");
    let msg = format!("{err}").to_lowercase();
    assert!(
        msg.contains("..") || msg.contains("parent"),
        "tampered .. error must name the dotdot/parent-nid mismatch, got: {err}"
    );
}

// Walk budget tests

#[test]
fn walk_budget_for() {
    // Port of TestWalkBudgetFor :245 — pinned 4-entries-per-inode formula with floor and ceiling
    let floor = 64;
    let cases = [
        ("floor when no inodes", 0u64, 1usize << 20, 64i64),
        ("four entries per inode", 1000, 1usize << 20, 4000),
        ("clamped by the image size", 1u64 << 40, 32 * 100, 400),
        ("ceiling", 1u64 << 40, 1usize << 30, 1 << 23),
    ];
    for (name, inos, size, want) in cases {
        let got = verify::walk_budget_for_with_floor(inos, size, floor);
        assert_eq!(got, want, "walk_budget_for {name}: got {got}, want {want}");
    }
    // Also check default floor path
    assert_eq!(verify::walk_budget_for(0, 1 << 20), 1 << 20);
    assert_eq!(verify::walk_budget_for(1000, 1 << 20), 1 << 20);
}

#[test]
fn parse_budget_scales_with_inodes() {
    let img = support::build_wide_tree(300, true);
    let nodes = verify::parse(&img).expect("wide tree must parse");
    assert!(nodes.contains_key("/s-0000"));
    assert!(nodes.contains_key("/s-0299"));
}

#[test]
fn parse_budget_stops_diamond_chain() {
    let img = support::build_diamond_chain(12);
    let err = verify::parse_with_floor(&img, 64).expect_err("diamond chain must exceed budget");
    let msg = format!("{err}").to_lowercase();
    assert!(msg.contains("budget"), "error {err:?} must mention budget");
}

#[test]
fn parse_small_diamond_still_parses() {
    let img = support::build_diamond_chain(3);
    let nodes = verify::parse_with_floor(&img, 64).expect("small diamond must parse");
    assert_eq!(nodes.len(), 7);
    assert!(nodes.contains_key("/"), "missing /");
    assert!(nodes.contains_key("/a"), "missing /a");
    assert!(nodes.contains_key("/b"), "missing /b");
    assert!(nodes.contains_key("/a/a"));
    assert!(nodes.contains_key("/b/b"));
}

#[test]
fn parse_depth_cap_stops_root_loop() {
    let img = support::build_root_loop();
    let err = verify::parse(&img).expect_err("root loop must hit depth cap");
    let msg = format!("{err}").to_lowercase();
    assert!(
        msg.contains("deeper than"),
        "error {err:?} must mention depth cap"
    );
}

#[test]
fn parse_same_nid_chunk_revisit_is_linear() {
    // 40000 dirent entries all reference one file with a 150000-entry
    // chunk array. Before per-nid memoization this performed 6e9 chunk
    // reads (quadratic in the image); the wall-clock guard keeps a
    // regression from silently reintroducing the rescan.
    let start = std::time::Instant::now();
    let img = support::build_same_nid_chunk_revisit(40_000, 150_000);
    let nodes = verify::parse(&img).expect("same-nid revisit must parse");
    assert_eq!(nodes.len(), 40_001);
    assert!(nodes.contains_key("/f00000"));
    assert!(nodes.contains_key("/f39999"));
    assert_eq!(nodes["/f00000"].chunks, 150_000);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 30,
        "parse took {elapsed:?}; per-nid chunk memoization regressed"
    );
}

#[test]
fn foreign_geometry_is_rejected() {
    // The walk's inode, image-size and chunk math hardcode 4096-byte
    // blocks and a zero inode base, while the xattr reader honors the
    // on-disk fields; a foreign geometry would decode one walk with
    // two inconsistent views, so both reader and verifier reject it.
    let spec = fixture_spec();
    let img = naedoko_erofs::emit::emit(&spec).expect("emit fixture");
    let mut resolve = |_p: &str| {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no backing",
        ))
    };
    let mut assert_rejected = |label: &str, image: &[u8]| {
        let err = verify::parse(image).expect_err("foreign geometry must be rejected");
        let msg = format!("{err}").to_lowercase();
        assert!(
            matches!(err, naedoko_erofs::ErofsError::InvalidStructure { .. })
                && msg.contains(label),
            "parse must reject {label} with InvalidStructure naming it, got {err:?}"
        );
        let err = naedoko_erofs::reader::walk(image, "/", &mut resolve)
            .expect_err("walk must reject foreign geometry");
        assert!(
            matches!(err, naedoko_erofs::ErofsError::InvalidStructure { .. }),
            "walk must reject foreign {label} with InvalidStructure, got {err:?}"
        );
    };

    let mut bad_blkszbits = img.clone();
    bad_blkszbits[1024 + 0x0c] = 13;
    assert_rejected("blkszbits", &bad_blkszbits);

    let mut bad_meta = img;
    bad_meta[1024 + 0x28..1024 + 0x2c].copy_from_slice(&1u32.to_le_bytes());
    assert_rejected("meta_blkaddr", &bad_meta);
}

/// Task 2's recorded concern: the verifier accepts extended inodes since
/// real mtimes landed, and `SelfCheckFailed` must not have become too
/// permissive. A corrupted extended inode must still fail the walk.
#[test]
fn corrupted_extended_inode_still_fails() {
    // Real mtimes force the non-minimum node onto an extended inode
    // (composefs writer.rs:842-874: compact requires mtime == min).
    let mut root = empty_root();
    root.mtime_sec = 0;
    root.mtime_nsec = 0;
    let mut f = naedoko_erofs::emit::FileSpec::new(
        "f",
        0o644,
        0,
        0,
        BTreeMap::from([(
            "security.selinux".to_string(),
            b"system_u:object_r:usr_t:s0\x00".to_vec(),
        )]),
        naedoko_erofs::emit::FileContent::Bytes(b"payload".to_vec()),
    );
    f.mtime_sec = 1_700_000_000;
    f.mtime_nsec = 42;
    root.children.push(naedoko_erofs::emit::EntrySpec::File(f));
    let spec = ImageSpec {
        prefix: "/".to_string(),
        root,
    };
    let img = naedoko_erofs::emit::emit_native(&spec).expect("emit_native");

    // Locate the extended inode by its mtime signature: the fixture's
    // only non-minimum node is /f, whose extended inode stores
    // mtime sec (u64) then nsec (u32) at offsets 32 and 40
    // (format.rs:578-612). Slot arithmetic alone cannot find it: the
    // inode table is not densely packed and a 64-byte inode's second
    // slot can parse as garbage.
    let mut needle = Vec::new();
    needle.extend_from_slice(&1_700_000_000u64.to_le_bytes());
    needle.extend_from_slice(&42u32.to_le_bytes());
    let mut hits = Vec::new();
    for i in 0..img.len().saturating_sub(44) {
        if img[i..i + 12] == needle[..] {
            hits.push(i - 32);
        }
    }
    assert_eq!(
        hits.len(),
        1,
        "the fixture must contain exactly one extended inode"
    );
    let pos = hits[0];
    assert_eq!(
        u16::from_le_bytes([img[pos], img[pos + 1]]) & 1,
        1,
        "the mtime signature must sit in an extended inode"
    );

    // Corruption 1: the extended size field beyond the image. Any
    // failure variant proves the walk did not accept the value; the
    // overflow surfaces as either Truncated or the checked-arithmetic
    // InvalidStructure, depending on which bound trips first.
    let mut corrupt = img.clone();
    corrupt[pos + 8..pos + 16].copy_from_slice(&u64::MAX.to_le_bytes());
    let err = verify::parse(&corrupt)
        .err()
        .unwrap_or_else(|| panic!("a blown extended size must fail the walk"));
    assert!(
        matches!(
            err,
            naedoko_erofs::ErofsError::Truncated { .. }
                | naedoko_erofs::ErofsError::InvalidStructure { .. }
        ),
        "want a failure for a blown extended size, got {err:?}"
    );

    // Corruption 2: an xattr icount that reaches past the image.
    let mut corrupt = img.clone();
    corrupt[pos + 2..pos + 4].copy_from_slice(&u16::MAX.to_le_bytes());
    let err = verify::parse(&corrupt)
        .err()
        .unwrap_or_else(|| panic!("an out-of-image icount must fail the walk"));
    assert!(
        matches!(err, naedoko_erofs::ErofsError::Truncated { .. }),
        "want Truncated for an out-of-image icount, got {err:?}"
    );

    // Corruption 3: an unknown file type in the extended mode.
    let mut corrupt = img.clone();
    corrupt[pos + 4..pos + 6].copy_from_slice(&0xF000u16.to_le_bytes());
    let err = verify::parse(&corrupt)
        .err()
        .unwrap_or_else(|| panic!("an unknown extended file type must fail the walk"));
    assert!(
        matches!(err, naedoko_erofs::ErofsError::InvalidStructure { .. }),
        "want InvalidStructure for an unknown file type, got {err:?}"
    );
}

//! Ported hostile-image tests for task 6.
//!
//! Mirrors `TestParseRejectsMissingComposefsHeader` (`emit_test.go:651`),
//! `TestParseRejectsTamperedDotDot` (`dotdot_nid_test.go:133`), and the
//! budget suite from `walk_budget_test.go`.

#![allow(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::manual_div_ceil,
    clippy::needless_range_loop,
    clippy::unnecessary_cast,
    unused
)]

mod support;

use naedoko_erofs::emit::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec};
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

fn u32le_at(img: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(img[off..off + 4].try_into().unwrap())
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

// Helper to find ".." dirent offset
fn find_dotdot(img: &[u8], dir_nid: u64) -> (u64, Vec<u8>, usize) {
    // Parse inode at nid*32, get layout and ibody, then locate dir blocks
    let pos = (dir_nid * 32) as usize;
    let i_format = u16::from_le_bytes(img[pos..pos + 2].try_into().unwrap());
    let i_xattr_icount = u16::from_le_bytes(img[pos + 2..pos + 4].try_into().unwrap());
    let layout = ((i_format >> 1) & 0x7) as u8;
    let i_size = u32::from_le_bytes(img[pos + 8..pos + 12].try_into().unwrap()) as usize;
    let i_u = u32::from_le_bytes(img[pos + 16..pos + 20].try_into().unwrap()) as u64;
    let ibody_len = if i_xattr_icount == 0 {
        0
    } else {
        12 + (i_xattr_icount as usize - 1) * 4
    };
    let blocks: Vec<Vec<u8>> = match layout {
        2 => {
            let start = pos + 32 + ibody_len;
            vec![img[start..start + i_size].to_vec()]
        }
        0 => {
            let base = i_u;
            let nblocks = (i_size + 4096 - 1) / 4096;
            let mut out = Vec::new();
            for b in 0..nblocks {
                let off = (base + b as u64) * 4096;
                let end = off + 4096;
                let end = if b + 1 == nblocks as usize {
                    let rem = i_size - b * 4096;
                    if rem < 4096 { off + rem as u64 } else { end }
                } else {
                    end
                };
                out.push(img[off as usize..end as usize].to_vec());
            }
            out
        }
        _ => panic!("unexpected layout {layout}"),
    };
    for (bi, blk) in blocks.iter().enumerate() {
        // parse dirent block
        let first_nameoff = u16::from_le_bytes(blk[8..10].try_into().unwrap()) as usize;
        let ndirents = first_nameoff / 12;
        for i in 0..ndirents {
            let eoff = i * 12;
            let nid = u64::from_le_bytes(blk[eoff..eoff + 8].try_into().unwrap());
            let nameoff = u16::from_le_bytes(blk[eoff + 8..eoff + 10].try_into().unwrap()) as usize;
            let next_off = if i + 1 < ndirents {
                u16::from_le_bytes(blk[(i + 1) * 12 + 8..(i + 1) * 12 + 10].try_into().unwrap())
                    as usize
            } else {
                blk.len()
            };
            let mut pend = next_off;
            if i + 1 == ndirents {
                for p in nameoff..blk.len() {
                    if blk[p] == 0 {
                        pend = p;
                        break;
                    }
                }
            }
            if nameoff >= pend {
                continue;
            }
            let name = String::from_utf8_lossy(&blk[nameoff..pend]);
            if name == ".." {
                return (nid, blk.clone(), i);
            }
            let _ = bi;
        }
    }
    panic!("no .. found for nid {dir_nid}");
}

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
    let _layout = ((i_format >> 1) & 0x7) as u8;
    // Need mutable block slice: find via helper but we need to mutate backing image.
    // Instead, manually locate root inode's dir block and patch.
    // Reuse find_dotdot logic but we need direct offset in img.
    let i_xattr_icount = u16::from_le_bytes(img[pos + 2..pos + 4].try_into().unwrap());
    let ibody_len = if i_xattr_icount == 0 {
        0
    } else {
        12 + (i_xattr_icount as usize - 1) * 4
    };
    let i_size = u32::from_le_bytes(img[pos + 8..pos + 12].try_into().unwrap()) as u64;
    let i_u = u32::from_le_bytes(img[pos + 16..pos + 20].try_into().unwrap()) as u64;
    // For this fixture, root is likely FLAT_INLINE or FLAT_PLAIN; handle both.
    let layout = ((i_format >> 1) & 0x7) as u8;
    let (blk_off, entry_idx) = if layout == 2 {
        let data_off = pos as u64 + 32 + ibody_len as u64;
        // Parse dirent block at data_off
        let blk = &img[data_off as usize..data_off as usize + i_size as usize];
        let first_nameoff = u16::from_le_bytes(blk[8..10].try_into().unwrap()) as usize;
        let ndirents = first_nameoff / 12;
        let mut idx = None;
        for i in 0..ndirents {
            let eoff = i * 12;
            let nameoff = u16::from_le_bytes(blk[eoff + 8..eoff + 10].try_into().unwrap()) as usize;
            let next_off = if i + 1 < ndirents {
                u16::from_le_bytes(blk[(i + 1) * 12 + 8..(i + 1) * 12 + 10].try_into().unwrap())
                    as usize
            } else {
                blk.len()
            };
            let mut pend = next_off;
            if i + 1 == ndirents {
                for p in nameoff..blk.len() {
                    if blk[p] == 0 {
                        pend = p;
                        break;
                    }
                }
            }
            let name = String::from_utf8_lossy(&blk[nameoff..pend]);
            if name == ".." {
                idx = Some(i);
                break;
            }
        }
        (data_off as usize, idx.expect("no .."))
    } else {
        // FLAT_PLAIN: need to find block containing ".."
        let base = i_u;
        let nblocks = (i_size + 4096 - 1) / 4096;
        let mut found = None;
        for b in 0..nblocks {
            let off = (base + b) * 4096;
            let end = off + 4096;
            let end = if b + 1 == nblocks {
                let rem = i_size - b * 4096;
                if rem < 4096 { off + rem } else { end }
            } else {
                end
            };
            let blk = &img[off as usize..end as usize];
            let first_nameoff = u16::from_le_bytes(blk[8..10].try_into().unwrap()) as usize;
            let ndirents = first_nameoff / 12;
            for i in 0..ndirents {
                let eoff = i * 12;
                let nameoff =
                    u16::from_le_bytes(blk[eoff + 8..eoff + 10].try_into().unwrap()) as usize;
                let next_off = if i + 1 < ndirents {
                    u16::from_le_bytes(blk[(i + 1) * 12 + 8..(i + 1) * 12 + 10].try_into().unwrap())
                        as usize
                } else {
                    blk.len()
                };
                let mut pend = next_off;
                if i + 1 == ndirents {
                    for p in nameoff..blk.len() {
                        if blk[p] == 0 {
                            pend = p;
                            break;
                        }
                    }
                }
                let name = String::from_utf8_lossy(&blk[nameoff..pend]);
                if name == ".." {
                    found = Some((off as usize, i));
                    break;
                }
            }
            if found.is_some() {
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

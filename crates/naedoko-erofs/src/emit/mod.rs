//! Emitter input model and collection.
//!
//! This module owns the spec shape (`model`) through collection
//! (`collect`). Xattr encoding, layout and rendering are tasks 3-5.

pub mod collect;
pub mod layout;
pub mod model;
pub mod render;
pub mod xattrs;

pub use collect::{CollectedKind, CollectedNode, SynthesizedXattr, collect};
pub use model::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec, SymlinkSpec, WhiteoutSpec};

use crate::ErofsError;

/// Emits the composefs/EROFS image for the spec. Deterministic: the
/// output is a pure function of the spec. The image carries the
/// composefs header (ported verbatim from the Go emitter; its bytes
/// are pinned by test).
pub fn emit(spec: &ImageSpec) -> Result<Vec<u8>, ErofsError> {
    let nodes = collect(spec)?;
    let layout = layout::layout_nodes(&nodes)?;
    let img = render::render(&layout)?;
    crate::verify::validate(&img).map_err(|e| ErofsError::BadName {
        name: format!("emitted image failed self-check: {e}"),
    })?;
    Ok(img)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[allow(clippy::all)]
#[allow(dead_code, unused_variables, unused_mut)]
mod tests {
    use super::*;
    use crate::format::{
        BLOCK_SIZE, COMPACT_INODE_SIZE, DIRENT_SIZE, EROFS_SUPER_MAGIC, SUPERBLOCK_OFFSET,
    };
    use std::collections::BTreeMap;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn selinux_root() -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:root_t:s0\x00".to_vec(),
        );
        m
    }

    fn selinux_val(s: &str) -> Vec<u8> {
        if s.ends_with('\0') {
            s.as_bytes().to_vec()
        } else {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            v
        }
    }

    fn empty_root() -> DirSpec {
        DirSpec::new("/", 0o755, 0, 0, selinux_root(), Vec::new())
    }

    fn u32le_at(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }

    fn u16le_at(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
    }

    fn u64le_at(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    }

    // Minimal image parser for tests: superblock + inode + dirent walk.
    // This is test-only and not the production verifier (task 6).

    #[derive(Debug)]
    struct TestNode {
        path: String,
        mode: u16,
        nlink: u16,
        size: u32,
        uid: u16,
        gid: u16,
        layout: u8,
        nid: u64,
        chunks: u64,
        xattrs: BTreeMap<String, Vec<u8>>,
        link_target: Option<String>,
        children: Vec<String>,
    }

    fn parse_image(img: &[u8]) -> BTreeMap<String, TestNode> {
        // Check header and superblock first.
        assert!(img.len() >= 1152, "image too small");
        // Walk via root nid.
        let sb_off = SUPERBLOCK_OFFSET as usize;
        let root_nid = u16le_at(img, sb_off + 14) as u64;
        let inos = u64le_at(img, sb_off + 16);
        let blocks = u32le_at(img, sb_off + 36) as u64;

        // Basic sanity: image size matches blocks.
        assert_eq!(
            img.len() as u64,
            blocks * BLOCK_SIZE,
            "image size vs blocks"
        );

        // Build nid -> pos map by scanning inode table.
        // We need to reconstruct positions using same logic as layout for scanning:
        // inode table starts at 36*32, each inode slot aligned to 32, with block padding.
        // However we can derive pos directly from nid: pos = nid * 32.
        // So we can iterate over all possible nids and check if inode exists by checking magic of inode? Instead, walk via directories.

        let mut nodes: BTreeMap<String, TestNode> = BTreeMap::new();
        let mut to_visit: Vec<(String, u64)> = vec![("/".to_string(), root_nid)];
        let mut visited_nids = std::collections::BTreeSet::new();

        while let Some((path, nid)) = to_visit.pop() {
            if visited_nids.contains(&nid) {
                continue;
            }
            visited_nids.insert(nid);
            let pos = (nid * COMPACT_INODE_SIZE as u64) as usize;
            assert!(
                pos + COMPACT_INODE_SIZE <= img.len(),
                "inode out of bounds nid={nid} path={path}"
            );

            let i_format = u16le_at(img, pos);
            let i_xattr_icount = u16le_at(img, pos + 2);
            let i_mode = u16le_at(img, pos + 4);
            let i_nlink = u16le_at(img, pos + 6);
            let i_size = u32le_at(img, pos + 8);
            // i_mtime 4 bytes at pos+12
            let i_u = u32le_at(img, pos + 16);
            let i_ino = u32le_at(img, pos + 20);
            let i_uid = u16le_at(img, pos + 24);
            let i_gid = u16le_at(img, pos + 26);

            // ibody: 12 header + 4*(icount-1) bytes?
            let ibody_len = if i_xattr_icount == 0 {
                0
            } else {
                12 + (i_xattr_icount as usize - 1) * 4
            };
            assert!(
                pos + COMPACT_INODE_SIZE + ibody_len <= img.len(),
                "ibody out of bounds"
            );

            // Decode xattrs from ibody.
            let xattrs = if ibody_len >= 12 {
                decode_ibody(&img[pos + COMPACT_INODE_SIZE..pos + COMPACT_INODE_SIZE + ibody_len])
            } else {
                BTreeMap::new()
            };

            let layout = (i_format >> 1) as u8;
            let is_dir = (i_mode & 0xF000) == 0x4000;
            let is_file = (i_mode & 0xF000) == 0x8000;
            let is_symlink = (i_mode & 0xF000) == 0xA000;
            let is_chardev = (i_mode & 0xF000) == 0x2000;

            let mut link_target = None;
            let mut chunks = 0u64;
            let mut children = Vec::new();

            if is_symlink {
                assert_eq!(layout, 2, "symlink layout want 2 got {layout} for {path}");
                let inline_off = pos + COMPACT_INODE_SIZE + ibody_len;
                assert!(inline_off + i_size as usize <= img.len());
                let target =
                    String::from_utf8_lossy(&img[inline_off..inline_off + i_size as usize])
                        .to_string();
                link_target = Some(target);
            } else if is_file {
                if i_size == 0 {
                    assert_eq!(layout, 2, "zero file layout want 2 got {layout}");
                    chunks = 0;
                } else {
                    assert_eq!(layout, 4, "file layout want 4 got {layout} for {path}");
                    // chunk array after ibody aligned to 4
                    let base = (pos + COMPACT_INODE_SIZE + ibody_len) as u64;
                    let aligned = (base + 3) & !3;
                    let nchunks = (i_size as u64 + BLOCK_SIZE - 1) / BLOCK_SIZE;
                    chunks = nchunks;
                    // Verify chunks are 0xffffffff
                    for idx in 0..nchunks {
                        let off = (aligned + idx * 4) as usize;
                        assert!(off + 4 <= img.len(), "chunk out of bounds");
                        let val = u32le_at(img, off);
                        assert_eq!(val, 0xffffffff, "chunk {idx} not null for {path}");
                    }
                }
            } else if is_dir {
                // Size is total dirent bytes.
                // For inline, dirents are after ibody inline.
                // For plain, dirents are in separate blocks at i_u.
                let dir_entries: Vec<(u64, String, u8)> = if layout == 2 {
                    let inline_off = pos + COMPACT_INODE_SIZE + ibody_len;
                    let data = &img[inline_off..inline_off + i_size as usize];
                    parse_dirent_blocks(&[data.to_vec()])
                } else if layout == 0 {
                    // Plain: read dir blocks.
                    let dir_base = i_u as u64;
                    // Need to know how many blocks: size may span multiple blocks with padding.
                    // We can compute number of blocks by reading each block's dirent structure.
                    // For now, read enough blocks until we have covered i_size bytes without padding.
                    // Simpler: read blocks sequentially until total parsed names cover expected count.
                    // We'll read blocks one by one and parse until we have no more data.
                    let mut blocks: Vec<Vec<u8>> = Vec::new();
                    let mut bytes_needed = i_size as usize;
                    let mut blk = dir_base;
                    while bytes_needed > 0 {
                        let off = (blk * BLOCK_SIZE) as usize;
                        assert!(off + BLOCK_SIZE as usize <= img.len());
                        let block_data = &img[off..off + BLOCK_SIZE as usize];
                        // For non-final blocks, actual data is at start with padding zeros after.
                        // We need to determine actual length of this block's dirents.
                        // Use first nameoff to determine k, then compute block_len = 12*k + names_len.
                        // But we don't have names_len directly.
                        // Simpler: for non-final blocks, the block is padded to 4096, but we can parse it and then trim trailing zeros for last bytes.
                        // We'll take the block as 4096 and parse, then if it's non-final, it will have padding zeros; parser will ignore trailing zeros.
                        // For final block, it may be <4096 or exact.
                        // We'll read up to remaining bytes.
                        blocks.push(block_data.to_vec());
                        // Estimate: after parsing, we will know how many bytes of dirent data this block contributes.
                        // For now, just decrement by BLOCK_SIZE for non-final and by remainder for final.
                        // Heuristic: if bytes_needed > BLOCK_SIZE, then this is non-final block (padded), so we consumed BLOCK_SIZE of image but only some of i_size? Actually i_size is sum of unpadded block lengths, not padded. So we can't use bytes_needed vs BLOCK_SIZE.
                        // Instead, parse block to get actual dirent bytes length without padding.
                        let parsed = parse_dirent_blocks(&[block_data.to_vec()]);
                        // Compute raw block_len for this block: if it's non-final, it was padded, but parsed will give us entries, we can compute theoretical len.
                        // But we need to know how many entries were in this block to decide next.
                        // Simpler: read all blocks from dir_base to total_blocks and try to parse them all, then filter.
                        // Break after we have gathered enough entries that total bytes matches i_size? Hard.

                        // Simpler approach: just read all blocks from dir_base to image end and parse them all, but limit to image.
                        // We'll break after we detect that next block is not part of this dir (by checking if its first entry looks like dirent).
                        // For now, just read one block per iteration and keep going until we have seen enough to cover i_size.
                        // We'll compute actual dirent bytes for this block by parsing and then computing block_len = 12*k + sum names (without padding).
                        // That requires parsing names.

                        // For test, we can just push block and continue until next block's parsing yields no entries or we exceed image.
                        // Limit loop to prevent infinite.
                        if blocks.len() > 100 {
                            break;
                        }
                        // Check if we have collected enough dirents to account for i_size?
                        // We'll compare total dirent bytes of parsed blocks vs i_size after parsing all pushed blocks.
                        let total_parsed = parse_dirent_blocks(&blocks);
                        // Estimate total bytes: sum of (12 + name_len) per entry? Not exactly, but we can compute via plan logic: total = sum(12*entries + names) per block without padding.
                        // However parse_dirent_blocks using our parser will give us entries, but we need to know total bytes to compare to i_size.
                        // Simpler: after we have pushed blocks, re-parse all blocks together and see if total_entries covers expected.
                        // We'll stop when we have read enough blocks that the sum of names+dirents equals i_size, or next block appears to be free (all zeros).
                        let total_bytes = blocks
                            .iter()
                            .map(|b| {
                                // For padded blocks, actual bytes without padding is less than 4096.
                                // We can compute actual by parsing that single block and summing.
                                let entries = parse_dirent_blocks(&[b.clone()]);
                                // Each entry contributes 12 + name len
                                entries.iter().map(|(_, n, _)| 12 + n.len()).sum::<usize>()
                            })
                            .sum::<usize>();
                        if total_bytes >= i_size as usize {
                            break;
                        }
                        blk += 1;
                        bytes_needed = bytes_needed.saturating_sub(BLOCK_SIZE as usize);
                    }
                    parse_dirent_blocks(&blocks)
                } else {
                    panic!("unknown dir layout {layout} for {path}")
                };
                for (nid, name, ftype) in &dir_entries {
                    children.push(name.clone());
                    let child_path = if path == "/" {
                        format!("/{}", name)
                    } else {
                        format!("{}/{}", path, name)
                    };
                    // Skip "." and ".." for traversal; they point to self/parent.
                    if name == "." || name == ".." {
                        continue;
                    }
                    to_visit.push((child_path, *nid));
                }
            } else if is_chardev {
                assert_eq!(layout, 0, "whiteout layout want 0 got {layout}");
                assert_eq!(i_u, 0, "whiteout rdev want 0");
                assert_eq!(i_size, 0);
            }

            let node = TestNode {
                path: path.clone(),
                mode: i_mode,
                nlink: i_nlink,
                size: i_size,
                uid: i_uid,
                gid: i_gid,
                layout,
                nid,
                chunks,
                xattrs,
                link_target,
                children,
            };
            nodes.insert(path, node);
        }

        // Verify inos count matches walked.
        assert_eq!(nodes.len() as u64, inos, "inos vs walked mismatch");

        nodes
    }

    fn decode_ibody(data: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        if data.len() < 12 {
            return out;
        }
        let mut pos = 12usize;
        while pos + 4 <= data.len() {
            let name_len = data[pos] as usize;
            let index = data[pos + 1];
            let value_len = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if pos + name_len + value_len > data.len() {
                break;
            }
            let name = &data[pos..pos + name_len];
            pos += name_len;
            let value = data[pos..pos + value_len].to_vec();
            pos += value_len;
            // 4-align
            if pos % 4 != 0 {
                pos += 4 - (pos % 4);
            }
            let full = xattr_name(index, name);
            out.insert(full, value);
        }
        out
    }

    fn xattr_name(index: u8, short: &[u8]) -> String {
        if index == 2 {
            return "system.posix_acl_access".to_string();
        }
        if index == 3 {
            return "system.posix_acl_default".to_string();
        }
        let base = index & 0x7f;
        let short_str = String::from_utf8_lossy(short);
        match base {
            1 => format!("user.{}", short_str),
            4 => format!("trusted.{}", short_str),
            5 => format!("lustre.{}", short_str),
            6 => format!("security.{}", short_str),
            7 => format!("system.{}", short_str),
            _ => format!("index.{}.{}", base, short_str),
        }
    }

    fn parse_dirent_blocks(blocks: &[Vec<u8>]) -> Vec<(u64, String, u8)> {
        let mut out = Vec::new();
        for block in blocks {
            if block.len() < DIRENT_SIZE {
                continue;
            }
            // Determine number of dirents from first nameoff.
            let first_nameoff = u16::from_le_bytes([block[8], block[9]]) as usize;
            if first_nameoff == 0 || first_nameoff % DIRENT_SIZE != 0 {
                continue;
            }
            let ndirents = first_nameoff / DIRENT_SIZE;
            if ndirents * DIRENT_SIZE > block.len() {
                continue;
            }
            for i in 0..ndirents {
                let off = i * DIRENT_SIZE;
                if off + DIRENT_SIZE > block.len() {
                    break;
                }
                let nid = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
                let nameoff = u16::from_le_bytes([block[off + 8], block[off + 9]]) as usize;
                let ftype = block[off + 10];
                let next_off = if i + 1 < ndirents {
                    u16::from_le_bytes([
                        block[(i + 1) * DIRENT_SIZE + 8],
                        block[(i + 1) * DIRENT_SIZE + 9],
                    ]) as usize
                } else {
                    block.len()
                };
                if nameoff >= block.len() || nameoff > next_off {
                    continue;
                }
                let mut end = next_off;
                // For last entry, trim trailing zeros (padding).
                if i + 1 == ndirents {
                    // Find first zero byte after nameoff, or use block len with trimming of zeros.
                    for p in nameoff..block.len() {
                        if block[p] == 0 {
                            end = p;
                            break;
                        }
                    }
                    // Also handle padded blocks where there are many zeros after names.
                    // If end still == block.len() and block is 4096 padded, we need to trim zeros already done.
                } else {
                    end = next_off;
                }
                if nameoff < end {
                    let name_bytes = &block[nameoff..end];
                    // Trim any embedded zeros (shouldn't happen, but be safe).
                    let name = String::from_utf8_lossy(name_bytes).to_string();
                    if !name.is_empty() {
                        out.push((nid, name, ftype));
                    }
                }
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // Fixture helpers
    // -----------------------------------------------------------------------

    fn fixture_spec() -> ImageSpec {
        let mut root = empty_root();
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "usr",
            0o755,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:lib_t:s0"),
            )]),
            vec![
                EntrySpec::Dir(DirSpec::new(
                    "bin",
                    0o755,
                    0,
                    0,
                    BTreeMap::from([(
                        "security.selinux".to_string(),
                        selinux_val("system_u:object_r:bin_t:s0"),
                    )]),
                    vec![],
                )),
                EntrySpec::Dir(DirSpec::new(
                    "lib",
                    0o755,
                    0,
                    0,
                    BTreeMap::from([(
                        "security.selinux".to_string(),
                        selinux_val("system_u:object_r:lib_t:s0"),
                    )]),
                    vec![],
                )),
            ],
        )));
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "etc",
            0o750,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:etc_t:s0"),
            )]),
            vec![],
        )));

        let bash_content = vec![b'B'; 200_000];
        // hash via collect will compute SHA256 of content; we pass Bytes.
        root.children.push(EntrySpec::File(FileSpec::new(
            "bash",
            0o4755,
            0,
            0,
            {
                let mut m = BTreeMap::new();
                m.insert(
                    "security.selinux".to_string(),
                    selinux_val("system_u:object_r:bin_t:s0"),
                );
                m.insert(
                    "security.capability".to_string(),
                    vec![
                        0x40, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ],
                );
                m
            },
            FileContent::Bytes(bash_content),
        )));

        // However bash should be under /usr/bin, not root. Fix fixture: put bash under usr/bin etc.
        // Rebuild correctly: root has /usr and /etc, and files inside.
        let mut root2 = empty_root();
        let mut usr = DirSpec::new(
            "usr",
            0o755,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:lib_t:s0"),
            )]),
            Vec::new(),
        );
        let mut usr_bin = DirSpec::new(
            "bin",
            0o755,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:bin_t:s0"),
            )]),
            Vec::new(),
        );
        usr_bin.children.push(EntrySpec::File(FileSpec::new(
            "bash",
            0o4755,
            0,
            0,
            {
                let mut m = BTreeMap::new();
                m.insert(
                    "security.selinux".to_string(),
                    selinux_val("system_u:object_r:bin_t:s0"),
                );
                m.insert(
                    "security.capability".to_string(),
                    vec![
                        0x40, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ],
                );
                m
            },
            FileContent::Bytes(vec![b'B'; 200_000]),
        )));
        usr_bin.children.push(EntrySpec::Symlink(SymlinkSpec::new(
            "sh",
            0o777,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:bin_t:s0"),
            )]),
            "bash",
        )));
        let mut usr_lib = DirSpec::new(
            "lib",
            0o755,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:lib_t:s0"),
            )]),
            Vec::new(),
        );
        usr_lib.children.push(EntrySpec::File(FileSpec::new(
            "os-release",
            0o644,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:lib_t:s0"),
            )]),
            FileContent::Bytes(b"PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n".to_vec()),
        )));
        usr.children.push(EntrySpec::Dir(usr_bin));
        usr.children.push(EntrySpec::Dir(usr_lib));
        root2.children.push(EntrySpec::Dir(usr));
        root2.children.push(EntrySpec::Dir(DirSpec::new(
            "etc",
            0o750,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:etc_t:s0"),
            )]),
            vec![EntrySpec::File(FileSpec::new(
                "hostname",
                0o644,
                0,
                0,
                BTreeMap::from([(
                    "security.selinux".to_string(),
                    selinux_val("system_u:object_r:etc_t:s0"),
                )]),
                FileContent::Bytes(b"synthetic\n".to_vec()),
            ))],
        )));

        ImageSpec {
            prefix: "/".to_string(),
            root: root2,
        }
    }

    // -----------------------------------------------------------------------
    // Ported tests
    // -----------------------------------------------------------------------

    #[test]
    fn emit_image_structure() {
        let spec = fixture_spec();
        let img = emit(&spec).expect("emit");
        // Superblock checks
        let sb_off = SUPERBLOCK_OFFSET as usize;
        assert_eq!(u32le_at(&img, sb_off), EROFS_SUPER_MAGIC, "magic");
        assert_eq!(u32le_at(&img, sb_off + 8), 0x2, "feature_compat");
        assert_eq!(img[sb_off + 12], 12, "blkszbits");
        let root_nid = u16le_at(&img, sb_off + 14);
        assert_ne!(root_nid, 0, "rootnid");
        assert_eq!(u32le_at(&img, sb_off + 44), 0, "xattr_blkaddr");
        assert_eq!(u32le_at(&img, sb_off + 40), 0, "meta_blkaddr");
        assert_eq!(u64le_at(&img, sb_off + 24), 0, "epoch");
        assert_eq!(img.len() % BLOCK_SIZE as usize, 0, "block aligned");

        let nodes = parse_image(&img);
        // Node set = input paths + 256 whiteouts (root only).
        // Count input paths: we have root + usr + usr/bin + usr/bin/bash + usr/bin/sh + usr/lib + usr/lib/os-release + etc + etc/hostname = 9?
        // + 256 whiteouts = 265
        // Let's just check that all expected paths present.
        let expected = [
            "/",
            "/usr",
            "/usr/bin",
            "/usr/bin/bash",
            "/usr/bin/sh",
            "/usr/lib",
            "/usr/lib/os-release",
            "/etc",
            "/etc/hostname",
        ];
        for p in expected {
            assert!(nodes.contains_key(p), "missing {p}");
        }
        for i in 0..256 {
            let p = format!("/{i:02x}");
            assert!(nodes.contains_key(&p), "whiteout {p} missing");
        }
        assert_eq!(nodes.len(), expected.len() + 256, "node count");

        // inos in superblock
        let inos = u64le_at(&img, sb_off + 16);
        assert_eq!(inos, nodes.len() as u64, "inos mismatch");

        // Root checks
        let root = nodes.get("/").expect("root");
        assert_eq!(
            root.xattrs
                .get("trusted.overlay.opaque")
                .map(|v| v.as_slice()),
            Some(b"y".as_slice()),
            "opaque"
        );
        assert_eq!(
            root.xattrs.get("security.selinux").map(|v| v.as_slice()),
            Some(b"system_u:object_r:root_t:s0\x00".as_slice())
        );
        assert_eq!(root.mode & 0xF000, 0x4000, "root not dir");
        assert_eq!(root.nlink, 4, "root nlink want 4 (2+usr+etc)");

        // Whiteouts
        for i in 0..256 {
            let p = format!("/{i:02x}");
            let n = nodes.get(&p).unwrap();
            assert_eq!(n.mode & 0xF000, 0x2000, "whiteout not chardev {p}");
            assert_eq!(n.mode & 0o7777, 0o644, "whiteout mode {p}");
            assert_eq!(
                n.xattrs.get("security.selinux").map(|v| v.as_slice()),
                Some(b"system_u:object_r:root_t:s0\x00".as_slice())
            );
            assert!(
                !n.xattrs.contains_key("trusted.overlay.redirect"),
                "whiteout must not carry redirect {p}"
            );
        }

        // Per-node checks vs spec (simplified)
        // Check file bash: size 200000, redirect present, chunks ceil(200000/4096)=49
        let bash = nodes.get("/usr/bin/bash").unwrap();
        assert_eq!(bash.mode & 0o7777, 0o4755);
        assert_eq!(bash.size as usize, 200_000);
        assert!(bash.xattrs.contains_key("trusted.overlay.redirect"));
        assert!(bash.xattrs.contains_key("trusted.overlay.metacopy"));
        assert_eq!(bash.chunks, (200_000 + 4095) / 4096);

        // Symlink
        let sh = nodes.get("/usr/bin/sh").unwrap();
        assert_eq!(sh.link_target.as_deref(), Some("bash"));
        assert_eq!(sh.mode & 0xF000, 0xA000);
        assert!(!sh.xattrs.contains_key("trusted.overlay.redirect"));

        // Verify selinux passes through for etc/hostname
        let hn = nodes.get("/etc/hostname").unwrap();
        assert_eq!(
            hn.xattrs.get("security.selinux").map(|v| v.as_slice()),
            Some(b"system_u:object_r:etc_t:s0\x00".as_slice())
        );
    }

    #[test]
    fn emit_file_redirect_and_chunks() {
        let content = vec![0xAB; 5000];
        // Compute expected redirect via SHA256
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&content);
        let hash = hex::encode(hasher.finalize());
        let want_redirect = format!("/{}/{}", &hash[0..2], &hash[2..]);

        let mut root = empty_root();
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "data",
            0o755,
            0,
            0,
            selinux_root(),
            vec![EntrySpec::File(FileSpec::new(
                "blob.bin",
                0o644,
                0,
                0,
                selinux_root(),
                FileContent::Bytes(content.clone()),
            ))],
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let img = emit(&spec).expect("emit");
        let nodes = parse_image(&img);
        let n = nodes.get("/data/blob.bin").expect("blob missing");
        assert_eq!(
            String::from_utf8_lossy(n.xattrs.get("trusted.overlay.redirect").unwrap()),
            format!("{want_redirect}.file")
        );
        assert!(n.xattrs.contains_key("trusted.overlay.metacopy"));
        assert_eq!(n.chunks, 2);
        assert_eq!(n.size as usize, 5000);

        // ObjectHash wins
        let fake_hash = "0123456789abcdef".repeat(4);
        let mut root2 = empty_root();
        root2.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Object {
                hash: fake_hash.clone(),
                size: 5000,
            },
        )));
        let spec2 = ImageSpec {
            prefix: "/".to_string(),
            root: root2,
        };
        let img2 = emit(&spec2).expect("emit2");
        let nodes2 = parse_image(&img2);
        let n2 = nodes2.get("/f").unwrap();
        let got = String::from_utf8_lossy(n2.xattrs.get("trusted.overlay.redirect").unwrap());
        assert_eq!(got, format!("/01/{}.file", &fake_hash[2..]));
    }

    #[test]
    fn emit_zero_byte_file() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "empty",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Bytes(vec![]),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let img = emit(&spec).expect("emit");
        let nodes = parse_image(&img);
        let n = nodes.get("/empty").expect("empty missing");
        assert_eq!(n.size, 0);
        assert!(n.xattrs.contains_key("trusted.overlay.redirect"));
        // Compute empty hash
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update([]);
        let hash = hex::encode(hasher.finalize());
        let want = format!("/{}/{}", &hash[0..2], &hash[2..]);
        assert_eq!(
            String::from_utf8_lossy(n.xattrs.get("trusted.overlay.redirect").unwrap()),
            format!("{want}.file")
        );
        assert_eq!(n.layout, 2, "zero file layout should be inline");
        assert_eq!(n.chunks, 0);
    }

    #[test]
    fn emit_chunk_boundaries() {
        for (size, want_chunks) in [
            (1, 1),
            (4095, 1),
            (4096, 1),
            (4097, 2),
            (8192, 2),
            (8193, 3),
        ] {
            let mut root = empty_root();
            root.children.push(EntrySpec::File(FileSpec::new(
                "f",
                0o644,
                0,
                0,
                selinux_root(),
                FileContent::Bytes(vec![0; size]),
            )));
            let spec = ImageSpec {
                prefix: "/".to_string(),
                root,
            };
            let img = emit(&spec).expect("emit");
            let nodes = parse_image(&img);
            let n = nodes.get("/f").unwrap();
            assert_eq!(
                n.chunks, want_chunks as u64,
                "size {size} chunks want {want_chunks} got {}",
                n.chunks
            );
        }
    }

    #[test]
    fn emit_symlink() {
        let mut root = empty_root();
        root.children.push(EntrySpec::Symlink(SymlinkSpec::new(
            "lib",
            0o777,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:lib_t:s0"),
            )]),
            "usr/lib",
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let img = emit(&spec).expect("emit");
        let nodes = parse_image(&img);
        let n = nodes.get("/lib").expect("lib missing");
        assert_eq!(n.link_target.as_deref(), Some("usr/lib"));
        assert_eq!(n.mode & 0xF000, 0xA000);
        assert!(!n.xattrs.contains_key("trusted.overlay.redirect"));
        assert_eq!(
            n.xattrs.get("security.selinux").map(|v| v.as_slice()),
            Some(b"system_u:object_r:lib_t:s0\x00".as_slice())
        );
    }

    #[test]
    fn emit_dir_xattrs_and_nlink() {
        let mut root = empty_root();
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "usr",
            0o755,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:lib_t:s0"),
            )]),
            vec![EntrySpec::Dir(DirSpec::new(
                "bin",
                0o755,
                0,
                0,
                BTreeMap::from([(
                    "security.selinux".to_string(),
                    selinux_val("system_u:object_r:bin_t:s0"),
                )]),
                Vec::new(),
            ))],
        )));
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "etc",
            0o750,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:etc_t:s0"),
            )]),
            Vec::new(),
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let img = emit(&spec).expect("emit");
        let nodes = parse_image(&img);
        assert_eq!(nodes.get("/").unwrap().nlink, 4);
        assert_eq!(nodes.get("/usr").unwrap().nlink, 3);
        assert_eq!(nodes.get("/etc").unwrap().mode & 0o7777, 0o750);
        assert_eq!(
            nodes
                .get("/etc")
                .unwrap()
                .xattrs
                .get("security.selinux")
                .map(|v| v.as_slice()),
            Some(b"system_u:object_r:etc_t:s0\x00".as_slice())
        );
    }

    #[test]
    fn emit_composefs_header() {
        let spec = fixture_spec();
        let img = emit(&spec).expect("emit");
        assert_eq!(u32le_at(&img, 0), 0xd078629a, "header magic");
        assert_eq!(u32le_at(&img, 4), 1, "header version");
        assert_eq!(u32le_at(&img, 8), 0, "header flags no ACL");
        assert_eq!(u32le_at(&img, 12), 1, "composefs_version");
        for i in 16..32 {
            assert_eq!(img[i], 0, "header unused byte {i}");
        }
        assert_eq!(u32le_at(&img, 1024), 0xe0f5e1e2, "superblock magic at 1024");
    }

    #[test]
    fn emit_deterministic() {
        let spec = fixture_spec();
        let a = emit(&spec).expect("emit a");
        let b = emit(&spec).expect("emit b");
        assert_eq!(a, b, "two emissions differ");
    }

    // Additional helper for hex encoding without external crate dependency.
    mod hex {
        pub fn encode(bytes: impl AsRef<[u8]>) -> String {
            let b = bytes.as_ref();
            let mut s = String::with_capacity(b.len() * 2);
            for byte in b {
                s.push_str(&format!("{byte:02x}"));
            }
            s
        }
    }
}

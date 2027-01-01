//! Emitter input model and collection.
//!
//! This module owns the spec shape (`model`) through collection
//! (`collect`). Xattr encoding, layout and rendering are tasks 3-5.
pub(crate) mod collect;
pub(crate) mod layout;
pub mod model;
pub(crate) mod render;
#[cfg(test)]
pub(crate) mod test_helpers;
pub(crate) mod v1;
pub(crate) mod xattrs;

pub use model::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec, SymlinkSpec};

use crate::ErofsError;
use crate::emit::collect::{collect, collect_native};

/// Maximum inline file content in bytes: files at or below this size
/// serialize inline in the inode, larger files become external
/// fs-verity objects (`composefs/src/lib.rs:96`, `INLINE_CONTENT_MAX_V0`,
/// applied at `composefs/src/fs.rs:618` and `fs.rs:655-661`).
pub const INLINE_CONTENT_MAX_V0: usize = 64;

/// Emits the composefs/EROFS image for the spec (OSTree mode, SHA-256 redirects).
///
/// Deterministic: the output is a pure function of the spec. The image carries
/// the composefs header (ported verbatim from the Go emitter; its bytes are
/// pinned by test). This path stays byte-identical per the determinism pin.
pub fn emit(spec: &ImageSpec) -> Result<Vec<u8>, ErofsError> {
    let nodes = collect(spec)?;
    let layout = layout::layout_nodes(&nodes)?;
    let img = render::render(&layout)?;
    crate::verify::validate(&img).map_err(|e| ErofsError::SelfCheckFailed {
        source: Box::new(e),
    })?;
    Ok(img)
}

/// Emits the composefs/EROFS image for the spec in composefs-native mode
/// (fs-verity SHA-512 metacopy payload).
///
/// Deterministic: the output is a pure function of the spec. Uses
/// `collect_native` so `FsVerityObject` payloads ride as `OverlayMetacopy`
/// plus redirect and inline `Bytes` stay inline. Serialization is the
/// composefs 0.10.0 Epoch1 (V1) writer, ported in `emit::v1`.
pub fn emit_native(spec: &ImageSpec) -> Result<Vec<u8>, ErofsError> {
    let nodes = collect_native(spec)?;
    let img = v1::write_v1(&nodes)?;
    crate::verify::validate(&img).map_err(|e| ErofsError::SelfCheckFailed {
        source: Box::new(e),
    })?;
    Ok(img)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::emit::test_helpers::{selinux_root, selinux_val};
    use crate::format::{
        BLOCK_SIZE, COMPACT_INODE_SIZE, DIRENT_SIZE, EROFS_SUPER_MAGIC, SUPERBLOCK_OFFSET,
    };
    use std::collections::BTreeMap;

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
        mode: u16,
        nlink: u16,
        size: u32,
        layout: u8,
        chunks: u64,
        xattrs: BTreeMap<String, Vec<u8>>,
        link_target: Option<String>,
    }

    fn parse_image(img: &[u8]) -> BTreeMap<String, TestNode> {
        // Check header and superblock first.
        assert!(img.len() >= 1152, "image too small");
        // Walk via root nid.
        let sb_off = SUPERBLOCK_OFFSET as usize;
        let root_nid = u16le_at(img, sb_off + 14) as u64;
        let inos = u64le_at(img, sb_off + 16);
        let blocks = u32le_at(img, sb_off + 36) as u64;
        let xattr_blkaddr = u32le_at(img, sb_off + 44);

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
            // i_mtime at pos+12 is not read; uid/gid at pos+24/26 likewise.
            let i_u = u32le_at(img, pos + 16);
            let _i_ino = u32le_at(img, pos + 20);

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

            // Decode xattrs from ibody, resolving shared refs against
            // the V1 shared table.
            let xattrs = if ibody_len >= 12 {
                decode_ibody_shared(
                    &img[pos + COMPACT_INODE_SIZE..pos + COMPACT_INODE_SIZE + ibody_len],
                    img,
                    xattr_blkaddr,
                )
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
                // Layout decides: the V1 native writer inlines files at
                // or below INLINE_CONTENT_MAX_V0 (FlatInline; empty files
                // are FlatPlain); external files are chunk-based with the
                // chunk format in `i_u` (the ostree writer writes 0,
                // which decodes as 4096-byte chunks).
                if layout == 2 || (layout == 0 && i_size == 0) {
                    chunks = 0;
                } else {
                    assert_eq!(layout, 4, "file layout want 4 got {layout} for {path}");
                    // chunk array after ibody aligned to 4
                    let base = (pos + COMPACT_INODE_SIZE + ibody_len) as u64;
                    let aligned = (base + 3) & !3;
                    // compute_chunk_bitsize (writer.rs:654-678) as
                    // encoded in i_u's low five bits.
                    let chunkbits = (i_u & 0x1f) + 12;
                    let chunksize = 1u64 << chunkbits;
                    let nchunks = (i_size as u64).div_ceil(chunksize);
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
                        let _parsed = parse_dirent_blocks(&[block_data.to_vec()]);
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
                        let _total_parsed = parse_dirent_blocks(&blocks);
                        // Estimate total bytes: sum of (12 + name_len) per entry? Not exactly, but we can compute via plan logic: total = sum(12*entries + names) per block without padding.
                        // However parse_dirent_blocks using our parser will give us entries, but we need to know total bytes to compare to i_size.
                        // Simpler: after we have pushed blocks, re-parse all blocks together and see if total_entries covers expected.
                        // We'll stop when we have read enough blocks that the sum of names+dirents equals i_size, or next block appears to be free (all zeros).
                        let total_bytes = blocks
                            .iter()
                            .map(|b| {
                                // For padded blocks, actual bytes without padding is less than 4096.
                                // We can compute actual by parsing that single block and summing.
                                let entries = parse_dirent_blocks(std::slice::from_ref(b));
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
                for (nid, name, _ftype) in &dir_entries {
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
                mode: i_mode,
                nlink: i_nlink,
                size: i_size,
                layout,
                chunks,
                xattrs,
                link_target,
            };
            nodes.insert(path, node);
        }

        // Verify inos count matches walked.
        assert_eq!(nodes.len() as u64, inos, "inos vs walked mismatch");

        nodes
    }

    /// Decodes the ibody block, resolving V1 shared xattr references
    /// against the shared table (`xattr_blkaddr * BLOCK_SIZE + id * 4`,
    /// composefs reader.rs:646-668).
    fn decode_ibody_shared(
        data: &[u8],
        img: &[u8],
        xattr_blkaddr: u32,
    ) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        if data.len() < 12 {
            return out;
        }
        let shared_count = data[4] as usize;
        let mut pos = 12usize + shared_count * 4;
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
            if !pos.is_multiple_of(4) {
                pos += 4 - (pos % 4);
            }
            let full = xattr_name(index, name);
            out.insert(full, value);
        }
        for i in 0..shared_count {
            let id = u32::from_le_bytes([
                data[12 + i * 4],
                data[12 + i * 4 + 1],
                data[12 + i * 4 + 2],
                data[12 + i * 4 + 3],
            ]) as usize;
            let off = (xattr_blkaddr as usize) * (BLOCK_SIZE as usize) + id * 4;
            assert!(off + 4 <= img.len(), "shared xattr {id} out of bounds");
            let name_len = img[off] as usize;
            let index = img[off + 1];
            let value_len = u16le_at(img, off + 2) as usize;
            assert!(
                off + 4 + name_len + value_len <= img.len(),
                "shared xattr {id} entry out of bounds"
            );
            let name = &img[off + 4..off + 4 + name_len];
            let value = img[off + 4 + name_len..off + 4 + name_len + value_len].to_vec();
            out.insert(xattr_name(index, name), value);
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
            if first_nameoff == 0 || !first_nameoff.is_multiple_of(DIRENT_SIZE) {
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
                let end = if i + 1 == ndirents {
                    // The last name runs to the first zero of the block padding.
                    block[nameoff..]
                        .iter()
                        .position(|&b| b == 0)
                        .map_or(next_off, |hit| nameoff + hit)
                } else {
                    next_off
                };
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
        root.children.push(EntrySpec::Dir(usr));
        root.children.push(EntrySpec::Dir(DirSpec::new(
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
            root,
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
        // The ostree writer's chunk table: 4096-byte chunks
        // (ceil(200000/4096) = 49). The native V1 writer encodes the
        // chunk format in `i_u` instead; both decode through the same
        // parser formula.
        assert_eq!(bash.chunks, 200_000_u64.div_ceil(4096));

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
        let hash = naedoko_util::sha256_hex(&content);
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
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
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
            root,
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
        let hash = naedoko_util::sha256_hex(b"");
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
        for (i, byte) in img.iter().enumerate().take(32).skip(16) {
            assert_eq!(*byte, 0, "header unused byte {i}");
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

    // -----------------------------------------------------------------------
    // Native-mode (fs-verity) tests
    // -----------------------------------------------------------------------

    fn native_fixture_spec() -> ImageSpec {
        // Same shape as fixture_spec but native-mode: file bash uses
        // FsVerityObject (128-hex) and os-release Bytes will be hashed
        // via fs-verity (not SHA-256).
        let fake_digest = "aa".repeat(64); // 128 lowercase hex (SHA-512)
        let mut root = empty_root();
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
            0o755,
            0,
            0,
            BTreeMap::from([(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:bin_t:s0"),
            )]),
            FileContent::FsVerityObject {
                hash: fake_digest,
                size: 200_000,
            },
        )));
        usr_lib_push(&mut usr);
        usr.children.push(EntrySpec::Dir(usr_bin));
        root.children.push(EntrySpec::Dir(usr));
        root.children.push(EntrySpec::Dir(DirSpec::new(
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
            root,
        }
    }

    fn usr_lib_push(usr: &mut DirSpec) {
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
        usr.children.push(EntrySpec::Dir(usr_lib));
    }

    #[test]
    fn emit_native_carries_metacopy_payload() {
        let spec = native_fixture_spec();
        let img = emit_native(&spec).expect("emit_native");
        let nodes = parse_image(&img);
        let bash = nodes.get("/usr/bin/bash").expect("bash missing");
        // Native mode: metacopy is 68 bytes (ovl_metacopy), not empty.
        let mc = bash
            .xattrs
            .get("trusted.overlay.metacopy")
            .expect("metacopy missing");
        assert_eq!(
            mc.len(),
            68,
            "metacopy payload must be 68 bytes (ovl_metacopy)"
        );
        // Header: version=0, len=68, flags=0, algo=2
        assert_eq!(mc[0], 0, "metacopy version");
        assert_eq!(mc[1], 68, "metacopy len");
        assert_eq!(mc[2], 0, "metacopy flags");
        assert_eq!(mc[3], 2, "metacopy algo SHA-512");
        // Redirect for FsVerityObject: /aa/<126 hex> (130 chars, bare — no .file).
        // Per cfsrs-src/crates/composefs/src/erofs/writer.rs:1174 the native
        // writer emits format!("/{}", id.to_object_pathname()) because the
        // object store is objects/<2>/<126> with no extension.
        let redir = String::from_utf8_lossy(
            bash.xattrs
                .get("trusted.overlay.redirect")
                .expect("redirect missing"),
        );
        assert!(redir.starts_with("/aa/"), "redirect prefix {redir:?}");
        assert!(
            !redir.ends_with(".file"),
            "native redirect must not have .file suffix"
        );
        assert_eq!(redir.len(), 130, "native redirect length 1+2+1+126");
        assert_eq!(redir.chars().filter(|&c| c == '/').count(), 2);
        // Inline Bytes (<= 64 bytes) carry NO overlay xattrs: composefs
        // adds metacopy/redirect only for external files
        // (writer.rs:1162-1198).
        let host = nodes.get("/etc/hostname").expect("hostname missing");
        assert!(
            !host.xattrs.contains_key("trusted.overlay.metacopy"),
            "inline file must not carry metacopy"
        );
        assert!(
            !host.xattrs.contains_key("trusted.overlay.redirect"),
            "inline file must not carry redirect"
        );
    }

    #[test]
    fn emit_native_deterministic_and_pinned() {
        let spec = native_fixture_spec();
        let a = emit_native(&spec).expect("emit_native a");
        let b = emit_native(&spec).expect("emit_native b");
        assert_eq!(a, b, "native two emissions must be byte-identical");
        // Pin native fixture SHA-256 (image bytes SHA-256, not fs-verity).
        let hasher = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(&a);
            format!("{:x}", h.finalize())
        };
        // Pinned on first green run; re-pin only for intentional emitter changes.
        // Re-pinned for the composefs 0.10.0 Epoch1 writer port (Task 5):
        // the native path now serializes exactly like mkfs_erofs_versioned
        // (V1) — compact inodes with `i_ino` = BFS index, shared xattr
        // table, superblock build_time = min mtime, dirent blocks with the
        // 2048-byte tail rule, whiteout stubs inheriting the root's stat.
        // Byte parity is oracle-verified (pipeline_native
        // native_composefs_byte_parity_fixture).
        assert_eq!(
            hasher, "43b045428daa85e95913d0ba45183a09b76badb780dc61a3736346a688e7f860",
            "native fixture pin: re-pin only for intentional emitter changes"
        );
    }

    #[test]
    fn emit_native_rejects_sha256_object() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Object {
                hash: "a".repeat(64),
                size: 10,
            },
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(
            emit_native(&spec).is_err(),
            "native emit must reject SHA-256 Object"
        );
    }

    #[test]
    fn emit_ostree_rejects_fsverity_object() {
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "f",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::FsVerityObject {
                hash: "a".repeat(128),
                size: 10,
            },
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        assert!(
            emit(&spec).is_err(),
            "ostree emit must reject FsVerityObject"
        );
    }

    #[test]
    fn frozen_path_fails_on_oversized_file() {
        // The frozen (ostree-mode) emitter is compact-inode only: a file
        // larger than u32::MAX fails closed with FileTooLarge rather than
        // emitting an extended inode in a V0-header image.
        let big = u32::MAX as u64 + 1;
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "big",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::Object {
                hash: "a".repeat(64),
                size: big,
            },
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let err = emit(&spec).unwrap_err();
        assert!(
            matches!(err, crate::ErofsError::FileTooLarge { size, .. } if size == big),
            "frozen path must fail with FileTooLarge for size {big}, got {err:?}"
        );
    }

    #[test]
    fn native_path_emits_extended_inode_for_oversized_file() {
        // The native (V1) emitter supports extended inodes: a file larger
        // than u32::MAX serializes as a 64-byte extended inode and
        // round-trips through the reader. The frozen path's FileTooLarge
        // originates in the ostree collector (collect.rs:228
        // `synthesize_xattrs` size > u32::MAX) and the V0 layout guard
        // (layout.rs:447); the native V1 writer's `fits_in_compact` at
        // v1.rs:591 decides extended and the render (render.rs:110 /
        // v1.rs:796) emits it.
        let big = u32::MAX as u64 + 1;
        let mut root = empty_root();
        root.children.push(EntrySpec::File(FileSpec::new(
            "big",
            0o644,
            0,
            0,
            selinux_root(),
            FileContent::FsVerityObject {
                hash: "a".repeat(128),
                size: big,
            },
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let img = emit_native(&spec).expect("native must emit extended inode for >4GiB file");
        // Verify size round-trips as u64 through the extended inode.
        let nodes = crate::verify::parse(&img).expect("verify parse native oversized");
        let node = nodes.get("/big").expect("missing /big");
        assert_eq!(
            node.size, big,
            "oversized file size must round-trip through extended inode"
        );
        // Prove extended inode was emitted: check the on-disk i_format
        // version bit at the inode's slot (V1 writer's fits_in_compact
        // forces extended when size > u32::MAX; see v1.rs:591 and
        // write_inode at 776-811).
        let nid = node.nid.get() as usize;
        let pos = nid * crate::format::COMPACT_INODE_SIZE;
        assert!(pos + 2 <= img.len(), "inode pos out of bounds");
        let i_format = u16::from_le_bytes([img[pos], img[pos + 1]]);
        assert_eq!(
            i_format & 1,
            1,
            "oversized file must use extended inode (version 1), got i_format {i_format:#06x}"
        );
        // Also round-trip through the reader.
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> { Ok(Vec::new()) };
        let tree = crate::reader::walk(&img, "/", &mut resolve).expect("walk native oversized");
        assert!(tree.entries.contains_key("/big"), "reader must see /big");
    }

    #[test]
    fn mtime_nanos_round_trip_via_reader() {
        // TDD: mtime 1798243200.123456789 survives emit -> reader with no truncation.
        // Spec: EROFS timestamp encoding u64 sec + u32 nsec per format.rs:600-611, compact rule writer.rs:842-874.
        let mut root = empty_root();
        let mut s = SymlinkSpec::new("a", 0o777, 0, 0, selinux_root(), "target");
        s.mtime_sec = 1798243200;
        s.mtime_nsec = 123456789;
        root.children.push(EntrySpec::Symlink(s));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let img = emit_native(&spec).expect("emit_native");
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> { Ok(Vec::new()) };
        let tree = crate::reader::walk(&img, "/", &mut resolve).expect("walk");
        let entry = tree.entries.get("/a").expect("missing /a");
        assert_eq!(entry.mtime_sec, 1798243200);
        assert_eq!(entry.mtime_nsec, 123456789);
    }
}

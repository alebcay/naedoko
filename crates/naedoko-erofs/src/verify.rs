//! Structural verifier for composefs/EROFS images.
//!
//! Ports `Parse`/`Validate`/`parseWalk`/`parseDirentBlock` (`erofs.go:49-412`)
//! and `parseSuperblock`/`readInodeXattrs` (`xattr.go:63-196`), with the budget
//! formula and depth cap from `composefs.go:167-194`.
//!
//! This module is public verification API. Its consumers are the
//! pipeline integration tests in `naedoko/tests/pipeline_boot` and the
//! crate's fuzz reader. The `pub` on its items is deliberate and not a
//! demotion candidate.

use std::collections::BTreeMap;

use crate::format::{
    BLOCK_SIZE, BLOCK_SIZE_BITS, COMPACT_INODE_SIZE, COMPOSEFS_MAGIC, DIRENT_SIZE, EROFS_NULL_ADDR,
    EROFS_SUPER_MAGIC, SUPERBLOCK_OFFSET,
};
use crate::{ErofsError, Nid};

/// Maximum directory nesting depth (from `composefs.go:167`).
pub(crate) const MAX_WALK_DEPTH: u32 = 512;

/// Floor for the walk budget (`composefs.go:174`).
pub(crate) const MAX_WALK_ENTRIES: i64 = 1 << 20;

/// Ceiling for the walk budget (`composefs.go:179`).
pub(crate) const MAX_WALK_ENTRIES_CEILING: i64 = 1 << 23;

/// Kind of a node in the verified image.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NodeKind {
    /// Directory.
    Directory,
    /// Regular file.
    RegularFile,
    /// Symbolic link.
    Symlink,
    /// Overlayfs whiteout (char device).
    Whiteout,
}

/// Information about a node in the verified image.
///
/// This mirrors the fields phase 5 needs: `nid`, `kind`, `mode`, `uid`,
/// `gid`, `size`, `xattrs`, plus link target for symlinks.
#[derive(Clone, Debug)]
pub struct NodeInfo {
    /// Node identifier.
    pub nid: Nid,
    /// File mode (including file-type bits, e.g. `0x4000` for dirs).
    pub mode: u16,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// File size (for dirs: total dirent bytes; for files: file size).
    pub size: u64,
    /// Extended attributes.
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Symlink target (only for symlinks).
    pub link_target: Option<String>,
    /// Whether this is a whiteout.
    pub is_whiteout: bool,
    /// Number of chunks (for chunk-based files).
    pub chunks: u32,
    /// Nlink.
    pub nlink: u16,
    /// Layout.
    pub layout: u8,
}

/// Validates the image's structural invariants.
///
/// Public verification API consumed by `naedoko/tests/pipeline_boot`
/// and the crate's fuzz reader.
pub fn validate(image: &[u8]) -> Result<(), ErofsError> {
    parse(image).map(|_| ())
}

/// Parses the image into an ordered map from path to node info.
///
/// Public verification API consumed by `naedoko/tests/pipeline_boot`
/// and the crate's fuzz reader.
pub fn parse(image: &[u8]) -> Result<BTreeMap<String, NodeInfo>, ErofsError> {
    let sb = check_header_and_superblock(image)?;
    parse_with_budget(image, &sb, walk_budget_for(sb.inos, image.len()))
}

/// Parses with an explicit budget (test-local helper for hostile-image tests).
pub fn parse_with_floor(
    image: &[u8],
    floor: i64,
) -> Result<BTreeMap<String, NodeInfo>, ErofsError> {
    let sb = check_header_and_superblock(image)?;
    let budget_limit = walk_budget_for_with_floor(sb.inos, image.len(), floor);
    parse_with_budget(image, &sb, budget_limit)
}

fn check_header_and_superblock(image: &[u8]) -> Result<SuperblockInfo, ErofsError> {
    if (image.len() as u64) < 1024 {
        return Err(ErofsError::Truncated {
            needed: 1024,
            have: image.len() as u64,
        });
    }
    let magic = read_u32_le(image, 0).ok_or(ErofsError::MissingComposefsHeader)?;
    if magic != COMPOSEFS_MAGIC {
        return Err(ErofsError::MissingComposefsHeader);
    }
    let version = read_u32_le(image, 4).ok_or(ErofsError::MissingComposefsHeader)?;
    if version != 1 {
        return Err(ErofsError::MissingComposefsHeader);
    }
    let cv = read_u32_le(image, 0x0c).ok_or(ErofsError::MissingComposefsHeader)?;
    if cv != 0 && cv != 1 {
        return Err(ErofsError::MissingComposefsHeader);
    }
    let sb = parse_superblock(image)?;
    if !(image.len() as u64).is_multiple_of(BLOCK_SIZE) {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "erofs image size {} is not a multiple of {}",
                image.len(),
                BLOCK_SIZE
            ),
        });
    }
    let blocks_lo = sb.blocks_lo as u64;
    let expected_size =
        blocks_lo
            .checked_mul(BLOCK_SIZE)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "blocks_lo overflow".to_string(),
            })?;
    if expected_size != image.len() as u64 {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "erofs blocks_lo {} does not match image size {}",
                sb.blocks_lo,
                image.len()
            ),
        });
    }
    Ok(sb)
}

fn parse_with_budget(
    image: &[u8],
    sb: &SuperblockInfo,
    budget_limit: i64,
) -> Result<BTreeMap<String, NodeInfo>, ErofsError> {
    let mut nodes: BTreeMap<String, NodeInfo> = BTreeMap::new();
    let mut budget = WalkBudget {
        limit: budget_limit,
        used: 0,
    };
    // Chunk arrays are image data and cannot change mid-walk, so each
    // nid's array validates once even when M dirent entries reference
    // the same file; without the memo a same-nid revisit re-read the
    // whole array and made the work quadratic in the entry count. The
    // budget still charges per walked entry, not per unique nid.
    let mut chunk_memo: BTreeMap<u64, u32> = BTreeMap::new();
    // The root is walked first, so its label is known before any stub.
    let mut root_selinux: Option<Vec<u8>> = None;
    // Iterative DFS to avoid stack overflow on deep nesting (e.g. root-loop).
    struct Task {
        path: String,
        nid: u64,
        parent_nid: u64,
        depth: u32,
    }
    let mut stack = vec![Task {
        path: "/".to_string(),
        nid: sb.root_nid as u64,
        parent_nid: sb.root_nid as u64,
        depth: 0,
    }];

    while let Some(task) = stack.pop() {
        let path = task.path;
        let nid = task.nid;
        let parent_nid = task.parent_nid;
        let depth = task.depth;

        if depth > MAX_WALK_DEPTH {
            return Err(ErofsError::DepthCapExceeded {
                depth: MAX_WALK_DEPTH,
            });
        }
        budget.charge(1, &path)?;

        let pos = nid.checked_mul(COMPACT_INODE_SIZE as u64).ok_or_else(|| {
            ErofsError::InvalidStructure {
                detail: format!("inode {nid} (path {path}) offset overflow"),
            }
        })?;
        // Checked: a dirent nid near 2^59 makes pos + 32 wrap, and the
        // walk must fail with the intended Truncated, not a confusing
        // type error read from a wrapped offset.
        let inode_end =
            pos.checked_add(COMPACT_INODE_SIZE as u64)
                .ok_or(ErofsError::Truncated {
                    needed: u64::MAX,
                    have: image.len() as u64,
                })?;
        if inode_end > image.len() as u64 {
            return Err(ErofsError::Truncated {
                needed: inode_end,
                have: image.len() as u64,
            });
        }
        let pos_usize = pos as usize;
        let format = read_u16_le(image, pos_usize).unwrap_or(0);
        if format & 0xFFE0 != 0 {
            return Err(ErofsError::InvalidStructure {
                detail: format!(
                    "inode {nid} (path {path}): reserved i_format bits set ({format:#06x})"
                ),
            });
        }
        let is_extended = (format & 1) != 0;
        let layout = ((format >> 1) & 0x7) as u8;
        let icount = read_u16_le(image, pos_usize + 2).unwrap_or(0);
        let mode = read_u16_le(image, pos_usize + 4).unwrap_or(0);
        let (nlink, size, i_u, uid, gid, inode_sz) = if is_extended {
            let size = read_u64_le(image, pos_usize + 8).unwrap_or(0);
            let i_u = read_u32_le(image, pos_usize + 16).unwrap_or(0) as u64;
            let uid = read_u32_le(image, pos_usize + 24).unwrap_or(0);
            let gid = read_u32_le(image, pos_usize + 28).unwrap_or(0);
            let nlink = read_u32_le(image, pos_usize + 44).unwrap_or(0) as u16;
            (
                nlink,
                size,
                i_u,
                uid,
                gid,
                crate::format::EXTENDED_INODE_SIZE as u64,
            )
        } else {
            let nlink = read_u16_le(image, pos_usize + 6).unwrap_or(0);
            let size = read_u32_le(image, pos_usize + 8).unwrap_or(0) as u64;
            let i_u = read_u32_le(image, pos_usize + 0x10).unwrap_or(0) as u64;
            let uid = read_u16_le(image, pos_usize + 0x18).unwrap_or(0) as u32;
            let gid = read_u16_le(image, pos_usize + 0x1a).unwrap_or(0) as u32;
            (
                nlink,
                size,
                i_u,
                uid,
                gid,
                crate::format::COMPACT_INODE_SIZE as u64,
            )
        };

        let ibody_len: u64 = if icount == 0 {
            0
        } else {
            12u64
                .checked_add(
                    4u64.checked_mul((icount as u64).saturating_sub(1))
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: format!("inode {nid} ibody overflow"),
                        })?,
                )
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("inode {nid} ibody overflow"),
                })?
        };
        let iboff = pos
            .checked_add(inode_sz)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("inode {nid} iboff overflow"),
            })?;

        // V1 FlatInline: the payload is the inline TAIL
        // (`size % BLOCK_SIZE`); full blocks live at `i_u`
        // (composefs reader.rs raw_blocks 280-298). The block-boundary
        // rule is the pre-6.12 kernel constraint for the SYMLINK fast
        // path; composefs's own fsck pins exactly that condition, per
        // symlink (reader.rs:918-1010), and the writer's symlink padding
        // guarantees it. Non-symlink FlatInline inodes may straddle a
        // block: their data is read by offset, and the tail itself never
        // crosses after `pad_inline_tail_v1` (writer.rs:931-948).
        if layout == 2 {
            let inline_size = size % BLOCK_SIZE;
            if mode & 0xf000 == 0xa000 && inline_size > 0 {
                let inode_offset_in_block = pos % BLOCK_SIZE;
                if inode_offset_in_block + inode_sz + ibody_len + inline_size > BLOCK_SIZE {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!(
                            "inode {nid} (path {path}): symlink inline payload crosses a block boundary"
                        ),
                    });
                }
            }
        }

        let xattrs = read_inode_xattrs(image, sb, nid).map_err(|e| match e {
            ErofsError::InvalidStructure { detail } => ErofsError::InvalidStructure {
                detail: format!("xattrs of {path} (nid {nid}): {detail}"),
            },
            other => other,
        })?;
        if path == "/" {
            root_selinux = xattrs.get("security.selinux").cloned();
        }

        let kind = match mode & 0xf000 {
            0x4000 => NodeKind::Directory,
            0x8000 => NodeKind::RegularFile,
            0xa000 => NodeKind::Symlink,
            0x2000 => NodeKind::Whiteout,
            other => {
                return Err(ErofsError::InvalidStructure {
                    detail: format!("path {path} (nid {nid}): unexpected file type {other:#o}"),
                });
            }
        };

        let is_whiteout = kind == NodeKind::Whiteout;
        if is_whiteout && i_u != 0 {
            return Err(ErofsError::InvalidStructure {
                detail: format!("whiteout {path} (nid {nid}): rdev != 0"),
            });
        }

        if nodes.contains_key(&path) {
            return Err(ErofsError::InvalidStructure {
                detail: format!("duplicate node for path {path:?}"),
            });
        }

        let mut node = NodeInfo {
            nid: Nid::new(nid as u32),
            mode,
            uid,
            gid,
            size,
            xattrs: xattrs.clone(),
            link_target: None,
            is_whiteout,
            chunks: 0,
            nlink,
            layout,
        };

        let data_off =
            iboff
                .checked_add(ibody_len)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("inode {nid} data_off overflow"),
                })?;
        let data_off_usize = data_off as usize;

        match mode & 0xf000 {
            0x4000 => {
                // directory
                // V1 FlatInline directories carry their full blocks at
                // `i_u` and only the tail inline (composefs reader.rs
                // raw_blocks 280-298 plus inline 824-855); a pure-inline
                // directory has no blocks and `i_u` 0.
                let dir_blocks: Vec<Vec<u8>> = match layout {
                    2 => {
                        let nblocks = size / BLOCK_SIZE;
                        let tail_len = size % BLOCK_SIZE;
                        let mut out = Vec::with_capacity((nblocks + 1) as usize);
                        for b in 0..nblocks {
                            let off = i_u
                                .checked_add(b)
                                .and_then(|v| v.checked_mul(BLOCK_SIZE))
                                .ok_or_else(|| ErofsError::InvalidStructure {
                                    detail: format!(
                                        "dir {path} (nid {nid}): block {b} offset overflow"
                                    ),
                                })?;
                            let end = off.checked_add(BLOCK_SIZE).ok_or_else(|| {
                                ErofsError::InvalidStructure {
                                    detail: format!("dir {path} block end overflow"),
                                }
                            })?;
                            if end > image.len() as u64 {
                                return Err(ErofsError::Truncated {
                                    needed: end,
                                    have: image.len() as u64,
                                });
                            }
                            out.push(image[off as usize..end as usize].to_vec());
                        }
                        if tail_len > 0 {
                            let end = data_off.checked_add(tail_len).ok_or_else(|| {
                                ErofsError::InvalidStructure {
                                    detail: format!("dir {path} tail end overflow"),
                                }
                            })?;
                            if end > image.len() as u64 {
                                return Err(ErofsError::Truncated {
                                    needed: end,
                                    have: image.len() as u64,
                                });
                            }
                            out.push(image[data_off_usize..end as usize].to_vec());
                        }
                        out
                    }
                    0 => {
                        let base = i_u;
                        let nblocks = size
                            .checked_add(BLOCK_SIZE - 1)
                            .map(|v| v / BLOCK_SIZE)
                            .unwrap_or(0);
                        let mut out = Vec::new();
                        for b in 0..nblocks {
                            let off = base
                                .checked_add(b)
                                .and_then(|v| v.checked_mul(BLOCK_SIZE))
                                .ok_or_else(|| ErofsError::InvalidStructure {
                                    detail: format!(
                                        "dir {path} (nid {nid}): block {} offset overflow",
                                        b
                                    ),
                                })?;
                            let mut end = off.checked_add(BLOCK_SIZE).ok_or_else(|| {
                                ErofsError::InvalidStructure {
                                    detail: format!("dir {path} block end overflow"),
                                }
                            })?;
                            if b + 1 == nblocks {
                                let rem = size - b * BLOCK_SIZE;
                                if rem < BLOCK_SIZE {
                                    end = off + rem;
                                }
                            }
                            if end > image.len() as u64 {
                                return Err(ErofsError::Truncated {
                                    needed: end,
                                    have: image.len() as u64,
                                });
                            }
                            out.push(image[off as usize..end as usize].to_vec());
                        }
                        out
                    }
                    _ => {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!("dir {path} (nid {nid}): unexpected layout {layout}"),
                        });
                    }
                };

                let mut dot_seen = false;
                let mut dot_dot_seen = false;
                // Collect all entries first to validate dots and to push children.
                let mut all_entries: Vec<(u64, u8, String, usize)> = Vec::new(); // nid, ftype, name, block_idx
                for (bi, block) in dir_blocks.iter().enumerate() {
                    let where_ = format!("{path}[{bi}]");
                    let entries = parse_dirent_block(block, &where_)?;
                    budget.charge(entries.len() as i64, &path)?;
                    for (e_nid, e_ftype, e_name) in entries {
                        all_entries.push((e_nid, e_ftype, e_name, bi));
                    }
                }
                for (e_nid, _e_ftype, e_name, _bi) in &all_entries {
                    match e_name.as_str() {
                        "." => {
                            dot_seen = true;
                            if *e_nid != nid {
                                return Err(ErofsError::InvalidStructure {
                                    detail: format!(
                                        "dir {path}: '.' points at nid {e_nid}, want the directory's own nid {nid}"
                                    ),
                                });
                            }
                        }
                        ".." => {
                            dot_dot_seen = true;
                            if *e_nid != parent_nid {
                                return Err(ErofsError::InvalidStructure {
                                    detail: format!(
                                        "dir {path}: '..' points at nid {e_nid}, want the parent nid {parent_nid}"
                                    ),
                                });
                            }
                        }
                        _ => {}
                    }
                }
                if !dot_seen || !dot_dot_seen {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!("dir {path}: missing '.' or '..' dirent"),
                    });
                }
                // Insert node before pushing children so file-type check can use direct read.
                nodes.insert(path.clone(), node);
                // For each child entry (excluding . and ..), check file type via direct inode read and push task.
                for (e_nid, e_ftype, e_name, _bi) in all_entries {
                    if e_name == "." || e_name == ".." {
                        continue;
                    }
                    // File type check via direct inode read
                    let child_pos =
                        e_nid
                            .checked_mul(COMPACT_INODE_SIZE as u64)
                            .ok_or_else(|| ErofsError::InvalidStructure {
                                detail: format!(
                                    "inode {e_nid} offset overflow for dirent {e_name:?}"
                                ),
                            })?;
                    let child_end = child_pos.checked_add(COMPACT_INODE_SIZE as u64).ok_or(
                        ErofsError::Truncated {
                            needed: u64::MAX,
                            have: image.len() as u64,
                        },
                    )?;
                    if child_end <= image.len() as u64
                        && let Some(child_mode) = read_u16_le(image, child_pos as usize + 4)
                    {
                        let got = mode_to_ft(child_mode);
                        if got != e_ftype {
                            return Err(ErofsError::InvalidStructure {
                                detail: format!(
                                    "dir {path}: dirent {e_name:?} file_type {e_ftype}, but child inode has file type {got}"
                                ),
                            });
                        }
                    }
                    let child_path = join_abs_path(&path, &e_name);
                    stack.push(Task {
                        path: child_path,
                        nid: e_nid,
                        parent_nid: nid,
                        depth: depth + 1,
                    });
                }
                continue; // directory already inserted, continue to next task
            }
            0xa000 => {
                // Promoted symlinks (Epoch1 fixup, writer.rs:2036-2052)
                // store the target in a data block with FlatPlain; all
                // others inline it.
                let target_bytes: &[u8] = if layout == 2 {
                    let end =
                        data_off
                            .checked_add(size)
                            .ok_or_else(|| ErofsError::InvalidStructure {
                                detail: format!("symlink {path} data end overflow"),
                            })?;
                    if end > image.len() as u64 {
                        return Err(ErofsError::Truncated {
                            needed: end,
                            have: image.len() as u64,
                        });
                    }
                    &image[data_off_usize..end as usize]
                } else if layout == 0 {
                    let off = i_u.checked_mul(BLOCK_SIZE).ok_or_else(|| {
                        ErofsError::InvalidStructure {
                            detail: format!("symlink {path} block offset overflow"),
                        }
                    })?;
                    let end =
                        off.checked_add(size)
                            .ok_or_else(|| ErofsError::InvalidStructure {
                                detail: format!("symlink {path} block end overflow"),
                            })?;
                    if end > image.len() as u64 {
                        return Err(ErofsError::Truncated {
                            needed: end,
                            have: image.len() as u64,
                        });
                    }
                    &image[off as usize..end as usize]
                } else {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!(
                            "symlink {path} (nid {nid}): layout {layout}, want FLAT_INLINE or FLAT_PLAIN"
                        ),
                    });
                };
                if target_bytes.contains(&0) {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!("symlink {path}: target contains NUL"),
                    });
                }
                let target = String::from_utf8_lossy(target_bytes).to_string();
                node.link_target = Some(target);
            }
            0x8000 => match layout {
                // FlatPlain regular files: empty inline files (composefs
                // writer.rs:693-695) and Epoch1-promoted inline files.
                // Content, when present, lives in whole blocks at `i_u`.
                0 => {
                    let nblocks = size.div_ceil(BLOCK_SIZE);
                    let end = i_u
                        .checked_add(nblocks)
                        .and_then(|v| v.checked_mul(BLOCK_SIZE))
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: format!("file {path} flat plain end overflow"),
                        })?;
                    if end > image.len() as u64 {
                        return Err(ErofsError::Truncated {
                            needed: end,
                            have: image.len() as u64,
                        });
                    }
                }
                4 => {
                    // V1 chunk format (writer.rs:644-688): the low five
                    // bits of `i_u` hold chunkbits - 12; the chunk count
                    // follows from the size. Promoted tables (a block
                    // address in the high bits, writer.rs:718-723) exceed
                    // the native writer's reachable space and are
                    // rejected here.
                    if i_u > 0x1f {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!(
                                "file {path} (nid {nid}): promoted chunk table (i_u {i_u:#010x}) not supported"
                            ),
                        });
                    }
                    // The low five bits are masked, so the conversion is
                    // total; u32::try_from cannot fail here.
                    let chunkbits = u32::try_from(i_u & 0x1f).unwrap_or(0)
                        + u32::from(crate::format::BLOCK_SIZE_BITS);
                    let chunksize = 1u64.checked_shl(chunkbits).ok_or_else(|| {
                        ErofsError::InvalidStructure {
                            detail: format!("file {path}: chunkbits {chunkbits} overflow"),
                        }
                    })?;
                    let chunks = size.div_ceil(chunksize);
                    let mut start = data_off;
                    if start % 4 != 0 {
                        start += 4 - (start % 4);
                    }
                    let end = start
                        .checked_add(chunks.checked_mul(4).ok_or_else(|| {
                            ErofsError::InvalidStructure {
                                detail: format!("file {path} chunk calc overflow"),
                            }
                        })?)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: format!("file {path} chunk end overflow"),
                        })?;
                    if end > image.len() as u64 {
                        return Err(ErofsError::Truncated {
                            needed: end,
                            have: image.len() as u64,
                        });
                    }
                    if let Some(&memo_chunks) = chunk_memo.get(&nid) {
                        node.chunks = memo_chunks;
                    } else {
                        for idx in 0..chunks {
                            let mul =
                                idx.checked_mul(4)
                                    .ok_or_else(|| ErofsError::InvalidStructure {
                                        detail: format!("file {path} chunk mul overflow"),
                                    })?;
                            let off = start.checked_add(mul).ok_or_else(|| {
                                ErofsError::InvalidStructure {
                                    detail: format!("file {path} chunk add overflow"),
                                }
                            })? as usize;
                            let val = read_u32_le(image, off).unwrap_or(0);
                            if val != EROFS_NULL_ADDR {
                                return Err(ErofsError::BadName {
                                    name: format!(
                                        "file {path} chunk {idx} = {val:#010x}, want 0xffffffff (EROFS_NULL_ADDR)"
                                    ),
                                });
                            }
                        }
                        chunk_memo.insert(nid, chunks as u32);
                        node.chunks = chunks as u32;
                    }
                }
                2 => {
                    // Inline content (composefs INLINE_CONTENT_MAX_V0):
                    // `size` bytes directly after the ibody.
                    let end =
                        data_off
                            .checked_add(size)
                            .ok_or_else(|| ErofsError::InvalidStructure {
                                detail: format!("file {path} inline end overflow"),
                            })?;
                    if end > image.len() as u64 {
                        return Err(ErofsError::Truncated {
                            needed: end,
                            have: image.len() as u64,
                        });
                    }
                }
                _ => {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!("file {path} (nid {nid}): unexpected layout {layout}"),
                    });
                }
            },
            0x2000 => {}
            _ => {}
        }

        check_whiteout_node(&node, &path, root_selinux.as_deref())?;
        nodes.insert(path.clone(), node);
    }

    // `inos` counts ALLOCATED inodes (composefs writer.rs:1809): a
    // hardlinked leaf serves several dirents, so the walked path count
    // may exceed it. An inode the walk never reaches is the corruption
    // signal; extra paths are legitimate sharing.
    if (nodes.len() as u64) < sb.inos {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "superblock inos {} exceeds walked inode count {}; inodes unreachable from the root",
                sb.inos,
                nodes.len()
            ),
        });
    }

    // overlay.opaque only allowed on root dir
    for (path, node) in &nodes {
        if node.xattrs.contains_key("trusted.overlay.opaque")
            && (node.mode & 0xf000 != 0x4000 || path != "/")
        {
            return Err(ErofsError::InvalidStructure {
                detail: format!("overlay.opaque on non-root node {:?}", path),
            });
        }
    }

    Ok(nodes)
}

/// Walk budget calculation (from `composefs.go:191`).
///
/// The divisor is the format's inode size: 32 bytes for EROFS compact
/// inodes (`COMPACT_INODE_SIZE`). Siblings use 32 bytes for ext4
/// (`crates/naedoko-ext4/src/walk.rs::walk_budget`) and 512 bytes for XFS
/// (`crates/naedoko-xfs/src/verify.rs::walk_budget_for` and `INODE_SIZE`), while
/// `crates/naedoko-ostree/src/walk.rs::MAX_WALK_VISITS` takes an explicit visit
/// budget.
#[must_use]
pub fn walk_budget_for(inos: u64, image_size: usize) -> i64 {
    walk_budget_for_with_floor(inos, image_size, MAX_WALK_ENTRIES)
}

/// Walk budget with explicit floor (test-local helper for hostile-image tests).
#[must_use]
pub fn walk_budget_for_with_floor(inos: u64, image_size: usize, floor: i64) -> i64 {
    let effective = std::cmp::min(inos, (image_size as u64) / COMPACT_INODE_SIZE as u64);
    let four_eff = effective.saturating_mul(4);
    // Clamp to i64 range
    let four_eff_i64 = if four_eff > i64::MAX as u64 {
        i64::MAX
    } else {
        four_eff as i64
    };
    let with_floor = std::cmp::max(four_eff_i64, floor);
    std::cmp::min(with_floor, MAX_WALK_ENTRIES_CEILING)
}

// ---------------------------------------------------------------------------
// Internal
// ---------------------------------------------------------------------------

pub(crate) struct SuperblockInfo {
    pub(crate) blkszbits: u8,
    pub(crate) root_nid: u16,
    pub(crate) inos: u64,
    pub(crate) blocks_lo: u32,
    pub(crate) meta_blkaddr: u32,
    pub(crate) xattr_blkaddr: u32,
    pub(crate) build_time: u64,
    pub(crate) build_time_nsec: u32,
}

pub(crate) struct WalkBudget {
    pub(crate) limit: i64,
    pub(crate) used: i64,
}

impl WalkBudget {
    pub(crate) fn charge(&mut self, n: i64, path: &str) -> Result<(), ErofsError> {
        self.used = self
            .used
            .checked_add(n)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "walk budget overflow".to_string(),
            })?;
        if self.used > self.limit {
            return Err(ErofsError::BudgetExceeded {
                budget: self.limit,
                path: path.to_string(),
            });
        }
        Ok(())
    }
}

pub(crate) fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    if off + 2 > buf.len() {
        return None;
    }
    Some(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

pub(crate) fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    if off + 4 > buf.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

pub(crate) fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    if off + 8 > buf.len() {
        return None;
    }
    Some(u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ]))
}

/// Parses the superblock.
///
/// The geometry is pinned to `blkszbits == 12` and `meta_blkaddr == 0`:
/// naedoko's emitter and the mkfs.erofs corpus write 4096-byte blocks
/// with the inode area at offset 0, and the walk's inode-position,
/// image-size and chunk arithmetic hardcode that geometry while the
/// xattr reader honors the on-disk fields. Accepting any other geometry
/// would decode one walk with two inconsistent views of the image, so
/// a foreign geometry fails with `InvalidStructure` instead of
/// mis-decoding silently.
pub(crate) fn parse_superblock(image: &[u8]) -> Result<SuperblockInfo, ErofsError> {
    if (image.len() as u64) < SUPERBLOCK_OFFSET + 128 {
        return Err(ErofsError::Truncated {
            needed: SUPERBLOCK_OFFSET + 128,
            have: image.len() as u64,
        });
    }
    let sb_off = SUPERBLOCK_OFFSET as usize;
    let sb = &image[sb_off..];
    let magic = read_u32_le(sb, 0x00).ok_or(ErofsError::BadMagic)?;
    if magic != EROFS_SUPER_MAGIC {
        return Err(ErofsError::BadMagic);
    }
    let blkszbits = sb[0x0c];
    if blkszbits != BLOCK_SIZE_BITS {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "blkszbits {blkszbits}, want {} (pinned 4096-byte blocks)",
                BLOCK_SIZE_BITS
            ),
        });
    }
    let root_nid = read_u16_le(sb, 0x0e).ok_or(ErofsError::Truncated {
        needed: sb_off as u64 + 0x10,
        have: image.len() as u64,
    })?;
    let inos = read_u64_le(sb, 0x10).unwrap_or(0);
    let blocks_lo = read_u32_le(sb, 0x24).unwrap_or(0);
    let meta_blkaddr = read_u32_le(sb, 0x28).unwrap_or(0);
    if meta_blkaddr != 0 {
        return Err(ErofsError::InvalidStructure {
            detail: format!("meta_blkaddr {meta_blkaddr}, want 0 (pinned inode base)"),
        });
    }
    let xattr_blkaddr = read_u32_le(sb, 0x2c).unwrap_or(0);
    // build_time is the standard EROFS superblock field at 0x18 (u64):
    // composefs writes the minimum mtime there (writer.rs:1804-1815) and
    // compact inodes read their mtime back from it.
    let build_time_nsec = read_u32_le(sb, 0x20).unwrap_or(0);
    let build_time = read_u64_le(sb, 0x18).unwrap_or(0);

    Ok(SuperblockInfo {
        blkszbits,
        root_nid,
        inos,
        blocks_lo,
        meta_blkaddr,
        xattr_blkaddr,
        build_time,
        build_time_nsec,
    })
}

/// Reports whether `s` is exactly `n` lowercase hex characters.
///
/// Mirrors `isHexN` in `internal/composefs/erofs.go:105` (lowercase-only).
/// The sibling validator in `crates/naedoko-erofs/src/emit/collect.rs:76`
/// is identical. The OSTree validator in
/// `crates/naedoko-ostree/src/synth/mod.rs:221` accepts any case via
/// `is_ascii_hexdigit`; the two policies are intentionally different and
/// cross-referenced here because a hash string must be lowercase to match
/// the digest in the EROFS overlay redirect at mount time.
pub(crate) fn is_hex_n(s: &str, n: usize) -> bool {
    naedoko_util::is_hex_n_lower(s, n)
}

pub(crate) fn split_last(p: &str) -> Option<(String, String)> {
    let idx = p.rfind('/')?;
    let dir = if idx == 0 { "/" } else { &p[..idx] };
    let base = &p[idx + 1..];
    Some((dir.to_string(), base.to_string()))
}

pub(crate) fn join_abs_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

pub(crate) fn mode_to_ft(mode: u16) -> u8 {
    match mode & 0xf000 {
        0x8000 => 1,
        0x4000 => 2,
        0x2000 => 3,
        0xa000 => 7,
        _ => 0,
    }
}

pub(crate) fn xattr_name(index: u8, short: &[u8]) -> String {
    if index == 2 {
        return "system.posix_acl_access".to_string();
    }
    if index == 3 {
        return "system.posix_acl_default".to_string();
    }
    let base = index & 0x7f;
    let short_str = String::from_utf8_lossy(short);
    match base {
        1 => format!("user.{short_str}"),
        4 => format!("trusted.{short_str}"),
        5 => format!("lustre.{short_str}"),
        6 => format!("security.{short_str}"),
        7 => format!("system.{short_str}"),
        _ => format!("index.{base}.{short_str}"),
    }
}

/// Parses one xattr entry at `pos`, bounding the header, name and value
/// by `limit`: the end of the region the entry must fit in. Inline
/// entries must stay inside the inode body (the kernel bounds xattr
/// iteration by the inode's `xattr_isize`), shared entries legitimately
/// read from anywhere in the image, so the caller passes the image end
/// there.
pub(crate) fn parse_xattr_entry(
    buf: &[u8],
    pos: usize,
    limit: usize,
) -> Option<(String, Vec<u8>, usize)> {
    let header_end = pos.checked_add(4)?;
    if header_end > limit {
        return None;
    }
    let name_len = buf[pos] as usize;
    let index = buf[pos + 1];
    let value_size = u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
    let mut p = header_end;
    if p.checked_add(name_len)?.checked_add(value_size)? > limit {
        return None;
    }
    let name = xattr_name(index, &buf[p..p + name_len]);
    p += name_len;
    let value = buf[p..p + value_size].to_vec();
    p += value_size;
    if !p.is_multiple_of(4) {
        p += 4 - (p % 4);
    }
    Some((name, value, p))
}

pub(crate) fn read_inode_xattrs(
    image: &[u8],
    sb: &SuperblockInfo,
    nid: u64,
) -> Result<BTreeMap<String, Vec<u8>>, ErofsError> {
    let block_size = 1u64 << sb.blkszbits;
    let off = (sb.meta_blkaddr as u64)
        .checked_mul(block_size)
        .and_then(|v| v.checked_add(nid.checked_mul(32)?))
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("inode {nid} offset overflow"),
        })?;
    if off + 32 > image.len() as u64 {
        return Err(ErofsError::Truncated {
            needed: off + 32,
            have: image.len() as u64,
        });
    }
    let off_usize = off as usize;
    let iformat = read_u16_le(image, off_usize).unwrap_or(0);
    let isize: u64 = if iformat & 1 == 1 { 64 } else { 32 };
    let icount = read_u16_le(image, off_usize + 2).unwrap_or(0);
    if icount == 0 {
        return Ok(BTreeMap::new());
    }
    let ib = off
        .checked_add(isize)
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("inode {nid} xattr ibody overflow"),
        })?;
    let ib_size = 12u64
        .checked_add(
            4u64.checked_mul((icount as u64).saturating_sub(1))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("inode {nid} icount overflow"),
                })?,
        )
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("inode {nid} ib_size overflow"),
        })?;
    if ib
        .checked_add(ib_size)
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("inode {nid} ibody end overflow"),
        })?
        > image.len() as u64
    {
        return Err(ErofsError::Truncated {
            needed: ib + ib_size,
            have: image.len() as u64,
        });
    }
    let ib_usize = ib as usize;
    let shared_count = image[ib_usize + 4] as usize;
    if shared_count > icount as usize {
        return Err(ErofsError::InvalidStructure {
            detail: format!("inode {nid}: implausible shared xattr count {shared_count}"),
        });
    }
    if 12u64 + (shared_count as u64) * 4 > ib_size {
        return Err(ErofsError::InvalidStructure {
            detail: format!("inode {nid}: implausible shared xattr count {shared_count}"),
        });
    }
    let mut shared_ids = Vec::with_capacity(shared_count);
    for i in 0..shared_count {
        let id_off = ib_usize + 12 + i * 4;
        let id = read_u32_le(image, id_off).ok_or(ErofsError::Truncated {
            needed: (id_off + 4) as u64,
            have: image.len() as u64,
        })?;
        shared_ids.push(id);
    }

    let mut out = BTreeMap::new();
    let inline_start = ib_usize + 12 + shared_count * 4;
    let inline_end = ib_usize + ib_size as usize;
    let mut pos = inline_start;
    while pos < inline_end {
        let (name, value, next) = parse_xattr_entry(image, pos, inline_end).ok_or_else(|| {
            ErofsError::InvalidStructure {
                detail: format!("inode {nid}: corrupt inline xattr at {pos}"),
            }
        })?;
        if name.is_empty() {
            return Err(ErofsError::InvalidStructure {
                detail: format!("inode {nid}: empty xattr entry at {pos}"),
            });
        }
        out.insert(name, value);
        pos = next;
    }

    for id in shared_ids {
        let spos = (sb.xattr_blkaddr as u64)
            .checked_mul(block_size)
            .and_then(|v| v.checked_add((id as u64).checked_mul(4)?))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("inode {nid}: shared xattr id {id} offset overflow"),
            })?;
        if spos >= image.len() as u64 {
            return Err(ErofsError::InvalidStructure {
                detail: format!("inode {nid}: shared xattr id {id} out of bounds"),
            });
        }
        let spos_usize = spos as usize;
        // Need enough bytes for at least header
        let (name, value, _next) =
            parse_xattr_entry(image, spos_usize, image.len()).ok_or_else(|| {
                ErofsError::InvalidStructure {
                    detail: format!("inode {nid}: corrupt shared xattr id {id}"),
                }
            })?;
        if name.is_empty() {
            return Err(ErofsError::InvalidStructure {
                detail: format!("inode {nid}: empty shared xattr id {id}"),
            });
        }
        out.insert(name, value);
    }

    Ok(out)
}

pub(crate) fn check_whiteout_node(
    node: &NodeInfo,
    path: &str,
    root_selinux: Option<&[u8]>,
) -> Result<(), ErofsError> {
    if !node.is_whiteout {
        return Ok(());
    }
    let (dir, base) = split_last(path).ok_or_else(|| ErofsError::InvalidStructure {
        detail: format!(
            "whiteout at unexpected path {path:?} (only root-level 00..ff are allowed)"
        ),
    })?;
    if dir != "/" || !is_hex_n(&base, 2) {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "whiteout at unexpected path {path:?} (only root-level 00..ff are allowed)"
            ),
        });
    }
    if node.mode != 0o20644 {
        return Err(ErofsError::InvalidStructure {
            detail: format!("whiteout {path}: mode {:#06o}, want 020644", node.mode),
        });
    }
    // The V1 stubs inherit ONLY the root's security.selinux
    // (add_overlay_whiteouts, generic_tree.rs:775-812), so the label must
    // equal the root node's, raw bytes with no trailing NUL. The ostree
    // emitter pins the older stub form, a hardcoded root_t label with a
    // trailing NUL, on trees whose root carries no label at all; both
    // writer generations validate here.
    let selinux = node.xattrs.get("security.selinux").map(|v| v.as_slice());
    let legacy_ok =
        root_selinux.is_none() && selinux == Some(b"system_u:object_r:root_t:s0\x00".as_slice());
    if selinux != root_selinux && !legacy_ok {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "whiteout {path}: selinux {:?} does not match the root node's label {:?}",
                selinux.map(|v| String::from_utf8_lossy(v).to_string()),
                root_selinux.map(|v| String::from_utf8_lossy(v).to_string())
            ),
        });
    }
    if node.xattrs.contains_key("trusted.overlay.redirect") {
        return Err(ErofsError::InvalidStructure {
            detail: format!("whiteout {path} must not carry a redirect"),
        });
    }
    Ok(())
}

pub(crate) fn parse_dirent_block(
    block: &[u8],
    where_: &str,
) -> Result<Vec<(u64, u8, String)>, ErofsError> {
    if (block.len() as u64) < DIRENT_SIZE as u64 {
        return Err(ErofsError::InvalidStructure {
            detail: format!("dir {where_}: block too small ({} bytes)", block.len()),
        });
    }
    let first_nameoff = read_u16_le(block, 8).ok_or_else(|| ErofsError::InvalidStructure {
        detail: format!("dir {where_}: bad first nameoff"),
    })? as usize;
    if first_nameoff == 0
        || !first_nameoff.is_multiple_of(DIRENT_SIZE)
        || first_nameoff >= block.len()
    {
        return Err(ErofsError::InvalidStructure {
            detail: format!("dir {where_}: bad first nameoff {first_nameoff} in block"),
        });
    }
    let ndirents = first_nameoff / DIRENT_SIZE;
    let mut out = Vec::with_capacity(ndirents);
    let mut prev_name = String::new();
    for i in 0..ndirents {
        let eoff = i * DIRENT_SIZE;
        if eoff + DIRENT_SIZE > block.len() {
            return Err(ErofsError::InvalidStructure {
                detail: format!("dir {where_}: dirent {i} out of bounds"),
            });
        }
        let nid = read_u64_le(block, eoff).ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("dir {where_}: dirent {i} nid out of bounds"),
        })?;
        let nameoff = read_u16_le(block, eoff + 8).ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("dir {where_}: dirent {i} nameoff out of bounds"),
        })? as usize;
        let ftype = block[eoff + 10];
        let poff = nameoff;
        let pend = if i + 1 < ndirents {
            read_u16_le(block, eoff + DIRENT_SIZE + 8).ok_or_else(|| {
                ErofsError::InvalidStructure {
                    detail: format!("dir {where_}: dirent {i} next nameoff out of bounds"),
                }
            })? as usize
        } else {
            // The kernel finds the last name with strnlen against the block:
            // names are packed without NULs and the remainder of a padded
            // block is zeroed. When no NUL is present, the name runs to
            // the block end.
            block[poff..]
                .iter()
                .position(|&b| b == 0)
                .map_or(block.len(), |hit| poff + hit)
        };
        if poff >= pend || pend > block.len() {
            return Err(ErofsError::InvalidStructure {
                detail: format!("dir {where_}: dirent {i} name out of bounds"),
            });
        }
        let name_bytes = &block[poff..pend];
        if name_bytes.is_empty() || name_bytes.len() > 255 {
            return Err(ErofsError::InvalidStructure {
                detail: format!(
                    "dir {where_}: dirent {i} bad name length {}",
                    name_bytes.len()
                ),
            });
        }
        if name_bytes.contains(&0) {
            return Err(ErofsError::InvalidStructure {
                detail: format!("dir {where_}: dirent {i} name contains NUL"),
            });
        }
        if name_bytes.contains(&b'/') {
            return Err(ErofsError::InvalidStructure {
                detail: format!("dir {where_}: dirent {i} name contains '/'"),
            });
        }
        let name = String::from_utf8_lossy(name_bytes).to_string();
        if i > 0 && name <= prev_name {
            return Err(ErofsError::InvalidStructure {
                detail: format!(
                    "dir {where_}: dirent {i} ({name:?}) not bytewise sorted after {prev_name:?}"
                ),
            });
        }
        prev_name = name.clone();
        out.push((nid, ftype, name));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn walk_budget_for_floor_and_scaling() {
        // Port of TestWalkBudgetFor with floor 64
        let floor = 64;
        let cases = [
            ("floor when no inodes", 0u64, 1usize << 20, 64i64),
            ("four entries per inode", 1000, 1usize << 20, 4000),
            ("clamped by the image size", 1u64 << 40, 32 * 100, 400),
            ("ceiling", 1u64 << 40, 1usize << 30, 1 << 23),
        ];
        for (name, inos, size, want) in cases {
            let got = walk_budget_for_with_floor(inos, size, floor);
            assert_eq!(got, want, "walk_budget_for {name}: got {got}, want {want}");
        }
    }

    #[test]
    fn walk_budget_for_default_floor() {
        // Default floor is 1<<20
        assert_eq!(walk_budget_for(0, 1 << 20), 1 << 20);
        assert_eq!(walk_budget_for(1000, 1 << 20), 1 << 20);
    }

    #[test]
    fn dirent_block_last_name_no_nul_runs_to_block_end() {
        // Pin: when the last name runs to the block end with no trailing NUL,
        // pend is the block length (Go strnlen rule). Remainder-zeroing must
        // stay intact: a padded block with trailing zeros still trims at the
        // first NUL.
        fn craft_block(names: &[&str], block_len: usize) -> Vec<u8> {
            let ndirents = names.len();
            let first_nameoff = ndirents * 12;
            assert!(first_nameoff < block_len);
            let mut block = vec![0u8; block_len];
            let mut nameoff = first_nameoff;
            for (i, name) in names.iter().enumerate() {
                // nid arbitrary, ftype 2 for dir
                block[i * 12..i * 12 + 8].copy_from_slice(&(36u64 + i as u64).to_le_bytes());
                block[i * 12 + 8..i * 12 + 10].copy_from_slice(&(nameoff as u16).to_le_bytes());
                block[i * 12 + 10] = 2;
                block[nameoff..nameoff + name.len()].copy_from_slice(name.as_bytes());
                nameoff += name.len();
            }
            block
        }

        // Case 1: last name runs to block end, no trailing NUL.
        let names = [".", "..", "zzz"];
        let ndirents = names.len();
        let first_nameoff = ndirents * 12;
        let names_len: usize = names.iter().map(|n| n.len()).sum();
        let exact_len = first_nameoff + names_len; // 36 + 6 = 42
        let block = craft_block(&names, exact_len);
        let entries = parse_dirent_block(&block, "pin-exact").expect("exact block must parse");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].2, "zzz");
        assert_eq!(entries[2].0, 38);

        // Case 2: padded block with trailing zeros after the last name.
        let padded_len = 64;
        let padded = craft_block(&names, padded_len);
        let entries2 = parse_dirent_block(&padded, "pin-padded").expect("padded block must parse");
        assert_eq!(entries2.len(), 3);
        assert_eq!(entries2[2].2, "zzz");
        // Remainder beyond names is zeroed; scanning must trim at first NUL
        // and not include zeros.
        assert!(padded[exact_len] == 0 && padded[padded_len - 1] == 0);
    }

    #[test]
    fn is_hex_n_case_behavior() {
        let lower = "0123456789abcdef".repeat(4);
        let upper = "0123456789ABCDEF".repeat(4);
        assert!(is_hex_n(&lower, 64), "lowercase 64 hex must be valid");
        assert!(
            !is_hex_n(&upper, 64),
            "uppercase 64 hex must be invalid (lowercase-only)"
        );
        assert!(!is_hex_n("0123456789abcde", 64), "63 chars must be invalid");
        assert!(is_hex_n("ab", 2), "lowercase 2 hex must be valid");
        assert!(!is_hex_n("AB", 2), "uppercase 2 hex must be invalid");
    }
}

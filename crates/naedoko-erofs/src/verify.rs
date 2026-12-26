#![allow(clippy::all, unused)]
//! Structural verifier for composefs/EROFS images.
//!
//! Ports `Parse`/`Validate`/`parseWalk`/`parseDirentBlock` (`erofs.go:49-412`)
//! and `parseSuperblock`/`readInodeXattrs` (`xattr.go:63-196`), with the budget
//! formula and depth cap from `composefs.go:167-194`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};

use crate::format::{
    BLOCK_SIZE, COMPACT_INODE_SIZE, COMPOSEFS_MAGIC, DIRENT_SIZE, EROFS_SUPER_MAGIC,
    SUPERBLOCK_OFFSET,
};
use crate::{ErofsError, Nid};

/// Maximum directory nesting depth (from `composefs.go:167`).
pub const MAX_WALK_DEPTH: u32 = 512;

/// Floor for the walk budget (`composefs.go:174`).
pub const MAX_WALK_ENTRIES: i64 = 1 << 20;

/// Ceiling for the walk budget (`composefs.go:179`).
pub const MAX_WALK_ENTRIES_CEILING: i64 = 1 << 23;

static WALK_BUDGET_FLOOR: AtomicI64 = AtomicI64::new(MAX_WALK_ENTRIES);

/// Sets the walk budget floor for tests.
///
/// Returns the previous floor. Test code should restore it after the test.
pub fn set_walk_budget_floor(floor: i64) -> i64 {
    WALK_BUDGET_FLOOR.swap(floor, Ordering::SeqCst)
}

/// Returns the current walk budget floor.
pub fn walk_budget_floor() -> i64 {
    WALK_BUDGET_FLOOR.load(Ordering::SeqCst)
}

/// Kind of a node in the verified image.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeKind {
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
    /// Kind of node.
    pub kind: NodeKind,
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
pub fn validate(image: &[u8]) -> Result<(), ErofsError> {
    parse(image).map(|_| ())
}

/// Parses the image into an ordered map from path to node info.
pub fn parse(image: &[u8]) -> Result<BTreeMap<String, NodeInfo>, ErofsError> {
    // composefs header at 0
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
        return Err(ErofsError::BadName {
            name: format!("erofs image size {} is not a multiple of {}", image.len(), BLOCK_SIZE),
        });
    }
    let blocks_lo = sb.blocks_lo as u64;
    let expected_size = blocks_lo.checked_mul(BLOCK_SIZE).ok_or_else(|| ErofsError::BadName {
        name: "blocks_lo overflow".to_string(),
    })?;
    if expected_size != image.len() as u64 {
        return Err(ErofsError::BadName {
            name: format!(
                "erofs blocks_lo {} does not match image size {}",
                sb.blocks_lo,
                image.len()
            ),
        });
    }

    parse_with_budget(image, &sb, walk_budget_for(sb.inos, image.len()))
}

/// Parses with an explicit budget (for tests that lower the floor).
pub fn parse_with_floor(image: &[u8], floor: i64) -> Result<BTreeMap<String, NodeInfo>, ErofsError> {
    // Header checks same as parse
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
        return Err(ErofsError::BadName {
            name: format!("erofs image size {} is not a multiple of {}", image.len(), BLOCK_SIZE),
        });
    }
    let blocks_lo = sb.blocks_lo as u64;
    let expected_size = blocks_lo.checked_mul(BLOCK_SIZE).ok_or_else(|| ErofsError::BadName {
        name: "blocks_lo overflow".to_string(),
    })?;
    if expected_size != image.len() as u64 {
        return Err(ErofsError::BadName {
            name: format!(
                "erofs blocks_lo {} does not match image size {}",
                sb.blocks_lo,
                image.len()
            ),
        });
    }
    let budget_limit = walk_budget_for_with_floor(sb.inos, image.len(), floor);
    parse_with_budget(image, &sb, budget_limit)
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
            return Err(ErofsError::DepthCapExceeded { depth: MAX_WALK_DEPTH });
        }
        budget.charge(1, &path)?;

        let pos = nid.checked_mul(COMPACT_INODE_SIZE as u64).ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid} (path {path}) offset overflow"),
        })?;
        if pos + COMPACT_INODE_SIZE as u64 > image.len() as u64 {
            return Err(ErofsError::Truncated {
                needed: pos + COMPACT_INODE_SIZE as u64,
                have: image.len() as u64,
            });
        }
        let pos_usize = pos as usize;
        let format = read_u16_le(image, pos_usize).unwrap_or(0);
        if format & 0xFFE0 != 0 {
            return Err(ErofsError::BadName {
                name: format!("inode {nid} (path {path}): reserved i_format bits set ({format:#06x})"),
            });
        }
        if format & 1 != 0 {
            return Err(ErofsError::BadName {
                name: format!("inode {nid} (path {path}): extended inode emitted"),
            });
        }
        let layout = ((format >> 1) & 0x7) as u8;
        let icount = read_u16_le(image, pos_usize + 2).unwrap_or(0);
        let mode = read_u16_le(image, pos_usize + 4).unwrap_or(0);
        let nlink = read_u16_le(image, pos_usize + 6).unwrap_or(0);
        let size = read_u32_le(image, pos_usize + 8).unwrap_or(0) as u64;
        let i_u = read_u32_le(image, pos_usize + 0x10).unwrap_or(0) as u64;
        let uid = read_u16_le(image, pos_usize + 0x18).unwrap_or(0) as u32;
        let gid = read_u16_le(image, pos_usize + 0x1a).unwrap_or(0) as u32;

        let ibody_len: u64 = if icount == 0 {
            0
        } else {
            12u64.checked_add(4u64.checked_mul((icount as u64).saturating_sub(1)).ok_or_else(|| ErofsError::BadName {
                name: format!("inode {nid} ibody overflow"),
            })?).ok_or_else(|| ErofsError::BadName {
                name: format!("inode {nid} ibody overflow"),
            })?
        };
        let iboff = pos.checked_add(COMPACT_INODE_SIZE as u64).ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid} iboff overflow"),
        })?;

        match layout {
            2 => {
                let end = pos
                    .checked_add(COMPACT_INODE_SIZE as u64)
                    .and_then(|v| v.checked_add(ibody_len))
                    .and_then(|v| v.checked_add(size))
                    .ok_or_else(|| ErofsError::BadName {
                        name: format!("inode {nid} inline end overflow"),
                    })?;
                if size > 0 {
                    let start_block = pos / BLOCK_SIZE;
                    let end_block = end / BLOCK_SIZE;
                    let last_byte_block = (end - 1) / BLOCK_SIZE;
                    if start_block != end_block && last_byte_block != start_block {
                        return Err(ErofsError::BadName {
                            name: format!("inode {nid} (path {path}): inline payload crosses a block boundary"),
                        });
                    }
                } else if ibody_len > 0 {
                    let start_block = pos / BLOCK_SIZE;
                    let ibody_end = pos + COMPACT_INODE_SIZE as u64 + ibody_len;
                    let last = (pos + COMPACT_INODE_SIZE as u64 + ibody_len - 1) / BLOCK_SIZE;
                    let end_block = ibody_end / BLOCK_SIZE;
                    if start_block != end_block && last != start_block {
                        return Err(ErofsError::BadName {
                            name: format!("inode {nid} (path {path}): inline payload crosses a block boundary"),
                        });
                    }
                }
            }
            4
                if ibody_len > 0 => {
                    let ibody_end = iboff.checked_add(ibody_len).ok_or_else(|| ErofsError::BadName {
                        name: format!("inode {nid} ibody end overflow"),
                    })?;
                    if iboff / BLOCK_SIZE != (iboff + ibody_len - 1) / BLOCK_SIZE && iboff + ibody_len > 0 {
                        let start_block = pos / BLOCK_SIZE;
                        let ibody_last_block = (pos + COMPACT_INODE_SIZE as u64 + ibody_len - 1) / BLOCK_SIZE;
                        if start_block != ibody_last_block && iboff + ibody_len > 0 && ibody_last_block > start_block {
                            return Err(ErofsError::BadName {
                                name: format!("inode {nid} (path {path}): ibody crosses a block boundary"),
                            });
                        }
                    }
                    let _ = ibody_end;
                }
            _ => {}
        }

        let xattrs = read_inode_xattrs(image, sb, nid).map_err(|e| match e {
            ErofsError::BadName { name } => ErofsError::BadName {
                name: format!("xattrs of {path} (nid {nid}): {name}"),
            },
            other => other,
        })?;

        let kind = match mode & 0xf000 {
            0x4000 => NodeKind::Directory,
            0x8000 => NodeKind::RegularFile,
            0xa000 => NodeKind::Symlink,
            0x2000 => NodeKind::Whiteout,
            other => {
                return Err(ErofsError::BadName {
                    name: format!("path {path} (nid {nid}): unexpected file type {other:#o}"),
                });
            }
        };

        let is_whiteout = kind == NodeKind::Whiteout;
        if is_whiteout && i_u != 0 {
            return Err(ErofsError::BadName {
                name: format!("whiteout {path} (nid {nid}): rdev != 0"),
            });
        }

        if nodes.contains_key(&path) {
            return Err(ErofsError::BadName {
                name: format!("duplicate node for path {path:?}"),
            });
        }

        let mut node = NodeInfo {
            nid: Nid::new(nid as u32),
            kind: kind.clone(),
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

        let data_off = iboff.checked_add(ibody_len).ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid} data_off overflow"),
        })?;
        let data_off_usize = data_off as usize;

        match mode & 0xf000 {
            0x4000 => {
                // directory
                let dir_blocks: Vec<Vec<u8>> = match layout {
                    2 => {
                        let end = data_off.checked_add(size).ok_or_else(|| ErofsError::BadName {
                            name: format!("dir {path} (nid {nid}): data end overflow"),
                        })?;
                        if end > image.len() as u64 {
                            return Err(ErofsError::Truncated {
                                needed: end,
                                have: image.len() as u64,
                            });
                        }
                        vec![image[data_off_usize..end as usize].to_vec()]
                    }
                    0 => {
                        let base = i_u;
                        let nblocks = size.checked_add(BLOCK_SIZE - 1).map(|v| v / BLOCK_SIZE).unwrap_or(0);
                        let mut out = Vec::new();
                        for b in 0..nblocks {
                            let off = base.checked_add(b).and_then(|v| v.checked_mul(BLOCK_SIZE)).ok_or_else(|| ErofsError::BadName {
                                name: format!("dir {path} (nid {nid}): block {} offset overflow", b),
                            })?;
                            let mut end = off.checked_add(BLOCK_SIZE).ok_or_else(|| ErofsError::BadName {
                                name: format!("dir {path} block end overflow"),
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
                        return Err(ErofsError::BadName {
                            name: format!("dir {path} (nid {nid}): unexpected layout {layout}"),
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
                                return Err(ErofsError::BadName {
                                    name: format!("dir {path}: '.' points at nid {e_nid}, want the directory's own nid {nid}"),
                                });
                            }
                        }
                        ".." => {
                            dot_dot_seen = true;
                            if *e_nid != parent_nid {
                                return Err(ErofsError::BadName {
                                    name: format!("dir {path}: '..' points at nid {e_nid}, want the parent nid {parent_nid}"),
                                });
                            }
                        }
                        _ => {}
                    }
                }
                if !dot_seen || !dot_dot_seen {
                    return Err(ErofsError::BadName {
                        name: format!("dir {path}: missing '.' or '..' dirent"),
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
                    let child_pos = e_nid.checked_mul(COMPACT_INODE_SIZE as u64).ok_or_else(|| ErofsError::BadName {
                        name: format!("inode {e_nid} offset overflow for dirent {e_name:?}"),
                    })?;
                    if child_pos + COMPACT_INODE_SIZE as u64 <= image.len() as u64
                        && let Some(child_mode) = read_u16_le(image, child_pos as usize + 4) {
                            let got = mode_to_ft(child_mode);
                            if got != e_ftype {
                                return Err(ErofsError::BadName {
                                    name: format!("dir {path}: dirent {e_name:?} file_type {e_ftype}, but child inode has file type {got}"),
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
                if layout != 2 {
                    return Err(ErofsError::BadName {
                        name: format!("symlink {path} (nid {nid}): layout {layout}, want FLAT_INLINE"),
                    });
                }
                let end = data_off.checked_add(size).ok_or_else(|| ErofsError::BadName {
                    name: format!("symlink {path} data end overflow"),
                })?;
                if end > image.len() as u64 {
                    return Err(ErofsError::Truncated {
                        needed: end,
                        have: image.len() as u64,
                    });
                }
                let target_bytes = &image[data_off_usize..end as usize];
                if target_bytes.contains(&0) {
                    return Err(ErofsError::BadName {
                        name: format!("symlink {path}: target contains NUL"),
                    });
                }
                let target = String::from_utf8_lossy(target_bytes).to_string();
                node.link_target = Some(target);
            }
            0x8000 => {
                match layout {
                    4 => {
                        let mut start = data_off;
                        if start % 4 != 0 {
                            start += 4 - (start % 4);
                        }
                        let chunks = size.checked_add(BLOCK_SIZE - 1).map(|v| v / BLOCK_SIZE).unwrap_or(0);
                        let end = start.checked_add(chunks.checked_mul(4).ok_or_else(|| ErofsError::BadName {
                            name: format!("file {path} chunk calc overflow"),
                        })?).ok_or_else(|| ErofsError::BadName {
                            name: format!("file {path} chunk end overflow"),
                        })?;
                        if end > image.len() as u64 {
                            return Err(ErofsError::Truncated {
                                needed: end,
                                have: image.len() as u64,
                            });
                        }
                        for idx in 0..chunks {
                            let mul = idx.checked_mul(4).ok_or_else(|| ErofsError::BadName {
                                name: format!("file {path} chunk mul overflow"),
                            })?;
                            let off = start.checked_add(mul).ok_or_else(|| ErofsError::BadName {
                                name: format!("file {path} chunk add overflow"),
                            })? as usize;
                            let val = read_u32_le(image, off).unwrap_or(0);
                            if val != 0xffffffff {
                                return Err(ErofsError::BadName {
                                    name: format!("file {path} chunk {idx} = {val:#010x}, want 0xffffffff (EROFS_NULL_ADDR)"),
                                });
                            }
                        }
                        node.chunks = chunks as u32;
                    }
                    2 => {
                        if size != 0 {
                            return Err(ErofsError::BadName {
                                name: format!("file {path} (nid {nid}): FLAT_INLINE with size {size}"),
                            });
                        }
                    }
                    _ => {
                        return Err(ErofsError::BadName {
                            name: format!("file {path} (nid {nid}): unexpected layout {layout}"),
                        });
                    }
                }
            }
            0x2000 => {}
            _ => {}
        }

        check_whiteout_node(&node, &path)?;
        nodes.insert(path.clone(), node);
    }

    if nodes.len() as u64 != sb.inos {
        return Err(ErofsError::BadName {
            name: format!(
                "superblock inos {} does not match walked inode count {}",
                sb.inos,
                nodes.len()
            ),
        });
    }

    // overlay.opaque only allowed on root dir
    for (path, node) in &nodes {
        if node.xattrs.contains_key("trusted.overlay.opaque")
            && (node.mode & 0xf000 != 0x4000 || path != "/") {
                return Err(ErofsError::BadName {
                    name: format!("overlay.opaque on non-root node {:?}", path),
                });
            }
    }

    Ok(nodes)
}

/// Walk budget calculation (from `composefs.go:191`).
#[must_use]
pub fn walk_budget_for(inos: u64, image_size: usize) -> i64 {
    let floor = walk_budget_floor();
    walk_budget_for_with_floor(inos, image_size, floor)
}

/// Walk budget with explicit floor (for tests).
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

struct SuperblockInfo {
    magic: u32,
    blkszbits: u8,
    root_nid: u16,
    inos: u64,
    blocks_lo: u32,
    meta_blkaddr: u32,
    xattr_blkaddr: u32,
}

struct WalkBudget {
    limit: i64,
    used: i64,
}

impl WalkBudget {
    fn charge(&mut self, n: i64, path: &str) -> Result<(), ErofsError> {
        self.used = self.used.checked_add(n).ok_or_else(|| ErofsError::BadName {
            name: "walk budget overflow".to_string(),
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

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    if off + 2 > buf.len() {
        return None;
    }
    Some(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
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

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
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

fn parse_superblock(image: &[u8]) -> Result<SuperblockInfo, ErofsError> {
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
    if !(9..=16).contains(&blkszbits) {
        return Err(ErofsError::BadName {
            name: format!("implausible blkszbits {}", blkszbits),
        });
    }
    let root_nid = read_u16_le(sb, 0x0e).ok_or(ErofsError::Truncated {
        needed: sb_off as u64 + 0x10,
        have: image.len() as u64,
    })?;
    let inos = read_u64_le(sb, 0x10).unwrap_or(0);
    let blocks_lo = read_u32_le(sb, 0x24).unwrap_or(0);
    let meta_blkaddr = read_u32_le(sb, 0x28).unwrap_or(0);
    let xattr_blkaddr = read_u32_le(sb, 0x2c).unwrap_or(0);

    Ok(SuperblockInfo {
        magic,
        blkszbits,
        root_nid,
        inos,
        blocks_lo,
        meta_blkaddr,
        xattr_blkaddr,
    })
}

fn is_hex_n(s: &str, n: usize) -> bool {
    if s.len() != n {
        return false;
    }
    s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn split_last(p: &str) -> Option<(String, String)> {
    let idx = p.rfind('/')?;
    let dir = if idx == 0 { "/" } else { &p[..idx] };
    let base = &p[idx + 1..];
    Some((dir.to_string(), base.to_string()))
}

fn join_abs_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn mode_to_ft(mode: u16) -> u8 {
    match mode & 0xf000 {
        0x8000 => 1,
        0x4000 => 2,
        0x2000 => 3,
        0xa000 => 7,
        _ => 0,
    }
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
        1 => format!("user.{short_str}"),
        4 => format!("trusted.{short_str}"),
        5 => format!("lustre.{short_str}"),
        6 => format!("security.{short_str}"),
        7 => format!("system.{short_str}"),
        _ => format!("index.{base}.{short_str}"),
    }
}

fn parse_xattr_entry(buf: &[u8], pos: usize) -> Option<(String, Vec<u8>, usize)> {
    if pos + 4 > buf.len() {
        return None;
    }
    let name_len = buf[pos] as usize;
    let index = buf[pos + 1];
    let value_size = u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
    let mut p = pos + 4;
    if p.checked_add(name_len)?.checked_add(value_size)? > buf.len() {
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

fn read_inode_xattrs(
    image: &[u8],
    sb: &SuperblockInfo,
    nid: u64,
) -> Result<BTreeMap<String, Vec<u8>>, ErofsError> {
    let block_size = 1u64 << sb.blkszbits;
    let off = (sb.meta_blkaddr as u64)
        .checked_mul(block_size)
        .and_then(|v| v.checked_add(nid.checked_mul(32)?))
        .ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid} offset overflow"),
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
    let ib = off.checked_add(isize).ok_or_else(|| ErofsError::BadName {
        name: format!("inode {nid} xattr ibody overflow"),
    })?;
    let ib_size = 12u64.checked_add(4u64.checked_mul((icount as u64).saturating_sub(1)).ok_or_else(|| ErofsError::BadName {
        name: format!("inode {nid} icount overflow"),
    })?).ok_or_else(|| ErofsError::BadName {
        name: format!("inode {nid} ib_size overflow"),
    })?;
    if ib.checked_add(ib_size).ok_or_else(|| ErofsError::BadName {
        name: format!("inode {nid} ibody end overflow"),
    })? > image.len() as u64
    {
        return Err(ErofsError::Truncated {
            needed: ib + ib_size,
            have: image.len() as u64,
        });
    }
    let ib_usize = ib as usize;
    let shared_count = image[ib_usize + 4] as usize;
    if shared_count > icount as usize {
        return Err(ErofsError::BadName {
            name: format!("inode {nid}: implausible shared xattr count {shared_count}"),
        });
    }
    if 12u64 + (shared_count as u64) * 4 > ib_size {
        return Err(ErofsError::BadName {
            name: format!("inode {nid}: implausible shared xattr count {shared_count}"),
        });
    }
    let mut shared_ids = Vec::with_capacity(shared_count);
    for i in 0..shared_count {
        let id_off = ib_usize + 12 + i * 4;
        let id = read_u32_le(image, id_off).ok_or_else(|| ErofsError::Truncated {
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
        let (name, value, next) = parse_xattr_entry(image, pos).ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid}: corrupt inline xattr at {pos}"),
        })?;
        if name.is_empty() {
            return Err(ErofsError::BadName {
                name: format!("inode {nid}: empty xattr entry at {pos}"),
            });
        }
        out.insert(name, value);
        pos = next;
    }

    for id in shared_ids {
        let spos = (sb.xattr_blkaddr as u64)
            .checked_mul(block_size)
            .and_then(|v| v.checked_add((id as u64).checked_mul(4)?))
            .ok_or_else(|| ErofsError::BadName {
                name: format!("inode {nid}: shared xattr id {id} offset overflow"),
            })?;
        if spos >= image.len() as u64 {
            return Err(ErofsError::BadName {
                name: format!("inode {nid}: shared xattr id {id} out of bounds"),
            });
        }
        let spos_usize = spos as usize;
        // Need enough bytes for at least header
        let (name, value, _next) = parse_xattr_entry(image, spos_usize).ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid}: corrupt shared xattr id {id}"),
        })?;
        if name.is_empty() {
            return Err(ErofsError::BadName {
                name: format!("inode {nid}: empty shared xattr id {id}"),
            });
        }
        out.insert(name, value);
    }

    Ok(out)
}

fn check_whiteout_node(node: &NodeInfo, path: &str) -> Result<(), ErofsError> {
    if !node.is_whiteout {
        return Ok(());
    }
    let (dir, base) = split_last(path).ok_or_else(|| ErofsError::BadName {
        name: format!("whiteout at unexpected path {path:?} (only root-level 00..ff are allowed)"),
    })?;
    if dir != "/" || !is_hex_n(&base, 2) {
        return Err(ErofsError::BadName {
            name: format!("whiteout at unexpected path {path:?} (only root-level 00..ff are allowed)"),
        });
    }
    if node.mode != 0o20644 {
        return Err(ErofsError::BadName {
            name: format!("whiteout {path}: mode {:#06o}, want 020644", node.mode),
        });
    }
    let selinux = node.xattrs.get("security.selinux").map(|v| v.as_slice());
    if selinux != Some(b"system_u:object_r:root_t:s0\x00".as_slice()) {
        return Err(ErofsError::BadName {
            name: format!("whiteout {path}: selinux {:?}, want root_t", selinux.map(|v| String::from_utf8_lossy(v).to_string())),
        });
    }
    if node.xattrs.contains_key("trusted.overlay.redirect") {
        return Err(ErofsError::BadName {
            name: format!("whiteout {path} must not carry a redirect"),
        });
    }
    Ok(())
}

fn parse_dirent_block(block: &[u8], where_: &str) -> Result<Vec<(u64, u8, String)>, ErofsError> {
    if (block.len() as u64) < DIRENT_SIZE as u64 {
        return Err(ErofsError::BadName {
            name: format!("dir {where_}: block too small ({} bytes)", block.len()),
        });
    }
    let first_nameoff = read_u16_le(block, 8).ok_or_else(|| ErofsError::BadName {
        name: format!("dir {where_}: bad first nameoff"),
    })? as usize;
    if first_nameoff == 0
        || !first_nameoff.is_multiple_of(DIRENT_SIZE)
        || first_nameoff >= block.len()
    {
        return Err(ErofsError::BadName {
            name: format!("dir {where_}: bad first nameoff {first_nameoff} in block"),
        });
    }
    let ndirents = first_nameoff / DIRENT_SIZE;
    let mut out = Vec::with_capacity(ndirents);
    let mut prev_name = String::new();
    for i in 0..ndirents {
        let eoff = i * DIRENT_SIZE;
        if eoff + DIRENT_SIZE > block.len() {
            return Err(ErofsError::BadName {
                name: format!("dir {where_}: dirent {i} out of bounds"),
            });
        }
        let nid = read_u64_le(block, eoff).ok_or_else(|| ErofsError::BadName {
            name: format!("dir {where_}: dirent {i} nid out of bounds"),
        })?;
        let nameoff = read_u16_le(block, eoff + 8).ok_or_else(|| ErofsError::BadName {
            name: format!("dir {where_}: dirent {i} nameoff out of bounds"),
        })? as usize;
        let ftype = block[eoff + 10];
        let poff = nameoff;
        let pend = if i + 1 < ndirents {
            read_u16_le(block, eoff + DIRENT_SIZE + 8).ok_or_else(|| ErofsError::BadName {
                name: format!("dir {where_}: dirent {i} next nameoff out of bounds"),
            })? as usize
        } else {
            // kernel's strnlen logic: remainder of block is zeroed
            let mut end = block.len();
            for p in poff..block.len() {
                if block[p] == 0 {
                    end = p;
                    break;
                }
            }
            end
        };
        if poff >= pend || pend > block.len() {
            return Err(ErofsError::BadName {
                name: format!("dir {where_}: dirent {i} name out of bounds"),
            });
        }
        let name_bytes = &block[poff..pend];
        if name_bytes.is_empty() || name_bytes.len() > 255 {
            return Err(ErofsError::BadName {
                name: format!("dir {where_}: dirent {i} bad name length {}", name_bytes.len()),
            });
        }
        if name_bytes.contains(&0) {
            return Err(ErofsError::BadName {
                name: format!("dir {where_}: dirent {i} name contains NUL"),
            });
        }
        if name_bytes.contains(&b'/') {
            return Err(ErofsError::BadName {
                name: format!("dir {where_}: dirent {i} name contains '/'"),
            });
        }
        let name = String::from_utf8_lossy(name_bytes).to_string();
        if i > 0 && name <= prev_name {
            return Err(ErofsError::BadName {
                name: format!(
                    "dir {where_}: dirent {i} ({name:?}) not bytewise sorted after {prev_name:?}"
                ),
            });
        }
        prev_name = name.clone();
        out.push((nid, ftype, name));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn parse_walk(
    image: &[u8],
    sb: &SuperblockInfo,
    path: &str,
    nid: u64,
    parent_nid: u64,
    nodes: &mut BTreeMap<String, NodeInfo>,
    depth: u32,
    budget: &mut WalkBudget,
) -> Result<(), ErofsError> {
    if depth > MAX_WALK_DEPTH {
        return Err(ErofsError::DepthCapExceeded { depth: MAX_WALK_DEPTH });
    }
    budget.charge(1, path)?;

    let pos = nid.checked_mul(COMPACT_INODE_SIZE as u64).ok_or_else(|| ErofsError::BadName {
        name: format!("inode {nid} (path {path}) offset overflow"),
    })?;
    if pos + COMPACT_INODE_SIZE as u64 > image.len() as u64 {
        return Err(ErofsError::Truncated {
            needed: pos + COMPACT_INODE_SIZE as u64,
            have: image.len() as u64,
        });
    }
    let pos_usize = pos as usize;
    let format = read_u16_le(image, pos_usize).unwrap_or(0);
    if format & 0xFFE0 != 0 {
        return Err(ErofsError::BadName {
            name: format!("inode {nid} (path {path}): reserved i_format bits set ({format:#06x})"),
        });
    }
    if format & 1 != 0 {
        return Err(ErofsError::BadName {
            name: format!("inode {nid} (path {path}): extended inode emitted"),
        });
    }
    let layout = ((format >> 1) & 0x7) as u8;
    let icount = read_u16_le(image, pos_usize + 2).unwrap_or(0);
    let mode = read_u16_le(image, pos_usize + 4).unwrap_or(0);
    let nlink = read_u16_le(image, pos_usize + 6).unwrap_or(0);
    let size = read_u32_le(image, pos_usize + 8).unwrap_or(0) as u64;
    let i_u = read_u32_le(image, pos_usize + 0x10).unwrap_or(0) as u64;
    let uid = read_u16_le(image, pos_usize + 0x18).unwrap_or(0) as u32;
    let gid = read_u16_le(image, pos_usize + 0x1a).unwrap_or(0) as u32;

    let ibody_len: u64 = if icount == 0 {
        0
    } else {
        12u64.checked_add(4u64.checked_mul((icount as u64).saturating_sub(1)).ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid} ibody overflow"),
        })?).ok_or_else(|| ErofsError::BadName {
            name: format!("inode {nid} ibody overflow"),
        })?
    };
    let iboff = pos.checked_add(COMPACT_INODE_SIZE as u64).ok_or_else(|| ErofsError::BadName {
        name: format!("inode {nid} iboff overflow"),
    })?;

    // mkfs invariant: inode + ibody + inline payload must not cross block
    match layout {
        2 => {
            // FLAT_INLINE
            let end = pos
                .checked_add(COMPACT_INODE_SIZE as u64)
                .and_then(|v| v.checked_add(ibody_len))
                .and_then(|v| v.checked_add(size))
                .ok_or_else(|| ErofsError::BadName {
                    name: format!("inode {nid} inline end overflow"),
                })?;
            // Check crossing: pos/BLOCK_SIZE != end/BLOCK_SIZE && (end-1)/BLOCK_SIZE != pos/BLOCK_SIZE
            // But avoid underflow when size==0
            if size > 0 {
                let start_block = pos / BLOCK_SIZE;
                let end_block = end / BLOCK_SIZE;
                let last_byte_block = (end - 1) / BLOCK_SIZE;
                if start_block != end_block && last_byte_block != start_block {
                    return Err(ErofsError::BadName {
                        name: format!("inode {nid} (path {path}): inline payload crosses a block boundary"),
                    });
                }
            } else {
                // size==0, check ibody not crossing (similar to chunk case)
                let ibody_end = pos + COMPACT_INODE_SIZE as u64 + ibody_len;
                if ibody_end > 0 {
                    let start_block = pos / BLOCK_SIZE;
                    let ibody_last = (iboff + ibody_len).checked_sub(1).unwrap_or(pos);
                    let ibody_block = ibody_last / BLOCK_SIZE;
                    if start_block != ibody_block && iboff + ibody_len > 0 {
                        // For size 0, the check is similar to CHUNK_BASED? Actually Go checks ibody crossing for FLAT_INLINE via same condition but with size.
                        // We'll apply same as Go: if pos/block != (pos+32+ibody+size)/block && (pos+32+ibody+size-1)/block != pos/block => error
                        // For size 0, the first term is end = pos+32+ibody, second is end-1 = pos+32+ibody-1
                        // We'll just check if ibody itself crosses.
                        let start_block = pos / BLOCK_SIZE;
                        let end_block = (pos + COMPACT_INODE_SIZE as u64 + ibody_len) / BLOCK_SIZE;
                        let last = if ibody_len == 0 {
                            pos / BLOCK_SIZE
                        } else {
                            (pos + COMPACT_INODE_SIZE as u64 + ibody_len - 1) / BLOCK_SIZE
                        };
                        if start_block != end_block && last != start_block {
                            return Err(ErofsError::BadName {
                                name: format!("inode {nid} (path {path}): inline payload crosses a block boundary"),
                            });
                        }
                    }
                }
            }
        }
        4 => {
            // CHUNK_BASED
            if ibody_len > 0 {
                let ibody_end = iboff.checked_add(ibody_len).ok_or_else(|| ErofsError::BadName {
                    name: format!("inode {nid} ibody end overflow"),
                })?;
                if iboff / BLOCK_SIZE != (iboff + ibody_len - 1) / BLOCK_SIZE && iboff + ibody_len > 0 {
                    // Need to check exact Go condition: pos/block != (pos+32+ibody-1)/block && (pos+32+ibody)>0 && (pos+32+ibody-1)/block > pos/block
                    let start_block = pos / BLOCK_SIZE;
                    let ibody_last_block = (pos + COMPACT_INODE_SIZE as u64 + ibody_len - 1) / BLOCK_SIZE;
                    if start_block != ibody_last_block && iboff + ibody_len > 0 && ibody_last_block > start_block {
                        return Err(ErofsError::BadName {
                            name: format!("inode {nid} (path {path}): ibody crosses a block boundary"),
                        });
                    }
                }
                let _ = ibody_end;
            }
        }
        _ => {}
    }

    let xattrs = read_inode_xattrs(image, sb, nid).map_err(|e| {
        // Wrap with path context if needed
        match e {
            ErofsError::BadName { name } => ErofsError::BadName {
                name: format!("xattrs of {path} (nid {nid}): {name}"),
            },
            other => other,
        }
    })?;

    let kind = match mode & 0xf000 {
        0x4000 => NodeKind::Directory,
        0x8000 => NodeKind::RegularFile,
        0xa000 => NodeKind::Symlink,
        0x2000 => NodeKind::Whiteout,
        other => {
            return Err(ErofsError::BadName {
                name: format!("path {path} (nid {nid}): unexpected file type {other:#o}"),
            });
        }
    };

    let is_whiteout = kind == NodeKind::Whiteout;
    if is_whiteout && i_u != 0 {
        return Err(ErofsError::BadName {
            name: format!("whiteout {path} (nid {nid}): rdev != 0"),
        });
    }

    // Create node, check duplicate
    if nodes.contains_key(path) {
        return Err(ErofsError::BadName {
            name: format!("duplicate node for path {path:?}"),
        });
    }

    let mut node = NodeInfo {
        nid: Nid::new(nid as u32),
        kind: kind.clone(),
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

    // Insert early so duplicate detection works for children? But we need to insert before recursing to allow cycle detection via ancestors? Ancestors tracks nids, not paths.
    // We will insert after handling type-specific checks? In Go they insert before dir handling.
    // We'll insert now, then handle type.
    nodes.insert(path.to_string(), node.clone());
    // Need mutable reference to update after handling? We'll re-insert after updating.

    let data_off = iboff.checked_add(ibody_len).ok_or_else(|| ErofsError::BadName {
        name: format!("inode {nid} data_off overflow"),
    })?;
    let data_off_usize = data_off as usize;

    match mode & 0xf000 {
        0x4000 => {
            // directory
            let dir_blocks: Vec<Vec<u8>> = match layout {
                2 => {
                    // FLAT_INLINE
                    let end = data_off.checked_add(size).ok_or_else(|| ErofsError::BadName {
                        name: format!("dir {path} (nid {nid}): data end overflow"),
                    })?;
                    if end > image.len() as u64 {
                        return Err(ErofsError::Truncated {
                            needed: end,
                            have: image.len() as u64,
                        });
                    }
                    vec![image[data_off_usize..end as usize].to_vec()]
                }
                0 => {
                    // FLAT_PLAIN
                    let base = i_u;
                    let nblocks = size.checked_add(BLOCK_SIZE - 1).map(|v| v / BLOCK_SIZE).unwrap_or(0);
                    let mut out = Vec::new();
                    for b in 0..nblocks {
                        let off = base.checked_add(b).and_then(|v| v.checked_mul(BLOCK_SIZE)).ok_or_else(|| ErofsError::BadName {
                            name: format!("dir {path} (nid {nid}): block {} offset overflow", b),
                        })?;
                        let mut end = off.checked_add(BLOCK_SIZE).ok_or_else(|| ErofsError::BadName {
                            name: format!("dir {path} block end overflow"),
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
                    return Err(ErofsError::BadName {
                        name: format!("dir {path} (nid {nid}): unexpected layout {layout}"),
                    });
                }
            };

            let mut dot_seen = false;
            let mut dot_dot_seen = false;
            for (bi, block) in dir_blocks.iter().enumerate() {
                let where_ = format!("{}[{}]", path, bi);
                let entries = parse_dirent_block(block, &where_)?;
                budget.charge(entries.len() as i64, path)?;
                for (e_nid, e_ftype, e_name) in entries {
                    match e_name.as_str() {
                        "." => {
                            dot_seen = true;
                            if e_nid != nid {
                                return Err(ErofsError::BadName {
                                    name: format!(
                                        "dir {path}: '.' points at nid {e_nid}, want the directory's own nid {nid}"
                                    ),
                                });
                            }
                        }
                        ".." => {
                            dot_dot_seen = true;
                            if e_nid != parent_nid {
                                return Err(ErofsError::BadName {
                                    name: format!(
                                        "dir {path}: '..' points at nid {e_nid}, want the parent nid {parent_nid}"
                                    ),
                                });
                            }
                        }
                        _ => {
                            let child_path = join_abs_path(path, &e_name);
                            parse_walk(
                                image,
                                sb,
                                &child_path,
                                e_nid,
                                nid,
                                nodes,
                                depth + 1,
                                budget,
                            )?;
                            // Check file_type vs child mode
                            let child = nodes.get(&child_path).ok_or_else(|| ErofsError::BadName {
                                name: format!("dir {path}: dirent {:?} missing child", e_name),
                            })?;
                            let got = mode_to_ft(child.mode);
                            if got != e_ftype {
                                return Err(ErofsError::BadName {
                                    name: format!(
                                        "dir {path}: dirent {:?} file_type {e_ftype}, but child inode has file type {got}",
                                        e_name
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            if !dot_seen || !dot_dot_seen {
                return Err(ErofsError::BadName {
                    name: format!("dir {path}: missing '.' or '..' dirent"),
                });
            }
        }
        0xa000 => {
            // symlink
            if layout != 2 {
                return Err(ErofsError::BadName {
                    name: format!("symlink {path} (nid {nid}): layout {layout}, want FLAT_INLINE"),
                });
            }
            let end = data_off.checked_add(size).ok_or_else(|| ErofsError::BadName {
                name: format!("symlink {path} data end overflow"),
            })?;
            if end > image.len() as u64 {
                return Err(ErofsError::Truncated {
                    needed: end,
                    have: image.len() as u64,
                });
            }
            let target_bytes = &image[data_off_usize..end as usize];
            if target_bytes.contains(&0) {
                return Err(ErofsError::BadName {
                    name: format!("symlink {path}: target contains NUL"),
                });
            }
            let target = String::from_utf8_lossy(target_bytes).to_string();
            // Update node in map
            if let Some(n) = nodes.get_mut(path) {
                n.link_target = Some(target.clone());
            }
            node.link_target = Some(target);
        }
        0x8000 => {
            // regular file
            match layout {
                4 => {
                    // CHUNK_BASED, 4-byte entries
                    let mut start = data_off;
                    if start % 4 != 0 {
                        start += 4 - (start % 4);
                    }
                    let chunks = size.checked_add(BLOCK_SIZE - 1).map(|v| v / BLOCK_SIZE).unwrap_or(0);
                    let end = start.checked_add(chunks.checked_mul(4).ok_or_else(|| ErofsError::BadName {
                        name: format!("file {path} chunk calc overflow"),
                    })?).ok_or_else(|| ErofsError::BadName {
                        name: format!("file {path} chunk end overflow"),
                    })?;
                    if end > image.len() as u64 {
                        return Err(ErofsError::Truncated {
                            needed: end,
                            have: image.len() as u64,
                        });
                    }
                    for idx in 0..chunks {
                        let mul = idx.checked_mul(4).ok_or_else(|| ErofsError::BadName {
                            name: format!("file {path} chunk mul overflow"),
                        })?;
                        let off = start.checked_add(mul).ok_or_else(|| ErofsError::BadName {
                            name: format!("file {path} chunk add overflow"),
                        })? as usize;
                        let val = read_u32_le(image, off).unwrap_or(0);
                        if val != 0xffffffff {
                            return Err(ErofsError::BadName {
                                name: format!("file {path} chunk {idx} = {val:#010x}, want 0xffffffff (EROFS_NULL_ADDR)"),
                            });
                        }
                    }
                    if let Some(n) = nodes.get_mut(path) {
                        n.chunks = chunks as u32;
                    }
                }
                2 => {
                    if size != 0 {
                        return Err(ErofsError::BadName {
                            name: format!("file {path} (nid {nid}): FLAT_INLINE with size {size}"),
                        });
                    }
                }
                _ => {
                    return Err(ErofsError::BadName {
                        name: format!("file {path} (nid {nid}): unexpected layout {layout}"),
                    });
                }
            }
        }
        0x2000 => {
            // char device whiteout already handled
        }
        _ => {}
    }

    // check whiteout
    let n_ref = nodes.get(path).ok_or_else(|| ErofsError::BadName {
        name: format!("whiteout check missing node for {path:?}"),
    })?;
    check_whiteout_node(n_ref, path)?;

    Ok(())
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
}

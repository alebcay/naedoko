//! Deterministic layout: NID assignment, dirent planning, block accounting.
//!
//! Ports `layoutNodes` (`emit.go:375-530`) and `planDirents` (`534-570`) and the
//! dirent ordering from `TestEmitSortsDirents`. The layout consumes the
//! collected node list and the ibody sizes from `xattrs::encode_ibody` (its size
//! computation is reused, not re-derived). All arithmetic is checked; no
//! panics on data-dependent paths.

use std::collections::{BTreeMap, VecDeque};

use crate::ErofsError;
use crate::emit::collect::{CollectedKind, CollectedNode};
use crate::emit::xattrs::encode_ibody;
use crate::format::{
    BLOCK_SIZE, BlockNo, COMPACT_INODE_SIZE, DIRENT_SIZE, EXTENDED_INODE_SIZE, Nid,
};

/// On-disk layout type.
pub(crate) const LAYOUT_FLAT_PLAIN: u8 = 0;
/// On-disk layout type for inline directories, symlinks and empty files.
pub(crate) const LAYOUT_FLAT_INLINE: u8 = 2;
/// On-disk layout type for chunk-based files.
pub(crate) const LAYOUT_CHUNK_BASED: u8 = 4;

/// File type for dirents.
pub(crate) const FT_REGULAR: u8 = 1;
/// File type for dirents: directory.
pub(crate) const FT_DIR: u8 = 2;
/// File type for dirents: char device (whiteout).
pub(crate) const FT_CHARDEV: u8 = 3;
/// File type for dirents: symlink.
pub(crate) const FT_SYMLINK: u8 = 7;

/// One dirent entry as planned for a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirentEntry {
    /// NID of the child.
    pub nid: u64,
    /// File type.
    pub ftype: u8,
    /// Name.
    pub name: String,
}

/// A node after layout.
#[derive(Clone, Debug)]
pub(crate) struct LayoutNode {
    /// Absolute path (`"/"` for root).
    pub path: String,
    /// Kind.
    pub kind: CollectedKind,
    /// Permission bits.
    pub mode: u16,
    /// UID.
    pub uid: u32,
    /// GID.
    pub gid: u32,
    /// Modification time seconds.
    pub mtime_sec: u64,
    /// Modification time nanoseconds.
    pub mtime_nsec: u32,
    /// Whether this inode uses extended format (64 bytes).
    pub is_extended: bool,
    /// NID assigned.
    pub nid: Nid,
    /// Byte offset in image.
    pub pos: u64,
    /// Layout type (0,2,4).
    pub layout: u8,
    /// Inode size (for dirs: total dirent bytes; for files: file size; for symlink: target len).
    pub size: u64,
    /// Number of links.
    pub nlink: u16,
    /// Number of chunks (for regular files).
    pub ichunks: u64,
    /// Inline data (for FLAT_INLINE dirs, symlinks, empty files).
    pub inline_data: Vec<u8>,
    /// Dirent blocks (for FLAT_PLAIN dirs).
    pub dir_blocks: Vec<Vec<u8>>,
    /// First dir block number (for FLAT_PLAIN).
    pub dir_base: Option<BlockNo>,
    /// Raw ibody bytes.
    pub ibody: Vec<u8>,
    /// `i_xattr_icount`.
    pub icount: u16,
    /// Whether ACL is present (for header flag).
    pub has_acl: bool,
}

/// The full layout.
#[derive(Clone, Debug)]
pub(crate) struct Layout {
    /// Nodes in NID order (BFS, parent-first).
    pub order: Vec<LayoutNode>,
    /// Total blocks in image (inodes + dir blocks).
    pub total_blocks: u64,
    /// Minimum mtime across all inodes (sec, nsec) for superblock build_time.
    pub min_mtime: (u64, u32),
}

/// Returns the file type for a collected kind.
#[must_use]
pub(crate) fn ftype_of_kind(kind: &CollectedKind) -> u8 {
    match kind {
        CollectedKind::Dir => FT_DIR,
        CollectedKind::File => FT_REGULAR,
        CollectedKind::Symlink => FT_SYMLINK,
        CollectedKind::Whiteout => FT_CHARDEV,
    }
}

/// Aligns `n` up to 32 bytes.
///
/// Returns `None` on overflow.
#[must_use]
pub(crate) fn align32(n: u64) -> Option<u64> {
    n.checked_add(31).map(|v| v & !31)
}
/// Returns whether an inode can use the compact 32-byte format per composefs-oci 0.10.0 writer.rs:842-874.
/// Compact when mtime equals the tree minimum (sec and nsec), nlink fits u16, uid/gid fits u16, size fits u32.
#[allow(clippy::too_many_arguments)]
fn fits_in_compact(
    mtime_sec: u64,
    mtime_nsec: u32,
    min_sec: u64,
    min_nsec: u32,
    nlink: u16,
    uid: u32,
    gid: u32,
    size: u64,
) -> bool {
    if mtime_sec != min_sec || mtime_nsec != min_nsec {
        return false;
    }
    if uid > u16::MAX as u32 || gid > u16::MAX as u32 {
        return false;
    }
    if size > u32::MAX as u64 {
        return false;
    }
    // nlink already u16, so fits
    let _ = nlink;
    true
}

/// Builds a sorted dirent list for a directory.
///
/// `self_nid` and `parent_nid` are the NIDs for `"."` and `".."`.
#[must_use]
pub(crate) fn build_dirents(
    children: &[&LayoutNode],
    self_nid: u64,
    parent_nid: u64,
) -> Vec<DirentEntry> {
    let mut entries = Vec::with_capacity(children.len() + 2);
    entries.push(DirentEntry {
        nid: self_nid,
        ftype: FT_DIR,
        name: ".".to_string(),
    });
    entries.push(DirentEntry {
        nid: parent_nid,
        ftype: FT_DIR,
        name: "..".to_string(),
    });
    for c in children {
        entries.push(DirentEntry {
            nid: c.nid.get() as u64,
            ftype: ftype_of_kind(&c.kind),
            name: naedoko_util::basename(&c.path).to_string(),
        });
    }
    entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    entries
}

/// Plans dirent blocks for the given sorted entries.
///
/// Each block is at most `BLOCK_SIZE` bytes; non-final blocks are padded to
/// `BLOCK_SIZE`.
#[allow(clippy::needless_range_loop)]
pub(crate) fn plan_dirent_blocks(entries: &[DirentEntry]) -> Result<Vec<Vec<u8>>, ErofsError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    while i < entries.len() {
        let mut k = 0usize;
        let mut names_len = 0usize;
        for j in i..entries.len() {
            let nl = entries[j].name.len();
            // Check overflow for dirent bytes calculation.
            let dirent_bytes =
                DIRENT_SIZE
                    .checked_mul(k + 1)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("dirent count overflow at {}", entries[j].name),
                    })?;
            let total = dirent_bytes
                .checked_add(names_len)
                .and_then(|v| v.checked_add(nl))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("dirent block overflow at {}", entries[j].name),
                })?;
            if total > BLOCK_SIZE as usize {
                break;
            }
            k = k
                .checked_add(1)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "dirent count overflow".to_string(),
                })?;
            names_len = names_len
                .checked_add(nl)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "names len overflow".to_string(),
                })?;
        }
        if k == 0 {
            return Err(ErofsError::DirentOverflow {
                name: entries[i].name.clone(),
            });
        }
        let block_len = DIRENT_SIZE
            .checked_mul(k)
            .and_then(|v| v.checked_add(names_len))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "dirent block len overflow".to_string(),
            })?;
        let mut block = vec![0u8; block_len];
        let mut nameoff = (DIRENT_SIZE * k) as u16;
        let mut names_at = DIRENT_SIZE * k;
        for j in 0..k {
            let e = &entries[i + j];
            block[j * DIRENT_SIZE..j * DIRENT_SIZE + 8].copy_from_slice(&e.nid.to_le_bytes());
            block[j * DIRENT_SIZE + 8..j * DIRENT_SIZE + 10]
                .copy_from_slice(&nameoff.to_le_bytes());
            block[j * DIRENT_SIZE + 10] = e.ftype;
            block[j * DIRENT_SIZE + 11] = 0;
            let name_bytes = e.name.as_bytes();
            let end = names_at.checked_add(name_bytes.len()).ok_or_else(|| {
                ErofsError::InvalidStructure {
                    detail: "name copy overflow".to_string(),
                }
            })?;
            if end > block.len() {
                return Err(ErofsError::InvalidStructure {
                    detail: format!("dirent name out of bounds {}", e.name),
                });
            }
            block[names_at..end].copy_from_slice(name_bytes);
            names_at = end;
            nameoff = nameoff
                .checked_add(name_bytes.len() as u16)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("nameoff overflow for {}", e.name),
                })?;
        }
        blocks.push(block);
        i = i
            .checked_add(k)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "dirent index overflow".to_string(),
            })?;
    }
    // Pad non-final blocks to BLOCK_SIZE.
    #[allow(clippy::needless_range_loop)]
    let n = blocks.len();
    if n > 1 {
        for idx in 0..n - 1 {
            let mut padded = vec![0u8; BLOCK_SIZE as usize];
            let src_len = blocks[idx].len();
            if src_len > padded.len() {
                return Err(ErofsError::InvalidStructure {
                    detail: "block larger than block size".to_string(),
                });
            }
            padded[..src_len].copy_from_slice(&blocks[idx]);
            blocks[idx] = padded;
        }
    }
    Ok(blocks)
}

fn join_blocks(blocks: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = blocks.iter().map(|b| b.len()).sum();
    let mut out = Vec::with_capacity(total);
    for b in blocks {
        out.extend_from_slice(b);
    }
    out
}

/// Computes the deterministic layout for the collected nodes.
///
/// Mirrors `layoutNodes` in `emit.go:375-530`. The `nodes` slice must be the
/// bytewise-sorted output of `collect`; this function re-derives parent
/// relationships via `parent_rel_of` and sorts children bytewise, then BFS
/// orders for NID assignment. All arithmetic is checked.
pub(crate) fn layout_nodes(nodes: &[CollectedNode]) -> Result<Layout, ErofsError> {
    if nodes.is_empty() {
        return Err(ErofsError::InvalidStructure {
            detail: "no nodes to layout".to_string(),
        });
    }
    // Build path -> index map.
    let mut by_rel: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        by_rel.insert(n.path.clone(), idx);
    }
    let root_idx = *by_rel
        .get("/")
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: "deployment root \"/\" not found".to_string(),
        })?;

    // Prepare layout nodes with defaults.
    let mut lnodes: Vec<LayoutNode> = nodes
        .iter()
        .map(|n| LayoutNode {
            path: n.path.clone(),
            kind: n.kind.clone(),
            mode: n.mode,
            uid: n.uid,
            gid: n.gid,
            mtime_sec: n.mtime_sec,
            mtime_nsec: n.mtime_nsec,
            is_extended: false,
            nid: Nid::new(0),
            pos: 0,
            layout: 0,
            size: 0,
            nlink: 0,
            ichunks: 0,
            inline_data: Vec::new(),
            dir_blocks: Vec::new(),
            dir_base: None,
            ibody: Vec::new(),
            icount: 0,
            has_acl: false,
        })
        .collect();
    // Compute minimum mtime for build_time and compact decision.
    let mut min_sec = u64::MAX;
    let mut min_nsec = u32::MAX;
    for n in nodes {
        if n.mtime_sec < min_sec || (n.mtime_sec == min_sec && n.mtime_nsec < min_nsec) {
            min_sec = n.mtime_sec;
            min_nsec = n.mtime_nsec;
        }
    }
    if min_sec == u64::MAX {
        min_sec = 0;
        min_nsec = 0;
    }

    // Build children relationships.
    let mut children_map: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        if n.path == "/" {
            continue;
        }
        let pr = naedoko_util::parent_of(&n.path).ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("node {} has no parent", n.path),
        })?;
        let p_idx = *by_rel
            .get(&pr)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("node {}: parent {} not found", n.path, pr),
            })?;
        // Validate parent is directory.
        if nodes[p_idx].kind != CollectedKind::Dir {
            return Err(ErofsError::InvalidStructure {
                detail: format!("node {}: parent {} is not a directory", n.path, pr),
            });
        }
        children_map.entry(p_idx).or_default().push(idx);
    }
    // Sort children by base name bytewise.
    for kids in children_map.values_mut() {
        kids.sort_by(|a, b| {
            let an = naedoko_util::basename(&nodes[*a].path);
            let bn = naedoko_util::basename(&nodes[*b].path);
            an.as_bytes().cmp(bn.as_bytes())
        });
    }

    // BFS order.
    let mut order: Vec<usize> = Vec::with_capacity(nodes.len());
    let mut queue: VecDeque<usize> = VecDeque::from([root_idx]);
    while let Some(cur) = queue.pop_front() {
        order.push(cur);
        if let Some(kids) = children_map.get(&cur) {
            for &kid in kids {
                queue.push_back(kid);
            }
        }
    }
    if order.len() != nodes.len() {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "BFS order len {} != nodes len {} (orphan nodes?)",
                order.len(),
                nodes.len()
            ),
        });
    }

    // First pass: resolve ibodies, nlink, layouts, dir blocks (sizing with zero NIDs).
    for &idx in &order {
        let collected = &nodes[idx];
        // Encode ibody using task 3's size computation.
        let enc = encode_ibody(&collected.synthesized_xattrs)?;
        lnodes[idx].ibody = enc.data;
        lnodes[idx].icount = enc.icount;
        lnodes[idx].has_acl = enc.has_acl;

        let ibody_len = lnodes[idx].ibody.len() as u64;

        // Count subdirs.
        let subdirs = children_map
            .get(&idx)
            .map(|kids| {
                kids.iter()
                    .filter(|&&kid| nodes[kid].kind == CollectedKind::Dir)
                    .count()
            })
            .unwrap_or(0);

        match collected.kind {
            CollectedKind::Dir => {
                let nlink = 2u16.checked_add(subdirs as u16).ok_or_else(|| {
                    ErofsError::InvalidStructure {
                        detail: format!("nlink overflow for {}", collected.path),
                    }
                })?;
                lnodes[idx].nlink = nlink;
            }
            CollectedKind::File => {
                let fsize = match &collected.file_content {
                    Some(crate::emit::model::FileContent::Bytes(b)) => b.len() as u64,
                    Some(crate::emit::model::FileContent::Object { size, .. }) => *size,
                    Some(crate::emit::model::FileContent::FsVerityObject { size, .. }) => *size,
                    None => 0u64,
                };
                if fsize > u32::MAX as u64 {
                    return Err(ErofsError::FileTooLarge {
                        path: collected.path.clone(),
                        size: fsize,
                    });
                }
                lnodes[idx].size = fsize;
                if fsize == 0 {
                    lnodes[idx].layout = LAYOUT_FLAT_INLINE;
                    lnodes[idx].ichunks = 0;
                } else {
                    lnodes[idx].layout = LAYOUT_CHUNK_BASED;
                    let chunks = fsize
                        .checked_add(BLOCK_SIZE - 1)
                        .and_then(|v| v.checked_div(BLOCK_SIZE))
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: format!("chunk calc overflow for {}", collected.path),
                        })?;
                    lnodes[idx].ichunks = chunks;
                }
                lnodes[idx].nlink = 1;
            }
            CollectedKind::Symlink => {
                let target = collected.symlink_target.as_ref().ok_or_else(|| {
                    ErofsError::InvalidStructure {
                        detail: format!("symlink {} missing target", collected.path),
                    }
                })?;
                let tlen = target.len() as u64;
                // Check fits in block.
                let avail = BLOCK_SIZE
                    .checked_sub(COMPACT_INODE_SIZE as u64)
                    .and_then(|v| v.checked_sub(ibody_len))
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("symlink {} ibody too large", collected.path),
                    })?;
                if tlen > avail {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!(
                            "node {}: symlink too long for inline storage ({} bytes)",
                            collected.path,
                            target.len()
                        ),
                    });
                }
                lnodes[idx].layout = LAYOUT_FLAT_INLINE;
                lnodes[idx].inline_data = target.as_bytes().to_vec();
                lnodes[idx].size = tlen;
                lnodes[idx].nlink = 1;
            }
            CollectedKind::Whiteout => {
                lnodes[idx].layout = LAYOUT_FLAT_PLAIN;
                lnodes[idx].size = 0;
                lnodes[idx].nlink = 1;
            }
        }

        // Determine compact vs extended for this inode before directory block sizing.
        // For directories, size for fits check is total dirent bytes (or 0 before we compute blocks) - use 0 for decision,
        // but spec says size must fit u32; directory size will be total dirent bytes which fits.
        // To avoid circular dependency, use provisional size 0 for dirs, and later re-evaluate after total is known.
        // For files/symlinks etc we already have size. For dirs we postpone decision until after total is known.
        // Here we defer: for Dir, assume compact initially, then re-check after total.
        if collected.kind != CollectedKind::Dir {
            let is_ext = !fits_in_compact(
                collected.mtime_sec,
                collected.mtime_nsec,
                min_sec,
                min_nsec,
                lnodes[idx].nlink,
                collected.uid,
                collected.gid,
                lnodes[idx].size,
            );
            lnodes[idx].is_extended = is_ext;
        }
        // Handle directory layout based on dirent sizing.
        if collected.kind == CollectedKind::Dir {
            // Build sizing entries with zero NIDs.
            let kids = children_map.get(&idx).cloned().unwrap_or_default();
            // Need LayoutNode refs for build_dirents: use current lnodes as placeholder with zero NIDs for sizing.
            // For sizing, NIDs don't affect block sizes (only names), so we can use dummy.
            let mut dummy_children: Vec<LayoutNode> = Vec::with_capacity(kids.len());
            for &kid in &kids {
                // Use path and kind, nid zero for sizing.
                dummy_children.push(LayoutNode {
                    path: nodes[kid].path.clone(),
                    kind: nodes[kid].kind.clone(),
                    mode: nodes[kid].mode,
                    uid: nodes[kid].uid,
                    gid: nodes[kid].gid,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    is_extended: false,
                    nid: Nid::new(0),
                    pos: 0,
                    layout: 0,
                    size: 0,
                    nlink: 0,
                    ichunks: 0,
                    inline_data: Vec::new(),
                    dir_blocks: Vec::new(),
                    dir_base: None,
                    ibody: Vec::new(),
                    icount: 0,
                    has_acl: false,
                });
            }
            let refs: Vec<&LayoutNode> = dummy_children.iter().collect();
            let entries = build_dirents(&refs, 0, 0);
            let blocks = plan_dirent_blocks(&entries)?;
            let total: u64 = blocks
                .iter()
                .try_fold(0u64, |acc, b| acc.checked_add(b.len() as u64))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("dir total overflow for {}", collected.path),
                })?;
            // Now decide compact vs extended with actual dir size
            let is_ext = !fits_in_compact(
                collected.mtime_sec,
                collected.mtime_nsec,
                min_sec,
                min_nsec,
                lnodes[idx].nlink,
                collected.uid,
                collected.gid,
                total,
            );
            lnodes[idx].is_extended = is_ext;
            let inode_sz = if is_ext {
                EXTENDED_INODE_SIZE as u64
            } else {
                COMPACT_INODE_SIZE as u64
            };
            let core_plus_dir = inode_sz
                .checked_add(ibody_len)
                .and_then(|v| v.checked_add(total))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("dir size overflow for {}", collected.path),
                })?;
            if core_plus_dir <= BLOCK_SIZE {
                lnodes[idx].layout = LAYOUT_FLAT_INLINE;
                lnodes[idx].size = total;
                lnodes[idx].inline_data = join_blocks(&blocks);
            } else {
                lnodes[idx].layout = LAYOUT_FLAT_PLAIN;
                lnodes[idx].size = total;
                lnodes[idx].dir_blocks = blocks;
            }
        }
    }

    // Assign NIDs and positions (BFS parent-first).
    let mut pos: u64 = 36 * COMPACT_INODE_SIZE as u64;
    for &idx in &order {
        let ibody_len = lnodes[idx].ibody.len() as u64;
        let inline_payload: u64 = if lnodes[idx].layout == LAYOUT_FLAT_INLINE {
            lnodes[idx].inline_data.len() as u64
        } else {
            0
        };
        let chunk_len: u64 =
            lnodes[idx]
                .ichunks
                .checked_mul(4)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("chunk len overflow for {}", lnodes[idx].path),
                })?;
        let inode_sz = if lnodes[idx].is_extended {
            EXTENDED_INODE_SIZE as u64
        } else {
            COMPACT_INODE_SIZE as u64
        };
        let core = inode_sz
            .checked_add(ibody_len)
            .and_then(|v| v.checked_add(inline_payload))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("core overflow for {}", lnodes[idx].path),
            })?;
        // Pad if would cross block.
        if !pos.is_multiple_of(BLOCK_SIZE) {
            let rem = pos % BLOCK_SIZE;
            let sum = rem
                .checked_add(core)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("pos+core overflow for {}", lnodes[idx].path),
                })?;
            if sum > BLOCK_SIZE {
                let pad =
                    BLOCK_SIZE
                        .checked_sub(rem)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: "pad overflow".to_string(),
                        })?;
                pos = pos
                    .checked_add(pad)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("pos pad overflow for {}", lnodes[idx].path),
                    })?;
            }
        }
        let nid_val = pos.checked_div(COMPACT_INODE_SIZE as u64).ok_or_else(|| {
            ErofsError::InvalidStructure {
                detail: format!("nid div overflow for {}", lnodes[idx].path),
            }
        })?;
        if nid_val > u32::MAX as u64 {
            return Err(ErofsError::InvalidStructure {
                detail: format!("nid overflow for {}", lnodes[idx].path),
            });
        }
        lnodes[idx].nid = Nid::new(nid_val as u32);
        lnodes[idx].pos = pos;
        let total_slot = inode_sz
            .checked_add(ibody_len)
            .and_then(|v| v.checked_add(inline_payload))
            .and_then(|v| v.checked_add(chunk_len))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("slot overflow for {}", lnodes[idx].path),
            })?;
        let aligned = align32(total_slot).ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("align overflow for {}", lnodes[idx].path),
        })?;
        pos = pos
            .checked_add(aligned)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("pos advance overflow for {}", lnodes[idx].path),
            })?;
    }

    // Patch directory entries with final NIDs and re-plan blocks.
    // Build a map from path to current nid for lookup.
    let mut path_to_nid: BTreeMap<String, u64> = BTreeMap::new();
    for &idx in &order {
        path_to_nid.insert(lnodes[idx].path.clone(), lnodes[idx].nid.get() as u64);
    }
    // Need a separate structure to get children refs with real NIDs for dirent building.
    // We will iterate order and for each dir, collect its children LayoutNodes with current NIDs.
    for &idx in &order {
        if nodes[idx].kind != CollectedKind::Dir {
            continue;
        }
        let self_nid = lnodes[idx].nid.get() as u64;
        let parent_nid = match naedoko_util::parent_of(&lnodes[idx].path) {
            None => self_nid,
            Some(pr) => {
                let p_nid = path_to_nid
                    .get(&pr)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("parent {} not found for {}", pr, lnodes[idx].path),
                    })?;
                *p_nid
            }
        };
        let kids_idx = children_map.get(&idx).cloned().unwrap_or_default();
        // Build refs with current NIDs.
        let mut child_refs: Vec<LayoutNode> = Vec::with_capacity(kids_idx.len());
        for &kid in &kids_idx {
            child_refs.push(lnodes[kid].clone());
        }
        let refs: Vec<&LayoutNode> = child_refs.iter().collect();
        let entries = build_dirents(&refs, self_nid, parent_nid);
        let blocks = plan_dirent_blocks(&entries)?;
        if lnodes[idx].layout == LAYOUT_FLAT_INLINE {
            lnodes[idx].inline_data = join_blocks(&blocks);
            // size already set, but recompute to be safe (should match)
            let total: u64 = blocks
                .iter()
                .try_fold(0u64, |acc, b| acc.checked_add(b.len() as u64))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "dir inline total overflow".to_string(),
                })?;
            lnodes[idx].size = total;
        } else {
            lnodes[idx].dir_blocks = blocks;
            let total: u64 = lnodes[idx]
                .dir_blocks
                .iter()
                .try_fold(0u64, |acc, b| acc.checked_add(b.len() as u64))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "dir plain total overflow".to_string(),
                })?;
            lnodes[idx].size = total;
        }
    }

    // Dir blocks placement after inodes.
    let dir_base_val = pos
        .checked_add(BLOCK_SIZE - 1)
        .and_then(|v| v.checked_div(BLOCK_SIZE))
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: "dir_base overflow".to_string(),
        })?;
    if dir_base_val > u32::MAX as u64 {
        return Err(ErofsError::InvalidStructure {
            detail: "dir_base too large".to_string(),
        });
    }
    let mut cursor = dir_base_val;
    for &idx in &order {
        if lnodes[idx].kind == CollectedKind::Dir && lnodes[idx].layout == LAYOUT_FLAT_PLAIN {
            if cursor > u32::MAX as u64 {
                return Err(ErofsError::InvalidStructure {
                    detail: "dir cursor overflow".to_string(),
                });
            }
            lnodes[idx].dir_base = Some(BlockNo::new(cursor as u32));
            let nb = lnodes[idx].dir_blocks.len() as u64;
            cursor = cursor
                .checked_add(nb)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "cursor add overflow".to_string(),
                })?;
        }
    }
    let total_blocks = cursor;

    // Build ordered result in BFS order.
    let mut ordered_nodes: Vec<LayoutNode> = Vec::with_capacity(order.len());
    for &idx in &order {
        ordered_nodes.push(lnodes[idx].clone());
    }

    Ok(Layout {
        order: ordered_nodes,
        total_blocks,
        min_mtime: (min_sec, min_nsec),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::emit::collect::collect;
    use crate::emit::model::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec};
    use crate::emit::test_helpers::{selinux_root, selinux_val};
    use std::collections::BTreeMap;

    fn empty_root() -> DirSpec {
        DirSpec::new("/", 0o755, 0, 0, selinux_root(), Vec::new())
    }

    // Helper to decode dirent blocks into name list for assertions.
    fn decode_dirent_names(blocks: &[Vec<u8>]) -> Vec<String> {
        let mut out = Vec::new();
        for block in blocks {
            if block.len() < DIRENT_SIZE {
                continue;
            }
            let first_nameoff = u16::from_le_bytes([block[8], block[9]]) as usize;
            if first_nameoff == 0 || !first_nameoff.is_multiple_of(DIRENT_SIZE) {
                continue;
            }
            let ndirents = first_nameoff / DIRENT_SIZE;
            for i in 0..ndirents {
                let off = i * DIRENT_SIZE;
                let nameoff = u16::from_le_bytes([block[off + 8], block[off + 9]]) as usize;
                let next_off = if i + 1 < ndirents {
                    u16::from_le_bytes([
                        block[(i + 1) * DIRENT_SIZE + 8],
                        block[(i + 1) * DIRENT_SIZE + 9],
                    ]) as usize
                } else {
                    block.len()
                };
                let mut end = next_off;
                if i + 1 == ndirents {
                    #[allow(clippy::needless_range_loop)]
                    for p in nameoff..block.len() {
                        if block[p] == 0 {
                            end = p;
                            break;
                        }
                    }
                }
                if nameoff < end && end <= block.len() {
                    out.push(String::from_utf8_lossy(&block[nameoff..end]).to_string());
                }
            }
        }
        out
    }

    #[test]
    fn emits_sorts_dirents() {
        // Port of TestEmitSortsDirents :427 — dirents must be bytewise sorted.
        let mut root = empty_root();
        for name in &["zeta", "Alpha", "beta", "GAMMA", "delta"] {
            root.children.push(EntrySpec::File(FileSpec::new(
                *name,
                0o644,
                0,
                0,
                selinux_root(),
                FileContent::Bytes(name.as_bytes().to_vec()),
            )));
        }
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let layout = layout_nodes(&nodes).expect("layout");
        let root_node = layout
            .order
            .iter()
            .find(|n| n.path == "/")
            .expect("root missing");
        let blocks: Vec<Vec<u8>> = if root_node.layout == LAYOUT_FLAT_INLINE {
            if root_node.inline_data.is_empty() {
                Vec::new()
            } else {
                vec![root_node.inline_data.clone()]
            }
        } else {
            root_node.dir_blocks.clone()
        };
        let names = decode_dirent_names(&blocks);
        let mut sorted = names.clone();
        sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(names, sorted, "dirents not bytewise sorted: {names:?}");
        let expected = ["Alpha", "GAMMA", "beta", "delta", "zeta"];
        for exp in expected {
            assert!(
                names.contains(&exp.to_string()),
                "missing {exp} in {names:?}"
            );
        }
        // Ensure "." and ".." present and first after sorting.
        assert!(names.contains(&".".to_string()));
        assert!(names.contains(&"..".to_string()));
    }

    #[test]
    fn large_dir_flat_plain() {
        // Port of TestEmitLargeDirFlatPlain :445 — large dir must be FLAT_PLAIN.
        let mut root = empty_root();
        let mut big_children = Vec::new();
        for i in 0..400 {
            let name = format!("file-{i:04}-with-a-somewhat-long-name.bin");
            let name2 = name.clone();
            big_children.push(EntrySpec::File(FileSpec::new(
                name,
                0o644,
                0,
                0,
                selinux_root(),
                FileContent::Bytes(name2.as_bytes().to_vec()),
            )));
        }
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "big",
            0o755,
            0,
            0,
            selinux_root(),
            big_children,
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let layout = layout_nodes(&nodes).expect("layout");
        let big = layout
            .order
            .iter()
            .find(|n| n.path == "/big")
            .expect("/big missing");
        assert_eq!(
            big.layout, LAYOUT_FLAT_PLAIN,
            "/big layout want FLAT_PLAIN got {}",
            big.layout
        );
        assert!(big.size > BLOCK_SIZE, "/big size {} want > block", big.size);
        assert_eq!(big.nlink, 2, "/big nlink want 2 got {}", big.nlink);
        assert!(big.dir_blocks.len() > 1, "want multi-block dirents");
    }

    #[test]
    fn inode_block_padding() {
        // Port of TestEmitInodeBlockPadding :588 — inode+ibody+payload must not span block.
        let mut root = empty_root();
        for i in 0..120 {
            let mut xa = BTreeMap::new();
            xa.insert(
                "security.selinux".to_string(),
                selinux_val("system_u:object_r:lib_t:s0"),
            );
            xa.insert("user.pad".to_string(), vec![i as u8; 800]);
            root.children.push(EntrySpec::File(FileSpec::new(
                format!("f-{i:03}"),
                0o644,
                0,
                0,
                xa,
                FileContent::Bytes(vec![i as u8; 512]),
            )));
        }
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let layout = layout_nodes(&nodes).expect("layout");
        for node in &layout.order {
            let core = (COMPACT_INODE_SIZE as u64)
                .checked_add(node.ibody.len() as u64)
                .and_then(|v| {
                    if node.layout == LAYOUT_FLAT_INLINE {
                        v.checked_add(node.inline_data.len() as u64)
                    } else {
                        Some(v)
                    }
                })
                .expect("core overflow");
            if node.pos % BLOCK_SIZE != 0 {
                let rem = node.pos % BLOCK_SIZE;
                assert!(
                    rem.checked_add(core).unwrap() <= BLOCK_SIZE,
                    "inode {} at pos {} core {} spans block: rem {}",
                    node.path,
                    node.pos,
                    core,
                    rem
                );
            }
            assert_eq!(node.pos % 32, 0, "pos not 32-aligned for {}", node.path);
        }
        for i in 0..120 {
            let p = format!("/f-{i:03}");
            assert!(layout.order.iter().any(|n| n.path == p), "missing {p}");
        }
    }

    #[test]
    fn padded_root_dotdot_nid() {
        // Port of TestEmitPaddedRootDotDotNID dotdot_nid_test.go:74
        let mut xa = selinux_root();
        xa.insert("user.big".to_string(), vec![b'v'; 2840]);
        let mut root = DirSpec::new("/", 0o755, 0, 0, xa, Vec::new());
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "usr",
            0o755,
            0,
            0,
            selinux_root(),
            Vec::new(),
        )));
        let mut big_children = Vec::new();
        for i in 0..400 {
            big_children.push(EntrySpec::File(FileSpec::new(
                format!("f-{i:03}"),
                0o644,
                0,
                0,
                selinux_root(),
                FileContent::Bytes(b"x".to_vec()),
            )));
        }
        root.children.push(EntrySpec::Dir(DirSpec::new(
            "big",
            0o755,
            0,
            0,
            selinux_root(),
            big_children,
        )));
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let nodes = collect(&spec).expect("collect");
        let layout = layout_nodes(&nodes).expect("layout");
        let root_node = layout
            .order
            .iter()
            .find(|n| n.path == "/")
            .expect("root missing");
        assert_ne!(
            root_node.nid.get(),
            36,
            "precondition: root nid still 36, enlarge xattr"
        );
        let dotdot_of = |path: &str| -> u64 {
            let node = layout.order.iter().find(|n| n.path == path).unwrap();
            let blocks = if node.layout == LAYOUT_FLAT_INLINE {
                if node.inline_data.is_empty() {
                    vec![]
                } else {
                    vec![node.inline_data.clone()]
                }
            } else {
                node.dir_blocks.clone()
            };
            for block in &blocks {
                if block.len() < DIRENT_SIZE {
                    continue;
                }
                let first_nameoff = u16::from_le_bytes([block[8], block[9]]) as usize;
                let ndirents = first_nameoff / DIRENT_SIZE;
                for i in 0..ndirents {
                    let off = i * DIRENT_SIZE;
                    let nid = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
                    let nameoff = u16::from_le_bytes([block[off + 8], block[off + 9]]) as usize;
                    let next_off = if i + 1 < ndirents {
                        u16::from_le_bytes([
                            block[(i + 1) * DIRENT_SIZE + 8],
                            block[(i + 1) * DIRENT_SIZE + 9],
                        ]) as usize
                    } else {
                        block.len()
                    };
                    let mut end = next_off;
                    if i + 1 == ndirents {
                        #[allow(clippy::needless_range_loop)]
                        for p in nameoff..block.len() {
                            if block[p] == 0 {
                                end = p;
                                break;
                            }
                        }
                    }
                    if nameoff < end {
                        let name = String::from_utf8_lossy(&block[nameoff..end]);
                        if name == ".." {
                            return nid;
                        }
                    }
                }
            }
            panic!("no .. found for {path}");
        };
        let root_dotdot = dotdot_of("/");
        assert_eq!(
            root_dotdot,
            root_node.nid.get() as u64,
            "root .. want self nid"
        );
        for path in ["/big", "/usr"] {
            let got = dotdot_of(path);
            assert_eq!(got, root_node.nid.get() as u64, "{path} .. want root nid");
        }
    }
}

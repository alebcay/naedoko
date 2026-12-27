//! Planner: BFS inode assignment, hardlink aliasing, validation, the
//! bump allocator and the one allocation pass.
//!
//! Ports `internal/disk/xfs.go:104-287` (planning, BFS, hardlinks),
//! `internal/disk/xfs_layout.go:9-105` (allocator with reserved
//! windows) and `xfs_layout.go:194-453` (`layout`/`layoutDir`: the one
//! breadth-first pass that interleaves file-extent and
//! directory-block allocation). Determinism is load-bearing: BFS
//! order from the root, bytewise-sorted entries, bump allocator with
//! reserved windows (log at `xfsLogStartRel`, first data blocks per
//! `newXFSAllocator` chunkEnd logic).

use std::collections::{BTreeMap, BTreeSet};

use crate::XfsError;
use crate::dir::{
    DIR_FREE_BESTS_MAX, DIR_LEAF_N_MAX, DirEntry, dir_bestfrees, dir_entry_lists,
    encode_dir_block_format, encode_dir_free_block, encode_dir_leaf_block, encode_dir_node_block,
    encode_shortform_dir, leaf_entries_for, leaf1_capacity, pack_dir_data_blocks, split_leaf_even,
};
use crate::format::{
    ATTR_ROOT, ATTR_SECURE, BLOCK_SIZE, DIR_FREE_DBLK, DIR_LEAF_DBLK, FMT_EXTENTS, FMT_LOCAL,
    FT_DIR, FT_REG_FILE, FT_SYMLINK, INODE_LITERAL_SIZE, INODES_PER_CHUNK, LOG_BLOCKS,
    MAX_BMBT_EXTLEN, SYMLINK_MAXLEN,
};
use crate::inode::Extent;
use crate::spec::{EntrySpec, XfsSpec, validate_xfs_name};

/// Minimum filesystem blocks for the internal log to fit after the
/// reserved metadata blocks (`internal/disk/xfs_layout.go:25`).
pub const MIN_DATABLOCKS: u64 = 16 + LOG_BLOCKS as u64;

/// Returns the block offset of the internal log in the single AG,
/// computed in signed arithmetic so undersized geometries are detected
/// instead of wrapping (`xfs_layout.go:32-34`).
#[must_use]
pub fn xfs_log_start_rel(dblocks: u64) -> i64 {
    // Go: int64(dblocks) - xfsLogBlocks (where xfsLogBlocks is int64)
    // Intentional divergence: Go wraps int64 arithmetic; this saturates at
    // i64::MAX — any real image has dblocks far below 2^63, the Go wrap is a bug class this workspace does not replicate.
    i64::try_from(dblocks).unwrap_or(i64::MAX) - i64::from(LOG_BLOCKS)
}

/// Validates that the internal log fits after the reserved metadata
/// blocks (`xfs_layout.go:36-43`).
pub fn xfs_check_log_geometry(dblocks: u64) -> Result<(), XfsError> {
    let rel = xfs_log_start_rel(dblocks);
    if rel < 16 {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "xfs image too small: {dblocks} blocks ({} bytes); the {}-block internal log must fit after the allocation group's metadata (minimum {MIN_DATABLOCKS} blocks, a ~4.1 MiB image)",
                dblocks * BLOCK_SIZE as u64,
                LOG_BLOCKS,
            ),
        });
    }
    Ok(())
}

/// Bump allocator with reserved windows (`xfs_layout.go:13-58`).
#[derive(Debug)]
pub struct XfsAllocator {
    /// Total datablocks.
    pub dblocks: u64,
    /// Next free agbno.
    pub next: u64,
    /// First agbno of the internal log.
    pub limit: u64,
    /// Used ranges `[start, end)`.
    pub used: Vec<[u64; 2]>,
}

impl XfsAllocator {
    /// Creates a new allocator, reserving AG metadata, inode chunks and
    /// the internal log (`newXFSAllocator` at `xfs_layout.go:45-58`).
    pub fn new(dblocks: u64, chunk_end: u64) -> Result<Self, XfsError> {
        xfs_check_log_geometry(dblocks)?;
        let log_rel = xfs_log_start_rel(dblocks);
        // The signed check above guarantees log_rel >=16.
        let log_rel_u = log_rel as u64;
        if chunk_end > log_rel_u {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "xfs image too small: {dblocks} blocks ({} bytes); the inode chunks end at block {chunk_end}, past the {}-block internal log at block {log_rel_u}",
                    dblocks * BLOCK_SIZE as u64,
                    LOG_BLOCKS,
                ),
            });
        }
        let a = Self {
            dblocks,
            next: chunk_end,
            limit: log_rel_u,
            used: vec![[0, chunk_end], [log_rel_u, dblocks]],
        };
        Ok(a)
    }

    /// Allocates `need` contiguous blocks, returning the first fsb.
    pub fn alloc(&mut self, need: u64) -> Result<u64, XfsError> {
        // Checked addition for overflow safety.
        let end = self
            .next
            .checked_add(need)
            .ok_or(XfsError::InvalidGeometry {
                detail: "allocator overflow".to_string(),
            })?;
        if end <= self.limit {
            let start = self.next;
            self.next = end;
            self.used.push([start, end]);
            Ok(start)
        } else {
            Err(XfsError::InvalidGeometry {
                detail: "xfs image too small for the tree".to_string(),
            })
        }
    }

    /// Returns sorted free extents `[start, end)`.
    #[must_use]
    pub fn free_extents(&self) -> Vec<[u64; 2]> {
        let limit = self.dblocks;
        let mut used = self.used.clone();
        used.sort_by_key(|r| r[0]);
        let mut free = Vec::new();
        let mut prev = 0u64;
        for r in &used {
            if r[0] > prev {
                free.push([prev, r[0]]);
            }
            if r[1] > prev {
                prev = r[1];
            }
        }
        if prev < limit {
            free.push([prev, limit]);
        }
        // Remove zero-length and merge adjacency (as Go does).
        let mut merged: Vec<[u64; 2]> = Vec::new();
        for r in free {
            if r[1] <= r[0] {
                continue;
            }
            if let Some(last) = merged.last_mut()
                && last[1] == r[0]
            {
                last[1] = r[1];
                continue;
            }
            merged.push(r);
        }
        merged
    }
}

/// One planned entry (inode assignment output).
#[derive(Clone, Debug)]
pub struct PlannedEntry {
    /// Absolute path.
    pub path: String,
    /// Relative path (no leading `/`, `""` for root).
    pub rel: String,
    /// Assigned inode number.
    pub ino: u64,
    /// Is a directory.
    pub is_dir: bool,
    /// Is a symlink.
    pub is_symlink: bool,
    /// Hardlink group index, if any.
    pub hl_group: Option<usize>,
    /// Permission bits (low 12 bits; type bits implied).
    pub mode: u32,
    /// Owner UID (`-1` means unmapped, clamped to 0 at emission).
    pub uid: i32,
    /// Owner GID.
    pub gid: i32,
    /// Extended attributes, ordered for determinism.
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// File bytes, if this entry is a regular file.
    pub file_content: Option<Vec<u8>>,
    /// Symlink target, if this entry is a symlink.
    pub symlink_target: Option<String>,
}

/// The emission plan: inode numbers and allocator state.
#[derive(Debug)]
pub struct Plan {
    /// Planned entries (one per spec entry plus synthetic `lost+found`).
    pub entries: Vec<PlannedEntry>,
    /// Inode → path map for lookups.
    pub by_ino: BTreeMap<u64, String>,
    /// Path → inode map.
    pub by_path: BTreeMap<String, u64>,
    /// Allocator (with reserved windows).
    pub alloc: XfsAllocator,
    /// Number of inode chunks needed.
    pub chunks_needed: u64,
    /// Hardlink groups as ordered lists of member paths.
    ///
    /// Each group is `[representative, alias1, alias2, ...]`, sorted
    /// deterministically by member path (see `plan` divergences).
    pub hl_groups: Vec<Vec<String>>,
    /// Parent → children mapping for directory nlink computation.
    ///
    /// Key is parent `rel` (`""` for root), value is child `rel`s in
    /// deterministic order.
    pub children_map: BTreeMap<String, Vec<String>>,
}

impl Plan {
    /// Returns the `nlink` count for the entry at `path`.
    ///
    /// Directories: `2 + child_dirs`. Hardlinked files/symlinks:
    /// group size. Others: `1`.
    #[must_use]
    pub fn nlink_for_path(&self, path: &str) -> u32 {
        // Find entry.
        let Some(entry) = self.entries.iter().find(|e| e.path == path) else {
            return 1;
        };
        if entry.is_dir {
            // Count child dirs via children_map.
            let rel = if path == "/" {
                String::new()
            } else {
                path.strip_prefix('/').unwrap_or(path).to_string()
            };
            let n_child_dirs = self
                .children_map
                .get(&rel)
                .map(|kids| {
                    kids.iter()
                        .filter(|child_rel| {
                            let child_path = if child_rel.is_empty() {
                                "/".to_string()
                            } else {
                                format!("/{child_rel}")
                            };
                            self.entries
                                .iter()
                                .find(|e| e.path == child_path)
                                .is_some_and(|e| e.is_dir)
                        })
                        .count()
                })
                .unwrap_or(0);
            return 2 + n_child_dirs as u32;
        }
        if let Some(group_idx) = entry.hl_group
            && let Some(group) = self.hl_groups.get(group_idx)
        {
            return group.len() as u32;
        }
        // Also check if path is member of a group where it is representative but
        // entry.hl_group is set — covered above. For safety, scan groups.
        for g in &self.hl_groups {
            if g.contains(&path.to_string()) {
                return g.len() as u32;
            }
        }
        1
    }

    /// Returns the planned entry for `path`, if any.
    #[must_use]
    pub fn entry_for_path(&self, path: &str) -> Option<&PlannedEntry> {
        self.entries.iter().find(|e| e.path == path)
    }

    /// Returns the distinct inode numbers including the reserved
    /// metadata inodes 129 and 130.
    #[must_use]
    pub fn distinct_inos(&self) -> std::collections::BTreeSet<u64> {
        let mut s = std::collections::BTreeSet::new();
        s.insert(129);
        s.insert(130);
        for ino in self.by_ino.keys() {
            s.insert(*ino);
        }
        s
    }
}

// ---------------------------------------------------------------------------
// The layout pass (`xfs_layout.go:194-453`)
// ---------------------------------------------------------------------------

/// Per-inode emission data from the layout pass.
///
/// One entry exists per distinct inode: hardlink aliases share their
/// representative's entry.
#[derive(Clone, Debug)]
pub struct LayoutEntry {
    /// Inode format: `FMT_LOCAL` or `FMT_EXTENTS`.
    pub format: u8,
    /// File size in bytes (`di_size`).
    pub size: u64,
    /// Block count (`di_nblocks`).
    pub nblocks: u64,
    /// Extent list, ordered by file offset.
    pub extents: Vec<Extent>,
    /// Inline payload for `FMT_LOCAL`: the shortform directory or the
    /// symlink target.
    pub local_data: Vec<u8>,
    /// Encoded directory blocks in physical order, for block, leaf and
    /// node directories. The order matches the extent order, so the
    /// writer walks extents and blocks together.
    pub dir_blocks: Vec<Vec<u8>>,
}

/// The layout pass result: emission data per inode number.
#[derive(Debug, Default)]
pub struct Layout {
    /// Emission data, keyed by inode number.
    pub by_ino: BTreeMap<u64, LayoutEntry>,
}

/// Returns whether `path` is its hardlink group's representative
/// (`xfs_layout.go:236-239`). An entry outside a group represents
/// itself.
pub(crate) fn is_representative(plan: &Plan, path: &str, hl_group: Option<usize>) -> bool {
    match hl_group.and_then(|g| plan.hl_groups.get(g)) {
        Some(group) => group.first().is_some_and(|rep| rep == path),
        None => true,
    }
}

/// Builds the child entries of the directory at `rel`.
///
/// Names are the base name; the file type comes from the child entry
/// (`xfs_layout.go:116-149`).
fn child_entries(plan: &Plan, rel: &str, idx_by_rel: &BTreeMap<String, usize>) -> Vec<DirEntry> {
    let mut out = Vec::new();
    let Some(kids) = plan.children_map.get(rel) else {
        return out;
    };
    for child_rel in kids {
        let Some(&ci) = idx_by_rel.get(child_rel) else {
            continue;
        };
        let child = &plan.entries[ci];
        let base = if rel.is_empty() {
            child_rel.clone()
        } else {
            child_rel
                .get(rel.len() + 1..)
                .unwrap_or(child_rel.as_str())
                .to_string()
        };
        let ftype = if child.is_dir {
            FT_DIR
        } else if child.is_symlink {
            FT_SYMLINK
        } else {
            FT_REG_FILE
        };
        out.push(DirEntry {
            name: base,
            ino: child.ino,
            ftype,
        });
    }
    out
}

/// Runs the one allocation pass (`xfs_layout.go:194-284`).
///
/// One breadth-first pass interleaves file-extent and directory-block
/// allocation in BFS order, so the block order on disk is a pure
/// function of the tree. Directories pick their format and emit their
/// blocks per `layoutDir` (`xfs_layout.go:294-453`). The pass mutates
/// the plan's allocator; call it once per plan.
///
/// Divergence from Go (`xfs_layout.go:199-210`): the agino window check
/// is subsumed by the `chunk_end <= logRel` invariant for the pinned
/// single-AG geometry — the failure message differs, the boundary is
/// identical.
pub fn layout(spec: &XfsSpec, plan: &mut Plan) -> Result<Layout, XfsError> {
    let fsuuid = spec.uuid;
    let mut by_ino: BTreeMap<u64, LayoutEntry> = BTreeMap::new();

    // Entry index by rel, so big directories avoid O(n) scans.
    let idx_by_rel: BTreeMap<String, usize> = plan
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.rel.clone(), i))
        .collect();

    // BFS iteration order for locality (`xfs_layout.go:221-231`).
    let mut queue: Vec<String> = vec![String::new()];
    let mut qpos = 0;
    while qpos < queue.len() {
        let rel = queue[qpos].clone();
        qpos += 1;
        if let Some(kids) = plan.children_map.get(&rel) {
            for k in kids {
                queue.push(k.clone());
            }
        }
    }

    for rel in &queue {
        let Some(&ei) = idx_by_rel.get(rel) else {
            continue;
        };
        let (ino, is_dir, is_symlink, hl_group, path) = {
            let e = &plan.entries[ei];
            (e.ino, e.is_dir, e.is_symlink, e.hl_group, e.path.clone())
        };
        if is_dir {
            let le = layout_dir_entry(plan, ei, &idx_by_rel, fsuuid)?;
            by_ino.insert(ino, le);
            continue;
        }
        // Divergence from Go (xfs_layout.go:251, 271-280; xfs_write.go:80-83): Go sets
        // di_size from each alias's own data at :251 and copies only extents from
        // the representative at :271-280, so di_size can exceed the representative's
        // extents when members diverge; its inode map at :80-83 lets the last alias
        // win the inode metadata. This port makes the representative win for size,
        // extents and data (via this skip) and keeps inode metadata from the
        // bytewise-first member via or_insert in inode.rs, so the image stays
        // internally consistent. Hardlink aliases share the representative's inode,
        // so only the representative contributes layout data.
        if !is_representative(plan, &path, hl_group) {
            continue;
        }
        if is_symlink {
            let target = plan.entries[ei].symlink_target.clone().unwrap_or_default();
            let size = target.len() as u64;
            by_ino.insert(
                ino,
                LayoutEntry {
                    format: FMT_LOCAL,
                    size,
                    nblocks: 0,
                    extents: Vec::new(),
                    local_data: target.into_bytes(),
                    dir_blocks: Vec::new(),
                },
            );
            continue;
        }
        // Regular file: one extent per file, blocks from the bump
        // allocator (`xfs_layout.go:235-252`). One extent per file is
        // the pinned design; plan() rejects files over
        // `MAX_BMBT_EXTLEN` blocks, so the 21-bit blockcount field
        // never wraps.
        let len = plan.entries[ei]
            .file_content
            .as_ref()
            .map_or(0, |b: &Vec<u8>| b.len()) as u64;
        let n = len.div_ceil(BLOCK_SIZE as u64);
        let (extents, nblocks) = if n == 0 {
            (Vec::new(), 0)
        } else {
            let abs = plan.alloc.alloc(n)?;
            (
                vec![Extent {
                    start_off: 0,
                    start_block: abs,
                    block_count: n,
                    unwritten: false,
                }],
                n,
            )
        };
        by_ino.insert(
            ino,
            LayoutEntry {
                format: FMT_EXTENTS,
                size: len,
                nblocks,
                extents,
                local_data: Vec::new(),
                dir_blocks: Vec::new(),
            },
        );
    }
    Ok(Layout { by_ino })
}

/// Adds two block numbers, refusing overflow.
fn blocks_add(a: u64, b: u64) -> Result<u64, XfsError> {
    a.checked_add(b).ok_or_else(|| XfsError::InvalidGeometry {
        detail: format!("directory block number overflow: {a} + {b}"),
    })
}

/// Error for a directory dblock that exceeds the u32 pointer field.
fn dir_dblock_error(path: &str) -> XfsError {
    XfsError::InvalidGeometry {
        detail: format!("directory {path:?}: a leaf dblock exceeds the u32 pointer field"),
    }
}

/// Converts a block number to the 8-byte-sector `blkno` field.
fn blkno_bytes(block: u64) -> Result<u64, XfsError> {
    block
        .checked_mul(8)
        .ok_or_else(|| XfsError::InvalidGeometry {
            detail: format!("directory block number {block} overflows the blkno field"),
        })
}

/// Lays out one directory: format choice, allocation and block
/// emission (`xfs_layout.go:294-453`).
fn layout_dir_entry(
    plan: &mut Plan,
    ei: usize,
    idx_by_rel: &BTreeMap<String, usize>,
    fsuuid: uuid::Uuid,
) -> Result<LayoutEntry, XfsError> {
    let entry = plan.entries[ei].clone();
    let self_ino = entry.ino;
    let parent_ino = if entry.rel.is_empty() {
        self_ino
    } else {
        let parent_rel = parent_of_rel(&entry.rel);
        let parent_path = if parent_rel.is_empty() {
            "/".to_string()
        } else {
            format!("/{parent_rel}")
        };
        plan.by_path.get(&parent_path).copied().unwrap_or(self_ino)
    };
    let sf_entries = child_entries(plan, &entry.rel, idx_by_rel);
    let full_entries = dir_entry_lists(&sf_entries, self_ino, parent_ino).1;
    let fork = data_fork_bytes(&entry.xattrs).map_err(|e| XfsError::InvalidGeometry {
        detail: format!("directory {:?}: {e}", entry.path),
    })?;

    // Shortform: the payload fits the data fork (`layoutDir:300-312`).
    if let Ok(sf) = encode_shortform_dir(&sf_entries, parent_ino)
        && sf.len() <= fork
    {
        return Ok(LayoutEntry {
            format: FMT_LOCAL,
            size: sf.len() as u64,
            nblocks: 0,
            extents: Vec::new(),
            local_data: sf,
            dir_blocks: Vec::new(),
        });
    }

    // Block format: one XDB3 block (`layoutDir:314-330`).
    if encode_dir_block_format(&full_entries, self_ino, *fsuuid.as_bytes(), 0).is_ok() {
        let abs = plan.alloc.alloc(1)?;
        let block = encode_dir_block_format(&full_entries, self_ino, *fsuuid.as_bytes(), abs)?;
        return Ok(LayoutEntry {
            format: FMT_EXTENTS,
            size: BLOCK_SIZE as u64,
            nblocks: 1,
            extents: vec![Extent {
                start_off: 0,
                start_block: abs,
                block_count: 1,
                unwritten: false,
            }],
            local_data: Vec::new(),
            dir_blocks: vec![block],
        });
    }

    // Count data blocks first with a size pass at base 0
    // (`layoutDir:332-338`).
    let (blocks0, _) = pack_dir_data_blocks(&full_entries, self_ino, *fsuuid.as_bytes(), 0)?;
    let ndata = blocks0.len();
    let n_ent = full_entries.len();

    // LEAF1 only when its tail leaves room for every entry; a negative
    // capacity must not wrap through unsigned arithmetic
    // (`layoutDir:340-370`).
    let cap = leaf1_capacity(ndata);
    if cap > 0 && (n_ent as isize) <= cap {
        let total = blocks_add(ndata as u64, 1)?;
        let abs_data = plan.alloc.alloc(total)?;
        let (blocks, placements) =
            pack_dir_data_blocks(&full_entries, self_ino, *fsuuid.as_bytes(), abs_data)?;
        let leaf_block = blocks_add(abs_data, ndata as u64)?;
        let leaf_ents = leaf_entries_for(&full_entries, &placements)?;
        let bests = dir_bestfrees(&blocks);
        let leaf = encode_dir_leaf_block(
            &leaf_ents,
            blkno_bytes(leaf_block)?,
            self_ino,
            *fsuuid.as_bytes(),
            0,
            0,
            true,
            Some(&bests),
        )?;
        let mut dir_blocks: Vec<Vec<u8>> = blocks.into_iter().map(|b| b.data).collect();
        dir_blocks.push(leaf);
        return Ok(LayoutEntry {
            format: FMT_EXTENTS,
            size: ndata as u64 * BLOCK_SIZE as u64,
            nblocks: total,
            extents: vec![
                Extent {
                    start_off: 0,
                    start_block: abs_data,
                    block_count: ndata as u64,
                    unwritten: false,
                },
                Extent {
                    start_off: DIR_LEAF_DBLK,
                    start_block: leaf_block,
                    block_count: 1,
                    unwritten: false,
                },
            ],
            local_data: Vec::new(),
            dir_blocks,
        });
    }

    // NODE: data blocks, the node root at dblock 8388608, LEAFN blocks
    // and the free index at dblock 16777216 (`layoutDir:372-452`).
    let nleaf = n_ent.div_ceil(DIR_LEAF_N_MAX);
    if nleaf > DIR_LEAF_N_MAX {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "directory {:?} needs {nleaf} leaf blocks; the node root holds at most {DIR_LEAF_N_MAX}",
                entry.path
            ),
        });
    }
    // One XDF3 free-index block tracks DIR_FREE_BESTS_MAX data blocks;
    // free block k covers data blocks
    // [k*DIR_FREE_BESTS_MAX, (k+1)*DIR_FREE_BESTS_MAX), the kernel's
    // xfs_dir2_db_to_fdb mapping.
    let nfree = ndata.div_ceil(DIR_FREE_BESTS_MAX);
    let total = blocks_add(
        blocks_add(blocks_add(ndata as u64, nleaf as u64)?, nfree as u64)?,
        1,
    )?;
    let abs_data = plan.alloc.alloc(total)?;
    let (blocks, placements) =
        pack_dir_data_blocks(&full_entries, self_ino, *fsuuid.as_bytes(), abs_data)?;
    let node_block = blocks_add(abs_data, ndata as u64)?;
    let leaf0 = blocks_add(node_block, 1)?;
    let free0 = blocks_add(leaf0, nleaf as u64)?;

    let leaf_ents = leaf_entries_for(&full_entries, &placements)?;
    // Split hash-sorted entries into even, deterministic chunks.
    let chunks = split_leaf_even(leaf_ents, nleaf);
    let bests = dir_bestfrees(&blocks);
    let data_blocks: Vec<Vec<u8>> = blocks.into_iter().map(|b| b.data).collect();

    let mut leaf_bytes = Vec::with_capacity(nleaf);
    let mut keys = Vec::with_capacity(nleaf);
    let mut befores = Vec::with_capacity(nleaf);
    for (i, chunk) in chunks.iter().enumerate() {
        let forw = if i + 1 < chunks.len() {
            u32::try_from(blocks_add(DIR_LEAF_DBLK, 2 + i as u64)?)
                .map_err(|_| dir_dblock_error(entry.path.as_str()))?
        } else {
            0
        };
        let back = if i > 0 {
            u32::try_from(blocks_add(DIR_LEAF_DBLK, i as u64)?)
                .map_err(|_| dir_dblock_error(entry.path.as_str()))?
        } else {
            0
        };
        leaf_bytes.push(encode_dir_leaf_block(
            chunk,
            blkno_bytes(blocks_add(leaf0, i as u64)?)?,
            self_ino,
            *fsuuid.as_bytes(),
            forw,
            back,
            false,
            None,
        )?);
        // The key for a child is the greatest hash it contains
        // (unlike the freespace btrees).
        let last = chunk.last().ok_or_else(|| XfsError::InvalidGeometry {
            detail: format!("directory {:?} leaf {i} is empty", entry.path),
        })?;
        keys.push(*last);
        befores.push(
            u32::try_from(blocks_add(DIR_LEAF_DBLK, 1 + i as u64)?)
                .map_err(|_| dir_dblock_error(entry.path.as_str()))?,
        );
    }
    let node_bytes = encode_dir_node_block(
        &keys,
        &befores,
        blkno_bytes(node_block)?,
        self_ino,
        *fsuuid.as_bytes(),
        1,
    )?;
    let mut free_bytes = Vec::with_capacity(nfree);
    for k in 0..nfree {
        let lo = k * DIR_FREE_BESTS_MAX;
        let hi = (lo + DIR_FREE_BESTS_MAX).min(bests.len());
        free_bytes.push(encode_dir_free_block(
            lo as u32,
            &bests[lo..hi],
            blkno_bytes(blocks_add(free0, k as u64)?)?,
            self_ino,
            *fsuuid.as_bytes(),
        )?);
    }

    // Physical order: data, node root, leaves, free index. The writer
    // walks the extents in the same order.
    let mut dir_blocks = data_blocks;
    dir_blocks.push(node_bytes);
    dir_blocks.extend(leaf_bytes);
    dir_blocks.extend(free_bytes);

    Ok(LayoutEntry {
        format: FMT_EXTENTS,
        size: ndata as u64 * BLOCK_SIZE as u64,
        nblocks: total,
        extents: vec![
            Extent {
                start_off: 0,
                start_block: abs_data,
                block_count: ndata as u64,
                unwritten: false,
            },
            Extent {
                start_off: DIR_LEAF_DBLK,
                start_block: node_block,
                block_count: 1,
                unwritten: false,
            },
            Extent {
                start_off: DIR_LEAF_DBLK + 1,
                start_block: leaf0,
                block_count: nleaf as u64,
                unwritten: false,
            },
            Extent {
                start_off: DIR_FREE_DBLK,
                start_block: free0,
                block_count: nfree as u64,
                unwritten: false,
            },
        ],
        local_data: Vec::new(),
        dir_blocks,
    })
}

// ---------------------------------------------------------------------------
// Xattr helpers (mirrors xfs_inode.go:50-138)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct XfsAttr {
    pub(crate) name: String,
    pub(crate) value: Vec<u8>,
    pub(crate) flags: u8,
}

fn xattr_flags_for(name: &str) -> Result<u8, XfsError> {
    if name.starts_with("security.") {
        Ok(ATTR_SECURE)
    } else if name.starts_with("trusted.") {
        Ok(ATTR_ROOT)
    } else if name.starts_with("user.") {
        Ok(0)
    } else if name.starts_with("system.") {
        Err(XfsError::UnsupportedFeature {
            detail: format!(
                "xattr {name:?}: the xfs writer does not support system.* extended attributes; the kernel would silently ignore them (POSIX ACLs are stored as trusted.SGI_ACL_FILE/SGI_ACL_DEFAULT)"
            ),
        })
    } else {
        Err(XfsError::UnsupportedFeature {
            detail: format!("unsupported xattr name {name:?}"),
        })
    }
}

fn xattr_short_name(name: &str) -> Result<String, XfsError> {
    for p in ["security.", "trusted.", "user.", "system."] {
        if let Some(rest) = name.strip_prefix(p) {
            return Ok(rest.to_string());
        }
    }
    Err(XfsError::UnsupportedFeature {
        detail: format!("unsupported xattr name {name:?}"),
    })
}

pub(crate) fn build_xattr_list(
    xattrs: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<XfsAttr>, XfsError> {
    if xattrs.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(xattrs.len());
    // BTreeMap iteration is already sorted by name for determinism.
    for (full, val) in xattrs {
        let flags = xattr_flags_for(full)?;
        let short = xattr_short_name(full)?;
        // The reader enforces the kernel xfs_attr_shortform_verify and
        // xfs_attr_namecheck rules on decode; reject the same inputs at
        // plan time so the writer never emits an image its own reader
        // refuses.
        if short.is_empty() {
            return Err(XfsError::InvalidGeometry {
                detail: format!("xattr {full:?}: the name is empty after the namespace prefix"),
            });
        }
        if short.contains('\0') {
            return Err(XfsError::BadName {
                detail: format!("xattr {full:?}: NUL in name, rejected by xfs_attr_namecheck"),
            });
        }
        if short.len() > 255 {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "xattr {full:?}: name is {} bytes after the namespace prefix; shortform attribute names are limited to 255 bytes",
                    short.len()
                ),
            });
        }
        if val.len() > 255 {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "xattr {full:?}: value is {} bytes; shortform attribute values are limited to 255 bytes",
                    val.len()
                ),
            });
        }
        out.push(XfsAttr {
            name: short,
            value: val.clone(),
            flags,
        });
    }
    Ok(out)
}

pub(crate) fn serialize_sfattr_len(attrs: &[XfsAttr]) -> usize {
    let mut totsize = 4usize;
    for a in attrs {
        totsize = totsize
            .checked_add(3)
            .and_then(|v| v.checked_add(a.name.len()))
            .and_then(|v| v.checked_add(a.value.len()))
            .unwrap_or(usize::MAX);
    }
    totsize
}

pub(crate) fn serialize_sfattr(attrs: &[XfsAttr]) -> Vec<u8> {
    let totsize = serialize_sfattr_len(attrs);
    let mut buf = Vec::with_capacity(totsize);
    let mut tmp = [0u8; 4];
    tmp[0..2].copy_from_slice(&(totsize as u16).to_be_bytes());
    tmp[2] = attrs.len() as u8;
    tmp[3] = 0;
    buf.extend_from_slice(&tmp);
    for a in attrs {
        buf.push(a.name.len() as u8);
        buf.push(a.value.len() as u8);
        buf.push(a.flags);
        buf.extend_from_slice(a.name.as_bytes());
        buf.extend_from_slice(&a.value);
    }
    debug_assert_eq!(buf.len(), totsize);
    buf
}

/// Computes how many bytes the data fork has with these xattrs
/// (`xfs_layout.go:173-192`). Returns an error when the attr fork
/// leaves less than 8 bytes for the data fork.
pub fn data_fork_bytes(xattrs: &BTreeMap<String, Vec<u8>>) -> Result<usize, XfsError> {
    let n = INODE_LITERAL_SIZE;
    if xattrs.is_empty() {
        return Ok(n);
    }
    let attrs = build_xattr_list(xattrs)?;
    let total = serialize_sfattr_len(&attrs);
    let aligned = (total + 7) & !7;
    let fork = n.checked_sub(aligned).ok_or_else(|| XfsError::InvalidGeometry {
        detail: format!(
            "shortform attribute fork of {aligned} bytes leaves no data fork space in the {n}-byte inode literal area"
        ),
    })?;
    if fork < 8 {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "shortform attribute fork of {aligned} bytes leaves no data fork space in the {n}-byte inode literal area"
            ),
        });
    }
    Ok(fork)
}

// ---------------------------------------------------------------------------
// Planning helpers
// ---------------------------------------------------------------------------

/// Rejects a regular file whose block count exceeds the bmbt
/// per-extent maximum (`XFS_MAX_BMBT_EXTLEN`, 2^21 - 1 blocks).
///
/// The bmbt record stores `blockcount` in 21 bits and the writer
/// emits one extent per file, so a larger file cannot be represented;
/// it fails here at plan time instead of silently wrapping the stored
/// count. Divergence from the Go anchor, which wraps.
pub(crate) fn check_file_extent_limit(path: &str, len: u64) -> Result<(), XfsError> {
    if len.div_ceil(BLOCK_SIZE as u64) > MAX_BMBT_EXTLEN {
        return Err(XfsError::FileTooLarge {
            path: path.to_string(),
            size: len,
            max: MAX_BMBT_EXTLEN * BLOCK_SIZE as u64,
        });
    }
    Ok(())
}

/// Serializes the tests that hold an 8-GiB zero-filled fixture. The
/// pages are never read, only `.len()` is, but Windows charges the
/// whole reservation against the commit limit, so one such allocation
/// at a time keeps small CI runners inside their limits.
#[cfg(test)]
pub(crate) static EXTENT_LIMIT_FIXTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn parent_of_rel(rel: &str) -> String {
    if let Some(idx) = rel.rfind('/') {
        rel[..idx].to_string()
    } else {
        String::new()
    }
}

fn rel_for_path(path: &str) -> String {
    if path == "/" {
        String::new()
    } else {
        // Trim single leading '/' as Go does TrimPrefix.
        path.strip_prefix('/').unwrap_or(path).to_string()
    }
}

fn path_for_rel(rel: &str) -> String {
    if rel.is_empty() {
        "/".to_string()
    } else {
        format!("/{rel}")
    }
}

// Internal mutable plan entry used during BFS.
#[allow(dead_code)] // tasks 3-6 consume these fields
#[derive(Clone, Debug)]
struct InternalEntry {
    path: String,
    rel: String,
    is_dir: bool,
    is_symlink: bool,
    is_file: bool,
    mode: u32,
    uid: i32,
    gid: i32,
    xattrs: BTreeMap<String, Vec<u8>>,
    content: Option<Vec<u8>>,
    target: Option<String>,
    hl_group: Option<usize>,
    ino: u64,
}

/// Plans the XFS image from the spec: BFS inode assignment, hardlink
/// aliasing, validation and allocator setup.
///
/// This is a pure function of the spec — no I/O (`xfs.go:35-65`,
/// `xfs_layout.go:194-284`).
pub fn plan(spec: &XfsSpec) -> Result<Plan, XfsError> {
    if spec.size == 0 {
        return Err(XfsError::InvalidGeometry {
            detail: "size must be positive".to_string(),
        });
    }
    let dblocks = spec.size / BLOCK_SIZE as u64;
    // Early geometry floor check (size floor). The allocator check later
    // will also verify, but we surface the floor error here for the
    // 1 MiB case.
    xfs_check_log_geometry(dblocks)?;

    // Duplicate path check and basic path shape.
    let mut seen_paths = BTreeSet::new();
    for e in &spec.entries {
        let p = e.path();
        if !seen_paths.insert(p.to_string()) {
            return Err(XfsError::InvalidGeometry {
                detail: format!("duplicate path {p:?}"),
            });
        }
        crate::spec::validate_path(p)?;
        // XFS name length and NUL via rel.
        let rel = rel_for_path(p);
        validate_xfs_name(&rel)?;
        // Xattr validation (system.*, name/value length) via build list.
        build_xattr_list(e.xattrs())?;
        // Data fork space.
        data_fork_bytes(e.xattrs())?;
        // Extent limit for regular files: the writer emits one extent
        // per file, so the content is bounded by the 21-bit bmbt
        // blockcount. Hardlink aliases share the representative's
        // data, so only representatives are checked.
        if let EntrySpec::File(f) = e
            && f.hardlink_to.is_none()
        {
            let len = match &f.content {
                crate::spec::FileContent::Bytes(b) => b.len() as u64,
            };
            check_file_extent_limit(p, len)?;
        }
        // Symlink target length vs data fork (as Go does in layout).
        if let EntrySpec::Symlink(s) = e {
            // The reader rejects empty and NUL-bearing targets; reject
            // both at plan time so the writer never emits an image its
            // own reader refuses.
            if s.target.is_empty() {
                return Err(XfsError::InvalidGeometry {
                    detail: format!(
                        "symlink {p:?} target is empty; xfs_readlink requires 1..={SYMLINK_MAXLEN} bytes"
                    ),
                });
            }
            if s.target.contains('\0') {
                return Err(XfsError::InvalidGeometry {
                    detail: format!("symlink {p:?} target contains a NUL byte"),
                });
            }
            let fork = data_fork_bytes(e.xattrs())?;
            if s.target.len() > fork {
                return Err(XfsError::InvalidGeometry {
                    detail: format!(
                        "symlink {:?} target too long for inline storage ({} > {fork})",
                        p,
                        s.target.len()
                    ),
                });
            }
        }
    }

    // Build hardlink groups from per-entry hardlink_to indices (path-based).
    // Map alias path -> rep path via indices, then group by rep path.
    let mut rep_of_alias: BTreeMap<String, String> = BTreeMap::new();
    let mut alias_paths: BTreeSet<String> = BTreeSet::new();
    for e in &spec.entries {
        if let Some(rep_idx) = e.hardlink_to() {
            if rep_idx >= spec.entries.len() {
                return Err(XfsError::InvalidGeometry {
                    detail: format!(
                        "hardlink group member {:?} not in the file map (representative index {rep_idx} out of range)",
                        e.path()
                    ),
                });
            }
            let rep_path = spec.entries[rep_idx].path().to_string();
            let alias_path = e.path().to_string();
            // Rep must not itself be an alias (no transitive chains).
            // We defer check until after collecting all aliases.
            rep_of_alias.insert(alias_path.clone(), rep_path);
            alias_paths.insert(alias_path);
        }
    }
    // Check transitive: rep path must not be an alias itself.
    for (alias, rep) in &rep_of_alias {
        if alias_paths.contains(rep) {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "hardlink group member {alias:?} references representative {rep:?} which is itself a hardlink alias"
                ),
            });
        }
        // Rep entry must have hardlink_to None (is representative).
        let Some(rep_entry_idx) = spec.entries.iter().position(|e| e.path() == rep) else {
            return Err(XfsError::InvalidGeometry {
                detail: format!("hardlink representative {rep:?} not in the file map"),
            });
        };
        if spec.entries[rep_entry_idx].hardlink_to().is_some() {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "hardlink representative {rep:?} must not itself be a hardlink alias"
                ),
            });
        }
    }

    // Group by rep path -> Vec<alias path>
    let mut groups_by_rep: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (alias, rep) in rep_of_alias {
        groups_by_rep.entry(rep).or_default().push(alias);
    }
    // Convert to Vec<Vec<String>> where each group is [rep] + aliases, BTreeMap iteration gives deterministic rep order.
    let mut hl_groups_paths: Vec<Vec<String>> = Vec::new();
    for (rep, mut aliases) in groups_by_rep {
        // Divergence from Go (xfs.go:165-189): Go preserves input order for
        // non-representative members; this port sorts bytewise for determinism
        // — inode assignment is unaffected since all aliases share the
        // representative's inode.
        aliases.sort();
        let mut group = Vec::with_capacity(1 + aliases.len());
        group.push(rep);
        group.extend(aliases);
        if group.len() >= 2 {
            hl_groups_paths.push(group);
        }
    }

    // Build sorted internal entries (by rel bytewise) for determinism.
    let mut sorted: Vec<(String, usize)> = spec
        .entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (rel_for_path(e.path()), idx))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    let mut internal: Vec<InternalEntry> = Vec::with_capacity(sorted.len() + 1);
    let mut path_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (rel, orig_idx) in sorted {
        let e = &spec.entries[orig_idx];
        let (is_dir, is_symlink, is_file, mode, uid, gid, xattrs, content, target) = match e {
            EntrySpec::Dir(d) => (
                true,
                false,
                false,
                d.mode,
                d.uid,
                d.gid,
                d.xattrs.clone(),
                None,
                None,
            ),
            EntrySpec::File(f) => (
                false,
                false,
                true,
                f.mode,
                f.uid,
                f.gid,
                f.xattrs.clone(),
                Some(match &f.content {
                    crate::spec::FileContent::Bytes(b) => b.clone(),
                }),
                None,
            ),
            EntrySpec::Symlink(s) => (
                false,
                true,
                false,
                s.mode,
                s.uid,
                s.gid,
                s.xattrs.clone(),
                None,
                Some(s.target.clone()),
            ),
        };
        let path = e.path().to_string();
        let idx = internal.len();
        path_to_idx.insert(path.clone(), idx);
        internal.push(InternalEntry {
            path,
            rel,
            is_dir,
            is_symlink,
            is_file,
            mode,
            uid,
            gid,
            xattrs,
            content,
            target,
            hl_group: None,
            ino: 0,
        });
    }

    // lost+found creation, like mkfs.xfs (xfs.go:142-147).
    if !path_to_idx.contains_key("/lost+found") {
        let rel = "lost+found".to_string();
        let path = "/lost+found".to_string();
        let idx = internal.len();
        path_to_idx.insert(path.clone(), idx);
        internal.push(InternalEntry {
            path,
            rel,
            is_dir: true,
            is_symlink: false,
            is_file: false,
            mode: 0o700,
            uid: 0,
            gid: 0,
            xattrs: BTreeMap::new(),
            content: None,
            target: None,
            hl_group: None,
            ino: 0,
        });
    }

    // Build hl_groups as indices into internal (sorted) vector.
    let mut hl_groups: Vec<Vec<usize>> = Vec::new();
    for group_paths in &hl_groups_paths {
        let mut idxs: Vec<usize> = Vec::new();
        for p in group_paths {
            if let Some(&idx) = path_to_idx.get(p) {
                idxs.push(idx);
            } else {
                return Err(XfsError::InvalidGeometry {
                    detail: format!("hardlink group member {p:?} not in the file map"),
                });
            }
        }
        if idxs.len() < 2 {
            continue;
        }
        let rep_idx = idxs[0];
        let rep = &internal[rep_idx];
        for &idx in &idxs {
            let e = &internal[idx];
            if e.is_dir {
                return Err(XfsError::InvalidGeometry {
                    detail: format!("hardlink group contains a directory ({:?})", e.rel),
                });
            }
            if e.is_file != rep.is_file {
                return Err(XfsError::InvalidGeometry {
                    detail: format!(
                        "hardlink group mixes regular files and symlinks ({:?} and {:?})",
                        rep.rel, e.rel
                    ),
                });
            }
        }
        let group_no = hl_groups.len();
        for &idx in &idxs {
            internal[idx].hl_group = Some(group_no);
        }
        hl_groups.push(idxs);
    }

    // Build children map (bytewise order for determinism).
    let mut children: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, ent) in internal.iter().enumerate() {
        if ent.rel.is_empty() {
            continue;
        }
        let par = parent_of_rel(&ent.rel);
        children.entry(par).or_default().push(idx);
    }
    for kids in children.values_mut() {
        kids.sort_by(|a, b| internal[*a].rel.cmp(&internal[*b].rel));
    }

    // Validate parent existence: every non-root entry's parent must exist as a directory or root.
    // Root is "".
    let rel_set: BTreeSet<String> = internal.iter().map(|e| e.rel.clone()).collect();
    for ent in &internal {
        if ent.rel.is_empty() {
            continue;
        }
        let par = parent_of_rel(&ent.rel);
        if !rel_set.contains(&par) {
            // Strictness divergence from Go (xfs.go:104-161): Go has no parent
            // check — orphan children never join the tree, keep ino 0, and
            // post-compaction silently collide with the root's inode 128; this
            // port errors instead, following the ext4 crate's BadPath precedent.
            if !par.is_empty() {
                return Err(XfsError::InvalidGeometry {
                    detail: format!(
                        "path {:?} has missing parent directory {:?}",
                        ent.path,
                        path_for_rel(&par)
                    ),
                });
            }
        } else {
            // Parent must be a directory.
            let par_path = path_for_rel(&par);
            if let Some(&par_idx) = path_to_idx.get(&par_path)
                && !internal[par_idx].is_dir
            {
                return Err(XfsError::InvalidGeometry {
                    detail: format!("parent {:?} of {:?} is not a directory", par_path, ent.path),
                });
            }
        }
    }

    // Root must exist.
    let root_idx = internal
        .iter()
        .position(|e| e.rel.is_empty())
        .ok_or_else(|| XfsError::InvalidGeometry {
            detail: "file map has no root directory (\"/\")".to_string(),
        })?;

    // BFS inode assignment.
    assign_inodes(&mut internal, &children, root_idx, &hl_groups)?;

    // Compute max ino and chunks.
    let max_ino = internal.iter().map(|e| e.ino).max().unwrap_or(128);
    let chunks_needed = (max_ino - 128) / INODES_PER_CHUNK as u64 + 1;
    let chunk_end = 16u64
        .checked_add(
            chunks_needed
                .checked_mul(8)
                .ok_or(XfsError::InvalidGeometry {
                    detail: "chunks_needed overflow".to_string(),
                })?,
        )
        .ok_or(XfsError::InvalidGeometry {
            detail: "chunk_end overflow".to_string(),
        })?;

    // Allocator with reserved windows.
    let alloc = XfsAllocator::new(dblocks, chunk_end)?;

    // Build output maps.
    let mut by_path = BTreeMap::new();
    let mut by_ino = BTreeMap::new();
    let mut entries_out = Vec::new();
    for e in &internal {
        by_path.insert(e.path.clone(), e.ino);
        // by_ino may have duplicates for hardlinks; keep first.
        by_ino.entry(e.ino).or_insert_with(|| e.path.clone());
        entries_out.push(PlannedEntry {
            path: e.path.clone(),
            rel: e.rel.clone(),
            ino: e.ino,
            is_dir: e.is_dir,
            is_symlink: e.is_symlink,
            hl_group: e.hl_group,
            mode: e.mode,
            uid: e.uid,
            gid: e.gid,
            xattrs: e.xattrs.clone(),
            file_content: e.content.clone(),
            symlink_target: e.target.clone(),
        });
    }

    // Preserve hl groups as paths for nlink and inode emission.
    let mut hl_groups_out: Vec<Vec<String>> = Vec::new();
    for group_paths in &hl_groups_paths {
        hl_groups_out.push(group_paths.clone());
    }
    // Preserve children map as rel -> Vec<rel> for nlink.
    let mut children_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (par_rel, kids) in &children {
        let child_rels: Vec<String> = kids.iter().map(|&idx| internal[idx].rel.clone()).collect();
        children_map.insert(par_rel.clone(), child_rels);
    }

    Ok(Plan {
        entries: entries_out,
        by_ino,
        by_path,
        alloc,
        chunks_needed,
        hl_groups: hl_groups_out,
        children_map,
    })
}

fn assign_inodes(
    entries: &mut [InternalEntry],
    children: &BTreeMap<String, Vec<usize>>,
    root_idx: usize,
    hl_groups: &[Vec<usize>],
) -> Result<(), XfsError> {
    let mut next: u64 = 128;
    let mut queue: Vec<usize> = vec![root_idx];
    // Use index pointer for queue to avoid O(n) remove(0)
    let mut qpos = 0;
    while qpos < queue.len() {
        let e_idx = queue[qpos];
        qpos += 1;
        if next == 129 || next == 130 {
            next = 131;
        }
        entries[e_idx].ino = next;
        next = next.checked_add(1).ok_or(XfsError::InvalidGeometry {
            detail: "inode number overflow".to_string(),
        })?;
        if let Some(kids) = children.get(&entries[e_idx].rel) {
            for &c in kids {
                queue.push(c);
            }
        }
    }
    // Hardlink aliasing: members beyond representative share its ino.
    for g in hl_groups {
        if g.is_empty() {
            continue;
        }
        let rep_ino = entries[g[0]].ino;
        for &idx in &g[1..] {
            entries[idx].ino = rep_ino;
        }
    }
    // Compact inode numbers: remove gaps so every allocated inode slot
    // in every chunk is used; XFS requires allocated chunks to be fully
    // populated by valid inodes.
    let mut used: BTreeSet<u64> = BTreeSet::new();
    used.insert(129);
    used.insert(130);
    for e in entries.iter() {
        used.insert(e.ino);
    }
    let sorted: Vec<u64> = used.into_iter().collect();
    let mut mapping: BTreeMap<u64, u64> = BTreeMap::new();
    let mut next_ino: u64 = 128;
    for ino in sorted {
        while next_ino == 129 || next_ino == 130 {
            next_ino = next_ino.checked_add(1).ok_or(XfsError::InvalidGeometry {
                detail: "inode mapping overflow".to_string(),
            })?;
        }
        mapping.insert(ino, next_ino);
        next_ino = next_ino.checked_add(1).ok_or(XfsError::InvalidGeometry {
            detail: "inode mapping overflow".to_string(),
        })?;
    }
    for e in entries.iter_mut() {
        if let Some(&mapped) = mapping.get(&e.ino) {
            e.ino = mapped;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests — ports of Go xfs_test.go (step 1: failing)
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::spec::{DirSpec, EntrySpec, FileSpec, SymlinkSpec, XfsSpec};
    use std::collections::BTreeMap;

    fn uuid() -> uuid::Uuid {
        uuid::Uuid::parse_str("12345678-1234-4abc-8def-1234567890ab").unwrap()
    }

    fn basic_spec() -> XfsSpec {
        let entries = vec![
            EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/etc", 0o750, 0, 1000)),
            EntrySpec::File(FileSpec::new(
                "/etc/passwd",
                0o640,
                0,
                1000,
                b"root:x:0:0:root:/root:/bin/bash\n".to_vec(),
            )),
            EntrySpec::File(FileSpec::new(
                "/etc/hostname",
                0o644,
                0,
                0,
                b"testbox\n".to_vec(),
            )),
            EntrySpec::Dir(DirSpec::new("/empty", 0o755, 0, 0)),
            EntrySpec::Symlink(SymlinkSpec::new("/bin", 0o777, 0, 0, "usr/bin")),
            EntrySpec::Dir(DirSpec::new("/usr", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr/bin", 0o755, 0, 0)),
            EntrySpec::File(FileSpec::new(
                "/usr/bin/bash",
                0o755,
                0,
                0,
                vec![b'x'; 1100],
            )),
            EntrySpec::File(FileSpec::new(
                "/hardlink-a",
                0o644,
                0,
                0,
                b"shared content".to_vec(),
            )),
            EntrySpec::File(FileSpec::new(
                "/hardlink-b",
                0o644,
                0,
                0,
                b"shared content".to_vec(),
            )),
            EntrySpec::File(FileSpec::new(
                "/bigfile",
                0o644,
                1000,
                1000,
                vec![b'a'; 65536],
            )),
        ];
        XfsSpec::new(64 * 1024 * 1024, uuid(), entries)
    }

    // BFS shape from TestXFSImageBasicTree :54
    #[test]
    fn bfs_assignment_shape() {
        let spec = basic_spec();
        let plan = plan(&spec).expect("plan should succeed for basic spec");
        // Root is 128, next skips 129/130, lost+found is created.
        let root_ino = plan.by_path.get("/").copied().expect("root missing");
        assert_eq!(root_ino, 128, "root ino must be 128");
        // lost+found is root child, mode 0700, like mkfs.xfs
        let lf = plan.by_path.get("/lost+found");
        assert!(lf.is_some(), "/lost+found missing from plan");
        let lf_ino = lf.copied().unwrap();
        assert_ne!(lf_ino, 129);
        assert_ne!(lf_ino, 130);
        assert_ne!(lf_ino, 128);
        // BFS: /etc and /empty are level 1, so they should have lower inos than /etc/passwd etc.
        let etc_ino = plan.by_path.get("/etc").copied().unwrap();
        let passwd_ino = plan.by_path.get("/etc/passwd").copied().unwrap();
        assert!(
            etc_ino < passwd_ino,
            "BFS parents before children: /etc ino {etc_ino} must be < /etc/passwd ino {passwd_ino}"
        );
        // Inode numbers are compact (no gaps except 129/130 reserved)
        let mut inos: Vec<u64> = plan.by_path.values().copied().collect();
        inos.sort_unstable();
        // Should be contiguous from 128 skipping 129/130
        // For basic spec we have root + lost+found + 11 others = 13 entries, but hardlinks share ino so distinct is less
        assert!(inos.len() >= 12);
        // Check 129/130 never assigned
        assert!(!inos.contains(&129));
        assert!(!inos.contains(&130));
    }

    // TestXFSImageHardlinkValidation :389
    #[test]
    fn hardlink_validation_rejects_dir_mix() {
        let mut spec = basic_spec();
        // Create hardlink group mixing dir and file: /etc (dir) and /hardlink-a (file)
        // We model this by setting hardlink_to on the second entry to point at dir
        let etc_idx = spec
            .entries
            .iter()
            .position(|e| e.path() == "/etc")
            .unwrap();
        let ha_idx = spec
            .entries
            .iter()
            .position(|e| e.path() == "/hardlink-a")
            .unwrap();
        if let EntrySpec::File(f) = &mut spec.entries[ha_idx] {
            f.hardlink_to = Some(etc_idx);
        }
        let err = plan(&spec).expect_err("hardlink group mixing dir and file must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("directory") || msg.contains("hardlink"),
            "hardlink dir mix error must mention directory/hardlink, got: {msg}"
        );
    }

    #[test]
    fn hardlink_validation_rejects_unknown_member() {
        let mut spec = basic_spec();
        let ha_idx = spec
            .entries
            .iter()
            .position(|e| e.path() == "/hardlink-a")
            .unwrap();
        if let EntrySpec::File(f) = &mut spec.entries[ha_idx] {
            f.hardlink_to = Some(9999);
        }
        let err = plan(&spec).expect_err("unknown hardlink target must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("hardlink")
                || msg.contains("not in")
                || msg.contains("out of")
                || msg.contains("representative"),
            "unknown hardlink error must be clear, got: {msg}"
        );
    }

    #[test]
    fn hardlink_validation_rejects_file_symlink_mix() {
        let mut spec = basic_spec();
        let bin_idx = spec
            .entries
            .iter()
            .position(|e| e.path() == "/bin")
            .unwrap();
        let ha_idx = spec
            .entries
            .iter()
            .position(|e| e.path() == "/hardlink-a")
            .unwrap();
        if let EntrySpec::File(f) = &mut spec.entries[ha_idx] {
            f.hardlink_to = Some(bin_idx);
        }
        let err = plan(&spec).expect_err("hardlink mixing file and symlink must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("hardlink") || msg.contains("mixes"),
            "file/symlink mix must mention hardlink/mixes, got: {msg}"
        );
    }

    #[test]
    fn hardlink_alias_shares_inode() {
        // hardlink-a and hardlink-b share one inode, nlink >=2 is emission concern but inode aliasing is plan
        let mut spec = basic_spec();
        let ha_idx = spec
            .entries
            .iter()
            .position(|e| e.path() == "/hardlink-a")
            .unwrap();
        let hb_idx = spec
            .entries
            .iter()
            .position(|e| e.path() == "/hardlink-b")
            .unwrap();
        if let EntrySpec::File(f) = &mut spec.entries[hb_idx] {
            f.hardlink_to = Some(ha_idx);
        }
        let plan = plan(&spec).expect("hardlink alias plan should succeed");
        let ha_ino = plan.by_path.get("/hardlink-a").copied().unwrap();
        let hb_ino = plan.by_path.get("/hardlink-b").copied().unwrap();
        assert_eq!(
            ha_ino, hb_ino,
            "hardlink pair must share ino: {ha_ino} vs {hb_ino}"
        );
    }

    // TestXFSImageRejectsOverlongNames :538
    #[test]
    fn rejects_overlong_names() {
        for name_len in [256, 300, 5000] {
            let long = "x".repeat(name_len);
            let spec = XfsSpec::new(
                64 * 1024 * 1024,
                uuid(),
                vec![
                    EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                    EntrySpec::Dir(DirSpec::new("/d", 0o755, 0, 0)),
                    EntrySpec::File(FileSpec::new(
                        format!("/d/{long}"),
                        0o644,
                        0,
                        0,
                        b"x".to_vec(),
                    )),
                ],
            );
            let err = plan(&spec).expect_err(&format!("name of {name_len} bytes must be rejected"));
            assert!(
                err.to_string().contains("255"),
                "name len {name_len} error must mention 255, got: {}",
                err
            );
        }
        // Exactly 255 bytes must succeed
        let name = "y".repeat(255);
        let spec_ok = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Dir(DirSpec::new("/d", 0o755, 0, 0)),
                EntrySpec::File(FileSpec::new(
                    format!("/d/{name}"),
                    0o644,
                    0,
                    0,
                    b"x".to_vec(),
                )),
            ],
        );
        plan(&spec_ok).expect("255-byte name must be accepted");
    }

    // TestXFSImageXattrForkTooBigFailsCleanly :482
    #[test]
    fn xattr_fork_too_big_fails_cleanly() {
        let base_with = |xattrs: BTreeMap<String, Vec<u8>>| {
            let mut f = FileSpec::new("/big", 0o644, 0, 0, Vec::new());
            f.xattrs = xattrs;
            XfsSpec::new(
                64 * 1024 * 1024,
                uuid(),
                vec![
                    EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                    EntrySpec::File(f),
                ],
            )
        };
        // single value larger than literal area (400 >255)
        let mut m = BTreeMap::new();
        m.insert("user.big".to_string(), vec![b'v'; 400]);
        let err = plan(&base_with(m)).expect_err("400-byte xattr value must fail");
        assert!(
            err.to_string().contains("255"),
            "400-byte value error must mention 255, got: {}",
            err
        );
        // value over 255
        let mut m = BTreeMap::new();
        m.insert("user.big".to_string(), vec![b'v'; 256]);
        let err = plan(&base_with(m)).expect_err("256-byte xattr value must fail");
        assert!(
            err.to_string().contains("255"),
            "256-byte value error must mention 255, got: {}",
            err
        );
        // name over 255
        let mut m = BTreeMap::new();
        m.insert(format!("user.{}", "n".repeat(300)), b"v".to_vec());
        let err = plan(&base_with(m)).expect_err("300-byte xattr name must fail");
        assert!(
            err.to_string().contains("255"),
            "300-byte name error must mention 255, got: {}",
            err
        );
        // many small attrs overflow fork
        let mut many = BTreeMap::new();
        for i in 0..12 {
            many.insert(format!("user.attr{i:02}"), vec![b'v'; 60]);
        }
        let err = plan(&base_with(many)).expect_err("many small attrs must overflow fork");
        assert!(
            err.to_string().contains("attribute fork") || err.to_string().contains("fork"),
            "many small attrs error must mention attribute fork, got: {}",
            err
        );
    }

    // TestXFSImageRejectsSystemXattrs :771
    #[test]
    fn rejects_system_xattrs() {
        let mut f = FileSpec::new("/f", 0o644, 0, 0, b"x".to_vec());
        f.xattrs
            .insert("system.posix_acl_access".to_string(), vec![1, 2, 3]);
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::File(f),
            ],
        );
        let err = plan(&spec).expect_err("system.* xattr must fail");
        assert!(
            err.to_string().contains("system."),
            "system xattr error must mention system., got: {}",
            err
        );
    }

    // A bare namespace prefix serializes namelen 0, which the reader
    // rejects per kernel xfs_attr_shortform_verify.
    #[test]
    fn rejects_bare_xattr_namespace_prefix() {
        for prefix in ["user.", "security.", "trusted."] {
            let mut f = FileSpec::new("/f", 0o644, 0, 0, b"x".to_vec());
            f.xattrs.insert(prefix.to_string(), vec![1, 2, 3]);
            let spec = XfsSpec::new(
                64 * 1024 * 1024,
                uuid(),
                vec![
                    EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                    EntrySpec::File(f),
                ],
            );
            let err = plan(&spec).expect_err("a bare namespace prefix must fail");
            let msg = err.to_string();
            assert!(
                msg.contains(prefix) && msg.contains("empty"),
                "{prefix}: error must name the xattr and the empty name, got {msg}"
            );
        }
    }

    // The reader rejects NUL in xattr names per kernel
    // xfs_attr_namecheck, through BadName; the writer twin agrees.
    #[test]
    fn rejects_nul_in_xattr_name() {
        let mut f = FileSpec::new("/f", 0o644, 0, 0, b"x".to_vec());
        f.xattrs.insert("user.a\0b".to_string(), vec![1, 2, 3]);
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::File(f),
            ],
        );
        let err = plan(&spec).expect_err("NUL in an xattr name must fail");
        assert!(
            matches!(err, XfsError::BadName { .. }),
            "expected BadName like the reader, got {err}"
        );
        assert!(
            err.to_string().contains("xfs_attr_namecheck"),
            "error must cite the kernel rule, got {err}"
        );
    }

    // The reader rejects a symlink target containing NUL; the writer
    // twin fires at plan time with the same wording.
    #[test]
    fn rejects_nul_in_symlink_target() {
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Symlink(SymlinkSpec::new("/link", 0o777, 0, 0, "a\0b")),
            ],
        );
        let err = plan(&spec).expect_err("NUL in a symlink target must fail");
        assert!(
            err.to_string().contains("NUL"),
            "error must name the NUL byte, got {err}"
        );
    }

    // The reader rejects a size-0 symlink per kernel xfs_readlink;
    // the writer twin fires at plan time with the same bound.
    #[test]
    fn rejects_empty_symlink_target() {
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Symlink(SymlinkSpec::new("/link", 0o777, 0, 0, "")),
            ],
        );
        let err = plan(&spec).expect_err("empty symlink target must fail");
        assert!(
            matches!(err, XfsError::InvalidGeometry { .. }),
            "expected InvalidGeometry like the NUL twin, got {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("empty") && msg.contains("xfs_readlink"),
            "error must name the empty target and cite xfs_readlink, got {msg}"
        );
    }

    // TestXFSImageSizeFloor :403
    #[test]
    #[allow(clippy::identity_op)]
    fn size_floor_rejected() {
        let spec = XfsSpec::new(
            1 * 1024 * 1024,
            uuid(),
            vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))],
        );
        let err = plan(&spec).expect_err("1 MiB image must fail floor check");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("too small") || msg.contains("small"),
            "size floor error must mention too small, got: {msg}"
        );
    }

    // TestXFSImageRejectsChunkLogOverlap :717 — 1044 blocks (~4.27 MiB) with empty root
    #[test]
    fn rejects_chunk_log_overlap() {
        let size = 1044u64 * 4096;
        let spec = XfsSpec::new(
            size,
            uuid(),
            vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))],
        );
        let err = plan(&spec).expect_err("1044-block geometry must fail");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("inode") && msg.contains("log"),
            "chunk/log overlap error must name inode and log, got: {msg}"
        );
    }

    // TestXFSImageRejectsLogOverInodeChunks :733 — verifier side; planner must also not allow log overlapping chunks.
    // Split from the tautological single test into two deterministic pins:
    // - the 1044-block inode+log overlap error (same as rejects_chunk_log_overlap)
    // - the 200-file 5 MiB geometry's actual outcome with current constants
    #[test]
    fn rejects_log_over_inode_chunks_at_1044_blocks() {
        let size = 1044u64 * 4096;
        let spec = XfsSpec::new(
            size,
            uuid(),
            vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))],
        );
        let err = plan(&spec).expect_err("1044-block geometry must fail");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("inode") && msg.contains("log"),
            "chunk/log overlap error must name inode and log, got: {msg}"
        );
    }

    #[test]
    fn geometry_5mib_with_200_files_is_ok() {
        let mut entries = vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))];
        for i in 0..200 {
            entries.push(EntrySpec::File(FileSpec::new(
                format!("/f{i:04}"),
                0o644,
                0,
                0,
                vec![1],
            )));
        }
        let spec = XfsSpec::new(5 * 1024 * 1024, uuid(), entries);
        let p = plan(&spec).expect("200-file 5 MiB geometry must succeed with current constants");
        assert_eq!(p.chunks_needed, 4);
        assert_eq!(p.alloc.dblocks, 1280);
        assert_eq!(p.alloc.limit, 256);
        assert_eq!(p.alloc.next, 48);
        assert_eq!(p.entries.len(), 202);
        let max_ino = p.entries.iter().map(|e| e.ino).max().unwrap();
        assert_eq!(max_ino, 333);
    }

    // Allocator reserved windows
    #[test]
    fn allocator_reserved_windows() {
        // Valid geometry: 64 MiB => dblocks 16384, logRel 15360
        let dblocks: u64 = 64 * 1024 * 1024 / 4096;
        let log_rel = xfs_log_start_rel(dblocks);
        assert_eq!(log_rel, dblocks as i64 - i64::from(LOG_BLOCKS));
        // Allocator must reserve [0, chunk_end) and [log_rel, dblocks)
        let chunk_end = 16 + 8; // one chunk
        let alloc = XfsAllocator::new(dblocks, chunk_end).expect("valid allocator");
        assert_eq!(alloc.next, chunk_end);
        assert_eq!(alloc.limit as i64, log_rel);
        assert!(alloc.used.iter().any(|r| r[0] == 0 && r[1] == chunk_end));
        assert!(
            alloc
                .used
                .iter()
                .any(|r| r[0] == log_rel as u64 && r[1] == dblocks)
        );
    }

    #[test]
    fn allocator_rejects_when_log_inside_metadata() {
        let dblocks = (16 + 1024 - 1) as u64; // one less than floor
        let err = xfs_check_log_geometry(dblocks).expect_err("log inside metadata must fail");
        assert!(err.to_string().to_lowercase().contains("too small"));
    }

    // The bmbt record stores blockcount in 21 bits and the writer emits
    // one extent per file, so the representable range ends at
    // XFS_MAX_BMBT_EXTLEN blocks exactly.
    #[test]
    fn file_extent_limit_boundaries() {
        let limit = MAX_BMBT_EXTLEN * BLOCK_SIZE as u64;
        check_file_extent_limit("/f", 0).expect("an empty file is representable");
        check_file_extent_limit("/f", BLOCK_SIZE as u64)
            .expect("a one-block file is representable");
        check_file_extent_limit("/f", limit).expect("exactly 2^21 - 1 blocks is representable");
        let err = check_file_extent_limit("/f", limit + 1).expect_err("one byte over must fail");
        assert!(
            matches!(err, XfsError::FileTooLarge { size, max, .. }
                if size == limit + 1 && max == limit),
            "expected FileTooLarge at the boundary, got {err}"
        );
        check_file_extent_limit("/f", limit + BLOCK_SIZE as u64)
            .expect_err("one block over the limit must fail");
    }

    // A file of 2^21 blocks or more fails inside plan(), before the
    // content is cloned or any block is allocated. The content is all
    // zeros and never read, so the oversized fixture stays cheap.
    #[test]
    fn plan_rejects_file_at_and_over_bmbt_extent_limit() {
        let _big = EXTENT_LIMIT_FIXTURE_LOCK.lock().unwrap();
        for len in [(1u64 << 21) * 4096, (1u64 << 21) * 4096 + 4096] {
            let entries = vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::File(FileSpec::new("/big", 0o644, 0, 0, vec![0u8; len as usize])),
            ];
            let spec = XfsSpec::new(10 << 30, uuid(), entries);
            let err = plan(&spec).expect_err("a file of 2^21 blocks or more must fail");
            assert!(
                matches!(err, XfsError::FileTooLarge { size, max, .. }
                    if size == len && max == MAX_BMBT_EXTLEN * BLOCK_SIZE as u64),
                "expected FileTooLarge with size {len}, got {err}"
            );
        }
    }

    // The just-under case emits: a file of exactly (2^21 - 1) blocks
    // lays out as one extent whose blockcount the 21-bit field holds
    // without wrapping. A hand-built plan keeps the test cheap: layout
    // reads only the content length, so the zero pages are never
    // touched.
    #[test]
    fn layout_emits_file_just_under_bmbt_extent_limit() {
        let _big = EXTENT_LIMIT_FIXTURE_LOCK.lock().unwrap();
        let len = (MAX_BMBT_EXTLEN * BLOCK_SIZE as u64) as usize;
        let ino = 131u64;
        let entry = PlannedEntry {
            path: "/big".to_string(),
            rel: "big".to_string(),
            ino,
            is_dir: false,
            is_symlink: false,
            hl_group: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
            xattrs: BTreeMap::new(),
            file_content: Some(vec![0u8; len]),
            symlink_target: None,
        };
        let dblocks = MAX_BMBT_EXTLEN + 1024 + 64;
        let mut p = Plan {
            entries: vec![entry],
            by_ino: BTreeMap::from([(ino, "/big".to_string())]),
            by_path: BTreeMap::from([("/big".to_string(), ino)]),
            alloc: XfsAllocator::new(dblocks, 24).expect("valid allocator"),
            chunks_needed: 1,
            hl_groups: Vec::new(),
            children_map: BTreeMap::from([(String::new(), vec!["big".to_string()])]),
        };
        let spec = XfsSpec::new(dblocks * BLOCK_SIZE as u64, uuid(), Vec::new());
        let lay = layout(&spec, &mut p).expect("a file just under the limit must lay out");
        let le = lay.by_ino.get(&ino).expect("layout entry");
        assert_eq!(
            le.extents.len(),
            1,
            "one extent per file is the pinned design"
        );
        assert_eq!(le.extents[0].block_count, MAX_BMBT_EXTLEN);
        assert_eq!(le.nblocks, MAX_BMBT_EXTLEN);
        assert_eq!(le.size, len as u64);
        let rec = crate::inode::encode_extent(&le.extents[0]);
        let l1 = u64::from_be_bytes(rec[8..16].try_into().unwrap());
        assert_eq!(l1 & MAX_BMBT_EXTLEN, MAX_BMBT_EXTLEN);
        assert_eq!(
            le.extents[0].start_block + le.extents[0].block_count,
            p.alloc.next
        );
    }
}

//! Render the EROFS image.
//!
//! Ports `renderImage` (`emit.go:580-679`) and `EmitImage` composition
//! (`emit.go:14-87`). Deterministic, pure function of the layout.

use crate::ErofsError;
use crate::emit::collect::CollectedKind;
use crate::emit::layout::{LAYOUT_FLAT_PLAIN, Layout};
use crate::format::{
    BLOCK_SIZE, COMPACT_INODE_SIZE, COMPOSEFS_MAGIC, EROFS_SUPER_MAGIC, EXTENDED_INODE_SIZE,
    SUPERBLOCK_OFFSET,
};

/// Renders the image for the given layout.
///
/// Deterministic and pure: the output depends only on the layout.
pub(crate) fn render(layout: &Layout) -> Result<Vec<u8>, ErofsError> {
    // total image size in bytes, checked
    let total_bytes = layout.total_blocks.checked_mul(BLOCK_SIZE).ok_or_else(|| {
        ErofsError::InvalidStructure {
            detail: "image size overflow".to_string(),
        }
    })?;
    if total_bytes > usize::MAX as u64 {
        return Err(ErofsError::InvalidStructure {
            detail: "image too large for address space".to_string(),
        });
    }
    let mut img = vec![0u8; total_bytes as usize];

    // composefs header at 0..32
    let has_acl = layout.order.iter().any(|n| n.has_acl);
    {
        let hdr = &mut img[0..32];
        hdr[0..4].copy_from_slice(&COMPOSEFS_MAGIC.to_le_bytes());
        hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
        let mut flags = 0u32;
        if has_acl {
            flags |= 1 << 0;
        }
        hdr[8..12].copy_from_slice(&flags.to_le_bytes());
        hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
        // hdr[16..32] stays zero
    }

    // superblock at 1024 (128 bytes)
    {
        let sb_off = SUPERBLOCK_OFFSET as usize;
        if sb_off + 128 > img.len() {
            return Err(ErofsError::InvalidStructure {
                detail: "image too small for superblock".to_string(),
            });
        }
        let sb = &mut img[sb_off..sb_off + 128];
        sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        sb[4..8].copy_from_slice(&0u32.to_le_bytes());
        sb[8..12].copy_from_slice(&0x2u32.to_le_bytes()); // feature_compat MTIME
        sb[12] = 12;
        sb[13] = 0;
        // root nid: find "/"
        let root = layout.order.iter().find(|n| n.path == "/").ok_or_else(|| {
            ErofsError::InvalidStructure {
                detail: "root not found in layout".to_string(),
            }
        })?;
        let root_nid = root.nid.get();
        if root_nid > u16::MAX as u32 {
            return Err(ErofsError::InvalidStructure {
                detail: format!("root nid {root_nid} exceeds u16"),
            });
        }
        sb[14..16].copy_from_slice(&(root_nid as u16).to_le_bytes());
        let inos = layout.order.len() as u64;
        sb[16..24].copy_from_slice(&inos.to_le_bytes());
        sb[24..32].copy_from_slice(&0u64.to_le_bytes()); // epoch
        // fixed_nsec stores build_time_nsec for Epoch1
        sb[32..36].copy_from_slice(&layout.min_mtime.1.to_le_bytes()); // build_time_nsec
        if layout.total_blocks > u32::MAX as u64 {
            return Err(ErofsError::InvalidStructure {
                detail: format!("total blocks {} exceeds u32", layout.total_blocks),
            });
        }
        sb[36..40].copy_from_slice(&(layout.total_blocks as u32).to_le_bytes());
        sb[40..44].copy_from_slice(&0u32.to_le_bytes()); // meta_blkaddr
        sb[44..48].copy_from_slice(&0u32.to_le_bytes()); // xattr_blkaddr
        // build_time stays zero on the frozen path: ostree-mode mtimes are
        // always zero (composefs format defines build_time at superblock
        // offset 0x18; the native V1 writer in emit/v1.rs writes it there
        // correctly via format::Superblock)
        // uuid, volume_name already zero
        // feature_incompat at 80 already zero
        // rest zero
    }

    // Inodes
    for node in &layout.order {
        let pos = node.pos;
        let inode_sz = if node.is_extended {
            EXTENDED_INODE_SIZE as u64
        } else {
            COMPACT_INODE_SIZE as u64
        };
        if pos + inode_sz > total_bytes {
            return Err(ErofsError::InvalidStructure {
                detail: format!("inode {} pos {pos} out of bounds", node.path),
            });
        }
        let pos_usize = pos as usize;

        if node.is_extended {
            let format = (u16::from(node.layout) << 1) | 1; // version 1
            img[pos_usize..pos_usize + 2].copy_from_slice(&format.to_le_bytes());
            img[pos_usize + 2..pos_usize + 4].copy_from_slice(&node.icount.to_le_bytes());
            let ftyp = file_type_bits(&node.kind);
            let mode_val = ftyp | node.mode;
            img[pos_usize + 4..pos_usize + 6].copy_from_slice(&mode_val.to_le_bytes());
            img[pos_usize + 6..pos_usize + 8].copy_from_slice(&0u16.to_le_bytes()); // reserved
            img[pos_usize + 8..pos_usize + 16].copy_from_slice(&node.size.to_le_bytes());
            // i_u
            if node.kind == CollectedKind::Dir && node.layout == LAYOUT_FLAT_PLAIN {
                let dir_base = node.dir_base.ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("dir {} missing dir_base", node.path),
                })?;
                img[pos_usize + 16..pos_usize + 20]
                    .copy_from_slice(&(dir_base.get()).to_le_bytes());
            } else if node.kind == CollectedKind::Whiteout {
                // rdev 0
            }
            img[pos_usize + 20..pos_usize + 24].copy_from_slice(&node.nid.get().to_le_bytes());
            img[pos_usize + 24..pos_usize + 28].copy_from_slice(&node.uid.to_le_bytes());
            img[pos_usize + 28..pos_usize + 32].copy_from_slice(&node.gid.to_le_bytes());
            img[pos_usize + 32..pos_usize + 40].copy_from_slice(&node.mtime_sec.to_le_bytes());
            img[pos_usize + 40..pos_usize + 44].copy_from_slice(&node.mtime_nsec.to_le_bytes());
            img[pos_usize + 44..pos_usize + 48].copy_from_slice(&(node.nlink as u32).to_le_bytes());
            // reserved2 48..64 already zero
        } else {
            let format = u16::from(node.layout) << 1; // version 0
            img[pos_usize..pos_usize + 2].copy_from_slice(&format.to_le_bytes());
            img[pos_usize + 2..pos_usize + 4].copy_from_slice(&node.icount.to_le_bytes());
            let ftyp = file_type_bits(&node.kind);
            let mode_val = ftyp | node.mode;
            img[pos_usize + 4..pos_usize + 6].copy_from_slice(&mode_val.to_le_bytes());
            img[pos_usize + 6..pos_usize + 8].copy_from_slice(&node.nlink.to_le_bytes());
            if node.size > u32::MAX as u64 {
                return Err(ErofsError::FileTooLarge {
                    path: node.path.clone(),
                    size: node.size,
                });
            }
            img[pos_usize + 8..pos_usize + 12].copy_from_slice(&(node.size as u32).to_le_bytes());
            // For compact, store mtime sec truncated as u32 at 12; nsec is implicit via build_time
            let mtime_trunc = if node.mtime_sec <= u32::MAX as u64 {
                node.mtime_sec as u32
            } else {
                u32::MAX
            };
            img[pos_usize + 12..pos_usize + 16].copy_from_slice(&mtime_trunc.to_le_bytes());
            // i_u
            if node.kind == CollectedKind::Dir && node.layout == LAYOUT_FLAT_PLAIN {
                let dir_base = node.dir_base.ok_or_else(|| ErofsError::InvalidStructure {
                    detail: format!("dir {} missing dir_base", node.path),
                })?;
                img[pos_usize + 16..pos_usize + 20]
                    .copy_from_slice(&(dir_base.get()).to_le_bytes());
            } else if node.kind == CollectedKind::Whiteout {
                // rdev 0
            }
            img[pos_usize + 20..pos_usize + 24].copy_from_slice(&node.nid.get().to_le_bytes());
            if node.uid > u16::MAX as u32 || node.gid > u16::MAX as u32 {
                return Err(ErofsError::BadOwner {
                    path: node.path.clone(),
                    uid: node.uid,
                    gid: node.gid,
                });
            }
            img[pos_usize + 24..pos_usize + 26].copy_from_slice(&(node.uid as u16).to_le_bytes());
            img[pos_usize + 26..pos_usize + 28].copy_from_slice(&(node.gid as u16).to_le_bytes());
            // reserved 4 bytes at 28..32 already zero
        }
        // ibody
        let inode_sz_val = if node.is_extended {
            EXTENDED_INODE_SIZE
        } else {
            COMPACT_INODE_SIZE
        };
        let ibody_off = pos_usize + inode_sz_val;
        if ibody_off + node.ibody.len() > img.len() {
            return Err(ErofsError::InvalidStructure {
                detail: format!("ibody overflow for {}", node.path),
            });
        }
        img[ibody_off..ibody_off + node.ibody.len()].copy_from_slice(&node.ibody);

        // inline payload (symlink target, inline dir data)
        if node.layout == 2 && !node.inline_data.is_empty() {
            let inline_off = ibody_off + node.ibody.len();
            if inline_off + node.inline_data.len() > img.len() {
                return Err(ErofsError::InvalidStructure {
                    detail: format!("inline data overflow for {}", node.path),
                });
            }
            img[inline_off..inline_off + node.inline_data.len()].copy_from_slice(&node.inline_data);
        }

        // chunk array
        if node.ichunks > 0 {
            let inode_sz_val = if node.is_extended {
                EXTENDED_INODE_SIZE as u64
            } else {
                COMPACT_INODE_SIZE as u64
            };
            let base = pos + inode_sz_val + node.ibody.len() as u64;
            let aligned = if base.is_multiple_of(4) {
                base
            } else {
                base + (4 - base % 4)
            };
            for idx in 0..node.ichunks {
                let off = aligned
                    .checked_add(idx.checked_mul(4).ok_or_else(|| {
                        ErofsError::InvalidStructure {
                            detail: format!("chunk idx overflow for {}", node.path),
                        }
                    })?)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("chunk base overflow for {}", node.path),
                    })?;
                let off_usize = off as usize;
                if off_usize + 4 > img.len() {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!("chunk out of bounds for {}", node.path),
                    });
                }
                img[off_usize..off_usize + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
            }
        }
    }

    // dir blocks for FLAT_PLAIN dirs
    for node in &layout.order {
        if node.kind == CollectedKind::Dir && node.layout == LAYOUT_FLAT_PLAIN {
            let dir_base = node.dir_base.ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("dir {} missing dir_base", node.path),
            })?;
            let base = dir_base.get() as u64;
            for (idx, block) in node.dir_blocks.iter().enumerate() {
                let blk_no =
                    base.checked_add(idx as u64)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: format!("dir block overflow for {}", node.path),
                        })?;
                let off =
                    blk_no
                        .checked_mul(BLOCK_SIZE)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: format!("dir block offset overflow for {}", node.path),
                        })?;
                let off_usize = off as usize;
                if off_usize + block.len() > img.len() {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!("dir block out of bounds for {}", node.path),
                    });
                }
                img[off_usize..off_usize + block.len()].copy_from_slice(block);
            }
        }
    }

    Ok(img)
}

fn file_type_bits(kind: &CollectedKind) -> u16 {
    match kind {
        CollectedKind::Dir => 0x4000,
        CollectedKind::File => 0x8000,
        CollectedKind::Symlink => 0xa000,
        CollectedKind::Whiteout => 0x2000,
    }
}

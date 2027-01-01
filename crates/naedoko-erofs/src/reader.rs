//! Foreign-artifact reader with compressed-inode decode.
//!
//! Ports `BuildTree`/`walkDir`/`objectHashFromRedirect` (`composefs.go:63-330`),
//! `withoutComposefsXattrs` (`composefs.go:30-61`) and `walkBudgetFor`/`validatePrefix`
//! (`composefs.go:120-194`), reusing the verifier's budget, depth and dirent
//! helpers. The decode layer reads compact and extended inodes, chunk-based
//! and inline data, and compressed payloads. Inode layouts, chunk formats
//! and compression index formats come from `fs/erofs/erofs_fs.h`
//! (torvalds/linux commit `e87827da8c351db0de504534e6aa17be3014bc25`,
//! 2026-06-21; the header moved from `include/uapi/linux/` back to
//! `fs/erofs/`): superblock at 1024 (line 13), `erofs_inode_compact` at 161,
//! `erofs_inode_extended` at 177, `erofs_inode_chunk_info` at 142 and
//! `erofs_inode_chunk_index` at 271, dirent 12 bytes at 281, `z_erofs_map_header` at 360,
//! `z_erofs_lcluster_index` at 405, advise bits at 347-359, and the index
//! start macros at 420-422. The lcluster mapping follows the kernel's
//! `fs/erofs/zmap.c`. LZ4 via `lz4_flex::block`, deflate via `flate2`;
//! any other algorithm fails with `UnsupportedCompression`, and layout
//! features the reader does not decode fail with
//! `UnsupportedCompressedLayout` (no silent mis-decode).

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;

use crate::format::{
    BLOCK_SIZE, COMPACT_INODE_SIZE, COMPOSEFS_MAGIC, EXTENDED_INODE_SIZE, SUPERBLOCK_OFFSET,
};
use crate::verify::{
    MAX_WALK_DEPTH, SuperblockInfo, WalkBudget, is_hex_n, join_abs_path, mode_to_ft,
    parse_dirent_block, parse_superblock, read_inode_xattrs, read_u16_le, read_u32_le, read_u64_le,
    split_last,
};
use crate::{ErofsError, Nid};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Callback to resolve a backing object path (relative to object store) to its
/// bytes. Called eagerly during the walk when a redirect file is met, matching
/// `BuildTree`'s behaviour.
pub type ResolveObject<'a> = &'a mut dyn FnMut(&str) -> Result<Vec<u8>, std::io::Error>;

/// Kind of a walked entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// Directory.
    Directory,
    /// Regular file.
    RegularFile,
    /// Symbolic link.
    Symlink,
}

/// One walked entry, ordered by path; phase 5 assembles the stage tree from it.
#[derive(Clone, Debug)]
pub struct ReadEntry {
    /// Entry kind.
    pub kind: EntryKind,
    /// File mode including type bits (e.g. `0x4000` for dirs).
    pub mode: u32,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Extended attributes (filtered, without composefs overlay keys).
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Modification time seconds.
    pub mtime_sec: u64,
    /// Modification time nanoseconds.
    pub mtime_nsec: u32,
    /// File content for regular files (resolved via backing store or decoded).
    /// Aliased dirents share one buffer via `Arc` so M entries pointing
    /// at one compressed nid retain one decoded copy.
    pub content: Arc<[u8]>,
    /// Symlink target for symlinks.
    pub target: Option<String>,
    /// Object hash for files that came from a redirect.
    pub object_hash: Option<String>,
}

/// The walked artifact, ordered by path.
#[derive(Clone, Debug)]
pub struct ReadTree {
    /// Entries keyed by absolute path.
    pub entries: BTreeMap<String, ReadEntry>,
}

// ---------------------------------------------------------------------------
// Walk entry point
// ---------------------------------------------------------------------------

const LAYOUT_FLAT_PLAIN: u8 = 0;
const LAYOUT_COMPRESSED_FULL: u8 = 1;
const LAYOUT_FLAT_INLINE: u8 = 2;
const LAYOUT_COMPRESSED_COMPACT: u8 = 3;
const LAYOUT_CHUNK_BASED: u8 = 4;

// i_format bits, erofs_fs.h:120-124.
const EROFS_I_VERSION_MASK: u16 = 0x01;
const EROFS_I_DATALAYOUT_BIT: u16 = 1;
const EROFS_I_DATALAYOUT_MASK: u16 = 0x07;

const ALGO_LZ4: u8 = 0;
const ALGO_DEFLATE: u8 = 2;
// Z_EROFS_COMPRESSION_MAX, erofs_fs.h:308: ids are 0 LZ4, 1 LZMA, 2
// DEFLATE, 3 ZSTD. EROFS defines no LZO algorithm.
const ALGO_MAX: u8 = 4;

const Z_LI_LCLUSTER_TYPE_MASK: u16 = 0x3; // erofs_fs.h:395

// Z_EROFS_ADVISE_* bits, erofs_fs.h:347-354.
// 0x0001 is layout-dependent: COMPACTED_2B vs EXTENTS per erofs_fs.h:347,349.
const Z_ADVISE_INLINE_PCLUSTER: u16 = 0x0008;
const Z_ADVISE_COMPACTED_2B: u16 = 0x0001;
const Z_ADVISE_EXTENTS: u16 = 0x0001;
const Z_ADVISE_BIG_PCLUSTER_1: u16 = 0x0002;
const Z_ADVISE_BIG_PCLUSTER_2: u16 = 0x0004;
const Z_ADVISE_INTERLACED_PCLUSTER: u16 = 0x0010;
const Z_ADVISE_FRAGMENT_PCLUSTER: u16 = 0x0020;
// Z_EROFS_FRAGMENT_INODE_BIT, erofs_fs.h:359: the whole file lives in the
// packed inode when bit 7 of h_clusterbits is set.
const Z_FRAGMENT_INODE_BIT: u8 = 7;

// Lcluster types, erofs_fs.h:388-391: PLAIN 0, HEAD1 1, NONHEAD 2,
// HEAD2 3. HEAD1 and HEAD2 select algos[0]/algos[1].
const LTYPE_PLAIN: u8 = 0;
const LTYPE_NONHEAD: u8 = 2;
const LTYPE_HEAD2: u8 = 3;
// Z_EROFS_LI_HOLE / Z_EROFS_LI_D0_CBLKCNT, erofs_fs.h:400-403.
const Z_LI_HOLE: u16 = 1 << 14;
const Z_LI_D0_CBLKCNT: u16 = 1 << 11;
// Z_EROFS_PCLUSTER_MAX_DSIZE, erofs_fs.h:300: a decoded pcluster never
// exceeds 12 MiB, so a larger extent is corrupt.
const Z_PCLUSTER_MAX_DSIZE: u64 = 12 * 1024 * 1024;
// EROFS_FEATURE_INCOMPAT_LZ4_0PADDING, erofs_fs.h:26.
const INCOMPAT_LZ4_0PADDING: u32 = 0x0000_0001;

/// Validates a prefix path (from `composefs.go:120-133`).
///
/// Divergence from the Go anchor: `BuildTree` (composefs.go:67-69) rewrites
/// an empty prefix to `"/"` before validating; this reader keeps rejecting
/// `""` with `BadName`. The ported walk tests pin `"/"`, so the behavior
/// stays.
fn validate_prefix(prefix: &str) -> Result<(), ErofsError> {
    if !prefix.starts_with('/') {
        return Err(ErofsError::BadName {
            name: format!("prefix must be absolute: {prefix:?}"),
        });
    }
    if prefix == "/" {
        return Ok(());
    }
    for seg in prefix.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ErofsError::BadName {
                name: format!("prefix {prefix:?} has invalid segment {seg:?}"),
            });
        }
    }
    Ok(())
}

fn object_hash_from_redirect(redirect: &str) -> String {
    let p = redirect.trim_start_matches('/');
    let slash = match p.find('/') {
        Some(v) => v,
        None => return String::new(),
    };
    if slash == 0 || slash >= p.len() - 1 {
        return String::new();
    }
    let shard = &p[..slash];
    let rest = &p[slash + 1..];
    // Ostree (V0) redirect is "/<shard>/<hash>.file" with a 64-hex
    // digest; composefs-native (V1) is "/<shard>/<hash>" with a 128-hex
    // SHA-512 digest and no suffix (writer.rs:1174). The bare form is
    // 128-hex only: the golden test pins a bare 64-hex name as invalid.
    if let Some(dot) = rest.rfind('.') {
        let hash = format!("{}{}", shard, &rest[..dot]);
        if hash.len() == 64 {
            return hash;
        }
        return String::new();
    }
    let hash = format!("{}{}", shard, rest);
    if hash.len() == 128 {
        return hash;
    }
    String::new()
}

fn without_composefs_xattrs(xa: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for (k, v) in xa {
        if k.starts_with("trusted.overlay.") {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

fn mode_from_raw(mode: u16) -> u32 {
    // Preserve file-type bits and perm bits (mask 0o7777 for perms, but keep type).
    // Go's modeFromFileMode maps fs.FileMode perm + setuid/setgid/sticky; here we
    // directly use the on-disk i_mode which already encodes type and perms.
    u32::from(mode)
}

/// Reads inode metadata needed for the walk (mode, size, uid, gid, etc.).
/// Handles both compact (32) and extended (64) inodes.
struct InodeMeta {
    #[allow(dead_code)] // parsed for completeness; not needed beyond layout
    i_format: u16,
    #[allow(dead_code)] // 0 compact, 1 extended; layout already encodes kind
    version: u8,
    layout: u8,
    mode: u16,
    #[allow(dead_code)] // link count not needed for walk
    nlink: u16,
    size: u64,
    i_u: u32,
    i_ino: u32,
    uid: u32,
    gid: u32,
    mtime_sec: u64,
    mtime_nsec: u32,
    isize: u64,       // 32 or 64
    xattr_isize: u64, // 0 or 12+4*(icount-1)
    iloc: u64,        // byte offset of inode in image
}

fn read_inode_meta(image: &[u8], sb: &SuperblockInfo, nid: u64) -> Result<InodeMeta, ErofsError> {
    // Inode addressing follows the kernel: `erofs_iloc` is
    // `meta_blkaddr << blkszbits + nid << islotbits` with
    // `islotbits = ilog2(sizeof(struct erofs_inode_compact))` = 5
    // (fs/erofs/internal.h:300-308, fs/erofs/super.c:330), so every nid
    // advances 32 bytes. An extended inode occupies TWO consecutive slots
    // (`erofs_inode_extended`, erofs_fs.h:177, 64 bytes), so consecutive
    // extended inodes have nids two slots apart.
    let block_size = 1u64 << sb.blkszbits;
    let iloc = (sb.meta_blkaddr as u64)
        .checked_mul(block_size)
        .and_then(|v| v.checked_add(nid.checked_mul(COMPACT_INODE_SIZE as u64)?))
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("inode {nid} offset overflow"),
        })?;
    // Checked: a dirent nid near 2^59 makes iloc + 32 wrap; the walk
    // must fail with the intended Truncated, not read a wrapped offset.
    let inode_end = iloc
        .checked_add(COMPACT_INODE_SIZE as u64)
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
    let off = iloc as usize;
    let i_format = read_u16_le(image, off).unwrap_or(0);
    let version = (i_format & EROFS_I_VERSION_MASK) as u8;
    let layout = ((i_format >> EROFS_I_DATALAYOUT_BIT) & EROFS_I_DATALAYOUT_MASK) as u8;
    // The on-disk size follows the version bit: 32 for compact
    // (`erofs_inode_compact`, erofs_fs.h:161), 64 for extended
    // (`erofs_inode_extended`, erofs_fs.h:177).
    let isize: u64 = if version == 1 {
        EXTENDED_INODE_SIZE as u64
    } else {
        COMPACT_INODE_SIZE as u64
    };
    // Ensure extended inode fits
    let inode_full_end = iloc.checked_add(isize).ok_or(ErofsError::Truncated {
        needed: u64::MAX,
        have: image.len() as u64,
    })?;
    if inode_full_end > image.len() as u64 {
        return Err(ErofsError::Truncated {
            needed: inode_full_end,
            have: image.len() as u64,
        });
    }
    let icount = read_u16_le(image, off + 2).unwrap_or(0);
    let xattr_isize: u64 = if icount == 0 {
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
                detail: format!("inode {nid} ib_size overflow"),
            })?
    };
    let mode = read_u16_le(image, off + 4).unwrap_or(0);
    let nlink_raw = read_u16_le(image, off + 6).unwrap_or(0);
    // size differs for compact vs extended
    let size: u64 = if version == 1 {
        read_u64_le(image, off + 8).unwrap_or(0)
    } else {
        read_u32_le(image, off + 8).unwrap_or(0) as u64
    };
    // i_u at offset 16 for both
    let i_u = read_u32_le(image, off + 16).unwrap_or(0);
    let i_ino = read_u32_le(image, off + 20).unwrap_or(0);
    let (uid, gid) = if version == 1 {
        let uid = read_u32_le(image, off + 24).unwrap_or(0);
        let gid = read_u32_le(image, off + 28).unwrap_or(0);
        (uid, gid)
    } else {
        let uid = read_u16_le(image, off + 24).unwrap_or(0) as u32;
        let gid = read_u16_le(image, off + 26).unwrap_or(0) as u32;
        (uid, gid)
    };
    // nlink handling: for compact directories, nlink is at i_nb (offset 6)
    // for extended, nlink is at offset 44, but i_nb field may hold blocks_hi etc.
    // We use i_nb for directories (compact) and i_nlink for extended.
    let nlink = if version == 1 {
        // extended's i_nlink at 44
        read_u32_le(image, off + 44).unwrap_or(0) as u16 // truncate
    } else {
        nlink_raw
    };
    let (mtime_sec, mtime_nsec) = if version == 1 {
        let sec = read_u64_le(image, off + 32).unwrap_or(0);
        let nsec = read_u32_le(image, off + 40).unwrap_or(0);
        (sec, nsec)
    } else {
        // Compact inodes carry no mtime of their own: the kernel reads
        // the superblock build_time (fs/erofs/inode.c erofs_fill_inode),
        // which the composefs V1 writer sets to the minimum mtime
        // (writer.rs:1784-1788).
        (sb.build_time, sb.build_time_nsec)
    };
    Ok(InodeMeta {
        i_format,
        version,
        layout,
        mode,
        nlink,
        size,
        i_u,
        i_ino,
        uid,
        gid,
        mtime_sec,
        mtime_nsec,
        isize,
        xattr_isize,
        iloc,
    })
}

/// Reads symlink target bytes for an inode.
fn read_symlink_target(
    image: &[u8],
    sb: &SuperblockInfo,
    meta: &InodeMeta,
) -> Result<String, ErofsError> {
    // Promoted symlinks (Epoch1 fixup, writer.rs:2036-2052) store the
    // target in a data block; all others inline it.
    let bytes: &[u8] = if meta.layout == LAYOUT_FLAT_INLINE {
        let data_off = meta
            .iloc
            .checked_add(meta.isize)
            .and_then(|v| v.checked_add(meta.xattr_isize))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "symlink data_off overflow".to_string(),
            })?;
        let end = data_off
            .checked_add(meta.size)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "symlink end overflow".to_string(),
            })?;
        if end > image.len() as u64 {
            return Err(ErofsError::Truncated {
                needed: end,
                have: image.len() as u64,
            });
        }
        &image[data_off as usize..end as usize]
    } else if meta.layout == LAYOUT_FLAT_PLAIN {
        let block_size = 1u64 << sb.blkszbits;
        let off = (meta.i_u as u64).checked_mul(block_size).ok_or_else(|| {
            ErofsError::InvalidStructure {
                detail: "symlink block offset overflow".to_string(),
            }
        })?;
        let end = off
            .checked_add(meta.size)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "symlink block end overflow".to_string(),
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
                "symlink nid {} layout {} want FLAT_INLINE or FLAT_PLAIN",
                meta.i_ino, meta.layout
            ),
        });
    };
    if bytes.contains(&0) {
        return Err(ErofsError::InvalidStructure {
            detail: "symlink target contains NUL".to_string(),
        });
    }
    Ok(String::from_utf8_lossy(bytes).to_string())
}

/// Reads flat file/dir data for uncompressed inodes.
///
/// For flat layouts the data lives inside the image, so `meta.size` is
/// bounded by `image.len()` before any allocation: a hostile inode
/// declaring `u32::MAX` or `u64::MAX` bytes fails with `Truncated`
/// without allocating.
fn read_flat_data(
    image: &[u8],
    sb: &SuperblockInfo,
    meta: &InodeMeta,
) -> Result<Vec<u8>, ErofsError> {
    match meta.layout {
        LAYOUT_FLAT_INLINE => {
            let data_off = meta
                .iloc
                .checked_add(meta.isize)
                .and_then(|v| v.checked_add(meta.xattr_isize))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "flat inline data_off overflow".to_string(),
                })?;
            let end = data_off.saturating_add(meta.size);
            if end > image.len() as u64 {
                return Err(ErofsError::Truncated {
                    needed: end,
                    have: image.len() as u64,
                });
            }
            Ok(image[data_off as usize..end as usize].to_vec())
        }
        LAYOUT_FLAT_PLAIN => {
            let block_size = 1u64 << sb.blkszbits;
            let base = meta.i_u as u64;
            // The bytes live in the image starting at the first data
            // block, so the declared size is bounded by the image before
            // the block loop touches anything.
            let start = base.saturating_mul(block_size);
            let needed = start.saturating_add(meta.size);
            if meta.size != 0 && needed > image.len() as u64 {
                return Err(ErofsError::Truncated {
                    needed,
                    have: image.len() as u64,
                });
            }
            // For directories, i_size is total dirent bytes.
            let mut out = Vec::new();
            let nblocks = if meta.size == 0 {
                0
            } else {
                meta.size
                    .checked_add(block_size - 1)
                    .map(|v| v / block_size)
                    .unwrap_or(0)
            };
            for b in 0..nblocks {
                let blk = base
                    .checked_add(b)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: "flat plain blk overflow".to_string(),
                    })?;
                let off =
                    blk.checked_mul(block_size)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: "flat plain off overflow".to_string(),
                        })?;
                let mut end =
                    off.checked_add(block_size)
                        .ok_or_else(|| ErofsError::InvalidStructure {
                            detail: "flat plain end overflow".to_string(),
                        })?;
                if b + 1 == nblocks {
                    let rem = meta.size - b * block_size;
                    if rem < block_size {
                        end = off + rem;
                    }
                }
                if end > image.len() as u64 {
                    return Err(ErofsError::Truncated {
                        needed: end,
                        have: image.len() as u64,
                    });
                }
                out.extend_from_slice(&image[off as usize..end as usize]);
            }
            Ok(out)
        }
        LAYOUT_CHUNK_BASED => Err(ErofsError::InvalidStructure {
            detail: format!(
                "flat data: chunk-based layout {} for nid {} carries no flat data",
                meta.layout, meta.i_ino
            ),
        }),
        _ => Err(ErofsError::InvalidStructure {
            detail: format!(
                "flat data: unexpected layout {} for nid {}",
                meta.layout, meta.i_ino
            ),
        }),
    }
}

/// How a compressed payload is padded inside its extent.
///
/// With `EROFS_FEATURE_INCOMPAT_LZ4_0PADDING` (erofs_fs.h:26) mkfs.erofs
/// right-aligns each LZ4 pcluster in its block, so zero bytes precede the
/// stream; the kernel strips them (`z_erofs_fixup_insize`,
/// fs/erofs/decompressor.c). Without the feature the stream is
/// left-aligned and the block tail is zero-padded. Inline (ztailpacking)
/// payloads are exact.
#[derive(Clone, Copy)]
enum Padding {
    /// Exact payload, no padding.
    None,
    /// Zero padding before the stream (LZ4_0PADDING images).
    LeadingZeros,
    /// Zero padding after the stream (legacy non-0padding images).
    TrailingZeros,
}

fn strip_leading_zeros(s: &[u8]) -> &[u8] {
    let off = s.iter().position(|&b| b != 0).unwrap_or(s.len());
    &s[off..]
}

fn trim_trailing_zeros(mut s: &[u8]) -> &[u8] {
    while s.last() == Some(&0) {
        s = &s[..s.len() - 1];
    }
    s
}

/// Decodes one compressed payload payload-driven: the decoder grows from
/// the payload's actual expansion, never from the declared file size, and
/// the caller compares the decoded length against the expected extent
/// length (`DecompressFailed` on mismatch).
fn decode_stream(
    algo: u8,
    payload: &[u8],
    expected: usize,
    padding: Padding,
    ino: u32,
) -> Result<Vec<u8>, ErofsError> {
    let nid = Nid::new(ino);
    match algo {
        ALGO_LZ4 => {
            let s = match padding {
                Padding::None => payload,
                Padding::LeadingZeros => strip_leading_zeros(payload),
                // A valid LZ4 stream cannot begin with a zero byte (a
                // zero token demands a match before any output exists),
                // so stripping leading zeros is always safe. Trailing
                // zero literals of an unpadded stream are
                // indistinguishable from padding; over-trimming then
                // fails the length check loudly instead of mis-decoding.
                Padding::TrailingZeros => trim_trailing_zeros(payload),
            };
            lz4_flex::block::decompress(s, expected)
                .map_err(|_| ErofsError::DecompressFailed { nid })
        }
        ALGO_DEFLATE => {
            use std::io::Read as _;
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(payload)
                .read_to_end(&mut out)
                .map_err(|_| ErofsError::DecompressFailed { nid })?;
            Ok(out)
        }
        algo => Err(ErofsError::UnsupportedCompression { algo }),
    }
}

/// One lcluster index entry (`z_erofs_lcluster_index`, erofs_fs.h:405, for
/// COMPRESSED_FULL, and the compacted bit packing for
/// COMPRESSED_COMPACT).
struct ZLclu {
    ltype: u8,
    /// `di_clusterofs` for heads, `cluster_size` sentinel for nonheads.
    clusterofs: u64,
    /// Distance to the head lcluster (nonheads only).
    delta0: u64,
    /// Physical block of the pcluster (heads only).
    pblk: u64,
    /// `Z_EROFS_LI_HOLE` marks a zero extent (erofs_fs.h:400).
    hole: bool,
    /// End of the index pack holding this entry; an inline tail payload
    /// starts there (kernel `nextpackoff`).
    nextpackoff: u64,
}

/// One mapped extent of a compressed file (kernel `z_erofs_map_blocks_fo`).
struct ZExtent {
    /// Logical start (`m_la`).
    m_la: u64,
    /// Logical length (`m_llen`).
    llen: u64,
    /// Lcluster type of the head: PLAIN, HEAD1 or HEAD2.
    headtype: u8,
    /// Lcn of the head lcluster.
    head_lcn: u64,
    /// Physical block of the pcluster.
    pblk: u64,
    /// Zero extent.
    hole: bool,
}

/// Shared decode state for one compressed inode.
struct ZCtx<'a> {
    image: &'a [u8],
    layout: u8,
    nid: Nid,
    /// `Z_EROFS_MAP_HEADER_END` (erofs_fs.h:420): first compacted index byte.
    ebase: u64,
    /// `Z_EROFS_FULL_INDEX_START` (erofs_fs.h:422).
    full_start: u64,
    cluster_size: u64,
    lclusterbits: u32,
    totalidx: u64,
    /// Compacted-index region sizes (kernel
    /// `z_erofs_load_compact_lcluster`).
    compacted_4b_initial: u64,
    compacted_2b: u64,
}

/// Reads the little-endian u32 at `off` (bounds-checked).
fn le32(image: &[u8], off: u64) -> Option<u32> {
    if off.checked_add(4)? > image.len() as u64 {
        return None;
    }
    read_u32_le(image, off as usize)
}

impl ZCtx<'_> {
    fn bad(&self, what: &str) -> ErofsError {
        ErofsError::InvalidStructure {
            detail: what.to_string(),
        }
    }

    /// Decodes one compacted index entry at `bitoff` within `pack`
    /// (kernel `decode_compactedbits`).
    fn decode_compacted(&self, pack: &[u8], bitoff: u32, lobits: u32) -> (u16, u8) {
        let byte_off = (bitoff / 8) as usize;
        let v = u32::from_le_bytes([
            pack[byte_off],
            pack[byte_off + 1],
            pack[byte_off + 2],
            pack[byte_off + 3],
        ]) >> (bitoff % 8);
        let lo = (v & ((1u32 << lobits) - 1)) as u16;
        let ty = ((v >> lobits) & 3) as u8;
        (lo, ty)
    }

    /// Loads the lcluster index entry for `lcn`.
    fn load_lcluster(&self, lcn: u64) -> Result<ZLclu, ErofsError> {
        match self.layout {
            LAYOUT_COMPRESSED_FULL => self.load_full(lcn),
            _ => self.load_compact(lcn),
        }
    }

    /// COMPRESSED_FULL: one 8-byte `z_erofs_lcluster_index` per lcluster
    /// at `Z_EROFS_FULL_INDEX_START` (kernel
    /// `z_erofs_load_full_lcluster`).
    fn load_full(&self, lcn: u64) -> Result<ZLclu, ErofsError> {
        if lcn >= self.totalidx {
            return Err(self.bad(&format!("lcluster {lcn} beyond index count")));
        }
        let pos = self
            .full_start
            .checked_add(
                lcn.checked_mul(8)
                    .ok_or_else(|| self.bad("full index pos overflow"))?,
            )
            .ok_or_else(|| self.bad("full index pos overflow"))?;
        if pos
            .checked_add(8)
            .ok_or_else(|| self.bad("full index end overflow"))?
            > self.image.len() as u64
        {
            return Err(ErofsError::Truncated {
                needed: pos + 8,
                have: self.image.len() as u64,
            });
        }
        let off = pos as usize;
        let di_advise = read_u16_le(self.image, off).unwrap_or(0);
        let di_clusterofs = read_u16_le(self.image, off + 2).unwrap_or(0);
        let ltype = (di_advise & Z_LI_LCLUSTER_TYPE_MASK) as u8;
        if ltype == LTYPE_NONHEAD {
            let d0 = read_u16_le(self.image, off + 4).unwrap_or(0);
            if d0 & Z_LI_D0_CBLKCNT != 0 {
                // CBLKCNT needs big pclusters, which are rejected.
                return Err(self.bad("CBLKCNT on a nonhead lcluster without big pclusters"));
            }
            return Ok(ZLclu {
                ltype,
                clusterofs: self.cluster_size,
                delta0: u64::from(d0),
                pblk: 0,
                hole: false,
                nextpackoff: pos + 8,
            });
        }
        if u64::from(di_clusterofs) >= self.cluster_size {
            return Err(self.bad("clusterofs beyond the lcluster size"));
        }
        let hole = di_advise & Z_LI_HOLE != 0;
        Ok(ZLclu {
            ltype,
            clusterofs: u64::from(di_clusterofs),
            delta0: 0,
            pblk: u64::from(le32(self.image, pos + 4).unwrap_or(0)),
            hole,
            nextpackoff: pos + 8,
        })
    }

    /// COMPRESSED_COMPACT: bit-packed entries in 8-byte 4B packs and
    /// 32-byte 2B packs, each pack ending in a base `pblk` u32 that the
    /// entries' backward walk counts up from (kernel
    /// `z_erofs_load_compact_lcluster`).
    fn load_compact(&self, lcn: u64) -> Result<ZLclu, ErofsError> {
        if lcn >= self.totalidx || self.lclusterbits > 14 {
            return Err(self.bad(&format!("bad compact index request lcn {lcn}")));
        }
        let mut pos = self.ebase;
        let mut l = lcn;
        let mut shift: u64 = 2; // bytes per entry in the 4B region
        if l >= self.compacted_4b_initial {
            pos = pos
                .checked_add(self.compacted_4b_initial * 4)
                .ok_or_else(|| self.bad("compact pos overflow"))?;
            l -= self.compacted_4b_initial;
            if l < self.compacted_2b {
                shift = 1;
            } else {
                pos = pos
                    .checked_add(self.compacted_2b * 2)
                    .ok_or_else(|| self.bad("compact pos overflow"))?;
                l -= self.compacted_2b;
            }
        }
        // Entry stride is `1 << shift` bytes (4 in the 4B region, 2 in 2B).
        pos = pos
            .checked_add(
                l.checked_mul(1u64 << shift)
                    .ok_or_else(|| self.bad("compact pos overflow"))?,
            )
            .ok_or_else(|| self.bad("compact pos overflow"))?;

        let (vcnt, packlen, encodebits) = if shift == 2 {
            (2u64, 8u64, 16u32)
        } else if self.lclusterbits <= 12 {
            (16u64, 32u64, 14u32)
        } else {
            return Err(ErofsError::UnsupportedCompressedLayout {
                feature: "compact-2b",
                nid: self.nid,
            });
        };
        let lobits = self.lclusterbits.max(12);
        let pack_start = pos - pos % packlen;
        if pack_start
            .checked_add(packlen)
            .ok_or_else(|| self.bad("compact pack overflow"))?
            > self.image.len() as u64
        {
            return Err(ErofsError::Truncated {
                needed: pack_start + packlen,
                have: self.image.len() as u64,
            });
        }
        let pack = &self.image[pack_start as usize..(pack_start + packlen) as usize];
        let i = (pos - pack_start) >> shift;
        let nextpackoff = pack_start + packlen;

        let (lo, ty) = self.decode_compacted(pack, encodebits * i as u32, lobits);
        if ty == LTYPE_NONHEAD {
            if lo & Z_LI_D0_CBLKCNT != 0 {
                return Err(self.bad("CBLKCNT on a nonhead lcluster without big pclusters"));
            }
            let delta0 = if i + 1 != vcnt {
                u64::from(lo)
            } else {
                // The last entry of a pack stores delta[1] in lo;
                // delta[0] comes from the previous entry (kernel note).
                let (plo, pty) = self.decode_compacted(pack, encodebits * (i - 1) as u32, lobits);
                let d = if pty != LTYPE_NONHEAD {
                    0
                } else if plo & Z_LI_D0_CBLKCNT != 0 {
                    1
                } else {
                    u64::from(plo)
                };
                d + 1
            };
            return Ok(ZLclu {
                ltype: ty,
                clusterofs: self.cluster_size,
                delta0,
                pblk: 0,
                hole: false,
                nextpackoff,
            });
        }

        // Backward walk counting the blocks this pack's earlier heads
        // consumed; the base u32 sits in the pack's last 4 bytes and
        // starts one block below the first head (mkfs's dummy head).
        let mut nblk: i64 = 1;
        let mut ii = i as i64;
        while ii > 0 {
            ii -= 1;
            let (lo2, ty2) = self.decode_compacted(pack, encodebits * ii as u32, lobits);
            if ty2 == LTYPE_NONHEAD {
                ii -= i64::from(lo2);
            }
            if ii >= 0 {
                nblk += 1;
            }
        }
        let base = u64::from(le32(self.image, pack_start + packlen - 4).unwrap_or(0));
        if u64::from(lo) >= self.cluster_size {
            return Err(self.bad("clusterofs beyond the lcluster size"));
        }
        Ok(ZLclu {
            ltype: ty,
            clusterofs: u64::from(lo),
            delta0: 0,
            pblk: base.checked_add(nblk.max(0) as u64).unwrap_or(0),
            hole: false,
            nextpackoff,
        })
    }

    /// Maps the extent covering logical offset `la` (kernel
    /// `z_erofs_map_blocks_fo`, `z_erofs_extent_lookback` and
    /// `z_erofs_get_extent_decompressedlen`).
    ///
    /// The extent runs from its head to the next head lcluster (or to EOF),
    /// which is the length mkfs compressed the pcluster to; querying only
    /// to the lcluster boundary would truncate extents whose successor
    /// starts at a nonzero clusterofs.
    fn map_extent(&self, la: u64, i_size: u64) -> Result<ZExtent, ErofsError> {
        let lcn = la >> self.lclusterbits;
        let endoff = la & (self.cluster_size - 1);
        let l = self.load_lcluster(lcn)?;

        if l.ltype != LTYPE_NONHEAD && endoff >= l.clusterofs {
            let m_la = lcn
                .checked_mul(self.cluster_size)
                .map(|v| v | l.clusterofs)
                .ok_or_else(|| self.bad("m_la overflow"))?;
            let llen = self.extent_len(lcn, m_la, i_size)?;
            return Ok(ZExtent {
                m_la,
                llen,
                headtype: l.ltype,
                head_lcn: lcn,
                pblk: l.pblk,
                hole: l.hole,
            });
        }

        // Lookback for the owning head.
        let mut dist = if l.ltype != LTYPE_NONHEAD {
            1
        } else {
            l.delta0
        };
        let mut cur = lcn;
        loop {
            if cur < dist || dist == 0 {
                return Err(self.bad(&format!("bogus lookback distance {dist} at lcn {cur}")));
            }
            let target = cur - dist;
            let li = self.load_lcluster(target)?;
            cur = target;
            if li.ltype == LTYPE_NONHEAD {
                dist = li.delta0;
                continue;
            }
            let m_la = target
                .checked_mul(self.cluster_size)
                .map(|v| v | li.clusterofs)
                .ok_or_else(|| self.bad("m_la overflow"))?;
            let llen = self.extent_len(target, m_la, i_size)?;
            return Ok(ZExtent {
                m_la,
                llen,
                headtype: li.ltype,
                head_lcn: target,
                pblk: li.pblk,
                hole: li.hole,
            });
        }
    }

    /// Extent length from the head at `head_lcn`: the distance to the next
    /// head lcluster, or to EOF when none follows (kernel
    /// `z_erofs_get_extent_decompressedlen`).
    fn extent_len(&self, head_lcn: u64, m_la: u64, i_size: u64) -> Result<u64, ErofsError> {
        for lcn in head_lcn + 1..self.totalidx {
            let li = self.load_lcluster(lcn)?;
            if li.ltype != LTYPE_NONHEAD {
                let end = lcn
                    .checked_mul(self.cluster_size)
                    .map(|v| v | li.clusterofs)
                    .ok_or_else(|| self.bad("extent end overflow"))?;
                return end
                    .checked_sub(m_la)
                    .ok_or_else(|| self.bad("negative extent length"));
            }
        }
        i_size
            .checked_sub(m_la)
            .ok_or_else(|| self.bad("negative extent length"))
    }
}

/// Decompresses a compressed inode (datalayout COMPRESSED_FULL 1 or
/// COMPRESSED_COMPACT 3, erofs_fs.h:106-108).
///
/// The mapping follows the kernel's `fs/erofs/zmap.c`: the 8-byte map
/// header at `ALIGN(inode end, 8)` (erofs_fs.h:360-384), lcluster indexes
/// at `Z_EROFS_MAP_HEADER_END` (compacted, erofs_fs.h:420) or
/// `Z_EROFS_FULL_INDEX_START` (full, erofs_fs.h:422), and per-extent
/// decode allocated incrementally: no allocation derives from the
/// declared size alone, the total is bounded by the image through the
/// decode cap below, and the decoded length must match the expected
/// extent length and the file size, or the read fails with
/// `DecompressFailed`.
fn decompress_file(
    image: &[u8],
    sb: &SuperblockInfo,
    meta: &InodeMeta,
) -> Result<Vec<u8>, ErofsError> {
    if meta.size == 0 {
        return Ok(Vec::new());
    }
    let block_size = 1u64 << sb.blkszbits;
    let inode_end = meta
        .iloc
        .checked_add(meta.isize)
        .and_then(|v| v.checked_add(meta.xattr_isize))
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("compressed inode {} end overflow", meta.i_ino),
        })?;
    let header_pos =
        inode_end
            .checked_add(7)
            .map(|v| v & !7)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("compressed inode {} map header overflow", meta.i_ino),
            })?;
    if header_pos
        .checked_add(8)
        .ok_or_else(|| ErofsError::InvalidStructure {
            detail: format!("compressed inode {} map header overflow", meta.i_ino),
        })?
        > image.len() as u64
    {
        return Err(ErofsError::Truncated {
            needed: header_pos + 8,
            have: image.len() as u64,
        });
    }
    let hdr = header_pos as usize;
    let h_advise = read_u16_le(image, hdr + 4).unwrap_or(0);
    let h_algorithmtype = image[hdr + 6];
    let h_clusterbits = image[hdr + 7];

    let layout_err = |feature: &'static str| ErofsError::UnsupportedCompressedLayout {
        feature,
        nid: Nid::new(meta.i_ino),
    };
    // Bit 7 of h_clusterbits means the whole file lives in the packed
    // inode (erofs_fs.h:359, kernel z_erofs_fill_inode).
    if h_clusterbits >> Z_FRAGMENT_INODE_BIT != 0 {
        return Err(layout_err("fragment-inode"));
    }
    let lclusterbits = u32::from(sb.blkszbits) + u32::from(h_clusterbits & 0x0F);
    if lclusterbits > 20 {
        return Err(ErofsError::InvalidStructure {
            detail: format!("implausible clusterbits {lclusterbits}"),
        });
    }
    let cluster_size = 1u64 << lclusterbits;
    if h_advise & Z_ADVISE_FRAGMENT_PCLUSTER != 0 {
        return Err(layout_err("fragment-pcluster"));
    }
    if h_advise & (Z_ADVISE_BIG_PCLUSTER_1 | Z_ADVISE_BIG_PCLUSTER_2) != 0 {
        return Err(layout_err("big-pcluster"));
    }
    if h_advise & Z_ADVISE_INTERLACED_PCLUSTER != 0 {
        return Err(layout_err("interlaced"));
    }
    if meta.layout == LAYOUT_COMPRESSED_FULL && h_advise & Z_ADVISE_EXTENTS != 0 {
        return Err(layout_err("extents"));
    }
    // Kernel z_erofs_fill_inode rejects unknown algorithm nibbles.
    let algos = [h_algorithmtype & 0x0F, h_algorithmtype >> 4];
    for &a in &algos {
        if a >= ALGO_MAX {
            return Err(ErofsError::UnsupportedCompression { algo: a });
        }
    }
    let ztailpacking = h_advise & Z_ADVISE_INLINE_PCLUSTER != 0;
    // h_idata_size (erofs_fs.h:367) overlaps h_fragmentoff.
    let idata_size = if ztailpacking {
        u64::from(read_u16_le(image, hdr + 2).unwrap_or(0))
    } else {
        0
    };
    let zero_padding =
        le32(image, SUPERBLOCK_OFFSET + 80).unwrap_or(0) & INCOMPAT_LZ4_0PADDING != 0;

    let totalidx = meta.size.div_ceil(cluster_size);
    let ebase = header_pos + 8; // Z_EROFS_MAP_HEADER_END
    let full_start = ebase + 8; // Z_EROFS_FULL_INDEX_START
    let compacted_4b_initial = ((32 - ebase % 32) / 4) & 7;
    let compacted_2b = if h_advise & Z_ADVISE_COMPACTED_2B != 0 && compacted_4b_initial < totalidx {
        (totalidx - compacted_4b_initial) / 16 * 16
    } else {
        0
    };
    let ctx = ZCtx {
        image,
        layout: meta.layout,
        nid: Nid::new(meta.i_ino),
        ebase,
        full_start,
        cluster_size,
        lclusterbits,
        totalidx,
        compacted_4b_initial,
        compacted_2b,
    };

    // Image-bounded decode cap: no allocation may derive from the
    // declared `meta.size` alone. Every lcluster the walk decodes needs
    // an index entry that lives in the image (8 bytes for
    // COMPRESSED_FULL, 2 for COMPACT), so the index area holds at most
    // (index area / entry size) entries, and this reader credits one
    // entry one block of decoded output. With the 4096-byte lclusters
    // that real images use that is exactly the format's maximum, while
    // a hostile table of 1 MiB hole lclusters cannot push the decoded
    // size past 512x (full) or 2048x (compact) the image. The kernel
    // demand-pages and needs no cap; this reader materializes whole
    // files eagerly, so the cap keeps the allocation proportional to
    // the image (docs/erofs.md). A declared size beyond the cap stops
    // the extent walk and the final size check reports
    // `DecompressFailed`.
    let entry_bytes: u64 = if meta.layout == LAYOUT_COMPRESSED_FULL {
        8
    } else {
        2
    };
    let index_area = (image.len() as u64).saturating_sub(ebase);
    let decode_cap = (index_area / entry_bytes).saturating_mul(block_size);

    // FINDTAIL: the head lcn of the extent holding the last byte, and the
    // inline payload position, which is the end of the index pack holding
    // the LAST lcn (kernel z_fragmentoff, captured before lookback).
    let (tail_head_lcn, tail_fragmentoff) = if ztailpacking {
        let m = ctx.map_extent(meta.size - 1, meta.size)?;
        let last = ctx.load_lcluster((meta.size - 1) >> lclusterbits)?;
        (m.head_lcn, last.nextpackoff)
    } else {
        (u64::MAX, 0)
    };

    let decompress_failed = || ErofsError::DecompressFailed {
        nid: Nid::new(meta.i_ino),
    };
    let mut out: Vec<u8> = Vec::new();
    let mut la: u64 = 0;
    // Each extent covers at least one lcluster, so the walk is bounded by
    // the lcluster count (and every index read is bounds-checked).
    let mut iters = totalidx.saturating_add(2);
    while la < meta.size {
        if iters == 0 {
            return Err(ErofsError::InvalidStructure {
                detail: format!(
                    "compressed inode {} extent walk did not converge",
                    meta.i_ino
                ),
            });
        }
        iters -= 1;
        let ext = ctx.map_extent(la, meta.size)?;
        if ext.m_la != out.len() as u64 || ext.llen == 0 {
            return Err(ErofsError::InvalidStructure {
                detail: format!("compressed inode {} extent gap at {}", meta.i_ino, ext.m_la),
            });
        }
        let expected = ext.llen.min(meta.size - ext.m_la);
        // Z_EROFS_PCLUSTER_MAX_DSIZE (erofs_fs.h:300) bounds a decoded
        // pcluster; a larger extent is corrupt.
        if expected > Z_PCLUSTER_MAX_DSIZE {
            return Err(ErofsError::InvalidStructure {
                detail: format!(
                    "compressed inode {} extent length {expected} exceeds the maximum decoded pcluster size",
                    meta.i_ino
                ),
            });
        }
        if decode_cap.saturating_sub(out.len() as u64) < expected {
            // The image's index area cannot describe this much output;
            // stop the walk and let the final size check report the
            // shortfall as `DecompressFailed`.
            break;
        }

        if ztailpacking && ext.head_lcn == tail_head_lcn {
            // Inline tail pcluster (ztailpacking): exact payload after
            // the index area.
            let fragmentoff = tail_fragmentoff;
            if fragmentoff % block_size + idata_size > block_size {
                return Err(ErofsError::InvalidStructure {
                    detail: format!(
                        "compressed inode {} inline payload crosses a block boundary",
                        meta.i_ino
                    ),
                });
            }
            // A payload cut short by the image maps to DecompressFailed,
            // pinned by the task-7 plan wording; do not "fix" it to
            // Truncated.
            let payload_end = fragmentoff.saturating_add(idata_size);
            if payload_end > image.len() as u64 || fragmentoff > image.len() as u64 {
                return Err(decompress_failed());
            }
            let payload = &image[fragmentoff as usize..payload_end as usize];
            if ext.headtype == LTYPE_PLAIN {
                // Uncompressed inline tail: mkfs patches the EOF lcluster
                // to PLAIN when it stores the tail raw; the kernel copies
                // it verbatim (z_erofs_transform_plain).
                if expected > idata_size {
                    return Err(decompress_failed());
                }
                out.extend_from_slice(&payload[..expected as usize]);
            } else {
                let algo = algos[usize::from(ext.headtype == LTYPE_HEAD2)];
                let decoded =
                    decode_stream(algo, payload, expected as usize, Padding::None, meta.i_ino)?;
                if decoded.len() as u64 != expected {
                    return Err(decompress_failed());
                }
                out.extend_from_slice(&decoded);
            }
        } else if ext.hole {
            // Z_EROFS_LI_HOLE: a zero extent.
            out.resize(out.len() + expected as usize, 0);
        } else if ext.headtype == LTYPE_PLAIN {
            // SHIFTED raw data at pblk (kernel z_erofs_transform_plain).
            if expected > block_size {
                return Err(layout_err("shifted-oversize"));
            }
            let pa =
                ext.pblk
                    .checked_mul(block_size)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("compressed inode {} raw extent pblk overflow", meta.i_ino),
                    })?;
            // Payload truncation maps to DecompressFailed (task-7 pin).
            let end_off = pa.saturating_add(expected);
            if end_off > image.len() as u64 || pa > image.len() as u64 {
                return Err(decompress_failed());
            }
            out.extend_from_slice(&image[pa as usize..end_off as usize]);
        } else {
            // Compressed pcluster at pblk; one block per pcluster (big
            // pclusters are rejected above).
            let pa =
                ext.pblk
                    .checked_mul(block_size)
                    .ok_or_else(|| ErofsError::InvalidStructure {
                        detail: format!("compressed inode {} pblk overflow", meta.i_ino),
                    })?;
            // Payload truncation maps to DecompressFailed (task-7 pin).
            let start_off = pa.min(image.len() as u64);
            let end_off = pa.saturating_add(block_size).min(image.len() as u64);
            let payload = &image[start_off as usize..end_off as usize];
            let algo = algos[usize::from(ext.headtype == LTYPE_HEAD2)];
            let padding = if algo == ALGO_LZ4 {
                if zero_padding {
                    Padding::LeadingZeros
                } else {
                    Padding::TrailingZeros
                }
            } else {
                Padding::None
            };
            let decoded = decode_stream(algo, payload, expected as usize, padding, meta.i_ino)?;
            if decoded.len() as u64 != expected {
                return Err(decompress_failed());
            }
            out.extend_from_slice(&decoded);
        }

        la = ext
            .m_la
            .checked_add(ext.llen)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: format!("compressed inode {} extent end overflow", meta.i_ino),
            })?;
    }
    // The decoded length must match the declared size exactly.
    if out.len() as u64 != meta.size {
        return Err(decompress_failed());
    }
    Ok(out)
}

/// Reads file content for a regular file, handling redirect, compressed and
/// plain cases.
///
/// Composefs regular files carry no data; their content comes from the
/// backing store via the redirect xattr (composefs.go:277-282). This
/// reader additionally decodes flat and compressed content for foreign
/// artifacts, but keeps the Go error for chunk-based files without a
/// redirect (naedoko's own chunk-based output always carries one).
fn read_file_content(
    image: &[u8],
    sb: &SuperblockInfo,
    nid: u64,
    xattrs: &BTreeMap<String, Vec<u8>>,
    meta: &InodeMeta,
    resolve: ResolveObject<'_>,
) -> Result<(Vec<u8>, Option<String>), ErofsError> {
    // Check for redirect first (composefs file backing)
    if let Some(redir) = xattrs.get("trusted.overlay.redirect") {
        // Value is raw path bytes without NUL? Trim possible NUL
        let redir_str = {
            let mut s = redir.clone();
            while s.last() == Some(&0) {
                s.pop();
            }
            String::from_utf8_lossy(&s).to_string()
        };
        let hash = object_hash_from_redirect(&redir_str);
        // The redirect must yield a 64-hex (ostree, ".file") or 128-hex
        // (native, bare) object name before the host resolver runs:
        // a malformed redirect fails with BadName here instead of
        // invoking resolve with attacker-controlled bytes. The Go anchor
        // resolves first, so this is a recorded hardening divergence
        // (docs/erofs.md).
        if !is_hex_n(&hash, 64) && !is_hex_n(&hash, 128) {
            return Err(ErofsError::BadName {
                name: format!(
                    "malformed redirect {redir_str:?}: want /<shard>/<hash>.file \
                     with a 64-hex-char object name, or /<shard>/<hash> with 128-hex"
                ),
            });
        }
        // Resolve via callback
        let content = match resolve(redir_str.as_str()) {
            Ok(v) => v,
            Err(_e) => {
                // Map to MissingBacking per spec
                return Err(ErofsError::MissingBacking {
                    path: redir_str.clone(),
                });
            }
        };
        // Verify size maybe? Not needed
        return Ok((content, Some(hash)));
    }

    // No redirect: handle based on layout
    match meta.layout {
        LAYOUT_COMPRESSED_FULL | LAYOUT_COMPRESSED_COMPACT => {
            let data = decompress_file(image, sb, meta)?;
            Ok((data, None))
        }
        LAYOUT_FLAT_PLAIN | LAYOUT_FLAT_INLINE => {
            // Flat data is image-bounded and covers exactly `meta.size`
            // bytes (read_flat_data), so no padding from the declared size.
            Ok((read_flat_data(image, sb, meta)?, None))
        }
        LAYOUT_CHUNK_BASED => Err(ErofsError::BadName {
            name: format!(
                "regular file nid {nid} has no trusted.overlay.redirect xattr \
                 (chunk-based layout carries no inline data)"
            ),
        }),
        _ => Err(ErofsError::InvalidStructure {
            detail: format!("file nid {nid} unexpected layout {}", meta.layout),
        }),
    }
}

fn check_whiteout_for_read(
    path: &str,
    prefix: &str,
    mode: u16,
    xattrs: &BTreeMap<String, Vec<u8>>,
    _nid: u64,
) -> Result<bool, ErofsError> {
    if mode & 0xf000 != 0x2000 {
        return Ok(false);
    }
    // Whiteout validation similar to verify's check_whiteout_node
    // Path must be root-level 00..ff. For a prefixed walk (composefs
    // deployment at `prefix`), the image root maps to `prefix`, so
    // whiteouts appear at `prefix/00`, not at `/00`.
    let (dir, base) = match split_last(path) {
        Some(v) => v,
        None => {
            return Err(ErofsError::InvalidStructure {
                detail: format!(
                    "whiteout at unexpected path {path:?} (only root-level 00..ff are allowed)"
                ),
            });
        }
    };
    let allowed_dir = dir == "/" || dir == prefix;
    if !allowed_dir || !is_hex_n(&base, 2) {
        return Err(ErofsError::InvalidStructure {
            detail: format!(
                "whiteout at unexpected path {path:?} (only root-level 00..ff are allowed)"
            ),
        });
    }
    if mode != 0o20644 {
        return Err(ErofsError::InvalidStructure {
            detail: format!("whiteout {path}: mode {mode:#06o}, want 020644"),
        });
    }
    let selinux = xattrs.get("security.selinux").map(|v| v.as_slice());
    if selinux != Some(b"system_u:object_r:root_t:s0\x00".as_slice()) {
        return Err(ErofsError::InvalidStructure {
            detail: format!("whiteout {path}: selinux {selinux:?}, want root_t"),
        });
    }
    if xattrs.contains_key("trusted.overlay.redirect") {
        return Err(ErofsError::InvalidStructure {
            detail: format!("whiteout {path} must not carry a redirect"),
        });
    }
    // Valid whiteout -> should be skipped (not added to tree)
    Ok(true)
}

/// Reads dirent blocks for a directory inode.
fn read_dirents(
    image: &[u8],
    sb: &SuperblockInfo,
    meta: &InodeMeta,
) -> Result<Vec<(u64, u8, String)>, ErofsError> {
    let block_size = 1u64 << sb.blkszbits;
    if meta.layout == LAYOUT_FLAT_INLINE {
        // V1 FlatInline directories carry their full blocks at `i_u` and
        // only the tail inline (composefs reader.rs raw_blocks 280-298
        // plus inline 824-855).
        let data_off = meta
            .iloc
            .checked_add(meta.isize)
            .and_then(|v| v.checked_add(meta.xattr_isize))
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "flat inline data_off overflow".to_string(),
            })?;
        let nblocks = meta.size / block_size;
        let tail_len = meta.size % block_size;
        let mut collected = Vec::new();
        let base = meta.i_u as u64;
        // Even an empty tail must not point past the image.
        if data_off > image.len() as u64 {
            return Err(ErofsError::Truncated {
                needed: data_off,
                have: image.len() as u64,
            });
        }
        for b in 0..nblocks {
            let off = base
                .checked_add(b)
                .and_then(|v| v.checked_mul(block_size))
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "flat inline dir block overflow".to_string(),
                })?;
            let end = off
                .checked_add(block_size)
                .ok_or_else(|| ErofsError::InvalidStructure {
                    detail: "flat inline dir block end overflow".to_string(),
                })?;
            if end > image.len() as u64 {
                return Err(ErofsError::Truncated {
                    needed: end,
                    have: image.len() as u64,
                });
            }
            let block = &image[off as usize..end as usize];
            let where_ = format!("dir nid {} block {}", meta.i_ino, b);
            collected.extend(parse_dirent_block(block, &where_)?);
        }
        if tail_len > 0 {
            let end = data_off.saturating_add(tail_len);
            if end > image.len() as u64 {
                return Err(ErofsError::Truncated {
                    needed: end,
                    have: image.len() as u64,
                });
            }
            let block = &image[data_off as usize..end as usize];
            collected.extend(parse_dirent_block(
                block,
                &format!("dir nid {} inline tail", meta.i_ino),
            )?);
        }
        return Ok(collected);
    }
    let base = meta.i_u as u64;
    let start = base.saturating_mul(block_size);
    let needed = start.saturating_add(meta.size);
    if meta.size != 0 && needed > image.len() as u64 {
        return Err(ErofsError::Truncated {
            needed,
            have: image.len() as u64,
        });
    }
    let nblocks = if meta.size == 0 {
        0
    } else {
        meta.size
            .checked_add(block_size - 1)
            .map(|v| v / block_size)
            .unwrap_or(0)
    };
    let mut collected = Vec::new();
    for b in 0..nblocks {
        let blk = base
            .checked_add(b)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "flat plain blk overflow".to_string(),
            })?;
        let off = blk
            .checked_mul(block_size)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "flat plain off overflow".to_string(),
            })?;
        let mut end = off
            .checked_add(block_size)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "flat plain end overflow".to_string(),
            })?;
        if b + 1 == nblocks {
            let rem = meta.size - b * block_size;
            if rem < block_size {
                end = off + rem;
            }
        }
        if end > image.len() as u64 {
            return Err(ErofsError::Truncated {
                needed: end,
                have: image.len() as u64,
            });
        }
        let block = &image[off as usize..end as usize];
        let where_ = format!("dir nid {} block {}", meta.i_ino, b);
        let entries = parse_dirent_block(block, &where_)?;
        collected.extend(entries);
    }
    Ok(collected)
}

/// The walked artifact, ordered by path; phase 5 assembles the stage tree.
pub fn walk(
    image: &[u8],
    prefix: &str,
    resolve: ResolveObject<'_>,
) -> Result<ReadTree, ErofsError> {
    let sb = walk_header(image)?;
    walk_body(
        image,
        &sb,
        prefix,
        resolve,
        crate::verify::walk_budget_for(sb.inos, image.len()),
    )
}

/// Walks with an explicit budget floor: test-local helper for the
/// hostile-walk tests, mirroring `verify::parse_with_floor`.
#[cfg(test)]
pub(crate) fn walk_with_floor(
    image: &[u8],
    prefix: &str,
    resolve: ResolveObject<'_>,
    floor: i64,
) -> Result<ReadTree, ErofsError> {
    let sb = walk_header(image)?;
    walk_body(
        image,
        &sb,
        prefix,
        resolve,
        crate::verify::walk_budget_for_with_floor(sb.inos, image.len(), floor),
    )
}

/// Runs the composefs header and superblock checks shared by `walk` and
/// `walk_with_floor`.
fn walk_header(image: &[u8]) -> Result<SuperblockInfo, ErofsError> {
    if image.is_empty() {
        return Err(ErofsError::InvalidStructure {
            detail: "empty erofs image".to_string(),
        });
    }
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
    let expected =
        blocks_lo
            .checked_mul(BLOCK_SIZE)
            .ok_or_else(|| ErofsError::InvalidStructure {
                detail: "blocks_lo overflow".to_string(),
            })?;
    if expected != image.len() as u64 {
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

/// The walk body over a validated header and a budget limit
/// (`BuildTree` composefs.go:63-118 plus `walkDir`).
/// One link of the shared ancestor chain: the parent directory's nid plus
/// the rest of the chain. Immutable and reference-counted, so every pending
/// walk task shares the prefix it was reached through.
struct AncestorLink {
    nid: u64,
    parent: Option<Rc<AncestorLink>>,
}

/// Reports whether `nid` occurs in the ancestor chain. The chain is at most
/// `MAX_WALK_DEPTH` links, so this stays bounded on hostile images.
fn chain_contains(ancestors: &Option<Rc<AncestorLink>>, nid: u64) -> bool {
    let mut cur = ancestors;
    while let Some(link) = cur {
        if link.nid == nid {
            return true;
        }
        cur = &link.parent;
    }
    false
}

fn walk_body(
    image: &[u8],
    sb: &SuperblockInfo,
    prefix: &str,
    resolve: ResolveObject<'_>,
    budget_limit: i64,
) -> Result<ReadTree, ErofsError> {
    validate_prefix(prefix)?;
    let mut tree = ReadTree {
        entries: BTreeMap::new(),
    };
    if prefix != "/" {
        let mut cur = String::new();
        for seg in prefix.trim_start_matches('/').split('/') {
            cur.push('/');
            cur.push_str(seg);
            tree.entries.insert(
                cur.clone(),
                ReadEntry {
                    kind: EntryKind::Directory,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    xattrs: BTreeMap::new(),
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    content: Arc::from(Vec::<u8>::new()),
                    target: None,
                    object_hash: None,
                },
            );
        }
    }
    let root_nid = sb.root_nid as u64;
    let mut budget = WalkBudget {
        limit: budget_limit,
        used: 0,
    };
    struct Task {
        rel_path: String,
        abs_path: String,
        nid: u64,
        parent_nid: u64,
        depth: u32,
        ancestors: Option<Rc<AncestorLink>>,
    }
    let root_abs = if prefix == "/" {
        "/".to_string()
    } else {
        prefix.to_string()
    };
    let mut stack = vec![Task {
        rel_path: ".".to_string(),
        abs_path: root_abs.clone(),
        nid: root_nid,
        parent_nid: root_nid,
        depth: 0,
        ancestors: None,
    }];
    // Per-nid memo for decoded file content: M dirents aliasing one
    // compressed nid would otherwise retain M decoded copies, so
    // retained memory approaches ~40x image². The memo bounds it to one
    // decode per unique nid (each decode is S1-capped and dirent count
    // is budget-charged).
    let mut content_memo: BTreeMap<u64, (Arc<[u8]>, Option<String>)> = BTreeMap::new();

    while let Some(task) = stack.pop() {
        let Task {
            rel_path,
            abs_path,
            nid,
            parent_nid,
            depth,
            ancestors,
        } = task;

        if depth > MAX_WALK_DEPTH {
            return Err(ErofsError::DepthCapExceeded {
                depth: MAX_WALK_DEPTH,
            });
        }
        if chain_contains(&ancestors, nid) {
            return Err(ErofsError::DirentCycle {
                path: abs_path.clone(),
            });
        }

        // Parse inode meta for this directory
        let meta = read_inode_meta(image, sb, nid)?;
        // Validate mode is directory (except root may be directory)
        // For root task, mode should be dir
        // For others, we already validated via parent's dirent?
        // Check depth etc.

        // Budget charge for this directory (1)
        budget.charge(1, &abs_path)?;

        // Read xattrs for directory (to later create entry)
        let dir_xattrs = read_inode_xattrs(image, sb, nid).map_err(|e| match e {
            ErofsError::InvalidStructure { detail } => ErofsError::InvalidStructure {
                detail: format!("xattrs of {abs_path} (nid {nid}): {detail}"),
            },
            other => other,
        })?;

        // Whiteout check for directory? Directories can't be whiteout
        // But we do check if this directory itself is whiteout (shouldn't happen for root)
        // For directories, whiteout check would fail because whiteout mode is char device.

        // Ensure ReadEntry for this directory exists (for root, update; for others, already inserted when encountered as child)
        if !tree.entries.contains_key(&abs_path) {
            // For root, we will insert with its attrs after loop? Insert now with dir attrs
            let filtered = without_composefs_xattrs(&dir_xattrs);
            // Validate whiteout not on directory
            // For directories, overlay.opaque only allowed on root
            if filtered.contains_key("trusted.overlay.opaque")
                && abs_path != "/"
                && abs_path != prefix
            {
                // Allow only on "/" (or prefix root). Emitted images have opaque on "/" only.
                // If prefix is not "/", the walked root corresponds to prefix, which is considered root for opaque check?
                // For simplicity, allow opaque on root_abs only.
                if abs_path != root_abs {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!("overlay.opaque on non-root node {:?}", abs_path),
                    });
                }
            }
            tree.entries.insert(
                abs_path.clone(),
                ReadEntry {
                    kind: EntryKind::Directory,
                    mode: mode_from_raw(meta.mode),
                    uid: meta.uid,
                    gid: meta.gid,
                    xattrs: filtered,
                    mtime_sec: meta.mtime_sec,
                    mtime_nsec: meta.mtime_nsec,
                    content: Arc::from(Vec::<u8>::new()),
                    target: None,
                    object_hash: None,
                },
            );
        } else if abs_path == root_abs {
            // Update root attrs from inode (mode, xattrs)
            // This handles case where prefix directories pre-created with default mode 0755
            // Need to overwrite with actual root inode's mode/xattrs (filtered)
            let filtered = without_composefs_xattrs(&dir_xattrs);
            if let Some(entry) = tree.entries.get_mut(&abs_path) {
                entry.mode = mode_from_raw(meta.mode);
                entry.uid = meta.uid;
                entry.gid = meta.gid;
                entry.xattrs = filtered;
                entry.mtime_sec = meta.mtime_sec;
                entry.mtime_nsec = meta.mtime_nsec;
            }
        }

        // Read dirents for this directory
        let entries = read_dirents(image, sb, &meta)?;
        // Budget for entries
        budget.charge(entries.len() as i64, &abs_path)?;

        // Validate "." and ".."
        let mut dot_seen = false;
        let mut dotdot_seen = false;
        for (e_nid, _ftype, e_name) in &entries {
            match e_name.as_str() {
                "." => {
                    dot_seen = true;
                    if *e_nid != nid {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!(
                                "dir {abs_path}: '.' points at nid {e_nid}, want the directory's own nid {nid}"
                            ),
                        });
                    }
                }
                ".." => {
                    dotdot_seen = true;
                    if *e_nid != parent_nid {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!(
                                "dir {abs_path}: '..' points at nid {e_nid}, want the parent nid {parent_nid}"
                            ),
                        });
                    }
                }
                _ => {}
            }
        }
        if !dot_seen || !dotdot_seen {
            return Err(ErofsError::InvalidStructure {
                detail: format!("dir {abs_path}: missing '.' or '..' dirent"),
            });
        }

        // Children descend through this directory, so their ancestor chain
        // gains one shared link allocated here, then cloned by reference per
        // edge.
        let child_link = Rc::new(AncestorLink {
            nid,
            parent: ancestors,
        });
        // Process children (excluding . and ..)
        for (e_nid, e_ftype, e_name) in entries {
            if e_name == "." || e_name == ".." {
                continue;
            }
            let child_rel = if rel_path == "." {
                e_name.clone()
            } else {
                format!("{rel_path}/{e_name}")
            };
            let child_abs = join_abs_path(&abs_path, &e_name);

            // Read child inode meta to determine kind
            let child_meta = read_inode_meta(image, sb, e_nid)?;
            let child_xattrs = read_inode_xattrs(image, sb, e_nid).map_err(|e| match e {
                ErofsError::InvalidStructure { detail } => ErofsError::InvalidStructure {
                    detail: format!("xattrs of {child_abs} (nid {e_nid}): {detail}"),
                },
                other => other,
            })?;

            // The dirent's file_type must agree with the child inode's
            // mode, exactly as the verifier enforces for every child
            // including whiteouts. Dispatching on the mode bits alone
            // would let a dirent that claims a directory read a regular
            // file's flat data as dirent blocks, a silent mis-decode; a
            // mismatch fails with InvalidStructure.
            let got_ft = mode_to_ft(child_meta.mode);
            if got_ft != e_ftype {
                return Err(ErofsError::InvalidStructure {
                    detail: format!(
                        "dir {abs_path}: dirent {e_name:?} file_type {e_ftype}, but child inode has file type {got_ft}"
                    ),
                });
            }

            // Whiteout handling: if child is whiteout, validate and skip
            if child_meta.mode & 0xf000 == 0x2000 {
                let is_whiteout = check_whiteout_for_read(
                    &child_abs,
                    prefix,
                    child_meta.mode,
                    &child_xattrs,
                    e_nid,
                )?;
                if is_whiteout {
                    // Skip adding to tree, do not recurse
                    continue;
                }
            }
            match child_meta.mode & 0xf000 {
                0x4000 => {
                    // Directory
                    let filtered = without_composefs_xattrs(&child_xattrs);
                    // Check opaque
                    if filtered.contains_key("trusted.overlay.opaque") {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!("overlay.opaque on non-root node {:?}", child_abs),
                        });
                    }
                    // Insert directory entry (if not already)
                    // For DAG, same nid may appear under multiple parents with different abs_path;
                    // we need to insert each abs_path separately, even if nid same.
                    // So we should not deduplicate by nid, but by abs_path.
                    // For whiteout DAG? diamond chain shares nid but different paths.
                    if tree.entries.contains_key(&child_abs) {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!("duplicate node for path {:?}", child_abs),
                        });
                    }
                    tree.entries.insert(
                        child_abs.clone(),
                        ReadEntry {
                            kind: EntryKind::Directory,
                            mode: mode_from_raw(child_meta.mode),
                            uid: child_meta.uid,
                            gid: child_meta.gid,
                            xattrs: filtered,
                            mtime_sec: child_meta.mtime_sec,
                            mtime_nsec: child_meta.mtime_nsec,
                            content: Arc::from(Vec::<u8>::new()),
                            target: None,
                            object_hash: None,
                        },
                    );
                    // Push task for child dir; the ancestor chain is shared,
                    // so each edge costs one reference count.
                    stack.push(Task {
                        rel_path: child_rel,
                        abs_path: child_abs,
                        nid: e_nid,
                        parent_nid: nid,
                        depth: depth + 1,
                        ancestors: Some(Rc::clone(&child_link)),
                    });
                }
                0xa000 => {
                    // Symlink
                    let target = read_symlink_target(image, sb, &child_meta)?;
                    let filtered = without_composefs_xattrs(&child_xattrs);
                    if tree.entries.contains_key(&child_abs) {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!("duplicate node for path {:?}", child_abs),
                        });
                    }
                    tree.entries.insert(
                        child_abs,
                        ReadEntry {
                            kind: EntryKind::Symlink,
                            mode: mode_from_raw(child_meta.mode),
                            uid: child_meta.uid,
                            gid: child_meta.gid,
                            xattrs: filtered,
                            mtime_sec: child_meta.mtime_sec,
                            mtime_nsec: child_meta.mtime_nsec,
                            content: Arc::from(Vec::<u8>::new()),
                            target: Some(target),
                            object_hash: None,
                        },
                    );
                }
                0x8000 => {
                    // Regular file: memoize decoded content per nid so
                    // aliased dirents share one buffer via Arc.
                    let (content, obj_hash) =
                        if let Some((cached, cached_hash)) = content_memo.get(&e_nid) {
                            (Arc::clone(cached), cached_hash.clone())
                        } else {
                            let (content, obj_hash) = read_file_content(
                                image,
                                sb,
                                e_nid,
                                &child_xattrs,
                                &child_meta,
                                resolve,
                            )?;
                            let arc = Arc::from(content);
                            content_memo.insert(e_nid, (Arc::clone(&arc), obj_hash.clone()));
                            (arc, obj_hash)
                        };
                    let filtered = without_composefs_xattrs(&child_xattrs);
                    if tree.entries.contains_key(&child_abs) {
                        return Err(ErofsError::InvalidStructure {
                            detail: format!("duplicate node for path {:?}", child_abs),
                        });
                    }
                    tree.entries.insert(
                        child_abs,
                        ReadEntry {
                            kind: EntryKind::RegularFile,
                            mode: mode_from_raw(child_meta.mode),
                            uid: child_meta.uid,
                            gid: child_meta.gid,
                            xattrs: filtered,
                            mtime_sec: child_meta.mtime_sec,
                            mtime_nsec: child_meta.mtime_nsec,
                            content,
                            target: None,
                            object_hash: obj_hash,
                        },
                    );
                }
                0x2000 => {
                    // Whiteout already handled, but fallback
                    continue;
                }
                other => {
                    return Err(ErofsError::InvalidStructure {
                        detail: format!(
                            "path {child_abs} (nid {e_nid}): unexpected file type {other:#o}"
                        ),
                    });
                }
            }
        }
    }

    Ok(tree)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    // Helpers to craft EROFS images similar to Go fixture_test.go and walk_budget_test.go

    const BLOCK_SIZE: u64 = 4096;
    const COMPOSEFS_MAGIC: u32 = 0xD078629A;
    const EROFS_MAGIC: u32 = 0xE0F5E1E2;
    const SUPER_OFFSET: usize = 1024;
    const FIRST_NID: u64 = 36;

    fn u16le(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn u32le(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn u64le(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn build_test_composefs(nodes: Vec<TestNode>) -> Vec<u8> {
        // Port of fixture_test.go buildTestComposefs
        use std::collections::BTreeMap as Map;
        #[derive(Clone)]
        struct Node {
            path: String,
            mode: u16,
            uid: u32,
            gid: u32,
            kind: u8, //0 dir,1 file,2 symlink
            link_target: String,
            file_size: u32,
            xattrs: Vec<(String, u8, Vec<u8>)>, // name, index, value
            nid: u64,
            blocks: u64,
        }
        let mut internal: Vec<Node> = nodes
            .into_iter()
            .map(|n| Node {
                path: n.path,
                mode: n.mode,
                uid: n.uid,
                gid: n.gid,
                kind: n.kind,
                link_target: n.link_target,
                file_size: n.file_size,
                xattrs: n.xattrs,
                nid: 0,
                blocks: 0,
            })
            .collect();

        let mut children: Map<String, Vec<usize>> = Map::new();
        for (i, node) in internal.iter().enumerate() {
            let p = node.path.clone();
            if p == "/" {
                continue;
            }
            let parent = if let Some(idx) = p.rfind('/') {
                if idx == 0 {
                    "/".to_string()
                } else {
                    p[..idx].to_string()
                }
            } else {
                "/".to_string()
            };
            children.entry(parent).or_default().push(i);
        }
        let mut pos: i64 = 36 * 32;
        let mut nid = 36u64;
        for node in &mut internal {
            node.nid = nid;
            let ib = xattrs_inline(&node.xattrs);
            let inline_sz = if node.kind == 2 {
                node.link_target.len()
            } else {
                0
            };
            let slot = 32 + ib.len() + inline_sz;
            let slots = slot.div_ceil(32);
            pos += (slots * 32) as i64;
            nid += slots as u64;
        }
        let meta_blocks = (pos + BLOCK_SIZE as i64 - 1) / BLOCK_SIZE as i64;
        let mut block_addr = meta_blocks as u64;
        for node in &mut internal {
            if node.kind == 0 {
                node.blocks = block_addr;
                block_addr += 1;
            }
        }
        let total_blocks = block_addr;
        let mut buf = vec![0u8; total_blocks as usize * BLOCK_SIZE as usize];
        // superblock
        {
            let sb = &mut buf[SUPER_OFFSET..];
            u32le(sb, 0, EROFS_MAGIC);
            sb[0x0c] = 12;
            u16le(sb, 0x0e, 36);
            sb[0x10..0x18].copy_from_slice(&(internal.len() as u64).to_le_bytes());
            u32le(sb, 0x24, total_blocks as u32);
            u32le(sb, 0x28, 0);
            u32le(sb, 0x2c, 0);
        }
        // composefs header
        u32le(&mut buf, 0, COMPOSEFS_MAGIC);
        u32le(&mut buf, 4, 1);
        u32le(&mut buf, 0x0c, 1);
        // inodes
        let mut pos2: i64 = 36 * 32;
        for i in 0..internal.len() {
            let n = &internal[i];
            let off = pos2;
            let ib = xattrs_inline(&n.xattrs);
            let iformat: u16 = if n.kind != 0 { 0x4 } else { 0x0 };
            u16le(&mut buf, off as usize, iformat);
            let icount = if ib.is_empty() {
                0
            } else {
                1 + (ib.len() - 12) / 4
            };
            u16le(&mut buf, off as usize + 2, icount as u16);
            let mode = match n.kind {
                0 => 0x4000 | n.mode,
                1 => 0x8000 | n.mode,
                2 => 0xa000 | n.mode,
                _ => 0,
            };
            u16le(&mut buf, off as usize + 4, mode);
            // nlink
            let mut subdirs = 0u16;
            if n.kind == 0
                && let Some(kids) = children.get(&n.path)
            {
                for &k in kids {
                    if internal[k].kind == 0 {
                        subdirs += 1;
                    }
                }
            }
            let nlink = if n.kind == 0 { 2 + subdirs } else { 1 };
            u16le(&mut buf, off as usize + 6, nlink);
            let sz = match n.kind {
                2 => n.link_target.len() as u32,
                0 => BLOCK_SIZE as u32,
                _ => n.file_size,
            };
            u32le(&mut buf, off as usize + 8, sz);
            u32le(&mut buf, off as usize + 12, 0);
            let start = if n.kind == 0 { n.blocks as u32 } else { 0 };
            u32le(&mut buf, off as usize + 16, start);
            u32le(&mut buf, off as usize + 20, n.nid as u32);
            u16le(&mut buf, off as usize + 24, n.uid as u16);
            u16le(&mut buf, off as usize + 26, n.gid as u16);
            if !ib.is_empty() {
                buf[off as usize + 32..off as usize + 32 + ib.len()].copy_from_slice(&ib);
            }
            if n.kind == 2 {
                let at = off as usize + 32 + ib.len();
                buf[at..at + n.link_target.len()].copy_from_slice(n.link_target.as_bytes());
            }
            let slot = 32 + ib.len() + if n.kind == 2 { n.link_target.len() } else { 0 };
            pos2 += (slot.div_ceil(32) * 32) as i64;
        }
        // dir blocks
        for i in 0..internal.len() {
            let n = &internal[i];
            if n.kind != 0 {
                continue;
            }
            let kids_idx = children.get(&n.path).cloned().unwrap_or_default();
            let mut kids: Vec<&Node> = kids_idx.iter().map(|&idx| &internal[idx]).collect();
            kids.sort_by(|a, b| {
                let an = a
                    .path
                    .rfind('/')
                    .map(|p| &a.path[p + 1..])
                    .unwrap_or(&a.path);
                let bn = b
                    .path
                    .rfind('/')
                    .map(|p| &b.path[p + 1..])
                    .unwrap_or(&b.path);
                an.as_bytes().cmp(bn.as_bytes())
            });
            let mut names: Vec<String> = vec![".".to_string(), "..".to_string()];
            for k in &kids {
                names.push(
                    k.path
                        .rfind('/')
                        .map(|p| k.path[p + 1..].to_string())
                        .unwrap_or(k.path.clone()),
                );
            }
            let off = n.blocks as i64 * BLOCK_SIZE as i64;
            let mut nameoff = names.len() * 12;
            for (j, name) in names.iter().enumerate() {
                let target: u64;
                let ftype: u8;
                if name == "." {
                    target = n.nid;
                    ftype = 2;
                } else if name == ".." {
                    // parent nid: for root it's 36, else find parent's nid
                    let parent_path = if n.path == "/" {
                        "/".to_string()
                    } else {
                        let idx = n.path.rfind('/').unwrap();
                        if idx == 0 {
                            "/".to_string()
                        } else {
                            n.path[..idx].to_string()
                        }
                    };
                    let parent_nid = if parent_path == "/" {
                        36
                    } else {
                        internal
                            .iter()
                            .find(|x| x.path == parent_path)
                            .map(|x| x.nid)
                            .unwrap_or(36)
                    };
                    target = parent_nid;
                    ftype = 2;
                } else {
                    let k = kids
                        .iter()
                        .find(|x| {
                            let bn = x
                                .path
                                .rfind('/')
                                .map(|p| &x.path[p + 1..])
                                .unwrap_or(&x.path);
                            bn == name
                        })
                        .unwrap();
                    target = k.nid;
                    ftype = match k.kind {
                        0 => 2,
                        2 => 7,
                        _ => 1,
                    };
                }
                u64le(&mut buf, (off + j as i64 * 12) as usize, target);
                u16le(&mut buf, (off + j as i64 * 12 + 8) as usize, nameoff as u16);
                buf[(off + j as i64 * 12 + 10) as usize] = ftype;
                nameoff += name.len();
            }
            let mut cur = names.len() * 12;
            for name in names {
                let at = off as usize + cur;
                buf[at..at + name.len()].copy_from_slice(name.as_bytes());
                cur += name.len();
            }
        }
        buf
    }

    fn xattrs_inline(entries: &[(String, u8, Vec<u8>)]) -> Vec<u8> {
        if entries.is_empty() {
            return Vec::new();
        }
        let mut out = vec![0u8; 12];
        for (name, idx, val) in entries {
            let mut rec = Vec::new();
            rec.push(name.len() as u8);
            rec.push(*idx);
            rec.extend_from_slice(&(val.len() as u16).to_le_bytes());
            rec.extend_from_slice(name.as_bytes());
            rec.extend_from_slice(val);
            while rec.len() % 4 != 0 {
                rec.push(0);
            }
            out.extend(rec);
        }
        out
    }

    struct TestNode {
        path: String,
        mode: u16,
        uid: u32,
        gid: u32,
        kind: u8,
        link_target: String,
        file_size: u32,
        xattrs: Vec<(String, u8, Vec<u8>)>,
    }

    // Ported tests

    #[test]
    fn build_tree_composefs() {
        let _selinux = |t: &str| vec![(t.to_string(), 6, format!("{t}\x00").into_bytes())];
        let nodes = vec![
            TestNode {
                path: "/".to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                kind: 0,
                link_target: String::new(),
                file_size: 0,
                xattrs: vec![(
                    "selinux".to_string(),
                    6,
                    b"system_u:object_r:root_t:s0\x00".to_vec(),
                )],
            },
            TestNode {
                path: "/usr".to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                kind: 0,
                link_target: String::new(),
                file_size: 0,
                xattrs: vec![(
                    "selinux".to_string(),
                    6,
                    b"system_u:object_r:lib_t:s0\x00".to_vec(),
                )],
            },
            TestNode {
                path: "/usr/bin".to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                kind: 0,
                link_target: String::new(),
                file_size: 0,
                xattrs: vec![(
                    "selinux".to_string(),
                    6,
                    b"system_u:object_r:bin_t:s0\x00".to_vec(),
                )],
            },
            TestNode {
                path: "/usr/bin/bash".to_string(),
                mode: 0o4755,
                uid: 0,
                gid: 0,
                kind: 1,
                link_target: String::new(),
                file_size: 1500440,
                xattrs: vec![
                    (
                        "selinux".to_string(),
                        6,
                        b"system_u:object_r:bin_t:s0\x00".to_vec(),
                    ),
                    ("overlay.metacopy".to_string(), 4, vec![]),
                    (
                        "overlay.redirect".to_string(),
                        4,
                        b"/86/fcfdac2ab5dfd037f04fcca0a850ecee375df29587724552e562ed5ab7a4f6.file"
                            .to_vec(),
                    ),
                ],
            },
            TestNode {
                path: "/usr/bin/sh".to_string(),
                mode: 0o777,
                uid: 0,
                gid: 0,
                kind: 2,
                link_target: "bash".to_string(),
                file_size: 0,
                xattrs: vec![(
                    "selinux".to_string(),
                    6,
                    b"system_u:object_r:bin_t:s0\x00".to_vec(),
                )],
            },
            TestNode {
                path: "/usr/lib".to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                kind: 0,
                link_target: String::new(),
                file_size: 0,
                xattrs: vec![(
                    "selinux".to_string(),
                    6,
                    b"system_u:object_r:lib_t:s0\x00".to_vec(),
                )],
            },
            TestNode {
                path: "/usr/lib/os-release".to_string(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                kind: 1,
                link_target: String::new(),
                file_size: 629,
                xattrs: vec![
                    (
                        "selinux".to_string(),
                        6,
                        b"system_u:object_r:lib_t:s0\x00".to_vec(),
                    ),
                    ("overlay.metacopy".to_string(), 4, vec![]),
                    (
                        "overlay.redirect".to_string(),
                        4,
                        b"/06/7d88978933cd96f5f98eb2be815bcce8ab7252b907c614faca42ff46992f8e.file"
                            .to_vec(),
                    ),
                ],
            },
            TestNode {
                path: "/etc".to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                kind: 0,
                link_target: String::new(),
                file_size: 0,
                xattrs: vec![(
                    "selinux".to_string(),
                    6,
                    b"system_u:object_r:etc_t:s0\x00".to_vec(),
                )],
            },
        ];
        let img = build_test_composefs(nodes);
        let backing: BTreeMap<String, Vec<u8>> = [
            (
                "/86/fcfdac2ab5dfd037f04fcca0a850ecee375df29587724552e562ed5ab7a4f6.file"
                    .to_string(),
                vec![b'B'; 1500440],
            ),
            (
                "/06/7d88978933cd96f5f98eb2be815bcce8ab7252b907c614faca42ff46992f8e.file"
                    .to_string(),
                b"PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n".to_vec(),
            ),
        ]
        .into_iter()
        .collect();
        let mut resolve = |p: &str| -> Result<Vec<u8>, std::io::Error> {
            backing
                .get(p)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no backing"))
        };
        let tree = walk(&img, "/", &mut resolve).expect("walk failed");

        let bash = tree.entries.get("/usr/bin/bash").expect("bash missing");
        assert_eq!(bash.kind, EntryKind::RegularFile);
        assert_eq!(bash.content.len(), 1500440);
        assert!(bash.content.iter().all(|&b| b == b'B'));
        assert_eq!(bash.mode & 0o7777, 0o4755);
        assert_eq!(
            bash.xattrs.get("security.selinux").map(|v| v.as_slice()),
            Some(b"system_u:object_r:bin_t:s0\x00".as_slice())
        );
        assert_eq!(
            bash.object_hash.as_deref(),
            Some("86fcfdac2ab5dfd037f04fcca0a850ecee375df29587724552e562ed5ab7a4f6")
        );

        let sh = tree.entries.get("/usr/bin/sh").expect("sh missing");
        assert_eq!(sh.kind, EntryKind::Symlink);
        assert_eq!(sh.target.as_deref(), Some("bash"));

        let rel = tree
            .entries
            .get("/usr/lib/os-release")
            .expect("os-release missing");
        assert_eq!(
            String::from_utf8_lossy(&rel.content),
            "PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n"
        );
        assert_eq!(
            rel.object_hash.as_deref(),
            Some("067d88978933cd96f5f98eb2be815bcce8ab7252b907c614faca42ff46992f8e")
        );

        for (path, mode, sel) in [
            ("/", 0o755, "system_u:object_r:root_t:s0\x00"),
            ("/usr", 0o755, "system_u:object_r:lib_t:s0\x00"),
            ("/usr/bin", 0o755, "system_u:object_r:bin_t:s0\x00"),
            ("/etc", 0o755, "system_u:object_r:etc_t:s0\x00"),
        ] {
            let n = tree
                .entries
                .get(path)
                .unwrap_or_else(|| panic!("{path} missing"));
            assert_eq!(n.kind, EntryKind::Directory);
            assert_eq!(n.mode & 0o7777, mode);
            assert_eq!(
                String::from_utf8_lossy(n.xattrs.get("security.selinux").unwrap()),
                sel
            );
        }
    }

    #[test]
    fn build_tree_composefs_missing_backing() {
        let nodes = vec![
            TestNode {
                path: "/".to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                kind: 0,
                link_target: String::new(),
                file_size: 0,
                xattrs: vec![(
                    "selinux".to_string(),
                    6,
                    b"system_u:object_r:root_t:s0\x00".to_vec(),
                )],
            },
            TestNode {
                path: "/a".to_string(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                kind: 1,
                link_target: String::new(),
                file_size: 10,
                xattrs: vec![
                    (
                        "selinux".to_string(),
                        6,
                        b"system_u:object_r:root_t:s0\x00".to_vec(),
                    ),
                    (
                        "overlay.redirect".to_string(),
                        4,
                        b"/00/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.file"
                            .to_vec(),
                    ),
                ],
            },
        ];
        let img = build_test_composefs(nodes);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no backing",
            ))
        };
        let err = walk(&img, "/", &mut resolve).expect_err("should fail");
        assert!(
            matches!(err, ErofsError::MissingBacking { .. }),
            "want MissingBacking, got {err:?}"
        );
    }

    #[test]
    fn build_tree_composefs_rejects_garbage() {
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> { Ok(Vec::new()) };
        let err =
            walk(b"this is not an erofs image at all", "/", &mut resolve).expect_err("should fail");
        // Any error is fine, but should not be MissingBacking
        assert!(!matches!(err, ErofsError::MissingBacking { .. }));
    }

    // Local helper for diamond chain (copied from tests/support)
    fn build_diamond_chain(levels: usize) -> Vec<u8> {
        let block_size = BLOCK_SIZE;
        let first_nid = FIRST_NID;
        let inode_end = (first_nid + levels as u64) * 32;
        let dir_block0 = inode_end.div_ceil(block_size);
        let total_blocks = dir_block0 + levels as u64;
        let mut img = vec![0u8; (total_blocks * block_size) as usize];
        u32le(&mut img, 0, COMPOSEFS_MAGIC);
        u32le(&mut img, 4, 1);
        u32le(&mut img, 0x0c, 1);
        {
            let sb = &mut img[SUPER_OFFSET..];
            u32le(sb, 0x00, EROFS_MAGIC);
            sb[0x0c] = 12;
            u16le(sb, 0x0e, first_nid as u16);
            let inos = if levels >= 64 {
                u64::MAX
            } else {
                (1u64 << levels).wrapping_sub(1)
            };
            sb[0x10..0x18].copy_from_slice(&inos.to_le_bytes());
            u32le(sb, 0x24, total_blocks as u32);
            u32le(sb, 0x28, 0);
            u32le(sb, 0x2c, 0);
        }
        for k in 0..levels {
            let nid = first_nid + k as u64;
            let ino_off = (nid * 32) as usize;
            u16le(&mut img, ino_off, 0);
            u16le(&mut img, ino_off + 2, 0);
            u16le(&mut img, ino_off + 4, 0x41ED);
            u16le(&mut img, ino_off + 6, 4);
            let mut names: Vec<&str> = vec![".", ".."];
            let mut targets: BTreeMap<&str, u64> = BTreeMap::new();
            targets.insert(".", nid);
            if k == 0 {
                targets.insert("..", nid);
            } else {
                targets.insert("..", nid - 1);
            }
            if k + 1 < levels {
                names.push("a");
                names.push("b");
                targets.insert("a", nid + 1);
                targets.insert("b", nid + 1);
            }
            let mut size = 0usize;
            for n in &names {
                size += 12 + n.len();
            }
            u32le(&mut img, ino_off + 8, size as u32);
            u32le(&mut img, ino_off + 0x10, (dir_block0 + k as u64) as u32);
            u32le(&mut img, ino_off + 0x14, nid as u32);
            let blk_off = ((dir_block0 + k as u64) * block_size) as usize;
            let mut nameoff = 12 * names.len();
            for (i, name) in names.iter().enumerate() {
                let target = *targets.get(name).unwrap();
                u64le(&mut img, blk_off + i * 12, target);
                u16le(&mut img, blk_off + i * 12 + 8, nameoff as u16);
                img[blk_off + i * 12 + 10] = 2;
                img[blk_off + nameoff..blk_off + nameoff + name.len()]
                    .copy_from_slice(name.as_bytes());
                nameoff += name.len();
            }
        }
        img
    }

    #[test]
    fn build_tree_budget_stops_diamond_chain() {
        let img = build_diamond_chain(12);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let err = walk_with_floor(&img, "/", &mut resolve, 64).expect_err("should exceed budget");
        let msg = format!("{err}").to_lowercase();
        assert!(msg.contains("budget"), "error {err:?} must mention budget");
    }

    #[test]
    fn build_tree_small_diamond_still_walks() {
        let img = build_diamond_chain(3);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let tree = walk_with_floor(&img, "/", &mut resolve, 64).expect("small diamond should walk");
        for p in ["/a", "/b", "/a/a", "/a/b", "/b/a", "/b/b"] {
            assert!(tree.entries.contains_key(p), "missing {p}");
        }
    }

    #[test]
    fn build_tree_rejects_dirent_cycle() {
        // Craft root loop image: root dir with "loop" pointing to self
        let mut img = vec![0u8; 8192];
        u32le(&mut img, 0, COMPOSEFS_MAGIC);
        u32le(&mut img, 4, 1);
        u32le(&mut img, 0x0c, 1);
        let sb = &mut img[SUPER_OFFSET..];
        u32le(sb, 0, EROFS_MAGIC);
        sb[0x0c] = 12;
        u16le(sb, 0x0e, 36);
        sb[0x10..0x18].copy_from_slice(&2u64.to_le_bytes());
        u32le(sb, 0x24, 2);
        u32le(sb, 0x28, 0);
        u32le(sb, 0x2c, 0);
        let ino = &mut img[36 * 32..];
        u16le(ino, 0, 0);
        u16le(ino, 2, 0);
        u16le(ino, 4, 0x41ED);
        u16le(ino, 6, 3);
        u32le(ino, 8, 12 * 3 + 7);
        u32le(ino, 0x10, 1);
        u32le(ino, 0x14, 36);
        let names = [".", "..", "loop"];
        let mut nameoff = 12 * names.len();
        for (j, n) in names.iter().enumerate() {
            u64le(&mut img, 4096 + j * 12, 36);
            u16le(&mut img, 4096 + j * 12 + 8, nameoff as u16);
            img[4096 + j * 12 + 10] = 2;
            img[4096 + nameoff..4096 + nameoff + n.len()].copy_from_slice(n.as_bytes());
            nameoff += n.len();
        }
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let err = walk(&img, "/", &mut resolve).expect_err("should detect cycle");
        let msg = format!("{err}").to_lowercase();
        assert!(msg.contains("cycle"), "error {err:?} must mention cycle");
    }

    // Decode tests

    fn craft_compressed_image(
        original: &[u8],
        algo: u8,
        truncate: bool,
        extended: bool,
    ) -> Vec<u8> {
        let block_size = BLOCK_SIZE as usize;
        let compressed = match algo {
            0 => lz4_flex::block::compress(original),
            2 => {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                use std::io::Write;
                enc.write_all(original).unwrap();
                enc.finish().unwrap()
            }
            _ => vec![0u8; 10],
        };
        let comp_len = compressed.len() as u32;
        assert!(
            comp_len <= u16::MAX as u32,
            "test payload must fit h_idata_size"
        );
        let _num_inodes = 2; // root + file
        let root_pos = FIRST_NID * 32;
        let file_nid = 37u64;
        let file_pos = file_nid * 32;
        let file_isize: u64 = if extended { 64 } else { 32 };
        let file_xattr_isize: u64 = 0;
        let file_data_start = file_pos + file_isize + file_xattr_isize;
        let header_pos = (file_data_start + 7) & !7;
        let header_end = header_pos + 8;
        let full_start = header_end + 8;
        let num_clusters: u64 = 1;
        let index_start = full_start;
        let payload_start = index_start + num_clusters * 8;
        let total_needed = payload_start + comp_len as u64;
        let meta_blocks = total_needed.div_ceil(block_size as u64);
        // dir block after meta
        let dir_block = meta_blocks;
        let total_blocks = dir_block + 1;
        let mut img = vec![0u8; total_blocks as usize * block_size];
        // composefs header
        u32le(&mut img, 0, COMPOSEFS_MAGIC);
        u32le(&mut img, 4, 1);
        u32le(&mut img, 0x0c, 1);
        // superblock
        {
            let sb = &mut img[SUPER_OFFSET..];
            u32le(sb, 0, EROFS_MAGIC);
            sb[0x0c] = 12;
            u16le(sb, 0x0e, FIRST_NID as u16);
            sb[0x10..0x18].copy_from_slice(&2u64.to_le_bytes());
            u32le(sb, 0x24, total_blocks as u32);
            u32le(sb, 0x28, 0);
            u32le(sb, 0x2c, 0);
            // available_compr_algs at 84
            let mut algs: u16 = 0;
            if algo == 0 {
                algs |= 1 << 0;
            }
            if algo == 2 {
                algs |= 1 << 2;
            }
            if algo != 0 && algo != 2 {
                algs |= 1 << algo;
            } // for unsupported, set bit
            img[SUPER_OFFSET + 84..SUPER_OFFSET + 86].copy_from_slice(&algs.to_le_bytes());
        }
        // root inode (compact dir)
        {
            let off = root_pos as usize;
            u16le(&mut img, off, 0); // FLAT_PLAIN
            u16le(&mut img, off + 2, 0);
            u16le(&mut img, off + 4, 0x41ED);
            u16le(&mut img, off + 6, 2);
            // dirent bytes: ".", "..", "file" = 12*3 + 1+2+4
            u32le(&mut img, off + 8, 43);
            u32le(&mut img, off + 16, dir_block as u32);
            u32le(&mut img, off + 20, FIRST_NID as u32);
            u16le(&mut img, off + 24, 0);
            u16le(&mut img, off + 26, 0);
        }
        // dir block
        {
            let blk_off = dir_block as usize * block_size;
            let names = [".", "..", "file"];
            let mut nameoff = 12 * names.len();
            for (j, n) in names.iter().enumerate() {
                let nid = if *n == "file" { file_nid } else { FIRST_NID };
                let ftype = if *n == "file" { 1 } else { 2 };
                u64le(&mut img, blk_off + j * 12, nid);
                u16le(&mut img, blk_off + j * 12 + 8, nameoff as u16);
                img[blk_off + j * 12 + 10] = ftype;
                img[blk_off + nameoff..blk_off + nameoff + n.len()].copy_from_slice(n.as_bytes());
                nameoff += n.len();
            }
        }
        // file inode
        {
            let off = file_pos as usize;
            let iformat = (LAYOUT_COMPRESSED_FULL as u16) << 1 | u16::from(extended);
            u16le(&mut img, off, iformat);
            u16le(&mut img, off + 2, 0);
            u16le(&mut img, off + 4, 0x81A4); // regular file 0644
            if extended {
                u16le(&mut img, off + 6, 0); // i_nb placeholder
                img[off + 8..off + 16].copy_from_slice(&(original.len() as u64).to_le_bytes());
                u32le(&mut img, off + 16, 0); // i_u blocks
                u32le(&mut img, off + 20, file_nid as u32);
                u32le(&mut img, off + 24, 0); // uid
                u32le(&mut img, off + 28, 0); // gid
                img[off + 32..off + 40].copy_from_slice(&0u64.to_le_bytes()); // mtime
                img[off + 40..off + 44].copy_from_slice(&0u32.to_le_bytes());
                img[off + 44..off + 48].copy_from_slice(&1u32.to_le_bytes()); // nlink
            } else {
                u16le(&mut img, off + 6, 1);
                u32le(&mut img, off + 8, original.len() as u32);
                u32le(&mut img, off + 16, 0);
                u32le(&mut img, off + 20, file_nid as u32);
                u16le(&mut img, off + 24, 0);
                u16le(&mut img, off + 26, 0);
            }
            // Map header: h_idata_size (erofs_fs.h:367) carries the exact
            // inline payload length; the payload follows the index area
            // (kernel z_fragmentoff).
            let hdr_off = header_pos as usize;
            u32le(&mut img, hdr_off, 0);
            u16le(&mut img, hdr_off + 2, comp_len as u16);
            u16le(&mut img, hdr_off + 4, Z_ADVISE_INLINE_PCLUSTER);
            img[hdr_off + 6] = algo;
            img[hdr_off + 7] = 0; // clusterbits 0
            // index at full_start
            let idx_off = full_start as usize;
            u16le(&mut img, idx_off, 1); // HEAD1
            u16le(&mut img, idx_off + 2, 0);
            u32le(&mut img, idx_off + 4, 0); // blkaddr unused for inline
            // payload
            let pay_off = payload_start as usize;
            let stored = if truncate {
                &compressed[..compressed.len() / 2]
            } else {
                &compressed[..]
            };
            img[pay_off..pay_off + stored.len()].copy_from_slice(stored);
        }
        // Ensure image size block aligned
        let aligned = (img.len() as u64).div_ceil(BLOCK_SIZE) * BLOCK_SIZE;
        img.resize(aligned as usize, 0);
        // Fix superblock blocks_lo to match
        let total_blocks2 = (img.len() as u64 / BLOCK_SIZE) as u32;
        u32le(&mut img, SUPER_OFFSET + 0x24, total_blocks2);
        img
    }

    #[test]
    fn lz4_round_trip() {
        let original =
            b"hello world this is test data for lz4 compression, repeated to make it compressible "
                .repeat(5);
        let img = craft_compressed_image(&original, 0, false, false);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let tree = walk(&img, "/", &mut resolve).expect("lz4 walk");
        let entry = tree.entries.get("/file").expect("file missing");
        assert_eq!(entry.content.as_ref(), original.as_slice());
    }

    #[test]
    fn lz4_truncated_fails() {
        let original = b"hello world truncated test".repeat(10);
        let img = craft_compressed_image(&original, 0, true, false);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let err = walk(&img, "/", &mut resolve).expect_err("should fail");
        assert!(
            matches!(err, ErofsError::DecompressFailed { .. }),
            "want DecompressFailed, got {err:?}"
        );
    }

    #[test]
    fn lzma_unsupported() {
        let original = b"dummy".to_vec();
        // algo 1 is LZMA; the reader rejects every algorithm beyond LZ4
        // and deflate, so ZSTD (algo 3) hits the same path.
        let img = craft_compressed_image(&original, 1, false, false);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let err = walk(&img, "/", &mut resolve).expect_err("should fail");
        assert!(
            matches!(err, ErofsError::UnsupportedCompression { .. }),
            "want UnsupportedCompression, got {err:?}"
        );
    }

    #[test]
    fn deflate_round_trip() {
        let original =
            b"deflate test data that will be compressed via flate2 and decompressed correctly "
                .repeat(4);
        let img = craft_compressed_image(&original, 2, false, false);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let tree = walk(&img, "/", &mut resolve).expect("deflate walk");
        let entry = tree.entries.get("/file").expect("file missing");
        assert_eq!(entry.content.as_ref(), original.as_slice());
    }

    #[test]
    fn extended_inode_compressed() {
        let original = b"extended inode test".repeat(3);
        let img = craft_compressed_image(&original, 0, false, true);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))
        };
        let tree = walk(&img, "/", &mut resolve).expect("extended walk");
        let entry = tree.entries.get("/file").expect("file missing");
        assert_eq!(entry.content.as_ref(), original.as_slice());
    }

    fn no_backing() -> impl FnMut(&str) -> Result<Vec<u8>, std::io::Error> {
        |_: &str| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no backing",
            ))
        }
    }

    fn deflate_bytes(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn craft_skeleton(total_blocks: u64, inos: u64) -> Vec<u8> {
        let mut img = vec![0u8; total_blocks as usize * BLOCK_SIZE as usize];
        u32le(&mut img, 0, COMPOSEFS_MAGIC);
        u32le(&mut img, 4, 1);
        u32le(&mut img, 0x0c, 1);
        let sb = &mut img[SUPER_OFFSET..];
        u32le(sb, 0, EROFS_MAGIC);
        sb[0x0c] = 12;
        u16le(sb, 0x0e, FIRST_NID as u16);
        sb[0x10..0x18].copy_from_slice(&inos.to_le_bytes());
        u32le(sb, 0x24, total_blocks as u32);
        u32le(sb, 0x28, 0);
        u32le(sb, 0x2c, 0);
        img
    }

    /// Root dir (compact, FLAT_PLAIN) at nid 36 with its dirent block.
    fn put_root_and_dirent(img: &mut [u8], dir_block: u64, children: &[(&str, u64, u8)]) {
        let off = (FIRST_NID * 32) as usize;
        u16le(img, off, 0); // FLAT_PLAIN
        u16le(img, off + 2, 0);
        u16le(img, off + 4, 0x41ED);
        u16le(img, off + 6, 2);
        let mut size = 12 * (children.len() + 2) + 1 + 2; // "." and ".." names
        for (n, _, _) in children {
            size += n.len();
        }
        u32le(img, off + 8, size as u32);
        u32le(img, off + 16, dir_block as u32);
        u32le(img, off + 20, FIRST_NID as u32);
        u16le(img, off + 24, 0);
        u16le(img, off + 26, 0);

        let blk = (dir_block * BLOCK_SIZE) as usize;
        let mut entries: Vec<(&str, u64, u8)> = vec![(".", FIRST_NID, 2), ("..", FIRST_NID, 2)];
        entries.extend(children.iter().map(|&(n, nid, ft)| (n, nid, ft)));
        let mut nameoff = 12 * entries.len();
        for (j, (n, nid, ft)) in entries.iter().enumerate() {
            u64le(img, blk + j * 12, *nid);
            u16le(img, blk + j * 12 + 8, nameoff as u16);
            img[blk + j * 12 + 10] = *ft;
            img[blk + nameoff..blk + nameoff + n.len()].copy_from_slice(n.as_bytes());
            nameoff += n.len();
        }
    }

    fn put_compact_file_inode(img: &mut [u8], nid: u64, layout: u8, size: u64) -> usize {
        let off = (nid * 32) as usize;
        u16le(img, off, (layout as u16) << 1);
        u16le(img, off + 2, 0);
        u16le(img, off + 4, 0x81A4);
        u16le(img, off + 6, 1);
        u32le(img, off + 8, size as u32);
        u32le(img, off + 12, 0);
        u32le(img, off + 16, 0);
        u32le(img, off + 20, nid as u32);
        u16le(img, off + 24, 0);
        u16le(img, off + 26, 0);
        off
    }

    /// Hostile flat image: root plus one file whose declared size is far
    /// beyond the image (u32::MAX compact, u64::MAX extended).
    fn build_hostile_flat_image(extended: bool) -> Vec<u8> {
        let file_nid = 37u64;
        let mut img = craft_skeleton(2, 2);
        put_root_and_dirent(&mut img, 1, &[("file", file_nid, 1)]);
        let off = (file_nid * 32) as usize;
        if extended {
            u16le(&mut img, off, (LAYOUT_FLAT_INLINE as u16) << 1 | 1);
            u16le(&mut img, off + 2, 0);
            u16le(&mut img, off + 4, 0x81A4);
            u16le(&mut img, off + 6, 1);
            img[off + 8..off + 16].copy_from_slice(&u64::MAX.to_le_bytes());
            u32le(&mut img, off + 16, 0);
            u32le(&mut img, off + 20, file_nid as u32);
            u32le(&mut img, off + 24, 0);
            u32le(&mut img, off + 28, 0);
            img[off + 64..off + 66].copy_from_slice(b"hi");
        } else {
            let foff = put_compact_file_inode(&mut img, file_nid, LAYOUT_FLAT_PLAIN, 0);
            u32le(&mut img, foff + 8, u32::MAX);
            u32le(&mut img, foff + 16, 1); // startblk: the dir block
        }
        img
    }

    #[test]
    fn hostile_declared_size_fails_truncated() {
        for extended in [false, true] {
            let img = build_hostile_flat_image(extended);
            let mut resolve = no_backing();
            let err = walk(&img, "/", &mut resolve).expect_err("hostile size must fail");
            assert!(
                matches!(err, ErofsError::Truncated { .. }),
                "want Truncated, got {err:?}"
            );
        }
    }

    #[test]
    fn walk_rejects_dirent_ftype_mode_mismatch() {
        // A dirent claiming ftype DIR that points at a regular-file
        // inode fails with the verifier's cross-check instead of
        // parsing the file's flat data as dirent blocks.
        let file_nid = 37u64;
        let mut img = craft_skeleton(2, 2);
        put_root_and_dirent(&mut img, 1, &[("file", file_nid, 2)]); // ftype dir
        let off = put_compact_file_inode(&mut img, file_nid, LAYOUT_FLAT_INLINE, 4);
        img[off + 32..off + 36].copy_from_slice(b"data");
        let mut resolve = no_backing();
        let err = walk(&img, "/", &mut resolve).expect_err("ftype mismatch must fail");
        assert!(
            matches!(err, ErofsError::InvalidStructure { .. }),
            "want InvalidStructure, got {err:?}"
        );
        let msg = format!("{err}");
        assert!(
            msg.contains("file_type") && msg.contains("child inode has file type"),
            "error must name the ftype/mode mismatch, got: {msg}"
        );
    }

    #[test]
    fn inline_xattr_past_ibody_rejected() {
        // The last inline xattr entry declares a name and value that
        // run past the inode body but stay inside the image; the kernel
        // bounds xattr iteration by the inode's xattr_isize, and so does
        // the shared xattr reader, instead of sourcing the value from
        // the adjacent inode slots.
        let file_nid = 37u64;
        let mut img = craft_skeleton(2, 2);
        put_root_and_dirent(&mut img, 1, &[("file", file_nid, 1)]);
        let off = (file_nid * 32) as usize;
        // FLAT_INLINE regular file, icount 5 -> ibody 12 + 4*4 = 28
        // bytes, so the inline area is 16 bytes.
        u16le(&mut img, off, (LAYOUT_FLAT_INLINE as u16) << 1);
        u16le(&mut img, off + 2, 5);
        u16le(&mut img, off + 4, 0x81A4);
        u16le(&mut img, off + 6, 1);
        u32le(&mut img, off + 8, 0); // size 0
        u32le(&mut img, off + 16, 0);
        u32le(&mut img, off + 20, file_nid as u32);
        u16le(&mut img, off + 24, 0);
        u16le(&mut img, off + 26, 0);
        let ib = off + 32;
        // ibody header: h_name_filter 0, shared_count 0, reserved zero.
        u32le(&mut img, ib, 0);
        img[ib + 4] = 0;
        // Entry at the inline start: name_len 4, index 4 (trusted.),
        // value_size 100, overrunning the ibody end at ib + 28.
        img[ib + 12] = 4;
        img[ib + 13] = 4;
        u16le(&mut img, ib + 14, 100);
        img[ib + 16..ib + 20].copy_from_slice(b"test");

        let mut resolve = no_backing();
        let err = walk(&img, "/", &mut resolve).expect_err("overlong inline xattr must fail");
        assert!(
            matches!(err, ErofsError::InvalidStructure { .. }),
            "want InvalidStructure, got {err:?}"
        );
        assert!(
            format!("{err}").contains("corrupt inline xattr"),
            "error must name the inline xattr, got {err}"
        );
        let err = crate::verify::validate(&img).expect_err("validate must reject it too");
        assert!(
            matches!(err, ErofsError::InvalidStructure { .. }),
            "want InvalidStructure from validate, got {err:?}"
        );
    }

    #[test]
    fn absurd_dirent_nid_reports_truncated() {
        // A dirent nid near 2^59 makes nid * 32 + 32 overflow u64; walk
        // and parse fail with the intended Truncated instead of wrapping
        // to a small offset and reporting a confusing file-type error
        // read from arbitrary bytes.
        let mut img = craft_skeleton(2, 2);
        put_root_and_dirent(&mut img, 1, &[("file", 37, 1)]);
        let blk = BLOCK_SIZE as usize;
        u64le(&mut img, blk + 2 * 12, (1u64 << 59) - 1);
        let mut resolve = no_backing();
        let err = walk(&img, "/", &mut resolve).expect_err("absurd nid must fail");
        assert!(
            matches!(err, ErofsError::Truncated { .. }),
            "want Truncated from walk, got {err:?}"
        );
        let err = crate::verify::validate(&img).expect_err("absurd nid must fail parse");
        assert!(
            matches!(err, ErofsError::Truncated { .. }),
            "want Truncated from validate, got {err:?}"
        );
    }

    #[test]
    fn malformed_redirect_fails_before_resolver() {
        // A redirect that does not yield a 64-hex-char object name fails
        // with BadName before the resolver callback runs, so a naive
        // resolver never sees attacker-controlled bytes.
        let file_nid = 37u64;
        let mut img = craft_skeleton(2, 2);
        put_root_and_dirent(&mut img, 1, &[("file", file_nid, 1)]);
        let off = (file_nid * 32) as usize;
        // FLAT_INLINE regular file, icount 9 -> ibody 12 + 4*8 = 44
        // bytes, inline area 32 bytes at ib + 12.
        u16le(&mut img, off, (LAYOUT_FLAT_INLINE as u16) << 1);
        u16le(&mut img, off + 2, 9);
        u16le(&mut img, off + 4, 0x81A4);
        u16le(&mut img, off + 6, 1);
        u32le(&mut img, off + 8, 0); // size 0
        u32le(&mut img, off + 16, 0);
        u32le(&mut img, off + 20, file_nid as u32);
        u16le(&mut img, off + 24, 0);
        u16le(&mut img, off + 26, 0);
        let ib = off + 32;
        u32le(&mut img, ib, 0);
        img[ib + 4] = 0;
        // One inline entry filling the area exactly: name_len 16,
        // index 4 (trusted.), value_size 12; the name is
        // "overlay.redirect", the value is not an object path.
        img[ib + 12] = 16;
        img[ib + 13] = 4;
        u16le(&mut img, ib + 14, 12);
        img[ib + 16..ib + 32].copy_from_slice(b"overlay.redirect");
        img[ib + 32..ib + 44].copy_from_slice(b"garbage!!!!!");

        let mut called = false;
        let mut resolve = |_p: &str| -> Result<Vec<u8>, std::io::Error> {
            called = true;
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no backing",
            ))
        };
        let err = walk(&img, "/", &mut resolve).expect_err("malformed redirect must fail");
        assert!(
            !called,
            "resolver must not be invoked for a malformed redirect"
        );
        assert!(
            matches!(err, ErofsError::BadName { .. }),
            "want BadName, got {err:?}"
        );
        assert!(
            format!("{err}").contains("malformed redirect"),
            "error must name the malformed redirect, got {err}"
        );
    }

    #[test]
    fn compressed_size_mismatch_fails() {
        let original = b"size mismatch payload ".repeat(20);
        let mut img = craft_compressed_image(&original, 0, false, false);
        // Declare one byte more than the stream decodes to.
        u32le(&mut img, 37 * 32 + 8, original.len() as u32 + 1);
        let mut resolve = no_backing();
        let err = walk(&img, "/", &mut resolve).expect_err("mismatch must fail");
        assert!(
            matches!(err, ErofsError::DecompressFailed { .. }),
            "want DecompressFailed, got {err:?}"
        );
    }

    /// Hostile compressed-hole image (the decompress-bomb shape): a
    /// COMPRESSED_FULL index table of 1 MiB hole lclusters inside an
    /// 8 KiB image. Each 8-byte entry yields 1 MiB of zeros, so a
    /// declared size beyond the decode cap cannot be justified by the
    /// index area.
    fn build_hostile_compressed_hole_image(size: u64) -> Vec<u8> {
        let file_nid = 37u64;
        let mut img = craft_skeleton(2, 2);
        put_root_and_dirent(&mut img, 1, &[("file", file_nid, 1)]);
        // Compact inode, COMPRESSED_FULL, declared `size`.
        let off = (file_nid * 32) as usize;
        u16le(&mut img, off, (LAYOUT_COMPRESSED_FULL as u16) << 1);
        u16le(&mut img, off + 2, 0);
        u16le(&mut img, off + 4, 0x81A4); // regular file 0644
        u16le(&mut img, off + 6, 1);
        u32le(&mut img, off + 8, size as u32);
        u32le(&mut img, off + 16, 0);
        u32le(&mut img, off + 20, file_nid as u32);
        u16le(&mut img, off + 24, 0);
        u16le(&mut img, off + 26, 0);
        // Map header: LZ4, clusterbits nibble 8 gives 1 MiB lclusters
        // (blkszbits 12 + 8); no tail packing.
        let header_pos = (off + 32 + 7) & !7;
        u32le(&mut img, header_pos, 0);
        u16le(&mut img, header_pos + 2, 0);
        u16le(&mut img, header_pos + 4, 0); // h_advise
        img[header_pos + 6] = 0; // LZ4
        img[header_pos + 7] = 8; // clusterbits nibble
        // One hole-head index entry per lcluster at full_start.
        let full_start = header_pos + 16;
        let lclusters = size.div_ceil(1024 * 1024);
        for lcn in 0..lclusters {
            let e = full_start + (lcn * 8) as usize;
            u16le(&mut img, e, Z_LI_HOLE); // ltype PLAIN plus the hole bit
            u16le(&mut img, e + 2, 0); // clusterofs
            u32le(&mut img, e + 4, 0); // blkaddr unused
        }
        assert!(full_start + (lclusters * 8) as usize <= img.len());
        img
    }

    #[test]
    fn hostile_compressed_hole_bomb_fails_decompress() {
        let mut resolve = no_backing();
        // 256 MiB of holes described by 2 KiB of index entries: the
        // decode cap stops the walk after a few MiB and the final size
        // check reports DecompressFailed instead of materializing
        // 256 MiB.
        let img = build_hostile_compressed_hole_image(256 * 1024 * 1024);
        let err = walk(&img, "/", &mut resolve).expect_err("hole bomb must fail");
        assert!(
            matches!(err, ErofsError::DecompressFailed { .. }),
            "want DecompressFailed, got {err:?}"
        );
        // Control: the same table with an honest 3 MiB size stays under
        // the cap and walks, so the cap does not reject honest holes.
        let img = build_hostile_compressed_hole_image(3 * 1024 * 1024);
        let tree = walk(&img, "/", &mut resolve).expect("honest hole file must walk");
        let entry = tree.entries.get("/file").expect("file missing");
        assert_eq!(entry.content.len(), 3 * 1024 * 1024);
        assert!(entry.content.iter().all(|&b| b == 0));
    }

    /// Non-inline COMPRESSED_FULL image: one pcluster block per HEAD
    /// lcluster, addressed by pblk. LZ4 streams are right-aligned in their
    /// blocks (LZ4_0PADDING); deflate streams are left-aligned.
    fn craft_noninline_full_image(
        file_size: u64,
        algo: u8,
        lz4_0padding: bool,
        indexes: &[(u16, u16, u32)],
        streams: &[Vec<u8>],
    ) -> Vec<u8> {
        let block = BLOCK_SIZE as usize;
        let file_nid = 37u64;
        let file_pos = (file_nid * 32) as usize;
        let header_pos = file_pos + 32; // compact inode, no xattrs
        let full_start = header_pos + 16; // MAP_HEADER_END + 8
        let index_end = full_start + indexes.len() * 8;
        let meta_blocks = (index_end as u64).div_ceil(BLOCK_SIZE);
        let dir_block = meta_blocks;
        let first_data = dir_block + 1;
        let total_blocks = first_data + streams.len() as u64;
        let mut img = craft_skeleton(total_blocks, 2);
        let mut algs: u16 = 0;
        if algo == ALGO_LZ4 {
            algs |= 1;
        }
        if algo == ALGO_DEFLATE {
            algs |= 1 << 2;
        }
        img[SUPER_OFFSET + 84..SUPER_OFFSET + 86].copy_from_slice(&algs.to_le_bytes());
        if lz4_0padding {
            let fi = u32::from_le_bytes(
                img[SUPER_OFFSET + 80..SUPER_OFFSET + 84]
                    .try_into()
                    .unwrap(),
            );
            u32le(&mut img, SUPER_OFFSET + 80, fi | INCOMPAT_LZ4_0PADDING);
        }
        put_root_and_dirent(&mut img, dir_block, &[("file", file_nid, 1)]);
        put_compact_file_inode(&mut img, file_nid, LAYOUT_COMPRESSED_FULL, file_size);
        // Map header: no advise bits, clusterbits 0.
        u16le(&mut img, header_pos + 4, 0);
        img[header_pos + 6] = algo;
        img[header_pos + 7] = 0;
        let mut data_idx = 0usize;
        for (k, &(advise, clusterofs, di_u)) in indexes.iter().enumerate() {
            let off = full_start + k * 8;
            u16le(&mut img, off, advise);
            u16le(&mut img, off + 2, clusterofs);
            if advise & Z_LI_LCLUSTER_TYPE_MASK == u16::from(LTYPE_NONHEAD) {
                u32le(&mut img, off + 4, di_u);
            } else {
                u32le(&mut img, off + 4, (first_data + data_idx as u64) as u32);
                data_idx += 1;
            }
        }
        for (k, s) in streams.iter().enumerate() {
            assert!(s.len() <= block, "stream must fit one block");
            let blk = ((first_data + k as u64) * BLOCK_SIZE) as usize;
            let at = if lz4_0padding && algo == ALGO_LZ4 {
                blk + block - s.len()
            } else {
                blk
            };
            img[at..at + s.len()].copy_from_slice(s);
        }
        img
    }

    #[test]
    fn noninline_full_multi_cluster_lz4() {
        // Three single-block pclusters in separate blocks addressed by
        // pblk, right-aligned with the LZ4_0PADDING feature set.
        let mut original = Vec::new();
        let mut streams = Vec::new();
        for k in 0..3u8 {
            let cluster = vec![0x41 + k; 4096];
            streams.push(lz4_flex::block::compress(&cluster));
            original.extend_from_slice(&cluster);
        }
        let indexes = vec![(1u16, 0u16, 0u32), (1, 0, 0), (1, 0, 0)];
        let img = craft_noninline_full_image(3 * 4096, ALGO_LZ4, true, &indexes, &streams);
        let mut resolve = no_backing();
        let tree = walk(&img, "/", &mut resolve).expect("walk");
        let entry = tree.entries.get("/file").expect("file missing");
        assert_eq!(entry.content.as_ref(), original.as_slice());
    }

    #[test]
    fn noninline_full_nonhead_extent_lz4() {
        // One pcluster covering two lclusters: lcn1 is a NONHEAD with
        // delta0 = 1, and the extent length runs to EOF.
        let mut original = Vec::new();
        while original.len() < 8192 {
            original.extend_from_slice(b"nonhead lookahead ");
        }
        original.truncate(8192);
        let stream = lz4_flex::block::compress(&original);
        let indexes = vec![
            (1u16, 0u16, 0u32),
            (
                u16::from(LTYPE_NONHEAD),
                0,
                (1u32 << 16) | 1, // delta[0] = 1, delta[1] = 1
            ),
        ];
        let img = craft_noninline_full_image(8192, ALGO_LZ4, true, &indexes, &[stream]);
        let mut resolve = no_backing();
        let tree = walk(&img, "/", &mut resolve).expect("walk");
        let entry = tree.entries.get("/file").expect("file missing");
        assert_eq!(entry.content.as_ref(), original.as_slice());
    }

    #[test]
    fn noninline_compact_deflate() {
        // COMPRESSED_COMPACT: two 4-byte entries share one 8-byte pack
        // whose trailing u32 is the base pblk, one below the first HEAD's
        // pblk (mkfs's dummy head). Deflate streams are left-aligned.
        let mut c0 = Vec::new();
        let mut c1 = Vec::new();
        while c0.len() < 4096 {
            c0.extend_from_slice(b"compact deflate zero ");
        }
        while c1.len() < 4096 {
            c1.extend_from_slice(b"compact deflate one ");
        }
        c0.truncate(4096);
        c1.truncate(4096);
        let s0 = deflate_bytes(&c0);
        let s1 = deflate_bytes(&c1);

        let file_nid = 37u64;
        let file_pos = (file_nid * 32) as usize; // 1184
        let header_pos = file_pos + 32; // 1216
        let ebase = header_pos + 8; // 1224; ebase % 32 = 24 -> 4b initial = 2
        let first_data = 2u64;
        let mut img = craft_skeleton(4, 2);
        img[SUPER_OFFSET + 84..SUPER_OFFSET + 86]
            .copy_from_slice(&(1u16 << ALGO_DEFLATE).to_le_bytes());
        put_root_and_dirent(&mut img, 1, &[("file", file_nid, 1)]);
        put_compact_file_inode(&mut img, file_nid, LAYOUT_COMPRESSED_COMPACT, 8192);
        u16le(&mut img, header_pos + 4, 0); // advise: no COMPACTED_2B
        img[header_pos + 6] = ALGO_DEFLATE;
        img[header_pos + 7] = 0;
        // One pack: entry0 bits [0,16), entry1 bits [16,32), base u32 at
        // +4. Entries are (type << lobits) | clusterofs with lobits = 12.
        let v: u16 = 1u16 << 12; // HEAD1, clusterofs 0
        img[ebase] = (v & 0xff) as u8;
        img[ebase + 1] = (v >> 8) as u8;
        img[ebase + 2] = (v & 0xff) as u8;
        img[ebase + 3] = (v >> 8) as u8;
        u32le(&mut img, ebase + 4, (first_data - 1) as u32);
        let b0 = (first_data * BLOCK_SIZE) as usize;
        img[b0..b0 + s0.len()].copy_from_slice(&s0);
        let b1 = ((first_data + 1) * BLOCK_SIZE) as usize;
        img[b1..b1 + s1.len()].copy_from_slice(&s1);

        let mut resolve = no_backing();
        let tree = walk(&img, "/", &mut resolve).expect("walk");
        let entry = tree.entries.get("/file").expect("file missing");
        let mut want = Vec::new();
        want.extend_from_slice(&c0);
        want.extend_from_slice(&c1);
        assert_eq!(entry.content.as_ref(), want.as_slice());
    }

    #[test]
    fn extended_inodes_two_slot_spacing() {
        // An extended inode occupies two 32-byte slots, so three bare
        // extended inodes sit at nids 37, 39 and 41. Distinct owners prove
        // each inode decodes from its own 64 bytes without overlap.
        let mut img = craft_skeleton(2, 4);
        put_root_and_dirent(&mut img, 1, &[("a", 37, 1), ("b", 39, 1), ("c", 41, 1)]);
        for (i, nid) in [37u64, 39, 41].iter().enumerate() {
            let off = (nid * 32) as usize;
            u16le(&mut img, off, (LAYOUT_FLAT_PLAIN as u16) << 1 | 1);
            u16le(&mut img, off + 2, 0);
            u16le(&mut img, off + 4, 0x81A4);
            u16le(&mut img, off + 6, 1);
            img[off + 8..off + 16].copy_from_slice(&0u64.to_le_bytes());
            u32le(&mut img, off + 16, 0);
            u32le(&mut img, off + 20, *nid as u32);
            u32le(&mut img, off + 24, 1000 + i as u32 * 1000);
            u32le(&mut img, off + 28, i as u32);
            img[off + 44..off + 48].copy_from_slice(&1u32.to_le_bytes()); // i_nlink
        }
        let mut resolve = no_backing();
        let tree = walk(&img, "/", &mut resolve).expect("walk");
        for (i, name) in ["a", "b", "c"].iter().enumerate() {
            let e = tree.entries.get(&format!("/{name}")).expect(name);
            assert_eq!(e.kind, EntryKind::RegularFile);
            assert_eq!(e.uid, 1000 + i as u32 * 1000);
            assert_eq!(e.gid, i as u32);
            assert!(e.content.is_empty());
        }
    }

    #[test]
    fn interlaced_advise_rejected_up_front() {
        let original = b"interlaced should fail before decode".repeat(4);
        let mut img = craft_compressed_image(&original, 0, false, false);
        // Patch h_advise to include the interlaced bit while keeping the
        // otherwise valid inline-pcluster layout.
        let file_pos = (37u64 * 32) as usize;
        let header_pos = file_pos + 32;
        let advise = u16::from_le_bytes([img[header_pos + 4], img[header_pos + 5]])
            | Z_ADVISE_INTERLACED_PCLUSTER;
        img[header_pos + 4..header_pos + 6].copy_from_slice(&advise.to_le_bytes());
        let mut resolve = no_backing();
        let err = walk(&img, "/", &mut resolve).expect_err("interlaced must fail");
        assert!(
            matches!(err, ErofsError::UnsupportedCompressedLayout { feature, .. } if feature == "interlaced"),
            "want UnsupportedCompressedLayout interlaced, got {err:?}"
        );
    }

    #[test]
    fn zero_byte_plain_past_image_reads_empty() {
        let mut img = craft_skeleton(2, 2);
        let file_nid = 37u64;
        put_root_and_dirent(&mut img, 1, &[("empty", file_nid, 1)]);
        let off = put_compact_file_inode(&mut img, file_nid, LAYOUT_FLAT_PLAIN, 0);
        // Point the flat-plain start block far past the image end; size is
        // zero so nothing is bounded or read.
        u32le(&mut img, off + 16, 99);
        let mut resolve = no_backing();
        let tree = walk(&img, "/", &mut resolve).expect("zero-byte plain walk");
        let entry = tree.entries.get("/empty").expect("empty missing");
        assert_eq!(entry.kind, EntryKind::RegularFile);
        assert!(entry.content.is_empty(), "empty content must be empty");
    }

    fn sb_info() -> SuperblockInfo {
        crate::verify::SuperblockInfo {
            blkszbits: 12,
            root_nid: 36,
            inos: 1,
            blocks_lo: 2,
            meta_blkaddr: 0,
            xattr_blkaddr: 0,
            build_time: 0,
            build_time_nsec: 0,
        }
    }

    fn inline_meta(iloc: u64, isize: u64, xattr_isize: u64, size: u64) -> InodeMeta {
        InodeMeta {
            i_format: 0,
            version: 0,
            layout: LAYOUT_FLAT_INLINE,
            mode: 0x41ED,
            nlink: 2,
            size,
            i_u: 0,
            i_ino: 36,
            uid: 0,
            gid: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            isize,
            xattr_isize,
            iloc,
        }
    }

    fn plain_meta(i_u: u32, size: u64) -> InodeMeta {
        InodeMeta {
            i_format: 0,
            version: 0,
            layout: LAYOUT_FLAT_PLAIN,
            mode: 0x41ED,
            nlink: 2,
            size,
            i_u,
            i_ino: 36,
            uid: 0,
            gid: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            isize: 32,
            xattr_isize: 0,
            iloc: 36 * 32,
        }
    }

    #[test]
    fn dirent_inline_size_zero_truncated_before_missing_dot() {
        // Inline directory with size 0 but data_off past image end must be
        // Truncated, not the later missing-dot InvalidStructure.
        let image = vec![0u8; 4096];
        let sb = sb_info();
        // iloc 1152 + isize 32 = 1184, xattr 0 => data_off 1184, image len 4096
        // With xattr_isize large enough to push data_off past image: use
        // xattr_isize 5000 => data_off 6184 > 4096 => Truncated
        let meta = inline_meta(1152, 32, 5000, 0);
        let err = read_dirents(&image, &sb, &meta).expect_err("must be truncated");
        assert!(
            matches!(err, ErofsError::Truncated { needed, have } if needed == 6184 && have == 4096),
            "want Truncated needed 6184 have 4096, got {err:?}"
        );
    }

    #[test]
    fn dirent_inline_data_off_overflow_is_invalid_structure() {
        let image = vec![0u8; 4096];
        let sb = sb_info();
        let meta = inline_meta(u64::MAX - 10, 20, 0, 10);
        let err = read_dirents(&image, &sb, &meta).expect_err("must be invalid structure");
        match err {
            ErofsError::InvalidStructure { detail } => {
                assert_eq!(detail, "flat inline data_off overflow");
            }
            other => panic!("want InvalidStructure flat inline data_off overflow, got {other:?}"),
        }
    }

    #[test]
    fn dirent_inline_end_truncated_via_saturating() {
        // data_off ok, but data_off + tail saturates beyond image => Truncated
        let image = vec![0u8; 4096];
        let sb = sb_info();
        // data_off = 1152+32=1184, tail = 3000 (size < one block) => end 4184 > 4096
        let meta = inline_meta(1152, 32, 0, 3000);
        let err = read_dirents(&image, &sb, &meta).expect_err("must be truncated");
        assert!(
            matches!(
                err,
                ErofsError::Truncated {
                    needed: 4184,
                    have: 4096
                }
            ),
            "want Truncated 4184/4096, got {err:?}"
        );
    }

    #[test]
    fn dirent_plain_overflow_details_are_original() {
        // Replaces source-text pinning: drive read_dirents with crafted
        // inputs and assert on returned error values.
        let image = vec![0u8; 4096];
        let sb = sb_info();
        let meta = inline_meta(u64::MAX - 10, 20, 0, 10);
        let err = read_dirents(&image, &sb, &meta).expect_err("must be inline overflow");
        match err {
            ErofsError::InvalidStructure { detail } => {
                assert_eq!(detail, "flat inline data_off overflow");
            }
            other => panic!("want inline overflow, got {other:?}"),
        }

        let image2 = vec![0u8; 8192];
        let meta2 = plain_meta(1, 5000);
        let err2 = read_dirents(&image2, &sb, &meta2).expect_err("must be truncated");
        assert!(
            matches!(
                err2,
                ErofsError::Truncated {
                    needed: 9096,
                    have: 8192
                }
            ),
            "want Truncated 9096/8192, got {err2:?}"
        );
    }

    #[test]
    fn dirent_plain_needed_truncated() {
        // Plain dir start+size saturating beyond image must be Truncated
        let image = vec![0u8; 8192];
        let sb = sb_info();
        // base 1 *4096 =4096, size 5000 => needed 9096 > 8192 => Truncated
        let meta = plain_meta(1, 5000);
        let err = read_dirents(&image, &sb, &meta).expect_err("must be truncated");
        assert!(
            matches!(
                err,
                ErofsError::Truncated {
                    needed: 9096,
                    have: 8192
                }
            ),
            "want Truncated 9096/8192, got {err:?}"
        );
    }

    #[test]
    fn whiteout_under_prefixed_walk_accepted() {
        use crate::emit::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec};
        use std::collections::BTreeMap;
        // Build a minimal deployment tree via emit: root with one file.
        let file = FileSpec::new(
            "hello".to_string(),
            0o644,
            0,
            0,
            BTreeMap::new(),
            FileContent::Bytes(b"hello-world".to_vec()),
        );
        let root = DirSpec::new(
            "/".to_string(),
            0o755,
            0,
            0,
            BTreeMap::new(),
            vec![EntrySpec::File(file)],
        );
        let spec = ImageSpec {
            prefix: "/".to_string(),
            root,
        };
        let image = crate::emit::emit(&spec).expect("emit");
        // Composefs path: walk with a deployment prefix (the prefix arm).
        // The file is stored as an overlay redirect; the resolver must return its backing bytes.
        let mut resolve = |p: &str| -> Result<Vec<u8>, std::io::Error> {
            if p.ends_with(".file") {
                Ok(b"hello-world".to_vec())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no backing for {p}"),
                ))
            }
        };
        let prefixed = "/ostree/deploy/default/deploy/abc.0";
        let tree_prefixed =
            walk(&image, prefixed, &mut resolve).expect("prefixed walk must accept whiteout");
        assert!(
            tree_prefixed
                .entries
                .contains_key(&format!("{prefixed}/hello")),
            "prefixed walk missing file"
        );
        // Whiteouts must be filtered, not present as entries.
        for path in tree_prefixed.entries.keys() {
            assert!(
                !path.ends_with("/00") && !is_hex_whiteout(path),
                "whiteout leaked into tree: {path}"
            );
        }
        // Un-prefixed form must keep existing behavior: walk with "/" also succeeds
        // and contains the file at "/hello" with whiteouts filtered.
        let tree_root =
            walk(&image, "/", &mut resolve).expect("un-prefixed walk must keep existing behavior");
        assert!(
            tree_root.entries.contains_key("/hello"),
            "un-prefixed walk missing file"
        );
        for path in tree_root.entries.keys() {
            assert!(
                !path.ends_with("/00") && !is_hex_whiteout(path),
                "whiteout leaked into un-prefixed tree: {path}"
            );
        }
    }

    fn is_hex_whiteout(path: &str) -> bool {
        // Whiteout paths are /xx where xx is 00..ff (two hex digits).
        if path.len() < 3 {
            return false;
        }
        let base = path.rsplit('/').next().unwrap_or("");
        base.len() == 2 && base.chars().all(|c| c.is_ascii_hexdigit())
    }

    fn craft_two_alias_compressed(original: &[u8]) -> Vec<u8> {
        // Build a single-file compressed image, then patch its dir block
        // to contain two aliases "a" and "b" pointing at the same nid.
        let mut img = craft_compressed_image(original, 0, false, false);
        // Root inode's dir block is at i_u (offset 16) in the root inode.
        let root_off = (FIRST_NID * 32) as usize;
        let dir_block =
            u32::from_le_bytes(img[root_off + 16..root_off + 20].try_into().unwrap()) as u64;
        let dir_size = u32::from_le_bytes(img[root_off + 8..root_off + 12].try_into().unwrap());
        // The single-file image has 3 dirents: ".", "..", "file" with size 43.
        // We will replace it with 4 dirents: ".", "..", "a", "b" (size 53).
        // The dir block currently holds the old dirents; we overwrite it.
        let block_size = BLOCK_SIZE as usize;
        let blk_off = dir_block as usize * block_size;
        // Clear old dir block.
        for b in img[blk_off..blk_off + block_size].iter_mut() {
            *b = 0;
        }
        let file_nid = 37u64;
        let names = [".", "..", "a", "b"];
        let mut nameoff = 12 * names.len();
        for (j, n) in names.iter().enumerate() {
            let nid = if *n == "a" || *n == "b" {
                file_nid
            } else {
                FIRST_NID
            };
            let ftype = if *n == "a" || *n == "b" { 1 } else { 2 };
            u64le(&mut img, blk_off + j * 12, nid);
            u16le(&mut img, blk_off + j * 12 + 8, nameoff as u16);
            img[blk_off + j * 12 + 10] = ftype;
            img[blk_off + nameoff..blk_off + nameoff + n.len()].copy_from_slice(n.as_bytes());
            nameoff += n.len();
        }
        // Update root inode's size to reflect new dir block contents.
        let new_dir_size = 12 * 4 + (1 + 2 + 1 + 1);
        img[root_off + 8..root_off + 12].copy_from_slice(&(new_dir_size as u32).to_le_bytes());
        let _ = dir_size; // suppress unused warning
        img
    }

    #[test]
    fn two_alias_compressed_shares_one_decode() {
        let original = b"shared content for alias test ".repeat(20);
        let img = craft_two_alias_compressed(&original);
        let mut resolve = |_: &str| -> Result<Vec<u8>, std::io::Error> {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no backing",
            ))
        };
        let tree = walk(&img, "/", &mut resolve).expect("walk with alias");
        let a = tree.entries.get("/a").expect("a missing");
        let b = tree.entries.get("/b").expect("b missing");
        assert_eq!(a.kind, EntryKind::RegularFile);
        assert_eq!(b.kind, EntryKind::RegularFile);
        assert_eq!(a.content.as_ref(), original.as_slice());
        assert_eq!(b.content.as_ref(), original.as_slice());
        // The two dirents share one nid, so their Arc pointers must be identical:
        // only one decode, one buffer retained.
        assert!(
            Arc::ptr_eq(&a.content, &b.content),
            "aliased dirents must share one Arc buffer"
        );
    }
}

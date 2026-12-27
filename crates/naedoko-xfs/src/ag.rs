//! Single-AG metadata emission with v5 CRCs.
//!
//! Ports `internal/disk/xfs_write.go:22-67` (`buildSuperBlock`) and
//! `69-376` (AG emission) plus `xfs_ag.go` encoders and
//! `xfs_layout.go:72-105` (`freeExtents`). Every block carries a v5
//! CRC-32C over the whole block with the CRC field zeroed, identical to
//! `xfs_format.go:28-39` `verifyCRC`.

use crate::XfsError;
use crate::format::{
    ABTB_MAGIC, ABTC_MAGIC, AGF_CRC_OFFSET, AGF_MAGIC, AGFL_CRC_OFFSET, AGFL_MAGIC, AGI_CRC_OFFSET,
    AGI_MAGIC, Agf, Agfl, Agi, BLOCK_SIZE, BTREE_CRC_OFFSET, IABT_MAGIC, INODES_PER_BLOCK,
    INODES_PER_CHUNK, LOG_BLOCKS, NULL_AGBLOCK, SUPER_MAGIC, SUPERBLOCK_CRC_OFFSET, Superblock,
};
use crate::plan::{Plan, xfs_log_start_rel};
use crate::spec::XfsSpec;
use zerocopy::{FromBytes, IntoBytes};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Size of a btree header in bytes (`xfs_ag.go:253`).
const BTREE_HEADER_LEN: usize = 56;

/// Maximum inode-btree records per 4 KiB leaf (`(4096-56)/16`).
const MAX_INOBT_REC: usize = (BLOCK_SIZE - BTREE_HEADER_LEN) / 16;

/// Maximum inode-btree keys per root (`(4096-56)/8`).
const MAX_INOBT_ROOT: usize = (BLOCK_SIZE - BTREE_HEADER_LEN) / 8;

/// Maximum free-space-btree records per 4 KiB leaf
/// (`(4096-56)/8`, 505): one `xfs_alloc_rec_t` is two `__be32`
/// fields, and `xfs_allocbt_maxrecs` derives the same bound from
/// `blocksize` and the 56-byte header.
const MAX_ALLOCBT_REC: usize = (BLOCK_SIZE - BTREE_HEADER_LEN) / 8;

/// `agblklog` for a single AG (`bits.Len(agblocks-1)`).
fn agblklog(agblocks: u32) -> u8 {
    if agblocks <= 1 {
        return 0;
    }
    // bits.Len for u32: 32 - leading_zeros(agblocks-1)
    let v = agblocks - 1;
    (32 - v.leading_zeros()) as u8
}

// ---------------------------------------------------------------------------
// Helpers for big/little endian puts
// ---------------------------------------------------------------------------

fn put_be16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_be32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
}
fn put_le32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------------------
// CRC helper: compute over block with CRC field zeroed
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Emitted AG image
// ---------------------------------------------------------------------------

/// All single-AG metadata blocks with their byte images.
///
/// Placement is implied: superblock at block 0 sector 0, AGF at sector
/// 1, AGI at sector 2, AGFL at sector 3, bnobt at agbno 1, cntbt at
/// agbno 2, inobt leaves at 3.. and root after them. Callers that write
/// to a [`naedoko_block::BlockDevice`] use the `agbno` values in
/// [`Self::inobt`] and the fixed 1/2 for the alloc btrees.
#[derive(Debug)]
pub struct AgImage {
    /// Primary superblock, 512 bytes at filesystem block 0.
    pub superblock: Vec<u8>,
    /// AGF, 512 bytes at AG sector 1 (offset 512 in block 0).
    pub agf: Vec<u8>,
    /// AGI, 512 bytes at AG sector 2.
    pub agi: Vec<u8>,
    /// AGFL, 512 bytes at AG sector 3.
    pub agfl: Vec<u8>,
    /// BNOBT leaf, 4096 bytes at agbno 1.
    pub bnobt: Vec<u8>,
    /// CNTBT leaf, 4096 bytes at agbno 2.
    pub cntbt: Vec<u8>,
    /// Inode btree blocks: each `(agbno, bytes)` where bytes is 4096.
    pub inobt: Vec<(u32, Vec<u8>)>,
}

// ---------------------------------------------------------------------------
// Public builders
// ---------------------------------------------------------------------------

/// Builds the superblock for `spec`/`plan`.
///
/// Mirrors `xfs_write.go:22-67` `buildSuperBlock`.
pub fn build_superblock(spec: &XfsSpec, plan: &Plan) -> Result<Vec<u8>, XfsError> {
    let dblocks = spec.size / BLOCK_SIZE as u64;
    if dblocks == 0 {
        return Err(XfsError::InvalidGeometry {
            detail: "size must be positive".to_string(),
        });
    }
    if dblocks > u64::from(u32::MAX) {
        return Err(XfsError::InvalidGeometry {
            detail: format!("dblocks {dblocks} exceeds u32"),
        });
    }
    let agblocks = dblocks as u32;
    let agblklog_val = agblklog(agblocks);

    // log start: signed arithmetic check already done in plan, but recompute for superblock
    let log_rel = xfs_log_start_rel(dblocks);
    if log_rel < 16 {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "xfs image too small: {dblocks} blocks; log at {log_rel} inside reserved 16 blocks"
            ),
        });
    }
    let log_start = log_rel as u64;

    // icount / ifree / fdblocks from plan
    let (icount, ifree) = icount_ifree(plan)?;

    let free_extents = plan.alloc.free_extents();
    let mut fdblocks: u64 = 0;
    for r in &free_extents {
        fdblocks = fdblocks
            .checked_add(r[1] - r[0])
            .ok_or(XfsError::InvalidGeometry {
                detail: "fdblocks overflow".to_string(),
            })?;
    }

    // Build struct
    let sb = Superblock {
        magic: zerocopy::byteorder::big_endian::U32::new(SUPER_MAGIC),
        blocksize: zerocopy::byteorder::big_endian::U32::new(BLOCK_SIZE as u32),
        dblocks: zerocopy::byteorder::big_endian::U64::new(dblocks),
        rblocks: zerocopy::byteorder::big_endian::U64::new(0),
        rextents: zerocopy::byteorder::big_endian::U64::new(0),
        uuid: *spec.uuid.as_bytes(),
        logstart: zerocopy::byteorder::big_endian::U64::new(log_start),
        rootino: zerocopy::byteorder::big_endian::U64::new(128),
        rbmino: zerocopy::byteorder::big_endian::U64::new(129),
        rsumino: zerocopy::byteorder::big_endian::U64::new(130),
        rextsize: zerocopy::byteorder::big_endian::U32::new(1),
        agblocks: zerocopy::byteorder::big_endian::U32::new(agblocks),
        agcount: zerocopy::byteorder::big_endian::U32::new(1),
        rbmblocks: zerocopy::byteorder::big_endian::U32::new(0),
        logblocks: zerocopy::byteorder::big_endian::U32::new(LOG_BLOCKS),
        versionnum: zerocopy::byteorder::big_endian::U16::new(0xb4b5),
        sectsize: zerocopy::byteorder::big_endian::U16::new(512),
        inodesize: zerocopy::byteorder::big_endian::U16::new(512),
        inopb: zerocopy::byteorder::big_endian::U16::new(8),
        fname: {
            let mut f = [0u8; 12];
            f[..6].copy_from_slice(b"rootfs");
            f
        },
        blocklog: 12,
        sectlog: 9,
        inodelog: 9,
        inopblog: 3,
        agblklog: agblklog_val,
        rextslog: 0,
        inprogress: 0,
        imaxpct: 25,
        icount: zerocopy::byteorder::big_endian::U64::new(icount),
        ifree: zerocopy::byteorder::big_endian::U64::new(ifree),
        fdblocks: zerocopy::byteorder::big_endian::U64::new(fdblocks),
        frextents: zerocopy::byteorder::big_endian::U64::new(0),
        uquotino: zerocopy::byteorder::big_endian::U64::new(!0u64),
        gquotino: zerocopy::byteorder::big_endian::U64::new(!0u64),
        qflags: zerocopy::byteorder::big_endian::U16::new(0),
        flags: 0,
        shared_vn: 0,
        inoalign: zerocopy::byteorder::big_endian::U32::new(4),
        unit: zerocopy::byteorder::big_endian::U32::new(0),
        width: zerocopy::byteorder::big_endian::U32::new(0),
        dirblklog: 0,
        logsectlog: 0,
        logsectsize: zerocopy::byteorder::big_endian::U16::new(0),
        logsunit: zerocopy::byteorder::big_endian::U32::new(1),
        features2: zerocopy::byteorder::big_endian::U32::new(0x18a),
        badfeatures2: zerocopy::byteorder::big_endian::U32::new(0x18a),
        features_compat: zerocopy::byteorder::big_endian::U32::new(0),
        features_rocompat: zerocopy::byteorder::big_endian::U32::new(0),
        features_incompat: zerocopy::byteorder::big_endian::U32::new(0x1),
        features_logincompat: zerocopy::byteorder::big_endian::U32::new(0),
        crc: zerocopy::byteorder::little_endian::U32::new(0),
        spinoalign: zerocopy::byteorder::big_endian::U32::new(0),
        pquotino: zerocopy::byteorder::big_endian::U64::new(!0u64),
        lsn: zerocopy::byteorder::big_endian::U64::new(0),
        metauuid: [0u8; 16],
        metadirino: zerocopy::byteorder::big_endian::U64::new(0),
        rgcount: zerocopy::byteorder::big_endian::U32::new(0),
        rgextents: zerocopy::byteorder::big_endian::U32::new(0),
        rgblklog: 0,
        _pad_0x119: [0u8; 7],
        rtstart: zerocopy::byteorder::big_endian::U64::new(0),
        rtreserved: zerocopy::byteorder::big_endian::U64::new(0),
        _pad_tail: [0u8; 208],
    };

    let mut raw = [0u8; 512];
    raw.copy_from_slice(sb.as_bytes());
    // zero CRC window already zero
    let crc = crate::format::crc32c(&raw);
    put_le32(&mut raw, SUPERBLOCK_CRC_OFFSET, crc);
    Ok(raw.to_vec())
}

/// Builds AGF for the single AG.
///
/// Mirrors `xfs_write.go:335-348`.
pub fn build_agf(plan: &Plan, uuid: uuid::Uuid) -> Result<Vec<u8>, XfsError> {
    let dblocks = plan.alloc.dblocks;
    if dblocks > u64::from(u32::MAX) {
        return Err(XfsError::InvalidGeometry {
            detail: format!("dblocks {dblocks} exceeds u32"),
        });
    }
    let free_extents = plan.alloc.free_extents();
    let mut fdblocks: u64 = 0;
    let mut longest: u64 = 0;
    for r in &free_extents {
        let len = r[1] - r[0];
        fdblocks = fdblocks.checked_add(len).ok_or(XfsError::InvalidGeometry {
            detail: "fdblocks overflow".to_string(),
        })?;
        if len > longest {
            longest = len;
        }
    }
    if fdblocks > u64::from(u32::MAX) || longest > u64::from(u32::MAX) {
        return Err(XfsError::InvalidGeometry {
            detail: "freeblks/longest overflow u32".to_string(),
        });
    }

    let agf = Agf {
        magic: zerocopy::byteorder::big_endian::U32::new(AGF_MAGIC),
        versionnum: zerocopy::byteorder::big_endian::U32::new(1),
        seqno: zerocopy::byteorder::big_endian::U32::new(0),
        length: zerocopy::byteorder::big_endian::U32::new(dblocks as u32),
        bno_root: zerocopy::byteorder::big_endian::U32::new(1),
        cnt_root: zerocopy::byteorder::big_endian::U32::new(2),
        rmap_root: zerocopy::byteorder::big_endian::U32::new(NULL_AGBLOCK),
        bno_level: zerocopy::byteorder::big_endian::U32::new(1),
        cnt_level: zerocopy::byteorder::big_endian::U32::new(1),
        rmap_level: zerocopy::byteorder::big_endian::U32::new(0),
        flfirst: zerocopy::byteorder::big_endian::U32::new(1),
        fllast: zerocopy::byteorder::big_endian::U32::new(0),
        flcount: zerocopy::byteorder::big_endian::U32::new(0),
        freeblks: zerocopy::byteorder::big_endian::U32::new(fdblocks as u32),
        longest: zerocopy::byteorder::big_endian::U32::new(longest as u32),
        btreeblks: zerocopy::byteorder::big_endian::U32::new(0),
        uuid: *uuid.as_bytes(),
        rmap_blocks: zerocopy::byteorder::big_endian::U32::new(0),
        refcount_blocks: zerocopy::byteorder::big_endian::U32::new(0),
        refcount_root: zerocopy::byteorder::big_endian::U32::new(NULL_AGBLOCK),
        refcount_level: zerocopy::byteorder::big_endian::U32::new(0),
        _pad_0x60: [0u8; 112],
        lsn: zerocopy::byteorder::big_endian::U64::new(0),
        crc: zerocopy::byteorder::little_endian::U32::new(0),
        _pad_tail: [0u8; 292],
    };

    let mut raw = [0u8; 512];
    raw.copy_from_slice(agf.as_bytes());
    let crc = crate::format::crc32c(&raw);
    put_le32(&mut raw, AGF_CRC_OFFSET, crc);
    Ok(raw.to_vec())
}

/// Builds AGI for the single AG.
///
/// Mirrors `xfs_write.go:349-357` plus inobt level/root math.
pub fn build_agi(plan: &Plan, uuid: uuid::Uuid) -> Result<Vec<u8>, XfsError> {
    let dblocks = plan.alloc.dblocks;
    if dblocks > u64::from(u32::MAX) {
        return Err(XfsError::InvalidGeometry {
            detail: format!("dblocks {dblocks} exceeds u32"),
        });
    }
    let chunks_needed = plan.chunks_needed;
    let (icount, ifree) = icount_ifree(plan)?;

    // inobt params
    // Invariant: MIN_DATABLOCKS guarantees at least one chunk (nrecs>=1); the n_leaf==0 fallback is defensive.
    let nrecs = chunks_needed as usize;
    let max_rec = MAX_INOBT_REC;
    let mut n_leaf = nrecs.div_ceil(max_rec);
    if n_leaf == 0 {
        n_leaf = 1;
    }
    let inobt_level: u32 = if n_leaf > 1 { 2 } else { 1 };
    let num_inode_blocks: u32 = if n_leaf > 1 {
        (n_leaf as u32) + 1
    } else {
        n_leaf as u32
    };
    if num_inode_blocks > 13 {
        return Err(XfsError::NoSpace {
            detail: format!(
                "too many inodes for inode btree metadata ({} chunks)",
                chunks_needed
            ),
        });
    }
    let inobt_root = 3 + num_inode_blocks - 1;

    let unlinked = [zerocopy::byteorder::big_endian::U32::new(NULL_AGBLOCK); 64];

    let agi = Agi {
        magic: zerocopy::byteorder::big_endian::U32::new(AGI_MAGIC),
        versionnum: zerocopy::byteorder::big_endian::U32::new(1),
        seqno: zerocopy::byteorder::big_endian::U32::new(0),
        length: zerocopy::byteorder::big_endian::U32::new(dblocks as u32),
        count: zerocopy::byteorder::big_endian::U32::new(icount as u32),
        root: zerocopy::byteorder::big_endian::U32::new(inobt_root),
        level: zerocopy::byteorder::big_endian::U32::new(inobt_level),
        freecount: zerocopy::byteorder::big_endian::U32::new(ifree as u32),
        newino: zerocopy::byteorder::big_endian::U32::new(128),
        dirino: zerocopy::byteorder::big_endian::U32::new(NULL_AGBLOCK),
        unlinked,
        uuid: *uuid.as_bytes(),
        crc: zerocopy::byteorder::little_endian::U32::new(0),
        _pad_0x13c: [0u8; 4],
        lsn: zerocopy::byteorder::big_endian::U64::new(0),
        free_root: zerocopy::byteorder::big_endian::U32::new(NULL_AGBLOCK),
        free_level: zerocopy::byteorder::big_endian::U32::new(0),
        iblocks: zerocopy::byteorder::big_endian::U32::new(num_inode_blocks),
        fblocks: zerocopy::byteorder::big_endian::U32::new(0),
        _pad_tail: [0u8; 168],
    };

    let mut raw = [0u8; 512];
    raw.copy_from_slice(agi.as_bytes());
    let crc = crate::format::crc32c(&raw);
    put_le32(&mut raw, AGI_CRC_OFFSET, crc);
    Ok(raw.to_vec())
}

/// Builds AGFL for the single AG.
///
/// Mirrors `xfs_write.go:358-362`.
pub fn build_agfl(uuid: uuid::Uuid) -> Vec<u8> {
    let agfl = Agfl {
        magic: zerocopy::byteorder::big_endian::U32::new(AGFL_MAGIC),
        seqno: zerocopy::byteorder::big_endian::U32::new(0),
        uuid: *uuid.as_bytes(),
        lsn: zerocopy::byteorder::big_endian::U64::new(0),
        crc: zerocopy::byteorder::little_endian::U32::new(0),
        bno: [zerocopy::byteorder::big_endian::U32::new(NULL_AGBLOCK); 119],
    };
    let mut raw = [0u8; 512];
    raw.copy_from_slice(agfl.as_bytes());
    let crc = crate::format::crc32c(&raw);
    put_le32(&mut raw, AGFL_CRC_OFFSET, crc);
    raw.to_vec()
}

// ---------------------------------------------------------------------------
// Btree helpers
// ---------------------------------------------------------------------------

/// Computes `(icount, ifree)` for the plan, guarding the arithmetic
/// both AG-header builders share (`xfs_write.go:100-105`).
///
/// distinct = the plan's entry inodes plus the synthetic inode 129/130
/// when the plan does not assign them. The plan guarantees 129/130 are
/// never assigned and distinct stays inside `chunks_needed * 64`, but
/// the guard keeps emission robust if the invariant changes: an
/// unchecked `icount - distinct` would wrap in release builds.
fn icount_ifree(plan: &Plan) -> Result<(u64, u64), XfsError> {
    let icount = plan
        .chunks_needed
        .checked_mul(INODES_PER_CHUNK as u64)
        .ok_or(XfsError::InvalidGeometry {
            detail: "icount overflow".to_string(),
        })?;
    let mut distinct = plan.by_ino.len() as u64;
    if !plan.by_ino.contains_key(&129) {
        distinct = distinct.checked_add(1).ok_or(XfsError::InvalidGeometry {
            detail: "distinct overflow".to_string(),
        })?;
    }
    if !plan.by_ino.contains_key(&130) {
        distinct = distinct.checked_add(1).ok_or(XfsError::InvalidGeometry {
            detail: "distinct overflow".to_string(),
        })?;
    }
    if distinct > icount {
        return Err(XfsError::InvalidGeometry {
            detail: format!("distinct inodes {distinct} exceeds icount {icount}"),
        });
    }
    Ok((icount, icount - distinct))
}

/// Encodes a 4 KiB v5 btree block with the given header and record writer.
///
/// Mirrors `xfs_ag.go:257-273`.
#[allow(clippy::too_many_arguments)]
fn encode_btree_block_v5(
    magic: u32,
    level: u16,
    nrecs: usize,
    leftsib: u32,
    rightsib: u32,
    block: u64,
    owner: u32,
    uuid: uuid::Uuid,
    rec_write: impl FnOnce(&mut [u8]),
) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK_SIZE];
    put_be32(&mut b, 0x00, magic);
    put_be16(&mut b, 0x04, level);
    put_be16(&mut b, 0x06, nrecs as u16);
    put_be32(&mut b, 0x08, leftsib);
    put_be32(&mut b, 0x0c, rightsib);
    put_be64(&mut b, 0x10, block);
    put_be64(&mut b, 0x18, 0); // LSN
    b[0x20..0x30].copy_from_slice(uuid.as_bytes());
    put_be32(&mut b, 0x30, owner);
    // crc at `BTREE_CRC_OFFSET` stays zero for now
    rec_write(&mut b[BTREE_HEADER_LEN..]);
    let crc = crate::format::crc32c(&b);
    put_le32(&mut b, BTREE_CRC_OFFSET, crc);
    b
}

/// Builds BNOBT leaf at agbno 1.
///
/// Mirrors `xfs_write.go:255-259`.
pub fn build_bnobt(plan: &Plan, uuid: uuid::Uuid) -> Result<Vec<u8>, XfsError> {
    let free_extents = plan.alloc.free_extents();
    let n = free_extents.len();
    if n > MAX_ALLOCBT_REC {
        return Err(XfsError::NoSpace {
            detail: format!(
                "bnobt holds {n} free-space records; one 4096-byte leaf holds at most {MAX_ALLOCBT_REC}"
            ),
        });
    }
    let block = 8u64;
    let b = encode_btree_block_v5(
        ABTB_MAGIC,
        0,
        n,
        NULL_AGBLOCK,
        NULL_AGBLOCK,
        block,
        0,
        uuid,
        |dst| {
            for (i, r) in free_extents.iter().enumerate() {
                let start = r[0] as u32;
                let count = (r[1] - r[0]) as u32;
                put_be32(dst, i * 8, start);
                put_be32(dst, i * 8 + 4, count);
            }
        },
    );
    Ok(b)
}

/// Builds CNTBT leaf at agbno 2.
///
/// Mirrors `xfs_write.go:260-272`.
pub fn build_cntbt(plan: &Plan, uuid: uuid::Uuid) -> Result<Vec<u8>, XfsError> {
    let mut cnt_recs = plan.alloc.free_extents();
    // sort by (length, startblock)
    cnt_recs.sort_by(|a, b| {
        let la = a[1] - a[0];
        let lb = b[1] - b[0];
        la.cmp(&lb).then_with(|| a[0].cmp(&b[0]))
    });
    let n = cnt_recs.len();
    if n > MAX_ALLOCBT_REC {
        return Err(XfsError::NoSpace {
            detail: format!(
                "cntbt holds {n} free-space records; one 4096-byte leaf holds at most {MAX_ALLOCBT_REC}"
            ),
        });
    }
    let block = 16u64;
    let b = encode_btree_block_v5(
        ABTC_MAGIC,
        0,
        n,
        NULL_AGBLOCK,
        NULL_AGBLOCK,
        block,
        0,
        uuid,
        |dst| {
            for (i, r) in cnt_recs.iter().enumerate() {
                let start = r[0] as u32;
                let count = (r[1] - r[0]) as u32;
                put_be32(dst, i * 8, start);
                put_be32(dst, i * 8 + 4, count);
            }
        },
    );
    Ok(b)
}

/// One inobt record: (startino, freecount, holemask).
#[derive(Debug, Clone, Copy)]
struct InobtRec {
    startino: u32,
    freecount: u32,
    mask: u64,
}

/// Computes inobt records for `plan`.
///
/// Mirrors `xfs_write.go:196-209`.
fn inobt_recs(plan: &Plan) -> Vec<InobtRec> {
    // distinct set includes 129,130 plus plan.by_ino keys
    use std::collections::BTreeSet;
    let mut distinct: BTreeSet<u64> = BTreeSet::new();
    distinct.insert(129);
    distinct.insert(130);
    for ino in plan.by_ino.keys() {
        distinct.insert(*ino);
    }
    let chunks_needed = plan.chunks_needed;
    let mut recs = Vec::with_capacity(chunks_needed as usize);
    for c in 0..chunks_needed {
        let chunk_agbno = 16 + c * 8;
        let startino = (chunk_agbno * INODES_PER_BLOCK as u64) as u32;
        let mut mask: u64 = 0;
        let mut freecount: u32 = 0;
        for slot in 0..INODES_PER_CHUNK as u64 {
            let ino = 128 + c * INODES_PER_CHUNK as u64 + slot;
            if !distinct.contains(&ino) {
                mask |= 1u64 << slot;
                freecount += 1;
            }
        }
        recs.push(InobtRec {
            startino,
            freecount,
            mask,
        });
    }
    recs
}

/// Builds inode btree blocks (leaves and optional root).
///
/// Mirrors `xfs_write.go:280-328`.
pub fn build_inobt(plan: &Plan, uuid: uuid::Uuid) -> Result<Vec<(u32, Vec<u8>)>, XfsError> {
    let recs = inobt_recs(plan);
    let max_rec = MAX_INOBT_REC;
    // Invariant: MIN_DATABLOCKS guarantees at least one chunk (nrecs>=1); the n_leaf==0 fallback is defensive.
    let mut n_leaf = recs.len().div_ceil(max_rec);
    if n_leaf == 0 {
        n_leaf = 1;
    }
    let num_inode_blocks: u32 = if n_leaf > 1 {
        n_leaf as u32 + 1
    } else {
        n_leaf as u32
    };
    if num_inode_blocks > 13 {
        return Err(XfsError::NoSpace {
            detail: format!(
                "too many inodes for inode btree metadata ({} chunks)",
                plan.chunks_needed
            ),
        });
    }
    let _inobt_root = 3 + num_inode_blocks - 1;

    let mut out = Vec::new();

    // Leaves: agbno 3 .. 3+n_leaf-1
    for b in 0..n_leaf {
        let lo = b * max_rec;
        let hi = (lo + max_rec).min(recs.len());
        let slice = &recs[lo..hi];
        let left = if b > 0 {
            (3 + b - 1) as u32
        } else {
            NULL_AGBLOCK
        };
        let right = if b + 1 < n_leaf {
            (3 + b + 1) as u32
        } else {
            NULL_AGBLOCK
        };
        let agbno = (3 + b) as u32;
        let block = agbno as u64 * 8;
        let blk = encode_btree_block_v5(
            IABT_MAGIC,
            0,
            slice.len(),
            left,
            right,
            block,
            0,
            uuid,
            |dst| {
                for (i, r) in slice.iter().enumerate() {
                    put_be32(dst, i * 16, r.startino);
                    put_be32(dst, i * 16 + 4, r.freecount);
                    put_be64(dst, i * 16 + 8, r.mask);
                }
            },
        );
        out.push((agbno, blk));
    }

    if n_leaf > 1 {
        // root at _inobt_root
        let root_agbno = (3 + n_leaf) as u32;
        let block = root_agbno as u64 * 8;
        // keys and ptrs
        let mut keys = Vec::with_capacity(n_leaf);
        let mut ptrs = Vec::with_capacity(n_leaf);
        for b in 0..n_leaf {
            let idx = b * max_rec;
            keys.push(recs[idx].startino);
            ptrs.push((3 + b) as u32);
        }
        let n = keys.len();
        let blk = encode_btree_block_v5(
            IABT_MAGIC,
            1,
            n,
            NULL_AGBLOCK,
            NULL_AGBLOCK,
            block,
            0,
            uuid,
            |dst| {
                // keys at 0..n*4
                for (i, k) in keys.iter().enumerate() {
                    put_be32(dst, i * 4, *k);
                }
                // ptrs at max_rec*4
                let ptr_base = MAX_INOBT_ROOT * 4;
                for (i, p) in ptrs.iter().enumerate() {
                    put_be32(dst, ptr_base + i * 4, *p);
                }
            },
        );
        out.push((root_agbno, blk));
    }

    Ok(out)
}

/// Emits the full single-AG metadata.
///
/// Convenience wrapper that builds all headers and btrees.
pub fn emit_ag(spec: &XfsSpec, plan: &Plan) -> Result<AgImage, XfsError> {
    let superblock = build_superblock(spec, plan)?;
    let uuid = spec.uuid;
    let agf = build_agf(plan, uuid)?;
    let agi = build_agi(plan, uuid)?;
    let agfl = build_agfl(uuid);
    let bnobt = build_bnobt(plan, uuid)?;
    let cntbt = build_cntbt(plan, uuid)?;
    let inobt = build_inobt(plan, uuid)?;

    Ok(AgImage {
        superblock,
        agf,
        agi,
        agfl,
        bnobt,
        cntbt,
        inobt,
    })
}

// ---------------------------------------------------------------------------
// AGFL validation (mirrors xfs_verify.go:232-262)
// ---------------------------------------------------------------------------

/// Validates AGFL freelist state.
///
/// Ports `xfs_verify.go:232-262` `checkAGFL`. Returns an error whose
/// message contains `"agfl"` on failure, matching the Go verifier's
/// `TestXFSImageRejectsInconsistentAGFL` expectations.
pub fn check_agfl(agf: &Agf, agfl: &Agfl, ag_len: u32) -> Result<(), XfsError> {
    let flfirst = agf.flfirst.get();
    let fllast = agf.fllast.get();
    let flcount = agf.flcount.get();
    let agfl_size = agfl.bno.len() as u32; // 119

    if flfirst >= agfl_size || fllast >= agfl_size || flcount > agfl_size {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "agfl freelist state flfirst={} fllast={} flcount={} exceeds the {}-entry array",
                flfirst, fllast, flcount, agfl_size
            ),
        });
    }

    let active = if flcount == 0 {
        0
    } else if fllast >= flfirst {
        fllast - flfirst + 1
    } else {
        agfl_size - flfirst + fllast + 1
    };

    if active != flcount {
        return Err(XfsError::InvalidGeometry {
            detail: format!(
                "agfl freelist state is inconsistent: flfirst={} fllast={} gives {} active entries but flcount={}",
                flfirst, fllast, active, flcount
            ),
        });
    }

    for (i, bno) in agfl.bno.iter().enumerate() {
        let v = bno.get();
        if v == NULL_AGBLOCK {
            continue;
        }
        if v >= ag_len {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "agfl entry {} = block {}, out of range for {} ag blocks",
                    i, v, ag_len
                ),
            });
        }
    }

    Ok(())
}

/// Validates AGFL bytes (CRC already verified by caller).
///
/// Helper for tests that start from raw 512-byte buffers.
pub fn check_agfl_bytes(agf_bytes: &[u8], agfl_bytes: &[u8], ag_len: u32) -> Result<(), XfsError> {
    if agf_bytes.len() < 512 {
        return Err(XfsError::Truncated {
            needed: 512,
            have: agf_bytes.len() as u64,
        });
    }
    if agfl_bytes.len() < 512 {
        return Err(XfsError::Truncated {
            needed: 512,
            have: agfl_bytes.len() as u64,
        });
    }
    let agf = Agf::read_from_bytes(&agf_bytes[..512]).map_err(|_| XfsError::InvalidGeometry {
        detail: "agf decode failed".to_string(),
    })?;
    let agfl =
        Agfl::read_from_bytes(&agfl_bytes[..512]).map_err(|_| XfsError::InvalidGeometry {
            detail: "agfl decode failed".to_string(),
        })?;
    check_agfl(&agf, &agfl, ag_len)
}

// ---------------------------------------------------------------------------
// Tests — ports of Go xfs_test.go AGFL + AG header assertions
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::format::{Agf, Agfl, Agi, BtreeHeader, Superblock};
    use crate::plan::plan;
    use crate::spec::{DirSpec, EntrySpec, FileSpec, XfsSpec};
    use zerocopy::FromBytes;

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

    fn decode_sb(b: &[u8]) -> Superblock {
        Superblock::read_from_bytes(&b[..512]).expect("decode sb")
    }
    fn decode_agf(b: &[u8]) -> Agf {
        Agf::read_from_bytes(&b[..512]).expect("decode agf")
    }
    fn decode_agi(b: &[u8]) -> Agi {
        Agi::read_from_bytes(&b[..512]).expect("decode agi")
    }
    fn decode_agfl(b: &[u8]) -> Agfl {
        Agfl::read_from_bytes(&b[..512]).expect("decode agfl")
    }

    fn verify_crc(bytes: &[u8], off: usize) -> bool {
        let stored = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let mut zeroed = bytes.to_vec();
        zeroed[off..off + 4].copy_from_slice(&[0, 0, 0, 0]);
        crate::format::crc32c(&zeroed) == stored
    }

    // ---- AGFL conformant -------------------------------------------------

    /// Ports `TestXFSImageAGFLConformant` (:653).
    ///
    /// The AGF freelist state must match the kernel's own AG initializer
    /// (`xfs_agfblock_init`): `flfirst=1`, `fllast=0`, `flcount=0`, and
    /// every AGFL entry `NULLAGBLOCK`.
    #[test]
    fn agfl_conformant() {
        let spec = basic_spec();
        let p = plan(&spec).expect("plan");
        let ag = emit_ag(&spec, &p).expect("emit");

        // CRC windows exact
        assert!(
            verify_crc(&ag.superblock, SUPERBLOCK_CRC_OFFSET),
            "superblock CRC"
        );
        assert!(verify_crc(&ag.agf, AGF_CRC_OFFSET), "agf CRC");
        assert!(verify_crc(&ag.agi, AGI_CRC_OFFSET), "agi CRC");
        assert!(verify_crc(&ag.agfl, AGFL_CRC_OFFSET), "agfl CRC");
        assert!(verify_crc(&ag.bnobt, BTREE_CRC_OFFSET), "bnobt CRC");
        assert!(verify_crc(&ag.cntbt, BTREE_CRC_OFFSET), "cntbt CRC");
        for (_, b) in &ag.inobt {
            assert!(verify_crc(b, BTREE_CRC_OFFSET), "inobt CRC");
        }

        let agf = decode_agf(&ag.agf);
        assert_eq!(
            agf.flfirst.get(),
            1,
            "agf flfirst must be 1 (kernel initializer)"
        );
        assert_eq!(agf.fllast.get(), 0, "agf fllast must be 0");
        assert_eq!(agf.flcount.get(), 0, "agf flcount must be 0");

        let agfl = decode_agfl(&ag.agfl);
        for (i, bno) in agfl.bno.iter().enumerate() {
            assert_eq!(
                bno.get(),
                NULL_AGBLOCK,
                "agfl entry {i} must be NULLAGBLOCK in a fresh image"
            );
        }

        // Also check check_agfl passes on valid image
        let ag_len = decode_sb(&ag.superblock).agblocks.get();
        check_agfl(&agf, &agfl, ag_len).expect("valid agfl must pass");
    }

    // ---- AGFL inconsistent pair -------------------------------------------

    /// Ports `TestXFSImageRejectsInconsistentAGFL` (:678).
    ///
    /// The verifier must reject an AGF whose freelist state trips the
    /// kernel's `xfs_agfl_needs_reset` rule, and an AGFL entry outside
    /// the allocation group. The kernel keeps such a filesystem online
    /// with a warning and a leak; the verifier must catch it before
    /// any kernel does. Emission-side the test constructs the
    /// inconsistency the task-7 reader will catch.
    #[test]
    fn agfl_rejects_inconsistent() {
        let spec = basic_spec();
        let p = plan(&spec).expect("plan");
        let ag = emit_ag(&spec, &p).expect("emit");
        let ag_len = decode_sb(&ag.superblock).agblocks.get();

        // Baseline valid
        {
            let agf = decode_agf(&ag.agf);
            let agfl = decode_agfl(&ag.agfl);
            check_agfl(&agf, &agfl, ag_len).expect("baseline must pass");
        }

        // Inconsistent state: flcount=4 with flfirst=1, fllast=0 wraps and yields 119 active, not 4
        {
            let mut agf_raw = ag.agf.clone();
            // decode, mutate, re-encode with correct CRC
            let mut agf = decode_agf(&agf_raw);
            agf.flcount = zerocopy::byteorder::big_endian::U32::new(4);
            // re-encode manually via struct -> raw + CRC
            let mut raw = [0u8; 512];
            raw.copy_from_slice(agf.as_bytes());
            // CRC is at 0xd8, need to zero? agf.as_bytes() has crc zero? we set it zero previously, but mutate kept old CRC
            // Ensure CRC field zero before compute
            raw[AGF_CRC_OFFSET..AGF_CRC_OFFSET + 4].copy_from_slice(&[0, 0, 0, 0]);
            let crc = crate::format::crc32c(&raw);
            raw[AGF_CRC_OFFSET..AGF_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
            agf_raw = raw.to_vec();

            let agf2 = decode_agf(&agf_raw);
            let agfl = decode_agfl(&ag.agfl);
            let err = check_agfl(&agf2, &agfl, ag_len).expect_err("inconsistent flcount must fail");
            let msg = err.to_string().to_ascii_lowercase();
            assert!(
                msg.contains("agfl"),
                "inconsistent agfl error must mention agfl, got: {msg}"
            );
        }

        // Out-of-range entry: block past end of AG
        {
            let mut agfl_raw = ag.agfl.clone();
            let mut agfl = decode_agfl(&agfl_raw);
            agfl.bno[0] = zerocopy::byteorder::big_endian::U32::new(0x7fff_fff0);
            let mut raw = [0u8; 512];
            raw.copy_from_slice(agfl.as_bytes());
            raw[AGFL_CRC_OFFSET..AGFL_CRC_OFFSET + 4].copy_from_slice(&[0, 0, 0, 0]);
            let crc = crate::format::crc32c(&raw);
            raw[AGFL_CRC_OFFSET..AGFL_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
            agfl_raw = raw.to_vec();

            let agf = decode_agf(&ag.agf);
            let agfl2 = decode_agfl(&agfl_raw);
            let err = check_agfl(&agf, &agfl2, ag_len).expect_err("out-of-range agfl must fail");
            let msg = err.to_string().to_ascii_lowercase();
            assert!(
                msg.contains("agfl entry"),
                "out-of-range error must mention agfl entry, got: {msg}"
            );
        }
    }

    // ---- Superblock feature bits ------------------------------------------

    /// Ports `TestXFSImageFeatureBits` (:156) superblock assertions.
    ///
    /// The superblock must carry the pinned v5 feature set and geometry.
    #[test]
    fn superblock_feature_bits() {
        let spec = basic_spec();
        let p = plan(&spec).expect("plan");
        let sb_bytes = build_superblock(&spec, &p).expect("sb");
        let sb = decode_sb(&sb_bytes);

        assert_eq!(sb.magic.get(), SUPER_MAGIC, "sb magic XFSB");
        assert_eq!(sb.blocksize.get(), 4096, "blocksize 4096");
        assert_eq!(sb.sectsize.get(), 512, "sectsize 512");
        assert_eq!(sb.inodesize.get(), 512, "inodesize 512");
        assert_eq!(sb.inopb.get(), 8, "inopb 8");
        assert_eq!(sb.blocklog, 12, "blocklog 12");
        assert_eq!(sb.sectlog, 9, "sectlog 9");
        assert_eq!(sb.inodelog, 9, "inodelog 9");
        assert_eq!(sb.inopblog, 3, "inopblog 3");
        assert_eq!(sb.rootino.get(), 128, "rootino 128");
        assert_eq!(sb.rbmino.get(), 129, "rbmino 129");
        assert_eq!(sb.rsumino.get(), 130, "rsumino 130");
        assert_eq!(sb.versionnum.get() & 0x000f, 5, "version low bits 5 (v5)");
        assert_ne!(
            sb.versionnum.get() & 0x8000,
            0,
            "MOREBITSBIT set (features2 in use)"
        );
        assert_eq!(
            sb.features2.get(),
            0x18a,
            "features2 0x18a (CRCBIT|ATTR2|PROJID32|LAZYSBCOUNT)"
        );
        assert_eq!(
            sb.badfeatures2.get(),
            sb.features2.get(),
            "badfeatures2 == features2"
        );
        assert_eq!(
            sb.features_incompat.get(),
            0x1,
            "features_incompat 0x1 (FTYPE)"
        );
        assert_eq!(
            sb.features_rocompat.get(),
            0,
            "rocompat 0 (no finobt/rmapbt/reflink)"
        );
        assert_eq!(sb.features_compat.get(), 0, "compat 0");
        assert_eq!(sb.features_logincompat.get(), 0, "logincompat 0");
        assert_eq!(sb.agcount.get(), 1, "agcount 1 (single AG)");
        assert_eq!(
            sb.agblocks.get() as u64,
            sb.dblocks.get(),
            "agblocks == dblocks (single AG spans disk)"
        );
        assert_ne!(sb.logstart.get(), 0, "logstart nonzero");
        assert_ne!(sb.logblocks.get(), 0, "logblocks nonzero");
        assert_eq!(sb.lsn.get(), 0, "lsn 0");
        assert_eq!(sb.inprogress, 0, "inprogress 0 (mountable)");
        // CRC validates
        assert!(
            verify_crc(&sb_bytes, SUPERBLOCK_CRC_OFFSET),
            "sb CRC must verify"
        );
        // META_UUID off => metauuid zero
        if sb.features_incompat.get() & crate::format::FEAT_INCOMPAT_META_UUID == 0 {
            assert!(
                sb.metauuid.iter().all(|&b| b == 0),
                "metauuid must be zero when META_UUID off"
            );
        }
        // agblklog
        let want_log = {
            let agblocks = sb.agblocks.get();
            if agblocks <= 1 {
                0
            } else {
                (32 - (agblocks - 1).leading_zeros()) as u8
            }
        };
        assert_eq!(sb.agblklog, want_log, "agblklog = bits.Len(agblocks-1)");
    }

    // ---- Basic tree AG header assertions -----------------------------------

    /// Ports the AG header part of `TestXFSImageBasicTree` (:54).
    ///
    /// Checks that a basic tree's AGF/AGI carry the right free-block and
    /// inode counts and that the primary superblock's counters agree.
    #[test]
    fn basic_tree_ag_headers() {
        let spec = basic_spec();
        let p = plan(&spec).expect("plan");
        let ag = emit_ag(&spec, &p).expect("emit");

        let sb = decode_sb(&ag.superblock);
        let agf = decode_agf(&ag.agf);
        let agi = decode_agi(&ag.agi);

        // AGF seqno/length
        assert_eq!(agf.seqno.get(), 0, "agf seqno 0");
        assert_eq!(
            agf.length.get(),
            sb.agblocks.get(),
            "agf length == agblocks"
        );
        assert_eq!(agf.bno_root.get(), 1, "bno root 1");
        assert_eq!(agf.cnt_root.get(), 2, "cnt root 2");
        assert_eq!(agf.rmap_root.get(), NULL_AGBLOCK, "rmap root NULL");
        assert_eq!(agf.bno_level.get(), 1, "bno level 1");
        assert_eq!(agf.cnt_level.get(), 1, "cnt level 1");
        assert_eq!(agf.rmap_level.get(), 0, "rmap level 0");
        assert_eq!(agf.btreeblks.get(), 0, "agf_btreeblks 0 (rmapbt/off)");

        // AGI
        let chunks = p.chunks_needed;
        let icount = chunks * INODES_PER_CHUNK as u64;
        assert_eq!(agi.count.get() as u64, icount, "agi count == icount");
        assert_eq!(agi.seqno.get(), 0, "agi seqno 0");
        assert_eq!(agi.newino.get(), 128, "newino 128");
        assert_eq!(agi.dirino.get(), NULL_AGBLOCK, "dirino NULL");
        assert_eq!(agi.free_root.get(), NULL_AGBLOCK, "free_root NULL");
        assert_eq!(agi.free_level.get(), 0, "free_level 0");
        // freecount vs ifree
        let distinct = p.by_ino.len() as u64 + 2;
        let ifree = icount - distinct;
        assert_eq!(agi.freecount.get() as u64, ifree, "agi freecount == ifree");

        // Verify freeblks/longest vs sb fdblocks
        let free_extents = p.alloc.free_extents();
        let mut sum: u64 = 0;
        let mut longest: u64 = 0;
        for r in &free_extents {
            let len = r[1] - r[0];
            sum += len;
            if len > longest {
                longest = len;
            }
        }
        assert_eq!(
            agf.freeblks.get() as u64,
            sum,
            "agf freeblks == sum free extents"
        );
        assert_eq!(
            agf.longest.get() as u64,
            longest,
            "agf longest == longest free extent"
        );
        assert_eq!(sb.fdblocks.get(), sum, "sb fdblocks == free extents sum");
        // CRC
        assert!(verify_crc(&ag.agf, AGF_CRC_OFFSET));
        assert!(verify_crc(&ag.agi, AGI_CRC_OFFSET));
    }

    // ---- Btree blocks ------------------------------------------------------

    /// Bnobt/cntbt/inobt roots with v5 CRCs and correct record counts.
    #[test]
    fn btree_blocks() {
        let spec = basic_spec();
        let p = plan(&spec).expect("plan");
        let ag = emit_ag(&spec, &p).expect("emit");

        // bnobt
        let hdr = BtreeHeader::read_from_bytes(&ag.bnobt[..56]).expect("bnobt hdr");
        assert_eq!(hdr.magic.get(), ABTB_MAGIC, "bnobt magic AB3B");
        assert_eq!(hdr.level.get(), 0, "bnobt level 0 (leaf)");
        assert_eq!(hdr.leftsib.get(), NULL_AGBLOCK, "bnobt leftsib NULL");
        assert_eq!(hdr.rightsib.get(), NULL_AGBLOCK, "bnobt rightsib NULL");
        assert_eq!(hdr.block.get(), 8, "bnobt block = 1*8 sectors");
        assert_eq!(hdr.owner.get(), 0, "bnobt owner 0");
        assert!(verify_crc(&ag.bnobt, BTREE_CRC_OFFSET), "bnobt CRC");

        let free_extents = p.alloc.free_extents();
        assert_eq!(
            hdr.numrecs.get() as usize,
            free_extents.len(),
            "bnobt numrecs == free extents"
        );
        // records are (start, count) in order by start
        for (i, r) in free_extents.iter().enumerate() {
            let off = 56 + i * 8;
            let start = u32::from_be_bytes(ag.bnobt[off..off + 4].try_into().unwrap());
            let count = u32::from_be_bytes(ag.bnobt[off + 4..off + 8].try_into().unwrap());
            assert_eq!(start as u64, r[0], "bnobt rec {i} start");
            assert_eq!(count as u64, r[1] - r[0], "bnobt rec {i} count");
            if i > 0 {
                let prev_start = u32::from_be_bytes(
                    ag.bnobt[56 + (i - 1) * 8..56 + (i - 1) * 8 + 4]
                        .try_into()
                        .unwrap(),
                );
                assert!(start >= prev_start, "bnobt ordered by startblock");
            }
        }

        // cntbt
        let chdr = BtreeHeader::read_from_bytes(&ag.cntbt[..56]).expect("cntbt hdr");
        assert_eq!(chdr.magic.get(), ABTC_MAGIC, "cntbt magic AB3C");
        assert_eq!(chdr.level.get(), 0, "cntbt level 0");
        assert_eq!(chdr.block.get(), 16, "cntbt block =2*8");
        assert!(verify_crc(&ag.cntbt, BTREE_CRC_OFFSET), "cntbt CRC");
        assert_eq!(
            chdr.numrecs.get() as usize,
            free_extents.len(),
            "cntbt numrecs == bnobt"
        );
        // cntbt records sorted by (length, start)
        let mut cnt_recs: Vec<[u64; 2]> = Vec::new();
        for i in 0..chdr.numrecs.get() as usize {
            let off = 56 + i * 8;
            let s = u32::from_be_bytes(ag.cntbt[off..off + 4].try_into().unwrap()) as u64;
            let c = u32::from_be_bytes(ag.cntbt[off + 4..off + 8].try_into().unwrap()) as u64;
            cnt_recs.push([s, c]);
        }
        for i in 1..cnt_recs.len() {
            let pl = cnt_recs[i - 1][1];
            let cl = cnt_recs[i][1];
            let ps = cnt_recs[i - 1][0];
            let cs = cnt_recs[i][0];
            assert!(
                cl > pl || (cl == pl && cs >= ps),
                "cntbt ordered by (length, startblock) at {i}"
            );
        }
        // same multiset as bnobt
        let mut bno_set = std::collections::BTreeMap::new();
        for r in &free_extents {
            let k = [r[0] as u32, (r[1] - r[0]) as u32];
            *bno_set.entry(k).or_insert(0) += 1;
        }
        for r in &cnt_recs {
            let k = [r[0] as u32, r[1] as u32];
            let c = bno_set.get_mut(&k).expect("cntbt rec in bnobt");
            *c -= 1;
        }
        for (_, v) in bno_set {
            assert_eq!(v, 0, "cntbt multiset must equal bnobt");
        }

        // inobt: at least one leaf, CRC and sibling chain
        assert!(!ag.inobt.is_empty(), "inobt must have at least one block");
        for (agbno, blk) in &ag.inobt {
            let h = BtreeHeader::read_from_bytes(&blk[..56]).expect("inobt hdr");
            assert_eq!(h.magic.get(), IABT_MAGIC, "inobt magic IAB3");
            assert!(
                verify_crc(blk, BTREE_CRC_OFFSET),
                "inobt CRC for agbno {agbno}"
            );
            assert_eq!(h.owner.get(), 0, "inobt owner 0");
        }
        // check level/root logic matches chunks_needed
        let agi = decode_agi(&ag.agi);
        let chunks = p.chunks_needed as usize;
        let max_rec = (BLOCK_SIZE - 56) / 16;
        let n_leaf = chunks.div_ceil(max_rec);
        let n_leaf = if n_leaf == 0 { 1 } else { n_leaf };
        if n_leaf == 1 {
            assert_eq!(agi.level.get(), 1, "single leaf -> level 1");
            assert_eq!(ag.inobt.len(), 1, "single leaf -> one block");
            assert_eq!(ag.inobt[0].0, 3, "leaf at agbno 3");
        } else {
            assert_eq!(agi.level.get(), 2, "multi-leaf -> level 2");
            assert_eq!(ag.inobt.len(), n_leaf + 1, "leaves + root");
        }
    }

    // ---- Holemask encoding -------------------------------------------------

    /// 64 inodes per chunk, holemask bits per `xfs_write.go:196-209`.
    ///
    /// Free-inode records and inobt records must agree: the mask popcount
    /// equals freecount and marks exactly the unused slots.
    #[test]
    fn inobt_holemask_agreement() {
        let spec = basic_spec();
        let p = plan(&spec).expect("plan");
        let ag = emit_ag(&spec, &p).expect("emit");

        // distinct set includes 129,130
        let mut distinct = std::collections::BTreeSet::new();
        distinct.insert(129u64);
        distinct.insert(130u64);
        for ino in p.by_ino.keys() {
            distinct.insert(*ino);
        }

        // collect all inobt records from leaves
        let mut all_recs: Vec<(u32, u32, u64)> = Vec::new();
        // leaves are those with level 0
        for (_, blk) in &ag.inobt {
            let hdr = BtreeHeader::read_from_bytes(&blk[..56]).unwrap();
            if hdr.level.get() != 0 {
                continue;
            }
            let n = hdr.numrecs.get() as usize;
            for i in 0..n {
                let off = 56 + i * 16;
                let startino = u32::from_be_bytes(blk[off..off + 4].try_into().unwrap());
                let freecount = u32::from_be_bytes(blk[off + 4..off + 8].try_into().unwrap());
                let mask = u64::from_be_bytes(blk[off + 8..off + 16].try_into().unwrap());
                all_recs.push((startino, freecount, mask));
                // popcount check
                assert_eq!(
                    mask.count_ones(),
                    freecount,
                    "mask popcount must equal freecount for startino {startino}"
                );
            }
        }

        assert_eq!(
            all_recs.len() as u64,
            p.chunks_needed,
            "inobt records == chunks_needed"
        );

        for (idx, (startino, freecount, mask)) in all_recs.iter().enumerate() {
            let c = idx as u64;
            let chunk_agbno = 16 + c * 8;
            let want_start = (chunk_agbno * INODES_PER_BLOCK as u64) as u32;
            assert_eq!(*startino, want_start, "rec {idx} startino");

            // verify mask bits
            let mut expect_mask: u64 = 0;
            let mut expect_free: u32 = 0;
            for slot in 0..INODES_PER_CHUNK as u64 {
                let ino = 128 + c * INODES_PER_CHUNK as u64 + slot;
                if !distinct.contains(&ino) {
                    expect_mask |= 1u64 << slot;
                    expect_free += 1;
                }
            }
            assert_eq!(*freecount, expect_free, "rec {idx} freecount");
            assert_eq!(*mask, expect_mask, "rec {idx} holemask");
        }

        // total free must equal agi freecount
        let agi = decode_agi(&ag.agi);
        let total_free: u64 = all_recs.iter().map(|(_, fc, _)| *fc as u64).sum();
        assert_eq!(
            total_free,
            agi.freecount.get() as u64,
            "sum freecounts == agi freecount"
        );
    }

    // ---- Determinism -------------------------------------------------------

    #[test]
    fn emission_deterministic() {
        let spec = basic_spec();
        let p = plan(&spec).expect("plan");
        let a1 = emit_ag(&spec, &p).expect("emit1");
        let a2 = emit_ag(&spec, &p).expect("emit2");
        assert_eq!(a1.superblock, a2.superblock, "superblock deterministic");
        assert_eq!(a1.agf, a2.agf, "agf deterministic");
        assert_eq!(a1.agi, a2.agi, "agi deterministic");
        assert_eq!(a1.agfl, a2.agfl, "agfl deterministic");
        assert_eq!(a1.bnobt, a2.bnobt, "bnobt deterministic");
        assert_eq!(a1.cntbt, a2.cntbt, "cntbt deterministic");
        assert_eq!(a1.inobt, a2.inobt, "inobt deterministic");
    }

    // ---- Multi-leaf inobt split (>252 chunks) -------------------------------

    /// Pins the multi-leaf inobt split path: 300 chunks (19200 inodes)
    /// requires two leaves plus a root, with sibling chain, numrecs
    /// distribution, root keys/ptrs at MAX_INOBT_ROOT base, and CRCs.
    ///
    /// This drives the split via a synthetic `Plan` with `chunks_needed=300`
    /// rather than crafting 19k spec entries at unit scale. The synthetic
    /// seam is `Plan`'s public fields and `XfsAllocator::new`, which is the
    /// same chunk-record boundary the spec-driven planner uses; a full
    /// spec-driven >252-chunk corpus lands in task 9.
    #[test]
    fn inobt_multi_leaf_split() {
        use crate::format::{
            AGF_CRC_OFFSET, AGFL_CRC_OFFSET, AGI_CRC_OFFSET, BTREE_CRC_OFFSET,
            SUPERBLOCK_CRC_OFFSET,
        };
        use crate::plan::{Plan, XfsAllocator};
        use std::collections::BTreeMap;

        // 300 chunks = 19200 inodes = ceil(300/252)=2 leaves + root.
        let n_chunks: u64 = 300;
        let dblocks: u64 = 64 * 1024 * 1024 / BLOCK_SIZE as u64; // 16384
        let chunk_end = 16 + n_chunks * 8; // 2416
        let alloc = XfsAllocator::new(dblocks, chunk_end).expect("alloc 300 chunks");
        let plan = Plan {
            entries: Vec::new(),
            by_ino: BTreeMap::new(),
            by_path: BTreeMap::new(),
            alloc,
            chunks_needed: n_chunks,
            hl_groups: Vec::new(),
            children_map: BTreeMap::new(),
        };
        let u = uuid();

        // Full AG via emit_ag exercises superblock/agf/agi plus inobt.
        let spec = XfsSpec::new(dblocks * BLOCK_SIZE as u64, u, vec![]);
        // emit_ag uses spec.size for dblocks but plan.alloc.dblocks already matches;
        // we call builders directly to avoid spec/planner mismatch for synthetic plan.
        let inobt = build_inobt(&plan, u).expect("inobt 300");
        let agi_bytes = build_agi(&plan, u).expect("agi 300");
        let agi = decode_agi(&agi_bytes);
        let agf_bytes = build_agf(&plan, u).expect("agf 300");
        let sb_bytes = build_superblock(&spec, &plan).expect("sb 300");
        let agfl_bytes = build_agfl(u);

        // AGI asserts two-level tree: level 2, root 5, iblocks 3.
        assert_eq!(agi.level.get(), 2, "multi-leaf -> level 2");
        assert_eq!(agi.root.get(), 5, "root at 3+num_blocks-1 = 5");
        assert_eq!(agi.iblocks.get(), 3, "iblocks = n_leaf+1 = 3");

        // Inobt: two leaves + root = 3 blocks.
        assert_eq!(inobt.len(), 3, "two leaves plus root");
        // Leaves are agbno 3,4; root is 5.
        assert_eq!(inobt[0].0, 3, "leaf0 agbno 3");
        assert_eq!(inobt[1].0, 4, "leaf1 agbno 4");
        assert_eq!(inobt[2].0, 5, "root agbno 5");

        // CRC on leaves and root (BTREE_CRC_OFFSET = 0x34).
        for (agbno, blk) in &inobt {
            assert!(
                verify_crc(blk, BTREE_CRC_OFFSET),
                "inobt CRC for agbno {agbno}"
            );
        }
        // Also check superblock/agf/agi/agfl CRCs use single-owner offsets.
        assert!(verify_crc(&sb_bytes, SUPERBLOCK_CRC_OFFSET), "sb CRC");
        assert!(verify_crc(&agf_bytes, AGF_CRC_OFFSET), "agf CRC");
        assert!(verify_crc(&agi_bytes, AGI_CRC_OFFSET), "agi CRC");
        assert!(verify_crc(&agfl_bytes, AGFL_CRC_OFFSET), "agfl CRC");

        // Sibling chain both directions.
        let h0 = BtreeHeader::read_from_bytes(&inobt[0].1[..56]).unwrap();
        let h1 = BtreeHeader::read_from_bytes(&inobt[1].1[..56]).unwrap();
        let hr = BtreeHeader::read_from_bytes(&inobt[2].1[..56]).unwrap();
        assert_eq!(h0.leftsib.get(), NULL_AGBLOCK, "leaf0 leftsib NULL");
        assert_eq!(h0.rightsib.get(), 4, "leaf0 rightsib 4");
        assert_eq!(h1.leftsib.get(), 3, "leaf1 leftsib 3");
        assert_eq!(h1.rightsib.get(), NULL_AGBLOCK, "leaf1 rightsib NULL");
        assert_eq!(hr.leftsib.get(), NULL_AGBLOCK, "root leftsib NULL");
        assert_eq!(hr.rightsib.get(), NULL_AGBLOCK, "root rightsib NULL");
        assert_eq!(h0.level.get(), 0, "leaf level 0");
        assert_eq!(h1.level.get(), 0, "leaf level 0");
        assert_eq!(hr.level.get(), 1, "root level 1");

        // numrecs distribution: 252 and 48.
        assert_eq!(h0.numrecs.get() as usize, 252, "leaf0 numrecs 252");
        assert_eq!(h1.numrecs.get() as usize, 48, "leaf1 numrecs 48");
        assert_eq!(hr.numrecs.get() as usize, 2, "root numrecs 2");

        // Root keys and ptrs at documented base: keys at 0, ptrs at MAX_INOBT_ROOT*4.
        let max_root = (BLOCK_SIZE - 56) / 8; // 505
        let ptr_base = max_root * 4; // 2020
        let root_blk = &inobt[2].1;
        let key0 = u32::from_be_bytes(root_blk[56..56 + 4].try_into().unwrap());
        let key1 = u32::from_be_bytes(root_blk[56 + 4..56 + 8].try_into().unwrap());
        let ptr0 = u32::from_be_bytes(
            root_blk[56 + ptr_base..56 + ptr_base + 4]
                .try_into()
                .unwrap(),
        );
        let ptr1 = u32::from_be_bytes(
            root_blk[56 + ptr_base + 4..56 + ptr_base + 8]
                .try_into()
                .unwrap(),
        );
        // Keys are first startino of each leaf: chunk 0 =>128, chunk 252 =>16256.
        let expect_key0 = (16u64 * INODES_PER_BLOCK as u64) as u32; // 128
        let expect_key1 = ((16 + 252 * 8) as u64 * INODES_PER_BLOCK as u64) as u32; // 16256
        assert_eq!(key0, expect_key0, "root key0 startino 128");
        assert_eq!(key1, expect_key1, "root key1 startino 16256");
        assert_eq!(ptr0, 3, "root ptr0 -> leaf 3");
        assert_eq!(ptr1, 4, "root ptr1 -> leaf 4");
    }

    // ---- Checked ifree ------------------------------------------------------

    // build_agi must guard icount - distinct like its build_superblock
    // twin. The planner keeps distinct inside chunks_needed * 64, so
    // the case is reached through the same synthetic Plan seam as
    // inobt_multi_leaf_split: 70 entry inodes plus the synthetic
    // 129/130 cannot fit one chunk of 64.
    #[test]
    fn build_agi_rejects_distinct_over_icount() {
        use crate::plan::XfsAllocator;
        use std::collections::BTreeMap;

        let dblocks: u64 = 64 * 1024 * 1024 / BLOCK_SIZE as u64;
        let mut by_ino = BTreeMap::new();
        for i in 0..70u64 {
            by_ino.insert(131 + i, format!("/f{i}"));
        }
        let plan = Plan {
            entries: Vec::new(),
            by_ino,
            by_path: BTreeMap::new(),
            alloc: XfsAllocator::new(dblocks, 16 + 8).expect("allocator"),
            chunks_needed: 1,
            hl_groups: Vec::new(),
            children_map: BTreeMap::new(),
        };
        let err = build_agi(&plan, uuid()).expect_err("distinct > icount must fail");
        assert!(
            err.to_string()
                .contains("distinct inodes 72 exceeds icount 64"),
            "error must match the superblock twin, got {err}"
        );
        // The twin reports the same failure for the same plan.
        let spec = XfsSpec::new(dblocks * BLOCK_SIZE as u64, uuid(), vec![]);
        let err = build_superblock(&spec, &plan).expect_err("twin must fail too");
        assert!(
            err.to_string()
                .contains("distinct inodes 72 exceeds icount 64"),
            "superblock twin must agree, got {err}"
        );
    }

    // ---- Alloc-btree record capacity ---------------------------------------

    /// Builds a plan whose allocator reports `n_free` one-block free
    /// extents. The bump allocator yields one free extent, so the
    /// record-capacity guard is reached through the same synthetic
    /// Plan seam as inobt_multi_leaf_split.
    fn fragmented_free_plan(n_free: u64) -> Plan {
        use crate::plan::XfsAllocator;
        use std::collections::BTreeMap;

        let dblocks = 16 + 2 * n_free + 1024;
        let mut used = vec![[0u64, 16u64]];
        for i in 0..n_free {
            used.push([17 + 2 * i, 18 + 2 * i]);
        }
        // The log reservation starts where the fragments end, so it
        // adds no extra free extent.
        used.push([16 + 2 * n_free, dblocks]);
        Plan {
            entries: Vec::new(),
            by_ino: BTreeMap::new(),
            by_path: BTreeMap::new(),
            alloc: XfsAllocator {
                dblocks,
                next: 16,
                limit: 16,
                used,
            },
            chunks_needed: 0,
            hl_groups: Vec::new(),
            children_map: BTreeMap::new(),
        }
    }

    // One 4 KiB leaf holds 505 eight-byte records; the guard fires at
    // 506 before the record writer runs past the block.
    #[test]
    fn allocbt_record_capacity() {
        let p505 = fragmented_free_plan(505);
        let bno = build_bnobt(&p505, uuid()).expect("505 records fit one leaf");
        let cnt = build_cntbt(&p505, uuid()).expect("505 records fit one leaf");
        for (name, b) in [("bnobt", &bno), ("cntbt", &cnt)] {
            assert_eq!(
                u16::from_be_bytes([b[6], b[7]]),
                505,
                "{name}: nrecs must be stored in full"
            );
        }

        let p506 = fragmented_free_plan(506);
        let err = build_bnobt(&p506, uuid()).expect_err("506 bnobt records must fail");
        assert!(
            err.to_string().contains("bnobt") && err.to_string().contains("506"),
            "error must name the tree and the count, got {err}"
        );
        let err = build_cntbt(&p506, uuid()).expect_err("506 cntbt records must fail");
        assert!(
            err.to_string().contains("cntbt") && err.to_string().contains("506"),
            "error must name the tree and the count, got {err}"
        );
    }
}

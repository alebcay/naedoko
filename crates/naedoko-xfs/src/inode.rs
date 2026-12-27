//! Inode emission: 512-byte v5 dinode with data and attr forks.
//!
//! Ports `internal/disk/xfs_inode.go:224-300` (`encodeXFSIno`). The
//! allocation pass lives in [`crate::plan::layout`]; this module only
//! encodes what that pass computed. Every timestamp is the epoch,
//! `projid` is zero, the CRC covers the whole 512-byte inode with the
//! `crc` field zeroed (`xfs_format.go:31-38`), and `lsn` is zero per
//! the writer's all-zero log. The data fork is local for shortform
//! dirs and inline symlinks, extents for files and block-format dirs;
//! the attr fork is shortform xattrs at the literal-area tail with the
//! `forkoff` arithmetic from `xfs_inode.go:244-272`.

use std::collections::BTreeMap;

use crate::XfsError;
use crate::format::{
    DATA_FORK_OFFSET, DINODE_MAGIC, FMT_EXTENTS, FMT_LOCAL, INODE_CRC_OFFSET, INODE_LITERAL_SIZE,
    INODE_SIZE, MAX_BMBT_EXTLEN,
};
use crate::plan::Plan;
use crate::spec::XfsSpec;

/// XFS extent record (`xfs_inode.go:169-175`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extent {
    /// File offset in blocks.
    pub start_off: u64,
    /// Absolute filesystem block.
    pub start_block: u64,
    /// Block count.
    pub block_count: u64,
    /// Unwritten flag (never used by the writer).
    pub unwritten: bool,
}

/// Parameters for one inode's emission.
#[derive(Clone, Debug)]
pub struct InodeParams {
    /// Absolute path (e.g. `"/etc/passwd"`), used only in error messages.
    pub path: String,
    /// Inode number.
    pub ino: u64,
    /// Full st_mode including type bits.
    pub mode: u16,
    /// Link count.
    pub nlink: u32,
    /// UID (already clamped).
    pub uid: u32,
    /// GID (already clamped).
    pub gid: u32,
    /// Inode format (`FMT_LOCAL` or `FMT_EXTENTS`).
    pub format: u8,
    /// File size in bytes.
    pub size: u64,
    /// Number of blocks (`di_nblocks`).
    pub nblocks: u64,
    /// Extent list (for `FMT_EXTENTS`).
    pub extents: Vec<Extent>,
    /// Local payload (for `FMT_LOCAL`): symlink target or shortform dir.
    pub local_data: Vec<u8>,
    /// Extended attributes for the attr fork.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Low-level helpers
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

/// Clamps an ID into the unsigned 32-bit range; negative becomes 0 (`xfs_write.go:378-385`).
#[must_use]
pub fn clamp_id(v: i32) -> u32 {
    if v < 0 { 0 } else { v as u32 }
}

/// Derives `st_mode` for an entry (`xfs_write.go:10-20`).
#[must_use]
pub fn st_mode_for_entry(is_dir: bool, is_symlink: bool, mode: u32) -> u16 {
    let perm = (mode & 0o7777) as u16;
    if is_dir {
        0o040000 | perm
    } else if is_symlink {
        0o120777
    } else {
        0o100000 | perm
    }
}

/// Encodes one extent (`xfs_inode.go:177-190`).
#[must_use]
pub fn encode_extent(e: &Extent) -> [u8; 16] {
    let mut rec = [0u8; 16];
    let mut l0: u64 = 0;
    if e.unwritten {
        l0 |= 1u64 << 63;
    }
    l0 |= (e.start_off & ((1u64 << 54) - 1)) << 9;
    l0 |= e.start_block >> 43;
    let mut l1: u64 = (e.start_block & ((1u64 << 43) - 1)) << 21;
    // The plan-time extent-limit check guarantees the count fits;
    // the mask keeps the kernel field width explicit.
    l1 |= e.block_count & MAX_BMBT_EXTLEN;
    put_be64(&mut rec, 0, l0);
    put_be64(&mut rec, 8, l1);
    rec
}

// ---------------------------------------------------------------------------
// Inode encoding
// ---------------------------------------------------------------------------

/// Encodes one 512-byte dinode and computes its CRC (`xfs_inode.go:224-300`).
pub fn encode_inode(params: &InodeParams, uuid: uuid::Uuid) -> Result<[u8; 512], XfsError> {
    let mut buf = [0u8; 512];
    put_be16(&mut buf, 0x00, DINODE_MAGIC);
    put_be16(&mut buf, 0x02, params.mode);
    buf[0x04] = 3; // di_version
    buf[0x05] = params.format;
    put_be32(&mut buf, 0x08, params.uid);
    put_be32(&mut buf, 0x0c, params.gid);
    put_be32(&mut buf, 0x10, params.nlink);
    // di_projid_lo/hi, di_v3_pad, timestamps zero
    put_be64(&mut buf, 0x38, params.size);
    put_be64(&mut buf, 0x40, params.nblocks);
    put_be32(&mut buf, 0x4c, params.extents.len() as u32);
    put_be16(&mut buf, 0x50, 0); // di_anextents
    let mut forkoff: u8 = 0;
    let mut aformat: u8 = FMT_EXTENTS;
    if !params.xattrs.is_empty() {
        let attrs = crate::plan::build_xattr_list(&params.xattrs)?;
        let attr_bytes = crate::plan::serialize_sfattr(&attrs);
        let a_aligned = (attr_bytes.len() + 7) & !7;
        let n = INODE_LITERAL_SIZE;
        let data_size = n.checked_sub(a_aligned).ok_or_else(|| XfsError::InvalidGeometry {
            detail: format!(
                "shortform attribute fork of {a_aligned} bytes leaves no data fork space in the {n}-byte inode literal area"
            ),
        })?;
        if data_size < 8 {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "inode {} ({}): shortform attribute fork of {a_aligned} bytes does not fit the {n}-byte inode literal area",
                    params.ino, params.path
                ),
            });
        }
        let p_aligned = if params.format == FMT_LOCAL {
            (params.local_data.len() + 7) & !7
        } else {
            params.extents.len() * 16
        };
        if p_aligned > data_size {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "inode {}: data fork payload {p_aligned} bytes exceeds available {data_size} (attrs occupy {a_aligned})",
                    params.ino
                ),
            });
        }
        forkoff = (data_size / 8) as u8;
        aformat = FMT_LOCAL;
        // attr fork at tail, 8-aligned
        let start = INODE_SIZE - a_aligned;
        buf[start..start + attr_bytes.len()].copy_from_slice(&attr_bytes);
    }
    buf[0x52] = forkoff;
    buf[0x53] = aformat;
    put_be32(&mut buf, 0x60, 0xffff_ffff);
    put_be64(&mut buf, 0x98, params.ino);
    buf[0xa0..0xb0].copy_from_slice(uuid.as_bytes());
    match params.format {
        FMT_LOCAL => {
            let end = DATA_FORK_OFFSET + params.local_data.len();
            if end > INODE_SIZE {
                return Err(XfsError::InvalidGeometry {
                    detail: format!(
                        "inode {}: local data {} bytes exceeds data fork",
                        params.ino,
                        params.local_data.len()
                    ),
                });
            }
            buf[DATA_FORK_OFFSET..end].copy_from_slice(&params.local_data);
        }
        FMT_EXTENTS => {
            for (i, e) in params.extents.iter().enumerate() {
                let rec = encode_extent(e);
                let off = DATA_FORK_OFFSET + i * 16;
                if off + 16 > INODE_SIZE {
                    return Err(XfsError::InvalidGeometry {
                        detail: format!("inode {}: extent {i} out of literal area", params.ino),
                    });
                }
                buf[off..off + 16].copy_from_slice(&rec);
            }
        }
        _ => {
            return Err(XfsError::InvalidGeometry {
                detail: format!("inode {}: unsupported format {}", params.ino, params.format),
            });
        }
    }
    let mut zeroed = buf;
    zeroed[INODE_CRC_OFFSET..INODE_CRC_OFFSET + 4].copy_from_slice(&[0, 0, 0, 0]);
    let crc = crate::format::crc32c(&zeroed);
    put_le32(&mut buf, INODE_CRC_OFFSET, crc);
    Ok(buf)
}

/// Builds all inode chunk blocks for `spec`/`plan`/`layout`.
///
/// Consumes the pre-computed layout: the allocation pass has already
/// assigned file extents and directory blocks, so this function only
/// encodes. Every inode slot is valid, including free slots and the
/// synthetic `rbmino`/`rsumino` inodes 129/130.
///
/// Returns the flat chunk region: `chunks_needed * 32768` bytes, where
/// chunk `c` starts at `fsb = 16 + c*8`.
pub fn build_inode_chunks(
    spec: &XfsSpec,
    plan: &Plan,
    layout: &crate::plan::Layout,
) -> Result<Vec<u8>, XfsError> {
    use crate::format::BLOCK_SIZE;

    // Divergence from Go (xfs_layout.go:251, 271-280; xfs_write.go:80-83): see the
    // layout skip in plan.rs. Go's last-alias-wins map at :80-83 can emit di_size
    // from one member and extents from another when hardlink members carry
    // divergent content; this port makes the representative win for size, extents
    // and data and keeps inode metadata from the bytewise-first member via
    // or_insert, so the inode stays internally consistent. Entry lookup per
    // inode; hardlink aliases agree on every field the inode records, so the
    // first entry wins.
    let mut by_ino_entry: BTreeMap<u64, &crate::plan::PlannedEntry> = BTreeMap::new();
    for e in &plan.entries {
        by_ino_entry.entry(e.ino).or_insert(e);
    }

    // nlink per inode: directories 2 + child directories, hardlink
    // members the group size, others 1 (`xfs_write.go:89-98`).
    // Precomputed once, so huge directories avoid per-slot scans.
    let mut nlink_by_ino: BTreeMap<u64, u32> = BTreeMap::new();
    let dir_rels: std::collections::BTreeSet<String> = plan
        .entries
        .iter()
        .filter(|e| e.is_dir)
        .map(|e| e.rel.clone())
        .collect();
    for e in &plan.entries {
        let nlink: u32 = if e.is_dir {
            let child_dirs = plan
                .children_map
                .get(&e.rel)
                .map(|kids| kids.iter().filter(|r| dir_rels.contains(*r)).count())
                .unwrap_or(0);
            2 + child_dirs as u32
        } else if let Some(group) = e.hl_group.and_then(|g| plan.hl_groups.get(g)) {
            group.len() as u32
        } else {
            1
        };
        nlink_by_ino.entry(e.ino).or_insert(nlink);
    }

    // Chunk region: chunks_needed * 8 * BLOCK_SIZE.
    let total_blocks = plan.chunks_needed * 8;
    let total_bytes = total_blocks * BLOCK_SIZE as u64;
    let mut out = vec![0u8; total_bytes as usize];

    for c in 0..plan.chunks_needed {
        for slot in 0..crate::format::INODES_PER_CHUNK as u64 {
            let ino = 128 + c * crate::format::INODES_PER_CHUNK as u64 + slot;
            let (mode, nlink, uid, gid, format, size, nblocks, extents, local_data, xattrs, path) =
                if ino == 129 || ino == 130 {
                    // Synthetic rbmino/rsumino: empty files, no xattrs.
                    (
                        0o100644u16,
                        1u32,
                        0u32,
                        0u32,
                        FMT_EXTENTS,
                        0u64,
                        0u64,
                        Vec::new(),
                        Vec::new(),
                        BTreeMap::new(),
                        if ino == 129 {
                            "rbmino".to_string()
                        } else {
                            "rsumino".to_string()
                        },
                    )
                } else if let Some(entry) = by_ino_entry.get(&ino) {
                    let le = layout
                        .by_ino
                        .get(&ino)
                        .ok_or_else(|| XfsError::InvalidGeometry {
                            detail: format!(
                                "inode {ino} ({}) has no layout data; run the layout pass first",
                                entry.path
                            ),
                        })?;
                    (
                        st_mode_for_entry(entry.is_dir, entry.is_symlink, entry.mode),
                        nlink_by_ino.get(&ino).copied().unwrap_or(1),
                        clamp_id(entry.uid),
                        clamp_id(entry.gid),
                        le.format,
                        le.size,
                        le.nblocks,
                        le.extents.clone(),
                        le.local_data.clone(),
                        entry.xattrs.clone(),
                        entry.path.clone(),
                    )
                } else {
                    // Free slot in an allocated chunk: XFS requires every
                    // slot to be a valid inode (magic, version, next_unlinked).
                    let params = InodeParams {
                        path: format!("free-{ino}"),
                        ino,
                        mode: 0,
                        nlink: 0,
                        uid: 0,
                        gid: 0,
                        format: 0,
                        size: 0,
                        nblocks: 0,
                        extents: Vec::new(),
                        local_data: Vec::new(),
                        xattrs: BTreeMap::new(),
                    };
                    let bytes = encode_free_inode(&params, spec.uuid)?;
                    let block_off =
                        (slot / crate::format::INODES_PER_BLOCK as u64) * BLOCK_SIZE as u64;
                    let inode_off =
                        (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
                    let abs_off = c * 8 * BLOCK_SIZE as u64 + block_off + inode_off;
                    out[abs_off as usize..abs_off as usize + 512].copy_from_slice(&bytes);
                    continue;
                };
            let params = InodeParams {
                path,
                ino,
                mode,
                nlink,
                uid,
                gid,
                format,
                size,
                nblocks,
                extents,
                local_data,
                xattrs,
            };
            let bytes = encode_inode(&params, spec.uuid)?;
            let block_off = (slot / crate::format::INODES_PER_BLOCK as u64) * BLOCK_SIZE as u64;
            let inode_off = (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
            let abs_off = c * 8 * BLOCK_SIZE as u64 + block_off + inode_off;
            out[abs_off as usize..abs_off as usize + 512].copy_from_slice(&bytes);
        }
    }
    Ok(out)
}

fn encode_free_inode(params: &InodeParams, uuid: uuid::Uuid) -> Result<[u8; 512], XfsError> {
    let mut buf = [0u8; 512];
    put_be16(&mut buf, 0x00, DINODE_MAGIC);
    // mode 0, version 3, format 0 for free
    buf[0x04] = 3;
    buf[0x05] = 0;
    buf[0x52] = 0;
    buf[0x53] = FMT_EXTENTS;
    put_be32(&mut buf, 0x60, 0xffff_ffff);
    put_be64(&mut buf, 0x98, params.ino);
    buf[0xa0..0xb0].copy_from_slice(uuid.as_bytes());
    let mut zeroed = buf;
    zeroed[INODE_CRC_OFFSET..INODE_CRC_OFFSET + 4].copy_from_slice(&[0, 0, 0, 0]);
    let crc = crate::format::crc32c(&zeroed);
    put_le32(&mut buf, INODE_CRC_OFFSET, crc);
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Tests — ports of Go xfs_test.go inode assertions
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::format::{
        DATA_FORK_OFFSET, DINODE_MAGIC, Dinode, FMT_EXTENTS, FMT_LOCAL, INODE_CRC_OFFSET,
        INODE_LITERAL_SIZE, INODE_SIZE,
    };
    use crate::plan::{layout, plan};
    use crate::spec::{DirSpec, EntrySpec, FileSpec, SymlinkSpec, XfsSpec};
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

    fn verify_crc(bytes: &[u8], off: usize) -> bool {
        let stored = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let mut zeroed = bytes.to_vec();
        zeroed[off..off + 4].copy_from_slice(&[0, 0, 0, 0]);
        crate::format::crc32c(&zeroed) == stored
    }

    fn decode_dinode(bytes: &[u8; 512]) -> Dinode {
        Dinode::read_from_bytes(bytes).expect("decode dinode")
    }

    // ---- BasicTree inode assertions (xfs_test.go:54) --------------------

    #[test]
    fn inode_basic_tree_magic_and_format() {
        let spec = basic_spec();
        let mut planned = plan(&spec).expect("plan");
        let lay = layout(&spec, &mut planned).expect("layout");
        // Build chunks with real shortform payloads (task 5 replacement)
        let chunks = build_inode_chunks(&spec, &planned, &lay).expect("chunks with shortform");
        let root_ino = planned.by_path["/"];
        // Fetch root inode bytes
        let c = (root_ino - 128) / crate::format::INODES_PER_CHUNK as u64;
        let slot = (root_ino - 128) % crate::format::INODES_PER_CHUNK as u64;
        let block_off =
            (slot / crate::format::INODES_PER_BLOCK as u64) * crate::format::BLOCK_SIZE as u64;
        let inode_off = (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
        let abs_off = c * 8 * crate::format::BLOCK_SIZE as u64 + block_off + inode_off;
        let bytes: [u8; 512] = chunks[abs_off as usize..abs_off as usize + 512]
            .try_into()
            .unwrap();
        let din = decode_dinode(&bytes);
        assert_eq!(din.magic.get(), DINODE_MAGIC, "dinode magic IN");
        assert_eq!(din.version, 3, "version 3");
        assert_eq!(
            din.format, FMT_LOCAL,
            "root dir format local (shortform payload)"
        );
        assert_eq!(din.mode.get() & 0o170000, 0o040000, "root dir type bits");
        assert_eq!(din.mode.get() & 0o7777, 0o755, "root mode perm");
        assert_eq!(din.uid.get(), 0, "root uid");
        assert_eq!(din.gid.get(), 0, "root gid");
        assert_eq!(
            din.nlink.get(),
            planned.nlink_for_path("/"),
            "root nlink 2+child dirs"
        );
        // Root is shortform: size is the encoded payload length, not 0
        assert!(
            din.size.get() > 0,
            "dir size is payload length, not 0 placeholder"
        );
        assert_eq!(din.nblocks.get(), 0, "dir nblocks 0");
        assert_eq!(din.nextents.get(), 0, "dir nextents 0");
        assert_eq!(din.ino.get(), root_ino, "ino field");
        assert!(verify_crc(&bytes, INODE_CRC_OFFSET), "inode CRC");
        // Verify payload decodes to children
        let data_len = din.size.get() as usize;
        let payload = &bytes[DATA_FORK_OFFSET..DATA_FORK_OFFSET + data_len];
        let (parent, entries) =
            crate::dir::decode_shortform_dir(payload).expect("decode shortform");
        assert_eq!(parent, root_ino, "shortform parent is self for root");
        // Root has children: /etc, /empty, /usr, /hardlink-a, /hardlink-b, /bigfile, /bin, /lost+found
        // At least the known ones must be present
        let names: std::collections::BTreeSet<String> =
            entries.iter().map(|e| e.name.clone()).collect();
        assert!(names.contains("etc"), "root should contain etc");
        assert!(names.contains("usr"), "root should contain usr");
        assert!(verify_crc(&bytes, INODE_CRC_OFFSET), "inode CRC");
        // Epoch timestamps
        assert_eq!(din.atime.get(), 0, "epoch atime");
        assert_eq!(din.mtime.get(), 0, "epoch mtime");
        assert_eq!(din.ctime.get(), 0, "epoch ctime");
        assert_eq!(din.crtime.get(), 0, "epoch crtime");
        assert_eq!(din.projid_lo.get(), 0, "projid_lo 0");
        assert_eq!(din.projid_hi.get(), 0, "projid_hi 0");
        assert_eq!(din.lsn.get(), 0, "lsn 0");
        assert_eq!(din.changecount.get(), 0, "changecount 0");
        assert_eq!(din.flags.get(), 0, "flags 0");
        assert_eq!(din.flags2.get(), 0, "flags2 0");
        assert_eq!(
            din.next_unlinked.get(),
            0xffff_ffff,
            "next_unlinked NULLAGINO"
        );
        assert_eq!(din.r#gen.get(), 0, "gen 0");
    }

    #[test]
    fn inode_basic_tree_file_and_dir_attributes() {
        let mut spec = basic_spec();
        // Add hardlink grouping: /hardlink-b aliases /hardlink-a
        let rep_idx = spec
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
            f.hardlink_to = Some(rep_idx);
        }
        let mut plan = plan(&spec).expect("plan with hardlink");
        let lay = layout(&spec, &mut plan).expect("layout with hardlink");
        let chunks = build_inode_chunks(&spec, &plan, &lay).expect("chunks");
        // Helper to fetch dinode bytes for a given ino
        let fetch = |ino: u64| -> Dinode {
            let c = (ino - 128) / crate::format::INODES_PER_CHUNK as u64;
            let slot = (ino - 128) % crate::format::INODES_PER_CHUNK as u64;
            let block_off =
                (slot / crate::format::INODES_PER_BLOCK as u64) * crate::format::BLOCK_SIZE as u64;
            let inode_off = (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
            let abs_off = c * 8 * crate::format::BLOCK_SIZE as u64 + block_off + inode_off;
            let bytes: [u8; 512] = chunks[abs_off as usize..abs_off as usize + 512]
                .try_into()
                .unwrap();
            assert!(verify_crc(&bytes, INODE_CRC_OFFSET), "CRC for ino {ino}");
            Dinode::read_from_bytes(&bytes).unwrap()
        };

        // File /etc/passwd: mode/uid/gid, size, nblocks=1, xattr presence via spec
        let passwd_ino = plan.by_path["/etc/passwd"];
        let din = fetch(passwd_ino);
        assert_eq!(din.mode.get() & 0o7777, 0o640, "/etc/passwd mode");
        assert_eq!(din.uid.get(), 0, "/etc/passwd uid");
        assert_eq!(din.gid.get(), 1000, "/etc/passwd gid");
        assert_eq!(
            din.size.get(),
            "root:x:0:0:root:/root:/bin/bash\n".len() as u64
        );
        assert_eq!(din.nblocks.get(), 1, "/etc/passwd nblocks");
        assert_eq!(din.nextents.get(), 1, "one extent");
        assert_eq!(din.format, FMT_EXTENTS, "file format extents");
        assert_eq!(din.nlink.get(), 1, "file nlink 1");

        // Synthetic xattr fork check (basic_spec's bash has no xattrs in this helper)
        let mut xattrs = BTreeMap::new();
        xattrs.insert("user.comment".to_string(), b"shell".to_vec());
        let params = InodeParams {
            path: "/xattr-file".to_string(),
            ino: 5000,
            mode: 0o100644,
            nlink: 1,
            uid: 0,
            gid: 0,
            format: FMT_EXTENTS,
            size: 0,
            nblocks: 0,
            extents: vec![],
            local_data: vec![],
            xattrs: xattrs.clone(),
        };
        let bytes = encode_inode(&params, uuid()).expect("xattr file encode");
        let din2 = Dinode::read_from_bytes(&bytes).unwrap();
        assert_ne!(din2.forkoff, 0, "forkoff nonzero when xattrs present");
        assert_eq!(din2.aformat, FMT_LOCAL, "aformat local when xattrs");
        // Attr fork at tail contains serialized xattrs
        let a_aligned =
            (crate::plan::serialize_sfattr(&crate::plan::build_xattr_list(&xattrs).unwrap()).len()
                + 7)
                & !7;
        let attr_start = INODE_SIZE - a_aligned;
        assert_eq!(
            &bytes[attr_start..attr_start + 4],
            &crate::plan::serialize_sfattr(&crate::plan::build_xattr_list(&xattrs).unwrap())[..4],
            "attr header"
        );

        // Hardlinks share ino and nlink >=2
        let ha_ino = plan.by_path["/hardlink-a"];
        let hb_ino = plan.by_path["/hardlink-b"];
        assert_eq!(ha_ino, hb_ino, "hardlink share ino");
        let din = fetch(ha_ino);
        assert!(
            din.nlink.get() >= 2,
            "hardlink nlink >=2, got {}",
            din.nlink.get()
        );

        // Directory nlink =2+ child dirs
        let usr_ino = plan.by_path["/usr"];
        let din = fetch(usr_ino);
        // /usr has one child dir /usr/bin
        assert_eq!(din.nlink.get(), 3, "/usr nlink 3 (2+1 child dir)");

        // Directory shortform round-trip: payload length correct and decodes
        let etc_ino = plan.by_path["/etc"];
        let etc_bytes = {
            let c = (etc_ino - 128) / crate::format::INODES_PER_CHUNK as u64;
            let slot = (etc_ino - 128) % crate::format::INODES_PER_CHUNK as u64;
            let block_off =
                (slot / crate::format::INODES_PER_BLOCK as u64) * crate::format::BLOCK_SIZE as u64;
            let inode_off = (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
            let abs_off = c * 8 * crate::format::BLOCK_SIZE as u64 + block_off + inode_off;
            let bytes: [u8; 512] = chunks[abs_off as usize..abs_off as usize + 512]
                .try_into()
                .unwrap();
            bytes
        };
        let etc_din = Dinode::read_from_bytes(&etc_bytes).unwrap();
        assert_eq!(etc_din.format, FMT_LOCAL, "/etc dir format local");
        let etc_size = etc_din.size.get() as usize;
        assert!(etc_size > 0, "/etc dir size must be payload length");
        let etc_payload = &etc_bytes[DATA_FORK_OFFSET..DATA_FORK_OFFSET + etc_size];
        let (parent, etc_entries) =
            crate::dir::decode_shortform_dir(etc_payload).expect("decode /etc shortform");
        assert_eq!(parent, plan.by_path["/"], "/etc parent is root");
        assert_eq!(etc_entries.len(), 2, "/etc has 2 children");
    }

    #[test]
    fn inode_dir_with_xattr_shortform_coexistence() {
        // Binding requirement: directory carrying xattrs (security.selinux) proves attr fork coexists with shortform data fork
        let mut xattrs = BTreeMap::new();
        xattrs.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0".to_vec(),
        );
        let mut etc_dir = DirSpec::new("/etc", 0o750, 0, 1000);
        etc_dir.xattrs = xattrs.clone();
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Dir(etc_dir),
                EntrySpec::File(FileSpec::new(
                    "/etc/passwd",
                    0o640,
                    0,
                    1000,
                    b"root:x:0:0:root:/root:/bin/bash\n".to_vec(),
                )),
            ],
        );
        let mut planned = plan(&spec).expect("plan with dir xattr");
        let lay = layout(&spec, &mut planned).expect("layout with dir xattr");
        let chunks = build_inode_chunks(&spec, &planned, &lay).expect("chunks with dir xattr");
        let etc_ino = planned.by_path["/etc"];
        let c = (etc_ino - 128) / crate::format::INODES_PER_CHUNK as u64;
        let slot = (etc_ino - 128) % crate::format::INODES_PER_CHUNK as u64;
        let block_off =
            (slot / crate::format::INODES_PER_BLOCK as u64) * crate::format::BLOCK_SIZE as u64;
        let inode_off = (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
        let abs_off = c * 8 * crate::format::BLOCK_SIZE as u64 + block_off + inode_off;
        let bytes: [u8; 512] = chunks[abs_off as usize..abs_off as usize + 512]
            .try_into()
            .unwrap();
        let din = Dinode::read_from_bytes(&bytes).expect("decode dir with xattr");
        assert_eq!(
            din.format, FMT_LOCAL,
            "dir with xattr still local shortform"
        );
        assert_ne!(din.forkoff, 0, "forkoff nonzero when dir has xattrs");
        assert_eq!(din.aformat, FMT_LOCAL, "aformat local for dir attr fork");
        let size = din.size.get() as usize;
        assert!(size > 0, "dir payload not empty");
        let payload = &bytes[DATA_FORK_OFFSET..DATA_FORK_OFFSET + size];
        let (parent, entries) =
            crate::dir::decode_shortform_dir(payload).expect("decode dir payload");
        assert_eq!(parent, planned.by_path["/"]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "passwd");
        assert!(verify_crc(&bytes, INODE_CRC_OFFSET), "dir with xattr CRC");
        // Attr fork at tail still correct
        let attrs = crate::plan::build_xattr_list(&xattrs).unwrap();
        let attr_bytes = crate::plan::serialize_sfattr(&attrs);
        let a_aligned = (attr_bytes.len() + 7) & !7;
        let attr_start = INODE_SIZE - a_aligned;
        assert_eq!(
            &bytes[attr_start..attr_start + attr_bytes.len()],
            &attr_bytes[..],
            "dir attr fork at tail"
        );
    }

    #[test]
    fn inode_symlink_long_inline() {
        let target = "long/".repeat(50) + "file";
        assert_eq!(target.len(), 254, "target len 254");
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Symlink(SymlinkSpec::new("/lnk", 0o777, 0, 0, target.clone())),
            ],
        );
        let plan = plan(&spec).expect("plan");
        let entry = plan.entry_for_path("/lnk").unwrap();
        let params = InodeParams {
            path: "/lnk".to_string(),
            ino: entry.ino,
            mode: st_mode_for_entry(entry.is_symlink, false, entry.mode),
            nlink: 1,
            uid: clamp_id(entry.uid),
            gid: clamp_id(entry.gid),
            format: FMT_LOCAL,
            size: target.len() as u64,
            nblocks: 0,
            extents: vec![],
            local_data: target.as_bytes().to_vec(),
            xattrs: BTreeMap::new(),
        };
        let bytes = encode_inode(&params, spec.uuid).expect("symlink encode");
        assert_eq!(bytes[0x05], FMT_LOCAL, "symlink format local");
        let size = u64::from_be_bytes(bytes[0x38..0x40].try_into().unwrap());
        assert_eq!(size, target.len() as u64, "symlink size");
        let data_fork = &bytes[DATA_FORK_OFFSET..DATA_FORK_OFFSET + target.len()];
        assert_eq!(data_fork, target.as_bytes(), "symlink inline data");
        assert!(verify_crc(&bytes, INODE_CRC_OFFSET));
        let din = decode_dinode(&bytes);
        assert_eq!(din.format, FMT_LOCAL);
        assert_eq!(din.nblocks.get(), 0, "symlink nblocks 0");
        assert_eq!(din.size.get(), target.len() as u64);
    }

    #[test]
    fn inode_symlink_too_long_rejected() {
        // Data fork capacity without xattrs is 336 bytes (INODE_LITERAL_SIZE).
        // The planner's data_fork_bytes check at plan.rs ~495-503 must reject
        // a symlink target that exceeds that capacity with the named error.
        // Anchor success boundary is TestXFSImageSymlinkLong at 254 bytes inline.
        let target = "a".repeat(337);
        assert_eq!(target.len(), 337, "target len 337 exceeds 336");
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Symlink(SymlinkSpec::new("/lnk", 0o777, 0, 0, target.clone())),
            ],
        );
        let err = plan(&spec).expect_err("symlink too long must fail");
        assert!(
            err.to_string().contains("target too long"),
            "symlink too long error must contain 'target too long', got: {}",
            err
        );
        // Also with xattrs the capacity shrinks; same target with an xattr still fails.
        let mut f = SymlinkSpec::new("/lnk2", 0o777, 0, 0, target.clone());
        f.xattrs.insert("user.note".to_string(), b"hi".to_vec());
        let spec2 = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::Symlink(f),
            ],
        );
        let err2 = plan(&spec2).expect_err("symlink too long with xattr must fail");
        assert!(
            err2.to_string().contains("target too long"),
            "symlink too long with xattr error must contain 'target too long', got: {}",
            err2
        );
    }

    #[test]
    fn inode_xattr_fork_too_big_emission() {
        // All four cases from TestXFSImageXattrForkTooBigFailsCleanly
        let cases: Vec<(BTreeMap<String, Vec<u8>>, &str)> = vec![
            {
                let mut m = BTreeMap::new();
                m.insert("user.big".to_string(), vec![b'v'; 400]);
                (m, "255")
            },
            {
                let mut m = BTreeMap::new();
                m.insert("user.big".to_string(), vec![b'v'; 256]);
                (m, "255")
            },
            {
                let mut m = BTreeMap::new();
                m.insert(format!("user.{}", "n".repeat(300)), b"v".to_vec());
                (m, "255")
            },
            {
                let mut many = BTreeMap::new();
                for i in 0..12 {
                    many.insert(format!("user.attr{i:02}"), vec![b'v'; 60]);
                }
                (many, "attribute fork")
            },
        ];
        for (xattrs, want_sub) in cases {
            let params = InodeParams {
                path: "/big".to_string(),
                ino: 131,
                mode: 0o100644,
                nlink: 1,
                uid: 0,
                gid: 0,
                format: FMT_EXTENTS,
                size: 0,
                nblocks: 0,
                extents: vec![],
                local_data: vec![],
                xattrs,
            };
            let err = encode_inode(&params, uuid()).expect_err("xattr fork must fail");
            assert!(
                err.to_string().contains(want_sub),
                "xattr error must contain {want_sub:?}, got: {}",
                err
            );
        }
        // Also via plan: many small attrs overflow fork at planning
        let mut many = BTreeMap::new();
        for i in 0..12 {
            many.insert(format!("user.attr{i:02}"), vec![b'v'; 60]);
        }
        let mut f = FileSpec::new("/big", 0o644, 0, 0, vec![]);
        f.xattrs = many;
        let spec = XfsSpec::new(
            64 * 1024 * 1024,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::File(f),
            ],
        );
        let err = plan(&spec).expect_err("plan many small attrs must fail");
        assert!(err.to_string().contains("attribute fork") || err.to_string().contains("fork"));
    }

    #[test]
    fn inode_multi_chunk_coverage() {
        let mut entries = vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))];
        for i in 0..4100 {
            entries.push(EntrySpec::File(FileSpec::new(
                format!("/f{i:04}"),
                0o644,
                0,
                0,
                vec![1],
            )));
        }
        let spec = XfsSpec::new(32 * 1024 * 1024, uuid(), entries);
        let mut plan = plan(&spec).expect("plan 4100 files");
        assert!(
            plan.chunks_needed > 1,
            "multi-chunk: chunks_needed {}",
            plan.chunks_needed
        );
        // The 4100-file root exceeds shortform: the layout pass emits a
        // real NODE-format directory and the chunk builder accepts it.
        let lay = layout(&spec, &mut plan).expect("layout must emit the node directory");
        let chunks = build_inode_chunks(&spec, &plan, &lay).expect("chunks with node dir");

        // The root directory is a node directory: four extents reaching
        // the node root at dblock 8388608 and the free index at dblock
        // 16777216 (TestXFSImageNodeFormatDir :285).
        let root_ino = plan.by_path["/"];
        let c = (root_ino - 128) / crate::format::INODES_PER_CHUNK as u64;
        let slot = (root_ino - 128) % crate::format::INODES_PER_CHUNK as u64;
        // The chunk buffer is the chunk region only: chunk c starts at
        // buffer offset c*8 blocks (fsb 16 + c*8 in the image).
        let abs_off = (c * 8 + slot / crate::format::INODES_PER_BLOCK as u64)
            * crate::format::BLOCK_SIZE as u64
            + (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
        let bytes: [u8; 512] = chunks[abs_off as usize..abs_off as usize + 512]
            .try_into()
            .unwrap();
        let din = Dinode::read_from_bytes(&bytes).unwrap();
        assert_eq!(din.format, FMT_EXTENTS, "root format extents (node dir)");
        assert_eq!(din.nextents.get(), 4, "node dir carries four extents");
        assert_eq!(din.nblocks.get(), lay.by_ino[&root_ino].nblocks);
        let mut saw_node = false;
        let mut saw_free = false;
        for i in 0..din.nextents.get() as usize {
            let off = DATA_FORK_OFFSET + i * 16;
            let l0 = u64::from_be_bytes(bytes[off..off + 8].try_into().unwrap());
            let l1 = u64::from_be_bytes(bytes[off + 8..off + 16].try_into().unwrap());
            let start_off = (l0 >> 9) & ((1u64 << 54) - 1);
            let count = l1 & ((1u64 << 21) - 1);
            for o in start_off..start_off + count {
                if o == crate::format::DIR_LEAF_DBLK {
                    saw_node = true;
                }
                if o == crate::format::DIR_FREE_DBLK {
                    saw_free = true;
                }
            }
        }
        assert!(saw_node, "extents reach the node block at dblock 8388608");
        assert!(saw_free, "extents reach the free index at dblock 16777216");

        // Every slot in every chunk is a valid inode: magic, version 3,
        // CRC.
        for off in (0..chunks.len()).step_by(512) {
            let b: [u8; 512] = chunks[off..off + 512].try_into().unwrap();
            assert_eq!(
                u16::from_be_bytes(b[0..2].try_into().unwrap()),
                DINODE_MAGIC,
                "slot at {off}"
            );
            assert_eq!(b[4], 3, "version 3 at {off}");
            assert!(verify_crc(&b, INODE_CRC_OFFSET), "CRC at {off}");
        }
    }

    #[test]
    fn inode_file_extents_and_bigfile() {
        let spec = basic_spec();
        let mut plan = plan(&spec).expect("plan basic");
        let lay = layout(&spec, &mut plan).expect("layout basic");
        let chunks = build_inode_chunks(&spec, &plan, &lay).expect("chunks basic");
        let big_ino = plan.by_path["/bigfile"];
        let c = (big_ino - 128) / crate::format::INODES_PER_CHUNK as u64;
        let slot = (big_ino - 128) % crate::format::INODES_PER_CHUNK as u64;
        let block_off =
            (slot / crate::format::INODES_PER_BLOCK as u64) * crate::format::BLOCK_SIZE as u64;
        let inode_off = (slot % crate::format::INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
        let abs_off = c * 8 * crate::format::BLOCK_SIZE as u64 + block_off + inode_off;
        let bytes: [u8; 512] = chunks[abs_off as usize..abs_off as usize + 512]
            .try_into()
            .unwrap();
        let din = Dinode::read_from_bytes(&bytes).unwrap();
        assert_eq!(din.format, FMT_EXTENTS, "bigfile format extents");
        assert_eq!(din.size.get(), 65536, "bigfile size 64k");
        assert_eq!(din.nblocks.get(), 16, "bigfile nblocks ceil(64k/4k)=16");
        assert_eq!(din.nextents.get(), 1, "one extent");
        // Extent bytes
        let rec_bytes = &bytes[DATA_FORK_OFFSET..DATA_FORK_OFFSET + 16];
        let l0 = u64::from_be_bytes(rec_bytes[0..8].try_into().unwrap());
        let l1 = u64::from_be_bytes(rec_bytes[8..16].try_into().unwrap());
        let block_count = l1 & ((1 << 21) - 1);
        assert_eq!(block_count, 16, "extent blockcount 16");
        let start_off = (l0 >> 9) & ((1 << 54) - 1);
        assert_eq!(start_off, 0, "extent startoff 0");
        // Forkoff should be 0 when no xattrs
        assert_eq!(din.forkoff, 0, "forkoff 0 without xattrs");
        assert_eq!(din.aformat, FMT_EXTENTS, "aformat extents when no xattrs");
    }

    #[test]
    fn inode_crc_covers_with_zeroed_field_and_lsn_rule() {
        let params = InodeParams {
            path: "/test".to_string(),
            ino: 131,
            mode: 0o100644,
            nlink: 1,
            uid: 0,
            gid: 0,
            format: FMT_EXTENTS,
            size: 0,
            nblocks: 0,
            extents: vec![],
            local_data: vec![],
            xattrs: BTreeMap::new(),
        };
        let bytes = encode_inode(&params, uuid()).expect("encode");
        // CRC is at INODE_CRC_OFFSET, little-endian, computed over block with field zeroed
        let stored = u32::from_le_bytes(
            bytes[INODE_CRC_OFFSET..INODE_CRC_OFFSET + 4]
                .try_into()
                .unwrap(),
        );
        let mut zeroed = bytes;
        zeroed[INODE_CRC_OFFSET..INODE_CRC_OFFSET + 4].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            crate::format::crc32c(&zeroed),
            stored,
            "CRC covers block with zeroed field"
        );
        // LSN is zero per anchor (all-zero log, ext4 lessons)
        let lsn = u64::from_be_bytes(bytes[0x70..0x78].try_into().unwrap());
        assert_eq!(lsn, 0, "LSN zero");
    }

    #[test]
    fn inode_attr_fork_offset_arithmetic() {
        // xattr fork lives at tail, 8-aligned, forkoff = datafork bytes /8
        let mut xattrs = BTreeMap::new();
        xattrs.insert("user.a".to_string(), b"val".to_vec());
        let params = InodeParams {
            path: "/attr".to_string(),
            ino: 131,
            mode: 0o100644,
            nlink: 1,
            uid: 0,
            gid: 0,
            format: FMT_EXTENTS,
            size: 0,
            nblocks: 0,
            extents: vec![],
            local_data: vec![],
            xattrs: xattrs.clone(),
        };
        let bytes = encode_inode(&params, uuid()).expect("attr encode");
        let din = Dinode::read_from_bytes(&bytes).unwrap();
        assert_ne!(din.forkoff, 0, "forkoff nonzero");
        assert_eq!(din.aformat, FMT_LOCAL, "aformat local for attr fork");
        // Data fork size = forkoff*8, attr fork starts at INODE_SIZE - aligned
        let attrs = crate::plan::build_xattr_list(&xattrs).unwrap();
        let attr_bytes = crate::plan::serialize_sfattr(&attrs);
        let a_aligned = (attr_bytes.len() + 7) & !7;
        let data_fork_bytes = din.forkoff as usize * 8;
        assert_eq!(
            data_fork_bytes,
            INODE_LITERAL_SIZE - a_aligned,
            "forkoff arithmetic"
        );
        assert_eq!(
            &bytes[INODE_SIZE - a_aligned..INODE_SIZE - a_aligned + attr_bytes.len()],
            &attr_bytes[..],
            "attr fork at tail"
        );
    }
}

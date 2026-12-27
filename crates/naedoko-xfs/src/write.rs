//! The full-image writer entry point.
//!
//! Ports `internal/disk/xfs_write.go:69-376` (`writeXFSImage`) plus the
//! `internal/disk/xfs.go:30-65` driver (`WriteXFSImage`). The writer
//! streams one region at a time to the [`BlockDevice`]; it never
//! materializes the whole image, because production images are
//! multi-GiB sparse files.
//!
//! Write order, from the Go anchor: file data, directory blocks, inode
//! chunks, the AG btrees, the all-zero internal log, and block 0
//! (superblock, AGF, AGI, AGFL) last, so the superblock carries the
//! final counters. The device must start zeroed; fresh devices from
//! `SparseFile::create` and `InMemory::new` do. [`write_image`] states
//! the full contract.

use crate::XfsError;
use crate::ag::emit_ag;
use crate::format::{BLOCK_SIZE, LOG_BLOCKS};
use crate::inode::build_inode_chunks;
use crate::plan::{is_representative, layout, plan, xfs_log_start_rel};
use crate::spec::XfsSpec;
use naedoko_block::BlockDevice;

/// Writes the bare XFS v5 image.
///
/// The device must start zeroed. Production devices do: `SparseFile::create`
/// truncates and `InMemory::new` zeroes. The writer streams region by region
/// and never clears what it does not write, so on a reused non-zero device
/// stale bytes survive inside the tail of each file's last allocated block
/// (only `content.len()` bytes of the extent are written), in the reserved AG
/// gap past the inode btree (agbno up to 15), and in free space. The image is
/// a pure function of the spec, the size and the UUID only under this
/// fresh-device precondition. The Go anchor truncated the whole device, this
/// port does not, to preserve sparseness.
///
/// The device must hold the image: `spec.size` rounded down to whole
/// filesystem blocks. A larger device accepts the image in its prefix.
///
/// The write order follows the Go anchor (`xfs_write.go:69-376`): file
/// data, directory blocks, inode chunks, the AG btrees, the all-zero
/// internal log, then block 0 (superblock, AGF, AGI, AGFL) last, so
/// the superblock carries the final counters.
///
/// The single allocation group spans the whole filesystem, so the
/// kernel's `(agno, agbno)` window decode accepts every block the
/// writer emits.
pub fn write_image<D: BlockDevice + ?Sized>(dev: &mut D, spec: &XfsSpec) -> Result<(), XfsError> {
    let dblocks = spec.size / BLOCK_SIZE as u64;
    let image_bytes =
        dblocks
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or_else(|| XfsError::InvalidGeometry {
                detail: format!("image size {dblocks} blocks overflows the byte range"),
            })?;
    if dev.size() < image_bytes {
        return Err(XfsError::NoSpace {
            detail: format!(
                "device holds {} bytes; the image needs {image_bytes} bytes",
                dev.size()
            ),
        });
    }

    // Plan, then run the one allocation pass. After the pass the
    // plan's allocator records every block the image uses, so the AG
    // counters computed below are final.
    let mut p = plan(spec)?;
    let lay = layout(spec, &mut p)?;

    // --- file data (Go :117-132) ---
    // Hardlink aliases share the representative's blocks.
    for entry in &p.entries {
        if entry.is_dir || entry.is_symlink {
            continue;
        }
        if !is_representative(&p, &entry.path, entry.hl_group) {
            continue;
        }
        let Some(content) = &entry.file_content else {
            continue;
        };
        let Some(le) = lay.by_ino.get(&entry.ino) else {
            continue;
        };
        let mut off = 0usize;
        for x in &le.extents {
            if content.len() <= off {
                break;
            }
            let cap = x.block_count * BLOCK_SIZE as u64;
            let take = cap.min((content.len() - off) as u64) as usize;
            let byte_off = x
                .start_block
                .checked_mul(BLOCK_SIZE as u64)
                .ok_or_else(|| XfsError::InvalidGeometry {
                    detail: format!(
                        "file {:?}: byte offset overflows for block {}",
                        entry.path, x.start_block
                    ),
                })?;
            dev.write_at(byte_off, &content[off..off + take])?;
            off += take;
        }
    }

    // --- directory blocks (Go :133-148) ---
    // The extent order and the block order agree, so one cursor walks
    // both.
    for entry in &p.entries {
        if !entry.is_dir {
            continue;
        }
        let Some(le) = lay.by_ino.get(&entry.ino) else {
            continue;
        };
        if le.dir_blocks.is_empty() {
            continue;
        }
        let extent_blocks: u64 = le.extents.iter().try_fold(0u64, |acc, e| {
            acc.checked_add(e.block_count)
                .ok_or_else(|| XfsError::InvalidGeometry {
                    detail: format!("directory {:?}: extent block count overflow", entry.path),
                })
        })?;
        if extent_blocks as usize != le.dir_blocks.len() {
            return Err(XfsError::InvalidGeometry {
                detail: format!(
                    "directory {:?}: extents cover {extent_blocks} blocks but {} were emitted",
                    entry.path,
                    le.dir_blocks.len()
                ),
            });
        }
        let mut pos = 0usize;
        for x in &le.extents {
            for j in 0..x.block_count {
                let fsb =
                    x.start_block
                        .checked_add(j)
                        .ok_or_else(|| XfsError::InvalidGeometry {
                            detail: format!(
                                "directory {:?}: block number overflows for {} + {j}",
                                entry.path, x.start_block
                            ),
                        })?;
                let byte_off = fsb.checked_mul(BLOCK_SIZE as u64).ok_or_else(|| {
                    XfsError::InvalidGeometry {
                        detail: format!(
                            "directory {:?}: byte offset overflows for block {fsb}",
                            entry.path
                        ),
                    }
                })?;
                dev.write_at(byte_off, &le.dir_blocks[pos])?;
                pos += 1;
            }
        }
    }

    // --- inode chunks in AG 0 (Go :150-193) ---
    // The chunk region is materialized as one contiguous buffer, bounded by
    // the inode count (about 51 MiB at 100k inodes: chunks_needed * 8 * 4 KiB).
    let chunks = build_inode_chunks(spec, &p, &lay)?;
    dev.write_at(16 * BLOCK_SIZE as u64, &chunks)?;

    // --- AG btrees (Go :245-328) ---
    let ag = emit_ag(spec, &p)?;
    dev.write_at(BLOCK_SIZE as u64, &ag.bnobt)?;
    dev.write_at(2 * BLOCK_SIZE as u64, &ag.cntbt)?;
    for (agbno, blk) in &ag.inobt {
        dev.write_at(u64::from(*agbno) * BLOCK_SIZE as u64, blk)?;
    }

    // --- the internal log is zeros (Go truncates the file; a
    //     BlockDevice has no truncate, so the writer streams zeros) ---
    // plan() guarantees the log starts at block 16 or later. LOG_BLOCKS
    // is a multiple of 64, so every batch is full.
    let log_start = xfs_log_start_rel(dblocks) as u64;
    let log_end = log_start + u64::from(LOG_BLOCKS);
    let zeros = vec![0u8; BLOCK_SIZE * 64];
    let mut blk = log_start;
    while blk < log_end {
        dev.write_at(blk * BLOCK_SIZE as u64, &zeros)?;
        blk += 64;
    }

    // --- block 0, written last: superblock with the final counters,
    //     then AGF, AGI, AGFL in the following sectors (Go :364-373) ---
    let mut first = [0u8; BLOCK_SIZE];
    first[..512].copy_from_slice(&ag.superblock);
    first[512..1024].copy_from_slice(&ag.agf);
    first[1024..1536].copy_from_slice(&ag.agi);
    first[1536..2048].copy_from_slice(&ag.agfl);
    dev.write_at(0, &first)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests — ports of Go xfs_test.go end-to-end assertions
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::dir::{DIR_FREE_BESTS_MAX, DirEntry, decode_shortform_dir, dir_data_entsize};
    use crate::format::{
        ATTR_ROOT, ATTR_SECURE, BLOCK_SIZE, DATA_FORK_OFFSET, DIR_FREE_DBLK, DIR_LEAF_DBLK,
        DIR3_BLOCK_MAGIC, DIR3_DATA_MAGIC, DIR3_FREE_MAGIC, DIR3_LEAF1_MAGIC, DIR3_LEAFN_MAGIC,
        DIR3_NODE_MAGIC, Dinode, FMT_EXTENTS, FMT_LOCAL, INODE_SIZE, INODES_PER_BLOCK,
        INODES_PER_CHUNK, Superblock,
    };
    use crate::inode::Extent;
    use crate::spec::{DirSpec, EntrySpec, FileSpec, SymlinkSpec};
    use naedoko_block::InMemory;
    use std::collections::{BTreeMap, BTreeSet};
    use zerocopy::FromBytes;

    const TEST_SIZE: u64 = 64 * 1024 * 1024;

    fn uuid() -> uuid::Uuid {
        uuid::Uuid::parse_str("12345678-1234-4abc-8def-1234567890ab").unwrap()
    }

    fn selinux(t: &str) -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert("security.selinux".to_string(), t.as_bytes().to_vec());
        m
    }

    /// Port of `xfsBasicFiles` (xfs_test.go:17-39): directories, a file
    /// with an xattr, a symlink, and a hardlink pair.
    fn basic_files() -> Vec<EntrySpec> {
        let mut passwd = FileSpec::new(
            "/etc/passwd",
            0o640,
            0,
            1000,
            b"root:x:0:0:root:/root:/bin/bash\n".to_vec(),
        );
        passwd.xattrs = selinux("system_u:object_r:etc_passwd_t:s0");
        let mut root = DirSpec::new("/", 0o755, 0, 0);
        root.xattrs = selinux("system_u:object_r:root_t:s0");
        let mut etc = DirSpec::new("/etc", 0o750, 0, 1000);
        etc.xattrs = selinux("system_u:object_r:etc_t:s0");
        let mut bash = FileSpec::new(
            "/usr/bin/bash",
            0o755,
            0,
            0,
            b"bash-binary".iter().cycle().take(1100).copied().collect(),
        );
        bash.xattrs = {
            let mut m = BTreeMap::new();
            m.insert(
                "security.selinux".to_string(),
                b"system_u:object_r:bin_t:s0".to_vec(),
            );
            m.insert("trusted.overlay.opaque".to_string(), b"y".to_vec());
            m.insert("user.comment".to_string(), b"shell".to_vec());
            m
        };
        let mut entries = vec![
            EntrySpec::Dir(root),
            EntrySpec::Dir(etc),
            EntrySpec::File(passwd),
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
            EntrySpec::File(bash),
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
                b"0123456789abcdef"
                    .iter()
                    .cycle()
                    .take(65536)
                    .copied()
                    .collect(),
            )),
        ];
        // Hardlink group: /hardlink-b aliases /hardlink-a.
        let rep = entries
            .iter()
            .position(|e| e.path() == "/hardlink-a")
            .unwrap();
        if let EntrySpec::File(f) = &mut entries[rep + 1] {
            f.hardlink_to = Some(rep);
        }
        entries
    }

    fn build(entries: Vec<EntrySpec>, size: u64) -> InMemory {
        let spec = XfsSpec::new(size, uuid(), entries);
        let mut dev = InMemory::new(size).unwrap();
        write_image(&mut dev, &spec).expect("write_image");
        dev
    }

    // ------------------------------------------------------------------
    // Test-side parsers. These read the image back without the crate's
    // verification reader (tasks 7-8): dinode slots, extent forks,
    // shortform payloads, data-block entries and attr forks.
    // ------------------------------------------------------------------

    fn read_bytes(img: &InMemory, off: u64, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        img.read_at(off, &mut b).unwrap();
        b
    }

    fn inode_bytes(img: &InMemory, ino: u64) -> [u8; 512] {
        let chunk = (ino - 128) / INODES_PER_CHUNK as u64;
        let slot = (ino - 128) % INODES_PER_CHUNK as u64;
        let off = (16 + chunk * 8 + slot / INODES_PER_BLOCK as u64) * BLOCK_SIZE as u64
            + (slot % INODES_PER_BLOCK as u64) * INODE_SIZE as u64;
        let mut b = [0u8; 512];
        img.read_at(off, &mut b).unwrap();
        b
    }

    fn decode_extents(bytes: &[u8; 512], d: &Dinode) -> Vec<Extent> {
        let mut out = Vec::new();
        for i in 0..d.nextents.get() as usize {
            let off = DATA_FORK_OFFSET + i * 16;
            let l0 = u64::from_be_bytes(bytes[off..off + 8].try_into().unwrap());
            let l1 = u64::from_be_bytes(bytes[off + 8..off + 16].try_into().unwrap());
            out.push(Extent {
                start_off: (l0 >> 9) & ((1u64 << 54) - 1),
                start_block: ((l0 & 0x1ff) << 43) | (l1 >> 21),
                block_count: l1 & ((1u64 << 21) - 1),
                unwritten: l0 >> 63 == 1,
            });
        }
        out
    }

    fn read_file(img: &InMemory, bytes: &[u8; 512], d: &Dinode) -> Vec<u8> {
        let size = d.size.get();
        let mut out = Vec::with_capacity(size as usize);
        let mut extents = decode_extents(bytes, d);
        extents.sort_by_key(|e| e.start_off);
        for x in &extents {
            if out.len() as u64 >= size {
                break;
            }
            let cap = x.block_count * BLOCK_SIZE as u64;
            let take = cap.min(size - out.len() as u64) as usize;
            let mut buf = vec![0u8; take];
            img.read_at(x.start_block * BLOCK_SIZE as u64, &mut buf)
                .unwrap();
            out.extend_from_slice(&buf);
        }
        out.truncate(size as usize);
        out
    }

    /// Parses active entries out of one directory block (XDB3 or XDD3).
    fn parse_dir_block_entries(block: &[u8], limit: Option<usize>) -> Vec<DirEntry> {
        let mut out = Vec::new();
        let mut off = 64usize;
        while off + 16 <= BLOCK_SIZE {
            if out.len() >= limit.unwrap_or(usize::MAX) {
                break;
            }
            let freetag = u16::from_be_bytes(block[off..off + 2].try_into().unwrap());
            if freetag == 0xffff {
                let len = u16::from_be_bytes(block[off + 2..off + 4].try_into().unwrap()) as usize;
                if len == 0 {
                    break;
                }
                off += len;
                continue;
            }
            let ino = u64::from_be_bytes(block[off..off + 8].try_into().unwrap());
            let namelen = block[off + 8] as usize;
            if off + 9 + namelen + 3 > BLOCK_SIZE {
                break;
            }
            let name = String::from_utf8_lossy(&block[off + 9..off + 9 + namelen]).into_owned();
            let ftype = block[off + 9 + namelen];
            out.push(DirEntry { name, ino, ftype });
            off += dir_data_entsize(namelen);
        }
        out
    }

    fn dir_children(img: &InMemory, bytes: &[u8; 512], d: &Dinode) -> Vec<DirEntry> {
        if d.format == FMT_LOCAL {
            let n = d.size.get() as usize;
            return decode_shortform_dir(
                &bytes[DATA_FORK_OFFSET..DATA_FORK_OFFSET + n],
                d.ino.get(),
            )
            .unwrap()
            .1;
        }
        let mut out = Vec::new();
        let mut extents = decode_extents(bytes, d);
        extents.sort_by_key(|e| e.start_off);
        let Some(data) = extents.iter().find(|e| e.start_off == 0) else {
            return out;
        };
        for i in 0..data.block_count {
            let blk = read_bytes(img, (data.start_block + i) * BLOCK_SIZE as u64, BLOCK_SIZE);
            let magic = u32::from_be_bytes(blk[0..4].try_into().unwrap());
            if magic == DIR3_BLOCK_MAGIC {
                // XDB3: count sits in the tail; leaf entries follow the data.
                let count =
                    u32::from_be_bytes(blk[BLOCK_SIZE - 8..BLOCK_SIZE - 4].try_into().unwrap())
                        as usize;
                out.extend(parse_dir_block_entries(&blk, Some(count)));
            } else if magic == DIR3_DATA_MAGIC {
                out.extend(parse_dir_block_entries(&blk, None));
            } else {
                panic!("unexpected dir block magic {magic:#x}");
            }
        }
        out
    }

    fn decode_attrs(bytes: &[u8; 512], d: &Dinode) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        if d.forkoff == 0 || d.aformat != FMT_LOCAL {
            return out;
        }
        let start = DATA_FORK_OFFSET + d.forkoff as usize * 8;
        let totsize = u16::from_be_bytes(bytes[start..start + 2].try_into().unwrap()) as usize;
        let count = bytes[start + 2] as usize;
        let mut off = start + 4;
        for _ in 0..count {
            let namelen = bytes[off] as usize;
            let valuelen = bytes[off + 1] as usize;
            let flags = bytes[off + 2];
            let name = String::from_utf8_lossy(&bytes[off + 3..off + 3 + namelen]).into_owned();
            let value = bytes[off + 3 + namelen..off + 3 + namelen + valuelen].to_vec();
            let prefix = if flags & ATTR_SECURE != 0 {
                "security."
            } else if flags & ATTR_ROOT != 0 {
                "trusted."
            } else {
                "user."
            };
            out.insert(format!("{prefix}{name}"), value);
            off += 3 + namelen + valuelen;
        }
        assert_eq!(off - start, totsize, "attr fork totsize must match content");
        out
    }

    /// One walked node. The map key carries the path.
    struct Node {
        ino: u64,
        is_dir: bool,
        is_symlink: bool,
        mode: u16,
        uid: u32,
        gid: u32,
        nlink: u32,
        size: u64,
        children: Vec<DirEntry>,
        content: Vec<u8>,
        symlink: Vec<u8>,
        xattrs: BTreeMap<String, Vec<u8>>,
        extents: Vec<Extent>,
    }

    /// Breadth-first walk of the image from the root inode, mirroring
    /// the Go `walkXFSImage` shape the ported tests rely on.
    fn walk(img: &InMemory) -> BTreeMap<String, Node> {
        let sb = Superblock::read_from_bytes(&read_bytes(img, 0, 512)).unwrap();
        let mut nodes = BTreeMap::new();
        let mut queue: Vec<(String, u64)> = vec![("/".to_string(), sb.rootino.get())];
        let mut qpos = 0;
        while qpos < queue.len() {
            let (path, ino) = queue[qpos].clone();
            qpos += 1;
            let bytes = inode_bytes(img, ino);
            let d = Dinode::read_from_bytes(&bytes).unwrap();
            let mode = d.mode.get();
            let is_dir = mode & 0o170000 == 0o040000;
            let is_symlink = mode & 0o170000 == 0o120000;
            let mut extents = decode_extents(&bytes, &d);
            extents.sort_by_key(|e| e.start_off);
            let mut children = Vec::new();
            let mut content = Vec::new();
            let mut symlink = Vec::new();
            if is_dir {
                children = dir_children(img, &bytes, &d);
                for c in &children {
                    if c.name == "." || c.name == ".." {
                        continue;
                    }
                    let child_path = if path == "/" {
                        format!("/{}", c.name)
                    } else {
                        format!("{path}/{}", c.name)
                    };
                    queue.push((child_path, c.ino));
                }
            } else if is_symlink {
                symlink =
                    bytes[DATA_FORK_OFFSET..DATA_FORK_OFFSET + d.size.get() as usize].to_vec();
            } else {
                content = read_file(img, &bytes, &d);
            }
            nodes.insert(
                path.clone(),
                Node {
                    ino,
                    is_dir,
                    is_symlink,
                    mode,
                    uid: d.uid.get(),
                    gid: d.gid.get(),
                    nlink: d.nlink.get(),
                    size: d.size.get(),
                    children,
                    content,
                    symlink,
                    xattrs: decode_attrs(&bytes, &d),
                    extents,
                },
            );
        }
        nodes
    }

    fn real_children(n: &Node) -> impl Iterator<Item = &DirEntry> {
        n.children
            .iter()
            .filter(|c| c.name != "." && c.name != "..")
    }

    fn verify_dir3_crc(block: &[u8]) -> bool {
        let stored = u32::from_le_bytes(block[4..8].try_into().unwrap());
        let mut zeroed = block.to_vec();
        zeroed[4..8].copy_from_slice(&[0, 0, 0, 0]);
        crate::format::crc32c(&zeroed) == stored
    }

    fn verify_da3_crc(block: &[u8]) -> bool {
        let stored = u32::from_le_bytes(block[12..16].try_into().unwrap());
        let mut zeroed = block.to_vec();
        zeroed[12..16].copy_from_slice(&[0, 0, 0, 0]);
        crate::format::crc32c(&zeroed) == stored
    }

    fn decode_sb(img: &InMemory) -> Superblock {
        Superblock::read_from_bytes(&read_bytes(img, 0, 512)).unwrap()
    }

    // ------------------------------------------------------------------
    // TestXFSImageBasicTree :54 — the end-to-end assertion set.
    // ------------------------------------------------------------------

    #[test]
    fn basic_tree_end_to_end() {
        let img = build(basic_files(), TEST_SIZE);
        let nodes = walk(&img);

        // Every input node is present (Go :69-74).
        for path in [
            "/",
            "/etc",
            "/etc/passwd",
            "/etc/hostname",
            "/empty",
            "/bin",
            "/usr",
            "/usr/bin",
            "/usr/bin/bash",
            "/hardlink-a",
            "/hardlink-b",
            "/bigfile",
        ] {
            assert!(nodes.contains_key(path), "node {path} missing from image");
        }

        // /lost+found is created by the writer, like mkfs.xfs (Go :75-85).
        let lf = &nodes["/lost+found"];
        assert!(lf.is_dir, "/lost+found is not a directory");
        assert_eq!(lf.mode & 0o7777, 0o700, "/lost+found mode");

        // File content survives (Go :87-97).
        let pw = &nodes["/etc/passwd"];
        assert_eq!(pw.content, b"root:x:0:0:root:/root:/bin/bash\n");
        assert_eq!(pw.mode & 0o7777, 0o640);
        assert_eq!(pw.uid, 0);
        assert_eq!(pw.gid, 1000);

        // Symlink (Go :99-103).
        let bin = &nodes["/bin"];
        assert!(bin.is_symlink, "/bin is not a symlink");
        assert_eq!(bin.symlink, b"usr/bin");

        // Xattrs round-trip (Go :105-123).
        let bash = &nodes["/usr/bin/bash"];
        for (name, want) in [
            ("security.selinux", &b"system_u:object_r:bin_t:s0"[..]),
            ("trusted.overlay.opaque", &b"y"[..]),
            ("user.comment", &b"shell"[..]),
        ] {
            assert!(
                bash.xattrs.contains_key(name),
                "xattr {name} missing on /usr/bin/bash"
            );
            assert_eq!(
                bash.xattrs.get(name).map(|v| v.as_slice()),
                Some(want),
                "xattr {name} on /usr/bin/bash"
            );
        }

        // /etc directory xattrs and dir type (Go :125-132).
        let etc = &nodes["/etc"];
        assert!(etc.is_dir, "/etc missing or not a dir");
        assert_eq!(
            etc.xattrs.get("security.selinux").map(|v| v.as_slice()),
            Some(&b"system_u:object_r:etc_t:s0"[..]),
            "/etc selinux xattr"
        );

        // Root xattrs survive as well.
        assert_eq!(
            nodes["/"]
                .xattrs
                .get("security.selinux")
                .map(|v| v.as_slice()),
            Some(&b"system_u:object_r:root_t:s0"[..]),
            "/ selinux xattr"
        );

        // Hardlinks share an inode; nlink counts both (Go :134-144).
        let (ha, hb) = (&nodes["/hardlink-a"], &nodes["/hardlink-b"]);
        assert_eq!(ha.ino, hb.ino, "hardlink pair shares an inode");
        assert!(ha.nlink >= 2, "hardlink nlink = {}", ha.nlink);
        assert_eq!(ha.content, b"shared content");

        // Directory nlink = 2 + number of child directories (Go :146-153).
        assert_eq!(nodes["/usr"].nlink, 3, "/usr nlink (2 + 1 child dir)");

        // The internal log is zeros (determinism rule, xfs.go:1-18).
        let sb = decode_sb(&img);
        let log_off = sb.logstart.get() * BLOCK_SIZE as u64;
        let log_len = sb.logblocks.get() as u64 * BLOCK_SIZE as u64;
        assert!(log_off > 0 && log_len > 0);
        assert_eq!(
            read_bytes(&img, log_off, log_len as usize),
            vec![0u8; log_len as usize],
            "the internal log must be all zeros"
        );

        // The final counters account for every block: reserved
        // metadata, inode chunks, the log and the layout allocations.
        let mut seen = BTreeSet::new();
        let mut allocated: u64 = 0;
        for n in nodes.values() {
            if !seen.insert(n.ino) {
                continue;
            }
            allocated += n.extents.iter().map(|e| e.block_count).sum::<u64>();
        }
        let chunks = sb.icount.get() / INODES_PER_CHUNK as u64;
        let expected_free =
            sb.dblocks.get() - 16 - chunks * 8 - u64::from(sb.logblocks.get()) - allocated;
        assert_eq!(
            sb.fdblocks.get(),
            expected_free,
            "fdblocks must equal dblocks minus reserved minus allocated"
        );
    }

    // ------------------------------------------------------------------
    // TestXFSImageDeterministic :244.
    // ------------------------------------------------------------------

    #[test]
    fn deterministic_two_builds_identical() {
        let a = build(basic_files(), TEST_SIZE);
        let b = build(basic_files(), TEST_SIZE);
        let size = a.size();
        let mut buf_a = vec![0u8; 1024 * 1024];
        let mut buf_b = vec![0u8; 1024 * 1024];
        let mut off = 0u64;
        while off < size {
            let n = buf_a.len().min((size - off) as usize);
            a.read_at(off, &mut buf_a[..n]).unwrap();
            b.read_at(off, &mut buf_b[..n]).unwrap();
            assert_eq!(&buf_a[..n], &buf_b[..n], "images differ at offset {off}");
            off += n as u64;
        }
    }

    // ------------------------------------------------------------------
    // TestXFSImageNodeFormatDir :253.
    // ------------------------------------------------------------------

    #[test]
    fn node_format_dir_end_to_end() {
        // A directory with more than 500 entries needs NODE format.
        let mut entries = vec![
            EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr/bin", 0o755, 0, 0)),
        ];
        for i in 0..600 {
            entries.push(EntrySpec::File(FileSpec::new(
                format!("/usr/bin/file{i:04}"),
                0o644,
                0,
                0,
                format!("content {i}").into_bytes(),
            )));
        }
        let img = build(entries, TEST_SIZE);
        let nodes = walk(&img);
        let bin = &nodes["/usr/bin"];
        assert!(bin.is_dir, "/usr/bin missing");

        let bytes = inode_bytes(&img, bin.ino);
        let d = Dinode::read_from_bytes(&bytes).unwrap();
        assert_eq!(d.format, FMT_EXTENTS, "/usr/bin format is extents");

        // The extent map must reach the node block at dblock 8388608
        // and the free index at dblock 16777216 (Go :285-303).
        let mut saw_node = false;
        let mut saw_free = false;
        for e in &bin.extents {
            for off in e.start_off..e.start_off + e.block_count {
                if off == DIR_LEAF_DBLK {
                    saw_node = true;
                }
                if off == DIR_FREE_DBLK {
                    saw_free = true;
                }
            }
        }
        assert!(saw_node, "extents cover the node block at dblock 8388608");
        assert!(saw_free, "extents cover the free index at dblock 16777216");
        assert_eq!(d.nextents.get(), 4, "node dir carries four extents");

        // All 600 children resolve through the data blocks.
        let names: BTreeSet<String> = real_children(bin).map(|c| c.name.clone()).collect();
        assert_eq!(names.len(), 600, "/usr/bin children");
        assert_eq!(bin.size, bin.extents[0].block_count * BLOCK_SIZE as u64);

        // --- the DA3 node block at the pinned leaf dblock ---
        let node_phys = bin
            .extents
            .iter()
            .find(|e| e.start_off == DIR_LEAF_DBLK)
            .unwrap()
            .start_block;
        let node_blk = read_bytes(&img, node_phys * BLOCK_SIZE as u64, BLOCK_SIZE);
        assert_eq!(
            u16::from_be_bytes(node_blk[8..10].try_into().unwrap()),
            DIR3_NODE_MAGIC,
            "DA3 node magic"
        );
        assert!(verify_da3_crc(&node_blk), "node block CRC");
        assert_eq!(
            u16::from_be_bytes(node_blk[58..60].try_into().unwrap()),
            1,
            "node root level 1"
        );
        let nkeys = u16::from_be_bytes(node_blk[56..58].try_into().unwrap()) as usize;
        assert!(nkeys >= 2, "600 entries need more than one leaf");

        // --- the LEAFN blocks and their sibling chain ---
        let leaf_ext = bin
            .extents
            .iter()
            .find(|e| e.start_off == DIR_LEAF_DBLK + 1)
            .unwrap();
        let mut total_leaf_entries = 0usize;
        for i in 0..nkeys {
            let key = u32::from_be_bytes(node_blk[64 + i * 8..64 + i * 8 + 4].try_into().unwrap());
            let before =
                u32::from_be_bytes(node_blk[64 + i * 8 + 4..64 + i * 8 + 8].try_into().unwrap());
            assert_eq!(
                before,
                (DIR_LEAF_DBLK + 1 + i as u64) as u32,
                "node ptr {i} is the leaf dblock"
            );
            let leaf = read_bytes(
                &img,
                (leaf_ext.start_block + i as u64) * BLOCK_SIZE as u64,
                BLOCK_SIZE,
            );
            assert_eq!(
                u16::from_be_bytes(leaf[8..10].try_into().unwrap()),
                DIR3_LEAFN_MAGIC,
                "LEAFN magic in leaf {i}"
            );
            assert!(verify_da3_crc(&leaf), "leaf {i} CRC");
            let forw = u32::from_be_bytes(leaf[0..4].try_into().unwrap());
            let back = u32::from_be_bytes(leaf[4..8].try_into().unwrap());
            let want_forw = if i + 1 < nkeys {
                (DIR_LEAF_DBLK + 2 + i as u64) as u32
            } else {
                0
            };
            let want_back = if i > 0 {
                (DIR_LEAF_DBLK + i as u64) as u32
            } else {
                0
            };
            assert_eq!(forw, want_forw, "leaf {i} forw");
            assert_eq!(back, want_back, "leaf {i} back");
            let count = u16::from_be_bytes(leaf[56..58].try_into().unwrap()) as usize;
            total_leaf_entries += count;
            let mut prev_hash = 0u32;
            for j in 0..count {
                let h = u32::from_be_bytes(leaf[64 + j * 8..64 + j * 8 + 4].try_into().unwrap());
                assert!(h >= prev_hash, "leaf {i} entries sort by hash");
                prev_hash = h;
            }
            // The key for a child is the greatest hash it contains.
            let last = u32::from_be_bytes(
                leaf[64 + (count - 1) * 8..64 + (count - 1) * 8 + 4]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(key, last, "node key {i} is the greatest hash of leaf {i}");
        }
        assert_eq!(
            total_leaf_entries, 602,
            "leaves hold every entry incl . and .."
        );

        // --- the XDF3 free index at the pinned free dblock ---
        let data_blocks = bin
            .extents
            .iter()
            .find(|e| e.start_off == 0)
            .unwrap()
            .block_count;
        let free_ext = bin
            .extents
            .iter()
            .find(|e| e.start_off == DIR_FREE_DBLK)
            .unwrap();
        assert_eq!(
            free_ext.block_count, 1,
            "one free block for {data_blocks} data blocks"
        );
        let free = read_bytes(&img, free_ext.start_block * BLOCK_SIZE as u64, BLOCK_SIZE);
        assert_eq!(
            u32::from_be_bytes(free[0..4].try_into().unwrap()),
            DIR3_FREE_MAGIC,
            "XDF3 magic"
        );
        assert!(verify_dir3_crc(&free), "free block CRC");
        assert_eq!(
            u32::from_be_bytes(free[48..52].try_into().unwrap()),
            0,
            "firstdb 0"
        );
        assert_eq!(
            u32::from_be_bytes(free[52..56].try_into().unwrap()) as u64,
            data_blocks,
            "nvalid equals the data-block count"
        );
        assert_eq!(
            u32::from_be_bytes(free[56..60].try_into().unwrap()) as u64,
            data_blocks,
            "nused equals nvalid"
        );

        // Data blocks carry the XDD3 magic and valid CRCs.
        let data_ext = bin.extents.iter().find(|e| e.start_off == 0).unwrap();
        for i in 0..data_blocks {
            let blk = read_bytes(
                &img,
                (data_ext.start_block + i) * BLOCK_SIZE as u64,
                BLOCK_SIZE,
            );
            assert_eq!(
                u32::from_be_bytes(blk[0..4].try_into().unwrap()),
                DIR3_DATA_MAGIC,
                "XDD3 magic in data block {i}"
            );
            assert!(verify_dir3_crc(&blk), "data block {i} CRC");
        }
    }

    // ------------------------------------------------------------------
    // TestXFSImageHugeDirectoryFallsBackToNode :574.
    // ------------------------------------------------------------------

    #[test]
    fn huge_directory_falls_back_to_node() {
        // 250 bytes + 5-digit suffix = 255 bytes (NAME_MAX). 28700
        // children pack into more than 2016 data blocks, so
        // leaf1_capacity is negative and the directory falls back to
        // NODE format, whose free index spans two XDF3 blocks.
        let name = "f".repeat(250);
        let mut entries = vec![
            EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr/bin", 0o755, 0, 0)),
        ];
        const N: usize = 28700;
        for i in 0..N {
            entries.push(EntrySpec::File(FileSpec::new(
                format!("/usr/bin/{name}{i:05}"),
                0o644,
                0,
                0,
                Vec::new(),
            )));
        }
        let img = build(entries, TEST_SIZE);
        let nodes = walk(&img);
        let bin = &nodes["/usr/bin"];
        assert!(bin.is_dir, "/usr/bin missing");

        let count = real_children(bin).count();
        assert_eq!(count, N, "/usr/bin children");

        // The free index covers ceil(ndata/2016) blocks, not one
        // (Go :605-622).
        let data_blocks = bin
            .extents
            .iter()
            .find(|e| e.start_off == 0)
            .unwrap()
            .block_count;
        assert!(
            data_blocks > DIR_FREE_BESTS_MAX as u64,
            "data extent = {data_blocks} blocks; want more than one free-index block's worth"
        );
        let free_blocks = bin
            .extents
            .iter()
            .find(|e| e.start_off == DIR_FREE_DBLK)
            .unwrap()
            .block_count;
        let want = data_blocks.div_ceil(DIR_FREE_BESTS_MAX as u64);
        assert_eq!(free_blocks, want, "free index extent covers the ceil");
        assert_eq!(free_blocks, 2, "2050 data blocks need two XDF3 blocks");

        // The node root and leafn chain still verify.
        let d = Dinode::read_from_bytes(&inode_bytes(&img, bin.ino)).unwrap();
        assert_eq!(d.format, FMT_EXTENTS);
        assert_eq!(d.nextents.get(), 4);
        let node_phys = bin
            .extents
            .iter()
            .find(|e| e.start_off == DIR_LEAF_DBLK)
            .unwrap()
            .start_block;
        let node_blk = read_bytes(&img, node_phys * BLOCK_SIZE as u64, BLOCK_SIZE);
        assert_eq!(
            u16::from_be_bytes(node_blk[8..10].try_into().unwrap()),
            DIR3_NODE_MAGIC
        );
        assert!(verify_da3_crc(&node_blk), "node CRC");
    }

    // ------------------------------------------------------------------
    // TestXFSImageExtentsPastAGWindow :795.
    // ------------------------------------------------------------------

    #[test]
    fn extents_past_ag_window() {
        const SIZE: u64 = 18 * 1024 * 1024; // dblocks = 4608
        let mut entries = vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))];
        let mut want: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for i in 0..3u64 {
            let mut blk = vec![0u8; BLOCK_SIZE];
            for (j, b) in blk.iter_mut().enumerate() {
                *b = ((i * 37 + j as u64) & 0xff) as u8;
            }
            let mut data = Vec::with_capacity(700 * BLOCK_SIZE);
            for _ in 0..700 {
                data.extend_from_slice(&blk);
            }
            let name = format!("/big{i:02}");
            entries.push(EntrySpec::File(FileSpec::new(
                name.clone(),
                0o644,
                0,
                0,
                data.clone(),
            )));
            want.insert(name, data);
        }
        let img = build(entries, SIZE);

        let sb = decode_sb(&img);
        // Single-AG geometry: the one AG spans the whole filesystem
        // (Go :825-835).
        assert_eq!(sb.agcount.get(), 1, "agcount 1");
        assert_eq!(
            sb.agblocks.get() as u64,
            sb.dblocks.get(),
            "agblocks == dblocks"
        );
        let want_agblklog = (64 - (sb.dblocks.get() - 1).leading_zeros()) as u8;
        assert_eq!(sb.agblklog, want_agblklog, "agblklog = bits.Len(dblocks-1)");

        // Kernel window decode of every extent, using the
        // superblock's own numbers, plus full content read-back
        // (Go :837-864).
        let agblklog = sb.agblklog;
        let mut max_fsb = 0u64;
        let nodes = walk(&img);
        for (path, node) in &nodes {
            for ex in &node.extents {
                if ex.block_count == 0 {
                    continue;
                }
                for fsb in [ex.start_block, ex.start_block + ex.block_count - 1] {
                    let agno = fsb >> agblklog;
                    let agbno = fsb & ((1u64 << agblklog) - 1);
                    assert!(
                        agno < sb.agcount.get() as u64 && agbno < sb.agblocks.get() as u64,
                        "{path}: fsb {fsb} decodes as (agno {agno}, agbno {agbno}); the superblock allows agno < {} and agbno < {}",
                        sb.agcount.get(),
                        sb.agblocks.get()
                    );
                    max_fsb = max_fsb.max(fsb);
                }
            }
            if let Some(w) = want.get(path) {
                assert_eq!(
                    &node.content,
                    w,
                    "{path}: content mismatch ({} bytes read back)",
                    node.content.len()
                );
            }
        }
        // The extents must cross the old geometry's window edge at
        // 2^11 blocks (Go :865-870).
        assert!(
            max_fsb >= 2048,
            "greatest extent fsb = {max_fsb}; want at least 2048 (the old 2^11 window edge)"
        );
    }

    // ------------------------------------------------------------------
    // LEAF1 integration: the layout leaf arm end-to-end.
    // ------------------------------------------------------------------

    #[test]
    fn leaf_format_dir_end_to_end() {
        let mut entries = vec![
            EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr", 0o755, 0, 0)),
            EntrySpec::Dir(DirSpec::new("/usr/bin", 0o755, 0, 0)),
        ];
        for i in 0..200 {
            entries.push(EntrySpec::File(FileSpec::new(
                format!("/usr/bin/file{i:04}"),
                0o644,
                0,
                0,
                format!("content {i}").into_bytes(),
            )));
        }
        let img = build(entries, TEST_SIZE);
        let nodes = walk(&img);
        let bin = &nodes["/usr/bin"];
        assert_eq!(real_children(bin).count(), 200, "/usr/bin children");

        let bytes = inode_bytes(&img, bin.ino);
        let d = Dinode::read_from_bytes(&bytes).unwrap();
        assert_eq!(d.format, FMT_EXTENTS, "leaf dir format is extents");
        assert_eq!(d.nextents.get(), 2, "leaf dir carries two extents");
        let data = bin.extents.iter().find(|e| e.start_off == 0).unwrap();
        let leaf = bin
            .extents
            .iter()
            .find(|e| e.start_off == DIR_LEAF_DBLK)
            .unwrap();
        assert_eq!(leaf.block_count, 1, "one LEAF1 block");
        assert_eq!(
            d.size.get(),
            data.block_count * BLOCK_SIZE as u64,
            "dir size = ndata * blocksize"
        );
        assert_eq!(d.nblocks.get(), data.block_count + 1, "nblocks = ndata + 1");

        let leaf_blk = read_bytes(&img, leaf.start_block * BLOCK_SIZE as u64, BLOCK_SIZE);
        assert_eq!(
            u16::from_be_bytes(leaf_blk[8..10].try_into().unwrap()),
            DIR3_LEAF1_MAGIC,
            "LEAF1 magic"
        );
        assert!(verify_da3_crc(&leaf_blk), "LEAF1 CRC");
        assert_eq!(
            u32::from_be_bytes(leaf_blk[0..4].try_into().unwrap()),
            0,
            "forw 0"
        );
        assert_eq!(
            u32::from_be_bytes(leaf_blk[4..8].try_into().unwrap()),
            0,
            "back 0"
        );
        let count = u16::from_be_bytes(leaf_blk[56..58].try_into().unwrap()) as usize;
        assert_eq!(count, 202, "leaf holds 200 children plus . and ..");
        let bestcount = u32::from_be_bytes(leaf_blk[BLOCK_SIZE - 4..].try_into().unwrap());
        assert_eq!(bestcount as u64, data.block_count, "bestcount equals ndata");

        // Data blocks verify and every child inode resolves.
        for i in 0..data.block_count {
            let blk = read_bytes(&img, (data.start_block + i) * BLOCK_SIZE as u64, BLOCK_SIZE);
            assert_eq!(
                u32::from_be_bytes(blk[0..4].try_into().unwrap()),
                DIR3_DATA_MAGIC,
                "XDD3 magic in data block {i}"
            );
            assert!(verify_dir3_crc(&blk), "data block {i} CRC");
        }
        for c in real_children(bin) {
            let f = &nodes[&format!("/usr/bin/{}", c.name)];
            let idx: usize = c.name[4..].parse().unwrap();
            assert_eq!(f.content, format!("content {idx}").as_bytes());
        }
    }

    // ------------------------------------------------------------------
    // Device contract.
    // ------------------------------------------------------------------

    #[test]
    fn write_image_rejects_small_device() {
        let spec = XfsSpec::new(TEST_SIZE, uuid(), basic_files());
        let mut dev = InMemory::new(1024 * 1024).unwrap();
        let err =
            write_image(&mut dev, &spec).expect_err("a device smaller than the image must fail");
        assert!(
            err.to_string().contains("device"),
            "error must name the device, got: {err}"
        );
    }

    #[test]
    #[allow(clippy::identity_op)]
    fn write_image_rejects_log_geometry() {
        // TestXFSImageTooSmallForInternalLog :629 through the full entry.
        for size in [1 * 1024 * 1024, 4 * 1024 * 1024] {
            let spec = XfsSpec::new(
                size,
                uuid(),
                vec![EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0))],
            );
            let mut dev = InMemory::new(size).unwrap();
            let err = write_image(&mut dev, &spec).expect_err("the log must not fit");
            assert!(
                err.to_string().contains("too small"),
                "size {size}: error must state the image is too small, got: {err}"
            );
        }
    }

    #[test]
    fn write_image_minimum_geometry() {
        // Above the single-AG floor the build works (Go :640-644).
        let img = build(basic_files(), 5 * 1024 * 1024);
        let nodes = walk(&img);
        let pw = &nodes["/etc/passwd"];
        assert_eq!(pw.content, b"root:x:0:0:root:/root:/bin/bash\n");
        let sb = decode_sb(&img);
        assert_eq!(sb.dblocks.get(), 5 * 1024 * 1024 / BLOCK_SIZE as u64);
        assert_eq!(
            sb.logstart.get(),
            sb.dblocks.get() - u64::from(sb.logblocks.get())
        );
    }

    /// A device that counts writes and stores nothing, so oversized
    /// fixtures never touch real memory.
    struct CountingDev {
        size: u64,
        writes: usize,
    }

    impl BlockDevice for CountingDev {
        fn size(&self) -> u64 {
            self.size
        }
        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> std::io::Result<()> {
            self.writes += 1;
            Ok(())
        }
    }

    // A file of 2^21 blocks or more fails inside plan(), before the
    // writer touches the device. The content is all zeros and never
    // read, so the oversized fixture stays cheap.
    #[test]
    fn write_image_rejects_oversize_file_before_device_write() {
        let _big = crate::plan::EXTENT_LIMIT_FIXTURE_LOCK.lock().unwrap();
        let content = vec![0u8; ((1u64 << 21) * BLOCK_SIZE as u64) as usize];
        let spec = XfsSpec::new(
            10 << 30,
            uuid(),
            vec![
                EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
                EntrySpec::File(FileSpec::new("/big", 0o644, 0, 0, content)),
            ],
        );
        let mut dev = CountingDev {
            size: 10 << 30,
            writes: 0,
        };
        let err = write_image(&mut dev, &spec).expect_err("oversize file must fail");
        assert!(
            err.to_string().contains("file too large"),
            "error must name the oversize file, got {err}"
        );
        assert_eq!(
            dev.writes, 0,
            "the failure must fire before any device write"
        );
    }
}

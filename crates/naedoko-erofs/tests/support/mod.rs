//! Synthetic-image crafter ported from `internal/testutil/composefsfx`.
//!
//! Test-only tooling: builds raw EROFS images byte-by-byte. It does not
//! depend on crate internals and is shared by the hostile-walk tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

const BLOCK_SIZE: u64 = 4096;
const BLOCK_SIZE_BITS: u8 = 12;
const EROFS_MAGIC: u32 = 0xE0F5E1E2;
const COMPOSEFS_MAGIC: u32 = 0xD078629A;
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

/// Builds a diamond-chain image (see `walk_budget_test.go:19`).
///
/// Every level holds two dirents `a` and `b` both pointing at the single
/// directory of the next level. The graph is a DAG that doubles paths per level.
pub fn build_diamond_chain(levels: usize) -> Vec<u8> {
    let block_size = BLOCK_SIZE;
    let first_nid = FIRST_NID;
    let inode_end = (first_nid + levels as u64) * 32;
    let dir_block0 = inode_end.div_ceil(block_size);
    let total_blocks = dir_block0 + levels as u64;
    let mut img = vec![0u8; (total_blocks * block_size) as usize];

    // composefs header
    u32le(&mut img, 0, COMPOSEFS_MAGIC);
    u32le(&mut img, 4, 1);
    u32le(&mut img, 0x0c, 0);

    // superblock at 1024
    let sb = &mut img[SUPER_OFFSET..];
    u32le(sb, 0x00, EROFS_MAGIC);
    sb[0x0c] = BLOCK_SIZE_BITS;
    u16le(sb, 0x0e, first_nid as u16);
    // inos: 1<<levels -1 (exponential to test image-size clamp)
    let inos = if levels >= 64 {
        u64::MAX
    } else {
        (1u64 << levels).wrapping_sub(1)
    };
    // For levels=0, inos=0? But levels>=1 in tests.
    sb[0x10..0x18].copy_from_slice(&inos.to_le_bytes());
    u32le(sb, 0x24, total_blocks as u32);
    u32le(sb, 0x28, 0);
    u32le(sb, 0x2c, 0);

    for k in 0..levels {
        let nid = first_nid + k as u64;
        let ino_off = (nid * 32) as usize;
        // compact inode, FLAT_PLAIN dir
        u16le(&mut img, ino_off, 0); // i_format
        u16le(&mut img, ino_off + 2, 0); // icount
        u16le(&mut img, ino_off + 4, 0x41ED); // dir 0755
        u16le(&mut img, ino_off + 6, 4); // nlink

        let mut names: Vec<&str> = vec![".", ".."];
        let mut targets: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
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

        // dirent block
        let blk_off = ((dir_block0 + k as u64) * block_size) as usize;
        let mut nameoff = 12 * names.len();
        for (i, name) in names.iter().enumerate() {
            let target = *targets.get(name).unwrap();
            u64le(&mut img, blk_off + i * 12, target);
            u16le(&mut img, blk_off + i * 12 + 8, nameoff as u16);
            img[blk_off + i * 12 + 10] = 2; // ftype dir
            img[blk_off + nameoff..blk_off + nameoff + name.len()].copy_from_slice(name.as_bytes());
            nameoff += name.len();
        }
    }

    img
}

/// Builds a wide, deep hostile image (see the final-review memory
/// amplification finding). Every level holds `width` dirents that all point
/// at the single directory of the next level, `depth` levels deep, each with
/// valid `.` and `..` dirents. The last level points back at the root, so a
/// walk that survives the dive reports a dirent cycle instead of grinding
/// the full `width^depth` path count against the budget.
pub fn build_wide_deep_chain(width: usize, depth: usize) -> Vec<u8> {
    let block_size = BLOCK_SIZE;
    let first_nid = FIRST_NID;
    let inode_end = (first_nid + depth as u64) * 32;
    let dir_block0 = inode_end.div_ceil(block_size);
    let total_blocks = dir_block0 + depth as u64;
    let mut img = vec![0u8; (total_blocks * block_size) as usize];

    u32le(&mut img, 0, COMPOSEFS_MAGIC);
    u32le(&mut img, 4, 1);
    u32le(&mut img, 0x0c, 0);

    let sb = &mut img[SUPER_OFFSET..];
    u32le(sb, 0x00, EROFS_MAGIC);
    sb[0x0c] = BLOCK_SIZE_BITS;
    u16le(sb, 0x0e, first_nid as u16);
    sb[0x10..0x18].copy_from_slice(&(depth as u64).to_le_bytes());
    u32le(sb, 0x24, total_blocks as u32);
    u32le(sb, 0x28, 0);
    u32le(sb, 0x2c, 0);

    for k in 0..depth {
        let nid = first_nid + k as u64;
        let ino_off = (nid * 32) as usize;
        u16le(&mut img, ino_off, 0); // i_format: FLAT_PLAIN dir
        u16le(&mut img, ino_off + 2, 0); // i_xattr_icount
        u16le(&mut img, ino_off + 4, 0x41ED); // dir 0755
        u16le(&mut img, ino_off + 6, 4); // nlink

        let child_target = if k + 1 < depth { nid + 1 } else { first_nid };
        let mut names: Vec<(String, u64)> = vec![
            (".".to_string(), nid),
            ("..".to_string(), if k == 0 { nid } else { nid - 1 }),
        ];
        for i in 0..width {
            names.push((format!("d{i:03}"), child_target));
        }
        let mut size = 0usize;
        for (name, _) in &names {
            size += 12 + name.len();
        }
        u32le(&mut img, ino_off + 8, size as u32);
        u32le(&mut img, ino_off + 0x10, (dir_block0 + k as u64) as u32);
        u32le(&mut img, ino_off + 0x14, nid as u32);

        let blk_off = ((dir_block0 + k as u64) * block_size) as usize;
        let mut nameoff = 12 * names.len();
        for (i, (name, target)) in names.iter().enumerate() {
            u64le(&mut img, blk_off + i * 12, *target);
            u16le(&mut img, blk_off + i * 12 + 8, nameoff as u16);
            img[blk_off + i * 12 + 10] = 2; // ftype dir
            img[blk_off + nameoff..blk_off + nameoff + name.len()].copy_from_slice(name.as_bytes());
            nameoff += name.len();
        }
    }

    img
}

/// Builds an image whose root holds `m` dirent entries that all point at
/// one CHUNK_BASED file carrying a `k`-entry all-NULL_ADDR chunk array
/// (the same-nid revisit shape from the verifier's quadratic-work audit).
pub fn build_same_nid_chunk_revisit(m: usize, k: usize) -> Vec<u8> {
    let block_size = BLOCK_SIZE;
    let first_nid = FIRST_NID;
    let file_nid = first_nid + 1;
    // Inode slots are 4-aligned, so the chunk array starts 4-aligned.
    let chunk_start = ((file_nid + 1) * 32) as usize;
    let inode_end = chunk_start + k * 4;
    let entries_per_block = 227usize;
    let total_entries = m + 2;
    let dir_blocks = total_entries.div_ceil(entries_per_block);
    let dir_block0 = inode_end.div_ceil(block_size as usize);
    let total_blocks = dir_block0 + dir_blocks;
    let mut img = vec![0u8; total_blocks * block_size as usize];

    u32le(&mut img, 0, COMPOSEFS_MAGIC);
    u32le(&mut img, 4, 1);
    u32le(&mut img, 0x0c, 0);

    let sb = &mut img[SUPER_OFFSET..];
    u32le(sb, 0x00, EROFS_MAGIC);
    sb[0x0c] = BLOCK_SIZE_BITS;
    u16le(sb, 0x0e, first_nid as u16);
    sb[0x10..0x18].copy_from_slice(&((m + 1) as u64).to_le_bytes());
    u32le(sb, 0x24, total_blocks as u32);
    u32le(sb, 0x28, 0);
    u32le(sb, 0x2c, 0);

    // root inode FLAT_PLAIN
    let root_off = (first_nid * 32) as usize;
    u16le(&mut img, root_off, 0);
    u16le(&mut img, root_off + 2, 0);
    u16le(&mut img, root_off + 4, 0x41ED);
    u16le(&mut img, root_off + 6, (m + 2) as u16);
    u32le(
        &mut img,
        root_off + 8,
        (dir_blocks as u32) * block_size as u32,
    );
    u32le(&mut img, root_off + 0x10, dir_block0 as u32);
    u32le(&mut img, root_off + 0x14, first_nid as u32);

    // CHUNK_BASED file: size covers k blocks, chunk array of k
    // EROFS_NULL_ADDR entries inline after the inode.
    let file_off = (file_nid * 32) as usize;
    u16le(&mut img, file_off, 4 << 1);
    u16le(&mut img, file_off + 2, 0);
    u16le(&mut img, file_off + 4, 0x81A4); // regular 0644
    u16le(&mut img, file_off + 6, 1);
    u32le(&mut img, file_off + 8, (k as u32) * 4096);
    u32le(&mut img, file_off + 0x14, file_nid as u32);
    for c in 0..k {
        u32le(&mut img, chunk_start + c * 4, 0xffffffff);
    }

    // dirent blocks: ".", "..", then m entries all pointing at the file.
    struct Entry {
        name: String,
        nid: u64,
        ftype: u8,
    }
    let mut entries: Vec<Entry> = vec![
        Entry {
            name: ".".to_string(),
            nid: first_nid,
            ftype: 2,
        },
        Entry {
            name: "..".to_string(),
            nid: first_nid,
            ftype: 2,
        },
    ];
    for i in 0..m {
        entries.push(Entry {
            name: format!("f{i:05}"),
            nid: file_nid,
            ftype: 1,
        });
    }
    let mut written = 0usize;
    for b in 0..dir_blocks {
        let blk_off = (dir_block0 + b) * block_size as usize;
        let mut count = entries_per_block;
        if entries.len() - written < count {
            count = entries.len() - written;
        }
        let mut off = 12 * count;
        for j in 0..count {
            let e = &entries[written + j];
            u64le(&mut img, blk_off + j * 12, e.nid);
            u16le(&mut img, blk_off + j * 12 + 8, off as u16);
            img[blk_off + j * 12 + 10] = e.ftype;
            img[blk_off + off..blk_off + off + e.name.len()].copy_from_slice(e.name.as_bytes());
            off += e.name.len();
        }
        written += count;
    }

    img
}

/// Builds a root-loop image (see `walk_budget_test.go:92`).
pub fn build_root_loop() -> Vec<u8> {
    let mut img = vec![0u8; (2 * BLOCK_SIZE) as usize];

    u32le(&mut img, 0, COMPOSEFS_MAGIC);
    u32le(&mut img, 4, 1);
    u32le(&mut img, 0x0c, 0);

    let sb = &mut img[SUPER_OFFSET..];
    u32le(sb, 0x00, EROFS_MAGIC);
    sb[0x0c] = BLOCK_SIZE_BITS;
    u16le(sb, 0x0e, FIRST_NID as u16);
    sb[0x10..0x18].copy_from_slice(&2u64.to_le_bytes());
    u32le(sb, 0x24, 2);
    u32le(sb, 0x28, 0);
    u32le(sb, 0x2c, 0);

    let ino_off = (FIRST_NID * 32) as usize;
    u16le(&mut img, ino_off, 0);
    u16le(&mut img, ino_off + 2, 0);
    u16le(&mut img, ino_off + 4, 0x41ED);
    u16le(&mut img, ino_off + 6, 3);
    // size = 12*3+7 (".", "..", "loop" =1+2+4)
    u32le(&mut img, ino_off + 8, (12 * 3 + 1 + 2 + 4) as u32);
    u32le(&mut img, ino_off + 0x10, 1);
    u32le(&mut img, ino_off + 0x14, FIRST_NID as u32);

    let blk_off = BLOCK_SIZE as usize;
    let names = [".", "..", "loop"];
    let mut nameoff = 12 * names.len();
    for (j, name) in names.iter().enumerate() {
        u64le(&mut img, blk_off + j * 12, FIRST_NID);
        u16le(&mut img, blk_off + j * 12 + 8, nameoff as u16);
        img[blk_off + j * 12 + 10] = 2;
        img[blk_off + nameoff..blk_off + nameoff + name.len()].copy_from_slice(name.as_bytes());
        nameoff += name.len();
    }

    img
}

/// Builds a wide tree with `n` symlink entries.
pub fn build_wide_tree(n: usize, with_dots: bool) -> Vec<u8> {
    let block_size = BLOCK_SIZE;
    let first_nid = FIRST_NID;
    let symlink_slots = 4usize;
    let inode_end = (first_nid as usize + 1 + n * symlink_slots) * 32;
    let dir_block0 = inode_end.div_ceil(block_size as usize);
    let entries_per_block = 227usize;
    let total_entries = if with_dots { n + 2 } else { n };
    let dir_blocks = total_entries.div_ceil(entries_per_block);
    let total_blocks = dir_block0 + dir_blocks;
    let mut img = vec![0u8; total_blocks * block_size as usize];

    u32le(&mut img, 0, COMPOSEFS_MAGIC);
    u32le(&mut img, 4, 1);
    u32le(&mut img, 0x0c, 0);

    let sb = &mut img[SUPER_OFFSET..];
    u32le(sb, 0x00, EROFS_MAGIC);
    sb[0x0c] = BLOCK_SIZE_BITS;
    u16le(sb, 0x0e, first_nid as u16);
    sb[0x10..0x18].copy_from_slice(&(n as u64 + 1).to_le_bytes());
    u32le(sb, 0x24, total_blocks as u32);
    u32le(sb, 0x28, 0);
    u32le(sb, 0x2c, 0);

    // root inode FLAT_PLAIN
    let root_off = first_nid as usize * 32;
    u16le(&mut img, root_off, 0);
    u16le(&mut img, root_off + 2, 0);
    u16le(&mut img, root_off + 4, 0x41ED);
    u16le(&mut img, root_off + 6, (n + 2) as u16);
    u32le(&mut img, root_off + 0x10, dir_block0 as u32);

    // dirent blocks
    struct Entry {
        name: String,
        nid: u64,
        ftype: u8,
    }
    let mut entries: Vec<Entry> = Vec::new();
    if with_dots {
        entries.push(Entry {
            name: ".".to_string(),
            nid: first_nid,
            ftype: 2,
        });
        entries.push(Entry {
            name: "..".to_string(),
            nid: first_nid,
            ftype: 2,
        });
    }
    for i in 0..n {
        entries.push(Entry {
            name: format!("s-{i:04}"),
            nid: (first_nid + 1 + (i * symlink_slots) as u64),
            ftype: 7,
        });
    }

    let mut written = 0usize;
    for b in 0..dir_blocks {
        let blk_off = (dir_block0 + b) * block_size as usize;
        let mut count = entries_per_block;
        if entries.len() - written < count {
            count = entries.len() - written;
        }
        let mut off = 12 * count;
        for j in 0..count {
            let e = &entries[written + j];
            u64le(&mut img, blk_off + j * 12, e.nid);
            u16le(&mut img, blk_off + j * 12 + 8, off as u16);
            img[blk_off + j * 12 + 10] = e.ftype;
            img[blk_off + off..blk_off + off + e.name.len()].copy_from_slice(e.name.as_bytes());
            off += e.name.len();
        }
        written += count;
    }
    // dir size = dir_blocks * BLOCK_SIZE (as Go)
    u32le(
        &mut img,
        root_off + 8,
        dir_blocks as u32 * block_size as u32,
    );

    // symlink inodes FLAT_INLINE target "/x"
    for i in 0..n {
        let sym_off = (first_nid as usize + 1 + i * symlink_slots) * 32;
        u16le(&mut img, sym_off, 2 << 1);
        u16le(&mut img, sym_off + 2, 0);
        u16le(&mut img, sym_off + 4, 0xA1FF);
        u16le(&mut img, sym_off + 6, 1);
        u32le(&mut img, sym_off + 8, 2);
        u32le(
            &mut img,
            sym_off + 0x14,
            (first_nid + 1 + (i * symlink_slots) as u64) as u32,
        );
        img[sym_off + 32..sym_off + 32 + 2].copy_from_slice(b"/x");
    }

    img
}

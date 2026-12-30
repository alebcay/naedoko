//! The truncation sweep: the claimed-set rule and the boundary
//! derivation every scenario's fixture is cut against.
//!
//! The harness compiles into every test binary, and each binary uses a
//! subset of it, so an unused helper here is expected and allowed.

#![allow(dead_code)]

use super::load_fixture;
use naedoko_block::BlockDevice;
use naedoko_ext4::{Ext4Error, ExtentMap, FileSystem, Group, Inode, TreeEntry};
use naedoko_testutil::InMemory;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// The extents flag in `i_flags`: 0x80000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const EXTENTS_FLAG: u32 = 0x80000;

/// The mode bits that name a file's type: the `i_mode` table's
/// "mutually-exclusive file types" run from 0x1000 to 0xC000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_TYPE_MASK: u16 = 0xF000;

/// The `i_mode` type of a directory: S_IFDIR, 0x4000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_DIR: u16 = 0x4000;

/// Cuts the scenario's fixture at every boundary the helper derives
/// and asserts the rule the walk's truncation contract states.
///
/// A device the walk claims bytes past fails the extraction — with
/// [`Ext4Error::Truncated`], or with [`Ext4Error::NotExt4`] where the
/// cut leaves less than the superblock's first kilobyte — and a device
/// no claimed byte lies past extracts the same tree as the whole
/// fixture. The claimed set is what the walk itself reads:
/// [`extract_claiming`] runs the extraction through a device that
/// records every read, so the rule assumes nothing about where the
/// creator placed its structures. On a cut device the walk issues the
/// same reads until one fails — every read is bounds-checked before it
/// is issued, and a device read of a partial range fails — so a claimed
/// range past the cut is exactly what makes the extraction fail, and no
/// claimed range past it is exactly what lets the walk return the
/// uncut tree.
///
/// On the corpus's own layouts every derived boundary sits below a
/// claimed structure, because `flex_bg` packs each group's bitmaps and
/// inode tables into the first group's blocks, below the data blocks.
/// The readable arm still holds and is still asserted: it is what keeps
/// the sweep sound on the layouts where that packing stops holding — a
/// multi-group image whose later groups hold their own unreferenced
/// tables above the tree's data, where a cut at such a boundary must
/// leave the tree readable instead of failing it.
pub fn sweep(name: &str) {
    let data = load_fixture(name);
    let (tree, claimed) = extract_claiming(&data);
    for (cut, structural) in boundaries(&data) {
        let dev = InMemory::with_data(data[..cut].to_vec());
        let result = FileSystem::open(&dev).and_then(|fs| fs.extract_tree());
        if claimed_past(&claimed, cut) {
            if structural {
                assert!(
                    matches!(result, Err(Ext4Error::Truncated)),
                    "a device cut at byte {cut} of {name} must fail with Truncated"
                );
            } else {
                assert!(
                    result.is_err(),
                    "a device cut at byte {cut} of {name} must fail"
                );
            }
        } else {
            let extracted = result.unwrap_or_else(|e| {
                panic!("a device cut at byte {cut} of {name} must extract: {e}")
            });
            assert_eq!(
                extracted, tree,
                "a device cut at byte {cut} of {name}, which no claimed structure needs, must extract the same tree"
            );
        }
    }
}

/// Runs the extraction of `data` through a device that records every
/// read it serves, and returns the tree with the byte ranges the walk
/// read: the claimed set the sweep's rule asserts against.
pub fn extract_claiming(data: &[u8]) -> (Vec<TreeEntry>, Vec<(u64, u64)>) {
    let device = Recording {
        inner: InMemory::with_data(data.to_vec()),
        reads: RefCell::new(Vec::new()),
    };
    let tree = {
        let fs = FileSystem::open(&device).expect("the uncut fixture opens");
        fs.extract_tree().expect("the uncut fixture extracts")
    };
    let mut reads = device.reads.into_inner();
    reads.sort_unstable();
    (tree, reads)
}

/// Returns whether a claimed range extends past `cut`: a device of
/// `cut` bytes does not hold every byte the walk reads.
pub fn claimed_past(claimed: &[(u64, u64)], cut: usize) -> bool {
    claimed.iter().any(|&(_, end)| end > cut as u64)
}

/// Derives the truncation boundaries of `data` from the reader's own
/// parsed structures, with each cut mapped to whether it must fail
/// with `Truncated` in particular.
///
/// The byte offsets come from the parsed superblock, the parsed group
/// descriptors, the parsed inode records and the parsed extent maps,
/// never from the fixture's bytes, so regenerating a fixture cannot
/// move a structure past the sweep.
fn boundaries(data: &[u8]) -> BTreeMap<usize, bool> {
    let dev = InMemory::with_data(data.to_vec());
    let fs = FileSystem::open(&dev).unwrap();
    let sb = fs.superblock();
    let bs = usize::try_from(sb.block_size()).unwrap();

    let mut cuts: BTreeMap<usize, bool> = BTreeMap::new();
    // A boundary marked `truncated` must fail with Truncated; any
    // other boundary must fail at all. The superblock sweep meets both
    // shapes (a cut before the magic is NotExt4), so it asserts only
    // failure.
    let mark = |cuts: &mut BTreeMap<usize, bool>, at: usize, truncated: bool| {
        let set = cuts.get(&at).copied().unwrap_or(false) | truncated;
        cuts.insert(at, set);
    };

    // The superblock: 1024 bytes at byte 1024
    // (<https://docs.kernel.org/filesystems/ext4/super.html>), so the
    // region ends at byte 2048. Every 64-byte boundary from 0 through
    // it cuts the image inside or short of the superblock.
    for at in (0..=2048usize).step_by(64) {
        mark(&mut cuts, at, false);
    }

    // Each group descriptor. The descriptors form "a single table that
    // follows the superblock in the first block group"
    // (<https://docs.kernel.org/filesystems/ext4/blockgroup.html>): the
    // block after the block that holds the superblock's first byte.
    let gdt = (1024 / bs + 1) * bs;
    let desc_size = usize::from(sb.desc_size());
    // Each inode table block. The table spans the group's
    // s_inodes_per_group records of s_inode_size bytes, rounded up to
    // whole blocks (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
    let inode_size = usize::from(sb.inode_size());
    let per_block = bs / inode_size;
    let table_blocks = (sb.inodes_per_group() as usize).div_ceil(per_block);
    for group in 0..sb.group_count() {
        let at = gdt + group as usize * desc_size;
        mark(&mut cuts, at, true);
        let table =
            usize::try_from(fs.group_descriptor(Group(group)).unwrap().inode_table().0).unwrap();
        for block in 0..table_blocks {
            mark(&mut cuts, (table + block) * bs, true);
        }
    }

    // The first data block, s_first_data_block: 0 on this geometry, so
    // the cut falls before the superblock and only failure is
    // asserted (<https://docs.kernel.org/filesystems/ext4/super.html>).
    mark(&mut cuts, sb.first_data_block() as usize * bs, false);

    // The root directory's first data block, from its own extent map.
    let root = fs.read_inode(Inode(2)).unwrap();
    if let Ok(Some((physical, _))) =
        ExtentMap::from_inode(&fs, Inode(2), &root).and_then(|map| map.block_at(0))
    {
        mark(&mut cuts, usize::try_from(physical.0).unwrap() * bs, true);
    }

    // Every reachable inode: the external xattr block its i_file_acl
    // names, and the first extent index block its tree claims.
    let mut stack = vec![Inode(2)];
    let mut seen = BTreeSet::new();
    while let Some(ino) = stack.pop() {
        if !seen.insert(ino) {
            continue;
        }
        let inode = fs.read_inode(ino).unwrap();
        if inode.file_acl != 0 {
            mark(
                &mut cuts,
                usize::try_from(inode.file_acl).unwrap() * bs,
                true,
            );
        }
        // The extent root in i_block: eh_magic u16 at 0, eh_depth u16
        // at 6 (<https://docs.kernel.org/filesystems/ext4/ifork.html>).
        // A depth of one or more names interior index entries; the
        // first sits at offset 12, its child block number widening
        // from ei_leaf_lo u32 at 16 and ei_leaf_hi u16 at 20 the way
        // the kernel's ext4_idx_pblock widens it.
        if inode.flags & EXTENTS_FLAG != 0 {
            let magic = u16::from_le_bytes([inode.block[0], inode.block[1]]);
            let depth = u16::from_le_bytes([inode.block[6], inode.block[7]]);
            if magic == 0xF30A && depth >= 1 {
                let lo = u32::from_le_bytes(inode.block[16..20].try_into().unwrap());
                let hi = u16::from_le_bytes(inode.block[20..22].try_into().unwrap());
                let block = u64::from(lo) | (u64::from(hi) << 32);
                mark(&mut cuts, usize::try_from(block).unwrap() * bs, true);
            }
        }
        if inode.mode & MODE_TYPE_MASK == MODE_DIR {
            for entry in fs.list_dir(ino).unwrap() {
                if entry.name != b"." && entry.name != b".." {
                    stack.push(entry.ino);
                }
            }
        }
    }
    cuts
}

/// A block device that records every read it serves: the oracle for
/// what the walk claims. The reader never writes, and the wrapper
/// keeps the write path anyway, so a future test that writes through
/// it fails loudly instead of silently claiming nothing.
struct Recording {
    inner: InMemory,
    reads: RefCell<Vec<(u64, u64)>>,
}

impl BlockDevice for Recording {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        // A zero-length read claims nothing: it is a no-op that cannot
        // fail, whatever the device's size.
        if !buf.is_empty() {
            self.reads
                .borrow_mut()
                .push((offset, offset.saturating_add(buf.len() as u64)));
        }
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(offset, buf)
    }
}

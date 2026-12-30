//! The tree walk: [`TreeKind`], [`TreeEntry`] and
//! [`FileSystem::extract_tree`].

use crate::{
    Ext4Error, FileSystem, Inode, MODE_DIR, MODE_REG, MODE_SYMLINK, MODE_TYPE_MASK, XattrList,
};
use std::collections::BTreeSet;

/// The floor of the walk budget: the smallest entry allowance any
/// image gets, so a legitimate small image with many hardlink names
/// is never refused.
const WALK_BUDGET_FLOOR: u64 = 1 << 20;

/// The ceiling of the walk budget: even an image that declares a
/// huge inode count never grants more entries than this.
const WALK_BUDGET_CEILING: u64 = 1 << 23;

/// Returns the entry budget of a walk over an image of `image_size`
/// bytes that declares `inodes` inodes, with its entry allowance
/// floored at `floor`.
///
/// A legitimate walk charges about one entry per dirent plus one per
/// directory, so four entries per inode the image can hold leave
/// ample room. An inode slot costs at least 32 bytes on any image the
/// reader accepts, so the effective count is the declared one capped
/// by the image size over 32: a small hostile artifact cannot declare
/// its way past the budget. The floor keeps small images walkable and
/// the ceiling bounds the largest.
///
/// The walk carries three image-derived legs: enqueued entries,
/// enqueued path bytes and device reads. Paths repeat parent prefixes,
/// so queued path bytes grow quadratically with depth while the names
/// cost image bytes once; the bytes leg bounds that amplification by
/// the image size. Directory and symlink reads amplify the same way
/// when extents are shared across inodes, so the reads leg bounds
/// them at 2x image bytes. The entries leg is the budget this
/// function returns; the bytes and reads legs are the image size and
/// twice it, mirroring the XFS reader's three-leg budget at
/// `crates/naedoko-xfs/src/verify.rs::WalkBudget`.
///
/// The divisor is the format's inode size: 32 bytes for ext4 compact
/// inodes (sibling EROFS uses the same 32 at
/// `crates/naedoko-erofs/src/verify.rs::walk_budget_for`; XFS uses 512 at
/// `crates/naedoko-xfs/src/verify.rs::walk_budget_for` via `INODE_SIZE`; OSTree at
/// `crates/naedoko-ostree/src/walk.rs::MAX_WALK_VISITS` takes an explicit budget).
fn walk_budget(inodes: u64, image_size: u64, floor: u64) -> u64 {
    let effective = inodes.min(image_size / 32);
    effective
        .saturating_mul(4)
        .max(floor)
        .min(WALK_BUDGET_CEILING)
}

/// Walk budget with three image-derived legs: enqueued entries,
/// enqueued path bytes and device reads. Paths repeat parent
/// prefixes, so queued path bytes grow quadratically with depth while
/// the names cost image bytes once; the bytes leg bounds that
/// amplification by the image size. Directory and symlink reads
/// amplify the same way when extents are shared across inodes, so
/// the reads leg bounds them before any post-walk check.
struct WalkBudget {
    entries_limit: u64,
    entries_used: u64,
    bytes_limit: u64,
    bytes_used: u64,
    reads_limit: u64,
    reads_used: u64,
}

impl WalkBudget {
    /// Returns the budget for an image of `image_size` bytes that
    /// declares `inodes` inodes, with its entry allowance floored at
    /// `floor`.
    fn new(inodes: u64, image_size: u64, floor: u64) -> WalkBudget {
        WalkBudget {
            entries_limit: walk_budget(inodes, image_size, floor),
            entries_used: 0,
            bytes_limit: image_size,
            bytes_used: 0,
            reads_limit: image_size.saturating_mul(2),
            reads_used: 0,
        }
    }

    fn charge_into(used: &mut u64, limit: u64, n: u64) -> Result<(), Ext4Error> {
        *used = used.checked_add(n).ok_or(Ext4Error::BudgetExceeded)?;
        if *used > limit {
            return Err(Ext4Error::BudgetExceeded);
        }
        Ok(())
    }

    /// Charges `n` entries, failing with [`Ext4Error::BudgetExceeded`]
    /// past the limit.
    fn charge(&mut self, n: u64) -> Result<(), Ext4Error> {
        Self::charge_into(&mut self.entries_used, self.entries_limit, n)
    }

    fn charge_bytes(&mut self, n: u64) -> Result<(), Ext4Error> {
        Self::charge_into(&mut self.bytes_used, self.bytes_limit, n)
    }

    fn charge_reads(&mut self, n: u64) -> Result<(), Ext4Error> {
        Self::charge_into(&mut self.reads_used, self.reads_limit, n)
    }
}

/// What one extracted path holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeKind {
    /// A regular file, with its content: exactly `i_size` bytes.
    File {
        /// The file's data.
        content: Vec<u8>,
    },
    /// A directory. Its children are entries of their own; the entry
    /// carries the directory's own metadata only.
    Directory,
    /// A symlink, with its target.
    Symlink {
        /// The target, the bytes `readlink(2)` returns, as text: the
        /// manifest oracle and every corpus creator write targets
        /// that are text, and a target that is not UTF-8 names an
        /// image no declared tree can describe.
        target: String,
    },
}

/// One extracted path, with the metadata the tree round trip asserts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    /// The path from the root, starting with `/` and without a
    /// trailing separator.
    pub path: String,
    /// What the path holds.
    pub kind: TreeKind,
    /// `i_mode`: the file type and permission bits, for example
    /// `0o40755` for a `0755` directory.
    pub mode: u32,
    /// `i_uid`, the owner id.
    pub uid: u32,
    /// `i_gid`, the group id.
    pub gid: u32,
    /// `i_links_count`, the hard link count.
    pub nlink: u32,
    /// The inode's extended attributes, name and value pairs.
    pub xattrs: XattrList,
}

impl FileSystem<'_> {
    /// Extracts the whole tree, starting from the root, inode 2.
    ///
    /// The walk follows every dirent below the root, dot and dotdot
    /// excepted, and returns one [`TreeEntry`] per path: the root
    /// itself, `lost+found`, and every file, directory and symlink the
    /// image holds, sorted by path. Hardlinks are one inode under
    /// several names, so every name gets its own entry and all of them
    /// read the same inode. The errors of [`FileSystem::read_inode`],
    /// [`FileSystem::list_dir`], [`FileSystem::read_file`],
    /// [`FileSystem::read_symlink`] and [`FileSystem::xattrs`] pass
    /// through, so a device cut anywhere the walk reads fails with
    /// [`Ext4Error::Truncated`] and malformed metadata fails with the
    /// variant that names it.
    ///
    /// The walk adds its own rejections. A directory reached a second
    /// time, either through a loop or under a second name, fails with
    /// [`Ext4Error::BadDirectory`]: the format gives a directory one
    /// parent, and e2fsck's pass 3 rejects the shape
    /// ("DIRECTORY REFERENCE COUNT"), so the walk refuses it before it
    /// can walk a cycle forever. A name that is not UTF-8, or that no
    /// conformant creator can store — empty, or holding `/` or a NUL,
    /// the separator and the terminator every VFS name is built from
    /// (kernel fs/namei.c) — fails with [`Ext4Error::BadDirectory`],
    /// and a symlink target that is not UTF-8, or that holds a NUL
    /// inside, fails with [`Ext4Error::BadInode`], because the entry's
    /// path is text and the target becomes a path. An
    /// inode whose `i_mode` type names a fifo, a device or a socket
    /// fails with [`Ext4Error::BadInode`]: the tree carries no such
    /// kind, and the corpus and the phase-3b writer emit none.
    ///
    /// The walk is budgeted with three legs. Every entry it emits, the
    /// root included, charges one entry unit, and the budget is four
    /// entries per inode the image can hold — the declared count
    /// capped by the image size over 32 — with a floor of 2 ^ 20
    /// entries and a ceiling of 2 ^ 23. Enqueued path bytes charge the
    /// image size, and device reads charge twice it: a small hostile
    /// image cannot demand unbounded work or memory. The visited set
    /// stops loops, and the budget stops a deep chain, a collision set
    /// and amplified reads.
    pub fn extract_tree(&self) -> Result<Vec<TreeEntry>, Ext4Error> {
        self.extract_tree_with_floor(WALK_BUDGET_FLOOR)
    }

    /// Extracts the tree with the budget floor set to `floor`. The
    /// unit tests lower the floor to make the budget arithmetic
    /// visible, the way the composefs walk test lowers its
    /// `maxWalkEntries` (internal/composefs/composefs.go).
    fn extract_tree_with_floor(&self, floor: u64) -> Result<Vec<TreeEntry>, Ext4Error> {
        let mut out = Vec::new();
        let mut budget = WalkBudget::new(self.superblock.inodes_count(), self.device.size(), floor);
        // One work item per path: an explicit stack keeps the walk
        // off the call stack, so no depth the format can name
        // exhausts it.
        let mut stack: Vec<(Inode, String)> = Vec::new();
        budget.charge(1)?; // the root entry
        budget.charge_bytes(1)?; // "/" path bytes
        stack.push((Inode(2), String::from("/")));
        // The directory inodes already extracted. ext4 gives a
        // directory one parent, so a second visit is a loop or a
        // second name: both are malformed, and refusing them is what
        // keeps the walk finite.
        let mut visited: BTreeSet<Inode> = BTreeSet::new();
        while let Some((ino, path)) = stack.pop() {
            let inode = self.read_inode(ino)?;
            // Every inode read touches the device: the record plus
            // its xattr block when present. The reads leg is 2x image
            // bytes, so honest walks stay far below it while a hostile
            // extent sharing amplifies linearly.
            budget.charge_reads(u64::from(self.superblock.inode_size()))?;
            if inode.file_acl != 0 {
                budget.charge_reads(self.superblock.block_size())?;
            }
            let kind = match inode.mode & MODE_TYPE_MASK {
                MODE_DIR => {
                    if !visited.insert(ino) {
                        return Err(Ext4Error::BadDirectory);
                    }
                    budget.charge_reads(inode.size)?;
                    self.push_children(ino, &path, &mut stack, &mut budget)?;
                    TreeKind::Directory
                }
                MODE_SYMLINK => {
                    let raw = self.read_symlink(ino)?;
                    budget.charge_reads(raw.len() as u64)?;
                    let target = String::from_utf8(raw).map_err(|_| Ext4Error::BadInode)?;
                    // The target becomes a path the same way a dirent
                    // name does, and the same VFS rule applies: a
                    // NUL-terminated byte string cannot hold a NUL
                    // inside (kernel fs/namei.c), so a target with one
                    // names a different path than its size claims.
                    if target.contains('\0') {
                        return Err(Ext4Error::BadInode);
                    }
                    TreeKind::Symlink { target }
                }
                MODE_REG => {
                    let content = self.read_file(ino)?;
                    budget.charge_reads(content.len() as u64)?;
                    TreeKind::File { content }
                }
                _ => return Err(Ext4Error::BadInode),
            };
            out.push(TreeEntry {
                path,
                kind,
                mode: u32::from(inode.mode),
                uid: inode.uid,
                gid: inode.gid,
                nlink: inode.links,
                xattrs: self.xattrs(ino)?,
            });
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// Pushes the children of the directory `ino` at `path` onto the
    /// walk's stack, dot and dotdot excepted, charging the budget one
    /// unit and the path bytes per pushed child.
    ///
    /// A child's name becomes one path component of its entry's path.
    /// A name that is not UTF-8 fails with [`Ext4Error::BadDirectory`],
    /// and so does a name no conformant creator can store: the VFS
    /// builds every name from a NUL-terminated byte string and splits
    /// paths at `/` before any name reaches a directory
    /// (kernel fs/namei.c), so an empty name, or one that holds `/` or
    /// a NUL, is a corrupt record, not a path the walk could build.
    /// A walk that spends its budget fails with
    /// [`Ext4Error::BudgetExceeded`]. The errors of
    /// [`FileSystem::list_dir`] pass through.
    fn push_children(
        &self,
        ino: Inode,
        path: &str,
        stack: &mut Vec<(Inode, String)>,
        budget: &mut WalkBudget,
    ) -> Result<(), Ext4Error> {
        for child in self.list_dir(ino)? {
            if child.name == b"." || child.name == b".." {
                continue;
            }
            if child.name.is_empty() || child.name.contains(&b'/') || child.name.contains(&0) {
                return Err(Ext4Error::BadDirectory);
            }
            let name = String::from_utf8(child.name).map_err(|_| Ext4Error::BadDirectory)?;
            // Path bytes repeat parent prefixes, so total queued bytes
            // grow quadratically with chain depth; the bytes leg is the
            // image size, so an honest tree stays far below it while a
            // 10 MiB image with 8000 nested dirs would demand gigabytes.
            let child_len = if path == "/" {
                1u64.checked_add(name.len() as u64)
                    .ok_or(Ext4Error::BudgetExceeded)?
            } else {
                (path.len() as u64)
                    .checked_add(1)
                    .and_then(|v| v.checked_add(name.len() as u64))
                    .ok_or(Ext4Error::BudgetExceeded)?
            };
            budget.charge_bytes(child_len)?;
            budget.charge(1)?;
            // The root is the only path that ends in a separator, so
            // trimming it joins both shapes: "/" + name and
            // "/a" + "/" + name.
            let child_path = format!("{}/{}", path.trim_end_matches('/'), name);
            stack.push((child.ino, child_path));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{WALK_BUDGET_CEILING, WALK_BUDGET_FLOOR, walk_budget};
    use crate::TreeKind;
    use crate::write::{DirSpec, FileContent, FileSpec, FormatParams, Writer};
    use naedoko_testutil::InMemory;

    fn params(blocks: u64) -> FormatParams {
        FormatParams {
            uuid: [0u8; 16],
            blocks,
            block_size: 1024,
            inode_size: 256,
            inodes: Some(32),
            volume_name: String::new(),
            ext64bit: true,
            metadata_csum: true,
            has_journal: false,
        }
    }

    fn root() -> DirSpec {
        DirSpec {
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
        }
    }

    /// An image whose root holds one file under `names` names: the
    /// smallest shape whose walk charge grows with the bytes the image
    /// spends on names, the hardlink diamond.
    fn diamond_image(names: usize) -> InMemory {
        let p = params(2048);
        let total = p.blocks * u64::from(p.block_size);
        let mut dev = InMemory::new(total).unwrap();
        let mut w = Writer::format(&mut dev, &p, root()).unwrap();
        let content = b"shared".to_vec();
        let ino = w
            .write_file(
                "/name-0",
                FileSpec {
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    xattrs: Vec::new(),
                    content: FileContent {
                        size: content.len() as u64,
                        runs: vec![(0, content.clone().into())],
                    },
                },
            )
            .unwrap();
        for i in 1..names {
            w.link(ino, &format!("/name-{i}")).unwrap();
        }
        w.finish().unwrap();
        dev
    }

    #[test]
    fn walk_budget_scales_with_effective_inodes() {
        // With the floor lowered to 64 the arithmetic is visible:
        // four entries per effective inode, the declared count capped
        // by the image size over 32, never under the floor and never
        // over the ceiling.
        assert_eq!(walk_budget(100, 1024, 64), 128); // 4 * min(100, 32)
        assert_eq!(walk_budget(1, 1024, 64), 64); // the floor
        assert_eq!(walk_budget(0, 0, 64), 64); // an empty claim gets the floor
        assert_eq!(
            walk_budget(u32::MAX as u64, 1 << 30, 64),
            WALK_BUDGET_CEILING
        );
        // At the default floor a small image walks at least
        // 2 ^ 20 entries.
        assert_eq!(walk_budget(1, 1024, WALK_BUDGET_FLOOR), 1 << 20);
    }

    #[test]
    fn diamond_chain_exceeding_the_budget_fails() {
        // One inode under 200 names charges 202 entries: the root,
        // lost+found and every name. The image declares 32 inodes, so
        // the scaled budget is 4 * 32 = 128 even above the lowered
        // floor, and the walk fails with BudgetExceeded instead of
        // working through every name the image spent bytes on.
        let dev = diamond_image(200);
        let fs = crate::FileSystem::open(&dev).unwrap();
        assert!(
            matches!(
                fs.extract_tree_with_floor(64),
                Err(crate::Ext4Error::BudgetExceeded)
            ),
            "a diamond chain past the budget must fail with BudgetExceeded"
        );
    }

    #[test]
    fn small_diamond_still_extracts_fully() {
        // A hardlink diamond well under the floor extracts whole: both
        // names appear, each carrying the shared inode's content.
        let dev = diamond_image(4);
        let fs = crate::FileSystem::open(&dev).unwrap();
        let entries = fs.extract_tree().unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        for name in ["/lost+found", "/name-0", "/name-1", "/name-2", "/name-3"] {
            assert!(names.contains(&name), "the walk must keep {name}");
        }
        for entry in &entries {
            if let TreeKind::File { content } = &entry.kind {
                assert_eq!(content, b"shared");
                assert_eq!(entry.nlink, 4);
            }
        }
    }

    fn deep_chain_params() -> FormatParams {
        FormatParams {
            uuid: [0u8; 16],
            blocks: 2048,
            block_size: 1024,
            inode_size: 256,
            inodes: Some(512),
            volume_name: String::new(),
            ext64bit: true,
            metadata_csum: true,
            has_journal: false,
        }
    }

    fn deep_chain_image(depth: usize, name_len: usize) -> InMemory {
        let p = deep_chain_params();
        let total = p.blocks * u64::from(p.block_size);
        let mut dev = InMemory::new(total).unwrap();
        let mut w = Writer::format(&mut dev, &p, root()).unwrap();
        let name = "a".repeat(name_len);
        let mut parent = "/".to_string();
        for _ in 0..depth {
            let child_path = if parent == "/" {
                format!("/{name}")
            } else {
                format!("{parent}/{name}")
            };
            w.mkdir(
                &child_path,
                DirSpec {
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    xattrs: Vec::new(),
                },
            )
            .unwrap();
            parent = child_path;
        }
        w.finish().unwrap();
        dev
    }

    #[test]
    fn deep_chain_hits_path_bytes_budget() {
        // A deep chain's queued path bytes grow quadratically: each level
        // repeats its ancestors, so total path memory is ~N^2 * name_len.
        // With a 2 MiB image the bytes leg is 2 MiB; a chain of 250
        // levels with 100-byte names needs ~3 MiB and must fail with
        // BudgetExceeded, not an abort. The floor seam is used to keep
        // the test fast: a 64-entry floor would still allow the entries
        // leg to pass, so the failure is the bytes leg.
        let dev = deep_chain_image(250, 100);
        let fs = crate::FileSystem::open(&dev).unwrap();
        let err = fs.extract_tree_with_floor(64).unwrap_err();
        assert!(
            matches!(err, crate::Ext4Error::BudgetExceeded),
            "deep chain must hit path-bytes BudgetExceeded, got {err:?}"
        );
        // Also with the default floor the same image must still be
        // budget-limited, not OOM-aborted.
        let err2 = fs.extract_tree().unwrap_err();
        assert!(
            matches!(err2, crate::Ext4Error::BudgetExceeded),
            "deep chain with default floor must also be BudgetExceeded, got {err2:?}"
        );
    }

    #[test]
    fn honest_tree_of_realistic_depth_still_walks() {
        // A realistic tree of depth 10 with 100-byte names stays far
        // below all three legs: entries ~12, path bytes ~5 KiB, reads
        // ~10 KiB against a 2 MiB image and 4 MiB reads leg.
        let dev = deep_chain_image(10, 100);
        let fs = crate::FileSystem::open(&dev).unwrap();
        let entries = fs.extract_tree().expect("honest depth 10 must walk");
        // Root + lost+found + 10 nested dirs = 12 entries.
        assert_eq!(entries.len(), 12, "honest tree should have 12 entries");
        // The deepest path should be present: "/a.../a..." with 10 components.
        let name = "a".repeat(100);
        let mut deepest = String::from("/");
        for i in 0..10 {
            if i == 0 {
                deepest = format!("/{name}");
            } else {
                deepest = format!("{deepest}/{name}");
            }
        }
        assert!(
            entries.iter().any(|e| e.path == deepest),
            "deepest nested dir {deepest:?} must be present"
        );
    }

    fn reads_amplified_image(names: usize, content_len: usize) -> InMemory {
        // Reuse deep-chain params: 2 MiB image, 512 inodes gives 2048 entry budget
        // and 4 MiB reads budget, so entries and bytes stay safe while reads amplify.
        let p = deep_chain_params();
        let total = p.blocks * u64::from(p.block_size);
        let mut dev = InMemory::new(total).unwrap();
        let mut w = Writer::format(&mut dev, &p, root()).unwrap();
        let content = vec![b'a'; content_len];
        let ino = w
            .write_file(
                "/name-0",
                FileSpec {
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    xattrs: Vec::new(),
                    content: FileContent {
                        size: content.len() as u64,
                        runs: vec![(0, content.clone().into())],
                    },
                },
            )
            .unwrap();
        for i in 1..names {
            w.link(ino, &format!("/name-{i}")).unwrap();
        }
        w.finish().unwrap();
        dev
    }

    #[test]
    fn reads_leg_budget_exceeded() {
        // Reads amplify via shared extents: one 30 KiB file under 200 names
        // charges ~6 MiB of reads (200 * 30 KiB plus inode headers) against a
        // 2 MiB image with 4 MiB reads ceiling. Entries (202 < 2048) and path
        // bytes (~1.5 KiB < 2 MiB) stay well below their legs, so BudgetExceeded
        // must come from the reads leg.
        let dev = reads_amplified_image(200, 30 * 1024);
        let fs = crate::FileSystem::open(&dev).unwrap();
        let err = fs.extract_tree_with_floor(64).unwrap_err();
        assert!(
            matches!(err, crate::Ext4Error::BudgetExceeded),
            "amplified reads must hit BudgetExceeded via reads leg, got {err:?}"
        );
        // Default floor must also be budget-limited.
        let err2 = fs.extract_tree().unwrap_err();
        assert!(
            matches!(err2, crate::Ext4Error::BudgetExceeded),
            "amplified reads with default floor must also be BudgetExceeded, got {err2:?}"
        );
    }
}

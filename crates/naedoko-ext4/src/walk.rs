//! The tree walk: [`TreeKind`], [`TreeEntry`] and
//! [`FileSystem::extract_tree`].

use crate::{Ext4Error, FileSystem, Inode, MODE_DIR, MODE_SYMLINK, MODE_TYPE_MASK, XattrList};
use std::collections::BTreeSet;

/// The `i_mode` type of a regular file: S_IFREG, 0x8000
/// (<https://docs.kernel.org/filesystems/ext4/inodes.html>).
const MODE_REG: u16 = 0x8000;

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
    pub fn extract_tree(&self) -> Result<Vec<TreeEntry>, Ext4Error> {
        let mut out = Vec::new();
        // One work item per path: an explicit stack keeps the walk
        // off the call stack, so no depth the format can name
        // exhausts it.
        let mut stack = vec![(Inode(2), String::from("/"))];
        // The directory inodes already extracted. ext4 gives a
        // directory one parent, so a second visit is a loop or a
        // second name: both are malformed, and refusing them is what
        // keeps the walk finite.
        let mut visited: BTreeSet<Inode> = BTreeSet::new();
        while let Some((ino, path)) = stack.pop() {
            let inode = self.read_inode(ino)?;
            let kind = match inode.mode & MODE_TYPE_MASK {
                MODE_DIR => {
                    if !visited.insert(ino) {
                        return Err(Ext4Error::BadDirectory);
                    }
                    self.push_children(ino, &path, &mut stack)?;
                    TreeKind::Directory
                }
                MODE_SYMLINK => {
                    let target = self.read_symlink(ino)?;
                    let target = String::from_utf8(target).map_err(|_| Ext4Error::BadInode)?;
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
                MODE_REG => TreeKind::File {
                    content: self.read_file(ino)?,
                },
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
    /// walk's stack, dot and dotdot excepted.
    ///
    /// A child's name becomes one path component of its entry's path.
    /// A name that is not UTF-8 fails with [`Ext4Error::BadDirectory`],
    /// and so does a name no conformant creator can store: the VFS
    /// builds every name from a NUL-terminated byte string and splits
    /// paths at `/` before any name reaches a directory
    /// (kernel fs/namei.c), so an empty name, or one that holds `/` or
    /// a NUL, is a corrupt record, not a path the walk could build.
    /// The errors of [`FileSystem::list_dir`] pass through.
    fn push_children(
        &self,
        ino: Inode,
        path: &str,
        stack: &mut Vec<(Inode, String)>,
    ) -> Result<(), Ext4Error> {
        for child in self.list_dir(ino)? {
            if child.name == b"." || child.name == b".." {
                continue;
            }
            if child.name.is_empty() || child.name.contains(&b'/') || child.name.contains(&0) {
                return Err(Ext4Error::BadDirectory);
            }
            let name = String::from_utf8(child.name).map_err(|_| Ext4Error::BadDirectory)?;
            // The root is the only path that ends in a separator, so
            // trimming it joins both shapes: "/" + name and
            // "/a" + "/" + name.
            let child_path = format!("{}/{}", path.trim_end_matches('/'), name);
            stack.push((child.ino, child_path));
        }
        Ok(())
    }
}

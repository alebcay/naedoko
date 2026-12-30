//! Hardlink groups: several dirents that name one inode, and the
//! shared inode's link count.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use naedoko_ext4::{FileSystem, Inode};
use naedoko_testutil::InMemory;

/// The committed bytes of tree/a.txt: the content the three-path
/// group shares.
const A_CONTENT: &[u8] = b"naedoko-hardlink-group-a\n";

/// The committed bytes of tree/b.txt: the content the two-path group
/// shares.
const B_CONTENT: &[u8] = b"naedoko-hardlink-group-b\n";

/// The staging container's security.selinux label, 50 bytes with the
/// trailing NUL, the value debugfs ea_get prints on the committed
/// fixtures. The manifest's [[xattr]] records pin it on the two
/// shared inodes, so the committed bytes are exactly these whatever
/// the container labels the tree with.
const LABEL: &[u8] = b"system_u:object_r:container_file_t:s0:c1022,c1023\0";

/// Resolves an absolute image path to its inode, one component per
/// directory: the manifest's paths are the test's input.
fn resolve(fs: &FileSystem, path: &str) -> Inode {
    let mut dir = Inode(2);
    for component in path.trim_start_matches('/').split('/') {
        dir = fs.lookup(dir, component.as_bytes()).unwrap();
    }
    dir
}

#[test]
fn loads_the_hardlinks_manifest() {
    let m = harness::load_manifest("hardlinks");
    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.block_size, 4096);
    assert_eq!(m.fs.inode_size, 512);
    assert!(!m.fs.reindex);
    assert_eq!(m.fs.features.len(), 12);
    assert_eq!(
        m.fs.uuid,
        [
            0x2e, 0x7b, 0x4d, 0x9f, 0x1c, 0x8a, 0x4f, 0x36, 0xb5, 0xd0, 0x9a, 0x3e, 0x7c, 0x2f,
            0x8b, 0x4d
        ]
    );
    assert_eq!(
        m.fs.hash_seed,
        [
            0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
            0x22, 0x33
        ]
    );
    assert!(m.overrides.is_empty());
    assert!(m.sparse.is_empty());
    assert!(m.symlinks.is_empty());
    // The label pins: one record per shared inode, so every member
    // path carries the same bytes.
    assert_eq!(m.xattrs.len(), 2);
    for record in &m.xattrs {
        assert_eq!(record.name, "security.selinux");
        assert_eq!(record.value, LABEL);
    }
    assert_eq!(m.xattrs[0].path, "/a.txt");
    assert_eq!(m.xattrs[1].path, "/b.txt");
    // The two groups: three paths over one inode, then the smallest
    // group the strict loader accepts.
    assert_eq!(m.hardlinks.len(), 2);
    assert_eq!(
        m.hardlinks[0].paths,
        ["/a.txt", "/link-to-a.txt", "/second-link.txt"]
    );
    assert_eq!(m.hardlinks[1].paths, ["/b.txt", "/link-to-b.txt"]);
}

#[test]
fn links_count_is_three() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("hardlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    // "i_links_count: Hard link count"
    // (<https://docs.kernel.org/filesystems/ext4/inodes.html>): every
    // member dirent names one inode, and that inode counts three.
    let mut shared = None;
    for path in ["/a.txt", "/link-to-a.txt", "/second-link.txt"] {
        let ino = resolve(&fs, path);
        assert_eq!(fs.read_inode(ino).unwrap().links, 3, "{path}");
        match shared {
            None => shared = Some(ino),
            Some(first) => assert_eq!(first, ino, "{path} must name the group's inode"),
        }
    }
    let shared = shared.unwrap();
    // The root's listing names that inode three times, the shape
    // debugfs -R "ls -l /" shows on the committed fixture.
    let entries = fs.list_dir(Inode(2)).unwrap();
    for name in ["a.txt", "link-to-a.txt", "second-link.txt"] {
        let entry = entries
            .iter()
            .find(|entry| entry.name == name.as_bytes())
            .unwrap_or_else(|| panic!("the root must list {name}"));
        assert_eq!(entry.ino, shared, "{name}");
        // file_type 1: a regular file
        // (<https://docs.kernel.org/filesystems/ext4/directory.html>).
        assert_eq!(entry.kind, 1, "{name}");
    }
    // The shared inode is the staged file: a 0644 regular file of
    // a.txt's size.
    let inode = fs.read_inode(shared).unwrap();
    assert_eq!(inode.mode, 0o100644);
    assert_eq!(inode.size, A_CONTENT.len() as u64);
}

#[test]
fn all_paths_read_same_content() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("hardlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    // One inode, one extent tree: every member path reads the same
    // bytes.
    for path in ["/a.txt", "/link-to-a.txt", "/second-link.txt"] {
        assert_eq!(
            fs.read_file(resolve(&fs, path)).unwrap(),
            A_CONTENT,
            "{path}"
        );
    }
}

#[test]
fn extraction_reports_one_group() {
    // The expected tree the manifest derives: every group's paths
    // share one inode at nlink equal to the group's size, and exactly
    // one group sits at nlink 3.
    let m = harness::load_manifest("hardlinks");
    let dev: InMemory = InMemory::with_data(harness::load_fixture("hardlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    let mut groups_at_three = 0;
    for group in &m.hardlinks {
        let mut shared = None;
        for path in &group.paths {
            let ino = resolve(&fs, path);
            match shared {
                None => shared = Some(ino),
                Some(first) => assert_eq!(first, ino, "{path} must share the group's inode"),
            }
        }
        let links = fs.read_inode(shared.unwrap()).unwrap().links;
        assert_eq!(
            links as usize,
            group.paths.len(),
            "every group member sits at nlink equal to the group size"
        );
        if links == 3 {
            groups_at_three += 1;
        }
    }
    assert_eq!(groups_at_three, 1, "exactly one group sits at nlink 3");
}

#[test]
fn minimal_group_of_two_shares_one_inode() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("hardlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    // The smallest group the strict loader accepts: two paths, one
    // inode, links 2, the same content through both.
    let b = resolve(&fs, "/b.txt");
    assert_eq!(resolve(&fs, "/link-to-b.txt"), b);
    assert_eq!(fs.read_inode(b).unwrap().links, 2);
    assert_eq!(fs.read_file(b).unwrap(), B_CONTENT);
}

#[test]
fn group_members_share_the_inode_xattrs() {
    let dev: InMemory = InMemory::with_data(harness::load_fixture("hardlinks"));
    let fs = FileSystem::open(&dev).unwrap();
    // Extended attributes live on the inode, so every member path
    // lists the same pairs: the pinned 50-byte selinux label and
    // nothing else.
    for path in [
        "/a.txt",
        "/link-to-a.txt",
        "/second-link.txt",
        "/b.txt",
        "/link-to-b.txt",
    ] {
        assert_eq!(
            fs.xattrs(resolve(&fs, path)).unwrap(),
            vec![(b"security.selinux".to_vec(), LABEL.to_vec())],
            "{path}"
        );
    }
}

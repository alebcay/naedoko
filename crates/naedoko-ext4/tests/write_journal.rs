//! The journal spans block groups when no single group holds it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_block::{BlockDevice, InMemory};
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{ExtentMap, FileSystem, Inode};

#[test]
fn journal_spans_groups_when_no_run_holds_it() {
    // 16384 blocks of 1024 bytes form 2 groups of 8192. Requesting
    // 16384 inodes forces an inode table of 4096 blocks per group, so
    // each group holds 4092 usable blocks while the size-capped
    // journal needs 4096: no contiguous run can hold it. This is the
    // 10 GiB subject's wall with the default inode count, where the
    // capped journal is 32768 blocks and every group reserves
    // metadata. The format must split the journal across groups
    // instead of failing with NoSpace.
    let params = FormatParams {
        uuid: [0u8; 16],
        blocks: 16384,
        block_size: 1024,
        inode_size: 512,
        inodes: Some(16384),
        volume_name: "journal".to_string(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    };
    let mut dev = InMemory::new(16 * 1024 * 1024).unwrap();
    {
        let mut writer = naedoko_ext4::write::Writer::format(
            &mut dev,
            &params,
            DirSpec {
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
            },
        )
        .unwrap();
        writer
            .write_file(
                "/f",
                FileSpec {
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    xattrs: Vec::new(),
                    content: FileContent {
                        size: 5,
                        runs: vec![(0, b"hello".to_vec().into())],
                    },
                },
            )
            .unwrap();
        writer.finish().unwrap();
    }

    let fs = FileSystem::open(&dev).unwrap();
    let journal = fs.read_inode(Inode(8)).unwrap();
    assert_eq!(journal.size, 4 * 1024 * 1024);
    let map = ExtentMap::from_inode(&fs, Inode(8), &journal).unwrap();
    // The journal superblock, with the jbd2 magic, sits at the first
    // extent's physical start.
    let (start, _unwritten) = map.block_at(0).unwrap().expect("journal block 0 mapped");
    let mut magic = [0u8; 4];
    dev.read_at(start.0 * 1024, &mut magic).unwrap();
    assert_eq!(u32::from_be_bytes(magic), 0xC03B_3998);
    // The last journal block maps too: the tree covers the whole run.
    assert!(map.block_at(4095).unwrap().is_some());
}

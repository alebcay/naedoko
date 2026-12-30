//! Sparse file handling: implicit holes, i_size, i_blocks and extent count.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::{Sparse, SparseContent};
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams};
use naedoko_ext4::{ExtentMap, FileSystem};
use naedoko_testutil::InMemory;

fn sparse_params() -> FormatParams {
    let manifest = harness::load_manifest("sparse");
    let fs = manifest.fs;
    let has_64bit = fs
        .features
        .iter()
        .any(|f| f.name == "64bit" && f.mask == harness::Mask::Incompat);
    let has_metacsum = fs
        .features
        .iter()
        .any(|f| f.name == "metadata_csum" && f.mask == harness::Mask::RoCompat);
    let has_journal = fs
        .features
        .iter()
        .any(|f| f.name == "has_journal" && f.mask == harness::Mask::Compat);
    FormatParams {
        uuid: fs.uuid,
        blocks: fs.blocks,
        block_size: fs.block_size,
        inode_size: fs.inode_size,
        inodes: None,
        volume_name: String::new(),
        ext64bit: has_64bit,
        metadata_csum: has_metacsum,
        has_journal,
    }
}

fn sparse_root() -> DirSpec {
    DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    }
}

fn repeat_to(pattern: &str, len: u64) -> Vec<u8> {
    let len = usize::try_from(len).unwrap();
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(pattern.as_bytes());
    }
    out.truncate(len);
    out
}

fn sparse_to_file_content(sparse: &Sparse) -> FileContent {
    let scenario_dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/scenarios/sparse");
    let mut runs = Vec::new();
    for run in &sparse.runs {
        let bytes = match &run.content {
            SparseContent::Pattern(pat) => repeat_to(pat, run.length),
            SparseContent::Source(src) => {
                let path = scenario_dir.join("tree").join(src);
                let data = std::fs::read(&path).unwrap();
                assert_eq!(
                    data.len() as u64,
                    run.length,
                    "source {} size must equal run length",
                    src
                );
                data
            }
        };
        runs.push((run.offset, bytes.into()));
    }
    FileContent {
        size: sparse.size,
        runs,
    }
}

fn expected_sparse_bytes(sparse: &Sparse) -> Vec<u8> {
    let content = sparse_to_file_content(sparse);
    let mut out = vec![0u8; usize::try_from(content.size).unwrap()];
    for (off, data) in content.runs {
        let at = usize::try_from(off).unwrap();
        out[at..at + data.len()].copy_from_slice(&data);
    }
    out
}

#[test]
fn sparse_scenario_round_trips() {
    let params = sparse_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, sparse_root()).unwrap();

    let manifest = harness::load_manifest("sparse");
    assert_eq!(manifest.sparse.len(), 1);
    let sparse = &manifest.sparse[0];
    assert_eq!(sparse.size, 4194304);
    assert_eq!(sparse.runs.len(), 2);
    assert_eq!(sparse.runs[0].offset, 0);
    assert_eq!(sparse.runs[0].length, 12288);
    assert_eq!(sparse.runs[1].offset, 4190208);
    assert_eq!(sparse.runs[1].length, 4096);

    let file_content = sparse_to_file_content(sparse);
    let expected = expected_sparse_bytes(sparse);
    assert_eq!(expected.len() as u64, sparse.size);

    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: file_content,
    };
    let ino = w.write_file(sparse.path.as_str(), file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.size, 4194304);

    // i_blocks covers only the run blocks, not the hole.
    let block_size = u64::from(params.block_size);
    let run_blocks = (12288u64.div_ceil(block_size)) + (4096u64.div_ceil(block_size));
    let expected_blocks_512 = run_blocks * (block_size / 512);
    assert_eq!(
        inode.block_count, expected_blocks_512,
        "i_blocks must cover only the run blocks"
    );

    // read_file returns 4 MiB with the runs exact and the holes zero.
    let content = fs.read_file(ino).unwrap();
    assert_eq!(content.len() as u64, 4194304);
    assert_eq!(content, expected);

    // Extent count matches the runs: 2 extents.
    assert_eq!(
        u16::from_le_bytes(inode.block[2..4].try_into().unwrap()),
        2,
        "extent count must match runs"
    );
    assert_eq!(
        u16::from_le_bytes(inode.block[6..8].try_into().unwrap()),
        0,
        "sparse file fits in root depth 0"
    );

    // First and last runs start at nonzero distinct physical blocks.
    let map = ExtentMap::from_inode(&fs, ino, &inode).unwrap();
    let first = map.block_at(0).unwrap().expect("first run should map");
    assert!(!first.1, "first run should be written");
    assert!(first.0.0 != 0, "first run physical must be nonzero");
    let last = map.block_at(1023).unwrap().expect("last run should map");
    assert!(!last.1, "last run should be written");
    assert!(last.0.0 != 0, "last run physical must be nonzero");
    assert_ne!(
        first.0, last.0,
        "first and last runs must be distinct physical blocks"
    );

    // Holes are implicit gaps: block_at returns None.
    for logical in 0..3u64 {
        let entry = map.block_at(logical).unwrap();
        assert!(entry.is_some(), "logical {logical} should map");
        assert!(!entry.unwrap().1, "logical {logical} should be written");
    }
    for logical in 3..1023u64 {
        let entry = map.block_at(logical).unwrap();
        assert!(
            entry.is_none(),
            "hole logical {logical} should be implicit gap"
        );
    }
    let entry = map.block_at(1023).unwrap();
    assert!(entry.is_some());
    assert!(!entry.unwrap().1);
}

#[test]
fn leading_and_trailing_holes() {
    let params = sparse_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let mut w = naedoko_ext4::write::Writer::format(&mut dev, &params, sparse_root()).unwrap();

    let block_size = u64::from(params.block_size);
    // File size 3 blocks, run only in the middle block.
    let size = block_size * 3;
    let middle_data = vec![b'M'; block_size as usize];
    let file = FileSpec {
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        content: FileContent {
            size,
            runs: vec![(block_size, middle_data.clone().into())],
        },
    };
    let ino = w.write_file("/holey.bin", file).unwrap();
    w.finish().unwrap();

    let fs = FileSystem::open(&dev).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.size, size);
    let expected_blocks_512 = block_size / 512;
    assert_eq!(inode.block_count, expected_blocks_512);

    let content = fs.read_file(ino).unwrap();
    assert_eq!(content.len() as u64, size);
    assert!(content[..block_size as usize].iter().all(|&b| b == 0));
    assert_eq!(
        &content[block_size as usize..2 * block_size as usize],
        &middle_data
    );
    assert!(content[2 * block_size as usize..].iter().all(|&b| b == 0));

    let map = ExtentMap::from_inode(&fs, ino, &inode).unwrap();
    assert!(
        map.block_at(0).unwrap().is_none(),
        "leading hole should be implicit"
    );
    let data_block = map.block_at(1).unwrap();
    assert!(data_block.is_some());
    assert!(!data_block.unwrap().1);
    assert!(
        map.block_at(2).unwrap().is_none(),
        "trailing hole should be implicit"
    );
}

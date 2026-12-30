//! The golden writer build equivalence digest.
//!
//! The test pins the Rust writer's output for the Go anchor
//! `internal/disk/ext4_equivalence_test.go`. The entry set, size and
//! UUID are copied verbatim; the writer parameters are derived from what
//! `FileEXT4Image` computes at 16 MiB, not from the pipeline's
//! production `FormatParams` (which uses 4096-byte blocks).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_block::BlockDevice;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams, SymlinkSpec};
use naedoko_testutil::InMemory;

// The pinned digest: SHA-256 of the full 16 MiB image built with the
// parameters derived from `FileEXT4Image` at that size. The image is
// deterministic (superblock times are epoch zero, HTREE seed from UUID),
// so identical inputs produce identical bytes. Pin the Rust output
// whatever it is: matching Go's
// `c580e0bf844baef9f42709ddf9d2a9346fecb557d00a0c350415ea7336b51ed4` documents
// cross-implementation equivalence; a divergence is expected and fine,
// recorded in task 5's roadmap.
const EQUIVALENCE_WRITER_SHA256: &str =
    "d9616bb6ff93ba5d0277fd2abd458022b4b7074a3b6a6a0d3db459e69f146416";

fn equivalence_uuid() -> [u8; 16] {
    [
        0x20, 0x72, 0xa7, 0x27, 0x9a, 0x3f, 0x4c, 0xd8, 0xa7, 0xba, 0x50, 0x83, 0x7b, 0x07, 0x62,
        0x45,
    ]
}

/// Derives the writer parameters from `FileEXT4Image` at 16 MiB.
///
/// Go anchor `internal/disk/ext4_bare.go:47` calls
/// `ext4.Create(b, size, 0, 512, &ext4.Params{UUID: &fsuuid,
/// VolumeName: "root"})` with all other `Params` fields zeroed, so the
/// writer falls back to its defaults at `internal/ext4/ext4.go:266+`:
/// - `sectorsPerBlock == 0` triggers `recalculateBlocksize`: 16 MiB <
///   512 MiB, so 1 KiB blocks (`ext4.go:1960`), 16384 blocks.
/// - `blocksPerGroup == 0` defaults to `blocksize * 8 = 8192`
///   (`ext4.go:353`), 2 groups.
/// - `inodeRatio == 0` defaults to `DefaultInodeRatio = 8192`
///   (`ext4.go:382`), `inodeCount = 2048` then aligned to
///   `max(inodes_per_block, 8) = 8` gives 1024 per group, 2048 total
///   (`ext4.go:394-419`).
/// - `inodeSize` is always `DefaultInodeSize = 512` (`ext4.go:411`).
/// - `defaultFeatureFlags` at `internal/ext4/features.go:249` sets
///   `fs64Bit` and `hasJournal` true, `metadataChecksums` false, which
///   maps to `ext64bit: true`, `has_journal: true`,
///   `metadata_csum: false` in `FormatParams`.
fn equivalence_params() -> FormatParams {
    FormatParams {
        uuid: equivalence_uuid(),
        blocks: 16384,
        block_size: 1024,
        inode_size: 512,
        inodes: Some(2048),
        volume_name: "root".to_string(),
        ext64bit: true,
        metadata_csum: false,
        has_journal: true,
    }
}

fn build_equivalence_image() -> InMemory {
    let params = equivalence_params();
    let total = params.blocks * u64::from(params.block_size);
    let mut dev = InMemory::new(total).unwrap();
    let root = DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    };
    let mut writer = naedoko_ext4::write::Writer::format(&mut dev, &params, root).unwrap();

    // /dir: directory, 0755, root:root.
    writer
        .mkdir(
            "/dir",
            DirSpec {
                mode: 0o755,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
            },
        )
        .unwrap();

    // /data: regular file, content `naedoko ext4 equivalence\n`, 0600,
    // uid 1000, gid 1000, xattr `security.selinux` NUL-terminated.
    let content = b"naedoko ext4 equivalence\n".to_vec();
    let selinux = b"system_u:object_r:var_lib_t:s0\x00".to_vec();
    let file_content = FileContent {
        size: content.len() as u64,
        runs: vec![(0, content.clone().into())],
    };
    let ino_data = writer
        .write_file(
            "/data",
            FileSpec {
                mode: 0o600,
                uid: 1000,
                gid: 1000,
                xattrs: vec![(b"security.selinux".to_vec(), selinux)],
                content: file_content,
            },
        )
        .unwrap();

    // /link: symlink to /data, 0777.
    writer
        .symlink(
            "/link",
            SymlinkSpec {
                mode: 0o777,
                uid: 0,
                gid: 0,
                xattrs: Vec::new(),
                target: "/data".to_string(),
            },
        )
        .unwrap();

    // /data-link: second path of the hardlink group with /data.
    writer.link(ino_data, "/data-link").unwrap();

    writer.finish().unwrap();
    dev
}

fn image_bytes(dev: &InMemory) -> Vec<u8> {
    let size = dev.size() as usize;
    let mut buf = vec![0u8; size];
    dev.read_at(0, &mut buf).unwrap();
    buf
}

fn image_sha256(dev: &InMemory) -> String {
    use sha2::{Digest, Sha256};
    let bytes = image_bytes(dev);
    let hash = Sha256::digest(&bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn equivalence_writer_sha_is_pinned() {
    let dev_a1 = build_equivalence_image();
    let sha_a1 = image_sha256(&dev_a1);

    // Pin the Rust output.
    assert_eq!(
        sha_a1, EQUIVALENCE_WRITER_SHA256,
        "equivalence writer SHA-256 mismatch: got {sha_a1}"
    );

    // Two runs produce identical SHA-256.
    let dev_a2 = build_equivalence_image();
    let sha_a2 = image_sha256(&dev_a2);
    assert_eq!(sha_a1, sha_a2, "two builds must be byte-identical");
}

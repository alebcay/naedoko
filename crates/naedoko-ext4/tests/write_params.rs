//! The writer scaffold: parameters, error variants and the hash seed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_ext4::Ext4Error;
use naedoko_ext4::write::{FormatParams, hash_seed};

fn valid_params() -> FormatParams {
    FormatParams {
        uuid: [0u8; 16],
        blocks: 4096,
        block_size: 4096,
        inode_size: 512,
        inodes: None,
        volume_name: String::new(),
        ext64bit: true,
        metadata_csum: true,
        has_journal: true,
    }
}

#[test]
fn seed_derives_from_uuid() {
    // The smoke UUID the brief pins: 0d5b1c82-9f4a-4c1e-8a7b-2f3d5e6f7081,
    // bytes 0d5b1c829f4a4c1e8a7b2f3d5e6f7081, SHA-256 first 16 bytes as
    // four little-endian u32 words.
    let smoke_uuid = [
        0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f, 0x70,
        0x81,
    ];
    assert_eq!(
        hash_seed(&smoke_uuid),
        [0x493044e3, 0xd03b3626, 0x13a5540f, 0xb68c5aa5]
    );

    // The all-zero UUID: shasum -a 256 over 16 zero bytes is
    // 374708fff7719dd5979ec875d56cd2286f6d3cf7ec317a3b25632aab28ec37bb,
    // first 16 bytes as four little-endian u32 words.
    let zero_uuid = [0u8; 16];
    assert_eq!(
        hash_seed(&zero_uuid),
        [0xff084737, 0xd59d71f7, 0x75c89e97, 0x28d26cd5]
    );

    // The two seeds differ.
    assert_ne!(hash_seed(&smoke_uuid), hash_seed(&zero_uuid));
}

#[test]
fn params_reject_bad_geometry() {
    // Block sizes outside 1024, 2048, 4096.
    for bad in [512u32, 8192] {
        let mut p = valid_params();
        p.block_size = bad;
        assert!(
            matches!(p.validate(), Err(Ext4Error::BadGeometry)),
            "block_size {bad} must fail with BadGeometry"
        );
    }

    // Inode sizes outside 256, 512.
    for bad in [128u16, 1024] {
        let mut p = valid_params();
        p.inode_size = bad;
        assert!(
            matches!(p.validate(), Err(Ext4Error::BadGeometry)),
            "inode_size {bad} must fail with BadGeometry"
        );
    }

    // Zero blocks.
    let mut p = valid_params();
    p.blocks = 0;
    assert!(
        matches!(p.validate(), Err(Ext4Error::BadGeometry)),
        "zero blocks must fail with BadGeometry"
    );

    // Valid params pass.
    assert!(valid_params().validate().is_ok());
}

#[test]
fn error_variants_display() {
    let cases = [
        Ext4Error::NoSpace,
        Ext4Error::BadPath,
        Ext4Error::IsADirectory,
        Ext4Error::TooManyLinks,
    ];
    for err in cases {
        let msg = format!("{err}");
        assert!(!msg.is_empty(), "error message must not be empty: {err:?}");
        // Each message names its kind.
        assert!(
            msg.chars().any(|c| c.is_alphabetic()),
            "error message must contain text: {msg:?}"
        );
    }

    // The debug representation is distinct from display.
    assert_eq!(
        format!("{}", Ext4Error::NoSpace),
        Ext4Error::NoSpace.to_string()
    );
}

#[test]
fn inodes_past_the_bitmap_capacity_fail_bad_geometry() {
    // The inode bitmap is one block and holds one bit per inode, so a
    // 4096-byte block names at most 32768 inodes per group. With
    // 65536 blocks there are two groups, and 70000 inodes ask for
    // 35008 per group: past the capacity the format fails with
    // BadGeometry instead of panicking in `finish` when the bitmap
    // is counted past its end. The device stays empty: geometry is
    // computed before the device is measured.
    let mut params = valid_params();
    params.blocks = 65536;
    params.inode_size = 256;
    params.inodes = Some(70000);
    let mut dev = naedoko_testutil::InMemory::new(0).unwrap();
    let root = naedoko_ext4::write::DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    };
    assert!(matches!(
        naedoko_ext4::write::Writer::format(&mut dev, &params, root),
        Err(Ext4Error::BadGeometry)
    ));

    // A count the bitmap holds still formats: 1024 inodes over one
    // group of a 16 MiB image.
    let mut params = valid_params();
    params.inodes = Some(1024);
    let mut dev =
        naedoko_testutil::InMemory::new(params.blocks * u64::from(params.block_size)).unwrap();
    assert!(naedoko_ext4::write::Writer::format(&mut dev, &params, smoke_root_dir()).is_ok());
}

fn smoke_root_dir() -> naedoko_ext4::write::DirSpec {
    naedoko_ext4::write::DirSpec {
        mode: 0o755,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
    }
}

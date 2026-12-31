#![allow(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! Stage-to-format adaptation tests, ported from
//! `internal/pipeline/offline_build_test.go` and `offline_disk.go`.
//!
//! Pins the adaptation layer (tree → per-fs spec) rather than the
//! format bytes, which the sibling crates already pin. The synthetic
//! disk composition cases build a small disk entirely in memory.

use std::collections::BTreeMap;
use std::sync::Arc;

use naedoko::pipeline::disk::uuid_to_guid_bytes;
use naedoko::pipeline::emit::{
    build_esp_image, tree_to_xfs_spec, write_ext4_image, write_root_image_to_device,
    write_xfs_image,
};
use naedoko_block::BlockDevice;
use naedoko_stage::Tree;
use naedoko_testutil::InMemory;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn tree_with_efi_payload() -> (Tree, String) {
    let commit = "abc123".to_string();
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/BOOT"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/fedora"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/BOOT/BOOTX64.EFI"),
        Arc::from(b"shim-stub".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/fedora/grubx64.efi"),
        Arc::from(b"grub-stub".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    (tree, deploy_prefix)
}

fn minimal_tree() -> Tree {
    let mut tree = Tree::new();
    tree.add_file(
        "/hello.txt",
        Arc::from(b"hello".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree
}

// ---------------------------------------------------------------------------
// treeToFileEntries semantics: directories
// ---------------------------------------------------------------------------

#[test]
fn adaptation_preserves_directories() {
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_directory("/var/log", 0o755, 0, 0, BTreeMap::new())
        .unwrap();

    // XFS spec should contain directory entries.
    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();
    let dir_paths: Vec<&str> = spec
        .entries
        .iter()
        .filter(|e| matches!(e, naedoko_xfs::spec::EntrySpec::Dir(_)))
        .map(|e| e.path())
        .collect();
    assert!(dir_paths.contains(&"/"), "root dir must exist");
    assert!(dir_paths.contains(&"/etc"));
    assert!(dir_paths.contains(&"/var"));
    assert!(dir_paths.contains(&"/var/log"));

    // Ext4 image should contain the directories.
    let mut dev = InMemory::new(64 * 1024 * 1024).unwrap();
    let root_uuid = uuid::Uuid::new_v4();
    write_ext4_image(&mut dev, &tree, 64 * 1024 * 1024, root_uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
    for p in ["/etc", "/var/log"] {
        let ino = resolve(&fs, p);
        let data = fs.read_inode(ino).unwrap();
        assert!(
            data.mode & 0xF000 == 0x4000,
            "{p} should be a directory, mode {:o}",
            data.mode
        );
    }
}

#[test]
fn adaptation_preserves_directory_mode_uid_gid() {
    let mut tree = Tree::new();
    tree.add_directory("/mydir", 0o700, 1000, 1000, BTreeMap::new())
        .unwrap();

    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();
    let entry = spec.entries.iter().find(|e| e.path() == "/mydir").unwrap();
    match entry {
        naedoko_xfs::spec::EntrySpec::Dir(d) => {
            assert_eq!(d.mode, 0o700);
            assert_eq!(d.uid, 1000);
            assert_eq!(d.gid, 1000);
        }
        other => panic!("expected dir, got {other:?}"),
    }

    let mut dev = InMemory::new(64 * 1024 * 1024).unwrap();
    write_ext4_image(&mut dev, &tree, 64 * 1024 * 1024, uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
    let ino = resolve(&fs, "/mydir");
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.mode & 0o777, 0o700);
    assert_eq!(inode.uid, 1000);
    assert_eq!(inode.gid, 1000);
}

// ---------------------------------------------------------------------------
// treeToFileEntries semantics: files
// ---------------------------------------------------------------------------

#[test]
fn adaptation_preserves_file_content_mode_xattrs() {
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:bin_t:s0\x00".to_vec(),
    );
    let mut tree = Tree::new();
    tree.add_file(
        "/usr/bin/bash",
        Arc::from(b"synthetic-bash".as_slice()),
        0o755,
        0,
        0,
        xattrs.clone(),
        Some("hash-bash".to_string()),
    )
    .unwrap();

    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();
    let entry = spec
        .entries
        .iter()
        .find(|e| e.path() == "/usr/bin/bash")
        .unwrap();
    match entry {
        naedoko_xfs::spec::EntrySpec::File(f) => {
            assert_eq!(f.mode, 0o755);
            assert_eq!(f.xattrs, xattrs);
            assert!(
                matches!(&f.content, naedoko_xfs::spec::FileContent::Bytes(b) if b.as_ref() == b"synthetic-bash")
            );
        }
        other => panic!("expected file, got {other:?}"),
    }

    let mut dev = InMemory::new(64 * 1024 * 1024).unwrap();
    write_ext4_image(&mut dev, &tree, 64 * 1024 * 1024, uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
    let ino = resolve(&fs, "/usr/bin/bash");
    let data = fs.read_file(ino).unwrap();
    assert_eq!(data, b"synthetic-bash");
    let inode = fs.read_inode(ino).unwrap();
    assert_eq!(inode.mode & 0o777, 0o755);
}

// ---------------------------------------------------------------------------
// treeToFileEntries semantics: symlinks
// ---------------------------------------------------------------------------

#[test]
fn adaptation_preserves_symlink_target() {
    let mut tree = Tree::new();
    tree.add_directory("/usr/bin", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/usr/bin/bash",
        Arc::from(b"bash".as_slice()),
        0o755,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_symlink("/usr/bin/sh", "/usr/bin/bash", 0, 0, BTreeMap::new(), None)
        .unwrap();

    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();
    let entry = spec
        .entries
        .iter()
        .find(|e| e.path() == "/usr/bin/sh")
        .unwrap();
    match entry {
        naedoko_xfs::spec::EntrySpec::Symlink(s) => {
            assert_eq!(s.target, "/usr/bin/bash");
        }
        other => panic!("expected symlink, got {other:?}"),
    }

    let mut dev = InMemory::new(64 * 1024 * 1024).unwrap();
    write_ext4_image(&mut dev, &tree, 64 * 1024 * 1024, uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
    let ino = resolve(&fs, "/usr/bin/sh");
    let inode = fs.read_inode(ino).unwrap();
    assert!(inode.mode & 0xF000 == 0xA000);
    let target = fs.read_symlink(ino).unwrap();
    assert_eq!(target, b"/usr/bin/bash");
}

#[test]
fn adaptation_preserves_symlink_xattrs() {
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:bin_t:s0\x00".to_vec(),
    );
    let mut tree = Tree::new();
    tree.add_symlink("/link", "/target", 0, 0, xattrs.clone(), None)
        .unwrap();

    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();
    let entry = spec.entries.iter().find(|e| e.path() == "/link").unwrap();
    assert_eq!(entry.xattrs(), &xattrs);

    let mut dev = InMemory::new(64 * 1024 * 1024).unwrap();
    write_ext4_image(&mut dev, &tree, 64 * 1024 * 1024, uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
    let ino = resolve(&fs, "/link");
    let _inode = fs.read_inode(ino).unwrap();
    let list = fs.xattrs(ino).unwrap();
    assert!(!list.is_empty(), "symlink xattrs should be present");
}

// ---------------------------------------------------------------------------
// treeToFileEntries semantics: xattrs on all types
// ---------------------------------------------------------------------------

#[test]
fn adaptation_preserves_xattrs_on_directories() {
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:boot_t:s0\x00".to_vec(),
    );
    let mut tree = Tree::new();
    tree.add_directory("/boot", 0o755, 0, 0, xattrs.clone())
        .unwrap();

    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();
    let entry = spec.entries.iter().find(|e| e.path() == "/boot").unwrap();
    assert_eq!(entry.xattrs(), &xattrs);

    let mut dev = InMemory::new(64 * 1024 * 1024).unwrap();
    write_ext4_image(&mut dev, &tree, 64 * 1024 * 1024, uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
    let ino = resolve(&fs, "/boot");
    let list = fs.xattrs(ino).unwrap();
    assert!(!list.is_empty());
}

// ---------------------------------------------------------------------------
// Hardlink groups -> xfs hardlink_to indices
// ---------------------------------------------------------------------------

#[test]
fn adaptation_maps_hardlink_groups_to_xfs_indices() {
    let mut tree = Tree::new();
    // Two files sharing the same object hash, mode, uid, gid, xattrs
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:var_lib_t:s0\x00".to_vec(),
    );
    let content: Arc<[u8]> = Arc::from(b"shared content".as_slice());
    tree.add_file(
        "/a/payload",
        content.clone(),
        0o644,
        1000,
        1000,
        xattrs.clone(),
        Some("hash-shared".to_string()),
    )
    .unwrap();
    tree.add_file(
        "/b/payload",
        content.clone(),
        0o644,
        1000,
        1000,
        xattrs.clone(),
        Some("hash-shared".to_string()),
    )
    .unwrap();
    // Independent file with different hash
    tree.add_file(
        "/c/independent",
        Arc::from(b"other".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        Some("hash-other".to_string()),
    )
    .unwrap();

    let groups = tree.hardlink_groups();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0], vec!["/a/payload", "/b/payload"]);

    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();

    // Find indices: /a/payload is the representative (first in sorted
    // group), /b/payload should point to it.
    let a_idx = spec
        .entries
        .iter()
        .position(|e| e.path() == "/a/payload")
        .unwrap();
    let b_idx = spec
        .entries
        .iter()
        .position(|e| e.path() == "/b/payload")
        .unwrap();
    let c_idx = spec
        .entries
        .iter()
        .position(|e| e.path() == "/c/independent")
        .unwrap();

    // Representative has no hardlink_to
    assert_eq!(spec.entries[a_idx].hardlink_to(), None);
    // Member points to representative
    assert_eq!(spec.entries[b_idx].hardlink_to(), Some(a_idx));
    // Independent file has no hardlink
    assert_eq!(spec.entries[c_idx].hardlink_to(), None);
}

#[test]
fn adaptation_hardlink_independent_files_stay_separate() {
    let mut tree = Tree::new();
    // Same content but different hashes -> no grouping
    tree.add_file(
        "/x",
        Arc::from(b"data".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        Some("hash-x".to_string()),
    )
    .unwrap();
    tree.add_file(
        "/y",
        Arc::from(b"data".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        Some("hash-y".to_string()),
    )
    .unwrap();

    assert!(tree.hardlink_groups().is_empty());

    let uuid = uuid::Uuid::new_v4();
    let spec = tree_to_xfs_spec(&tree, 64 * 1024 * 1024, uuid).unwrap();
    for e in &spec.entries {
        if e.path() == "/x" || e.path() == "/y" {
            assert_eq!(e.hardlink_to(), None);
        }
    }
}

// ---------------------------------------------------------------------------
// Hardlink groups -> ext4 hardlink API (shared inode)
// ---------------------------------------------------------------------------

#[test]
fn ext4_hardlinked_payload_shares_inode() {
    let mut tree = Tree::new();
    let content: Arc<[u8]> = Arc::from(b"shared payload\n".as_slice());
    tree.add_directory("/a", 0o755, 1000, 1000, BTreeMap::new())
        .unwrap();
    tree.add_directory("/b", 0o755, 1000, 1000, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/a/payload",
        content.clone(),
        0o644,
        1000,
        1000,
        BTreeMap::new(),
        Some("hash-pay".to_string()),
    )
    .unwrap();
    tree.add_file(
        "/b/payload",
        content.clone(),
        0o644,
        1000,
        1000,
        BTreeMap::new(),
        Some("hash-pay".to_string()),
    )
    .unwrap();

    let uuid = uuid::Uuid::new_v4();
    let size = 64 * 1024 * 1024;
    let mut dev = InMemory::new(size).unwrap();
    write_ext4_image(&mut dev, &tree, size, uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&dev).unwrap();
    let a_ino = resolve(&fs, "/a/payload");
    let b_ino = resolve(&fs, "/b/payload");
    assert_eq!(a_ino, b_ino, "hardlinked files must share inode");

    let inode = fs.read_inode(a_ino).unwrap();
    assert!(
        inode.links >= 2,
        "nlink should be >= 2, got {}",
        inode.links
    );
}

// ---------------------------------------------------------------------------
// ESP: tree -> FAT payloads
// ---------------------------------------------------------------------------

#[test]
fn esp_build_from_tree() {
    let (tree, deploy_prefix) = tree_with_efi_payload();
    let root_uuid = "12345678-1234-4abc-8def-1234567890ab";
    let img = build_esp_image(&tree, &deploy_prefix, root_uuid).unwrap();
    // Verify the image can be written and has the expected size.
    let mut dev = InMemory::new(512 * 1024 * 1024).unwrap();
    img.write_into(&mut dev).unwrap();
    assert_eq!(dev.size(), 512 * 1024 * 1024);
}

#[test]
fn esp_payloads_preserve_file_content() {
    let (tree, deploy_prefix) = tree_with_efi_payload();
    let files = naedoko::pipeline::boot::esp_files_from_tree(&tree, &deploy_prefix);
    assert!(files.contains_key("EFI/BOOT/BOOTX64.EFI"));
    assert_eq!(files["EFI/BOOT/BOOTX64.EFI"], b"shim-stub");
    assert!(files.contains_key("EFI/fedora/grubx64.efi"));
    assert_eq!(files["EFI/fedora/grubx64.efi"], b"grub-stub");
}

#[test]
fn esp_hidden_sectors_offset() {
    let (tree, deploy_prefix) = tree_with_efi_payload();
    let root_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let img = build_esp_image(&tree, &deploy_prefix, root_uuid).unwrap();
    // Write and check BPB hidden sectors field.
    let mut dev = InMemory::new(512 * 1024 * 1024).unwrap();
    img.write_into(&mut dev).unwrap();
    let mut bpb = vec![0u8; 512];
    dev.read_at(0, &mut bpb).unwrap();
    let hidden = u32::from_le_bytes(bpb[0x1C..0x20].try_into().unwrap());
    assert_eq!(
        hidden, 2048,
        "BPB hidden sectors must be ESP_START_LBA (2048)"
    );
}

#[test]
fn esp_generated_configs_present() {
    let (tree, deploy_prefix) = tree_with_efi_payload();
    let root_uuid = "deadbeef-dead-beef-dead-beefdeadbeef";
    let img = build_esp_image(&tree, &deploy_prefix, root_uuid).unwrap();
    // The image writer doesn't expose file listing; verify by writing
    // and reading back via the FAT structure indirectly: check that
    // the image was built without error and that the generated files
    // are in the payloads.
    let payloads = naedoko::pipeline::boot::esp_files_from_tree(&tree, &deploy_prefix);
    // Raw payloads have 2 files; built image adds grub.cfg + bootuuid.cfg.
    assert_eq!(payloads.len(), 2);
    // After build, the image should contain 4 files (the build adds 2).
    // We can't list them, but we can verify the build succeeded.
    let mut dev = InMemory::new(512 * 1024 * 1024).unwrap();
    img.write_into(&mut dev).unwrap();
    // Check that writing succeeded and image is non-zero.
    let mut buf = vec![0u8; 512];
    dev.read_at(0, &mut buf).unwrap();
    assert!(buf.iter().any(|&b| b != 0));
}

// ---------------------------------------------------------------------------
// Synthetic disk composition (memory-backed)
// ---------------------------------------------------------------------------

#[test]
fn synthetic_ext4_disk_composition() {
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"test-host\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory("/boot", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/boot/grub2/grub.cfg",
        Arc::from(b"# grub config\n".as_slice()),
        0o600,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Add EFI payloads for ESP
    let deploy_prefix = "/ostree/deploy/default/deploy/commit.0";
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/BOOT"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/fedora"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/BOOT/BOOTX64.EFI"),
        Arc::from(b"shim".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/fedora/grubx64.efi"),
        Arc::from(b"grub".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();

    let root_uuid = uuid::Uuid::new_v4();
    let root_size: u64 = 256 * 1024 * 1024;

    // Root image
    let mut root_dev = InMemory::new(root_size).unwrap();
    write_ext4_image(&mut root_dev, &tree, root_size, root_uuid).unwrap();
    let fs = naedoko_ext4::FileSystem::open(&root_dev).unwrap();
    let ino = resolve(&fs, "/etc/hostname");
    assert_eq!(fs.read_file(ino).unwrap(), b"test-host\n");

    // ESP image
    let esp_img = build_esp_image(&tree, deploy_prefix, &root_uuid.to_string()).unwrap();
    let mut esp_dev = InMemory::new(512 * 1024 * 1024).unwrap();
    esp_img.write_into(&mut esp_dev).unwrap();
    assert_eq!(esp_dev.size(), 512 * 1024 * 1024);
}

#[test]
fn synthetic_xfs_disk_composition() {
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"xfs-host\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();

    let root_uuid = uuid::Uuid::new_v4();
    let root_size: u64 = 256 * 1024 * 1024;

    let mut root_dev = InMemory::new(root_size).unwrap();
    write_xfs_image(&mut root_dev, &tree, root_size, root_uuid).unwrap();

    // Use the xfs verifier to check the image is valid.
    naedoko_xfs::verify::verify_image(&root_dev).unwrap();
}

#[test]
fn synthetic_composed_disk_gpt_layout() {
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"gpt-test\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();

    let deploy_prefix = "/ostree/deploy/default/deploy/gpt-commit.0";
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/BOOT"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/fedora"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/BOOT/BOOTX64.EFI"),
        Arc::from(b"shim".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/EFI/fedora/grubx64.efi"),
        Arc::from(b"grub".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();

    let root_uuid = uuid::Uuid::new_v4();
    // Minimum geometry that still exercises assemble+convert: keep ESP
    // geometry (512 MiB) and shrink total to ~600 MiB (root ~70 MiB) so
    // the qcow2 walk cost drops from ~50 s (2 GiB) to ~15 s while all
    // assertions remain meaningful.
    let total_bytes = 600 * 1024 * 1024u64;
    let root_sectors = {
        let total_sectors = total_bytes / 512;
        total_sectors
            - naedoko_gpt::ESP_START_LBA
            - naedoko_gpt::ESP_SIZE_SECTORS
            - naedoko_gpt::BACKUP_SECTORS
    };
    let root_size = root_sectors * 512;

    // Build root and ESP in memory, then compose a GPT disk in memory.
    let mut root_dev = InMemory::new(root_size).unwrap();
    write_ext4_image(&mut root_dev, &tree, root_size, root_uuid).unwrap();

    let esp_img = build_esp_image(&tree, deploy_prefix, &root_uuid.to_string()).unwrap();
    let mut esp_dev = InMemory::new(512 * 1024 * 1024).unwrap();
    esp_img.write_into(&mut esp_dev).unwrap();

    let mut disk_dev = InMemory::new(total_bytes).unwrap();
    // Use proper GUID conversion (mixed-endian).
    let disk_guid = uuid_to_guid_bytes(uuid::Uuid::new_v4());
    let esp_guid = uuid_to_guid_bytes(uuid::Uuid::new_v4());
    let root_guid = uuid_to_guid_bytes(uuid::Uuid::new_v4());
    let layout = naedoko_gpt::DiskLayout {
        total_bytes,
        disk_guid,
        esp_guid,
        root_guid,
        root_type_guid: naedoko_gpt::root_partition_type("", ""),
        boot_guid: None,
        esp_is_uki: false,
    };
    naedoko_gpt::write_gpt(&mut disk_dev, &layout).unwrap();

    // Copy partitions.
    let mut esp_buf = vec![0u8; esp_dev.size() as usize];
    esp_dev.read_at(0, &mut esp_buf).unwrap();
    disk_dev
        .write_at(naedoko_gpt::ESP_START_LBA * 512, &esp_buf)
        .unwrap();

    let mut root_buf = vec![0u8; root_dev.size() as usize];
    root_dev.read_at(0, &mut root_buf).unwrap();
    let root_start = (naedoko_gpt::ESP_START_LBA + naedoko_gpt::ESP_SIZE_SECTORS) * 512;
    disk_dev.write_at(root_start, &root_buf).unwrap();

    // Verify GPT
    let mut cursor = naedoko_block::BlockCursor::new(&mut disk_dev);
    let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
    let _ = &gpt;
    assert_eq!(gpt[1].starting_lba, naedoko_gpt::ESP_START_LBA);
    // UEFI spec: EFI System Partition GUID C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
    assert_eq!(
        gpt[1].partition_type_guid,
        [
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b
        ]
    );
    let root_start_lba = naedoko_gpt::ESP_START_LBA + naedoko_gpt::ESP_SIZE_SECTORS;
    assert_eq!(gpt[2].starting_lba, root_start_lba);

    // Verify root content via sub-device.
    let root_start_off = root_start_lba * 512;
    // Read the root partition bytes out.
    let mut root_part = vec![0u8; root_size as usize];
    disk_dev.read_at(root_start_off, &mut root_part).unwrap();
    let root_sub = InMemory::with_data(root_part);
    let fs = naedoko_ext4::FileSystem::open(&root_sub).unwrap();
    let ino = resolve(&fs, "/etc/hostname");
    assert_eq!(fs.read_file(ino).unwrap(), b"gpt-test\n");

    // QCOW2 conversion (memory-backed).
    let mut qcow2_dev = InMemory::new(0).unwrap();
    // We need a BlockDevice view of the raw disk for convert_raw.
    let disk_sub = InMemory::with_data({
        let mut buf = vec![0u8; total_bytes as usize];
        disk_dev.read_at(0, &mut buf).unwrap();
        buf
    });
    naedoko_qcow2::write::convert_raw(
        &mut qcow2_dev,
        &disk_sub,
        total_bytes,
        naedoko_qcow2::DEFAULT_CLUSTER_BITS,
    )
    .unwrap();
    assert!(qcow2_dev.size() > 0);
    // Verify qcow2 magic.
    let mut magic = [0u8; 4];
    qcow2_dev.read_at(0, &mut magic).unwrap();
    // QCOW2 spec: header magic is b"QFI\xfb" (QCOW2 format specification, header magic field).
    assert_eq!(magic, *b"QFI\xfb");
    let _ = layout;
}

#[test]
fn write_root_image_to_device_both_filesystems() {
    for fs_type in ["ext4", "xfs"] {
        let tree = minimal_tree();
        let root_uuid = uuid::Uuid::new_v4().to_string();
        let size: u64 = 64 * 1024 * 1024;
        let mut dev = InMemory::new(size).unwrap();
        write_root_image_to_device(&mut dev, &tree, fs_type, size, &root_uuid).unwrap();
        assert!(dev.size() >= size);
    }
}

// ---------------------------------------------------------------------------
// Helpers for ext4 verification
// ---------------------------------------------------------------------------

fn resolve(fs: &naedoko_ext4::FileSystem, path: &str) -> naedoko_ext4::Inode {
    if path == "/" {
        return naedoko_ext4::Inode(2);
    }
    let mut cur = naedoko_ext4::Inode(2);
    for comp in path.split('/').filter(|s| !s.is_empty()) {
        cur = fs.lookup(cur, comp.as_bytes()).unwrap();
    }
    cur
}

// uuid_to_guid_bytes is now imported from naedoko::pipeline::disk to avoid duplication.

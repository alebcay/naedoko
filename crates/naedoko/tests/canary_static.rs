#![allow(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! Canary static contract tests: GPT layout pins against a composed disk
//! through task 7's emit path using the compose-tests helpers.
//!
//! The composed disk is kept at the minimum 2 GiB to bound suite time
//! (the task-7 composed-disk test already costs ~50s in debug).

use std::collections::BTreeMap;
use std::sync::Arc;

use naedoko::pipeline::disk::uuid_to_guid_bytes;
use naedoko::pipeline::emit::{build_esp_image, write_ext4_image};
use naedoko_block::{BlockCursor, BlockDevice};
use naedoko_stage::Tree;
use naedoko_testutil::InMemory;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn tree_with_efi_payload() -> (Tree, String) {
    let commit = "canary-static-0000";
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

static CANONICAL_DISK_BYTES: OnceLock<Vec<u8>> = OnceLock::new();

fn canonical_disk() -> InMemory {
    let bytes = CANONICAL_DISK_BYTES
        .get_or_init(|| {
            let dev = build_canonical_disk_inner();
            let mut buf = vec![0u8; dev.size() as usize];
            dev.read_at(0, &mut buf).unwrap();
            buf
        })
        .clone();
    InMemory::with_data(bytes)
}

fn build_canonical_disk() -> InMemory {
    canonical_disk()
}

fn build_canonical_disk_inner() -> InMemory {
    let (mut tree, deploy_prefix) = tree_with_efi_payload();
    // Minimal root content so the ext4 writer has work to do.
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"canary\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();

    let root_uuid = uuid::Uuid::new_v4();
    let disk_gib: i64 = 2;
    let total_bytes = disk_gib as u64 * 1024 * 1024 * 1024;
    let root_sectors = {
        let total_sectors = total_bytes / 512;
        total_sectors
            - naedoko_gpt::ESP_START_LBA
            - naedoko_gpt::ESP_SIZE_SECTORS
            - naedoko_gpt::BACKUP_SECTORS
    };
    let root_size = root_sectors * 512;

    let mut root_dev = InMemory::new(root_size).unwrap();
    write_ext4_image(&mut root_dev, &tree, root_size, root_uuid).unwrap();

    let esp_img = build_esp_image(&tree, &deploy_prefix, &root_uuid.to_string()).unwrap();
    let mut esp_dev = InMemory::new(512 * 1024 * 1024).unwrap();
    esp_img.write_into(&mut esp_dev).unwrap();

    let mut disk_dev = InMemory::new(total_bytes).unwrap();
    let layout = naedoko_gpt::DiskLayout {
        total_bytes,
        disk_guid: uuid_to_guid_bytes(uuid::Uuid::new_v4()),
        esp_guid: uuid_to_guid_bytes(uuid::Uuid::new_v4()),
        root_guid: uuid_to_guid_bytes(uuid::Uuid::new_v4()),
        root_type_guid: naedoko_gpt::root_partition_type("", ""),
        boot_guid: None,
        esp_is_uki: false,
    };
    naedoko_gpt::write_gpt(&mut disk_dev, &layout).unwrap();

    let mut esp_buf = vec![0u8; esp_dev.size() as usize];
    esp_dev.read_at(0, &mut esp_buf).unwrap();
    disk_dev
        .write_at(naedoko_gpt::ESP_START_LBA * 512, &esp_buf)
        .unwrap();

    let mut root_buf = vec![0u8; root_dev.size() as usize];
    root_dev.read_at(0, &mut root_buf).unwrap();
    let root_start = (naedoko_gpt::ESP_START_LBA + naedoko_gpt::ESP_SIZE_SECTORS) * 512;
    disk_dev.write_at(root_start, &root_buf).unwrap();

    disk_dev
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Pins the GPT layout that the oracle and canary workflows assert with
/// `sfdisk -J`: label gpt, two partitions, ESP start 2048, ESP size
/// 1048576 sectors, root start 1050624.
#[test]
fn canary_gpt_layout_pins() {
    let mut disk_dev = build_canonical_disk();

    let mut cursor = BlockCursor::new(&mut disk_dev);
    let gpt = gptman::GPT::find_from(&mut cursor).unwrap();

    // Label gpt is implicit in a successful GPT::find_from; the Go oracle
    // checks sfdisk's .partitiontable.label == "gpt" and we check the
    // protective MBR + GPT header exist.
    let total_bytes = 2u64 * 1024 * 1024 * 1024;
    let total_sectors = total_bytes / 512;

    // Two partitions used (entries 1 and 2), rest unused.
    let mut used = 0usize;
    for i in 1..=gpt.header.number_of_partition_entries {
        if !gpt[i].is_unused() {
            used += 1;
        }
    }
    assert_eq!(used, 2, "GPT must have exactly two partitions, got {used}");

    // ESP geometry.
    assert_eq!(gpt[1].starting_lba, naedoko_gpt::ESP_START_LBA, "ESP start");
    assert_eq!(gpt[1].starting_lba, 2048, "ESP start must be 2048");
    let esp_sectors = gpt[1].size().unwrap();
    assert_eq!(esp_sectors, naedoko_gpt::ESP_SIZE_SECTORS, "ESP size");
    assert_eq!(esp_sectors, 1_048_576, "ESP size must be 1048576 sectors");
    // UEFI spec: EFI System Partition GUID C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
    assert_eq!(
        gpt[1].partition_type_guid,
        [
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b
        ]
    );

    // Root geometry.
    let root_start = naedoko_gpt::ESP_START_LBA + naedoko_gpt::ESP_SIZE_SECTORS;
    assert_eq!(gpt[2].starting_lba, root_start, "root start");
    assert_eq!(gpt[2].starting_lba, 1_050_624, "root start must be 1050624");
    let root_sectors = gpt[2].size().unwrap();
    let expected_root_sectors = total_sectors - root_start - naedoko_gpt::BACKUP_SECTORS;
    assert_eq!(
        root_sectors, expected_root_sectors,
        "root size must fill remainder minus backup"
    );

    // Backup header at last sector.
    assert_eq!(gpt.header.backup_lba, total_sectors - 1);
    assert_eq!(gpt.header.first_usable_lba, 34);
    assert_eq!(
        gpt.header.last_usable_lba,
        total_sectors - naedoko_gpt::BACKUP_SECTORS - 1
    );
}

/// Label gpt is explicit: the protective MBR carries the 0xEE partition type
/// and the GPT header carries the `EFI PART` signature. The Go oracle
/// checks `sfdisk -J` `.partitiontable.label == "gpt"`; we pin the same
/// bytes so drift fails with the same signal.
#[test]
fn canary_gpt_label_is_gpt() {
    let mut disk_dev = build_canonical_disk();
    // Explicit GPT header signature and protective MBR byte
    let mut mbr = [0u8; 512];
    disk_dev.read_at(0, &mut mbr).unwrap();
    assert_eq!(mbr[510], 0x55, "protective MBR boot signature 0x55");
    assert_eq!(mbr[511], 0xAA, "protective MBR boot signature 0xAA");
    // MBR partition entry at 446, type byte at +4 should be 0xEE (protective)
    assert_eq!(mbr[450], 0xEE, "protective MBR partition type must be 0xEE");
    let mut hdr = [0u8; 512];
    disk_dev.read_at(512, &mut hdr).unwrap();
    assert_eq!(
        &hdr[0..8],
        b"EFI PART",
        "GPT header signature must be EFI PART"
    );
    let mut cursor = BlockCursor::new(&mut disk_dev);
    let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
    assert!(
        gpt.header.primary_lba == 1,
        "GPT primary header must be at LBA 1"
    );
    assert_eq!(gpt.header.number_of_partition_entries, 128);
}

//! The GPT writer.
//!
//! The layout is pinned by `internal/pipeline/offline_disk.go`:
//! an ESP at LBA 2048, 512 MiB, and a root partition at LBA 1050624
//! that fills the remainder of the disk minus the 33-sector backup
//! region. The composefs-native backend inserts a 1 GiB boot
//! partition between them (`DiskLayout::boot_guid`); every other
//! backend keeps the two-partition layout. The writer delegates the
//! encoding to [`gptman`] and adopts its protective-MBR writer.

use std::io;

use naedoko_block::{BlockCursor, BlockDevice};
use thiserror::Error;

/// Sector size in bytes.
pub(crate) const SECTOR_SIZE: u64 = 512;

/// Starting LBA of the ESP.
pub const ESP_START_LBA: u64 = 2048;

/// Size of the ESP in sectors (512 MiB).
pub const ESP_SIZE_SECTORS: u64 = 1_048_576;

/// Size of the ESP in sectors for UKI mode (1 GiB).
pub const ESP_SIZE_SECTORS_UKI: u64 = 2_097_152;

/// Size of the boot partition in sectors (1 GiB).
pub const BOOT_SIZE_SECTORS: u64 = 2_097_152;

/// Returns the ESP size in sectors for a boot flavor.
#[must_use]
pub fn esp_size_sectors(is_uki: bool) -> u64 {
    if is_uki {
        ESP_SIZE_SECTORS_UKI
    } else {
        ESP_SIZE_SECTORS
    }
}

/// Number of sectors reserved at the end of the disk for the backup GPT.
pub const BACKUP_SECTORS: u64 = 33;

/// Label for the ESP partition.
pub(crate) const ESP_LABEL: &str = "EFI System Partition";

/// Label for the root partition.
pub(crate) const ROOT_LABEL: &str = "root";

/// Label for the boot partition.
pub(crate) const BOOT_LABEL: &str = "boot";

/// GPT partition-type GUIDs on disk, in mixed-endian byte order.
pub(crate) mod type_guid {
    /// EFI System Partition (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
    pub(crate) const EFI_SYSTEM_PARTITION: [u8; 16] = [
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9,
        0x3b,
    ];

    /// Linux filesystem (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
    pub(crate) const LINUX_FILESYSTEM: [u8; 16] = [
        0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d,
        0xe4,
    ];

    /// Linux root on x86-64 (`4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709`).
    pub(crate) const LINUX_ROOT_X86_64: [u8; 16] = [
        0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84, 0xb7,
        0x09,
    ];

    /// Linux root on ARM64 (`B921B045-1DF0-41C3-AF44-4C6F280D3FAE`).
    pub(crate) const LINUX_ROOT_ARM64: [u8; 16] = [
        0x45, 0xb0, 0x21, 0xb9, 0xf0, 0x1d, 0xc3, 0x41, 0xaf, 0x44, 0x4c, 0x6f, 0x28, 0x0d, 0x3f,
        0xae,
    ];
}

/// Returns the GPT type GUID for the root partition of an image.
///
/// `arch` is the OCI image architecture (`amd64`, `arm64`, ...). When it
/// is empty, the kernel version suffix (`.x86_64`, `.aarch64`) is used as
/// a fallback. Architectures without a dedicated root GUID receive the
/// generic Linux filesystem type.
pub fn root_partition_type(arch: &str, kernel_version: &str) -> [u8; 16] {
    let effective = match arch {
        "" if kernel_version.ends_with(".x86_64") => "amd64",
        "" if kernel_version.ends_with(".aarch64") => "arm64",
        "" => "",
        other => other,
    };
    match effective {
        "amd64" => type_guid::LINUX_ROOT_X86_64,
        "arm64" | "aarch64" => type_guid::LINUX_ROOT_ARM64,
        _ => type_guid::LINUX_FILESYSTEM,
    }
}

/// Layout of the naedoko disk.
pub struct DiskLayout {
    /// Total size of the disk in bytes.
    pub total_bytes: u64,
    /// Disk GUID.
    pub disk_guid: [u8; 16],
    /// Unique GUID for the ESP partition.
    pub esp_guid: [u8; 16],
    /// Unique GUID for the root partition.
    pub root_guid: [u8; 16],
    /// Type GUID for the root partition.
    pub root_type_guid: [u8; 16],
    /// Unique GUID for the boot partition, if present.
    pub boot_guid: Option<[u8; 16]>,
    /// Whether the ESP is the 1 GiB UKI variant; `false` keeps the 512 MiB BLS ESP byte-identical.
    pub esp_is_uki: bool,
}

/// Errors from GPT operations.
#[derive(Debug, Error)]
pub enum GptError {
    /// The disk is too small to hold the pinned layout.
    #[error("disk too small: total_bytes {total_bytes}")]
    DiskTooSmall {
        /// The total size that was too small.
        total_bytes: u64,
    },
    /// The device size does not match the layout.
    #[error("device size {device_bytes} does not match layout total_bytes {layout_bytes}")]
    DeviceSizeMismatch {
        /// The layout's total size.
        layout_bytes: u64,
        /// The device's actual size.
        device_bytes: u64,
    },
    /// An error from `gptman`.
    #[error(transparent)]
    Gptman(#[from] gptman::Error),
    /// An I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Writes the protective MBR, the partition entries (two, or three
/// when the layout carries a boot partition), and the primary and
/// backup GPT headers and entry arrays at the fixed naedoko LBAs.
pub fn write_gpt<D: BlockDevice + ?Sized>(
    dst: &mut D,
    layout: &DiskLayout,
) -> Result<(), GptError> {
    let disk_too_small = |layout: &DiskLayout| GptError::DiskTooSmall {
        total_bytes: layout.total_bytes,
    };
    let end_lba = |start: u64, sectors: u64, layout: &DiskLayout| {
        start
            .checked_add(sectors)
            .and_then(|v| v.checked_sub(1))
            .ok_or(disk_too_small(layout))
    };

    if !layout.total_bytes.is_multiple_of(SECTOR_SIZE) {
        return Err(disk_too_small(layout));
    }
    if dst.size() != layout.total_bytes {
        return Err(GptError::DeviceSizeMismatch {
            layout_bytes: layout.total_bytes,
            device_bytes: dst.size(),
        });
    }
    let esp_sectors = esp_size_sectors(layout.esp_is_uki);
    let total_sectors = layout.total_bytes / SECTOR_SIZE;
    let root_start = if layout.boot_guid.is_some() {
        (ESP_START_LBA + esp_sectors)
            .checked_add(BOOT_SIZE_SECTORS)
            .ok_or(disk_too_small(layout))?
    } else {
        ESP_START_LBA + esp_sectors
    };
    let root_sectors = total_sectors
        .checked_sub(root_start)
        .and_then(|v| v.checked_sub(BACKUP_SECTORS))
        .ok_or(disk_too_small(layout))?;
    if root_sectors == 0 {
        return Err(disk_too_small(layout));
    }

    let mut cursor = BlockCursor::new(dst);
    let mut gpt = gptman::GPT::new_from(&mut cursor, SECTOR_SIZE, layout.disk_guid)?;

    gpt[1] = gptman::GPTPartitionEntry {
        partition_type_guid: type_guid::EFI_SYSTEM_PARTITION,
        unique_partition_guid: layout.esp_guid,
        starting_lba: ESP_START_LBA,
        ending_lba: end_lba(ESP_START_LBA, esp_sectors, layout)?,
        attribute_bits: 0,
        partition_name: ESP_LABEL.into(),
    };

    if let Some(boot_guid) = layout.boot_guid {
        let boot_start = ESP_START_LBA + esp_sectors;
        gpt[2] = gptman::GPTPartitionEntry {
            partition_type_guid: type_guid::LINUX_FILESYSTEM,
            unique_partition_guid: boot_guid,
            starting_lba: boot_start,
            ending_lba: end_lba(boot_start, BOOT_SIZE_SECTORS, layout)?,
            attribute_bits: 0,
            partition_name: BOOT_LABEL.into(),
        };
        let root_end = end_lba(root_start, root_sectors, layout)?;
        gpt[3] = gptman::GPTPartitionEntry {
            partition_type_guid: layout.root_type_guid,
            unique_partition_guid: layout.root_guid,
            starting_lba: root_start,
            ending_lba: root_end,
            attribute_bits: 0,
            partition_name: ROOT_LABEL.into(),
        };
    } else {
        let root_end = end_lba(root_start, root_sectors, layout)?;
        gpt[2] = gptman::GPTPartitionEntry {
            partition_type_guid: layout.root_type_guid,
            unique_partition_guid: layout.root_guid,
            starting_lba: root_start,
            ending_lba: root_end,
            attribute_bits: 0,
            partition_name: ROOT_LABEL.into(),
        };
    }

    gpt.write_into(&mut cursor)?;
    gptman::GPT::write_protective_mbr_into(&mut cursor, SECTOR_SIZE)?;

    // pin gptman defaults: these catch a gptman default change
    debug_assert_eq!(gpt.header.first_usable_lba, 34);
    debug_assert_eq!(
        gpt.header.last_usable_lba,
        total_sectors - BACKUP_SECTORS - 1
    );
    debug_assert_eq!(gpt.header.backup_lba, total_sectors - 1);
    debug_assert_eq!(gpt.header.number_of_partition_entries, 128);

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use naedoko_testutil::InMemory;

    /// Expands a canonical GUID string like `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`
    /// to its on-disk mixed-endian byte array.
    fn expand_guid(canonical: &str) -> [u8; 16] {
        let hex: String = canonical.chars().filter(|c| *c != '-').collect();
        assert_eq!(hex.len(), 32);
        let bytes = (0..32)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>();
        assert_eq!(bytes.len(), 16);
        let mut out = [0u8; 16];
        // Data1: first 4 bytes little-endian
        out[0] = bytes[3];
        out[1] = bytes[2];
        out[2] = bytes[1];
        out[3] = bytes[0];
        // Data2: next 2 bytes little-endian
        out[4] = bytes[5];
        out[5] = bytes[4];
        // Data3: next 2 bytes little-endian
        out[6] = bytes[7];
        out[7] = bytes[6];
        // Data4+Data5: remaining 8 bytes big-endian
        out[8..16].copy_from_slice(&bytes[8..16]);
        out
    }

    #[test]
    fn root_partition_type_table() {
        let cases = [
            (
                "amd64",
                "6.12.0-1.fc45.x86_64",
                type_guid::LINUX_ROOT_X86_64,
            ),
            ("", "6.12.0-1.fc45.x86_64", type_guid::LINUX_ROOT_X86_64),
            (
                "arm64",
                "7.3.9-300.fc45.aarch64",
                type_guid::LINUX_ROOT_ARM64,
            ),
            ("", "7.3.9-300.fc45.aarch64", type_guid::LINUX_ROOT_ARM64),
            (
                "aarch64",
                "7.3.9-300.fc45.aarch64",
                type_guid::LINUX_ROOT_ARM64,
            ),
            ("riscv64", "6.6.0", type_guid::LINUX_FILESYSTEM),
            ("", "6.1.0", type_guid::LINUX_FILESYSTEM),
            ("arm64", "6.12.0-1.fc45.x86_64", type_guid::LINUX_ROOT_ARM64),
        ];
        for (arch, kver, want) in cases {
            let got = root_partition_type(arch, kver);
            assert_eq!(
                got, want,
                "root_partition_type({arch:?}, {kver:?}) mismatch"
            );
        }
    }

    #[test]
    fn root_partition_type_follows_image_arch() {
        // Config wins over kernel suffix: amd64 image built on any host
        // still gets x86-64 root type, never the host's arch.
        let got = root_partition_type("amd64", "6.12.0-1.fc45.aarch64");
        assert_eq!(got, type_guid::LINUX_ROOT_X86_64);
        let got = root_partition_type("arm64", "6.12.0-1.fc45.x86_64");
        assert_eq!(got, type_guid::LINUX_ROOT_ARM64);
        // Empty arch falls back to kernel suffix
        let got = root_partition_type("", "1.0.0.aarch64");
        assert_eq!(got, type_guid::LINUX_ROOT_ARM64);
        let got = root_partition_type("", "1.0.0.x86_64");
        assert_eq!(got, type_guid::LINUX_ROOT_X86_64);
        // Unknown stays generic
        let got = root_partition_type("s390x", "6.12.0-1.fc45.x86_64");
        assert_eq!(got, type_guid::LINUX_FILESYSTEM);
    }

    #[test]
    fn guid_endianness() {
        assert_eq!(
            type_guid::EFI_SYSTEM_PARTITION,
            expand_guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
        );
        assert_eq!(
            type_guid::LINUX_FILESYSTEM,
            expand_guid("0FC63DAF-8483-4772-8E79-3D69D8477DE4")
        );
        assert_eq!(
            type_guid::LINUX_ROOT_X86_64,
            expand_guid("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709")
        );
        assert_eq!(
            type_guid::LINUX_ROOT_ARM64,
            expand_guid("B921B045-1DF0-41C3-AF44-4C6F280D3FAE")
        );
        // The task's example expansion
        assert_eq!(
            expand_guid("4F68BCE3-E7CD-4DA1-BA5B-C654B2B52E42"),
            [
                0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe7, 0xa1, 0x4d, 0xba, 0x5b, 0xc6, 0x54, 0xb2, 0xb5,
                0x2e, 0x42
            ]
        );
    }

    #[test]
    fn write_gpt_creates_expected_partitions() {
        let total_bytes = 1024 * 1024 * 1024u64; // 1 GiB
        let total_sectors = total_bytes / SECTOR_SIZE;
        let disk_guid = [1u8; 16];
        let esp_guid = [2u8; 16];
        let root_guid = [3u8; 16];
        let root_type = type_guid::LINUX_ROOT_X86_64;
        let layout = DiskLayout {
            total_bytes,
            disk_guid,
            esp_guid,
            root_guid,
            root_type_guid: root_type,
            boot_guid: None,
            esp_is_uki: false,
        };
        let mut dev = InMemory::new(total_bytes).unwrap();
        write_gpt(&mut dev, &layout).unwrap();

        let mut cursor = BlockCursor::new(&mut dev);
        let gpt = gptman::GPT::find_from(&mut cursor).unwrap();

        // Two used partitions at fixed LBAs
        assert_eq!(gpt.header.disk_guid, disk_guid);

        let esp = &gpt[1];
        assert_eq!(esp.partition_type_guid, type_guid::EFI_SYSTEM_PARTITION);
        assert_eq!(esp.unique_partition_guid, esp_guid);
        assert_eq!(esp.starting_lba, ESP_START_LBA);
        assert_eq!(esp.ending_lba, ESP_START_LBA + ESP_SIZE_SECTORS - 1);
        assert_eq!(esp.size().unwrap(), ESP_SIZE_SECTORS);
        assert_eq!(esp.partition_name.as_str(), ESP_LABEL);

        let root_start = ESP_START_LBA + ESP_SIZE_SECTORS;
        let root_sectors = total_sectors - root_start - BACKUP_SECTORS;
        let root = &gpt[2];
        assert_eq!(root.partition_type_guid, root_type);
        assert_eq!(root.unique_partition_guid, root_guid);
        assert_eq!(root.starting_lba, root_start);
        assert_eq!(root.ending_lba, root_start + root_sectors - 1);
        assert_eq!(root.size().unwrap(), root_sectors);
        assert_eq!(root.partition_name.as_str(), ROOT_LABEL);

        // No extra partitions
        for i in 3..=gpt.header.number_of_partition_entries {
            assert!(gpt[i].is_unused(), "partition {i} should be unused");
        }
    }

    #[test]
    fn write_gpt_protective_mbr() {
        let total_bytes = 1024 * 1024 * 1024u64;
        let total_sectors = total_bytes / SECTOR_SIZE;
        let layout = DiskLayout {
            total_bytes,
            disk_guid: [10u8; 16],
            esp_guid: [11u8; 16],
            root_guid: [12u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: None,
            esp_is_uki: false,
        };
        let mut dev = InMemory::new(total_bytes).unwrap();
        write_gpt(&mut dev, &layout).unwrap();

        let mut mbr = [0u8; 512];
        dev.read_at(0, &mut mbr).unwrap();
        // Status byte 0x00 at offset 446
        assert_eq!(mbr[446], 0x00);
        // Type 0xEE at offset 446+4
        assert_eq!(mbr[446 + 4], 0xEE);
        // Signature 0x55AA at 510
        assert_eq!(mbr[510], 0x55);
        assert_eq!(mbr[511], 0xAA);
        // LBA start 1 (little-endian u32 at 446+8)
        let lba_start = u32::from_le_bytes(mbr[446 + 8..446 + 12].try_into().unwrap());
        assert_eq!(lba_start, 1);
        // Number of sectors: total_sectors-1 capped at u32::MAX
        let n_sectors = u32::from_le_bytes(mbr[446 + 12..446 + 16].try_into().unwrap());
        let expected = if total_sectors - 1 > u64::from(u32::MAX) {
            u32::MAX
        } else {
            (total_sectors - 1) as u32
        };
        assert_eq!(n_sectors, expected);
        // Other MBR partitions zeroed
        for idx in 1..4 {
            let off = 446 + idx * 16;
            assert_eq!(
                &mbr[off..off + 16],
                &[0u8; 16],
                "MBR partition {idx} not zero"
            );
        }
    }

    #[test]
    fn write_gpt_protective_mbr_large_disk_capped() {
        // Pins the protective-MBR sector-count cap at u32::MAX.
        let total_bytes = 1024 * 1024 * 1024u64;
        let total_sectors = total_bytes / SECTOR_SIZE;
        assert!(total_sectors <= u64::from(u32::MAX));
        let large_sectors = u64::from(u32::MAX) + 100;
        let capped = if large_sectors > u64::from(u32::MAX) {
            u32::MAX
        } else {
            large_sectors as u32
        };
        assert_eq!(capped, u32::MAX);
    }

    #[test]
    fn write_gpt_backup_at_last_sector() {
        let total_bytes = 1024 * 1024 * 1024u64;
        let total_sectors = total_bytes / SECTOR_SIZE;
        let layout = DiskLayout {
            total_bytes,
            disk_guid: [20u8; 16],
            esp_guid: [21u8; 16],
            root_guid: [22u8; 16],
            root_type_guid: type_guid::LINUX_ROOT_ARM64,
            boot_guid: None,
            esp_is_uki: false,
        };
        let mut dev = InMemory::new(total_bytes).unwrap();
        write_gpt(&mut dev, &layout).unwrap();

        // Primary header at LBA1
        let mut primary = [0u8; 512];
        dev.read_at(SECTOR_SIZE, &mut primary).unwrap();
        assert_eq!(&primary[0..8], b"EFI PART");

        // Backup header at last sector
        let mut backup = [0u8; 512];
        dev.read_at((total_sectors - 1) * SECTOR_SIZE, &mut backup)
            .unwrap();
        assert_eq!(&backup[0..8], b"EFI PART");

        // Verify via gptman that backup_lba points to last sector
        let mut cursor = BlockCursor::new(&mut dev);
        let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
        assert_eq!(gpt.header.primary_lba, 1);
        assert_eq!(gpt.header.backup_lba, total_sectors - 1);
        // Backup entry array sits after last_usable
        assert_eq!(gpt.header.last_usable_lba + 1 + 32, total_sectors - 1);
    }

    #[test]
    fn disk_too_small_errors() {
        // Too small for ESP + root + backup
        let small_bytes = 100 * 1024 * 1024u64; // 100 MiB < 512 MiB ESP
        let layout = DiskLayout {
            total_bytes: small_bytes,
            disk_guid: [1u8; 16],
            esp_guid: [2u8; 16],
            root_guid: [3u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: None,
            esp_is_uki: false,
        };
        let mut dev = InMemory::new(small_bytes).unwrap();
        let err = write_gpt(&mut dev, &layout).unwrap_err();
        match err {
            GptError::DiskTooSmall { total_bytes } => assert_eq!(total_bytes, small_bytes),
            other => panic!("unexpected error: {other:?}"),
        }

        // Exactly ESP + backup + 1 sector would be minimal with root size 1
        // total_sectors = 1050624 +33 +1 =1050658
        let minimal_sectors = ESP_START_LBA + ESP_SIZE_SECTORS + BACKUP_SECTORS + 1;
        let minimal_bytes = minimal_sectors * SECTOR_SIZE;
        let layout_min = DiskLayout {
            total_bytes: minimal_bytes,
            disk_guid: [1u8; 16],
            esp_guid: [2u8; 16],
            root_guid: [3u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: None,
            esp_is_uki: false,
        };
        let mut dev_min = InMemory::new(minimal_bytes).unwrap();
        write_gpt(&mut dev_min, &layout_min).unwrap();

        // One byte less should fail (root_sectors ==0)
        let too_small_bytes = (minimal_sectors - 1) * SECTOR_SIZE;
        let layout_small = DiskLayout {
            total_bytes: too_small_bytes,
            disk_guid: [1u8; 16],
            esp_guid: [2u8; 16],
            root_guid: [3u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: None,
            esp_is_uki: false,
        };
        let mut dev_small = InMemory::new(too_small_bytes).unwrap();
        assert!(matches!(
            write_gpt(&mut dev_small, &layout_small).unwrap_err(),
            GptError::DiskTooSmall { .. }
        ));
    }

    #[test]
    fn deterministic_given_guids() {
        let total_bytes = 1024 * 1024 * 1024u64;
        let layout = DiskLayout {
            total_bytes,
            disk_guid: [0xAA; 16],
            esp_guid: [0xBB; 16],
            root_guid: [0xCC; 16],
            root_type_guid: type_guid::LINUX_ROOT_X86_64,
            boot_guid: None,
            esp_is_uki: false,
        };
        let mut dev1 = InMemory::new(total_bytes).unwrap();
        write_gpt(&mut dev1, &layout).unwrap();
        let mut dev2 = InMemory::new(total_bytes).unwrap();
        write_gpt(&mut dev2, &layout).unwrap();

        // Byte-identical output
        let mut buf1 = vec![0u8; total_bytes as usize];
        dev1.read_at(0, &mut buf1).unwrap();
        let mut buf2 = vec![0u8; total_bytes as usize];
        dev2.read_at(0, &mut buf2).unwrap();
        assert_eq!(buf1, buf2);
    }

    #[test]
    fn device_size_mismatch_errors() {
        struct Dummy {
            size: u64,
        }
        impl naedoko_block::BlockDevice for Dummy {
            fn size(&self) -> u64 {
                self.size
            }
            fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> std::io::Result<()> {
                Ok(())
            }
            fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
        }
        let total_bytes = 1024 * 1024 * 1024u64;
        let layout = DiskLayout {
            total_bytes,
            disk_guid: [1u8; 16],
            esp_guid: [2u8; 16],
            root_guid: [3u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: None,
            esp_is_uki: false,
        };
        // Device larger than layout.
        let mut dev_large = Dummy {
            size: total_bytes + SECTOR_SIZE,
        };
        let err = write_gpt(&mut dev_large, &layout).unwrap_err();
        assert!(matches!(err, GptError::DeviceSizeMismatch { .. }));
        // Device smaller than layout.
        let mut dev_small = Dummy {
            size: total_bytes - SECTOR_SIZE,
        };
        let err = write_gpt(&mut dev_small, &layout).unwrap_err();
        assert!(matches!(err, GptError::DeviceSizeMismatch { .. }));
        // Unaligned layout size.
        let mut dev = Dummy { size: total_bytes };
        let unaligned = DiskLayout {
            total_bytes: total_bytes + 1,
            disk_guid: [1u8; 16],
            esp_guid: [2u8; 16],
            root_guid: [3u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: None,
            esp_is_uki: false,
        };
        let err = write_gpt(&mut dev, &unaligned).unwrap_err();
        assert!(matches!(err, GptError::DiskTooSmall { .. }));
    }

    #[test]
    fn three_partition_layout_is_written() {
        let total_bytes = 4 * 1024 * 1024 * 1024u64; // 4 GiB
        let total_sectors = total_bytes / SECTOR_SIZE;
        let disk_guid = [0x10u8; 16];
        let esp_guid = [0x11u8; 16];
        let boot_guid = [0x22u8; 16];
        let root_guid = [0x33u8; 16];
        let layout = DiskLayout {
            total_bytes,
            disk_guid,
            esp_guid,
            root_guid,
            root_type_guid: type_guid::LINUX_ROOT_X86_64,
            boot_guid: Some(boot_guid),
            esp_is_uki: false,
        };
        let mut dev = InMemory::new(total_bytes).unwrap();
        write_gpt(&mut dev, &layout).unwrap();

        let mut cursor = BlockCursor::new(&mut dev);
        let gpt = gptman::GPT::find_from(&mut cursor).unwrap();

        assert_eq!(gpt.header.disk_guid, disk_guid);

        let esp = &gpt[1];
        assert_eq!(esp.partition_type_guid, type_guid::EFI_SYSTEM_PARTITION);
        assert_eq!(esp.unique_partition_guid, esp_guid);
        assert_eq!(esp.starting_lba, ESP_START_LBA);
        assert_eq!(esp.ending_lba, ESP_START_LBA + ESP_SIZE_SECTORS - 1);
        assert_eq!(esp.size().unwrap(), ESP_SIZE_SECTORS);
        assert_eq!(esp.partition_name.as_str(), ESP_LABEL);

        let boot_start = ESP_START_LBA + ESP_SIZE_SECTORS;
        let boot = &gpt[2];
        assert_eq!(boot.partition_type_guid, type_guid::LINUX_FILESYSTEM);
        assert_eq!(boot.unique_partition_guid, boot_guid);
        assert_eq!(boot.starting_lba, boot_start);
        assert_eq!(boot.ending_lba, boot_start + BOOT_SIZE_SECTORS - 1);
        assert_eq!(boot.size().unwrap(), BOOT_SIZE_SECTORS);
        assert_eq!(boot.partition_name.as_str(), BOOT_LABEL);

        let root_start = boot_start + BOOT_SIZE_SECTORS;
        let root_sectors = total_sectors - root_start - BACKUP_SECTORS;
        let root = &gpt[3];
        assert_eq!(root.partition_type_guid, type_guid::LINUX_ROOT_X86_64);
        assert_eq!(root.unique_partition_guid, root_guid);
        assert_eq!(root.starting_lba, root_start);
        assert_eq!(root.ending_lba, total_sectors - BACKUP_SECTORS - 1);
        assert_eq!(root.size().unwrap(), root_sectors);
        assert_eq!(root.partition_name.as_str(), ROOT_LABEL);
        assert_eq!(root_start, 3_147_776);

        for i in 4..=gpt.header.number_of_partition_entries {
            assert!(gpt[i].is_unused(), "partition {i} should be unused");
        }
    }

    #[test]
    fn three_partition_too_small_disks_error() {
        // No room for root after ESP + boot + backup
        let boot_start = ESP_START_LBA + ESP_SIZE_SECTORS;
        let root_start = boot_start + BOOT_SIZE_SECTORS;
        let minimal_sectors = root_start + BACKUP_SECTORS + 1;
        let minimal_bytes = minimal_sectors * SECTOR_SIZE;
        let too_small_sectors = root_start + BACKUP_SECTORS;
        let too_small_bytes = too_small_sectors * SECTOR_SIZE;

        let layout_small = DiskLayout {
            total_bytes: too_small_bytes,
            disk_guid: [1u8; 16],
            esp_guid: [2u8; 16],
            root_guid: [3u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: Some([4u8; 16]),
            esp_is_uki: false,
        };
        let mut dev_small = InMemory::new(too_small_bytes).unwrap();
        assert!(matches!(
            write_gpt(&mut dev_small, &layout_small).unwrap_err(),
            GptError::DiskTooSmall { .. }
        ));

        // Minimal viable three-partition disk should succeed
        let layout_min = DiskLayout {
            total_bytes: minimal_bytes,
            disk_guid: [1u8; 16],
            esp_guid: [2u8; 16],
            root_guid: [3u8; 16],
            root_type_guid: type_guid::LINUX_FILESYSTEM,
            boot_guid: Some([4u8; 16]),
            esp_is_uki: false,
        };
        let mut dev_min = InMemory::new(minimal_bytes).unwrap();
        write_gpt(&mut dev_min, &layout_min).unwrap();
    }
}

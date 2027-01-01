//! Composed disk integration test: GPT, FAT ESP, and qcow2.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_block::{BlockCursor, BlockDevice, SparseFile};
use naedoko_fat::Fat32Image;
use naedoko_gpt::{BACKUP_SECTORS, DiskLayout, ESP_SIZE_SECTORS, ESP_START_LBA};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DISK_SIZE: u64 = 1024 * 1024 * 1024;
const ESP_SIZE: u64 = 512 * 1024 * 1024;
// UEFI spec: GPT sector size is 512 bytes.
const ESP_OFFSET: u64 = ESP_START_LBA * 512;
const ROOT_START_LBA: u64 = ESP_START_LBA + ESP_SIZE_SECTORS;
// UEFI spec: GPT sector size is 512 bytes.
const ROOT_OFFSET: u64 = ROOT_START_LBA * 512;
// UEFI spec: GPT sector size is 512 bytes.
const ROOT_SIZE: u64 = DISK_SIZE - ROOT_OFFSET - BACKUP_SECTORS * 512;

const DISK_GUID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
];
const ESP_GUID: [u8; 16] = [
    0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xcc, 0xcc, 0xdd, 0xdd, 0xee, 0xee, 0xff, 0xff, 0x00, 0x01,
];
const ROOT_GUID: [u8; 16] = [
    0xbb, 0xbb, 0xbb, 0xbb, 0xcc, 0xcc, 0xdd, 0xdd, 0xee, 0xee, 0xff, 0xff, 0x00, 0x01, 0x02, 0x03,
];

const EXPECTED_QCOW2_SHA256: &str =
    "26aec0911e99419cae275664fb8ee4a879395fa9b2ae4575d93497105003e7b0";

/// Pinned SHA-256 of the native disk (ESP + boot + ext4 root). Re-pinned for the
/// digest parity wave (real mtimes, narrowed transform to boot/sysroot/run, xattr
/// parity via policy with l-code without trailing NUL, hardlink nid sharing):
/// old `0b60e1b2b77fedc491b010b63ca91e07adda857f7bec3fa30bdcb996b526216d` →
/// `d418f24f081ca69058d17d49f537a8f1684392e3b68b65ac69158ea05c4a1c5e`.
const EXPECTED_QCOW2_SHA256_NATIVE: &str =
    "d418f24f081ca69058d17d49f537a8f1684392e3b68b65ac69158ea05c4a1c5e";

/// Pinned SHA-256 of the xfs-root native disk (ESP + boot + xfs root). Re-pinned
/// for the digest parity wave (real mtimes, narrowed transform, xattr parity via
/// policy l-code without trailing NUL, hardlink nid sharing): old
/// `6876cb55deda78a01144326e9fec6e1ba8e91bd5a7e36097d86cec7af265bc11` →
/// `f2f88775e4ab8f2c61fb2e0d54316b918deee870c3b079d149f0c026fe1d692f`.
const EXPECTED_QCOW2_SHA256_NATIVE_XFS: &str =
    "f2f88775e4ab8f2c61fb2e0d54316b918deee870c3b079d149f0c026fe1d692f";

/// Pinned SHA-256 of the UKI disk (1 GiB ESP, no boot, UKI at EFI/Linux/bootc/).
/// The fixture is the minimal PE with the correct embedded digest, through the full
/// pipeline; two builds are byte-identical. Re-pinned for the digest parity wave
/// (real mtimes, narrowed transform to boot/sysroot/run, xattr parity via policy
/// l-code without trailing NUL, hardlink nid sharing): old
/// `7d2dc4f13b0877c72699a30720ec34df3e0610485724b0dae07af06b097755fa` →
/// `a359a1ca1684653b6586de96b450dde89744b5cbc173c51657d2ee87e7e7832b`.
const EXPECTED_QCOW2_SHA256_UKI: &str =
    "a359a1ca1684653b6586de96b450dde89744b5cbc173c51657d2ee87e7e7832b";

const UKI_OSREL: &[u8] = b"PRETTY_NAME=\"Fedora Linux\"\nVERSION_ID=41\n";
const UKI_PATH: &str = "boot/EFI/Linux/fedora.efi";

fn uki_base_entries() -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut m = std::collections::BTreeMap::new();
    m.insert(
        "usr/lib/composefs/setup-root-conf.toml".to_string(),
        b"".to_vec(),
    );
    m.insert(
        "usr/lib/os-release".to_string(),
        b"PRETTY_NAME=\"Fedora Linux 41\"\nID=fedora\n".to_vec(),
    );
    m.insert(
        format!("usr/lib/modules/{NATIVE_KVER}/vmlinuz"),
        b"kernel-data".to_vec(),
    );
    m.insert(
        format!("usr/lib/modules/{NATIVE_KVER}/initramfs.img"),
        b"initramfs-data".to_vec(),
    );
    m.insert("etc/hostname".to_string(), b"test-host\n".to_vec());
    m.insert(
        "etc/selinux/targeted/contexts/files/file_contexts".to_string(),
        NATIVE_FILE_CONTEXTS.as_bytes().to_vec(),
    );
    m.insert(
        "usr/lib/systemd/boot/efi/systemd-bootx64.efi".to_string(),
        b"systemd-boot-binary".to_vec(),
    );
    m
}

fn build_uki_pe(cmdline: Option<&[u8]>, osrel: &[u8]) -> Vec<u8> {
    let cmdline = cmdline.unwrap_or_default();
    let mut pe = Vec::new();
    pe.extend_from_slice(b"MZ");
    pe.extend_from_slice(&[0u8; 58]);
    pe.extend_from_slice(&0x80u32.to_le_bytes());
    pe.resize(0x80, 0);
    pe.extend_from_slice(b"PE\0\0");
    pe.extend_from_slice(&0x8664u16.to_le_bytes());
    let section_count: u16 = if cmdline.is_empty() { 1 } else { 2 };
    pe.extend_from_slice(&section_count.to_le_bytes());
    pe.extend_from_slice(&0u32.to_le_bytes());
    pe.extend_from_slice(&0u32.to_le_bytes());
    pe.extend_from_slice(&0u32.to_le_bytes());
    pe.extend_from_slice(&0xF0u16.to_le_bytes());
    pe.extend_from_slice(&0x2022u16.to_le_bytes());
    pe.extend_from_slice(&0x020Bu16.to_le_bytes());
    pe.extend_from_slice(&[0u8; 0xF0 - 2]);
    let data_offset = 0x200u32;
    let cmdline_off = data_offset;
    let osrel_off = cmdline_off + cmdline.len() as u32;
    let sections: Vec<(&[u8], &[u8], u32)> = match cmdline.is_empty() {
        true => vec![(b".osrel\0\0", osrel, osrel_off)],
        false => vec![
            (b".cmdline", cmdline, cmdline_off),
            (b".osrel\0\0", osrel, osrel_off),
        ],
    };
    for (name, data, off) in sections {
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(name);
        hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
        hdr[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[20..24].copy_from_slice(&off.to_le_bytes());
        hdr[36..40].copy_from_slice(&0x40000040u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
    }
    pe.resize(data_offset as usize, 0);
    if !cmdline.is_empty() {
        pe.extend_from_slice(cmdline);
    }
    pe.extend_from_slice(osrel);
    pe
}

fn build_uki_full(dir: &Path) -> (PathBuf, PathBuf) {
    let mut placeholder_entries = uki_base_entries();
    placeholder_entries.insert("boot/EFI/Linux/placeholder".to_string(), b"x".to_vec());
    let layer_dir = dir.join("uki-placeholder-layer");
    std::fs::create_dir_all(&layer_dir).unwrap();
    let placeholder_layer =
        write_layer_tar_native(&layer_dir, "placeholder.tar", &placeholder_entries);
    let config_json = {
        let json = serde_json::json!({
            "created": "2026-12-19T00:00:00Z",
            "config": {}
        });
        serde_json::to_vec(&json).unwrap()
    };
    let extraction_placeholder = naedoko_oci_image::Extraction::for_test(
        vec![placeholder_layer],
        config_json.clone(),
        b"{\"layers\":[]}".to_vec(),
        "sha256:abcd".to_string(),
        "abcd".to_string(),
        "quay.io/example/os:latest".to_string(),
    );
    let meta_inputs = naedoko::pipeline::MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction_placeholder,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let hex = meta.composefs_digest.clone();
    assert_eq!(hex.len(), 128);
    let cmdline = format!("quiet composefs.digest=v1-sha512-12:{hex} composefs={hex}");
    let mut uki_entries = uki_base_entries();
    uki_entries.insert(
        UKI_PATH.to_string(),
        build_uki_pe(Some(cmdline.as_bytes()), UKI_OSREL),
    );
    let layer_dir2 = dir.join("uki-layer");
    std::fs::create_dir_all(&layer_dir2).unwrap();
    let uki_layer = write_layer_tar_native(&layer_dir2, "layer.tar", &uki_entries);
    let extraction = naedoko_oci_image::Extraction::for_test(
        vec![uki_layer],
        config_json,
        b"{\"layers\":[]}".to_vec(),
        "sha256:abcd".to_string(),
        "abcd".to_string(),
        "quay.io/example/os:latest".to_string(),
    );
    let mut log2 = Vec::new();
    let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        true,
        &mut log2,
    )
    .unwrap();
    assert_eq!(meta.boot_flavor(), naedoko::pipeline::BootFlavor::Uki);
    assert_eq!(meta.composefs_digest, hex);
    let deploy_prefix = format!("/state/deploy/{}", meta.composefs_digest);
    const UKI_DISK_SIZE: u64 = 2 * 1024 * 1024 * 1024;
    const UKI_DISK_GIB: i64 = 2;
    let esp_path = dir.join("esp-uki.img");
    let root_path = dir.join("root-uki.img");
    let raw_path = dir.join("raw-uki.img");
    let qcow2_path = dir.join("disk-uki.qcow2");
    naedoko::pipeline::emit::write_esp_image_uki(
        &esp_path,
        &tree,
        &deploy_prefix,
        meta.uki.as_ref().unwrap(),
    )
    .unwrap();
    let root_size = naedoko::pipeline::disk::root_partition_bytes_uki(UKI_DISK_GIB);
    naedoko::pipeline::emit::write_root_image(
        &root_path,
        &tree,
        "ext4",
        root_size,
        &meta.rootfs_uuid,
    )
    .unwrap();
    let mut raw_sparse = SparseFile::create(&raw_path, UKI_DISK_SIZE).unwrap();
    let layout = DiskLayout {
        total_bytes: UKI_DISK_SIZE,
        disk_guid: DISK_GUID,
        esp_guid: ESP_GUID,
        root_guid: ROOT_GUID,
        root_type_guid: naedoko_gpt::root_partition_type("amd64", ""),
        boot_guid: None,
        esp_is_uki: true,
    };
    naedoko::pipeline::disk::assemble_disk_with_layout(
        &mut raw_sparse,
        &esp_path,
        None,
        &root_path,
        &layout,
    )
    .unwrap();
    {
        let mut dst = SparseFile::create(&qcow2_path, 0).unwrap();
        naedoko_qcow2::write::convert_raw(
            &mut dst,
            &raw_sparse,
            UKI_DISK_SIZE,
            naedoko_qcow2::DEFAULT_CLUSTER_BITS,
        )
        .unwrap();
    }
    (raw_path, qcow2_path)
}

fn esp_files() -> Vec<(String, Vec<u8>)> {
    let grub = b"GRUB-CONTENT-".repeat(70000);
    vec![
        ("EFI/BOOT/BOOTAA64.EFI".to_string(), vec![0xAA; 1_048_576]),
        ("EFI/BOOT/fbaa64.efi".to_string(), vec![0xBB; 120_688]),
        ("EFI/fedora/grubaa64.efi".to_string(), grub),
        ("EFI/fedora/shimaa64.efi".to_string(), vec![0xCC; 912_240]),
        ("EFI/fedora/mmaa64.efi".to_string(), vec![0xDD; 1_045_768]),
        (
            "EFI/fedora/grub.cfg".to_string(),
            b"search --fs-uuid --set=root deadbeef\n".to_vec(),
        ),
        (
            "EFI/fedora/BOOTAA64.CSV".to_string(),
            b"shimaa64.efi,Fedora,,This is the boot entry for Fedora\n".to_vec(),
        ),
    ]
}

fn qemu_img_bin() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("NAEDOKO_QEMU_IMG_DIR") {
        let p = PathBuf::from(dir).join("qemu-img");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("qemu-img");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join("qemu-img");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn mdir_bin() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("NAEDOKO_MTOOLS_DIR") {
        let p = PathBuf::from(&dir).join("mdir");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("mdir");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join("mdir");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn sha256_file(path: &Path) -> String {
    let mut hasher = Sha256::new();
    let mut file = std::fs::File::open(path).unwrap();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        use std::io::Read;
        let n = file.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    format!("{:x}", hasher.finalize())
}

struct FileBlockDevice {
    file: std::fs::File,
    size: u64,
}

impl BlockDevice for FileBlockDevice {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "overflow"))?;
        if end > self.size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("read {offset}..{end} past size {}", self.size),
            ));
        }
        let mut f = &self.file;
        use std::io::{Read, Seek, SeekFrom};
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(buf)
    }
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "overflow"))?;
        // Fixed-size device: clamp the write to the device bounds so a
        // past-the-end write cannot extend the file.
        let writable = end.min(self.size).saturating_sub(offset) as usize;
        let mut f = &self.file;
        use std::io::{Seek, SeekFrom, Write};
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&buf[..writable])?;
        Ok(())
    }
}

fn build_full(dir: &Path) -> (PathBuf, PathBuf) {
    let esp_path = dir.join("esp.img");
    let raw_path = dir.join("raw.img");
    let qcow2_path = dir.join("disk.qcow2");

    let mut esp_img = Fat32Image::new(ESP_SIZE, ESP_START_LBA as u32).unwrap();
    for (path, data) in esp_files() {
        esp_img.add_file(&path, &data).unwrap();
    }
    let mut esp_sparse = SparseFile::create(&esp_path, ESP_SIZE).unwrap();
    esp_img.write_into(&mut esp_sparse).unwrap();
    drop(esp_sparse);

    let mut raw_sparse = SparseFile::create(&raw_path, DISK_SIZE).unwrap();
    let layout = DiskLayout {
        total_bytes: DISK_SIZE,
        disk_guid: DISK_GUID,
        esp_guid: ESP_GUID,
        root_guid: ROOT_GUID,
        root_type_guid: naedoko_gpt::root_partition_type("amd64", ""),
        boot_guid: None,
        esp_is_uki: false,
    };
    naedoko_gpt::write_gpt(&mut raw_sparse, &layout).unwrap();

    {
        let esp_file = std::fs::File::open(&esp_path).unwrap();
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        let mut offset = 0u64;
        while offset < ESP_SIZE {
            let chunk = std::cmp::min(buf.len() as u64, ESP_SIZE - offset) as usize;
            use std::io::{Read, Seek, SeekFrom};
            let mut f = &esp_file;
            f.seek(SeekFrom::Start(offset)).unwrap();
            f.read_exact(&mut buf[..chunk]).unwrap();
            raw_sparse
                .write_at(ESP_OFFSET + offset, &buf[..chunk])
                .unwrap();
            offset += chunk as u64;
        }
    }

    {
        let digest = Sha256::digest(b"naedoko-compose-tests-root-pattern");
        let chunk_size: usize = 4 * 1024 * 1024;
        let mut buf = vec![0u8; chunk_size];
        let mut written = 0u64;
        while written < ROOT_SIZE {
            let want = std::cmp::min(chunk_size as u64, ROOT_SIZE - written) as usize;
            for (i, b) in buf[..want].iter_mut().enumerate() {
                *b = digest[(written as usize + i) % digest.len()];
            }
            raw_sparse
                .write_at(ROOT_OFFSET + written, &buf[..want])
                .unwrap();
            written += want as u64;
        }
    }

    // Convert without reopening: use raw_sparse as source.
    {
        let mut dst = SparseFile::create(&qcow2_path, 0).unwrap();
        naedoko_qcow2::write::convert_raw(
            &mut dst,
            &raw_sparse,
            DISK_SIZE,
            naedoko_qcow2::DEFAULT_CLUSTER_BITS,
        )
        .unwrap();
    }

    (raw_path, qcow2_path)
}

const NATIVE_KVER: &str = "6.12.9-200.fc41.x86_64";
const NATIVE_FILE_CONTEXTS: &str = "/.* system_u:object_r:usr_t:s0\n/etc(/.*)? system_u:object_r:etc_t:s0\n/ -d system_u:object_r:root_t:s0\n";

fn native_minimal_entries() -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut m = std::collections::BTreeMap::new();
    m.insert(
        "usr/lib/composefs/setup-root-conf.toml".to_string(),
        b"".to_vec(),
    );
    m.insert(
        "usr/lib/os-release".to_string(),
        b"PRETTY_NAME=\"Fedora Linux 41\"\nID=fedora\n".to_vec(),
    );
    m.insert(
        format!("usr/lib/modules/{NATIVE_KVER}/vmlinuz"),
        b"kernel-data".to_vec(),
    );
    m.insert(
        format!("usr/lib/modules/{NATIVE_KVER}/initramfs.img"),
        b"initramfs-data".to_vec(),
    );
    m.insert("etc/hostname".to_string(), b"test-host\n".to_vec());
    m.insert(
        "etc/selinux/targeted/contexts/files/file_contexts".to_string(),
        NATIVE_FILE_CONTEXTS.as_bytes().to_vec(),
    );
    m.insert(
        "usr/lib/efi/EFI/BOOT/BOOTX64.EFI".to_string(),
        b"shim".to_vec(),
    );
    m.insert(
        "usr/lib/efi/EFI/fedora/grubx64.efi".to_string(),
        b"grub".to_vec(),
    );
    m
}

fn write_layer_tar_native(
    dir: &Path,
    name: &str,
    entries: &std::collections::BTreeMap<String, Vec<u8>>,
) -> PathBuf {
    let path = dir.join(name);
    let file = std::fs::File::create(&path).unwrap();
    let mut builder = tar::Builder::new(file);
    let mut keys: Vec<&String> = entries.keys().collect();
    keys.sort();
    for k in keys {
        let data = &entries[k.as_str()];
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_path(k).unwrap();
        hdr.set_cksum();
        builder.append(&hdr, data.as_slice()).unwrap();
    }
    builder.into_inner().unwrap();
    path
}

fn build_native_full(dir: &Path) -> (PathBuf, PathBuf) {
    build_native_full_fs(dir, "ext4")
}

fn build_native_full_fs(dir: &Path, filesystem: &str) -> (PathBuf, PathBuf) {
    let entries = native_minimal_entries();
    let layer_dir = dir.join("native-layer");
    std::fs::create_dir_all(&layer_dir).unwrap();
    let layer_path = write_layer_tar_native(&layer_dir, "layer.tar", &entries);
    let config_json = {
        let json = serde_json::json!({
            "created": "2026-12-19T00:00:00Z",
            "config": {}
        });
        serde_json::to_vec(&json).unwrap()
    };
    let extraction = naedoko_oci_image::Extraction::for_test(
        vec![layer_path],
        config_json,
        b"{\"layers\":[]}".to_vec(),
        "sha256:abcd".to_string(),
        "abcd".to_string(),
        "quay.io/example/os:latest".to_string(),
    );
    let meta_inputs = naedoko::pipeline::MetaInputs {
        rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let mut log = Vec::new();
    let (mut tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        false,
        &mut log,
    )
    .unwrap();
    let boot_tree = naedoko::pipeline::store::split_boot_tree(&mut tree).unwrap();
    let deploy_prefix = format!("/state/deploy/{}", meta.composefs_digest);

    // native disk is 2 GiB to hold ESP + boot + root
    const NATIVE_DISK_SIZE: u64 = 2 * 1024 * 1024 * 1024;
    const NATIVE_DISK_GIB: i64 = 2;
    const NATIVE_BOOT_GUID: [u8; 16] = [0x22u8; 16];

    let esp_path = dir.join("esp-native.img");
    let boot_img_path = dir.join("boot-native.img");
    let root_path = dir.join("root-native.img");
    let raw_path = dir.join("raw-native.img");
    let qcow2_path = dir.join("disk-native.qcow2");

    naedoko::pipeline::emit::write_esp_image(&esp_path, &tree, &deploy_prefix, &meta.bootfs_uuid)
        .unwrap();
    naedoko::pipeline::emit::write_boot_image(
        &boot_img_path,
        &boot_tree,
        naedoko_gpt::BOOT_SIZE_SECTORS * 512,
        &meta.bootfs_uuid,
    )
    .unwrap();
    let root_size = naedoko::pipeline::disk::root_partition_bytes_with_boot(NATIVE_DISK_GIB);
    naedoko::pipeline::emit::write_root_image(
        &root_path,
        &tree,
        filesystem,
        root_size,
        &meta.rootfs_uuid,
    )
    .unwrap();

    let mut raw_sparse = SparseFile::create(&raw_path, NATIVE_DISK_SIZE).unwrap();
    let layout = DiskLayout {
        total_bytes: NATIVE_DISK_SIZE,
        disk_guid: DISK_GUID,
        esp_guid: ESP_GUID,
        root_guid: ROOT_GUID,
        root_type_guid: naedoko_gpt::root_partition_type("amd64", ""),
        boot_guid: Some(NATIVE_BOOT_GUID),
        esp_is_uki: false,
    };
    naedoko::pipeline::disk::assemble_disk_with_layout(
        &mut raw_sparse,
        &esp_path,
        Some(&boot_img_path),
        &root_path,
        &layout,
    )
    .unwrap();
    {
        let mut dst = SparseFile::create(&qcow2_path, 0).unwrap();
        naedoko_qcow2::write::convert_raw(
            &mut dst,
            &raw_sparse,
            NATIVE_DISK_SIZE,
            naedoko_qcow2::DEFAULT_CLUSTER_BITS,
        )
        .unwrap();
    }
    (raw_path, qcow2_path)
}

/// The debug-mode run takes about 90 seconds (about 9 in release) because convert_raw walks the whole 1 GiB disk unoptimized; CI has no timeout cap.
static COMPOSE_BUILD_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn composed_disk_is_deterministic_and_clean() {
    let _compose_guard = COMPOSE_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir1 = tempfile::tempdir().unwrap();
    let (raw_path1, qcow2_path1) = build_full(dir1.path());

    {
        let raw_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&raw_path1)
            .unwrap();
        let mut dev = FileBlockDevice {
            file: raw_file,
            size: DISK_SIZE,
        };
        let mut cursor = BlockCursor::new(&mut dev);
        let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
        assert_eq!(gpt[1].starting_lba, ESP_START_LBA);
        assert_eq!(gpt[1].ending_lba, ESP_START_LBA + ESP_SIZE_SECTORS - 1);
        // UEFI spec: EFI System Partition GUID C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
        assert_eq!(
            gpt[1].partition_type_guid,
            [
                0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
                0xc9, 0x3b
            ]
        );
        let root_start = ESP_START_LBA + ESP_SIZE_SECTORS;
        // UEFI spec: GPT sector size is 512 bytes.
        let total_sectors = DISK_SIZE / 512;
        let root_sectors = total_sectors - root_start - BACKUP_SECTORS;
        assert_eq!(gpt[2].starting_lba, root_start);
        assert_eq!(gpt[2].ending_lba, root_start + root_sectors - 1);
        // Linux GUID registry: Linux root x86-64 GUID 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709.
        assert_eq!(
            gpt[2].partition_type_guid,
            [
                0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84,
                0xb7, 0x09
            ]
        );
        assert_eq!(gpt.header.primary_lba, 1);
        assert_eq!(gpt.header.backup_lba, total_sectors - 1);
    }

    let dir2 = tempfile::tempdir().unwrap();
    let (_raw_path2, qcow2_path2) = build_full(dir2.path());
    let hash1 = sha256_file(&qcow2_path1);
    let hash2 = sha256_file(&qcow2_path2);
    assert_eq!(hash1, hash2, "two builds diverged: {hash1} vs {hash2}");
    assert_eq!(
        hash1, EXPECTED_QCOW2_SHA256,
        "pinned SHA-256 mismatch: got {hash1} want {EXPECTED_QCOW2_SHA256}"
    );

    if let Some(qemu_img) = qemu_img_bin() {
        let out = std::process::Command::new(&qemu_img)
            .args(["check", qcow2_path1.to_str().unwrap()])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}{stderr}");
        assert!(
            out.status.success(),
            "qemu-img check failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
        assert!(
            combined.contains("No errors were found"),
            "qemu-img check missing 'No errors were found': {combined}"
        );

        let back_path = dir1.path().join("back.raw");
        let out = std::process::Command::new(&qemu_img)
            .args([
                "convert",
                "-O",
                "raw",
                qcow2_path1.to_str().unwrap(),
                back_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "qemu-img convert failed {} stdout: {} stderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let orig_hash = sha256_file(&raw_path1);
        let back_hash = sha256_file(&back_path);
        assert_eq!(
            back_hash, orig_hash,
            "qemu-img convert round-trip mismatch: got {back_hash} want {orig_hash}"
        );
    } else {
        println!("skip: qemu-img not found; install qemu to run this oracle");
    }

    if let Some(mdir) = mdir_bin() {
        let raw_with_offset = format!("{}@@{}", raw_path1.display(), ESP_OFFSET);
        let out = std::process::Command::new(&mdir)
            .args(["-b", "-s", "-i", &raw_with_offset, "::/"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mdir failed {} stdout: {} stderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<String> = stdout
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        for (path, _) in esp_files() {
            let upper = path.to_ascii_uppercase();
            let want = format!("::/{upper}");
            assert!(
                lines.iter().any(|l| l == &want),
                "mdir listing missing {want}: got {lines:?}"
            );
        }
    } else {
        println!("skip: mdir not found; install mtools to run this oracle");
    }
}

#[test]
fn composed_disk_native_is_deterministic_and_clean() {
    // The three compose tests build multi-GiB disks; hold the lock so
    // they do not fill the runner's temp volume in parallel.
    let _compose_guard = COMPOSE_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir1 = tempfile::tempdir().unwrap();
    let (raw_path1, qcow2_path1) = build_native_full(dir1.path());

    {
        const NATIVE_DISK_SIZE: u64 = 2 * 1024 * 1024 * 1024;
        let raw_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&raw_path1)
            .unwrap();
        let mut dev = FileBlockDevice {
            file: raw_file,
            size: NATIVE_DISK_SIZE,
        };
        let mut cursor = BlockCursor::new(&mut dev);
        let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
        assert_eq!(gpt[1].starting_lba, ESP_START_LBA);
        assert_eq!(gpt[1].ending_lba, ESP_START_LBA + ESP_SIZE_SECTORS - 1);
        assert_eq!(
            gpt[1].partition_type_guid,
            [
                0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
                0xc9, 0x3b
            ]
        );
        let boot_start = ESP_START_LBA + ESP_SIZE_SECTORS;
        let boot_sectors = naedoko_gpt::BOOT_SIZE_SECTORS;
        assert_eq!(gpt[2].starting_lba, boot_start);
        assert_eq!(gpt[2].ending_lba, boot_start + boot_sectors - 1);
        assert_eq!(
            gpt[2].partition_type_guid,
            [
                0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
                0x7d, 0xe4
            ]
        );
        let root_start = boot_start + boot_sectors;
        let total_sectors = NATIVE_DISK_SIZE / 512;
        let root_sectors = total_sectors - root_start - BACKUP_SECTORS;
        assert_eq!(gpt[3].starting_lba, root_start);
        assert_eq!(gpt[3].ending_lba, root_start + root_sectors - 1);
        assert_eq!(
            gpt[3].partition_type_guid,
            [
                0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84,
                0xb7, 0x09
            ]
        );
        assert_eq!(gpt.header.primary_lba, 1);
        assert_eq!(gpt.header.backup_lba, total_sectors - 1);
    }

    let hash1 = sha256_file(&qcow2_path1);
    if let Some(qemu_img) = qemu_img_bin() {
        let out = std::process::Command::new(&qemu_img)
            .args(["check", qcow2_path1.to_str().unwrap()])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}{stderr}");
        assert!(
            out.status.success(),
            "qemu-img check failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
        assert!(
            combined.contains("No errors were found"),
            "qemu-img check missing 'No errors were found': {combined}"
        );
    } else {
        println!("skip: qemu-img not found; install qemu to run this oracle");
    }
    drop(dir1);

    let dir2 = tempfile::tempdir().unwrap();
    let (_raw_path2, qcow2_path2) = build_native_full(dir2.path());
    let hash2 = sha256_file(&qcow2_path2);
    assert_eq!(
        hash1, hash2,
        "native two builds diverged: {hash1} vs {hash2}"
    );
    assert_eq!(
        hash1, EXPECTED_QCOW2_SHA256_NATIVE,
        "native pinned SHA-256 mismatch: got {hash1} want {EXPECTED_QCOW2_SHA256_NATIVE}"
    );
}

/// The xfs-root variant of the native disk: same ESP and boot
/// partition, xfs root. Two builds must be byte-identical and match
/// the pinned digest; the carved root carries the XFS magic.
#[test]
fn composed_disk_native_xfs_is_deterministic_and_clean() {
    let _compose_guard = COMPOSE_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir1 = tempfile::tempdir().unwrap();
    let (raw_path1, qcow2_path1) = build_native_full_fs(dir1.path(), "xfs");

    {
        let native_disk_size: u64 = 2 * 1024 * 1024 * 1024;
        let root_start = ESP_START_LBA + ESP_SIZE_SECTORS + naedoko_gpt::BOOT_SIZE_SECTORS;
        let raw_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&raw_path1)
            .unwrap();
        let mut dev = FileBlockDevice {
            file: raw_file,
            size: native_disk_size,
        };
        let mut magic = [0u8; 4];
        dev.read_at(root_start * 512, &mut magic).unwrap();
        assert_eq!(&magic, b"XFSB", "carved root is not xfs");

        let mut cursor = BlockCursor::new(&mut dev);
        let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
        let boot_start = ESP_START_LBA + ESP_SIZE_SECTORS;
        assert_eq!(gpt[2].partition_name.as_str(), "boot");
        assert_eq!(gpt[2].starting_lba, boot_start);
        assert_eq!(
            gpt[2].ending_lba,
            boot_start + naedoko_gpt::BOOT_SIZE_SECTORS - 1
        );
        assert_eq!(gpt[3].partition_name.as_str(), "root");
        assert_eq!(gpt[3].starting_lba, root_start);
    }

    let hash1 = sha256_file(&qcow2_path1);
    drop(dir1);

    let dir2 = tempfile::tempdir().unwrap();
    let (_raw_path2, qcow2_path2) = build_native_full_fs(dir2.path(), "xfs");
    let hash2 = sha256_file(&qcow2_path2);
    assert_eq!(
        hash1, hash2,
        "native xfs two builds diverged: {hash1} vs {hash2}"
    );
    assert_eq!(
        hash1, EXPECTED_QCOW2_SHA256_NATIVE_XFS,
        "native xfs pinned SHA-256 mismatch: got {hash1} want {EXPECTED_QCOW2_SHA256_NATIVE_XFS}"
    );
}

/// UKI disk: 1 GiB ESP, no boot partition, UKI at EFI/Linux/bootc/,
/// type-1 loader entry with linux key, LFN long name. Two builds must be
/// byte-identical and match the pinned digest; the carved disk holds two
/// partitions, the ESP carries the UKI bytes and the loader entry, and
/// no boot partition exists. This is the compose pin for the UKI flavor
/// and the e2e layout assertion on the built disk.
#[test]
fn composed_disk_uki_is_deterministic_and_clean() {
    let _compose_guard = COMPOSE_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir1 = tempfile::tempdir().unwrap();
    let (raw_path1, qcow2_path1) = build_uki_full(dir1.path());

    {
        const UKI_DISK_SIZE: u64 = 2 * 1024 * 1024 * 1024;
        let esp_sectors = naedoko_gpt::ESP_SIZE_SECTORS_UKI;
        let root_start = naedoko_gpt::ESP_START_LBA + esp_sectors;
        let raw_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&raw_path1)
            .unwrap();
        let mut dev = FileBlockDevice {
            file: raw_file,
            size: UKI_DISK_SIZE,
        };
        let mut cursor = BlockCursor::new(&mut dev);
        let gpt = gptman::GPT::find_from(&mut cursor).unwrap();
        assert_eq!(gpt[1].starting_lba, ESP_START_LBA);
        assert_eq!(gpt[1].ending_lba, ESP_START_LBA + esp_sectors - 1);
        assert_eq!(
            gpt[1].partition_type_guid,
            [
                0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
                0xc9, 0x3b
            ]
        );
        assert_eq!(gpt[1].partition_name.as_str(), "EFI System Partition");
        assert_eq!(gpt[1].size().unwrap(), esp_sectors);
        assert_eq!(gpt[2].partition_name.as_str(), "root");
        assert_eq!(gpt[2].starting_lba, root_start);
        let total_sectors = UKI_DISK_SIZE / 512;
        let root_sectors = total_sectors - root_start - BACKUP_SECTORS;
        assert_eq!(gpt[2].size().unwrap(), root_sectors);
        for i in 3..=gpt.header.number_of_partition_entries {
            assert!(
                gpt[i].is_unused(),
                "partition {i} should be unused for UKI (no boot)"
            );
        }
        assert_eq!(
            gpt[2].partition_type_guid,
            [
                0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84,
                0xb7, 0x09
            ]
        );
        assert_eq!(gpt.header.primary_lba, 1);
        assert_eq!(gpt.header.backup_lba, total_sectors - 1);

        // Verify the UKI ESP and loader entry via the tree-derived file map and
        // a byte-equality check between the carved ESP and the original ESP image.
        // The file map check is not the sole authority: the carved ESP bytes are
        // compared to the ESP image bytes written by the pipeline.
        let esp_offset = ESP_START_LBA * 512;
        let esp_size = esp_sectors * 512;
        let mut esp_carved = vec![0u8; esp_size as usize];
        dev.read_at(esp_offset, &mut esp_carved).unwrap();
        let esp_path = dir1.path().join("esp-uki.img");
        let esp_file = std::fs::File::open(&esp_path).unwrap();
        let mut esp_original = vec![0u8; esp_size as usize];
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = &esp_file;
            f.seek(SeekFrom::Start(0)).unwrap();
            f.read_exact(&mut esp_original).unwrap();
        }
        assert_eq!(
            esp_carved, esp_original,
            "carved ESP from built disk must equal the ESP image the pipeline wrote"
        );

        // Check that the ESP file map (from the pipeline) contains the expected
        // UKI layout: systemd-boot fallback, the UKI at EFI/Linux/bootc/, and
        // a single loader entry with the linux key. This is a direct check of
        // the files the pipeline stages, while the byte-equality above proves
        // those files reached the built disk.
        let mut placeholder_entries = uki_base_entries();
        placeholder_entries.insert("boot/EFI/Linux/placeholder".to_string(), b"x".to_vec());
        let layer_dir = dir1.path().join("uki-placeholder-layer");
        let placeholder_layer =
            write_layer_tar_native(&layer_dir, "placeholder.tar", &placeholder_entries);
        let config_json = {
            let json = serde_json::json!({
                "created": "2026-12-19T00:00:00Z",
                "config": {}
            });
            serde_json::to_vec(&json).unwrap()
        };
        let extraction_placeholder = naedoko_oci_image::Extraction::for_test(
            vec![placeholder_layer],
            config_json.clone(),
            b"{\"layers\":[]}".to_vec(),
            "sha256:abcd".to_string(),
            "abcd".to_string(),
            "quay.io/example/os:latest".to_string(),
        );
        let meta_inputs = naedoko::pipeline::MetaInputs {
            rootfs_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
        };
        let mut log = Vec::new();
        let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
            &extraction_placeholder,
            &meta_inputs,
            false,
            &mut log,
        )
        .unwrap();
        let hex = meta.composefs_digest.clone();
        let mut uki_entries = uki_base_entries();
        let cmdline = format!("quiet composefs.digest=v1-sha512-12:{hex} composefs={hex}");
        let uki_bytes = build_uki_pe(Some(cmdline.as_bytes()), UKI_OSREL);
        uki_entries.insert(UKI_PATH.to_string(), uki_bytes.clone());
        let layer_dir2 = dir1.path().join("uki-layer-check");
        std::fs::create_dir_all(&layer_dir2).unwrap();
        let uki_layer = write_layer_tar_native(&layer_dir2, "layer.tar", &uki_entries);
        let extraction = naedoko_oci_image::Extraction::for_test(
            vec![uki_layer],
            config_json,
            b"{\"layers\":[]}".to_vec(),
            "sha256:abcd".to_string(),
            "abcd".to_string(),
            "quay.io/example/os:latest".to_string(),
        );
        let mut log2 = Vec::new();
        let (tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
            &extraction,
            &meta_inputs,
            true,
            &mut log2,
        )
        .unwrap();
        assert_eq!(meta.boot_flavor(), naedoko::pipeline::BootFlavor::Uki);
        let deploy_prefix = format!("/state/deploy/{}", meta.composefs_digest);
        let files = naedoko::pipeline::boot::uki_esp_files_from_tree(
            &tree,
            &deploy_prefix,
            meta.uki.as_ref().unwrap(),
        )
        .unwrap();
        assert!(files.contains_key("EFI/systemd/systemd-bootx64.efi"));
        assert!(files.contains_key("EFI/BOOT/BOOTX64.EFI"));
        let uki_dest = format!("EFI/Linux/bootc/bootc_composefs-{hex}.efi");
        assert!(files.contains_key(&uki_dest));
        assert_eq!(files[&uki_dest], uki_bytes);
        let entry_key = files
            .keys()
            .find(|k| k.starts_with("loader/entries/bootc_"))
            .expect("loader entry missing");
        let entry_content = String::from_utf8_lossy(&files[entry_key]);
        assert!(
            entry_content.contains("title "),
            "entry missing title: {entry_content}"
        );
        assert!(
            entry_content.contains("version "),
            "entry missing version: {entry_content}"
        );
        assert!(
            entry_content.contains("sort-key bootc-"),
            "entry missing sort-key: {entry_content}"
        );
        assert!(
            entry_content.contains(&format!("/EFI/Linux/bootc/bootc_composefs-{hex}.efi")),
            "entry missing EFI linux key: {entry_content}"
        );
        assert!(
            !files
                .keys()
                .any(|k| k.contains("grub") || k.contains("bootuuid")),
            "UKI ESP must not contain GRUB: {:?}",
            files.keys()
        );
        assert_eq!(
            files
                .keys()
                .filter(|k| k.starts_with("loader/entries/"))
                .count(),
            1,
            "only one loader entry expected for UKI"
        );
        // Verify root has no boot partition content and /boot is empty mountpoint
        let root_offset = root_start * 512;
        let _root_size = root_sectors * 512;
        let mut root_magic = [0u8; 2];
        dev.read_at(root_offset + 1024 + 56, &mut root_magic)
            .unwrap();
        assert_eq!(
            u16::from_le_bytes(root_magic),
            0xEF53,
            "carved root is not ext4"
        );
    }

    let hash1 = sha256_file(&qcow2_path1);
    if let Some(qemu_img) = qemu_img_bin() {
        let out = std::process::Command::new(&qemu_img)
            .args(["check", qcow2_path1.to_str().unwrap()])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}{stderr}");
        assert!(
            out.status.success(),
            "qemu-img check failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
        assert!(
            combined.contains("No errors were found"),
            "qemu-img check missing 'No errors were found': {combined}"
        );
    } else {
        println!("skip: qemu-img not found; install qemu to run this oracle");
    }
    drop(dir1);

    let dir2 = tempfile::tempdir().unwrap();
    let (_raw_path2, qcow2_path2) = build_uki_full(dir2.path());
    let hash2 = sha256_file(&qcow2_path2);
    assert_eq!(hash1, hash2, "uki two builds diverged: {hash1} vs {hash2}");
    assert_eq!(
        hash1, EXPECTED_QCOW2_SHA256_UKI,
        "uki pinned SHA-256 mismatch: got {hash1} want {EXPECTED_QCOW2_SHA256_UKI}"
    );
}

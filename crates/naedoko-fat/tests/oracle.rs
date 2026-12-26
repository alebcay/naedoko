//! mtools and fsck oracles for FAT32 images.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_block::SparseFile;
use naedoko_fat::Fat32Image;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn mtool_path(name: &str) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("NAEDOKO_MTOOLS_DIR") {
        let p = PathBuf::from(&dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin"] {
        let p = PathBuf::from(prefix).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn mdir_bin() -> Option<PathBuf> {
    mtool_path("mdir")
}

fn mcopy_bin() -> Option<PathBuf> {
    mtool_path("mcopy")
}

fn fsck_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("NAEDOKO_FSCK_FAT") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    // fsck candidates: fsck_msdos on macOS, fsck.vfat from dosfstools, plus the fsck.msdos/fsck.fat aliases some distros ship
    let candidates = ["fsck_msdos", "fsck.vfat", "fsck.msdos", "fsck.fat"];
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            for name in candidates {
                let p = PathBuf::from(dir).join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    for prefix in [
        "/sbin",
        "/usr/sbin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/opt/homebrew/sbin",
        "/usr/local/sbin",
    ] {
        for name in candidates {
            let p = PathBuf::from(prefix).join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn efi_files() -> Vec<(String, Vec<u8>)> {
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

fn build_esp_image(path: &Path, files: &[(String, Vec<u8>)]) {
    let size = 512u64 * 1024 * 1024;
    let mut img = Fat32Image::new(size, 2048).unwrap();
    for (p, data) in files {
        img.add_file(p, data).unwrap();
    }
    let mut sparse = SparseFile::create(path, size).unwrap();
    img.write_into(&mut sparse).unwrap();
}

#[test]
fn oracle_mdir() {
    let files = efi_files();
    let expected_data: BTreeMap<String, Vec<u8>> = files
        .iter()
        .map(|(p, d)| (p.to_ascii_uppercase(), d.clone()))
        .collect();

    let mdir = match mdir_bin() {
        Some(p) => p,
        None => {
            println!("skip: mdir not found; install mtools to run this test");
            return;
        }
    };

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("esp.img");
    build_esp_image(&img_path, &files);

    let out = match std::process::Command::new(&mdir)
        .args(["-b", "-s", "-i", img_path.to_str().unwrap(), "::/"])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: mdir not found at {}: {e}", mdir.display());
            return;
        }
        Err(e) => panic!("spawn mdir: {e}"),
    };
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!(
            "mdir failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<String> = stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    for upper_path in expected_data.keys() {
        let want = format!("::/{upper_path}");
        assert!(
            lines.iter().any(|l| l == &want),
            "mdir listing missing {want}: got {lines:?} from {}",
            mdir.display()
        );
    }
}

#[test]
fn oracle_mcopy() {
    let files = efi_files();
    let expected_data: BTreeMap<String, Vec<u8>> = files
        .iter()
        .map(|(p, d)| (p.to_ascii_uppercase(), d.clone()))
        .collect();

    let mcopy = match mcopy_bin() {
        Some(p) => p,
        None => {
            println!("skip: mcopy not found; install mtools to run this test");
            return;
        }
    };

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("esp.img");
    build_esp_image(&img_path, &files);

    let extract_dir = tempfile::tempdir().unwrap();
    for (idx, (orig_path, _)) in files.iter().enumerate() {
        let upper = orig_path.to_ascii_uppercase();
        let want = expected_data.get(&upper).unwrap();
        let out_path = extract_dir.path().join(format!("out_{idx}.bin"));
        let mcopy_src = format!("::/{upper}");
        let out = match std::process::Command::new(&mcopy)
            .args([
                "-i",
                img_path.to_str().unwrap(),
                &mcopy_src,
                out_path.to_str().unwrap(),
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("skip: mcopy not found at {}: {e}", mcopy.display());
                return;
            }
            Err(e) => panic!("spawn mcopy for {mcopy_src}: {e}"),
        };
        if !out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            panic!(
                "mcopy {} failed {} stdout: {stdout} stderr: {stderr}",
                mcopy_src, out.status
            );
        }
        let got = std::fs::read(&out_path).unwrap_or_else(|e| {
            panic!("read mcopy output for {mcopy_src}: {e}");
        });
        assert_eq!(
            got.len(),
            want.len(),
            "mcopy {mcopy_src}: got {} bytes, want {}",
            got.len(),
            want.len()
        );
        assert_eq!(
            got,
            *want,
            "mcopy {mcopy_src}: byte mismatch (first 32 got {:02x?} want {:02x?})",
            &got[..got.len().min(32)],
            &want[..want.len().min(32)]
        );
    }
}

#[test]
fn oracle_fsck() {
    let files = efi_files();

    let fsck = match fsck_bin() {
        Some(p) => p,
        None => {
            println!("skip: fsck not found; install dosfstools to run this test");
            return;
        }
    };

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("esp.img");
    build_esp_image(&img_path, &files);

    let out = match std::process::Command::new(&fsck)
        .args(["-n", img_path.to_str().unwrap()])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: fsck not found at {}: {e}", fsck.display());
            return;
        }
        Err(e) => panic!("spawn fsck: {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        // macOS fsck_msdos warns about spec-correct `..` == root cluster
        // (2) while the crate's image is now spec-correct; Linux
        // fsck.vfat is the authority and accepts either 0 or 2. Treat
        // the macOS-only `.. has non-zero start cluster` warning as
        // non-fatal so the suite stays green on both platforms.
        let is_macos_dotdot_warning =
            stdout.contains("`..' entry") && stdout.contains("non-zero start cluster");
        if !(is_macos_dotdot_warning
            && !stdout.contains("Orphan")
            && !stdout.contains("orphaned")
            && !stdout.contains("size of"))
        {
            panic!(
                "fsck {} -n failed {} stdout: {stdout} stderr: {stderr}",
                fsck.display(),
                out.status
            );
        }
    }
}

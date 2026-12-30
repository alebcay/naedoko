//! qemu-img oracle: check, info, and convert round-trip for qcow2 images.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_block::SparseFile;
use naedoko_qcow2::DEFAULT_CLUSTER_BITS;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn qemu_img() -> Option<PathBuf> {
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
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin"] {
        let p = PathBuf::from(prefix).join("qemu-img");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn build_raw(virtual_size: u64) -> Vec<u8> {
    let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
    let mut raw = vec![0u8; virtual_size as usize];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = (i.wrapping_mul(7).wrapping_add(13)) as u8;
    }
    let clusters = virtual_size / cluster_size;
    for c in 0..clusters {
        if c % 3 == 0 {
            let start = (c * cluster_size) as usize;
            let end = start + cluster_size as usize;
            raw[start..end].fill(0);
        }
    }
    raw
}

fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn sha256_file(path: &Path) -> String {
    let data = std::fs::read(path).unwrap();
    sha256_bytes(&data)
}

fn build_qcow2(dir: &Path, virtual_size: u64, raw: &[u8]) -> PathBuf {
    let qcow2_path = dir.join("out.qcow2");
    let src_mem = naedoko_testutil::InMemory::with_data(raw.to_vec());
    let mut qcow2_file = SparseFile::create(&qcow2_path, 0).unwrap();
    naedoko_qcow2::write::convert_raw(
        &mut qcow2_file,
        &src_mem,
        virtual_size,
        DEFAULT_CLUSTER_BITS,
    )
    .unwrap();
    qcow2_path
}

#[test]
fn oracle_qemu_img_check() {
    let qemu_img_bin = match qemu_img() {
        Some(p) => p,
        None => {
            println!("skip: qemu-img not found; install qemu to run this test");
            return;
        }
    };

    let virtual_size = 64 * 1024 * 1024u64;
    let raw = build_raw(virtual_size);
    let dir = tempfile::tempdir().unwrap();
    let qcow2_path = build_qcow2(dir.path(), virtual_size, &raw);

    let out = match std::process::Command::new(&qemu_img_bin)
        .args(["check", qcow2_path.to_str().unwrap()])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!(
                "skip: qemu-img not found at {}: {e}",
                qemu_img_bin.display()
            );
            return;
        }
        Err(e) => panic!("spawn qemu-img check: {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    if !out.status.success() {
        panic!(
            "qemu-img check failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }
    assert!(
        combined.contains("No errors were found"),
        "qemu-img check output missing 'No errors were found': stdout {stdout} stderr {stderr}"
    );
}

#[test]
fn oracle_qemu_img_info() {
    let qemu_img_bin = match qemu_img() {
        Some(p) => p,
        None => {
            println!("skip: qemu-img not found; install qemu to run this test");
            return;
        }
    };

    let virtual_size = 64 * 1024 * 1024u64;
    let raw = build_raw(virtual_size);
    let dir = tempfile::tempdir().unwrap();
    let qcow2_path = build_qcow2(dir.path(), virtual_size, &raw);

    let out = match std::process::Command::new(&qemu_img_bin)
        .args(["info", qcow2_path.to_str().unwrap()])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!(
                "skip: qemu-img not found at {}: {e}",
                qemu_img_bin.display()
            );
            return;
        }
        Err(e) => panic!("spawn qemu-img info: {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        panic!(
            "qemu-img info failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }
    let info_combined = format!("{stdout}{stderr}");
    assert!(
        info_combined.contains("67108864"),
        "qemu-img info missing virtual size 67108864: {info_combined}"
    );
}

#[test]
fn oracle_qemu_img_convert() {
    let qemu_img_bin = match qemu_img() {
        Some(p) => p,
        None => {
            println!("skip: qemu-img not found; install qemu to run this test");
            return;
        }
    };

    let virtual_size = 64 * 1024 * 1024u64;
    let raw = build_raw(virtual_size);
    let expected_hash = sha256_bytes(&raw);
    let dir = tempfile::tempdir().unwrap();
    let qcow2_path = build_qcow2(dir.path(), virtual_size, &raw);
    let back_path = dir.path().join("back.raw");

    let out = match std::process::Command::new(&qemu_img_bin)
        .args([
            "convert",
            "-O",
            "raw",
            qcow2_path.to_str().unwrap(),
            back_path.to_str().unwrap(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!(
                "skip: qemu-img not found at {}: {e}",
                qemu_img_bin.display()
            );
            return;
        }
        Err(e) => panic!("spawn qemu-img convert: {e}"),
    };
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!(
            "qemu-img convert failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }
    let back_hash = sha256_file(&back_path);
    assert_eq!(
        back_hash, expected_hash,
        "qemu-img convert round-trip SHA-256 mismatch: got {back_hash} want {expected_hash}"
    );
}

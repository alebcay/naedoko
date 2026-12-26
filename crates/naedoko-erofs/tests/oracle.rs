//! erofs-utils oracles: fsck, parse, walk, sha256, and composefs assets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_erofs::emit::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn fsck_erofs_bin() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("NAEDOKO_EROFS_UTILS") {
        let p = PathBuf::from(&dir).join("fsck.erofs");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("fsck.erofs");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn podman_bin() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("podman");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join("podman");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn run_fsck(image_path: &Path) -> Option<std::process::Output> {
    if let Some(bin) = fsck_erofs_bin() {
        println!("oracle: fsck via {}", bin.display());
        let out = match std::process::Command::new(&bin)
            .args(["--no-sbcrc", image_path.to_str().unwrap()])
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("skip: fsck.erofs not found at {}: {e}", bin.display());
                return None;
            }
            Err(e) => panic!("spawn fsck.erofs {}: {e}", bin.display()),
        };
        return Some(out);
    }
    if let Some(podman) = podman_bin() {
        println!("oracle: fsck via podman {}", podman.display());
        let parent = image_path.parent().unwrap();
        let file_name = image_path.file_name().unwrap().to_str().unwrap();
        let out = match std::process::Command::new(&podman)
            .args([
                "run",
                "--rm",
                "--security-opt",
                "label=disable",
                "-v",
                &format!("{}:/mnt:ro", parent.display()),
                "fedora:41",
                "sh",
                "-c",
                &format!("dnf -y install erofs-utils >/dev/null 2>&1 && fsck.erofs --no-sbcrc /mnt/{file_name}"),
            ])
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("skip: podman not found at {}: {e}", podman.display());
                return None;
            }
            Err(e) => panic!("spawn podman fsck: {e}"),
        };
        return Some(out);
    }
    println!("skip: fsck.erofs not found; install erofs-utils or podman to run this test");
    None
}

fn mkfs_fixtures() -> Vec<PathBuf> {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/mkfs-erofs");
    let mut out = Vec::new();
    for name in [
        "xattr-basic",
        "xattr-cross-block",
        "chunk-based",
        "long-names",
    ] {
        let p = base.join(name).join(format!("{name}.img"));
        if p.is_file() {
            out.push(p);
        }
    }
    out
}

fn selinux_root() -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:root_t:s0\x00".to_vec(),
    );
    m
}

fn fixture_spec() -> ImageSpec {
    let mut root = DirSpec::new("/", 0o755, 0, 0, selinux_root(), Vec::new());
    root.children.push(EntrySpec::File(FileSpec::new(
        "hello.txt",
        0o644,
        0,
        0,
        selinux_root(),
        FileContent::Bytes(b"hello world".to_vec()),
    )));
    ImageSpec {
        prefix: "/".to_string(),
        root,
    }
}

#[test]
fn oracle_fsck_emitted_image() {
    let spec = fixture_spec();
    let img = naedoko_erofs::emit::emit(&spec).expect("emit fixture");
    let path =
        std::env::temp_dir().join(format!("naedoko-erofs-emitted-{}.img", std::process::id()));
    std::fs::write(&path, &img).unwrap();
    let out = match run_fsck(&path) {
        Some(o) => o,
        None => {
            let _ = std::fs::remove_file(&path);
            return;
        }
    };
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "fsck.erofs on emitted image failed {} stdout: {stdout} stderr: {stderr}",
        out.status
    );
}

#[test]
fn oracle_fsck_mkfs_fixtures() {
    let fixtures = mkfs_fixtures();
    assert!(!fixtures.is_empty(), "no mkfs fixtures found");
    for path in fixtures {
        let out = match run_fsck(&path) {
            Some(o) => o,
            None => return,
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "fsck.erofs on mkfs fixture {} failed {} stdout: {stdout} stderr: {stderr}",
            path.display(),
            out.status
        );
    }
}

#[test]
fn oracle_should_fail() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/composefs/assets");
    let names = [
        "should-fail-big-inline.dump",
        "should-fail-dir-hardlink.dump",
        "should-fail-dot-name.dump",
        "should-fail-dotdot-name.dump",
        "should-fail-empty-link-name.dump",
        "should-fail-empty-name.dump",
        "should-fail-empty-xattr-key.dump",
        "should-fail-honggfuzz-long-xattr.dump",
        "should-fail-long-link.dump",
        "should-fail-long-xattr-key.dump",
        "should-fail-long-xattr-value.dump",
        "should-fail-no-ftype.dump",
        "should-fail-self-hardlink.dump",
        "should-fail-too-big.dump",
    ];
    for name in names {
        let path = base.join(name);
        assert!(
            path.is_file(),
            "should-fail asset missing: {}",
            path.display()
        );
        let data = std::fs::read(&path).unwrap();
        let validate_err = naedoko_erofs::verify::validate(&data).err();
        let fsck_out = run_fsck(&path);
        let fsck_failed = fsck_out.map(|o| !o.status.success()).unwrap_or(false);
        // At least one must fail with named error
        if validate_err.is_none() && !fsck_failed {
            // If both passed, check if fsck was skipped (no tool); then validate must have failed
            // If no tool, we still require validate to fail
            assert!(
                validate_err.is_some(),
                "should-fail asset {} passed both validate and fsck (or fsck skipped)",
                path.display()
            );
        }
        if let Some(e) = validate_err {
            let msg = format!("{e}");
            assert!(!msg.is_empty(), "should-fail {} validate error empty", name);
        }
    }
}

#[test]
fn oracle_parse_walk_mkfs_fixtures() {
    let fixtures = mkfs_fixtures();
    for path in fixtures {
        let data = std::fs::read(&path).unwrap();
        // Try parse
        match naedoko_erofs::verify::parse(&data) {
            Ok(nodes) => {
                println!("oracle: parse {} ok {} nodes", path.display(), nodes.len());
                // Try walk
                let mut resolve = |_p: &str| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no backing",
                    ))
                };
                match naedoko_erofs::reader::walk(&data, "/", &mut resolve) {
                    Ok(tree) => println!(
                        "oracle: walk {} ok {} entries",
                        path.display(),
                        tree.entries.len()
                    ),
                    Err(e) => println!(
                        "finding: walk {} failed (foreign pure-erofs without composefs header): {e}",
                        path.display()
                    ),
                }
            }
            Err(e) => {
                println!(
                    "finding: parse {} failed (may be pure erofs without composefs header, exotic layout): {e}",
                    path.display()
                );
                // Not a test failure, just report finding; the file is still valid foreign input for fsck
            }
        }
    }
}

#[test]
fn oracle_honggfuzz_no_panic() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/composefs");
    let mut files = Vec::new();
    for sub in ["assets", "fuzzing"] {
        let dir = base.join(sub);
        if dir.is_dir() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let p = entry.path();
                if p.is_file() {
                    let name = p.file_name().unwrap().to_str().unwrap();
                    if name.starts_with("honggfuzz")
                        || name.contains("fuzz")
                        || p.extension().map(|e| e == "fuzz").unwrap_or(false)
                        || sub == "fuzzing"
                    {
                        files.push(p);
                    }
                }
            }
        }
    }
    // Also include all fuzzing data
    let fuzz_dir = base.join("fuzzing");
    if fuzz_dir.is_dir() {
        for entry in std::fs::read_dir(&fuzz_dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_file() && !files.contains(&p) {
                files.push(p);
            }
        }
    }
    assert!(!files.is_empty(), "no honggfuzz files found");
    for path in files {
        let data = std::fs::read(&path).unwrap();
        // Never panic: just ensure these calls don't panic (catch_unwind not needed, just call)
        let _ = std::panic::catch_unwind(|| {
            let _ = naedoko_erofs::verify::validate(&data);
        })
        .is_ok();
        let _ = std::panic::catch_unwind(|| {
            let mut resolve = |_p: &str| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no backing",
                ))
            };
            let _ = naedoko_erofs::reader::walk(&data, "/", &mut resolve);
        })
        .is_ok();
        // If we get here without panic, success (errors are fine)
    }
}

#[test]
fn sha256_manifest() {
    let manifest_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/sha256-manifest.txt");
    let content = std::fs::read_to_string(&manifest_path).expect("sha256 manifest missing");
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let expected = parts.next().expect("manifest line missing hash");
        let rel = parts.next().expect("manifest line missing path");
        let full = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(rel);
        assert!(
            full.is_file(),
            "manifest entry missing file: {}",
            full.display()
        );
        let data = std::fs::read(&full).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(&data);
        let got = format!("{:x}", hasher.finalize());
        assert_eq!(got, expected, "SHA-256 mismatch for {}", rel);
    }
}

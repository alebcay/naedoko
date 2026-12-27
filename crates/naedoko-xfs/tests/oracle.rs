#![allow(clippy::unwrap_used, clippy::expect_used)]
//! xfsprogs oracles: xfs_repair -n, xfs_db, walk, hostile, and sha256.

use naedoko_block::{BlockDevice, InMemory};
use naedoko_xfs::spec::{DirSpec, EntrySpec, FileSpec, SymlinkSpec, XfsSpec};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use zerocopy::FromBytes;

// ---------------------------------------------------------------------------
// Discovery: NAEDOKO_XFSPROGS env dir → PATH → podman fedora:41 fallback
// ---------------------------------------------------------------------------

fn find_in_path(name: &str) -> Option<PathBuf> {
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
    None
}

fn xfsprogs_bin(name: &str) -> Option<PathBuf> {
    // An empty value would resolve relative to the test's working
    // directory; treat it as unset.
    if let Some(dir) = std::env::var("NAEDOKO_XFSPROGS")
        .ok()
        .filter(|dir| !dir.is_empty())
    {
        let p = PathBuf::from(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    find_in_path(name)
}

fn podman_bin() -> Option<PathBuf> {
    if let Some(p) = find_in_path("podman") {
        return Some(p);
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join("podman");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Runs `script` with sh in fedora:41, the image's parent directory
/// mounted read-only at /mnt.
///
/// A podman-level failure (exit status 125, for example the image
/// pull) and an environment failure inside the container (the
/// script's XFSORACLE_ENV marker) are skips: that output is not an
/// xfsprogs verdict, and only a genuine tool run's output is
/// returned.
fn run_in_podman(
    podman: &Path,
    image_path: &Path,
    what: &str,
    script: &str,
) -> Option<std::process::Output> {
    let parent = image_path.parent().unwrap();
    let out = match std::process::Command::new(podman)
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
            script,
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: podman not found at {}: {e}", podman.display());
            return None;
        }
        Err(e) => panic!("spawn podman for {what}: {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    if out.status.code() == Some(125) || combined.contains("XFSORACLE_ENV") {
        eprintln!(
            "skip: podman {what} on {} failed before xfsprogs ran (status {}): {}",
            image_path.display(),
            out.status,
            combined.trim()
        );
        return None;
    }
    Some(out)
}

fn run_xfs_repair(image_path: &Path) -> Option<std::process::Output> {
    // Try native first, with -o force_geometry fallback for 1 AG images
    if let Some(bin) = xfsprogs_bin("xfs_repair") {
        println!("oracle: xfs_repair via {}", bin.display());
        let out = match std::process::Command::new(&bin)
            .args(["-n", image_path.to_str().unwrap()])
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("skip: xfs_repair not found at {}: {e}", bin.display());
                return None;
            }
            Err(e) => panic!("spawn xfs_repair {}: {e}", bin.display()),
        };
        // If it failed due to geometry (1 AG), retry with force_geometry
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("cannot validate filesystem geometry") {
                println!(
                    "oracle: retry xfs_repair with -o force_geometry for {}",
                    image_path.display()
                );
                let out2 = std::process::Command::new(&bin)
                    .args(["-n", "-o", "force_geometry", image_path.to_str().unwrap()])
                    .output()
                    .unwrap();
                return Some(out2);
            }
        }
        return Some(out);
    }
    if let Some(podman) = podman_bin() {
        println!("oracle: xfs_repair via podman {}", podman.display());
        let file_name = image_path.file_name().unwrap().to_str().unwrap();
        // The dnf failure branch marks an environment failure: it must
        // skip, not read as an xfs_repair verdict. The tool itself runs
        // with the -o force_geometry fallback for 1 AG images.
        let script = format!(
            "dnf -y install xfsprogs >/dev/null 2>&1 || {{ echo \"XFSORACLE_ENV: dnf install xfsprogs failed\"; exit 125; }}; (xfs_repair -n /mnt/{file_name} || xfs_repair -n -o force_geometry /mnt/{file_name})"
        );
        return run_in_podman(&podman, image_path, "xfs_repair", &script);
    }
    println!("skip: xfs_repair not found; install xfsprogs or podman to run this test");
    None
}

fn run_xfs_db(image_path: &Path, cmds: &[&str]) -> Option<std::process::Output> {
    if let Some(bin) = xfsprogs_bin("xfs_db") {
        println!("oracle: xfs_db via {}", bin.display());
        let mut cmd = std::process::Command::new(&bin);
        cmd.arg("-r");
        for c in cmds {
            cmd.arg("-c").arg(c);
        }
        cmd.arg(image_path.to_str().unwrap());
        let out = match cmd.output() {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("skip: xfs_db not found at {}: {e}", bin.display());
                return None;
            }
            Err(e) => panic!("spawn xfs_db {}: {e}", bin.display()),
        };
        return Some(out);
    }
    if let Some(podman) = podman_bin() {
        println!("oracle: xfs_db via podman {}", podman.display());
        let file_name = image_path.file_name().unwrap().to_str().unwrap();
        let db_cmds: Vec<String> = cmds.iter().map(|c| format!("-c \"{c}\"")).collect();
        let script = format!(
            "dnf -y install xfsprogs >/dev/null 2>&1 || {{ echo \"XFSORACLE_ENV: dnf install xfsprogs failed\"; exit 125; }}; xfs_db -r {} /mnt/{file_name}",
            db_cmds.join(" ")
        );
        return run_in_podman(&podman, image_path, "xfs_db", &script);
    }
    println!("skip: xfs_db not found; install xfsprogs or podman to run this test");
    None
}

fn mkfs_fixtures() -> Vec<PathBuf> {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let mut out = Vec::new();
    if !base.is_dir() {
        return out;
    }
    for entry in std::fs::read_dir(&base).unwrap() {
        let entry = entry.unwrap();
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().unwrap().to_str().unwrap();
            let img_gz = p.join(format!("{name}.img.gz"));
            let img = p.join(format!("{name}.img"));
            if img_gz.is_file() {
                out.push(img_gz);
            } else if img.is_file() {
                out.push(img);
            }
        }
    }
    out.sort();
    out
}

fn read_fixture_data(path: &Path) -> Vec<u8> {
    let raw = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    if path.extension().is_some_and(|e| e == "gz") {
        use flate2::read::GzDecoder;
        use std::io::Read;
        let mut dec = GzDecoder::new(raw.as_slice());
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .unwrap_or_else(|e| panic!("decompress {}: {e}", path.display()));
        out
    } else {
        raw
    }
}

fn decompress_to_temp(path: &Path) -> (PathBuf, tempfile::TempDir) {
    let data = read_fixture_data(path);
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("image.img");
    std::fs::write(&out_path, &data).expect("write temp image");
    // Caller holds TempDir to keep the file alive.
    (out_path, dir)
}

/// The `[xfs]` geometry a scenario manifest declares.
struct ManifestXfs {
    block_size: u32,
    agcount: u32,
    inode_size: u16,
    size_mb: u64,
}

/// Parses the `[xfs]` table of a scenario manifest.
///
/// Strict: a duplicate key, a missing required key or a non-integer
/// value is an error. The manifest is the oracle the fixture bytes
/// are asserted against, so a malformed one is a broken test.
fn parse_manifest_xfs(text: &str) -> Result<ManifestXfs, String> {
    let mut in_xfs = false;
    let mut values: BTreeMap<&str, u64> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_xfs = line == "[xfs]";
            continue;
        }
        if !in_xfs {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {line:?} has no '='"));
        };
        let key = key.trim();
        let value = value.trim();
        let parsed: u64 = value
            .parse()
            .map_err(|_| format!("key {key}: value {value:?} is not an integer"))?;
        if values.insert(key, parsed).is_some() {
            return Err(format!("key {key} appears twice"));
        }
    }
    let required = |name: &str| -> Result<u64, String> {
        values
            .get(name)
            .copied()
            .ok_or_else(|| format!("missing key {name}"))
    };
    Ok(ManifestXfs {
        block_size: u32::try_from(required("block_size")?)
            .map_err(|_| "block_size does not fit u32".to_string())?,
        agcount: u32::try_from(required("agcount")?)
            .map_err(|_| "agcount does not fit u32".to_string())?,
        inode_size: u16::try_from(required("inode_size")?)
            .map_err(|_| "inode_size does not fit u16".to_string())?,
        size_mb: required("size_mb")?,
    })
}

fn fixture_spec() -> XfsSpec {
    let uuid = uuid::Uuid::parse_str("12345678-1234-4abc-8def-1234567890ab").unwrap();
    let entries = vec![
        EntrySpec::Dir(DirSpec::new("/", 0o755, 0, 0)),
        EntrySpec::Dir(DirSpec::new("/etc", 0o755, 0, 0)),
        EntrySpec::File(FileSpec::new(
            "/etc/passwd",
            0o644,
            0,
            0,
            b"root:x:0:0:\n".to_vec(),
        )),
        EntrySpec::Symlink(SymlinkSpec::new("/link", 0o777, 0, 0, "etc/passwd")),
    ];
    XfsSpec::new(64 * 1024 * 1024, uuid, entries)
}

fn assert_no_error_lines(output: &std::process::Output, context: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    let lower = combined.to_lowercase();
    // Clean xfs_repair output must not contain corruption or modification markers.

    assert!(
        !lower.contains("bad primary superblock"),
        "xfs_repair {context} output contains error 'bad primary superblock': stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        !lower.contains("metadata corruption"),
        "xfs_repair {context} output contains error 'metadata corruption': stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        !lower.contains("corruption detected"),
        "xfs_repair {context} output contains error 'corruption detected': stdout: {stdout} stderr: {stderr}"
    );
    if lower.contains("would have been modified") {
        panic!(
            "xfs_repair {context} output indicates needed modifications (not clean): stdout: {stdout} stderr: {stderr}"
        );
    }
}

#[test]
fn oracle_xfs_repair_writer_output() {
    let spec = fixture_spec();
    let mut dev = InMemory::new(spec.size).expect("InMemory");
    naedoko_xfs::write::write_image(&mut dev, &spec).expect("write_image");
    let size = dev.size();
    let mut buf = vec![0u8; size as usize];
    dev.read_at(0, &mut buf).unwrap();
    let path = std::env::temp_dir().join(format!("naedoko-xfs-emitted-{}.img", std::process::id()));
    std::fs::write(&path, &buf).unwrap();
    let out = match run_xfs_repair(&path) {
        Some(o) => o,
        None => {
            let _ = std::fs::remove_file(&path);
            return;
        }
    };
    let _ = std::fs::remove_file(&path);
    assert_no_error_lines(&out, "writer output");
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}{stderr}").to_lowercase();
        // Pinned writer has a zeroed internal log; xfs_repair -n reports
        // "would format log" and exits non-zero on such images. That phrase
        // is the only whitelisted non-success for writer output.
        assert!(
            combined.contains("would format log"),
            "xfs_repair on writer output failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }
}

#[test]
fn oracle_xfs_repair_mkfs_fixtures() {
    let fixtures = mkfs_fixtures();
    assert!(!fixtures.is_empty(), "no mkfs fixtures found in testdata/");
    for path in fixtures {
        // Decompress to temp file for xfs_repair which needs a raw image path.
        let (tmp_path, _tmp_dir) = if path.extension().is_some_and(|e| e == "gz") {
            decompress_to_temp(&path)
        } else {
            // Keep dir alive with dummy temp dir
            let dir = tempfile::tempdir().expect("tempdir");
            let p = dir.path().join("image.img");
            std::fs::copy(&path, &p).expect("copy");
            (p, dir)
        };
        let out = match run_xfs_repair(&tmp_path) {
            Some(o) => o,
            None => return,
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "xfs_repair -n on mkfs fixture {} failed {} stdout: {stdout} stderr: {stderr}",
            path.display(),
            out.status
        );
        assert_no_error_lines(&out, &format!("mkfs fixture {}", path.display()));
        println!("oracle: xfs_repair -n clean for {}", path.display());
    }
}

#[test]
fn oracle_xfs_db_writer_output() {
    let spec = fixture_spec();
    let mut dev = InMemory::new(spec.size).unwrap();
    naedoko_xfs::write::write_image(&mut dev, &spec).unwrap();
    let size = dev.size();
    let mut buf = vec![0u8; size as usize];
    dev.read_at(0, &mut buf).unwrap();
    let path = std::env::temp_dir().join(format!("naedoko-xfs-db-{}.img", std::process::id()));
    std::fs::write(&path, &buf).unwrap();
    let out = match run_xfs_db(
        &path,
        &[
            "sb 0",
            "print magicnum",
            "print blocksize",
            "print agcount",
            "print inodesize",
        ],
    ) {
        Some(o) => o,
        None => {
            let _ = std::fs::remove_file(&path);
            return;
        }
    };
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        out.status.success(),
        "xfs_db on writer output failed {} stdout: {stdout} stderr: {stderr}",
        out.status
    );
    // Check magic XFSB 0x58465342
    assert!(
        combined.contains("58465342")
            || combined.contains("XFSB")
            || combined.contains("magic = 0x58465342"),
        "xfs_db sb magic check failed: {combined}"
    );
    // blocksize should be 4096 (writer pinned)
    assert!(
        combined.contains("4096") || combined.contains("blocksize = 4096"),
        "xfs_db blocksize check failed: {combined}"
    );
    // agcount should be 1
    assert!(
        combined.contains("agcount = 1") || combined.contains("agcount=1"),
        "xfs_db agcount check failed: {combined}"
    );
    println!("oracle: xfs_db checks clean for writer output");
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpectedKind {
    Directory,
    RegularFile,
    Symlink,
}

#[allow(dead_code)]
struct ExpectedEntry {
    kind: ExpectedKind,
    content: Vec<u8>,
    target: Option<String>,
}

fn build_expected_from_tree_dir(tree_dir: &Path) -> BTreeMap<String, ExpectedEntry> {
    let mut out = BTreeMap::new();
    out.insert(
        "/".to_string(),
        ExpectedEntry {
            kind: ExpectedKind::Directory,
            content: Vec::new(),
            target: None,
        },
    );
    fn recurse(base: &Path, cur: &Path, out: &mut BTreeMap<String, ExpectedEntry>) {
        let rd =
            std::fs::read_dir(cur).unwrap_or_else(|e| panic!("read_dir {}: {e}", cur.display()));
        for ent in rd {
            let ent = ent.unwrap();
            let p = ent.path();
            let rel = p.strip_prefix(base).unwrap();
            let rel_str = rel.to_str().unwrap().replace('\\', "/");
            let abs = format!("/{}", rel_str);
            // Skip .gitkeep
            if p.file_name().unwrap() == ".gitkeep" {
                if p.is_dir() {
                    out.insert(
                        abs.clone(),
                        ExpectedEntry {
                            kind: ExpectedKind::Directory,
                            content: Vec::new(),
                            target: None,
                        },
                    );
                    recurse(base, &p, out);
                }
                continue;
            }
            // Use symlink_metadata to detect symlink without following
            let md = std::fs::symlink_metadata(&p).unwrap();
            if md.file_type().is_symlink() {
                let target = std::fs::read_link(&p)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                out.insert(
                    abs,
                    ExpectedEntry {
                        kind: ExpectedKind::Symlink,
                        content: Vec::new(),
                        target: Some(target),
                    },
                );
            } else if md.is_dir() {
                out.insert(
                    abs.clone(),
                    ExpectedEntry {
                        kind: ExpectedKind::Directory,
                        content: Vec::new(),
                        target: None,
                    },
                );
                recurse(base, &p, out);
            } else if md.is_file() {
                let content = std::fs::read(&p).unwrap();
                out.insert(
                    abs,
                    ExpectedEntry {
                        kind: ExpectedKind::RegularFile,
                        content,
                        target: None,
                    },
                );
            }
        }
    }
    recurse(tree_dir, tree_dir, &mut out);
    out
}

/// The walk comparison covers kind for every staged tree entry, size
/// for regular files and target for symlinks. File contents are not
/// compared: NodeInfo carries no content, so byte-exact extraction
/// stays unproven here (recorded for phase 5).
#[test]
fn oracle_walk_extracts_fixtures() {
    let fixtures = mkfs_fixtures();
    assert!(!fixtures.is_empty(), "no mkfs fixtures found");
    for path in fixtures {
        let scenario_name = path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let tree_dir = path.parent().unwrap().join("tree");
        assert!(tree_dir.is_dir(), "tree dir missing for {}", path.display());
        let data = read_fixture_data(&path);
        let dev = InMemory::with_data(data);
        let nodes = naedoko_xfs::verify::walk_image(&dev).unwrap_or_else(|e| {
            panic!(
                "walk_image failed for fixture {} (scenario {}): {e:?}",
                path.display(),
                scenario_name
            )
        });
        // Build expected from tree
        let expected = build_expected_from_tree_dir(&tree_dir);
        // Check that walk found at least the expected paths (allow extra like lost+found)
        for (exp_path, exp) in &expected {
            let got = nodes.get(exp_path).unwrap_or_else(|| {
                panic!(
                    "walk missing expected path {} for fixture {}",
                    exp_path,
                    path.display()
                )
            });
            match exp.kind {
                ExpectedKind::Directory => {
                    assert!(
                        matches!(got.kind, naedoko_xfs::verify::NodeKind::Directory),
                        "path {} kind mismatch: expected Directory got {:?} for {}",
                        exp_path,
                        got.kind,
                        path.display()
                    );
                }
                ExpectedKind::RegularFile => {
                    assert!(
                        matches!(got.kind, naedoko_xfs::verify::NodeKind::RegularFile),
                        "path {} kind mismatch: expected RegularFile got {:?} for {}",
                        exp_path,
                        got.kind,
                        path.display()
                    );
                    assert_eq!(
                        got.size,
                        exp.content.len() as u64,
                        "file {} size mismatch for {}: got {} expected {}",
                        exp_path,
                        path.display(),
                        got.size,
                        exp.content.len()
                    );
                }
                ExpectedKind::Symlink => {
                    assert!(
                        matches!(got.kind, naedoko_xfs::verify::NodeKind::Symlink),
                        "path {} kind mismatch: expected Symlink got {:?} for {}",
                        exp_path,
                        got.kind,
                        path.display()
                    );
                    assert_eq!(
                        got.link_target.as_deref(),
                        exp.target.as_deref(),
                        "symlink {} target mismatch for {}",
                        exp_path,
                        path.display()
                    );
                }
            }
        }
        // Also ensure no unexpected extra paths beyond expected + lost+found
        for k in nodes.keys() {
            if k == "/lost+found" {
                continue;
            }
            assert!(
                expected.contains_key(k),
                "walk returned unexpected path {} for {} (expected set size {}, got {})",
                k,
                path.display(),
                expected.len(),
                nodes.len()
            );
        }
        println!(
            "oracle: walk {} ok {} entries (scenario {})",
            path.display(),
            nodes.len(),
            scenario_name
        );
    }
}

/// Every cell's manifest geometry must match its fixture's primary
/// superblock, read through the crate's own decoder: a fixture
/// regenerated at the wrong geometry fails here even when no
/// xfsprogs oracle is installed.
#[test]
fn oracle_manifest_geometry_matches_superblock() {
    let fixtures = mkfs_fixtures();
    assert!(!fixtures.is_empty(), "no mkfs fixtures found in testdata/");
    for path in fixtures {
        let dir = path.parent().unwrap();
        let manifest_path = dir.join("manifest.toml");
        let text = std::fs::read_to_string(&manifest_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
        let xfs = parse_manifest_xfs(&text)
            .unwrap_or_else(|e| panic!("parse {}: {e}", manifest_path.display()));
        let data = read_fixture_data(&path);
        assert!(
            data.len() >= 512,
            "fixture {} is shorter than a superblock",
            path.display()
        );
        let sb = naedoko_xfs::Superblock::read_from_bytes(&data[..512])
            .unwrap_or_else(|e| panic!("decode superblock of {}: {e:?}", path.display()));
        assert_eq!(
            sb.blocksize.get(),
            xfs.block_size,
            "blocksize mismatch for {}",
            path.display()
        );
        assert_eq!(
            sb.agcount.get(),
            xfs.agcount,
            "agcount mismatch for {}",
            path.display()
        );
        assert_eq!(
            sb.inodesize.get(),
            xfs.inode_size,
            "inodesize mismatch for {}",
            path.display()
        );
        // The manifest has no agblocks key: mkfs splits the declared
        // image size evenly, so the per-AG block count follows from
        // size_mb, agcount and block_size.
        let expected_agblocks =
            xfs.size_mb * 1024 * 1024 / (u64::from(xfs.agcount) * u64::from(xfs.block_size));
        assert_eq!(
            u64::from(sb.agblocks.get()),
            expected_agblocks,
            "agblocks mismatch for {}",
            path.display()
        );
        assert_eq!(
            data.len() as u64,
            xfs.size_mb * 1024 * 1024,
            "image size mismatch for {}",
            path.display()
        );
    }
}

#[test]
fn oracle_hostile_mutations_fail() {
    // Mutate verified-clean writer output, not a pre-failing fixture.
    let spec = fixture_spec();
    let mut dev = InMemory::new(spec.size).expect("InMemory");
    naedoko_xfs::write::write_image(&mut dev, &spec).expect("write_image");
    let size = dev.size();
    let mut data = vec![0u8; size as usize];
    dev.read_at(0, &mut data).unwrap();
    let clean = InMemory::with_data(data.clone());
    assert!(
        naedoko_xfs::verify::verify_image(&clean).is_ok(),
        "writer output must verify before mutation"
    );
    assert!(data.len() >= 512, "image too small for mutation");

    // Mutation 1: CRC flip at superblock CRC offset 0xe0 -> InvalidGeometry (crc mismatch)
    let mut mutated_crc = data.clone();
    mutated_crc[0xe0] ^= 0xFF;
    let dev_crc = InMemory::with_data(mutated_crc);
    let e_crc = naedoko_xfs::verify::verify_image(&dev_crc).expect_err("CRC flip must fail verify");
    assert!(
        matches!(e_crc, naedoko_xfs::XfsError::InvalidGeometry { .. }),
        "CRC flip must be InvalidGeometry, got {e_crc:?}"
    );
    let msg_crc = format!("{e_crc}").to_lowercase();
    assert!(
        msg_crc.contains("crc"),
        "CRC flip error must mention crc: {e_crc}"
    );
    assert!(
        naedoko_xfs::verify::walk_image(&dev_crc).is_err(),
        "CRC flip walk must fail"
    );

    // Mutation 2: magic flip at offset 0 (superblock magic XFSB) -> BadMagic
    let mut mutated_magic = data.clone();
    mutated_magic[0] ^= 0xFF;
    mutated_magic[1] ^= 0xAA;
    let dev_magic = InMemory::with_data(mutated_magic);
    let e_magic =
        naedoko_xfs::verify::verify_image(&dev_magic).expect_err("magic flip must fail verify");
    assert!(
        matches!(e_magic, naedoko_xfs::XfsError::BadMagic { .. }),
        "magic flip must be BadMagic, got {e_magic:?}"
    );
    assert!(
        naedoko_xfs::verify::walk_image(&dev_magic).is_err(),
        "magic flip walk must fail"
    );

    println!("oracle: hostile mutations on writer output correctly fail with named errors");
}

#[test]
fn sha256_manifest() {
    let manifest_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/sha256-manifest.txt");
    let content = std::fs::read_to_string(&manifest_path).expect("sha256 manifest missing");
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next().expect("manifest line missing hash");
        let rel = parts.next().expect("manifest line missing path");
        assert!(
            parts.next().is_none(),
            "manifest line has extra fields: {line}"
        );
        assert!(
            expected.insert(rel.to_string(), hash.to_string()).is_none(),
            "duplicate manifest entry for {rel}"
        );
    }

    // Verify each manifest entry's hash (handle symlinks as target string)
    for (rel, expected_hash) in &expected {
        let full = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(rel);
        assert!(
            full.exists(),
            "manifest entry missing file: {}",
            full.display()
        );
        let md = std::fs::symlink_metadata(&full).unwrap();
        let data = if md.file_type().is_symlink() {
            std::fs::read_link(&full)
                .unwrap()
                .to_str()
                .unwrap()
                .as_bytes()
                .to_vec()
        } else {
            std::fs::read(&full).unwrap()
        };
        let mut hasher = Sha256::new();
        hasher.update(&data);
        let got = format!("{:x}", hasher.finalize());
        assert_eq!(got, *expected_hash, "SHA-256 mismatch for {}", rel);
    }

    // Exhaustive walk: every file under testdata must be listed in manifest,
    // except documented exclusions.
    let testdata_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut excluded: BTreeSet<String> = BTreeSet::new();
    let mut exclusion_list: BTreeMap<String, &str> = BTreeMap::new();
    exclusion_list.insert(
        "sha256-manifest.txt".to_string(),
        "the manifest itself is the authority, not content to verify",
    );

    fn collect_files(
        base: &Path,
        cur: &Path,
        found: &mut BTreeSet<String>,
        excluded: &mut BTreeSet<String>,
        exclusion_list: &BTreeMap<String, &str>,
    ) {
        for entry in std::fs::read_dir(cur).unwrap() {
            let entry = entry.unwrap();
            let p = entry.path();
            let rel = p
                .strip_prefix(base)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            let md = std::fs::symlink_metadata(&p).unwrap();
            if md.is_dir() {
                collect_files(base, &p, found, excluded, exclusion_list);
            } else if md.file_type().is_symlink() {
                // Symlinks under testdata (e.g., tree/link-dir/*) are part of staged tree.
                // They are hashed as target string (see manifest generation) and must be in manifest.
                // Treat them as regular files for exhaustive check.
                if exclusion_list.contains_key(&rel) {
                    excluded.insert(rel);
                } else {
                    found.insert(rel);
                }
            } else if md.is_file() {
                if exclusion_list.contains_key(&rel) {
                    excluded.insert(rel);
                } else {
                    found.insert(rel);
                }
            }
        }
    }
    collect_files(
        &testdata_root,
        &testdata_root,
        &mut found,
        &mut excluded,
        &exclusion_list,
    );

    let manifest_set: BTreeSet<String> = expected.keys().cloned().collect();
    let missing_in_manifest: Vec<String> = found.difference(&manifest_set).cloned().collect();
    let extra_in_manifest: Vec<String> = manifest_set.difference(&found).cloned().collect();
    for excl in &excluded {
        assert!(
            !manifest_set.contains(excl),
            "excluded file {} should not be in manifest",
            excl
        );
    }
    for excl in exclusion_list.keys() {
        if excl == "sha256-manifest.txt" {
            continue;
        }
        assert!(
            excluded.contains(excl),
            "excluded entry {} not found on disk",
            excl
        );
    }

    assert!(
        missing_in_manifest.is_empty(),
        "testdata files missing in manifest (new unlisted file): {:?}",
        missing_in_manifest
    );
    assert!(
        extra_in_manifest.is_empty(),
        "manifest entries missing on disk (stale entry): {:?}",
        extra_in_manifest
    );
    assert!(
        !exclusion_list.is_empty(),
        "exclusion list should be documented"
    );
}

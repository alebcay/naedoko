//! Flatten oracle against podman export.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::io::{Read, Seek};
use std::path::Path;

use sha2::{Digest, Sha256};

/// Comparison unit for the podman-export oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Desc {
    kind: u8, // b'd', b'f', b'l'
    mode: u32,
    uid: u32,
    gid: u32,
    target: String,
    sha256: String,
}

impl std::fmt::Display for Desc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            b'l' => write!(
                f,
                "symlink mode={:#o} {}:{} -> {:?}",
                self.mode, self.uid, self.gid, self.target
            ),
            b'd' => write!(f, "dir mode={:#o} {}:{}", self.mode, self.uid, self.gid),
            _ => write!(
                f,
                "file mode={:#o} {}:{} sha256={}",
                self.mode,
                self.uid,
                self.gid,
                &self.sha256[..16.min(self.sha256.len())]
            ),
        }
    }
}

fn normalize_entry_name(name: &str) -> String {
    let mut n = name.to_string();
    while n.starts_with("./") {
        n = n[2..].to_string();
    }
    if n.ends_with('/') && !n.is_empty() {
        n.pop();
    }
    if n == "." {
        return String::new();
    }
    if !n.contains("/.") && !n.contains("//") {
        return n;
    }
    let parts: Vec<&str> = n.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    for seg in parts {
        if seg.is_empty() || seg == "." {
            continue;
        }
        out.push(seg);
    }
    if out.is_empty() {
        return String::new();
    }
    out.join("/")
}

fn valid_rel_path(p: &str) -> bool {
    if p.is_empty() || p.starts_with('/') {
        return false;
    }
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn describe_tree(tree: &naedoko_stage::Tree) -> HashMap<String, Desc> {
    let mut out = HashMap::new();
    for p in tree.paths() {
        if p == "/" {
            continue;
        }
        let n = tree.node(&p).unwrap();
        let mut d = Desc {
            kind: b'f',
            mode: n.mode,
            uid: n.uid,
            gid: n.gid,
            target: String::new(),
            sha256: String::new(),
        };
        match n.kind {
            naedoko_stage::NodeKind::Directory => d.kind = b'd',
            naedoko_stage::NodeKind::File => {
                d.kind = b'f';
                let sum = Sha256::digest(&n.content);
                d.sha256 = hex::encode(sum);
            }
            naedoko_stage::NodeKind::Symlink => {
                d.kind = b'l';
                d.target = n.target.clone();
            }
        }
        out.insert(p, d);
    }
    out
}

fn read_export_tar(path: &Path) -> HashMap<String, Desc> {
    let mut f = std::fs::File::open(path).expect("open export");
    let mut magic = [0u8; 2];
    use std::io::Read;
    let n = f.read(&mut magic).expect("read export magic");
    f.seek(std::io::SeekFrom::Start(0)).expect("seek export");
    let reader: Box<dyn Read> = if n == 2 && magic == [0x1f, 0x8b] {
        Box::new(flate2::read::GzDecoder::new(f))
    } else {
        Box::new(f)
    };
    let mut archive = tar::Archive::new(reader);
    let mut out: HashMap<String, Desc> = HashMap::new();
    let mut hashes: HashMap<String, String> = HashMap::new();
    let mut syms: HashMap<String, String> = HashMap::new();
    for entry in archive.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        let header = entry.header().clone();
        let raw = entry.path_bytes();
        let name = String::from_utf8_lossy(&raw).into_owned();
        let norm = normalize_entry_name(&name);
        if norm.is_empty() {
            continue;
        }
        let abs = format!("/{norm}");
        assert!(valid_rel_path(&norm), "unsafe export entry {name:?}");
        let mode = header.mode().expect("mode") & 0o7777;
        let uid = u32::try_from(header.uid().expect("uid")).unwrap();
        let gid = u32::try_from(header.gid().expect("gid")).unwrap();
        let mut d = Desc {
            kind: b'f',
            mode,
            uid,
            gid,
            target: String::new(),
            sha256: String::new(),
        };
        match header.entry_type() {
            tar::EntryType::Directory => {
                d.kind = b'd';
            }
            tar::EntryType::Symlink => {
                d.kind = b'l';
                let t = header
                    .link_name_bytes()
                    .map(|c| String::from_utf8_lossy(&c).into_owned())
                    .unwrap_or_default();
                d.target = t.clone();
                syms.insert(abs.clone(), t);
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                d.kind = b'f';
                let mut data = Vec::new();
                std::io::copy(&mut entry, &mut data).expect("read content");
                let sum = Sha256::digest(&data);
                d.sha256 = hex::encode(sum);
                hashes.insert(abs.clone(), d.sha256.clone());
            }
            tar::EntryType::Link => {
                let link_bytes = header.link_name_bytes().expect("link name");
                let link_str = String::from_utf8_lossy(&link_bytes).into_owned();
                let target = format!("/{}", normalize_entry_name(&link_str));
                if let Some(h) = hashes.get(&target) {
                    d.kind = b'f';
                    d.sha256 = h.clone();
                } else if let Some(s) = syms.get(&target) {
                    d.kind = b'l';
                    d.target = s.clone();
                } else {
                    panic!(
                        "export hardlink {:?} targets {:?} before its data entry",
                        name, link_str
                    );
                }
            }
            other => panic!("export entry {:?} has unsupported type {:?}", name, other),
        }
        out.insert(abs, d);
    }
    out
}

fn podman_dir_normalized(d: &Desc) -> bool {
    d.kind == b'd' && d.mode == 0o755 && d.uid == 0 && d.gid == 0
}

fn layer_dir_descs(
    layer_paths: &[std::path::PathBuf],
    wanted_paths: &[String],
) -> HashMap<String, Desc> {
    let wanted: std::collections::HashSet<String> = wanted_paths.iter().cloned().collect();
    let mut out: HashMap<String, Desc> = HashMap::new();
    for lp in layer_paths {
        scan_layer_dir_headers(lp, &wanted, &mut out).expect("scan layer");
    }
    out
}

fn scan_layer_dir_headers(
    path: &Path,
    wanted: &std::collections::HashSet<String>,
    out: &mut HashMap<String, Desc>,
) -> std::io::Result<()> {
    let mut f = std::fs::File::open(path)?;
    let mut magic = [0u8; 2];
    let n = f.read(&mut magic)?;
    f.seek(std::io::SeekFrom::Start(0))?;
    let reader: Box<dyn Read> = if n == 2 && magic == [0x1f, 0x8b] {
        Box::new(flate2::read::GzDecoder::new(f))
    } else {
        Box::new(f)
    };
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let entry = entry?;
        let header = entry.header();
        if header.entry_type() != tar::EntryType::Directory {
            continue;
        }
        let raw = entry.path_bytes();
        let name = String::from_utf8_lossy(&raw).into_owned();
        let norm = normalize_entry_name(&name);
        if norm.is_empty() {
            continue;
        }
        let abs = format!("/{norm}");
        if !wanted.contains(&abs) {
            continue;
        }
        let mode = header.mode()? & 0o7777;
        let uid = u32::try_from(header.uid()?).unwrap();
        let gid = u32::try_from(header.gid()?).unwrap();
        out.insert(
            abs,
            Desc {
                kind: b'd',
                mode,
                uid,
                gid,
                target: String::new(),
                sha256: String::new(),
            },
        );
    }
    Ok(())
}

fn diff_trees(
    got: &HashMap<String, Desc>,
    want: &HashMap<String, Desc>,
    layer_dirs: impl Fn(&[String]) -> HashMap<String, Desc>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut missing = Vec::new();
    let mut extra = Vec::new();
    let mut differing = Vec::new();

    struct DirCheck {
        path: String,
        gd: Desc,
        wd: Desc,
    }
    let mut normalized_dirs: Vec<DirCheck> = Vec::new();

    for (p, wd) in want {
        if let Some(gd) = got.get(p) {
            if gd.kind == b'd' && podman_dir_normalized(wd) {
                normalized_dirs.push(DirCheck {
                    path: p.clone(),
                    gd: gd.clone(),
                    wd: wd.clone(),
                });
                continue;
            }
            if gd != wd {
                differing.push(format!("{}: flattened={} export={}", p, gd, wd));
            }
        } else {
            missing.push(p.clone());
        }
    }

    if !normalized_dirs.is_empty() {
        let paths: Vec<String> = normalized_dirs.iter().map(|c| c.path.clone()).collect();
        let from_layers = layer_dirs(&paths);
        for c in normalized_dirs {
            let (expect, from_layer) = match from_layers.get(&c.path) {
                Some(v) => (v.clone(), true),
                None => (c.wd.clone(), false),
            };
            if c.gd != expect {
                let src = if from_layer {
                    "layer"
                } else {
                    "export (no layer names this directory; implicit parent default)"
                };
                differing.push(format!("{}: flattened={} {}={}", c.path, c.gd, src, expect));
            }
        }
    }

    for p in got.keys() {
        if !want.contains_key(p) {
            extra.push(p.clone());
        }
    }

    missing.sort();
    extra.sort();
    differing.sort();
    (missing, extra, differing)
}

fn compare_trees(
    got: &HashMap<String, Desc>,
    want: &HashMap<String, Desc>,
    layer_dirs: impl Fn(&[String]) -> HashMap<String, Desc>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    diff_trees(got, want, layer_dirs)
}

#[test]
fn flatten_matches_podman_export() {
    let img_path = std::env::var("CONTAINERFS_IMAGE").unwrap_or_default();
    let export_path = std::env::var("CONTAINERFS_EXPORT").unwrap_or_default();
    if img_path.is_empty() || export_path.is_empty() {
        eprintln!(
            "skip: set CONTAINERFS_IMAGE=<docker-save archive or dir> and CONTAINERFS_EXPORT=<podman export tar>"
        );
        return;
    }

    let extraction = naedoko_oci_image::resolve_image(&img_path).expect("ResolveImage");
    let (tree, stats) = naedoko_ostree::flatten_paths(&extraction.layer_paths).expect("flatten");
    eprintln!("flatten: stats={:?}", stats);

    let got = describe_tree(&tree);
    let want = read_export_tar(Path::new(&export_path));

    let layer_paths = extraction.layer_paths.clone();
    let (missing, extra, differing) =
        compare_trees(&got, &want, |paths| layer_dir_descs(&layer_paths, paths));

    if !missing.is_empty() {
        eprintln!(
            "entries missing from the flattened tree ({}):",
            missing.len()
        );
        for p in missing.iter().take(20) {
            eprintln!("  {}", p);
        }
    }
    if !extra.is_empty() {
        eprintln!("entries only in the flattened tree ({}):", extra.len());
        for p in extra.iter().take(20) {
            eprintln!("  {}", p);
        }
    }
    if !differing.is_empty() {
        eprintln!("entries that differ ({}):", differing.len());
        for p in differing.iter().take(20) {
            eprintln!("  {}", p);
        }
    }
    assert!(
        missing.is_empty() && extra.is_empty() && differing.is_empty(),
        "oracle: flattened tree does not match export"
    );
    eprintln!("oracle: {} entries match podman export exactly", want.len());
}

#[test]
fn diff_trees_normalized_dir_uses_layer_metadata() {
    let dir = |mode: u32| Desc {
        kind: b'd',
        mode,
        uid: 0,
        gid: 0,
        target: String::new(),
        sha256: String::new(),
    };

    // case 1: flatten holds the layer mode
    {
        let mut got = HashMap::new();
        got.insert("/d".to_string(), dir(0o700));
        let mut want = HashMap::new();
        want.insert("/d".to_string(), dir(0o755));
        let mut layer_says = HashMap::new();
        layer_says.insert("/d".to_string(), dir(0o700));
        let (_, _, differing) = diff_trees(&got, &want, |_| layer_says.clone());
        assert_eq!(
            differing.len(),
            0,
            "flatten holds the layer mode: differing={:?}",
            differing
        );
    }

    // case 2: flatten writes the normalized form over a 0700 layer mode
    {
        let mut got = HashMap::new();
        got.insert("/d".to_string(), dir(0o755));
        let mut want = HashMap::new();
        want.insert("/d".to_string(), dir(0o755));
        let mut layer_says = HashMap::new();
        layer_says.insert("/d".to_string(), dir(0o700));
        let (_, _, differing) = diff_trees(&got, &want, |_| layer_says.clone());
        assert_eq!(
            differing.len(),
            1,
            "flatten writes normalized form over 0700: differing={:?}",
            differing
        );
    }

    // case 3: implicit parent checked against the export
    {
        let mut got = HashMap::new();
        got.insert("/d".to_string(), dir(0o700));
        let mut want = HashMap::new();
        want.insert("/d".to_string(), dir(0o755));
        let (_, _, differing) = diff_trees(&got, &want, |_| HashMap::new());
        assert_eq!(
            differing.len(),
            1,
            "implicit parent: differing={:?}",
            differing
        );
    }

    // case 4: faithful export directory stays strict
    {
        let mut got = HashMap::new();
        got.insert("/d".to_string(), dir(0o755));
        let mut want = HashMap::new();
        want.insert("/d".to_string(), dir(0o700));
        let mut layer_says = HashMap::new();
        layer_says.insert("/d".to_string(), dir(0o700));
        let (_, _, differing) = diff_trees(&got, &want, |_| layer_says.clone());
        assert_eq!(
            differing.len(),
            1,
            "faithful export directory: differing={:?}",
            differing
        );
    }
}

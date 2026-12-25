//! Strict test support: the scenario manifest and fixture loaders.

#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod expected;
pub mod kit;
pub mod truncation;
pub mod writer_input;

use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// The superblock mask a manifest feature belongs to.
///
/// The offsets follow the kernel superblock documentation:
/// <https://docs.kernel.org/filesystems/ext4/super.html>.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mask {
    /// `s_feature_compat` at superblock offset 0x5C.
    Compat,
    /// `s_feature_incompat` at superblock offset 0x60.
    Incompat,
    /// `s_feature_ro_compat` at superblock offset 0x64.
    RoCompat,
}

/// One feature the manifest names, with its superblock mask and bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feature {
    /// The mke2fs feature name, as the manifest writes it.
    pub name: &'static str,
    /// The superblock mask the bit belongs to.
    pub mask: Mask,
    /// The bit value within the mask.
    pub bit: u32,
}

/// The `[fs]` table: the geometry the generator builds.
#[derive(Debug)]
pub struct Fs {
    /// The filesystem size in blocks.
    pub blocks: u64,
    /// The block size in bytes: 1024, 2048 or 4096.
    pub block_size: u32,
    /// The inode size in bytes: 256 or 512.
    pub inode_size: u16,
    /// The features the manifest names as set.
    pub features: Vec<Feature>,
    /// The features the manifest names with a caret: removed from the
    /// defaults mke2fs would otherwise merge them into, so the image
    /// carries the bit clear.
    pub features_off: Vec<Feature>,
    /// The filesystem UUID.
    pub uuid: [u8; 16],
    /// The htree hash seed.
    pub hash_seed: [u8; 16],
    /// Whether the generator runs `e2fsck -fD` to force htree indexes.
    pub reindex: bool,
}

/// An `[[override]]` record: exact metadata git cannot hold.
#[derive(Debug)]
pub struct Override {
    /// The image path the record applies to, starting with `/`.
    pub path: String,
    /// The permission bits, without file type bits.
    pub mode: u32,
    /// The owner id.
    pub uid: u32,
    /// The group id.
    pub gid: u32,
}

/// An `[[xattr]]` record: an attribute `mke2fs -d` cannot set.
#[derive(Debug)]
pub struct Xattr {
    /// The image path the record applies to, starting with `/`.
    pub path: String,
    /// The attribute name, including its namespace.
    pub name: String,
    /// The attribute value bytes.
    pub value: Vec<u8>,
}

/// A `[[hardlink]]` group: paths that share one inode.
#[derive(Debug)]
pub struct Hardlink {
    /// The member paths, starting with `/`.
    pub paths: Vec<String>,
}

/// A `[[sparse.run]]` record: one data run of a sparse file.
#[derive(Debug)]
pub struct SparseRun {
    /// The run's first byte, as an offset into the file.
    pub offset: u64,
    /// The run's length in bytes.
    pub length: u64,
    /// The run's content: the pattern text repeated to the length, or
    /// the bytes of a file under the scenario's `tree/`.
    pub content: SparseContent,
}

/// What fills a data run.
#[derive(Debug, PartialEq, Eq)]
pub enum SparseContent {
    /// Text the generator repeats up to the run's length.
    Pattern(String),
    /// A file under `tree/`, relative to the scenario directory, whose
    /// size must equal the run's length.
    Source(String),
}

/// A `[[sparse]]` record: a file git cannot hold, materialized during
/// staging.
#[derive(Debug)]
pub struct Sparse {
    /// The image path of the file, starting with `/`.
    pub path: String,
    /// The file's total size in bytes, holes included.
    pub size: u64,
    /// The data runs, ordered by offset.
    pub runs: Vec<SparseRun>,
}

/// A `[[symlink]]` record: a slow symlink whose target no host
/// filesystem can stage, written into the image by the generator's
/// debugfs fixup after mke2fs packs the tree.
#[derive(Debug)]
pub struct Symlink {
    /// The image path of the symlink, starting with `/`.
    pub path: String,
    /// The target's length in bytes: the pattern repeated to the
    /// length.
    pub length: u64,
    /// The pattern text the target repeats up to the length.
    pub pattern: String,
}

/// A scenario manifest: the oracle every fixture test asserts against.
#[derive(Debug)]
pub struct Manifest {
    /// The `[fs]` table.
    pub fs: Fs,
    /// The `[[override]]` records.
    pub overrides: Vec<Override>,
    /// The `[[xattr]]` records.
    pub xattrs: Vec<Xattr>,
    /// The `[[hardlink]]` groups.
    pub hardlinks: Vec<Hardlink>,
    /// The `[[sparse]]` records.
    pub sparse: Vec<Sparse>,
    /// The `[[symlink]]` records.
    pub symlinks: Vec<Symlink>,
}

/// Loads and validates the manifest of the scenario named `name`.
///
/// Panics when the file is missing or malformed: the manifest is the
/// oracle, so a malformed one is a broken test, not a runtime case.
pub fn load_manifest(name: &str) -> Manifest {
    let path = scenario_dir(name).join("manifest.toml");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    parse_manifest(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// Reads the committed fixture image of the scenario named `name`.
pub fn load_fixture(name: &str) -> Vec<u8> {
    let path = scenario_dir(name).join(format!("{name}.img"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Returns the committed `testdata/scenarios/<name>` directory.
fn scenario_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/scenarios")
        .join(name)
}

/// Parses and validates scenario manifest text.
///
/// Strict: an unknown key, a missing field, a value outside the
/// schema, or an unknown feature name is an error.
pub fn parse_manifest(text: &str) -> Result<Manifest, String> {
    let raw: RawManifest = toml::from_str(text).map_err(|e| e.to_string())?;
    let fs = validate_fs(raw.fs)?;
    let overrides = validate_overrides(raw.overrides)?;
    let xattrs = validate_xattrs(raw.xattrs)?;
    let hardlinks = validate_hardlinks(raw.hardlinks)?;
    let sparse = validate_sparse(raw.sparse, fs.block_size)?;
    let symlinks = validate_symlinks(raw.symlinks, fs.block_size)?;
    Ok(Manifest {
        fs,
        overrides,
        xattrs,
        hardlinks,
        sparse,
        symlinks,
    })
}

/// The manifest as serde reads it, before value validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    fs: RawFs,
    #[serde(rename = "override", default)]
    overrides: Vec<RawOverride>,
    #[serde(rename = "xattr", default)]
    xattrs: Vec<RawXattr>,
    #[serde(rename = "hardlink", default)]
    hardlinks: Vec<RawHardlink>,
    #[serde(rename = "sparse", default)]
    sparse: Vec<RawSparse>,
    #[serde(rename = "symlink", default)]
    symlinks: Vec<RawSymlink>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFs {
    blocks: u64,
    block_size: u32,
    inode_size: u16,
    features: String,
    uuid: String,
    hash_seed: String,
    reindex: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOverride {
    path: String,
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawXattr {
    path: String,
    name: String,
    value_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHardlink {
    paths: Vec<String>,
}

/// A `[[sparse]]` record as serde reads it, before value validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSparse {
    path: String,
    size: u64,
    #[serde(rename = "run", default)]
    runs: Vec<RawSparseRun>,
}

/// A `[[symlink]]` record as serde reads it, before value validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSymlink {
    path: String,
    length: u64,
    pattern: String,
}

/// A `[[sparse.run]]` record as serde reads it, before value
/// validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSparseRun {
    offset: u64,
    length: u64,
    pattern: Option<String>,
    source: Option<String>,
}

fn validate_fs(raw: RawFs) -> Result<Fs, String> {
    if !matches!(raw.block_size, 1024 | 2048 | 4096) {
        return Err(format!(
            "[fs] block_size must be 1024, 2048 or 4096: {}",
            raw.block_size
        ));
    }
    if !matches!(raw.inode_size, 256 | 512) {
        return Err(format!(
            "[fs] inode_size must be 256 or 512: {}",
            raw.inode_size
        ));
    }
    let (features, features_off) = parse_features(&raw.features)?;
    let uuid = parse_uuid(&raw.uuid)?;
    let hash_seed = parse_hex_16(&raw.hash_seed, "[fs] hash_seed")?;
    Ok(Fs {
        blocks: raw.blocks,
        block_size: raw.block_size,
        inode_size: raw.inode_size,
        features,
        features_off,
        uuid,
        hash_seed,
        reindex: raw.reindex,
    })
}

/// Splits the feature string into checked features, rejecting unknown
/// and duplicate names.
///
/// A name prefixed with a caret removes the feature instead of setting
/// it: the generator passes the string to `mke2fs -O` verbatim, and
/// `-O` merges its list into the defaults, so a feature is off only
/// when the caret names it. The two lists stay disjoint: a feature
/// listed twice, or listed both set and removed, contradicts itself.
fn parse_features(text: &str) -> Result<(Vec<Feature>, Vec<Feature>), String> {
    let mut features = Vec::new();
    let mut features_off = Vec::new();
    for entry in text.split(',') {
        let entry = entry.trim();
        let (removal, name) = match entry.strip_prefix('^') {
            Some(name) => (true, name),
            None => (false, entry),
        };
        let found =
            feature(name).ok_or_else(|| format!("[fs] features: unknown feature name {name:?}"))?;
        if features.contains(&found) || features_off.contains(&found) {
            return Err(format!(
                "[fs] features: the feature {name:?} is listed twice"
            ));
        }
        if removal {
            features_off.push(found);
        } else {
            features.push(found);
        }
    }
    Ok((features, features_off))
}

/// The manifest's feature names and their superblock bits, verified
/// against the kernel superblock documentation:
/// <https://docs.kernel.org/filesystems/ext4/super.html>.
///
/// The checked set is the plan's default feature string; the task that
/// first needs a name outside it extends the set.
const FEATURES: &[(&str, Mask, u32)] = &[
    // s_feature_compat.
    ("has_journal", Mask::Compat, 0x4),
    ("resize_inode", Mask::Compat, 0x10),
    ("dir_index", Mask::Compat, 0x20),
    // s_feature_incompat.
    ("extent", Mask::Incompat, 0x40),
    ("64bit", Mask::Incompat, 0x80),
    ("flex_bg", Mask::Incompat, 0x200),
    // s_feature_ro_compat.
    ("sparse_super", Mask::RoCompat, 0x1),
    ("large_file", Mask::RoCompat, 0x2),
    ("huge_file", Mask::RoCompat, 0x8),
    ("dir_nlink", Mask::RoCompat, 0x20),
    ("extra_isize", Mask::RoCompat, 0x40),
    ("metadata_csum", Mask::RoCompat, 0x400),
];

fn feature(name: &str) -> Option<Feature> {
    FEATURES
        .iter()
        .find_map(|&(n, mask, bit)| (n == name).then_some(Feature { name: n, mask, bit }))
}

fn validate_overrides(raw: Vec<RawOverride>) -> Result<Vec<Override>, String> {
    let mut seen = BTreeSet::new();
    let mut overrides = Vec::new();
    for r in raw {
        check_path(&r.path, "[[override]]")?;
        if r.mode > 0o777 {
            return Err(format!(
                "[[override]] mode must hold permission bits only: {:o}",
                r.mode
            ));
        }
        if !seen.insert(r.path.clone()) {
            return Err(format!("[[override]] lists the path {:?} twice", r.path));
        }
        overrides.push(Override {
            path: r.path,
            mode: r.mode,
            uid: r.uid,
            gid: r.gid,
        });
    }
    Ok(overrides)
}

fn validate_xattrs(raw: Vec<RawXattr>) -> Result<Vec<Xattr>, String> {
    let mut xattrs = Vec::new();
    for r in raw {
        check_path(&r.path, "[[xattr]]")?;
        let value = parse_hex_bytes(&r.value_hex, "[[xattr]] value_hex")?;
        xattrs.push(Xattr {
            path: r.path,
            name: r.name,
            value,
        });
    }
    Ok(xattrs)
}

/// Validates the `[[hardlink]]` records.
///
/// A group needs at least two paths, and a path belongs to one group:
/// two groups naming one path would fix its inode's `links_count`
/// twice, to conflicting counts.
fn validate_hardlinks(raw: Vec<RawHardlink>) -> Result<Vec<Hardlink>, String> {
    let mut grouped = BTreeSet::new();
    let mut hardlinks = Vec::new();
    for r in raw {
        if r.paths.len() < 2 {
            return Err("[[hardlink]] needs at least two paths".to_string());
        }
        for path in &r.paths {
            check_path(path, "[[hardlink]]")?;
        }
        let mut seen = BTreeSet::new();
        for path in &r.paths {
            if !seen.insert(path.clone()) {
                return Err(format!("[[hardlink]] lists the path {path:?} twice"));
            }
            if !grouped.insert(path.clone()) {
                return Err(format!(
                    "[[hardlink]] lists the path {path:?} in two groups"
                ));
            }
        }
        hardlinks.push(Hardlink { paths: r.paths });
    }
    Ok(hardlinks)
}

/// The largest file size the reader accepts: `ee_block` is a 32-bit
/// logical block number, so a file can span at most `2^32` blocks
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>). A size
/// past that bound names blocks no extent tree can address.
const MAX_SPARSE_SIZE_BLOCKS: u64 = 1 << 32;

fn validate_sparse(raw: Vec<RawSparse>, block_size: u32) -> Result<Vec<Sparse>, String> {
    let mut seen = BTreeSet::new();
    let mut sparse = Vec::new();
    for r in raw {
        check_path(&r.path, "[[sparse]]")?;
        if r.size < 1 {
            return Err("[[sparse]] size must be at least one byte".to_string());
        }
        if let Some(bound) = MAX_SPARSE_SIZE_BLOCKS.checked_mul(u64::from(block_size))
            && r.size > bound
        {
            return Err(format!(
                "[[sparse]] size must stay within the 2^32 logical blocks the extent format addresses: {}",
                r.size
            ));
        }
        if !seen.insert(r.path.clone()) {
            return Err(format!("[[sparse]] lists the path {:?} twice", r.path));
        }
        let mut end = 0u64;
        let mut runs = Vec::new();
        for run in r.runs {
            let content = match (run.pattern, run.source) {
                (Some(pattern), None) => {
                    if pattern.is_empty()
                        || pattern
                            .chars()
                            .any(|c| matches!(c, '\t' | '\n' | '\r' | '\0'))
                    {
                        return Err(format!(
                            "[[sparse.run]] pattern must be text without tab, newline or NUL: {pattern:?}"
                        ));
                    }
                    SparseContent::Pattern(pattern)
                }
                (None, Some(source)) => {
                    if source.is_empty()
                        || source.starts_with('/')
                        || source.contains('\t')
                        || source.contains('\n')
                        || source.split('/').any(|part| part == "..")
                    {
                        return Err(format!(
                            "[[sparse.run]] source must be a relative path without ..: {source:?}"
                        ));
                    }
                    SparseContent::Source(source)
                }
                (Some(_), Some(_)) => {
                    return Err(
                        "[[sparse.run]] names both pattern and source; it must name one"
                            .to_string(),
                    );
                }
                (None, None) => {
                    return Err(
                        "[[sparse.run]] names neither pattern nor source; it must name one"
                            .to_string(),
                    );
                }
            };
            let run_end = run
                .offset
                .checked_add(run.length)
                .ok_or_else(|| "[[sparse.run]] offset plus length overflows".to_string())?;
            if run.length < 1 {
                return Err("[[sparse.run]] length must be at least one byte".to_string());
            }
            if run_end > r.size {
                return Err(format!(
                    "[[sparse.run]] reaches past the [[sparse]] size: {}",
                    r.path
                ));
            }
            if run.offset < end {
                return Err(format!(
                    "[[sparse.run]] offsets must be ordered and must not overlap: {}",
                    r.path
                ));
            }
            end = run_end;
            runs.push(SparseRun {
                offset: run.offset,
                length: run.length,
                content,
            });
        }
        sparse.push(Sparse {
            path: r.path,
            size: r.size,
            runs,
        });
    }
    Ok(sparse)
}

fn check_path(path: &str, table: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("{table} path must start with /: {path:?}"));
    }
    Ok(())
}

/// Validates the `[[symlink]]` records.
///
/// The record exists to build a slow symlink, so its target must be at
/// least the 60 bytes that stop a target fitting in `i_block`
/// (<https://docs.kernel.org/filesystems/ext4/ifork.html>) — a shorter
/// target belongs in `tree/` as a git-native symlink — and under the
/// block size, the most e2fsprogs writes: `ext2fs_symlink` refuses a
/// target of a whole block or more (e2fsprogs lib/ext2fs/symlink.c),
/// and e2fsck's pass 1 requires a slow symlink to span exactly one
/// data block (e2fsck pass1.c, e2fsck_pass1_check_symlink). The
/// pattern carries no whitespace, because the generator hands the
/// finished target to debugfs as one command argument.
fn validate_symlinks(raw: Vec<RawSymlink>, block_size: u32) -> Result<Vec<Symlink>, String> {
    let mut seen = BTreeSet::new();
    let mut symlinks = Vec::new();
    for r in raw {
        check_path(&r.path, "[[symlink]]")?;
        if r.length < 60 {
            return Err(format!(
                "[[symlink]] length must be at least 60 bytes, the smallest slow target: {}",
                r.length
            ));
        }
        if r.length >= u64::from(block_size) {
            return Err(format!(
                "[[symlink]] length must stay under the block size, the most e2fsprogs writes: {}",
                r.length
            ));
        }
        if r.pattern.is_empty() || r.pattern.chars().any(char::is_whitespace) {
            return Err(format!(
                "[[symlink]] pattern must be non-empty text without whitespace: {:?}",
                r.pattern
            ));
        }
        if !seen.insert(r.path.clone()) {
            return Err(format!("[[symlink]] lists the path {:?} twice", r.path));
        }
        symlinks.push(Symlink {
            path: r.path,
            length: r.length,
            pattern: r.pattern,
        });
    }
    Ok(symlinks)
}

/// Parses the dashed UUID form the manifest pins: five hex groups of
/// 8, 4, 4, 4 and 12 digits separated by dashes.
fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let bytes = s.as_bytes();
    let mut out = [0u8; 16];
    let mut pos = 0;
    let mut byte = 0;
    for (g, len) in GROUPS.iter().enumerate() {
        if g > 0 {
            if bytes.get(pos) != Some(&b'-') {
                return Err(format!(
                    "[fs] uuid must separate its groups with dashes: {s:?}"
                ));
            }
            pos += 1;
        }
        for _ in 0..len / 2 {
            let hi = hex_digit(bytes.get(pos).copied(), "[fs] uuid", s)?;
            let lo = hex_digit(bytes.get(pos + 1).copied(), "[fs] uuid", s)?;
            out[byte] = hi * 16 + lo;
            byte += 1;
            pos += 2;
        }
    }
    if pos != bytes.len() {
        return Err(format!("[fs] uuid holds trailing characters: {s:?}"));
    }
    Ok(out)
}

/// Parses exactly 32 hex characters into 16 bytes.
fn parse_hex_16(s: &str, what: &str) -> Result<[u8; 16], String> {
    let bytes = s.as_bytes();
    if bytes.len() != 32 {
        return Err(format!("{what} must hold 32 hex characters: {s:?}"));
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_digit(Some(bytes[i * 2]), what, s)?;
        let lo = hex_digit(Some(bytes[i * 2 + 1]), what, s)?;
        *byte = hi * 16 + lo;
    }
    Ok(out)
}

/// Parses an even-length hex string into bytes.
fn parse_hex_bytes(s: &str, what: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!(
            "{what} must hold an even number of hex characters: {s:?}"
        ));
    }
    let mut out = Vec::new();
    for pair in bytes.chunks(2) {
        let hi = hex_digit(Some(pair[0]), what, s)?;
        let lo = hex_digit(Some(pair[1]), what, s)?;
        out.push(hi * 16 + lo);
    }
    Ok(out)
}

fn hex_digit(b: Option<u8>, what: &str, context: &str) -> Result<u8, String> {
    let b = b.ok_or_else(|| format!("{what} ends inside a byte: {context:?}"))?;
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("{what} holds a non-hex character: {context:?}")),
    }
}

#[test]
fn loads_the_smoke_manifest() {
    let m = load_manifest("smoke");

    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.block_size, 4096);
    assert_eq!(m.fs.inode_size, 512);
    assert!(!m.fs.reindex);
    assert_eq!(
        m.fs.uuid,
        [
            0x0d, 0x5b, 0x1c, 0x82, 0x9f, 0x4a, 0x4c, 0x1e, 0x8a, 0x7b, 0x2f, 0x3d, 0x5e, 0x6f,
            0x70, 0x81
        ]
    );
    assert_eq!(
        m.fs.hash_seed,
        [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ]
    );
    assert_eq!(m.fs.features.len(), 12);
    assert!(m.fs.features_off.is_empty());
    // The three masks each hold named bits from the default feature
    // string, with the values the kernel superblock documentation
    // records (https://docs.kernel.org/filesystems/ext4/super.html).
    assert!(m.fs.features.contains(&Feature {
        name: "has_journal",
        mask: Mask::Compat,
        bit: 0x4
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "resize_inode",
        mask: Mask::Compat,
        bit: 0x10
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "dir_index",
        mask: Mask::Compat,
        bit: 0x20
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "extent",
        mask: Mask::Incompat,
        bit: 0x40
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "64bit",
        mask: Mask::Incompat,
        bit: 0x80
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "flex_bg",
        mask: Mask::Incompat,
        bit: 0x200
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "sparse_super",
        mask: Mask::RoCompat,
        bit: 0x1
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "large_file",
        mask: Mask::RoCompat,
        bit: 0x2
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "huge_file",
        mask: Mask::RoCompat,
        bit: 0x8
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "dir_nlink",
        mask: Mask::RoCompat,
        bit: 0x20
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "extra_isize",
        mask: Mask::RoCompat,
        bit: 0x40
    }));
    assert!(m.fs.features.contains(&Feature {
        name: "metadata_csum",
        mask: Mask::RoCompat,
        bit: 0x400
    }));
    assert!(m.overrides.is_empty());
    assert!(m.xattrs.is_empty());
    assert!(m.hardlinks.is_empty());
    assert!(m.sparse.is_empty());
    assert!(m.symlinks.is_empty());
}

/// The smoke manifest's [fs] table as text: the base every rejection
/// test below breaks in exactly one place. The canary right after it
/// pins that the base itself parses.
const FS_TABLE: &str = r#"[fs]
blocks = 4096
block_size = 4096
inode_size = 512
features = "64bit,flex_bg,metadata_csum,extent,has_journal,dir_index,huge_file,sparse_super,large_file,dir_nlink,extra_isize,resize_inode"
uuid = "0d5b1c82-9f4a-4c1e-8a7b-2f3d5e6f7081"
hash_seed = "00112233445566778899aabbccddeeff"
reindex = false
"#;

#[test]
fn parses_the_canonical_fs_table() {
    let m = parse_manifest(FS_TABLE).unwrap();
    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.features.len(), 12);
    assert_eq!(m.overrides.len(), 0);
    assert_eq!(m.xattrs.len(), 0);
    assert_eq!(m.hardlinks.len(), 0);
    assert_eq!(m.sparse.len(), 0);
    assert_eq!(m.symlinks.len(), 0);
}

#[test]
fn manifest_rejects_unknown_fs_key() {
    let text = format!("{FS_TABLE}unexpected = 1\n");
    assert!(parse_manifest(&text).unwrap_err().contains("unexpected"));
}

#[test]
fn manifest_rejects_missing_fs_field() {
    let text = FS_TABLE.replace("uuid = \"0d5b1c82-9f4a-4c1e-8a7b-2f3d5e6f7081\"\n", "");
    assert!(parse_manifest(&text).unwrap_err().contains("uuid"));
}

#[test]
fn manifest_rejects_unknown_top_level_table() {
    let text = format!("{FS_TABLE}[extra]\nx = 1\n");
    assert!(parse_manifest(&text).unwrap_err().contains("extra"));
}

#[test]
fn manifest_rejects_unknown_feature() {
    let text = FS_TABLE.replace("features = \"64bit,", "features = \"nonsense,");
    assert!(parse_manifest(&text).unwrap_err().contains("nonsense"));
}

#[test]
fn manifest_rejects_duplicate_feature() {
    let text = FS_TABLE.replace("\"64bit,flex_bg", "\"64bit,64bit,flex_bg");
    assert!(parse_manifest(&text).unwrap_err().contains("twice"));
}

#[test]
fn manifest_parses_feature_removals() {
    // mke2fs merges the -O list into its defaults, so a feature the
    // manifest leaves out is still on: the caret names the removal.
    let text = FS_TABLE.replace("features = \"64bit,", "features = \"^64bit,");
    let m = parse_manifest(&text).unwrap();
    assert_eq!(m.fs.features.len(), 11);
    assert!(!m.fs.features.iter().any(|f| f.name == "64bit"));
    assert_eq!(m.fs.features_off.len(), 1);
    assert!(m.fs.features_off.contains(&Feature {
        name: "64bit",
        mask: Mask::Incompat,
        bit: 0x80
    }));
}

#[test]
fn manifest_rejects_unknown_removed_feature() {
    let text = FS_TABLE.replace("features = \"64bit,", "features = \"^nonsense,");
    assert!(parse_manifest(&text).unwrap_err().contains("nonsense"));
}

#[test]
fn manifest_rejects_duplicate_removed_feature() {
    let text = FS_TABLE.replace("features = \"64bit,", "features = \"^64bit,^64bit,");
    assert!(parse_manifest(&text).unwrap_err().contains("twice"));
}

#[test]
fn manifest_rejects_a_feature_both_set_and_removed() {
    // The caret would win at mke2fs, silently; the loader refuses the
    // contradiction instead.
    let text = FS_TABLE.replace("features = \"64bit,", "features = \"64bit,^64bit,");
    assert!(parse_manifest(&text).unwrap_err().contains("twice"));
}

#[test]
fn loads_the_no_metacsum_manifest() {
    // The one corpus manifest whose caret names a real removal: the
    // loader reads it, and the round trip reads the image it made.
    let m = load_manifest("no-metacsum");
    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.features.len(), 11);
    assert!(!m.fs.features.iter().any(|f| f.name == "metadata_csum"));
    assert_eq!(m.fs.features_off.len(), 1);
    assert!(m.fs.features_off.contains(&Feature {
        name: "metadata_csum",
        mask: Mask::RoCompat,
        bit: 0x400
    }));
    assert!(m.overrides.is_empty());
}

#[test]
fn manifest_rejects_bad_block_size() {
    let text = FS_TABLE.replace("block_size = 4096", "block_size = 512");
    assert!(parse_manifest(&text).unwrap_err().contains("block_size"));
}

#[test]
fn manifest_rejects_bad_inode_size() {
    let text = FS_TABLE.replace("inode_size = 512", "inode_size = 128");
    assert!(parse_manifest(&text).unwrap_err().contains("inode_size"));
}

#[test]
fn manifest_rejects_bad_uuid() {
    let text = FS_TABLE.replace(
        "uuid = \"0d5b1c82-9f4a-4c1e-8a7b-2f3d5e6f7081\"",
        "uuid = \"0d5b1c82-9f4a-4c1e-8a7b-2f3d5e6f708\"",
    );
    assert!(parse_manifest(&text).unwrap_err().contains("uuid"));
}

#[test]
fn manifest_rejects_bad_hash_seed() {
    let text = FS_TABLE.replace(
        "hash_seed = \"00112233445566778899aabbccddeeff\"",
        "hash_seed = \"00112233445566778899aabbccddeef\"",
    );
    assert!(parse_manifest(&text).unwrap_err().contains("hash_seed"));
}

#[test]
fn manifest_rejects_non_boolean_reindex() {
    let text = FS_TABLE.replace("reindex = false", "reindex = maybe");
    assert!(parse_manifest(&text).is_err());
}

#[test]
fn manifest_parses_overrides_xattrs_and_hardlinks() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[override]]
path = "/a.txt"
mode = 0o600
uid = 1000
gid = 1000

[[override]]
path = "/sub"
mode = 0o700
uid = 0
gid = 0

[[xattr]]
path = "/a.txt"
name = "security.selinux"
value_hex = "73797374656d"

[[hardlink]]
paths = ["/a.txt", "/link-to-a.txt"]
"#
    );
    let m = parse_manifest(&text).unwrap();
    assert_eq!(m.overrides.len(), 2);
    assert_eq!(m.overrides[0].path, "/a.txt");
    assert_eq!(m.overrides[0].mode, 0o600);
    assert_eq!(m.overrides[0].uid, 1000);
    assert_eq!(m.overrides[0].gid, 1000);
    assert_eq!(m.overrides[1].path, "/sub");
    assert_eq!(m.overrides[1].mode, 0o700);
    assert_eq!(m.xattrs.len(), 1);
    assert_eq!(m.xattrs[0].path, "/a.txt");
    assert_eq!(m.xattrs[0].name, "security.selinux");
    assert_eq!(m.xattrs[0].value, b"system".to_vec());
    assert_eq!(m.hardlinks.len(), 1);
    assert_eq!(m.hardlinks[0].paths, ["/a.txt", "/link-to-a.txt"]);
    assert!(m.symlinks.is_empty());
}

#[test]
fn manifest_rejects_override_path_without_slash() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[override]]
path = "a.txt"
mode = 0o644
uid = 0
gid = 0
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("path"));
}

#[test]
fn manifest_rejects_override_mode_with_type_bits() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[override]]
path = "/a.txt"
mode = 0o100644
uid = 0
gid = 0
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("mode"));
}

#[test]
fn manifest_rejects_override_missing_field() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[override]]
path = "/a.txt"
mode = 0o644
uid = 0
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("gid"));
}

#[test]
fn manifest_rejects_duplicate_override_paths() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[override]]
path = "/a.txt"
mode = 0o600
uid = 0
gid = 0

[[override]]
path = "/a.txt"
mode = 0o644
uid = 0
gid = 0
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("twice"));
}

#[test]
fn manifest_rejects_xattr_value_not_hex() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[xattr]]
path = "/a.txt"
name = "security.selinux"
value_hex = "zz"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("value_hex"));
}

#[test]
fn manifest_rejects_hardlink_group_of_one() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[hardlink]]
paths = ["/a.txt"]
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("hardlink"));
}

#[test]
fn manifest_rejects_hardlink_path_without_slash() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[hardlink]]
paths = ["a.txt", "/link-to-a.txt"]
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("/"));
}

#[test]
fn manifest_rejects_duplicate_hardlink_paths() {
    // One group listing a path twice fails the within-group check
    // before the cross-group one, so the "twice" message wins.
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[hardlink]]
paths = ["/a.txt", "/a.txt"]
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("twice"));
}

#[test]
fn manifest_rejects_hardlink_path_in_two_groups() {
    // A path belongs to one group: two groups naming it would fix its
    // inode's links_count twice, to conflicting counts.
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[hardlink]]
paths = ["/a.txt", "/link-to-a.txt"]

[[hardlink]]
paths = ["/a.txt", "/second-link.txt"]
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("two groups"));
}

#[test]
fn manifest_parses_disjoint_hardlink_groups() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[hardlink]]
paths = ["/a.txt", "/link-to-a.txt"]

[[hardlink]]
paths = ["/b.txt", "/link-to-b.txt"]
"#
    );
    let m = parse_manifest(&text).unwrap();
    assert_eq!(m.hardlinks.len(), 2);
    assert_eq!(m.hardlinks[0].paths, ["/a.txt", "/link-to-a.txt"]);
    assert_eq!(m.hardlinks[1].paths, ["/b.txt", "/link-to-b.txt"]);
}

#[test]
fn loads_the_sparse_manifest() {
    let m = load_manifest("sparse");
    assert_eq!(m.sparse.len(), 1);
    let file = &m.sparse[0];
    assert_eq!(file.path, "/sparse.bin");
    assert_eq!(file.size, 4_194_304);
    assert_eq!(file.runs.len(), 2);
    assert_eq!(file.runs[0].offset, 0);
    assert_eq!(file.runs[0].length, 12_288);
    assert_eq!(
        file.runs[0].content,
        SparseContent::Pattern("naedoko-head-".to_string())
    );
    assert_eq!(file.runs[1].offset, 4_190_208);
    assert_eq!(file.runs[1].length, 4096);
    assert_eq!(
        file.runs[1].content,
        SparseContent::Source("tail.bin".to_string())
    );
    assert!(m.overrides.is_empty());
    assert!(m.xattrs.is_empty());
    assert!(m.hardlinks.is_empty());
    assert!(m.symlinks.is_empty());
}

/// A `[[sparse]]` record with one pattern run and one source run: the
/// base every sparse rejection test below breaks in exactly one place.
const SPARSE_RECORD: &str = r#"[[sparse]]
path = "/sparse.bin"
size = 4194304

[[sparse.run]]
offset = 0
length = 12288
pattern = "naedoko-head-"

[[sparse.run]]
offset = 4190208
length = 4096
source = "tail.bin"
"#;

#[test]
fn manifest_parses_sparse_records() {
    let m = parse_manifest(&format!("{FS_TABLE}{SPARSE_RECORD}")).unwrap();
    assert_eq!(m.sparse.len(), 1);
    assert_eq!(m.sparse[0].runs.len(), 2);
    assert_eq!(m.sparse[0].runs[1].offset, 4_190_208);
}

#[test]
fn manifest_rejects_unknown_sparse_key() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 4096
unexpected = 1
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("unexpected"));
}

#[test]
fn manifest_rejects_sparse_missing_field() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("size"));
}

#[test]
fn manifest_rejects_sparse_path_without_slash() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "sparse.bin"
size = 4096
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("path"));
}

#[test]
fn manifest_rejects_duplicate_sparse_paths() {
    let text = format!(
        "{FS_TABLE}{SPARSE_RECORD}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 4096
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("twice"));
}

#[test]
fn manifest_rejects_sparse_size_beyond_the_extent_format() {
    // One byte past 2^32 logical blocks of 4096 bytes: the size names
    // blocks no ee_block value can address.
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 17592186044417
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("2^32"));
}

#[test]
fn manifest_rejects_sparse_run_past_the_size() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 4096

[[sparse.run]]
offset = 4090
length = 16
pattern = "x"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("size"));
}

#[test]
fn manifest_rejects_sparse_runs_out_of_order() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 4096

[[sparse.run]]
offset = 100
length = 16
pattern = "x"

[[sparse.run]]
offset = 50
length = 16
pattern = "x"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("overlap"));
}

#[test]
fn manifest_rejects_sparse_run_with_both_contents() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 4096

[[sparse.run]]
offset = 0
length = 16
pattern = "x"
source = "tail.bin"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("both"));
}

#[test]
fn manifest_rejects_sparse_run_with_neither_content() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 4096

[[sparse.run]]
offset = 0
length = 16
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("neither"));
}

#[test]
fn manifest_rejects_sparse_run_source_escape() {
    for source in ["/tail.bin", "../tail.bin", "sub/../../tail.bin"] {
        let record = format!(
            r#"[[sparse]]
path = "/sparse.bin"
size = 4096

[[sparse.run]]
offset = 0
length = 16
source = "{source}"
"#
        );
        let text = format!("{FS_TABLE}{record}");
        assert!(
            parse_manifest(&text).unwrap_err().contains("relative"),
            "the source {source:?} must be rejected"
        );
    }
}

#[test]
fn manifest_rejects_sparse_run_source_empty() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[sparse]]
path = "/sparse.bin"
size = 4096

[[sparse.run]]
offset = 0
length = 16
source = ""
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("relative"));
}

/// A `[[symlink]]` record: the base every symlink test below breaks in
/// exactly one place. The bounds it pins are the record's contract: a
/// slow symlink's target runs from the 60 bytes that stop it fitting
/// in `i_block` to just under the block size.
const SYMLINK_RECORD: &str = r#"[[symlink]]
path = "/slow-link"
length = 4095
pattern = "naedoko-slow-target-"
"#;

#[test]
fn loads_the_symlinks_manifest() {
    let m = load_manifest("symlinks");
    assert_eq!(m.fs.blocks, 4096);
    assert_eq!(m.fs.block_size, 4096);
    assert_eq!(m.fs.inode_size, 512);
    assert!(!m.fs.reindex);
    assert_eq!(m.fs.features.len(), 12);
    assert_eq!(
        m.fs.uuid,
        [
            0x7b, 0x3d, 0x9f, 0x2e, 0x5c, 0x4a, 0x4e, 0x81, 0x9d, 0x6f, 0x2a, 0x8c, 0x4b, 0x5e,
            0x1d, 0x7f
        ]
    );
    assert_eq!(
        m.fs.hash_seed,
        [
            0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
            0x11, 0x22
        ]
    );
    assert!(m.overrides.is_empty());
    assert!(m.xattrs.is_empty());
    assert!(m.hardlinks.is_empty());
    assert!(m.sparse.is_empty());
    assert_eq!(m.symlinks.len(), 1);
    let link = &m.symlinks[0];
    assert_eq!(link.path, "/slow-link");
    assert_eq!(link.length, 4095);
    assert_eq!(link.pattern, "naedoko-slow-target-");
}

#[test]
fn manifest_parses_symlink_records() {
    let m = parse_manifest(&format!("{FS_TABLE}{SYMLINK_RECORD}")).unwrap();
    assert_eq!(m.symlinks.len(), 1);
    assert_eq!(m.symlinks[0].path, "/slow-link");
    assert_eq!(m.symlinks[0].length, 4095);
    assert_eq!(m.symlinks[0].pattern, "naedoko-slow-target-");
}

#[test]
fn manifest_rejects_unknown_symlink_key() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[symlink]]
path = "/slow-link"
length = 4095
pattern = "x"
unexpected = 1
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("unexpected"));
}

#[test]
fn manifest_rejects_symlink_missing_field() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[symlink]]
path = "/slow-link"
length = 4095
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("pattern"));
}

#[test]
fn manifest_rejects_symlink_path_without_slash() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[symlink]]
path = "slow-link"
length = 4095
pattern = "x"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("path"));
}

#[test]
fn manifest_rejects_duplicate_symlink_paths() {
    let text = format!("{FS_TABLE}{SYMLINK_RECORD}{SYMLINK_RECORD}");
    assert!(parse_manifest(&text).unwrap_err().contains("twice"));
}

#[test]
fn manifest_rejects_symlink_length_below_the_slow_bound() {
    // 59 bytes fit in i_block: a fast symlink, which belongs in tree/
    // as a git-native symlink, not in a [[symlink]] record.
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[symlink]]
path = "/slow-link"
length = 59
pattern = "x"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("60"));
}

#[test]
fn manifest_rejects_symlink_length_at_the_block_size() {
    // A whole block of target text: e2fsprogs' ext2fs_symlink refuses
    // it, so the generator could never build the record.
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[symlink]]
path = "/slow-link"
length = 4096
pattern = "x"
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("block size"));
}

#[test]
fn manifest_rejects_symlink_pattern_empty() {
    let text = format!(
        "{FS_TABLE}{}",
        r#"[[symlink]]
path = "/slow-link"
length = 4095
pattern = ""
"#
    );
    assert!(parse_manifest(&text).unwrap_err().contains("whitespace"));
}

#[test]
fn manifest_rejects_symlink_pattern_with_whitespace() {
    // The target travels to debugfs as one command argument, so a
    // space inside the pattern would split it. The tab and the two
    // escapes reach the validator through TOML's own unescaping.
    for pattern in [
        "slow target",
        "slow\ttarget",
        "slow\\rtarget",
        "slow\\ntarget",
    ] {
        let record = format!(
            r#"[[symlink]]
path = "/slow-link"
length = 4095
pattern = "{pattern}"
"#
        );
        let text = format!("{FS_TABLE}{record}");
        assert!(
            parse_manifest(&text).unwrap_err().contains("whitespace"),
            "the pattern {pattern:?} must be rejected"
        );
    }
}

//! The FAT32 writer.

/// 8.3 name folding and validation.
pub(crate) mod names;

mod emit;

use std::collections::BTreeMap;

use thiserror::Error;

/// Errors from FAT32 operations.
#[derive(Debug, Error)]
pub enum FatError {
    /// Invalid geometry.
    #[error("invalid geometry: size {size_bytes} is not a multiple of 512 or is less than 512 KiB")]
    InvalidGeometry {
        /// The size that failed validation.
        size_bytes: u64,
    },
    /// Bad path.
    #[error("bad path: {path:?}")]
    BadPath {
        /// The path that failed validation.
        path: String,
    },
    /// Invalid 8.3 name.
    #[error("invalid 8.3 name: {name:?}")]
    InvalidName {
        /// The name that failed validation.
        name: String,
    },
    /// Name collision.
    #[error("name collision: {name:?}")]
    NameCollision {
        /// The colliding name.
        name: String,
    },
    /// File too large.
    #[error("file size {size} exceeds FAT32 limit")]
    FileTooLarge {
        /// The file size.
        size: u64,
    },
    /// Capacity exceeded.
    #[error("payload needs {needed_bytes} bytes but only {available_bytes} available")]
    CapacityExceeded {
        /// Bytes needed.
        needed_bytes: u64,
        /// Bytes available.
        available_bytes: u64,
    },
    /// Directory entry overflow: a single directory does not fit in one cluster.
    #[error(
        "directory {path:?} needs {needed_bytes} bytes but only {available_bytes} available in one cluster"
    )]
    DirectoryTooLarge {
        /// The directory path.
        path: String,
        /// Bytes needed for the directory entries.
        needed_bytes: u64,
        /// Bytes available in one cluster.
        available_bytes: u64,
    },
    /// FAT chain missing entry.
    #[error("fat chain missing entry for cluster {cluster}")]
    MissingFatEntry {
        /// The cluster whose FAT entry is missing.
        cluster: u32,
    },

    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// The FAT32 image builder.
#[derive(Debug)]
pub struct Fat32Image {
    hidden_sectors: u32,
    total_sectors: u32,
    sectors_per_cluster: u32,
    reserved_sectors: u32,
    fat_sectors: u32,
    max_clusters: u32,
    root: Dir,
    fat: BTreeMap<u32, u32>,
    next_cluster: u32,
}

#[derive(Debug)]
struct Dir {
    name: String,
    cluster: u32,
    files: BTreeMap<String, File>,
    children: BTreeMap<String, Dir>,
}

#[derive(Debug)]
struct File {
    name: String,
    cluster: u32,
    data: Vec<u8>,
    long_name: Option<String>,
}

const SECTORS_PER_CLUSTER: u32 = 8;
const RESERVED_SECTORS: u32 = 32;
const FAT32_MAX_FILE_SIZE: u64 = 0xFFFFFFF0;
const MIN_SIZE_BYTES: u64 = 512 * 1024;

/// Maximum directory depth.
///
/// ESP trees are shallow (for example `EFI/BOOT`): 64 components is
/// far above any expected firmware layout while bounding the BFS work
/// and the stack depth of the directory walk. Host `PATH_MAX` allows
/// about 2047 one-character components, so this limit is tighter than
/// the host yet generous for real images.
const MAX_DEPTH: usize = 64;

fn check_file_size(len: u64) -> Result<(), FatError> {
    if len > FAT32_MAX_FILE_SIZE {
        return Err(FatError::FileTooLarge { size: len });
    }
    Ok(())
}

fn bad_path(path: &str) -> FatError {
    FatError::BadPath {
        path: path.to_owned(),
    }
}

fn contains_padded<'a>(
    mut names: impl Iterator<Item = &'a String>,
    padded: &[u8; 11],
    exclude: Option<&str>,
) -> bool {
    names.any(|k| exclude != Some(k.as_str()) && crate::names::padded_11(k) == *padded)
}

fn has_file_collision(dir: &Dir, padded: &[u8; 11]) -> bool {
    contains_padded(dir.files.keys(), padded, None)
}

fn has_child_collision(dir: &Dir, padded: &[u8; 11], exclude: Option<&str>) -> bool {
    contains_padded(dir.children.keys(), padded, exclude)
}

fn ensure_no_dot_segments(parts: &[&str], path: &str) -> Result<(), FatError> {
    for part in parts {
        if part.is_empty() || *part == "." || *part == ".." {
            return Err(bad_path(path));
        }
    }
    Ok(())
}

fn is_valid_long_candidate(part: &str) -> bool {
    if part.is_empty() || part == "." || part == ".." {
        return false;
    }
    let upper = part.to_uppercase();
    // Must not contain spaces or disallowed chars; LFN allows many more, but
    // for the UKI we only need ASCII alnum plus . _ - $ ~ as in 8.3; spaces
    // and extra dots are still invalid.
    for ch in upper.chars() {
        let ok = ch.is_ascii_uppercase()
            || ch.is_ascii_digit()
            || ch == '.'
            || ch == '_'
            || ch == '-'
            || ch == '$'
            || ch == '~';
        if !ok {
            return false;
        }
    }
    let dot = upper.rfind('.');
    let (base, ext) = match dot {
        None => (upper.as_str(), ""),
        Some(idx) => (&upper[..idx], &upper[idx + 1..]),
    };
    if base.is_empty() || base.contains('.') || ext.contains('.') {
        return false;
    }
    // Long if base >8 or ext >3, otherwise it would have been 8.3
    base.len() > 8 || ext.len() > 3
}

pub(crate) fn short_name_for_long(long: &str) -> String {
    // Uppercase and split into base/ext at last dot.
    let upper = long.to_uppercase();
    let (base, ext) = match upper.rfind('.') {
        Some(idx) => (&upper[..idx], &upper[idx + 1..]),
        None => (upper.as_str(), ""),
    };
    let short_base = if base.len() <= 8 {
        base.to_string()
    } else {
        // Take first 6 chars, add ~1 (or ~2 etc. if collision, but we only have one long file)
        let prefix: String = base.chars().take(6).collect();
        format!("{prefix}~1")
    };
    if ext.is_empty() {
        short_base
    } else {
        let short_ext: String = ext.chars().take(3).collect();
        format!("{short_base}.{short_ext}")
    }
}

pub(crate) fn lfn_checksum(padded: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in padded {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

pub(crate) fn lfn_entries(long: &str, checksum: u8) -> Vec<[u8; 32]> {
    // Encode as UTF-16LE (ASCII -> low byte char, high 0), with 0x0000 terminator and 0xFFFF padding.
    let mut units: Vec<u16> = long.encode_utf16().collect();
    units.push(0x0000);
    while !units.len().is_multiple_of(13) {
        units.push(0xFFFF);
    }
    let chunks: Vec<&[u16]> = units.chunks(13).collect();
    let n = chunks.len() as u8;
    let mut entries = Vec::with_capacity(n as usize);
    for (idx, chunk) in chunks.iter().enumerate() {
        let seq = if idx == chunks.len() - 1 {
            (n - idx as u8) | 0x40
        } else {
            n - idx as u8
        };
        let mut e = [0u8; 32];
        e[0] = seq;
        // Name1: 5 chars (10 bytes) at 1..11
        for i in 0..5 {
            let v = chunk[i];
            e[1 + i * 2] = (v & 0xFF) as u8;
            e[1 + i * 2 + 1] = (v >> 8) as u8;
        }
        e[11] = 0x0F;
        e[12] = 0x00;
        e[13] = checksum;
        // Name2: 6 chars at 14..26
        for i in 0..6 {
            let v = chunk[5 + i];
            e[14 + i * 2] = (v & 0xFF) as u8;
            e[14 + i * 2 + 1] = (v >> 8) as u8;
        }
        e[26..28].copy_from_slice(&[0, 0]);
        // Name3: 2 chars at 28..32
        for i in 0..2 {
            let v = chunk[11 + i];
            e[28 + i * 2] = (v & 0xFF) as u8;
            e[28 + i * 2 + 1] = (v >> 8) as u8;
        }
        entries.push(e);
    }
    entries.reverse();
    entries
}

impl Fat32Image {
    /// Creates a new FAT32 image.
    ///
    /// `size_bytes` is the partition size; `hidden_sectors` lands in the BPB
    /// (the ESP passes 2048). Rejects geometry that is too small
    /// (below 512 KiB), not a multiple of 512, or that cannot form a valid
    /// FAT layout (FAT too small or too large); it does not enforce the
    /// FAT32 minimum cluster count of 65,525.
    pub fn new(size_bytes: u64, hidden_sectors: u32) -> Result<Self, FatError> {
        if size_bytes < MIN_SIZE_BYTES || !size_bytes.is_multiple_of(512) {
            return Err(FatError::InvalidGeometry { size_bytes });
        }
        let total_sectors_u64 = size_bytes / 512;
        let total_sectors = u32::try_from(total_sectors_u64)
            .map_err(|_| FatError::InvalidGeometry { size_bytes })?;

        let mut fat_sectors_opt: Option<u32> = None;
        let mut max_clusters_opt: Option<u32> = None;

        for fat in 1u32..=65536 {
            let two_fat = fat
                .checked_mul(2)
                .ok_or(FatError::InvalidGeometry { size_bytes })?;
            let data_sectors = total_sectors
                .checked_sub(RESERVED_SECTORS)
                .ok_or(FatError::InvalidGeometry { size_bytes })?
                .checked_sub(two_fat)
                .ok_or(FatError::InvalidGeometry { size_bytes })?;
            let clusters = data_sectors / SECTORS_PER_CLUSTER;
            let clusters_x4 = clusters
                .checked_mul(4)
                .ok_or(FatError::InvalidGeometry { size_bytes })?;
            let need_numer = clusters_x4
                .checked_add(8)
                .ok_or(FatError::InvalidGeometry { size_bytes })?
                .checked_add(511)
                .ok_or(FatError::InvalidGeometry { size_bytes })?;
            let need = need_numer / 512;
            if need <= fat {
                fat_sectors_opt = Some(fat);
                max_clusters_opt = Some(clusters);
                break;
            }
        }

        let fat_sectors = fat_sectors_opt.ok_or(FatError::InvalidGeometry { size_bytes })?;
        let max_clusters = max_clusters_opt.ok_or(FatError::InvalidGeometry { size_bytes })?;

        Ok(Self {
            hidden_sectors,
            total_sectors,
            sectors_per_cluster: SECTORS_PER_CLUSTER,
            reserved_sectors: RESERVED_SECTORS,
            fat_sectors,
            max_clusters,
            root: Dir {
                name: String::new(),
                cluster: 0,
                files: BTreeMap::new(),
                children: BTreeMap::new(),
            },
            fat: BTreeMap::new(),
            next_cluster: 2,
        })
    }

    /// Adds one file at a slash-separated relative path, creating
    /// intermediate directories.
    ///
    /// Validated eagerly: path shape, 8.3-ability, case-insensitive
    /// uniqueness, the u32 size-field limit.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<&mut Self, FatError> {
        check_file_size(data.len() as u64)?;
        if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
            return Err(bad_path(path));
        }
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() > MAX_DEPTH {
            return Err(bad_path(path));
        }
        ensure_no_dot_segments(&parts, path)?;

        let mut dir = &mut self.root;
        for (i, part) in parts.iter().enumerate() {
            let is_last = i == parts.len() - 1;
            let long_opt = if crate::names::to83(part).is_ok() {
                None
            } else if is_valid_long_candidate(part) {
                // Long name: generate short alias for 8.3, keep long for LFN.
                // Only the last component (file) is allowed to be long; intermediate
                // directories must be 8.3 per the ESP layout (EFI/Linux/bootc are short).
                if !is_last {
                    return Err(FatError::InvalidName {
                        name: part.to_string(),
                    });
                }
                Some(part.to_string())
            } else {
                return Err(FatError::InvalidName {
                    name: part.to_string(),
                });
            };
            let (name, padded) = match &long_opt {
                None => {
                    let n = crate::names::to83(part)?;
                    let p = crate::names::padded_11(&n);
                    (n, p)
                }
                Some(long) => {
                    let short = short_name_for_long(long);
                    let p = crate::names::padded_11(&short);
                    (short, p)
                }
            };
            if is_last {
                if has_file_collision(dir, &padded) || has_child_collision(dir, &padded, None) {
                    return Err(FatError::NameCollision { name });
                }
                let file = File {
                    name: name.clone(),
                    cluster: 0,
                    data: data.to_vec(),
                    long_name: long_opt,
                };
                dir.files.insert(name, file);
                return Ok(self);
            }
            if has_file_collision(dir, &padded) || has_child_collision(dir, &padded, Some(&name)) {
                return Err(FatError::NameCollision { name });
            }
            dir = dir.children.entry(name.clone()).or_insert_with(|| Dir {
                name,
                cluster: 0,
                files: BTreeMap::new(),
                children: BTreeMap::new(),
            });
        }
        Err(bad_path(path))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn rejects_case_insensitive_collision_file_vs_file() {
        let mut img = Fat32Image::new(512 * 1024 * 1024, 2048).unwrap();
        img.add_file("EFI/BOOT/BOOTX64.EFI", b"A").unwrap();
        let err = img.add_file("EFI/boot/bootx64.efi", b"B").unwrap_err();
        assert!(matches!(err, FatError::NameCollision { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_case_insensitive_collision_file_vs_dir() {
        let mut img = Fat32Image::new(512 * 1024 * 1024, 2048).unwrap();
        img.add_file("EFI", b"X").unwrap();
        let err = img.add_file("EFI/BOOT/BOOTAA64.EFI", b"Y").unwrap_err();
        assert!(matches!(err, FatError::NameCollision { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_file_beyond_size_field() {
        check_file_size(FAT32_MAX_FILE_SIZE).unwrap();
        let err = check_file_size(FAT32_MAX_FILE_SIZE + 1).unwrap_err();
        assert!(
            matches!(err, FatError::FileTooLarge { size } if size == FAT32_MAX_FILE_SIZE + 1),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_empty_path() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("", b"hi").unwrap_err();
        assert!(matches!(err, FatError::BadPath { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_empty_component() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("EFI//BOOT/FILE", b"hi").unwrap_err();
        assert!(matches!(err, FatError::BadPath { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_leading_slash() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("/EFI/BOOT/FILE", b"hi").unwrap_err();
        assert!(matches!(err, FatError::BadPath { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_trailing_slash() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("EFI/BOOT/FILE/", b"hi").unwrap_err();
        assert!(matches!(err, FatError::BadPath { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_dot_component() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("EFI/./BOOT/FILE", b"hi").unwrap_err();
        assert!(matches!(err, FatError::BadPath { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_dotdot_component() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("EFI/BOOT/../FILE", b"hi").unwrap_err();
        assert!(matches!(err, FatError::BadPath { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_invalid_geometry_too_small() {
        let err = Fat32Image::new(1000, 0).unwrap_err();
        assert!(
            matches!(err, FatError::InvalidGeometry { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_invalid_geometry_not_multiple_of_512() {
        let err = Fat32Image::new(512 * 1024 + 1, 0).unwrap_err();
        assert!(
            matches!(err, FatError::InvalidGeometry { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_invalid_geometry_too_large() {
        // Large size that would make fat > 65536
        // Approx 40 GiB should trigger too large.
        let size = 40u64 * 1024 * 1024 * 1024;
        // Ensure multiple of 512
        let size = (size / 512) * 512;
        let err = Fat32Image::new(size, 0).unwrap_err();
        assert!(
            matches!(err, FatError::InvalidGeometry { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn accepts_valid_geometry() {
        let img = Fat32Image::new(512 * 1024 * 1024, 2048).unwrap();
        assert_eq!(img.total_sectors, 512 * 1024 * 1024 / 512);
    }

    #[test]
    fn accepts_simple_add() {
        let mut img = Fat32Image::new(512 * 1024 * 1024, 2048).unwrap();
        img.add_file("EFI/BOOT/BOOTAA64.EFI", b"hello").unwrap();
        // Adding same name with different case should collide.
        let err = img.add_file("EFI/BOOT/bootaa64.efi", b"world").unwrap_err();
        assert!(matches!(err, FatError::NameCollision { .. }));
    }

    #[test]
    fn rejects_invalid_name_via_add_file() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("EFI/BOOT/white space.efi", b"hi").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_duplicate_file_same_path() {
        let mut img = Fat32Image::new(512 * 1024 * 1024, 2048).unwrap();
        img.add_file("EFI/BOOT/FILE.TXT", b"a").unwrap();
        let err = img.add_file("EFI/BOOT/FILE.TXT", b"b").unwrap_err();
        assert!(matches!(err, FatError::NameCollision { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_trailing_dot_alias_collision() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        img.add_file("A", b"first").unwrap();
        let err = img.add_file("A.", b"second").unwrap_err();
        assert!(matches!(err, FatError::NameCollision { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_triple_dot_via_add_file() {
        let mut img = Fat32Image::new(512 * 1024, 0).unwrap();
        let err = img.add_file("EFI/...", b"hi").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }), "got {err:?}");
    }

    #[test]
    fn depth_limit_64_succeeds_and_65_fails() {
        // 64 components (63 dirs + file) should succeed.
        let mut img = Fat32Image::new(512 * 1024 * 1024, 0).unwrap();
        let deep_64 = (0..63)
            .map(|i| format!("D{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let path_64 = format!("{deep_64}/FILE.TXT");
        img.add_file(&path_64, b"ok").unwrap();
        // 65 components (64 dirs + file) must fail with BadPath.
        let mut img2 = Fat32Image::new(512 * 1024 * 1024, 0).unwrap();
        let deep_65 = (0..64)
            .map(|i| format!("D{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let path_65 = format!("{deep_65}/FILE.TXT");
        let err = img2.add_file(&path_65, b"fail").unwrap_err();
        assert!(matches!(err, FatError::BadPath { .. }), "got {err:?}");
    }

    #[test]
    fn directory_overflow_fails_early() {
        use naedoko_block::BlockDevice;
        let size = 512u64 * 1024 * 1024;
        let mut img = Fat32Image::new(size, 0).unwrap();
        for i in 0..200 {
            let name = format!("F{i:03}.TXT");
            img.add_file(&name, b"x").unwrap();
        }
        let mut dev = naedoko_testutil::InMemory::new(size).unwrap();
        let err = img.write_into(&mut dev).unwrap_err();
        match err {
            crate::FatError::DirectoryTooLarge {
                path,
                needed_bytes,
                available_bytes,
            } => {
                assert_eq!(path, "/");
                assert_eq!(needed_bytes, 6432);
                assert_eq!(available_bytes, 4096);
            }
            other => panic!("expected DirectoryTooLarge, got {other:?}"),
        }
        let mut buf = vec![0u8; size as usize];
        dev.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0), "device must stay zero");
    }
}

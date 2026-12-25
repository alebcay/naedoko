//! The FAT32 writer.

/// 8.3 name folding and validation.
pub mod names;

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
    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// The FAT32 image builder.
#[derive(Debug)]
// TODO(task 7): remove allow(dead_code) once write_into consumes the image model.
#[allow(dead_code)]
pub struct Fat32Image {
    size_bytes: u64,
    hidden_sectors: u32,
    total_sectors: u32,
    sectors_per_cluster: u32,
    reserved_sectors: u32,
    fat_sectors: u32,
    max_clusters: u32,
    root: Dir,
}

#[derive(Debug)]
// TODO(task 7): remove allow(dead_code) once the directory tree is emitted.
#[allow(dead_code)]
struct Dir {
    name: String,
    files: BTreeMap<String, File>,
    children: BTreeMap<String, Dir>,
}

#[derive(Debug)]
// TODO(task 7): remove allow(dead_code) once file emission uses this type.
#[allow(dead_code)]
struct File {
    name: String,
    data: Vec<u8>,
}

const SECTORS_PER_CLUSTER: u32 = 8;
const RESERVED_SECTORS: u32 = 32;
const FAT32_MAX_FILE_SIZE: u64 = 0xFFFFFFF0;
const MIN_SIZE_BYTES: u64 = 512 * 1024;

fn check_file_size(len: u64) -> Result<(), FatError> {
    if len > FAT32_MAX_FILE_SIZE {
        return Err(FatError::FileTooLarge { size: len });
    }
    Ok(())
}

impl Fat32Image {
    /// Creates a new FAT32 image.
    ///
    /// `size_bytes` is the partition size; `hidden_sectors` lands in the BPB
    /// (the ESP passes 2048). Rejects geometry outside the FAT32 cluster
    /// range.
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
            size_bytes,
            hidden_sectors,
            total_sectors,
            sectors_per_cluster: SECTORS_PER_CLUSTER,
            reserved_sectors: RESERVED_SECTORS,
            fat_sectors,
            max_clusters,
            root: Dir {
                name: String::new(),
                files: BTreeMap::new(),
                children: BTreeMap::new(),
            },
        })
    }

    /// Adds one file at a slash-separated relative path, creating
    /// intermediate directories.
    ///
    /// Validated eagerly: path shape, 8.3-ability, case-insensitive
    /// uniqueness, the u32 size-field limit.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<&mut Self, FatError> {
        check_file_size(data.len() as u64)?;
        if path.is_empty() {
            return Err(FatError::BadPath {
                path: path.to_owned(),
            });
        }
        if path.starts_with('/') || path.ends_with('/') {
            return Err(FatError::BadPath {
                path: path.to_owned(),
            });
        }
        let parts: Vec<&str> = path.split('/').collect();
        for part in &parts {
            if part.is_empty() {
                return Err(FatError::BadPath {
                    path: path.to_owned(),
                });
            }
            if *part == "." || *part == ".." {
                return Err(FatError::BadPath {
                    path: path.to_owned(),
                });
            }
        }

        let mut dir = &mut self.root;
        for (i, part) in parts.iter().enumerate() {
            let name = crate::names::to83(part)?;
            if dir.files.contains_key(&name) {
                return Err(FatError::NameCollision { name });
            }
            if i == parts.len() - 1 {
                if dir.children.contains_key(&name) {
                    return Err(FatError::NameCollision { name });
                }
                let file = File {
                    name: name.clone(),
                    data: data.to_vec(),
                };
                dir.files.insert(name, file);
                return Ok(self);
            }
            dir = dir.children.entry(name.clone()).or_insert_with(|| Dir {
                name: name.clone(),
                files: BTreeMap::new(),
                children: BTreeMap::new(),
            });
        }
        Err(FatError::BadPath {
            path: path.to_owned(),
        })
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
        assert!(img.size_bytes == 512 * 1024 * 1024);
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
}

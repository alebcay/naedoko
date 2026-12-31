//! Disk assembly: root image + ESP image + GPT → raw disk → qcow2.

#![deny(missing_docs)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use naedoko_block::{BlockDevice, SparseFile};

/// Errors from disk operations.
#[derive(Debug, thiserror::Error)]
pub enum DiskError {
    /// ESP image has wrong size.
    #[error("ESP image {path} has size {found}, want {want}")]
    EspSize {
        /// Path.
        path: String,
        /// Found size.
        found: u64,
        /// Expected size.
        want: u64,
    },

    /// Root image too large.
    #[error("root image {path} has size {found}, larger than expected {want}")]
    RootTooLarge {
        /// Path.
        path: String,
        /// Found size.
        found: u64,
        /// Expected size.
        want: u64,
    },

    /// Unexpected EOF while copying.
    #[error("unexpected EOF copying {path}: expected {expected} bytes, got {got}")]
    UnexpectedEof {
        /// Path.
        path: String,
        /// Expected bytes.
        expected: u64,
        /// Got bytes.
        got: u64,
    },

    /// I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),

    /// GPT error.
    #[error(transparent)]
    Gpt(#[from] naedoko_gpt::GptError),

    /// QCOW2 error.
    #[error(transparent)]
    Qcow2(#[from] naedoko_qcow2::Qcow2Error),
}

/// Converts a UUID to GPT GUID bytes (mixed-endian).
pub fn uuid_to_guid_bytes(uuid: uuid::Uuid) -> [u8; 16] {
    let bytes = uuid.as_bytes();
    let mut out = [0u8; 16];
    out[0] = bytes[3];
    out[1] = bytes[2];
    out[2] = bytes[1];
    out[3] = bytes[0];
    out[4] = bytes[5];
    out[5] = bytes[4];
    out[6] = bytes[7];
    out[7] = bytes[6];
    out[8..16].copy_from_slice(&bytes[8..16]);
    out
}

/// BlockDevice wrapper for a file that is read via std::fs::File.
struct FileDevice {
    file: fs::File,
    size: u64,
}

impl FileDevice {
    /// Opens an existing file for reading.
    fn open(path: &Path) -> io::Result<Self> {
        let file = fs::File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { file, size })
    }

    /// Creates a device from an already-opened file and its logical size.
    fn from_file(file: fs::File, size: u64) -> Self {
        Self { file, size }
    }
}

impl BlockDevice for FileDevice {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        if end > self.size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("read of bytes {offset}..{end} lies past the end of the device"),
            ));
        }
        use std::io::{Read, Seek, SeekFrom};
        let mut file = &self.file;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        use std::io::{Seek, SeekFrom, Write};
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        if end > self.size {
            self.size = end;
        }
        Ok(())
    }
}

/// Copies a file at `src_path` into `dst` at `offset`.
fn copy_at(dst: &mut dyn BlockDevice, src_path: &Path, offset: u64) -> Result<(), DiskError> {
    let mut src = fs::File::open(src_path)?;
    let len = src.metadata()?.len();
    use std::io::Seek;
    src.seek(std::io::SeekFrom::Start(0))?;
    copy_at_from_reader(dst, &mut src, len, src_path, offset)
}

/// Copies `len` bytes from `src` into `dst` at `offset`.
///
/// `copy_at` delegates here after opening the file and statting its
/// length. The split exists so tests can drive the `remaining > 0`
/// failure path with a short reader; a regular file's `read` cannot
/// return early without a concurrent truncate race, so no deterministic
/// public `copy_at(Path)` seam exists (see test below).
fn copy_at_from_reader(
    dst: &mut dyn BlockDevice,
    src: &mut dyn io::Read,
    len: u64,
    src_path: &Path,
    offset: u64,
) -> Result<(), DiskError> {
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut off = offset;
    let mut remaining = len;
    while remaining > 0 {
        let to_read = std::cmp::min(buf.len() as u64, remaining) as usize;
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        dst.write_at(off, &buf[..n])?;
        off += n as u64;
        remaining -= n as u64;
    }
    if remaining > 0 {
        return Err(DiskError::UnexpectedEof {
            path: src_path.display().to_string(),
            expected: len,
            got: len - remaining,
        });
    }
    Ok(())
}

/// Returns the root partition size in bytes for a given disk size in GiB.
pub(crate) fn root_partition_bytes(disk_gib: i64) -> u64 {
    let total_bytes = disk_gib as u64 * 1024 * 1024 * 1024;
    total_bytes
        - naedoko_gpt::ESP_START_LBA * 512
        - naedoko_gpt::ESP_SIZE_SECTORS * 512
        - naedoko_gpt::BACKUP_SECTORS * 512
}

/// Assembles the raw GPT disk image at `raw_path` containing the ESP and root.
///
/// `root_type_guid` is the GPT type GUID for the root partition.
pub fn assemble_disk(
    raw_path: &Path,
    esp_path: &Path,
    root_path: &Path,
    disk_gib: i64,
    root_type_guid: [u8; 16],
    verbose: bool,
    w: &mut dyn io::Write,
) -> Result<(), DiskError> {
    let esp_size = fs::metadata(esp_path)?.len();
    let esp_expected = naedoko_gpt::ESP_SIZE_SECTORS * 512;
    if esp_size != esp_expected {
        return Err(DiskError::EspSize {
            path: esp_path.display().to_string(),
            found: esp_size,
            want: esp_expected,
        });
    }

    let root_size = fs::metadata(root_path)?.len();
    let total_bytes = disk_gib as u64 * 1024 * 1024 * 1024;
    let expected_root = root_partition_bytes(disk_gib);

    if root_size > expected_root {
        return Err(DiskError::RootTooLarge {
            path: root_path.display().to_string(),
            found: root_size,
            want: expected_root,
        });
    }
    if root_size < expected_root {
        // Pad the image to the exact partition size with zeros. Open with
        // read+write to match Go's O_RDWR before Truncate.
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root_path)?;
        file.set_len(expected_root)?;
    }

    if verbose {
        let _ = writeln!(
            w,
            "creating GPT disk {} (ESP {} MiB, root {} MiB)",
            raw_path.display(),
            esp_expected / 1024 / 1024,
            expected_root / 1024 / 1024
        );
    }

    // Create the raw disk.
    let mut raw = SparseFile::create(raw_path, total_bytes)?;

    let disk_guid = uuid_to_guid_bytes(uuid::Uuid::new_v4());
    let esp_guid = uuid_to_guid_bytes(uuid::Uuid::new_v4());
    let root_guid = uuid_to_guid_bytes(uuid::Uuid::new_v4());

    let layout = naedoko_gpt::DiskLayout {
        total_bytes,
        disk_guid,
        esp_guid,
        root_guid,
        root_type_guid,
        boot_guid: None,
    };

    naedoko_gpt::write_gpt(&mut raw, &layout)?;

    // Write the partition contents.
    let esp_offset = naedoko_gpt::ESP_START_LBA * 512;
    copy_at(&mut raw, esp_path, esp_offset)?;

    let root_start = (naedoko_gpt::ESP_START_LBA + naedoko_gpt::ESP_SIZE_SECTORS) * 512;
    copy_at(&mut raw, root_path, root_start)?;

    Ok(())
}

/// Converts a raw disk image to qcow2.
///
/// The conversion is atomic: it streams into a temporary file next to
/// `output_path` and moves it into place.
pub fn convert_to_qcow2(
    raw_path: &Path,
    output_path: &Path,
    virtual_size: u64,
    _verbose: bool,
    _w: &mut dyn io::Write,
) -> Result<(), DiskError> {
    let raw_file = FileDevice::open(raw_path)?;

    // Create temp file next to output.
    let out_dir = output_path.parent().unwrap_or_else(|| Path::new("."));
    let (tmp_path, tmp_file) = loop {
        let name = format!(".bootc-qcow2-{}", uuid::Uuid::new_v4());
        let candidate = out_dir.join(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(DiskError::Io(e)),
        }
    };
    let tmp_str = tmp_path.to_string_lossy().to_string();
    crate::cleanup::register(&tmp_str);

    // Ensure cleanup on failure via guard. Clearing `path` prevents removal
    // after a successful rename; unregistration is paired with the same guard
    // so there is no leaked guard and no double-remove.
    struct TmpGuard {
        path: Option<PathBuf>,
        strat: Option<String>,
    }
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            if let Some(p) = self.path.take() {
                let _ = fs::remove_file(&p);
            }
            if let Some(s) = self.strat.take() {
                crate::cleanup::unregister(&s);
            }
        }
    }
    let mut guard = TmpGuard {
        path: Some(tmp_path.clone()),
        strat: Some(tmp_str.clone()),
    };

    let mut dst = FileDevice::from_file(tmp_file, 0);

    let convert_result = naedoko_qcow2::write::convert_raw(
        &mut dst,
        &raw_file,
        virtual_size,
        naedoko_qcow2::DEFAULT_CLUSTER_BITS,
    );

    if let Err(e) = convert_result {
        return Err(DiskError::Qcow2(e));
    }

    // Set mode 0644.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = fs::Permissions::from_mode(0o644);
        fs::set_permissions(&tmp_path, perm)?;
    }

    // Close the file before rename (drop).
    drop(dst);
    if let Err(e) = fs::rename(&tmp_path, output_path) {
        return Err(DiskError::Io(e));
    }
    // Rename succeeded: clear the guard's file path so Drop does not remove
    // the destination, and unregister the staging path. Drop then no-ops.
    guard.path = None;
    if let Some(s) = guard.strat.take() {
        crate::cleanup::unregister(&s);
    }
    drop(guard);

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn copy_at_errors_on_short_read() {
        // No deterministic public `copy_at(Path)` seam can produce a short read:
        // it opens the file and stats the same handle (`File::open` + `metadata().len()`
        // on that handle), then reads that handle to EOF. Only a concurrent
        // truncate between `metadata` and the read loop could make `read` return
        // Ok(0) with `remaining > 0`, and the caller controls only the path.
        // `copy_at` delegates to `copy_at_from_reader` so the `remaining > 0`
        // branch is exercised without a race (minimal seam).
        struct ShortReader {
            data: Vec<u8>,
            pos: usize,
            limit: usize,
        }
        impl std::io::Read for ShortReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.limit {
                    return Ok(0);
                }
                let n = std::cmp::min(buf.len(), self.limit - self.pos);
                let avail = std::cmp::min(n, self.data.len() - self.pos);
                buf[..avail].copy_from_slice(&self.data[self.pos..self.pos + avail]);
                self.pos += avail;
                Ok(avail)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("src.bin");
        let mut short = ShortReader {
            data: b"hello world".to_vec(),
            pos: 0,
            limit: 11,
        };
        let mut dst = naedoko_testutil::InMemory::new(100).unwrap();
        // len 20 promised but reader delivers 11 then EOF -> copy_at_from_reader must error.
        let err = copy_at_from_reader(&mut dst, &mut short, 20, &src_path, 0).unwrap_err();
        match &err {
            DiskError::UnexpectedEof {
                expected,
                got,
                path,
                ..
            } => {
                assert_eq!(*expected, 20);
                assert_eq!(*got, 11);
                assert!(path.contains("src.bin"));
            }
            other => panic!("expected UnexpectedEof, got {other:?}"),
        }
        assert!(err.to_string().contains("unexpected EOF"));

        // Real file via public copy_at succeeds end-to-end.
        let real_src = tmp.path().join("real.bin");
        std::fs::write(&real_src, b"test data").unwrap();
        let mut dst2 = naedoko_testutil::InMemory::new(100).unwrap();
        copy_at(&mut dst2, &real_src, 0).unwrap();
        let mut out = vec![0u8; 9];
        dst2.read_at(0, &mut out).unwrap();
        assert_eq!(&out, b"test data");
    }
}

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
fn uuid_to_guid_bytes(uuid: uuid::Uuid) -> [u8; 16] {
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
fn copy_at(dst: &mut dyn BlockDevice, src_path: &Path, offset: u64) -> io::Result<()> {
    let mut src = fs::File::open(src_path)?;
    let len = src.metadata()?.len();
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut off = offset;
    let mut remaining = len;
    use std::io::{Read, Seek, SeekFrom};
    src.seek(SeekFrom::Start(0))?;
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
    Ok(())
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
    let expected_root = total_bytes
        - naedoko_gpt::ESP_START_LBA * 512
        - naedoko_gpt::ESP_SIZE_SECTORS * 512
        - naedoko_gpt::BACKUP_SECTORS * 512;

    if root_size > expected_root {
        return Err(DiskError::RootTooLarge {
            path: root_path.display().to_string(),
            found: root_size,
            want: expected_root,
        });
    }
    if root_size < expected_root {
        // Pad the image to the exact partition size with zeros.
        let file = fs::OpenOptions::new().write(true).open(root_path)?;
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

    // Ensure cleanup on failure via guard.
    struct TmpGuard {
        path: PathBuf,
        strat: String,
    }
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
            crate::cleanup::unregister(&self.strat);
        }
    }
    let guard = TmpGuard {
        path: tmp_path.clone(),
        strat: tmp_str.clone(),
    };

    // Wrap tmp file as SparseFile-like BlockDevice for qcow2 writer.
    // We need a BlockDevice that writes to the temp file.
    struct FileBlockDevice {
        file: fs::File,
        size: u64,
    }
    impl BlockDevice for FileBlockDevice {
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
                    "read past end",
                ));
            }
            use std::io::{Read, Seek, SeekFrom};
            let mut f = &self.file;
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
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

    // Truncate temp file to 0 and use as BlockDevice.
    let mut dst = FileBlockDevice {
        file: tmp_file,
        size: 0,
    };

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
    // Persist: rename temp to output.
    // Cancel guard's Drop removal by forgetting it after successful rename.
    if let Err(e) = fs::rename(&tmp_path, output_path) {
        return Err(DiskError::Io(e));
    }
    crate::cleanup::unregister(&tmp_str);
    // Prevent guard from removing the now-renamed file.
    std::mem::forget(guard);

    Ok(())
}

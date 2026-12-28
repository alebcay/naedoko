//! Repository writing.
//!
//! Writes a synthesized repository to a directory, mirroring
//! `internal/ostree/synth.go:396-442`.

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::decompress::OstreeError;
use crate::synth::{SynthBody, SynthRepo};

#[cfg(unix)]
static UMASK_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

/// Guard that clears the process umask for the duration of the write and
/// restores the previous value on drop.
///
/// On BSD/macOS the symlink mode inherits the umask (0755 with the default
/// 022), and an OSTree symlink object must read back as 0777. Linux always
/// reports 0777, so this only matters on the development hosts.
#[cfg(unix)]
struct UmaskGuard {
    old: libc::mode_t,
    _guard: std::sync::MutexGuard<'static, ()>,
}

#[cfg(unix)]
impl UmaskGuard {
    fn new() -> Self {
        let guard = UMASK_MUTEX
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: umask is process-wide; the mutex ensures exclusive access.
        let old = unsafe { libc::umask(0) };
        Self { old, _guard: guard }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.old);
        }
    }
}

#[cfg(not(unix))]
struct UmaskGuard;

#[cfg(not(unix))]
impl UmaskGuard {
    fn new() -> Self {
        Self
    }
}

#[cfg(unix)]
fn set_permissions(path: &Path, mode: u32) -> Result<(), OstreeError> {
    use std::os::unix::fs::PermissionsExt;
    let perm = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, perm).map_err(OstreeError::Io)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_permissions(_path: &Path, _mode: u32) -> Result<(), OstreeError> {
    Ok(())
}

#[cfg(unix)]
fn mkdir_all_with_mode(path: &Path, mode: u32) -> Result<(), OstreeError> {
    std::fs::create_dir_all(path).map_err(|e| OstreeError::Mkdir {
        path: path.display().to_string(),
        source: Box::new(OstreeError::Io(e)),
    })?;
    set_permissions(path, mode)?;
    Ok(())
}

#[cfg(not(unix))]
fn mkdir_all_with_mode(path: &Path, _mode: u32) -> Result<(), OstreeError> {
    std::fs::create_dir_all(path).map_err(|e| OstreeError::Mkdir {
        path: path.display().to_string(),
        source: Box::new(OstreeError::Io(e)),
    })?;
    Ok(())
}

impl SynthRepo {
    /// Writes objects/<xx>/<62>.<type>, refs/heads/default and the
    /// repository config into `dir`. Ownership is never set (an
    /// unprivileged process cannot chown); modes carry the object's
    /// recorded permission word including setuid/setgid/sticky.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created or an object
    /// cannot be written.
    pub fn write_repo(&self, dir: &Path) -> Result<(), OstreeError> {
        let _guard = UmaskGuard::new();

        for sub in ["refs/heads", "refs/remotes", "tmp", "extensions"] {
            let p = dir.join(sub);
            mkdir_all_with_mode(&p, 0o755)?;
        }

        let config_path = dir.join("config");
        let config_content = "[core]\nrepo_version=1\nmode=bare-split-xattrs\n";
        std::fs::write(&config_path, config_content.as_bytes()).map_err(|e| {
            OstreeError::WriteEntry {
                path: config_path.display().to_string(),
                source: Box::new(OstreeError::Io(e)),
            }
        })?;
        set_permissions(&config_path, 0o644)?;

        let ref_path = dir.join("refs/heads/default");
        let ref_content = format!("{}\n", self.commit);
        std::fs::write(&ref_path, ref_content.as_bytes()).map_err(|e| OstreeError::WriteEntry {
            path: ref_path.display().to_string(),
            source: Box::new(OstreeError::Io(e)),
        })?;
        set_permissions(&ref_path, 0o644)?;

        for obj in &self.objects {
            if obj.hash.len() < 2 {
                return Err(OstreeError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid hash {}", obj.hash),
                )));
            }
            let shard = dir.join("objects").join(&obj.hash[..2]);
            mkdir_all_with_mode(&shard, 0o755)?;

            let file_name = format!("{}{}", &obj.hash[2..], obj.kind.extension());
            let path = shard.join(file_name);

            match &obj.body {
                SynthBody::Symlink { target } => {
                    #[cfg(unix)]
                    {
                        let _ = std::fs::remove_file(&path);
                        std::os::unix::fs::symlink(target, &path).map_err(|e| {
                            OstreeError::WriteEntry {
                                path: path.display().to_string(),
                                source: Box::new(OstreeError::Io(e)),
                            }
                        })?;
                    }
                    #[cfg(not(unix))]
                    {
                        // Pipeline never calls write_repo on non-unix; this
                        // path is unreachable in practice. Return an error
                        // to make the behavior explicit.
                        return Err(OstreeError::WriteEntry {
                            path: path.display().to_string(),
                            source: Box::new(OstreeError::Io(std::io::Error::new(
                                std::io::ErrorKind::Other,
                                format!("symlink not supported on this platform: {}", target),
                            ))),
                        });
                    }
                }
                SynthBody::File { data, mode } => {
                    let _ = std::fs::remove_file(&path);
                    std::fs::write(&path, data.as_ref()).map_err(|e| OstreeError::WriteEntry {
                        path: path.display().to_string(),
                        source: Box::new(OstreeError::Io(e)),
                    })?;
                    set_permissions(&path, *mode & 0o7777)?;
                }
                SynthBody::Metadata(data) => {
                    let _ = std::fs::remove_file(&path);
                    std::fs::write(&path, data.as_ref()).map_err(|e| OstreeError::WriteEntry {
                        path: path.display().to_string(),
                        source: Box::new(OstreeError::Io(e)),
                    })?;
                    set_permissions(&path, 0o644)?;
                }
            }
        }

        Ok(())
    }
}

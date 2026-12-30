//! Repository writing.
//!
//! Writes a synthesized repository to a directory, mirroring
//! `internal/ostree/synth.go:396-442`.

use std::path::Path;
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};

use crate::OstreeError;
use crate::synth::{SynthBody, SynthRepo};

/// Process-wide mutex protecting the `umask` global.
///
/// Both `write_repo`'s internal `UmaskGuard` and the roundtrip test's
/// manual `umask(0o022)` probe must hold this same mutex for the entire
/// window: the test sets a nonzero umask before calling `write_repo`,
/// and `write_repo` clears it to 0 for the duration of the write. If
/// the two used separate mutexes, a concurrent `write_repo` in another
/// test thread could interleave with the test's manual umask manipulation
/// and corrupt the global state.
#[cfg(unix)]
static UMASK_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

// Both guards run one protocol against this counter: acquire raises
// the depth and locks the mutex only on the zero-to-one transition,
// drop lowers the depth and thereby releases the mutex at zero. Depth
// above zero means this thread already holds the mutex, so every
// nesting order (hold-hold, hold-write, write-hold) is deadlock-free.
#[cfg(unix)]
thread_local! {
    static UMASK_LOCK_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Raises the thread-local nesting depth and takes the process-wide
/// mutex when this thread did not already hold it.
#[cfg(unix)]
fn umask_lock_enter() -> Option<std::sync::MutexGuard<'static, ()>> {
    let depth = UMASK_LOCK_DEPTH.with(|c| c.get());
    let guard = (depth == 0).then(|| {
        UMASK_MUTEX
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    });
    UMASK_LOCK_DEPTH.with(|c| c.set(depth + 1));
    guard
}

/// Lowers the thread-local nesting depth.
#[cfg(unix)]
fn umask_lock_leave() {
    UMASK_LOCK_DEPTH.with(|c| c.set(c.get() - 1));
}

/// Guard that clears the process umask for the duration of the write and
/// restores the previous value on drop.
///
/// On BSD/macOS the symlink mode inherits the umask (0755 with the default
/// 022), and an OSTree symlink object must read back as 0777. Linux always
/// reports 0777, so this only matters on the development hosts.
#[cfg(unix)]
struct UmaskGuard {
    old: libc::mode_t,
    _guard: Option<std::sync::MutexGuard<'static, ()>>,
}

#[cfg(unix)]
impl UmaskGuard {
    fn new() -> Self {
        let _guard = umask_lock_enter();
        // SAFETY: umask is process-wide; this thread holds the mutex
        // (directly or through an outer guard) for the guard's life.
        let old = unsafe { libc::umask(0) };
        Self { old, _guard }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: see `new`.
        unsafe {
            libc::umask(self.old);
        }
        umask_lock_leave();
    }
}

/// Process-wide umask hold guard for tests that need to set a nonzero
/// umask before calling `write_repo`.
///
/// Holding this guard keeps the global umask window under the same
/// `UMASK_MUTEX` that `write_repo` uses, preventing a concurrent
/// `write_repo` from interleaving. Both guards share one nesting
/// protocol, so any acquisition order is safe.
///
/// Loader-store surface consumed by the crate's own oracle and
/// roundtrip suites.
#[cfg(unix)]
#[doc(hidden)]
pub struct UmaskHoldGuard {
    _guard: Option<std::sync::MutexGuard<'static, ()>>,
}

#[cfg(unix)]
impl UmaskHoldGuard {
    /// Acquires the process-wide umask mutex for manual umask
    /// manipulation in tests.
    ///
    /// Loader-store surface consumed by the crate's own oracle and
    /// roundtrip suites alongside [`UmaskHoldGuard`].
    #[doc(hidden)]
    pub fn acquire() -> Self {
        Self {
            _guard: umask_lock_enter(),
        }
    }
}

#[cfg(unix)]
impl Drop for UmaskHoldGuard {
    fn drop(&mut self) {
        umask_lock_leave();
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

/// Builds an [`OsString`] from raw hash bytes so shard and file names
/// can carry non-UTF-8 bytes exactly like Go's string slicing.
#[cfg(unix)]
fn os_bytes(bytes: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn os_bytes(bytes: &[u8]) -> std::ffi::OsString {
    String::from_utf8_lossy(bytes).into_owned().into()
}

#[cfg(unix)]
fn mkdir_all_with_mode(path: &Path, mode: u32) -> Result<(), OstreeError> {
    use std::os::unix::fs::DirBuilderExt;
    // DirBuilder applies the mode to every level it creates; Go's
    // os.MkdirAll does the same. Under the cleared umask the
    // intermediate directories must still read 0755, not 0777.
    std::fs::DirBuilder::new()
        .mode(mode)
        .recursive(true)
        .create(path)
        .map_err(|e| OstreeError::Mkdir {
            path: path.display().to_string(),
            source: Box::new(OstreeError::Io(e)),
        })?;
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
    /// Loader-store surface consumed by the crate's own oracle and
    /// roundtrip suites.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created or an object
    /// cannot be written.
    pub fn write_repo(&self, dir: &Path) -> Result<(), OstreeError> {
        let _guard = UmaskGuard::new();

        // `state` matches the `ostree init` repository shape: the bootc
        // layer import writes commitpartial transaction files there and
        // fails on a repository that lacks it. Found by the live
        // bootc upgrade/switch gate; the Go anchor shares the gap.
        for sub in ["refs/heads", "refs/remotes", "tmp", "extensions", "state"] {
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
            if !naedoko_util::is_hex_n_lower(&obj.hash, 64) {
                return Err(OstreeError::InvalidChecksum {
                    what: "object hash",
                });
            }
            // Hash is validated as 64-char ASCII hex above, so byte slicing
            // is safe and matches Go's o.Name[:2].
            let hash_bytes = obj.hash.as_bytes();
            let shard = dir.join("objects").join(os_bytes(&hash_bytes[..2]));
            mkdir_all_with_mode(&shard, 0o755)?;

            let mut file_name = hash_bytes[2..].to_vec();
            file_name.extend_from_slice(obj.kind.extension().as_bytes());
            let path = shard.join(os_bytes(&file_name));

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
                            source: Box::new(OstreeError::Io(std::io::Error::other(format!(
                                "symlink not supported on this platform: {}",
                                target
                            )))),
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::store::ObjectKind;
    use crate::synth::{SynthBody, SynthObject, SynthRepo};
    use std::sync::Arc;

    fn valid_hash() -> String {
        "a".repeat(64)
    }

    #[test]
    fn write_repo_rejects_traversal_hash() {
        let dir = tempfile::tempdir().unwrap();
        let repo = SynthRepo {
            objects: vec![SynthObject {
                hash: "../../evil".to_string(),
                kind: ObjectKind::File,
                uid: 0,
                gid: 0,
                body: SynthBody::File {
                    data: Arc::from(b"evil".as_slice()),
                    mode: 0o644,
                },
            }],
            commit: valid_hash(),
        };
        let err = repo.write_repo(dir.path()).unwrap_err();
        assert!(
            matches!(err, OstreeError::InvalidChecksum { .. }),
            "traversal hash must fail with InvalidChecksum, got {err:?}"
        );
        // Ensure no file was written outside dir.
        assert!(!dir.path().join("../../evil").exists());
    }

    #[test]
    fn write_repo_accepts_valid_hash() {
        let dir = tempfile::tempdir().unwrap();
        let repo = SynthRepo {
            objects: vec![SynthObject {
                hash: valid_hash(),
                kind: ObjectKind::File,
                uid: 0,
                gid: 0,
                body: SynthBody::File {
                    data: Arc::from(b"hello".as_slice()),
                    mode: 0o644,
                },
            }],
            commit: valid_hash(),
        };
        repo.write_repo(dir.path()).unwrap();
        let shard = dir.path().join("objects").join("aa");
        assert!(shard.exists(), "shard dir should exist");
        let obj_path = shard.join(format!(
            "{}{}",
            "a".repeat(62),
            ObjectKind::File.extension()
        ));
        assert!(obj_path.exists(), "object file should exist");
    }
}

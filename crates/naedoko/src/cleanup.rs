//! Staging cleanup registry and signal handling.
//!
//! The build stages multi-gigabyte intermediate images in a work
//! directory next to the output (`.bootc-offline-*` with `esp.img`,
//! `root.img`, `disk.raw`), and the image resolvers extract container
//! layers into temporary directories. Defers remove both on the normal
//! return, error and panic paths — but a `SIGINT`/`SIGTERM` kill skips
//! every defer, so an interrupted build used to leave the staging
//! directories behind.
//!
//! Each staging path registers at creation and unregisters when its
//! defer removes it. `install_signal_handlers` drains whatever remains
//! registered when `SIGINT`, `SIGHUP` or `SIGTERM` arrives, then exits
//! with the conventional `128+signal` status. Only `SIGKILL` cannot be
//! intercepted; that one case is the documented exception.

#![deny(missing_docs)]

use std::sync::{Mutex, MutexGuard, Once};

/// Global staging path registry, protected by a mutex.
static PATHS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Global child-process registry for the D1 seam, protected by a mutex.
static CHILDREN: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// Injectable exit function, set by `install_signal_handlers` and read by the signal thread.
static EXIT_FUNC: Mutex<Option<fn(i32)>> = Mutex::new(None);

/// Ensures handlers are installed once at process start.
static INSTALL_ONCE: Once = Once::new();

fn lock_poisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Registers a staging path for signal-time removal; empty paths ignored.
pub fn register(path: &str) {
    if path.is_empty() {
        return;
    }
    let mut guard = lock_poisoned(&PATHS);
    guard.push(path.to_string());
}

/// Unregisters a path its normal-path cleanup already removed; unknown names ignored.
pub fn unregister(path: &str) {
    let mut guard = lock_poisoned(&PATHS);
    if let Some(pos) = guard.iter().position(|p| p == path) {
        guard.remove(pos);
    }
}

/// Removes every registered path; errors swallowed. Drains the registry.
pub fn run() {
    let paths = {
        let mut guard = lock_poisoned(&PATHS);
        std::mem::take(&mut *guard)
    };
    for p in paths {
        // Distinguish files from directories so the qcow2 staging file
        // (registered by convert_to_qcow2) is removed correctly.
        if let Ok(md) = std::fs::symlink_metadata(&p) {
            if md.is_file() || md.is_symlink() {
                let _ = std::fs::remove_file(&p);
                continue;
            }
            if md.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
                continue;
            }
        }
        // Fallback: try both, errors swallowed per existing handling.
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_dir_all(&p);
    }
}

/// Registers a child process for signal-time killing.
///
/// The `oci-image` tool-save path calls this after `Command::spawn` and
/// `unregister_child` after the child completes. On signal the handler
/// kills every registered child before exiting.
pub fn register_child(pid: u32) {
    if pid == 0 {
        return;
    }
    let mut guard = lock_poisoned(&CHILDREN);
    guard.push(pid);
}

/// Unregisters a child process after it completes; unknown pids ignored.
pub fn unregister_child(pid: u32) {
    let mut guard = lock_poisoned(&CHILDREN);
    if let Some(pos) = guard.iter().position(|&p| p == pid) {
        guard.remove(pos);
    }
}

/// The child-kill seam the bin passes into the `oci-image` tool-save path.
///
/// After spawn the child is registered; on signal it is killed before the
/// process exit; on completion it is unregistered. This is the D1 seam
/// from `extract.go:280-295` with the bin owning signal handling.
pub struct Hook;

impl naedoko_oci_image::ChildHook for Hook {
    /// Called after the child is spawned, with its process id.
    fn on_spawn(&self, pid: u32) {
        register_child(pid);
    }

    /// Called after the child completes, with its process id.
    fn on_complete(&self, pid: u32) {
        unregister_child(pid);
    }
}

/// Kills every registered child process; errors swallowed. Drains the registry.
///
/// This does not `wait` for the child; the killed child becomes a zombie
/// orphan that is reaped by `init` after the process exits with `128+signal`,
/// matching Go's `process.Kill` which also does not wait.
#[cfg(unix)]
fn kill_registered_children() {
    let pids = {
        let mut guard = lock_poisoned(&CHILDREN);
        std::mem::take(&mut *guard)
    };
    for pid in pids {
        #[cfg(unix)]
        {
            // SAFETY: kill is async-signal-safe; ESRCH and other errors are swallowed.
            // Use SIGKILL to match Go's process.Kill behavior for the D1 seam.
            unsafe {
                let _ = libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
        }
    }
}

/// Installs `SIGINT`/`SIGHUP`/`SIGTERM` handlers that drain the registry and exit `128+signal`.
///
/// The `exit` function is injectable for tests; production code passes
/// `std::process::exit`. Handlers are installed once at process start,
/// before any staging directory exists. Only `SIGKILL` escapes, the
/// documented exception.
///
/// Test-shape divergence from Go `cleanup.go:55-62`: Go handles one
/// signal then exits; Rust loops via `Signals::forever()` and relies on
/// the injected shim to continue looping in tests where the shim does
/// not diverge.
pub fn install_signal_handlers(exit: fn(i32)) {
    {
        let mut guard = lock_poisoned(&EXIT_FUNC);
        *guard = Some(exit);
    }
    INSTALL_ONCE.call_once(|| {
        // Spawn the signal-handling thread. It lives for the process lifetime.
        std::thread::spawn(|| {
            #[cfg(unix)]
            {
                use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
                use signal_hook::iterator::Signals;

                let mut signals = match Signals::new([SIGINT, SIGHUP, SIGTERM]) {
                    Ok(s) => s,
                    Err(_) => return,
                };
                for sig in signals.forever() {
                    kill_registered_children();
                    run();
                    let code = 128 + sig;
                    let exit_fn = {
                        let guard = lock_poisoned(&EXIT_FUNC);
                        *guard
                    };
                    if let Some(f) = exit_fn {
                        f(code);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                // Signal-driven cleanup is unix-only: `signal_hook`'s
                // iterator module does not exist on Windows, and the
                // Windows console-event machinery has no consumer
                // contract here. Normal exits still drain the registry
                // through the Drop paths; only signal termination is
                // not covered on this platform.
            }
        });
    });
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::fs;
    use std::sync::Mutex;

    // Audit 2026-12-29: every test in this binary that touches the
    // PATHS registry holds CLEANUP_LOCK (this file and pipeline_entry.rs).
    static CLEANUP_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn cleanup_removes_file() {
        let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Drain any leftover from previous test in this process.
        super::run();
        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("temp.qcow2");
        fs::write(&file_path, b"data").unwrap();
        assert!(file_path.exists());
        // Exercise the qcow2 temp-file leak fix: register the file path and
        // drain via run(); the old remove_dir_all-only path failed with
        // ENOTDIR and leaked the file.
        super::register(file_path.to_str().unwrap());
        super::run();
        assert!(
            !file_path.exists(),
            "registered file should be removed via remove_file dispatch"
        );
    }

    #[test]
    fn cleanup_removes_dir() {
        let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        super::run();
        let tmp = tempfile::tempdir().unwrap();
        let dir_path = tmp.path().join("workdir");
        fs::create_dir(&dir_path).unwrap();
        fs::write(dir_path.join("file"), b"data").unwrap();
        assert!(dir_path.exists());
        super::register(dir_path.to_str().unwrap());
        super::run();
        assert!(
            !dir_path.exists(),
            "registered dir should be removed via remove_dir_all dispatch"
        );
    }
}

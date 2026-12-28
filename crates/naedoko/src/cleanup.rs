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

use std::sync::{Mutex, Once};

/// Global staging path registry, protected by a mutex.
static PATHS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Global child-process registry for the D1 seam, protected by a mutex.
static CHILDREN: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// Injectable exit function, set by `install_signal_handlers` and read by the signal thread.
static EXIT_FUNC: Mutex<Option<fn(i32)>> = Mutex::new(None);

/// Ensures handlers are installed once at process start.
static INSTALL_ONCE: Once = Once::new();

/// Registers a staging path for signal-time removal; empty paths ignored.
pub fn register(path: &str) {
    if path.is_empty() {
        return;
    }
    let mut guard = PATHS.lock().unwrap_or_else(|e| e.into_inner());
    guard.push(path.to_string());
}

/// Unregisters a path its normal-path cleanup already removed; unknown names ignored.
pub fn unregister(path: &str) {
    let mut guard = PATHS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = guard.iter().position(|p| p == path) {
        guard.remove(pos);
    }
}

/// Removes every registered path; errors swallowed. Drains the registry.
pub fn run() {
    let dirs = {
        let mut guard = PATHS.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    };
    for d in dirs {
        let _ = std::fs::remove_dir_all(&d);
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
    let mut guard = CHILDREN.lock().unwrap_or_else(|e| e.into_inner());
    guard.push(pid);
}

/// Unregisters a child process after it completes; unknown pids ignored.
pub fn unregister_child(pid: u32) {
    let mut guard = CHILDREN.lock().unwrap_or_else(|e| e.into_inner());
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
fn kill_registered_children() {
    let pids = {
        let mut guard = CHILDREN.lock().unwrap_or_else(|e| e.into_inner());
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
        let mut guard = EXIT_FUNC.lock().unwrap_or_else(|e| e.into_inner());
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
                        let guard = EXIT_FUNC.lock().unwrap_or_else(|e| e.into_inner());
                        *guard
                    };
                    if let Some(f) = exit_fn {
                        f(code);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                use signal_hook::consts::SIGINT;
                use signal_hook::iterator::Signals;

                let mut signals = match Signals::new([SIGINT]) {
                    Ok(s) => s,
                    Err(_) => return,
                };
                for sig in signals.forever() {
                    kill_registered_children();
                    run();
                    let code = 128 + sig;
                    let exit_fn = {
                        let guard = EXIT_FUNC.lock().unwrap_or_else(|e| e.into_inner());
                        *guard
                    };
                    if let Some(f) = exit_fn {
                        f(code);
                    }
                }
            }
        });
    });
}

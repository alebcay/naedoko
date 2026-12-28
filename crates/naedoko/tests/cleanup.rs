#![allow(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! Cleanup registry and signal handling tests, ported from
//! `internal/cleanup/cleanup_test.go` and `cleanup_unix_test.go`,
//! plus the D1 child-kill seam test.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Duration;

use naedoko::cleanup;

fn make_staging_unique() -> PathBuf {
    let base = std::env::temp_dir();
    let suffix = uuid::Uuid::new_v4().to_string();
    let dir = base.join(format!(".bootc-offline-test-{suffix}"));
    fs::create_dir_all(&dir).expect("create staging dir");
    fs::write(dir.join("root.img"), b"payload").expect("write payload");
    dir
}

#[test]
fn test_run_removes_registered_paths() {
    let dir = make_staging_unique();
    let dir_str = dir.to_string_lossy().to_string();
    cleanup::register(&dir_str);
    cleanup::run();
    assert!(!dir.exists(), "staging directory still exists: {dir:?}");
    // Idempotent: an empty registry is a no-op.
    cleanup::run();
}

#[test]
fn test_unregister_keeps_path() {
    let dir = make_staging_unique();
    let dir_str = dir.to_string_lossy().to_string();
    cleanup::register(&dir_str);
    cleanup::unregister(&dir_str);
    cleanup::run();
    assert!(
        dir.exists(),
        "unregistered path was removed anyway: {dir:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_run_ignores_missing_paths() {
    let base = std::env::temp_dir();
    let missing = base.join(format!("does-not-exist-{}", uuid::Uuid::new_v4()));
    cleanup::register(&missing.to_string_lossy());
    cleanup::run(); // must not panic
}

#[test]
fn test_register_ignores_empty_path() {
    cleanup::register("");
    cleanup::run(); // must not panic
}

// Serial guard for signal tests: signals are process-wide and the
// registry is global, so these tests must not run in parallel.
static SIGNAL_SERIAL: Mutex<()> = Mutex::new(());

// Shared sender for the shim exit function. Each signal test sets
// this before sending the signal, and the handler drains it.
static EXIT_SENDER: Mutex<Option<mpsc::Sender<i32>>> = Mutex::new(None);

fn exit_shim(code: i32) {
    if let Some(tx) = EXIT_SENDER.lock().expect("exit sender poisoned").take() {
        let _ = tx.send(code);
    }
}

#[cfg(unix)]
#[test]
fn test_handle_signal_cleans_up_and_returns_conventional_code() {
    let _serial = SIGNAL_SERIAL.lock().expect("serial poisoned");

    let dir = make_staging_unique();
    let dir_str = dir.to_string_lossy().to_string();
    cleanup::register(&dir_str);

    let (tx, rx) = mpsc::channel();
    *EXIT_SENDER.lock().expect("exit sender poisoned") = Some(tx);
    cleanup::install_signal_handlers(exit_shim);
    // Give the handler thread a moment to start.
    std::thread::sleep(Duration::from_millis(100));

    let pid = std::process::id();
    let ret = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    assert_eq!(ret, 0, "kill SIGTERM failed");

    let code = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("signal handler did not run for SIGTERM");
    assert_eq!(
        code,
        128 + libc::SIGTERM,
        "exit code for SIGTERM = {code}, want {}",
        128 + libc::SIGTERM
    );
    assert!(
        !dir.exists(),
        "staging directory not removed on signal: {dir:?}"
    );

    // Second part: SIGINT.
    let dir2 = make_staging_unique();
    let dir2_str = dir2.to_string_lossy().to_string();
    cleanup::register(&dir2_str);
    let (tx2, rx2) = mpsc::channel();
    *EXIT_SENDER.lock().expect("exit sender poisoned") = Some(tx2);
    cleanup::install_signal_handlers(exit_shim);
    std::thread::sleep(Duration::from_millis(100));
    let ret2 = unsafe { libc::kill(pid as i32, libc::SIGINT) };
    assert_eq!(ret2, 0, "kill SIGINT failed");
    let code2 = rx2
        .recv_timeout(Duration::from_secs(5))
        .expect("signal handler did not run for SIGINT");
    assert_eq!(
        code2,
        128 + libc::SIGINT,
        "exit code for SIGINT = {code2}, want {}",
        128 + libc::SIGINT
    );
    assert!(
        !dir2.exists(),
        "staging directory not removed on SIGINT: {dir2:?}"
    );
}

#[cfg(unix)]
#[test]
fn test_signal_cleanup_on_sigterm() {
    let _serial = SIGNAL_SERIAL.lock().expect("serial poisoned");

    let dir = make_staging_unique();
    let dir_str = dir.to_string_lossy().to_string();
    cleanup::register(&dir_str);

    let (tx, rx) = mpsc::channel();
    *EXIT_SENDER.lock().expect("exit sender poisoned") = Some(tx);
    cleanup::install_signal_handlers(exit_shim);
    std::thread::sleep(Duration::from_millis(100));

    let pid = std::process::id();
    let ret = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    assert_eq!(ret, 0, "kill SIGTERM failed: {ret}");

    let code = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("signal handler did not run");
    assert_eq!(
        code,
        128 + libc::SIGTERM,
        "exit code = {code}, want {}",
        128 + libc::SIGTERM
    );
    assert!(
        !dir.exists(),
        "staging directory not removed on signal: {dir:?}"
    );
}

#[cfg(unix)]
#[test]
fn test_child_killed_on_sigterm() {
    let _serial = SIGNAL_SERIAL.lock().expect("serial poisoned");

    // Fork a mock child that sleeps. The child is the test binary
    // (fork copy) that loops.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    let child_pid = pid as u32;
    cleanup::register_child(child_pid);

    let dir = make_staging_unique();
    let dir_str = dir.to_string_lossy().to_string();
    cleanup::register(&dir_str);

    let (tx, rx) = mpsc::channel();
    *EXIT_SENDER.lock().expect("exit sender poisoned") = Some(tx);
    cleanup::install_signal_handlers(exit_shim);
    std::thread::sleep(Duration::from_millis(100));

    let self_pid = std::process::id();
    let ret = unsafe { libc::kill(self_pid as i32, libc::SIGTERM) };
    assert_eq!(ret, 0, "kill self SIGTERM failed");

    let code = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("signal handler did not run for child-kill test");
    assert_eq!(
        code,
        128 + libc::SIGTERM,
        "exit code = {code}, want {}",
        128 + libc::SIGTERM
    );

    std::thread::sleep(Duration::from_millis(200));
    // Child should be terminated (zombie) after SIGKILL; waitpid with
    // WNOHANG reveals this even though kill(0) still returns 0 for a
    // zombie.
    let mut status = 0;
    let wait_ret = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    assert!(
        wait_ret == pid,
        "child {child_pid} still alive after SIGTERM handler, waitpid(WNOHANG) returned {wait_ret}, want {pid}"
    );
    // Reap the zombie.
    if wait_ret != pid {
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }
    }

    assert!(
        !dir.exists(),
        "staging directory not removed on signal with child: {dir:?}"
    );

    cleanup::unregister_child(child_pid);
}

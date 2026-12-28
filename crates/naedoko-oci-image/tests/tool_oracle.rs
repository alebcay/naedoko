#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Env-gated container-tool oracle for `resolve_image`.
//!
//! Pulls and resolves a small pinned image through the container tool,
//! following the failure-as-skip pattern of the sibling oracles
//! (`crates/naedoko-xfs/tests/oracle.rs`): absent tool or absent
//! environment reference skips, and an empty environment value skips
//! rather than fails. Set `NAEDOKO_OCI_IMAGE_REF` to a pinned small
//! image (e.g. `docker.io/library/alpine:latest`) to run this test.
//!
//! The local podman/docker store is shared with the owner's other
//! projects: the test never removes pre-existing images and prefers
//! leaving a pulled image in place over aggressive pruning.

use std::path::{Path, PathBuf};

// Serializes `naedoko-` temp-dir use with the sibling test binaries;
// same file lock as lifecycle.rs and oci_layout.rs.
static LEAK_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_file_path() -> std::path::PathBuf {
    std::env::temp_dir().join("naedoko-oci-image-lifecycle.lock")
}

struct LeakLockGuard {
    _mutex: std::sync::MutexGuard<'static, ()>,
    _file: std::fs::File,
}

fn leak_lock() -> LeakLockGuard {
    let mutex = LEAK_MUTEX.lock().unwrap();
    let path = lock_file_path();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.lock().unwrap();
    LeakLockGuard {
        _mutex: mutex,
        _file: file,
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

fn find_container_tool() -> Option<PathBuf> {
    find_in_path("podman").or_else(|| find_in_path("docker"))
}

#[test]
fn oracle_resolve_via_container_tool() {
    let image_ref = std::env::var("NAEDOKO_OCI_IMAGE_REF").unwrap_or_default();
    if image_ref.is_empty() {
        eprintln!(
            "SKIP: set NAEDOKO_OCI_IMAGE_REF to a pinned small image (e.g. docker.io/library/alpine:latest) to run this test"
        );
        return;
    }

    let tool = match find_container_tool() {
        Some(p) => p,
        None => {
            eprintln!("SKIP: podman or docker not found; install one to run this test");
            return;
        }
    };

    // Pull the image first; `save` alone requires a local copy. A pull
    // failure is a skip, not a failure, to avoid flakiness on network
    // or registry auth. The local store is shared, so we never remove
    // pre-existing images and prefer leaving the pulled image in place.
    let pull_output = match std::process::Command::new(&tool)
        .args(["pull", &image_ref])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIP: tool not found at {}: {e}", tool.display());
            return;
        }
        Err(e) => panic!("spawn {} pull: {e}", tool.display()),
    };
    if !pull_output.status.success() {
        let stdout = String::from_utf8_lossy(&pull_output.stdout);
        let stderr = String::from_utf8_lossy(&pull_output.stderr);
        let combined = format!("{stdout}{stderr}");
        eprintln!(
            "SKIP: pull {image_ref} via {} failed (status {}): {}",
            tool.display(),
            pull_output.status,
            combined.trim()
        );
        return;
    }

    // The resolve creates a long-lived `naedoko-` temp dir; hold the
    // leak lock across it so the lifecycle tests' before/after temp
    // snapshots stay exact. The guard outlives `ext`, so the temp dir
    // is removed before the lock releases.
    let _leak_guard = leak_lock();

    // Resolve through the library's dispatch; this exercises the single
    // permitted Command site in src/resolve.rs (podman/docker save).
    let ext = match naedoko_oci_image::resolve_image(&image_ref) {
        Ok(e) => e,
        Err(err) => panic!(
            "resolve_image({image_ref:?}) via {} failed: {err}",
            tool.display()
        ),
    };

    assert!(
        !ext.layer_paths.is_empty(),
        "oracle: no layers for {image_ref} via {}",
        tool.display()
    );
    assert!(
        !ext.canonical_ref.is_empty(),
        "oracle: canonical_ref empty for {image_ref} via {}",
        tool.display()
    );
    for p in &ext.layer_paths {
        assert!(
            Path::new(p).is_file(),
            "oracle: layer {} missing for {image_ref} via {}",
            p.display(),
            tool.display()
        );
        let md = std::fs::metadata(p).unwrap();
        assert!(
            md.len() > 0,
            "oracle: layer {} empty for {image_ref} via {}",
            p.display(),
            tool.display()
        );
    }
    assert!(
        !ext.manifest_json.is_empty(),
        "oracle: manifest_json empty for {image_ref} via {}",
        tool.display()
    );
    assert!(
        !ext.manifest_sha256.is_empty(),
        "oracle: manifest_sha256 empty for {image_ref} via {}",
        tool.display()
    );

    eprintln!(
        "oracle: resolve_image {image_ref} via {} ok {} layers canonical {}",
        tool.display(),
        ext.layer_paths.len(),
        ext.canonical_ref
    );
}

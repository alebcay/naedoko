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

pub mod support;

use std::path::{Path, PathBuf};

use support::leak_lock;

// This lookup intentionally diverges from src/resolve.rs's
// find_in_path: it omits the Unix exec-bit filter and the Windows
// PATHEXT rules, keeping the oracle's probe simple. A miss or a bad
// candidate makes the oracle skip, never fail, per the
// failure-as-skip contract; see src/resolve.rs for the production
// rule.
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

/// Pre-pulls `image_ref` through `tool`. Returns `None` when the
/// oracle must skip: a spawn failure of any kind (absent tool,
/// non-executable decoy, broken installation) or a failed pull, per
/// the failure-as-skip contract.
fn try_pull(tool: &Path, image_ref: &str) -> Option<std::process::Output> {
    match std::process::Command::new(tool)
        .args(["pull", image_ref])
        .output()
    {
        Ok(output) => {
            if output.status.success() {
                Some(output)
            } else {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let combined = format!("{stdout}{stderr}");
                eprintln!(
                    "SKIP: pull {image_ref} via {} failed (status {}): {}",
                    tool.display(),
                    output.status,
                    combined.trim()
                );
                None
            }
        }
        Err(err) => {
            eprintln!("SKIP: spawn {} pull: {err}", tool.display());
            None
        }
    }
}

#[test]
fn spawn_error_skips_instead_of_failing() {
    // A decoy non-executable docker placeholder makes the pull spawn
    // fail with PermissionDenied (the local lookup has no exec-bit
    // filter, a recorded divergence). The failure-as-skip contract
    // turns any spawn error into a skip, never a panic.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let docker = dir.path().join("docker");
        std::fs::write(&docker, b"not executable").unwrap();
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            try_pull(&docker, "docker.io/library/oracle-skip-probe:latest").is_none(),
            "spawn error must skip, not fail"
        );
    }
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

    // Pull the image first; `save` alone requires a local copy. The
    // local store is shared, so we never remove pre-existing images
    // and prefer leaving the pulled image in place. Every pull or
    // spawn failure is a skip, per the failure-as-skip contract.
    let Some(_pull_output) = try_pull(&tool, &image_ref) else {
        return;
    };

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

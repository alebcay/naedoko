#![allow(clippy::unwrap_used, clippy::expect_used)]
//! ukify oracle: build a UKI in a container and verify section extraction.
//!
//! This test builds a UKI with `ukify` inside a Fedora container (podman) and
//! asserts `naedoko-uki` extracts the same `.cmdline`/`.osrel` bytes that were
//! supplied. It is skip-if-absent: when podman or the container tools are not
//! available the test prints a skip message and passes.

use std::path::{Path, PathBuf};

fn podman_bin() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("podman");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(prefix).join("podman");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn run_ukify_build(tmp: &Path, podman: &Path) -> Option<PathBuf> {
    let cmdline = "composefs.digest=v1-sha512-12:deadbeef quiet splash";
    let osrel = "PRETTY_NAME=\"Test OS\"\nVERSION_ID=99\nID=test\n";

    // Write inputs to tmp.
    std::fs::write(tmp.join("linux"), b"linux-stub").unwrap();
    std::fs::write(tmp.join("initrd"), b"initrd-stub").unwrap();
    std::fs::write(tmp.join("os-release"), osrel).unwrap();
    std::fs::write(tmp.join("cmdline"), cmdline).unwrap();

    // ukify script: install needed packages, then build UKI.
    // Use fedora:41 which carries systemd-uki and systemd-boot stub.
    let script = r#"
set -e
dnf -y install systemd-boot systemd-ukify >/dev/null 2>&1 || dnf -y install systemd systemd-ukify >/dev/null 2>&1
STUB=""
for cand in /usr/lib/systemd/boot/efi/linuxx64.efi.stub /usr/lib/systemd/boot/efi/linuxaa64.efi.stub /usr/lib/systemd/boot/efi/systemd-bootx64.efi.stub /usr/lib/systemd/boot/efi/systemd-bootaa64.efi.stub /usr/lib/systemd/boot/efi/*.stub; do
  if [ -f "$cand" ]; then
    STUB="$cand"
    break
  fi
done
if [ -z "$STUB" ]; then
  echo "no stub found" >&2; exit 1
fi
echo "using stub: $STUB" >&2
ukify build --linux=/mnt/linux --initrd=/mnt/initrd --cmdline="@/mnt/cmdline" --os-release="@/mnt/os-release" --uname="6.11.0-test" --output=/mnt/uki.efi --stub="$STUB" --measure >/dev/null 2>&1 || ukify build --linux=/mnt/linux --initrd=/mnt/initrd --cmdline="@/mnt/cmdline" --os-release="@/mnt/os-release" --uname="6.11.0-test" --output=/mnt/uki.efi --stub="$STUB"
ls -lh /mnt/uki.efi
"#;

    let parent = tmp;
    let out = match std::process::Command::new(podman)
        .args([
            "run",
            "--rm",
            "--security-opt",
            "label=disable",
            "-v",
            &format!("{}:/mnt:rw", parent.display()),
            "quay.io/fedora/fedora:41",
            "sh",
            "-c",
            script,
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("skip: podman not found at {}: {e}", podman.display());
            return None;
        }
        Err(e) => panic!("spawn podman ukify: {e}"),
    };

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        // Podman image pull failures (125) or missing system tools are skips.
        if out.status.code() == Some(125)
            || stderr.contains("no stub found")
            || stderr.contains("dnf")
            || stderr.contains("image not known")
            || stderr.contains("unable to find image")
        {
            println!("skip: ukify container not available: stdout={stdout} stderr={stderr}");
            return None;
        }
        // Container was available but ukify build itself failed: hard failure.
        panic!(
            "ukify build failed {} stdout: {stdout} stderr: {stderr}",
            out.status
        );
    }

    let uki_path = tmp.join("uki.efi");
    if !uki_path.is_file() {
        panic!(
            "ukify succeeded but uki.efi not produced at {}",
            uki_path.display()
        );
    }
    Some(uki_path)
}

#[test]
fn ukify_oracle_extracts_sections() {
    let podman = match podman_bin() {
        Some(p) => p,
        None => {
            println!("skip: podman not found; install podman to run ukify oracle");
            return;
        }
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let uki_path = match run_ukify_build(tmp.path(), &podman) {
        Some(p) => p,
        None => return,
    };

    let bytes = std::fs::read(&uki_path).expect("read uki");
    let cmdline = naedoko_uki::get_cmdline(&bytes).unwrap_or_else(|e| panic!("get_cmdline: {e}"));
    let osrel = naedoko_uki::get_osrel(&bytes).unwrap_or_else(|e| panic!("get_osrel: {e}"));
    let uname = naedoko_uki::get_uname(&bytes).unwrap_or_else(|e| panic!("get_uname: {e}"));
    let label =
        naedoko_uki::get_boot_label(&bytes).unwrap_or_else(|e| panic!("get_boot_label: {e}"));

    // The inputs we supplied via the container script.
    assert_eq!(
        cmdline,
        "composefs.digest=v1-sha512-12:deadbeef quiet splash"
    );
    assert!(osrel.contains("PRETTY_NAME=\"Test OS\""));
    assert_eq!(uname, "6.11.0-test");
    assert_eq!(label, "Test OS 99");

    // Also verify raw bytes match.
    let raw = naedoko_uki::get_section(&bytes, ".cmdline").expect("raw cmdline");
    assert_eq!(raw, b"composefs.digest=v1-sha512-12:deadbeef quiet splash");
}

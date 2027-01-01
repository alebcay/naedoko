#!/bin/sh
# check-exec-command.sh — fail if process::Command appears outside the
# documented allowlist.
#
# Phase 7 hardening gate. The tool is pure Rust: no external processes are
# spawned at runtime, except the documented podman/docker "save"
# invocation used to pull registry images
# (crates/naedoko-oci-image/src/resolve.rs). Tests that feature-gate
# optional host tools must be listed here explicitly; every entry must
# carry a comment explaining why it exists. No new subprocess call sites
# may appear anywhere in crates/ outside the sanctioned production site
# and the skip-if-absent test tool checks.
# Rust allowlist. The Rust writer's external oracles: e2fsck -fn and
# debugfs rdump validate writer-built images where the tools exist,
# LookPath-free, skipped without the e2fsprogs tools; the crates
# themselves stay pure.
# crates/naedoko-ext4/tests/tools.rs: the Rust writer's external
# oracles (e2fsck -fn, debugfs rdump), LookPath-free, skipped without
# the e2fsprogs tools; the crate itself stays pure.
# crates/naedoko-qcow2/tests/oracle.rs: qemu-img check/info/convert
# oracle, skip-if-absent; the crate itself stays pure.
# crates/naedoko-fat/tests/oracle.rs: mtools mdir/mcopy and
# fsck_msdos/fsck.vfat oracle, skip-if-absent; the crate itself stays pure.
# crates/naedoko-compose-tests/tests/composed_disk.rs: qemu-img
# check/convert and mdir oracle, skip-if-absent; the crate itself stays pure.
# crates/naedoko-erofs/tests/oracle.rs: fsck.erofs oracle, skip-if-absent
# with NAEDOKO_EROFS_UTILS/PATH/podman discovery; the crate itself stays pure.
# crates/naedoko-xfs/tests/oracle.rs: xfs_repair -n and xfs_db oracles, skip-if-absent
# with NAEDOKO_XFSPROGS/PATH/podman discovery; the crate itself stays pure.
# crates/naedoko-oci-image/src/resolve.rs: podman/docker save for registry refs, the only permitted subprocess.
# crates/naedoko-oci-image/tests/tool_oracle.rs: env-gated podman/docker pull+save oracle, skip-if-absent; the crate itself stays pure (one Command in resolve.rs).
# crates/naedoko/tests/cleanup.rs: mock save child via self-exec (current_exe + NAEDOKO_CLEANUP_CHILD), the D1 seam test; gated, no new production subprocess.
# crates/naedoko/tests/e2e.rs: env-gated (UCORE_IMAGE/UCORE_IMAGE_REF) Phase 8c gate; streams the synthesized bare-split-xattrs repo tar into podman and runs the image's own ostree fsck/log/ls checks (five in-image validations), podman_available-guarded, skipped without podman.
# crates/naedoko/tests/pipeline_native.rs: fsck.erofs oracle for the native blob and ukify e2e oracle, skip-if-absent with NAEDOKO_EROFS_UTILS/PATH/podman discovery; the crate itself stays pure.
# crates/naedoko/tests/dumpfile.rs: bootc dumpfile oracle (podman image
# exists/run/cp/rm), skip-if-absent with PATH discovery; the crate itself
# stays pure (the podman save for image resolution runs through the
# sanctioned resolve.rs site).
# crates/naedoko-uki/tests/oracle.rs: ukify oracle, skip-if-absent podman fedora:41 build; the crate itself stays pure.
#
# Exits non-zero and prints every offending call site.
set -eu

rust_bad=$(grep -rnE 'std::process::Command|process::Command' --include='*.rs' crates/ \
	| grep -v -e '^crates/naedoko-ext4/tests/tools\.rs:' \
	          -e '^crates/naedoko-qcow2/tests/oracle\.rs:' \
	          -e '^crates/naedoko-fat/tests/oracle\.rs:' \
	          -e '^crates/naedoko-compose-tests/tests/composed_disk\.rs:' \
	          -e '^crates/naedoko-erofs/tests/oracle\.rs:' \
	          -e '^crates/naedoko-xfs/tests/oracle\.rs:' \
	          -e '^crates/naedoko-oci-image/src/resolve\.rs:' \
	          -e '^crates/naedoko-oci-image/tests/tool_oracle\.rs:' \
	          -e '^crates/naedoko/tests/cleanup\.rs:' \
	          -e '^crates/naedoko/tests/e2e\.rs:' \
	          -e '^crates/naedoko/tests/pipeline_native\.rs:' \
	          -e '^crates/naedoko/tests/dumpfile\.rs:' \
	          -e '^crates/naedoko-uki/tests/oracle\.rs:' \
|| true)

if [ -n "$rust_bad" ]; then
	echo "check-exec-command: unexpected process::Command call site(s):" >&2
	printf '%s\n' "$rust_bad" | sed 's/^/  /' >&2
	echo "the Rust crates must not spawn processes. If a call is intentional, add the file to the allowlist in hack/check-exec-command.sh with a comment." >&2
	exit 1
fi
echo "check-exec-command: OK"

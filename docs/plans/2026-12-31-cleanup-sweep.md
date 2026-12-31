# Cleanup sweep: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development or superpowers:executing-plans
> to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** clear the follow-ups recorded by the native boot partition
wave: the release-only test failure, the duplicated ext4 emission, the
compose assembly seam, the e2e parser fallback, the workflow cleanup
gaps, and the xfs variant of the native full-disk pin.

**Architecture:** six small, independent, behavior-preserving fixes.
Every pin that exists today must hold at the tip; the only
intentionally changed bytes are the new xfs pin and the tar entries of
one test fixture (which changes no pin).

**Tech Stack:** pure Rust; no new dependencies or subprocesses.

**Spec:** the recorded follow-ups in
`docs/plans/2026-12-27-rust-phase5.md` (native boot partition section)
and the whole-branch review notes of the wave.

**Status:** executed on the `cleanup/sweep` branch; every pin held
except the new xfs pin, which is new by design.

## Global Constraints

- Existing pins hold: ostree compose pin `26aec091…`, native compose
  pin `3a493d7b…`, ext4 golden writer digest, the three log lines,
  both staging-line forms, composefs digest `8ab1345f…`.
- Tests memory-backed; no new `std::process::Command`; no new
  dependencies; AGENTS.md gate set on the tip.

## Diagnosis record: the release-only failure (Task 1 basis)

`sysroot_composefs_deployment_via_erofs` fails only in release
because `repo_dst_from_archive`
(crates/naedoko/src/pipeline/sysroot.rs:144) accepts the short
`objects/` layer prefix only under
`#[cfg(any(test, debug_assertions))]`. Unit tests compile the lib with
`cfg(test)` so the seam exists for them in release, but integration
tests link the library without it, so the seam is absent and every
short-prefixed object is rejected: nothing stages, and the composefs
walk fails resolving the var-dummy object. The closure and the
checksums are profile-stable (verified by probe: the requested hash
`f0c71f…` is exactly the var/lib/dummy object checksum). Production
real-world tars carry full-prefix 110-byte object names as GNU
longname entries, which staging reads correctly via
`entry.path_bytes()` (sysroot.rs:287 documents this).

---

### Task 1: Make the composefs test production-real and drop the debug-only seam

**Files:**
- Modify: `crates/naedoko/tests/pipeline_sysroot.rs`
  (`write_composefs_layer`), `crates/naedoko/src/pipeline/sysroot.rs`
  (`repo_dst_from_archive`)

**Steps:**
- [x] Change `write_composefs_layer` to write full-prefix paths
  `sysroot/ostree/repo/objects/<shard>/<rest><ext>` via
  `tar::Builder::append_data` (which emits GNU longname entries for
  the 110-byte names), replacing `set_path`+`append`. Keep the
  symlink arm working (long name, short target). Update the comment:
  the full prefix exercises the longname path production documents.
- [x] Delete the `#[cfg(any(test, debug_assertions))]` short-prefix
  block from `repo_dst_from_archive` (now unused) and its mention in
  any doc comment.
- [x] Verify: `cargo test -p naedoko --test pipeline_sysroot` in BOTH
  debug and release; the target test passes in both; grep the
  workspace for other users of the short prefix against
  `repo_dst_from_archive` (the naedoko-ostree loader has its own
  ungated short-path acceptance and its own unit tests; leave it).
- [x] Commit: `fix(pipeline): stage full-prefix repo objects in the composefs test`

### Task 2: Share the ext4 emission loops

**Files:**
- Modify: `crates/naedoko/src/pipeline/emit.rs`
  (`write_ext4_image`, `write_boot_image_to_device_inner`)

**Steps:**
- [x] Extract the shared mkdir/file/symlink/hardlink emission into
  one inner helper taking `FormatParams`; both writers call it.
- [x] Replace the boot writer's `EmitError::Esp` reuse for hardlink
  errors with a fitting variant (add `EmitError::Boot` or use the
  existing generic error with a boot-prefixed context; match the
  crate's error style).
- [x] Verify: ext4 golden writer tests unchanged and green; the
  compose pins hold (root bytes identical); fmt/clippy.
- [x] Commit: `refactor(pipeline): share the ext4 emission loops`

### Task 3: Public assembly seam for the compose tests

**Files:**
- Modify: `crates/naedoko/src/pipeline/disk.rs`
  (`assemble_disk_with_layout`), `crates/naedoko-compose-tests/tests/composed_disk.rs`

**Steps:**
- [x] Make `assemble_disk_with_layout` `pub` (document it as the
  deterministic-GUID seam) or add a thin `pub` wrapper; drop the
  unused `_verbose`/`_w` if the signature allows.
- [x] Rewrite `build_native_full`'s manual GPT assembly and
  `build_full`'s (if it also hand-rolls) to call the seam with their
  deterministic layouts.
- [x] Verify: BOTH compose pins hold unchanged
  (`26aec091…`, `3a493d7b…`) — the assembly must produce identical
  bytes; two-build determinism stays.
- [x] Commit: `refactor(disk): expose the deterministic assembly seam`

### Task 4: Strict native GPT parsing in e2e

**Files:**
- Modify: `crates/naedoko/tests/e2e.rs`
  (`gpt_partitions_native_from_reader`)

**Steps:**
- [x] Remove the unreachable fallback branches (name==root,
  LBA-position guesses, boot_start==0) — match partitions strictly by
  GPT name as written by the writer.
- [x] Verify: `NAEDOKO_NATIVE_E2E=1 cargo test -p naedoko --test e2e
  e2e_native`; the plain tree path still green.
- [x] Commit: `test(e2e): parse the native GPT by partition name only`

### Task 5: Workflow cleanup completeness

**Files:**
- Modify: `.github/workflows/native-oracle.yml`

**Steps:**
- [x] Add `dumpe2fs.out` and `debugfs-bootuuid.err` to the layout
  step's `rm` and to the Clean up step's file list.
- [x] Gates: `actionlint -ignore SC2251`, `zizmor -q .`.
- [x] Commit: `ci(native-oracle): clean up the new scratch files`

### Task 6: Xfs variant of the native full-disk pin

**Files:**
- Modify: `crates/naedoko-compose-tests/tests/composed_disk.rs`

**Steps:**
- [x] Add `build_native_full_xfs` (xfs root, ext4 boot unchanged) and
  `composed_disk_native_xfs_is_deterministic_and_clean`: two builds
  byte-identical; pin `EXPECTED_QCOW2_SHA256_NATIVE_XFS` from the
  computed value; assert the three-partition GPT (boot stays ext4
  with label `boot`).
- [x] Verify: `cargo test -p naedoko-compose-tests` (all four tests:
  ostree ext4, native ext4, native xfs pin, determinism).
- [x] Commit: `test(compose-tests): pin the native xfs disk`

### Task 7: Docs and gates

- [x] Update the roadmap record: strike the completed follow-ups,
  record the Task 1 diagnosis (the `cfg(any(test, debug_assertions))`
  seam lesson) in the roadmap or troubleshooting doc where future
  test authors will find it.
- [x] Full gate set on the tip (fmt, clippy host + windows via CI,
  workspace test in debug AND release, deny, hack scripts,
  actionlint, zizmor).
- [x] Commit: `docs(plans): close the boot partition follow-ups`

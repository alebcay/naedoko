# Native follow-ups: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development or superpowers:executing-plans
> to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** clear the follow-ups recorded by the native review fixes:
lift the flatten two-pass memory cost, settle the images-symlink
labeling with bootc parity, and fold the four byte-pin-risky
consolidations behind the pin gates.

**Architecture:** two independent small fixes first, then the four
consolidations as behavior-preserving refactors whose only acceptable
output change is none: every pin that exists today must hold at every
task's tip.

**Tech Stack:** pure Rust; no new dependencies or subprocesses.

**Spec:** the follow-up sections of
`docs/plans/2026-12-31-native-review-fixes.md` and the roadmap record
of the review wave.

**Status:** executed. Task 1 re-pinned the native disks once more to
`0b60e1b2…` (ext4) and `6876cb55…` (xfs); Task 2 landed as
`46abf76`, Tasks 3 and 4 as `6c1596f` and `101a14c` with every pin
holding at both commits. Task 4 landed in a reshaped form: the
kernel sync became a collect/write split (what avoids the same-tree
aliasing) and the loader-entry params struct is `LoaderEntryParams`
rather than the `BlsParams` sketched in the step text.

## Global Constraints

- Pins hold at every commit: ostree `26aec091…`, composefs digest
  `8ab1345f…`, the ext4 golden writer digest, the three log lines,
  both staging-line forms. The native pins `c2621f07…`/`a2b333a1…`
  entering this wave were superseded by Task 1's label sweep.
- Tests memory-backed; no new `std::process::Command`; AGENTS.md gate
  set on the tip in debug AND release.

---

### Task 1: Label the composefs images symlinks

**Files:**
- Modify: `crates/naedoko/src/pipeline/label.rs`

**Steps:**
- [x] Extend the object-store sweep to cover `/composefs/images/**`
  (the `<128-hex>` symlinks) with `system_conf_t`, matching the
  objects sweep: the ostree labeler covers its refs-like surfaces, and
  an unlabeled symlink fails SELinux follow checks under enforcing
  domains that touch it (bootc's staging reads through it at upgrade
  time).
- [x] Re-pin the native ext4 and xfs compose pins; update any
  xattr-asserting test.
- [x] Commit: `fix(native): label the composefs images symlinks`

### Task 2: Re-open path-based layers per flatten pass

**Files:**
- Modify: `crates/naedoko-ostree/src/{flatten.rs,load.rs}`

**Steps:**
- [x] Give `LayerSource` a path form (`from_path` alongside the
  reader `new`), and make `apply_layer` build a per-pass reader from
  it: each pass opens the file fresh and gzip-sniffs, so no layer
  bytes are buffered for path sources. The reader form keeps the
  existing buffer-once behavior (fuzz surface; readers are single-shot).
  Extract the per-pass fold body so both source forms share it.
- [x] Production callers (`flatten_paths`, `load_object_store_paths`)
  take the path form; the pipeline passes layer paths throughout.
- [x] Add a test that a path-based layer with same-layer
  whiteout-after-content still keeps the content (the existing
  ordering tests cover the reader form; mirror one for the path form).
- [x] Commit: `perf(ostree): re-open path layers per flatten pass`

### Task 3: Fold the loader-entry writers

**Files:**
- Modify: `crates/naedoko/src/pipeline/boot.rs`

**Steps:**
- [x] Extract a parameterized helper from
  `write_loader_entries_tree` and `write_loader_entries_tree_native`
  (loader dirs, os-release, kver validation, kernel payload checks,
  grub.cfg/bootuuid.cfg/grubenv): a `BlsParams` struct carrying the
  title suffix, the payload path builder, and the options renderer.
  The emitted bytes must be identical; the pinned BLS strings in the
  tests and both staging-line pins are the gates.
- [x] Update the sysroot comment that documents the separation.
- [x] Commit: `refactor(boot): share the loader-entry writers`

### Task 4: Fold the sysroot native/ostree helpers

**Files:**
- Modify: `crates/naedoko/src/pipeline/sysroot.rs`

**Steps:**
- [x] Extract `sync_kernel_from_flat(tree, flat, kver, src_mod_dir,
  dst_boot_dir)` shared by the ostree and native kernel syncs.
- [x] Extract one filtered-subtree copier for the four manual
  loops (etc, var, efi, dtb) with the ensure-parents walk.
- [x] Extract one entries-staging loop for the repo and deployment
  match arms.
- [x] All pins hold; the separation comment at the former site is
  replaced by the helper's doc.
- [x] Commit: `refactor(sysroot): share the native and ostree staging helpers`

### Task 5: Docs and gates

- [x] Update the roadmap record: follow-ups cleared; note the images
  label decision and the flatten memory profile change.
- [x] Full gate set debug + release; whole-branch review; merge.

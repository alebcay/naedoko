# Digest parity with composefs-oci: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development or superpowers:executing-plans
> to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** make naedoko's composefs image reach byte parity with
composefs-oci, so a UKI sealed by `bootc container ukify` at image
build passes naedoko's digest gate at conversion and boots.

**Architecture:** the sealed digest that `bootc container ukify`
embeds covers the rootfs as composefs-oci serializes it: real per-file
mtimes, layer xattrs, and a transform that empties only `/boot`,
`/sysroot`, `/run` (normalized to `/usr`'s mtime). naedoko currently
writes mtime 0 everywhere, empties four more toplevels, and
policy-labels every node including symlinks. The wave plumbs mtime
through the native path only, matches the transform, aligns xattrs,
then converges the EROFS serialization against composefs-ctl until
the real-image gate passes.

**Tech Stack:** pure Rust; no new dependencies; composefs-oci
0.10.0 (crates.io) and composefs-ctl (container) as oracles; bootc
source at /tmp/bootc-src as the contract reference.

**Spec:** the 2026-12-31 UKI gate failure diagnosis (this
conversation), the bootc sealed-images doc
(docs/src/building/bootc-sealed-images.7.md in bootc-src), and the
ground-truth dumpfile /tmp/bootc-dump.txt (regenerable, recipe in
Task 1).

## Measured ground truth (ucore UKI image, 2026-12-31; corrected per the
## task 1 review — see docs/composefs-parity.md)

- Sealed digest (bootc): `5d31c18b` full hex
  `5d31c18bc0f8c3ace22c5ddfb4ac5cd1a875e91afbef71ae740eba09db3ba012d0d78999a96f7cd8851595406c951d1a3cdea4df5bb48f19e4e287d843cad112`
- naedoko computed: `cff30d65` full hex
  `cff30d650221280948cc2cff4d7496dc9a8a85f2e712adb058ffd7888bbfa12e3ced24bc2c95758ac55a7bb08c0effd1c20fd81e8286e2194039751d1e9044b4`
- bootc's dumpfile: 68328 lines. Columns: `path size mode nlink uid gid
  rdev mtime content fsverity-digest xattrs`; hardlink rows print mode
  `@120000` with the target in the content column; symlink rows print mode
  `120777` with the target in the content column.
- Real mtimes: tens of thousands of distinct values; hardlink rows sit at
  `0.0` (their targets carry the real mtime).
- Emptied dirs `/boot` `/sysroot` `/run` all carry `/usr`'s mtime
  (`1798243200.0` in this image).
- `/tmp` `/proc` `/sys` `/dev` keep their own mtimes
  (`1798772181.0`, `1797391597.0`) and are NOT emptied.
- xattrs: 64813 rows carry `security.selinux`; the 3515 rows without are
  exactly the hardlink rows (3509 under /usr, 6 under /etc). Every real
  node, including all 10098 symlinks, is labeled.
- naedoko's run labels 68334 nodes pre-commit-tree (6 more than the
  post-emptying 68328-row view — a measurement-stage artifact, not a
  shape divergence) and writes mtime 0 everywhere while emptying
  run,tmp,proc,sys,dev,boot,sysroot.

## Global Constraints

- Ostree/repoless pins hold byte-identically: `26aec091…`, the ext4
  golden writer digest, the three log lines, both staging-line
  forms. The mtime plumbing must stay out of the ostree and
  repoless emit paths (Node default zero; only the native flatten
  populates it).
- Native pins move deliberately and are re-pinned with recorded
  reasons: ext4 `0b60e1b2…`, xfs `6876cb55…`, composefs digest
  `8ab1345f…`, UKI qcow2 `7d2dc4f1…`.
- Acceptance: converting `localhost/ucore-hci-k3s-uki:stable`
  passes the UKI digest gate (sealed `5d31c18b…` == computed).
  Hardware boot (KVM) is the owner's test after that.
- Tests memory-backed; no new `std::process::Command` in
  production; container oracles are skip-if-absent test tool checks
  allowlisted in hack/check-exec-command.sh; AGENTS.md gate set on
  the tip in debug AND release, pinned toolchain via
  `PATH="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin:$PATH"`.
- Upstream claims are verified against sources with file:line
  citations (bootc-src, composefs-oci 0.10.0), never from memory.

## Review Focus

1. An image whose layers carry no xattrs at all: the digest view still
   carries policy-generated `security.selinux` on every node (only
   `security.capability` flows from layers; the selabel pass labels
   symlinks too). Test: Task 4.
2. Nanosecond mtimes: tar carries seconds+nanos; EROFS stores
   granularity per composefs-oci's encoding. No silent truncation.
   Test: Task 2.
3. An image with content in `/tmp`: it must survive the transform
   (bootc does not empty it). Test: Task 3.
4. Hardlink sets whose tar members disagree on mtime: the winner
   must be deterministic and match composefs-oci. Test: Task 2.
5. A second sealed image (not the ucore base): the gate must pass
   for it too, guarding against a ucore-specific accident. Test:
   Task 5's oracle cell gains a second fixture.

---

### Task 1: Parity spec and the dumpfile oracle

**Files:**
- Create: `docs/composefs-parity.md` (the serialization spec with
  citations), `crates/naedoko/tests/dumpfile.rs` (test-only dumpfile
  emitter + comparator), pinned synthetic fixture under
  `crates/naedoko/testdata/`
- Reference: `/tmp/bootc-dump.txt`, `/tmp/bootc-src`,
  composefs-oci 0.10.0 source fetched from crates.io

**Steps:**
- [ ] Fetch composefs-oci 0.10.0 (e.g.
  https://crates.io/api/v1/crates/composefs-oci/0.10.0/download) and
  document in `docs/composefs-parity.md`, with file:line citations:
  mtime encoding (fields, granularity), inode allocation order,
  directory entry ordering, xattr encoding and any filtering,
  hardlink/dedup behavior, superblock fields, compression settings.
- [ ] Answer the deploy-side labeling question with citations
  (bootc-src `crates/lib/src/podstorage.rs:259` `ensure_labeled`,
  `crates/lib/src/lsm.rs:475-641` `ensure_labeled_inner`,
  `crates/lib/src/install/completion.rs:323`,
  `crates/lib/src/bootc_composefs/repo.rs:291`): does the deployed
  composefs image carry layer xattrs as-is, or does bootc gap-fill
  unlabeled files (and symlinks) before writing it? Record the
  ruling in the doc; Task 4 implements it.
- [ ] Write the dumpfile emitter as test code: walk naedoko's staged
  commit tree and print the composefs dumpfile columns exactly as
  the ground truth formats them (mode `@120000` for symlinks,
  `path size mode nlink uid gid rdev mtime digest target xattrs`,
  mtime as `secs.nanos`). Skip-if-absent podman oracle: convert the
  local ucore image, emit naedoko's dump, and diff against a fresh
  `bootc container compute-composefs-digest --write-dumpfile-to`
  run (regeneration recipe: the dumper.Containerfile bind-mount
  build from the 2026-12-31 diagnosis, documented in the task
  report).
- [ ] Deliverable: the enumerated divergence list (the three known
  plus every new one the diff shows: uid/gid edges, nlink, tree
  shape, nanos). Each later task cites its items from this list.
- [ ] Commit: `docs(arch): add the composefs-oci parity spec`

### Task 2: Mtime plumbing through the native path

**Files:**
- Modify: `crates/naedoko-stage/src/lib.rs` (Node mtime fields),
  `crates/naedoko-ostree/src/{flatten.rs,load.rs}` (tar extraction),
  `crates/naedoko-erofs/src/render.rs` (emit),
  `crates/naedoko-erofs/src/digest.rs` (if the digest input changes
  shape), tests in each crate

**Interfaces:**
- Consumes: Task 1's serialization spec (exact EROFS timestamp
  encoding and granularity).
- Produces: `Node` carries mtime (seconds + nanoseconds, default
  zero so every existing constructor and the ostree/repoless paths
  are unchanged); the native flatten populates it from tar headers;
  the EROFS emitter writes it.

**Steps:**
- [ ] TDD: extraction test — a tar entry with mtime
  `1798243200.123456789` round-trips through flatten → stage →
  emit, read back by the naedoko-erofs reader with no truncation.
- [ ] TDD: hardlink test — two tar members hardlinked with
  different mtimes produce one deterministic node (document which
  wins and match composefs-oci).
- [ ] Implement the plumbing; default zero everywhere except the
  native flatten.
- [ ] Verify the ostree/repoless pins still hold (their paths must
  not see the change).
- [ ] Commit: `feat(erofs): carry real mtimes through the native path`

### Task 3: Transform parity

**Files:**
- Modify: `crates/naedoko/src/pipeline/store.rs`
  (`EXCLUDED_TOPLEVELS`, `commit_tree_with`)

**Steps:**
- [ ] TDD: a fixture with `/tmp/leftover` survives the commit tree.
- [ ] TDD: `/boot` `/sysroot` `/run` are emptied and carry `/usr`'s
  mtime; `/tmp` `/proc` `/sys` `/dev` keep their own mtimes and
  content.
- [ ] Change `EXCLUDED_TOPLEVELS` to `boot, sysroot, run`; add the
  `/usr`-mtime normalization to `commit_tree_with`; update the
  prior wave's comments (the wider list was recorded as a
  divergence — this reverses it deliberately).
- [ ] Correct the repoless test that asserted all 7 emptied
  toplevels (a Task 2-wave deferred minor).
- [ ] Commit: `fix(pipeline): match the composefs transform exactly`

### Task 4: Xattr parity

**Files:**
- Modify: `crates/naedoko/src/pipeline/store.rs` or
  `crates/naedoko-ostree/src/flatten.rs` (where labels enter the
  tree), per Task 1's ruling

**Steps:**
- [ ] Implement Task 1's labeling ruling (docs/composefs-parity.md):
  the layer-xattr allowlist keeps only `security.capability`;
  `security.selinux` is regenerated for every node from the image's
  policy (symlinks via the `l` file-type code, raw context bytes with
  no trailing NUL, label removed on a policy miss, all labels stripped
  when the image carries no policy); hardlink members whose labels
  disagree are split.
- [ ] TDD: `security.capability` passes through from layers;
  `security.selinux` is policy-generated on every node including
  symlinks; a policy miss removes the label; a no-policy image strips
  labels entirely; hardlink members with differing labels split.
- [ ] The BLS on-disk labels now come from the same ruling (the policy
  pass labels everything in practice; cite the ruling in a decision
  comment where the old layer-label passthrough is removed).
- [ ] Commit: `fix(native): carry layer xattrs into the composefs image`

### Task 5: EROFS serialization parity and digest convergence

**Files:**
- Modify: `crates/naedoko-erofs/src/render.rs` (and siblings as the
  byte-diff dictates), `crates/naedoko/tests/pipeline_native.rs`
  (the convergence oracle)

**Steps:**
- [ ] Byte-diff harness (skip-if-absent, allowlisted): build an
  EROFS from a dumpfile with composefs-ctl in a container; emit
  naedoko's image for the same tree; diff and fix every
  serialization divergence Task 1 listed (inode order, entry
  ordering, xattr packing, superblock, compression).
- [ ] Convergence loop on the local ucore image: convert, compare
  the gate's computed digest against the sealed `5d31c18b…`;
  iterate until they match. The gate passing on the real image is
  this task's test.
- [ ] The oracle cell gains the second sealed fixture (Review Focus
  item 5): a minimal synthetic sealed image with real mtimes and
  xattrs, pinned, run through the full gate.
- [ ] Commit: `fix(erofs): converge on the composefs-oci serialization`

### Task 6: Pins, oracles, docs, gates

**Steps:**
- [ ] Re-pin: native ext4, native xfs, composefs digest, UKI qcow2
  (all move; record why in the test comments and the roadmap).
  Ostree/repoless pins must still hold — if one moved, stop and
  investigate, do not re-pin it.
- [ ] Update the oracle workflow cells whose assertions depend on
  the changed digests; `actionlint -ignore SC2251`.
- [ ] Update docs/composefs-native.md (the parity section), docs/
  architecture.md (the mtime model), the roadmap wave record, and
  the stale `--help` text that still describes the BLS ESP as shim
  and GRUB2 (a recorded nit from the UKI wave).
- [ ] Full gate set debug AND release; whole-branch review; merge.
  The ucore gate pass is the local acceptance; the owner's KVM
  boot follows the merge.

## Open items the implementer verifies against upstream

- The exact EROFS timestamp fields and granularity (Task 1).
- Whether bootc's deploy gap-fills unlabeled files (Task 1 ruling).
- The hardlink mtime winner under tar semantics (Task 2).
- Whether any serialization divergence survives the metadata fixes
  (Task 5 discovers; the byte-diff harness decides).

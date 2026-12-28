# Rust rewrite, phase 5d: pipeline, CLI, wiring — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the `naedoko` binary crate: the fifteen-step offline bootable-image pipeline that composes every prior crate into a GPT + ESP + root-filesystem disk, the clap CLI with flag-for-flag compatibility, the signal-safe staging cleanup with the podman-save child-kill, and the workflow wiring that runs a Rust cell alongside the Go cell in the oracle, boot, and canary workflows.

**Architecture:** The Go tree in `internal/pipeline`, `internal/cli`, and `internal/cleanup` is the behavioral specification only; organization follows idiomatic Rust per the standing directive. The crate is a library plus a thin main: the library exposes `run_offline_bootable_fs` (the pipeline entry the e2e tests drive) and the CLI wraps it. The stage tree is the spine — image layers flatten or load into a store, the store synthesizes or is staged, the deployment checks out onto the tree, and the tree feeds the per-filesystem writer APIs (`ext4::write::Writer`, `xfs::write_image`, `Fat32Image`) and the disk assembly (`naedoko-gpt`, `naedoko-qcow2`). The staging directory is registered with a cleanup registry drained by signal handlers (signal-hook), and the podman-save child dies on signal through a cancellation seam the bin passes into `naedoko-oci-image`.

**Tech Stack:** the phase 1-5 workspace conventions; new workspace dependency `clap` (derive or builder API, implementer's choice within the pinned flag contract) and `signal-hook` (5d-only per the roadmap ruling). Existing: `uuid` (v4), `serde`/`serde_json`, `sha2`, `hex`, `tempfile` (dev), and every sibling crate. No new `std::process::Command` call sites beyond the one allowlisted `podman save`/`docker save` site in `naedoko-oci-image`; the pipeline itself spawns nothing.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 5 (domain and pipeline: "the Rust binary builds the pinned subject, and the oracle, boot and canary workflows are green against it"), phase 6 (cutover criteria — this phase reads the checklist green except repeated-run items), the crate architecture row for the `naedoko` bin, and the CLI ruling (flag-for-flag compatibility including the `--` terminator and exit codes; output wording free with one workflow adaptation). The roadmap `docs/plans/2026-12-27-rust-phase5.md` carries the 5d outline, all prior corrections, and the signal-time child-kill item this plan implements.

## Global Constraints

- The standing directive: the Go tree anchors **behavior**. Organization, data structures, and algorithms are idiomatic Rust. Divergences are rustdoc'd and recorded in the roadmap corrections.
- Behavioral references: `internal/pipeline/offline_build.go` (the 15-step build, 1,414 lines), `internal/pipeline/offline_materialize.go`, `internal/pipeline/offline_disk.go`, `internal/pipeline/repoless.go`, `internal/cli/cli.go`, `internal/cleanup/cleanup.go`. Consumer contracts of the fixed sibling crates (post-5b/5c waves, main at the merge base): `naedoko-oci-image` (`resolve_image` → owned-`TempDir` `Extraction`, `Backend` with `NotBootcReason`), `naedoko-ostree` (`OstreeError` in lib.rs with `VisitDir`/`VisitEntry` variants; `WalkEntry` paths carry verbatim names and MUST route through `stage::normalize` at every tree insertion — the recorded 5d contract), `naedoko-stage`, `naedoko-selinux`, `naedoko-seed`.
- CLI contract, frozen from `cli.go`: flags `-h`/`--help`, `-v`/`--verbose`, `--ver`/`--version`, `--disk-size=N` (integer 2..4096 GiB; `10`, `10gib`, `10g` accepted case-insensitively; parse-time validation), `--filesystem=ext4|xfs|btrfs` (btrfs accepted at parse, rejected at run with the not-implemented error), `--seed=<path>` or `--seed <path>`, `--node=<name>` or `--node <name>` (`--node` requires `--seed`), the `--` terminator (everything after is positional), everything else positional, exactly 2 positionals (image ref, output path). Exit codes: 0 success, 1 build failure, 2 usage error. `Version` const equivalent to Go's `0.1.0-dev`. Seed manifest loads and the machine selects BEFORE build (usage errors). Signal handlers install FIRST, before parsing. The parser is clap; the flag semantics match `cli_test.go` case-for-case.
- Log lines, per ruling 2 (wording free, workflows adapt once): the two extraction lines stay byte-identical to Go so the workflow `sed`/`grep` expressions carry over unchanged — `root filesystem UUID <uuid>` (verbose) and `staged deployment for commit <64hex> (kernel <kver>).` (verbose), plus the unconditional final line `created <path> (<N> GiB; bootable; offline; filesystem <fs>)`. The workflows' build steps switch from `go build` to `cargo build --release` on the runner (no artifact plumbing; the Linux cells run the binary, the Windows pipeline tests skip as in the Go tree).
- Staging lifecycle, frozen from `offline_build.go:90-106` and `cleanup.go`: the work directory is `.bootc-offline-*` created NEXT TO THE OUTPUT (not the system temp dir — this is distinct from the 5b extraction prefix), registered with the cleanup registry at creation, removed on return/error/panic via Drop, and drained by the SIGINT/SIGHUP/SIGTERM handler which exits 128+signal. `BCB_KEEP_WORK` set (any value) keeps the work dir and prints `keeping work dir <path>`. Only SIGKILL escapes, the documented exception.
- D1 child-kill, frozen from `extract.go:280-295` and the roadmap item: the podman/docker save child dies on SIGINT/SIGTERM before the process exit. Seam: the bin owns signal handling; `naedoko-oci-image`'s tool-save path accepts a cancellation hook the bin wires to signal-hook (spawn → register the child → kill on signal → unregister on completion). Exact hook shape left to the implementer within a named trait or callback; no signal code lives inside the sibling crate.
- The 15-step build order, frozen from `offline_build.go:431-758` (steps 0-5) and `:620-758` (steps 6-15): backend detect → store load or synthesize → reachability closure → commit selection (label wins, else newest; repoless uses its single synthesized commit) → deployment merge commit for repo-backed → deployment support dirs → repo staging from layers with closure pruning + chunk-layer refs → repository object xattrs → checkout from the commit (repo-backed) or the EROFS artifact (composefs) → `/etc` seeded from `/usr/etc` → stateroot `/var` → kernel version (`ostree.linux` label, else detected) → kernel sync to `/boot` → BLS entries → boot symlinks and refs → `.origin` → `.bootc-aleph.json` → bootc storage skeleton → sysroot labels → the `.ostree.cfs` EROFS emission.
- Disk output, frozen from `offline_disk.go` and `offline_bootable.go`: layout constants from `naedoko-gpt` (`ESP_START_LBA`=2048, ESP 512 MiB, `BACKUP_SECTORS`=33, root start = ESP end); the root image is padded by truncate to the exact partition size so the GPT partition and the filesystem agree; random partition GUIDs per build; the protective MBR; atomic raw→qcow2 through `naedoko_qcow2::write::convert_raw`; the root partition type from arch+kernel (`rootPartitionType`).
- Env-gated e2e ports keep failure-as-skip: `PHASE5_IMAGE`, `PHASE5_SOURCE_TAR`, `PHASE5B_IMAGE`, `UCORE_IMAGE`, `UCORE_IMAGE_REF`, `UCORE_DISK_GIB`, `UCORE_OUT`, `FEDORA_REG_NEW_RAW`, `FEDORA_REG_OLD_RAW`, `BCB_KEEP_WORK`.
- Workspace conventions: ordered collections only; overflow checks on; clippy `unwrap_used`/`expect_used` denied outside tests; `missing_docs` denied on public items; rustdoc on everything public; conventional commits; never amend; no push; nothing under `.superpowers/` committed.
- Gate set per task and per merge: `cargo test --workspace` (raised timeout ~600s; the deep synth pin costs ~33s in debug), `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check` (new deps enter the audit), the three `hack/check-*.sh` gates, `gofmt -l .`, `go vet ./...`, `go test -short ./...`. Run them; do not report them from memory.

## Review Focus

1. The extraction contract: one verbose build run must emit the UUID line, the commit/kernel line, and the final line; the three workflows' sed/grep forms must match byte-for-byte. Pinned by the workflow wiring task's extraction checks.
2. Staging hygiene: every exit path (error, panic, signal) removes the work dir unless `BCB_KEEP_WORK`; the child-kill fires before the exit. Pinned by the cleanup tests and the signal tests.
3. Boot-critical file contents: BLS entries, boot symlinks, refs, `.origin`, `.bootc-aleph.json`, the storage skeleton, and the `.ostree.cfs` emission are byte contracts against the Go anchor — a wrong BLS `options` line breaks the boot cell, not a unit test. Pinned by the ported offline_build tests and the boot workflow cell.
4. Backend dispatch parity: composefs images read the deployment from the EROFS artifact with contents resolved against the staged repository; repo-backed images check out through the walk; repoless images synthesize. A wrong dispatch builds the wrong disk silently. Pinned by the dispatch tests and the e2e cells.
5. Disk geometry: ESP start 2048, ESP size, root start, the exact-partition-size padding, and the qcow2 conversion — the canary sfdisk assertions pin these. A geometry drift fails the boot cell at boot time, not build time. Pinned by the canary static contract tests.

---

### Task 1: bin crate scaffold and the CLI

**Files:**
- Create: `crates/naedoko/Cargo.toml`, `crates/naedoko/src/lib.rs` (library: version const, pipeline re-exports), `crates/naedoko/src/cli.rs`, `crates/naedoko/tests/cli.rs`
- Modify: the workspace `Cargo.toml` (`clap` in `[workspace.dependencies]`, the crate joins `members` via the glob)

**Interfaces:**
- Consumes: `naedoko-seed` (manifest load + machine select), task 2's cleanup module, task 3's pipeline entry (stubbed to an error until task 3).
- Produces:

```rust
pub const VERSION: &str = "0.1.0-dev";
/// Runs the command line and returns the process exit code (0/1/2).
pub fn run(prog: &str, args: &[String], stdout: &mut impl std::io::Write, stderr: &mut impl std::io::Write) -> i32;
```

Behavior pins from `cli.go`: the exact flag table, the disk-size parser (trim, lowercase, `gib`/`g` suffixes, integer, 2..4096), the filesystem validation (parse accepts ext4/xfs/btrfs; the pipeline rejects btrfs with the not-implemented error naming ext4/xfs), seed loading and machine selection before any build work (a bad manifest or missing node is exit 2), exactly two positionals, unknown options error at exit 2, defaults (10 GiB, ext4). Clap must reproduce Go's parse quirks: `--seed path` rejects a missing or option-looking value; `--` makes everything after positional; a lone `-` is positional.

- [ ] **Step 1: Write the failing tests** — ports of `cli_test.go` (all cases: flags, defaults, the parse-error table, exit codes, the version/help text, the seed selection errors).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the scaffold and CLI.** The pipeline call site returns exit 1 with `Error: <err>` on failure; usage errors print `Error: ...` plus usage to stderr at exit 2.
- [ ] **Step 4: Tests green; crate joins the workspace; full gate set.**
- [ ] **Step 5: Commit** — `feat(cli): add the binary crate scaffold and the CLI`

### Task 2: cleanup registry, signal handling, the child-kill seam

**Files:**
- Create: `crates/naedoko/src/cleanup.rs`, `crates/naedoko/tests/cleanup.rs`
- Modify: `crates/naedoko-oci-image/src/resolve.rs` (the cancellation seam on the tool-save path), `hack/check-exec-command.sh` ONLY if the seam's shape touches the allowlisted site's detection (it must not add call sites)

**Interfaces:**
- Consumes: signal-hook (new dep); the oci-image tool-save path.
- Produces:

```rust
/// Registers a staging path for signal-time removal; empty paths ignored.
pub fn register(path: &str);
/// Unregisters a path its normal-path cleanup already removed; unknown names ignored.
pub fn unregister(path: &str);
/// Removes every registered path; errors swallowed. Drains the registry.
pub fn run();
/// Installs SIGINT/SIGHUP/SIGTERM handlers that drain the registry and exit 128+signal.
pub fn install_signal_handlers(exit: fn(i32));
/// The child-kill seam the bin passes into the oci-image tool-save path: after spawn the
/// child is registered; on signal it is killed before the process exit; on completion it
/// is unregistered. Exact trait/callback shape per the implementer, named here.
```

Behavior pins from `cleanup.go`: register/unregister/run semantics (missing paths ignored, errors swallowed), the conventional 128+signal exit, SIGKILL the documented exception, handlers installed once at process start before any staging exists, the injectable exit for tests. D1 pins from `extract.go:280-295`: the child dies on SIGINT/SIGTERM before the exit; an orphaned save process is the failure mode this removes.

- [ ] **Step 1: Write the failing tests** — ports of `cleanup_test.go` and `cleanup_unix_test.go` (registry semantics, signal drain with the conventional code via the injected exit, the SIGTERM test), plus a child-kill test: spawn a mock save child (a test binary that sleeps), send SIGTERM, assert the child died before the exit.
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the cleanup module, wire signal-hook, add the oci-image seam.**
- [ ] **Step 4: Tests green; full gate set** (the exec-purity gate must still pass with the seam).
- [ ] **Step 5: Commit** — `feat(cli): add the staging cleanup and the signal-time child kill`

### Task 3: the pipeline entry and the disk assembly

**Files:**
- Create: `crates/naedoko/src/pipeline/mod.rs`, `crates/naedoko/src/pipeline/disk.rs`
- Test: `crates/naedoko/tests/pipeline_entry.rs`

**Interfaces:**
- Consumes: `naedoko-oci-image::resolve_image`, task 1's CLI call shape, task 2's cleanup, task 4's tree builder (stubbed), the format crates.
- Produces:

```rust
/// The pipeline entry: image ref → qcow2 at the output path. verbose log lines go to
/// the writer; warnings always print. The offline (in-memory) tree build is the only mode.
pub fn run_offline_bootable_fs(image_ref: &str, output_path: &Path, disk_gib: i64, filesystem: &str, seed_spec: Option<&SeedSpec>, verbose: bool, w: &mut impl std::io::Write) -> Result<(), PipelineError>;
pub struct PipelineError { /* named variants mapping to the CLI's exit-1 rendering; usage-class errors surface at parse time */ }
```

Behavior pins from `offline_build.go:64-184` and `offline_disk.go`: disk ≥ 2 and filesystem validation (btrfs not-implemented error naming the doc reference), image resolution, the work dir `.bootc-offline-*` next to the output with the register/Drop/BCB_KEEP_WORK lifecycle, the up-front root UUID (uuid v4) with its verbose line, the tree-build dispatch, seeding (task 6 consumes), the ESP build from the tree's EFI payloads, the root-filesystem write at the exact partition size, the GPT assembly (random partition GUIDs, root partition type by arch+kernel, protective MBR, root padded by truncate to the exact partition size), and the raw→qcow2 conversion; the final unconditional line. The two extraction lines print where Go prints them.

- [ ] **Step 1: Write the failing tests** — ports of `offline_disk_test.go` (assemble + convert + the padding rule) and the entry-validation cases from `offline_build_test.go` that don't need a real image (disk-size floor, btrfs rejection, work-dir creation and removal incl. BCB_KEEP_WORK).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the entry and disk modules** with the tree-build call stubbed to `PipelineError::NotImplemented` (task 4 replaces it).
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(pipeline): add the build entry and the disk assembly`

### Task 4: store assembly — detect, load or synthesize, closure, commit selection

**Files:**
- Create: `crates/naedoko/src/pipeline/store.rs`
- Test: `crates/naedoko/tests/pipeline_store.rs`

**Interfaces:**
- Consumes: `naedoko-oci-image::{resolve_image's Extraction, Backend, detect}`, `naedoko-ostree::{load_object_store_paths, collect_closure, select_commit, synthesize_repo, ObjectStore}`, task 5's sysroot assembly (stubbed), the seed crate's labels flow.
- Produces:

```rust
/// The assembled store plus the metadata the later steps need: the selected commit, the
/// merge-commit bytes (repo-backed), the kernel version source, the config labels and
/// architecture, the canonical ref and manifest digest.
pub struct OfflineImageMeta { /* commit, kernel, labels, arch, manifest_sha256, canonical_ref, rootfs_uuid inputs */ }
pub fn build_offline_tree_from_layers(extraction: &Extraction, meta_inputs: &MetaInputs, verbose: bool, w: &mut impl std::io::Write) -> Result<(naedoko_stage::Tree, OfflineImageMeta), PipelineError>;
```

Behavior pins from `offline_build.go:289-429, 431-620`: `repoless_commit_meta` from the config/manifest/labels (version, manifest digest, manifest JSON, image config, timestamp semantics — nonzero per the rpm-ostree constraint recorded in `repoless.go:65-72`), `warn_derived_layers`, `repo_backed_merge_commit` (the deployment commit carries the bootc management keys; the merge commit synthesis with the stamped metadata), the dispatch: `Backend::Repoless` → flatten (the 5c flattener) → the repoless commit-tree semantics from `repoless.go` (etc remap, excluded toplevels, fstab injection, labeling via the selinux matcher) → `synthesize_repo`; repo-backed → `load_object_store_paths` → `collect_closure` → label-or-newest selection → the merge commit → store insertion. The closure log lines (`repository closure: N of M objects kept`) and the objects summary line print where Go prints them.

- [ ] **Step 1: Write the failing tests** — ports of the store-assembly unit tests from `offline_build_test.go` (config labels, architecture, repoless commit meta, merge-commit metadata keys) and the repoless tree-semantics tests from `repoless_test.go` that don't need an image (etc remap, excluded toplevels, the fstab injection, the commit-tree shape).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the store module** wiring the sibling crates; the sysroot assembly call is stubbed until task 5.
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(pipeline): assemble the object store and select the commit`

### Task 5: sysroot assembly — repo staging, checkout, /etc seeding, kernel

**Files:**
- Create: `crates/naedoko/src/pipeline/sysroot.rs`, `crates/naedoko/src/pipeline/materialize.rs`
- Test: `crates/naedoko/tests/pipeline_sysroot.rs`

**Interfaces:**
- Consumes: task 4's meta, `naedoko-ostree::{walk_commit, StoreSource, parse_xattrs_link, ObjectSource}`, `naedoko-stage`, `naedoko-seed`.
- Produces: the deployment tree plus the kernel version, consumed by task 6.

Behavior pins from `offline_build.go:528-758, 758-889, 899-1081, 1146-1179` and `offline_materialize.go`: the deployment support dirs (`/ostree/deploy/default/{deploy,backing,var}`), repo staging from layers with the closure pruning (`stage_repo_from_layer` — the shard-dir scan, the keep set, the object-hash-from-path rule), the chunk-layer refs (`stage_chunk_layer_refs` — the digest interop), the repository object xattrs attach, the checkout through the walk (`build_from_commit` with the xattrs cache — every `WalkEntry` path routes through `stage::normalize` per the recorded 5d contract), the composefs branch reading the deployment from the EROFS artifact with contents resolved against the staged repository, `/etc` seeded from `/usr/etc` (the deployment `/etc` must not share inodes with the repository objects — the hardlink-break note at `offline_build.go:616-620`), the stateroot `/var` population, the kernel version selection (`ostree.linux` label, else detected from `/lib/modules`), the kernel sync into `/boot` (including the module-version dirs).

- [ ] **Step 1: Write the failing tests** — ports of the sysroot-stage unit tests from `offline_build_test.go` and `seed_pipeline_test.go` (the /etc seeding, the var population, the kernel sync with the module dirs), using in-memory fixtures from the existing crates' test supports.
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the sysroot and materialize modules.**
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(pipeline): stage the repository and check out the deployment`

### Task 6: boot and sysroot tail — BLS, symlinks, refs, origin, aleph, labels, composefs

**Files:**
- Create: `crates/naedoko/src/pipeline/boot.rs`, `crates/naedoko/src/pipeline/label.rs`
- Test: `crates/naedoko/tests/pipeline_boot.rs`

**Interfaces:**
- Consumes: task 5's deployment tree and kernel version, `naedoko-selinux` (the sysroot labels), `naedoko-erofs` (the `.ostree.cfs` emission), `naedoko-fat` (the ESP files from the tree).

Behavior pins from `offline_build.go:1082-1383`: the ESP payload extraction from the tree (`esp_files_from_tree`), the BLS entry (`write_loader_entries_tree` — the options line from `blsOptions` with the UUID, commit, arch, kver), the boot symlinks and the repository ref (`write_boot_symlinks_tree`), `.origin` (the serialized ref), `.bootc-aleph.json` (the manifest digest, ref, kver, labels), the bootc storage skeleton, `apply_sysroot_labels` (the selinux matcher over the sysroot with the repository label), the `.ostree.cfs` emission of the deployment subtree with its byte-count log line, and the tree summary line. Every file's byte content anchors to the Go function that writes it.

- [ ] **Step 1: Write the failing tests** — ports of the boot-tail tests from `offline_build_test.go` and the composefs tests (`composefs_input_test.go`, `composefs_emit_test.go` — the input-tree shape and the emitted-bytes checks against the tree), plus `manual_xattrdiff_test.go` (the label application over a labeled tree).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the boot and label modules.**
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(pipeline): write the boot configuration and emit the composefs image`

### Task 7: stage-to-format adaptation and the composed disk

**Files:**
- Create: `crates/naedoko/src/pipeline/emit.rs`
- Test: `crates/naedoko/tests/pipeline_emit.rs`

**Interfaces:**
- Consumes: the finished tree, `naedoko-ext4::write` (the `Writer` API: format, write_file, the spec types), `naedoko-xfs::{XfsSpec, write_image}` (the FileSpec/DirSpec/SymlinkSpec with `hardlink_to`), `naedoko-fat::Fat32Image`, `naedoko-gpt`, `naedoko-qcow2`, `naedoko-block::SparseFile`.

Behavior pins from `offline_build.go:1384-1414` and `offline_disk.go`: `treeToFileEntries` semantics (the tree → the per-fs spec types; directories, files, symlinks, xattrs; the hardlink groups mapping to the xfs `hardlink_to` indices and the ext4 hardlink API), the root written at the exact partition size, the ESP built from the extracted payloads with the hidden-sectors offset, the GPT write, the padding rule, the qcow2 conversion. The ext4 and xfs paths produce the pinned disk bytes their own crates' test suites already pin; this task's tests pin the ADAPTATION (tree → spec) rather than the format.

- [ ] **Step 1: Write the failing tests** — ports of the `treeToFileEntries` tests from `offline_build_test.go` and the `e2e_test.go` cases that compose a full disk from a synthetic tree (memory-backed where possible; the e2e env-gated cases move to task 8).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the emit module.**
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(pipeline): emit the root filesystems and compose the disk`

### Task 8: workflow wiring and the env-gated e2e cells

**Files:**
- Modify: `.github/workflows/{boot,oracle,canary}.yml` (a Rust cell in each: `cargo build --release` on the runner, the binary invoked with the same arguments as the Go cell, the extraction `sed`/`grep` lines carried over byte-identical)
- Create: `crates/naedoko/tests/e2e.rs` (the env-gated ports), `crates/naedoko/tests/canary_static.rs` (the canary static contract checks as tests: the GPT layout pins — label gpt, two partitions, ESP start 2048, ESP size, root start — against a composed disk from the compose-tests helpers)

Behavior pins: the three workflows' Rust cells mirror the Go cells' steps (build, convert/extract the image, run with `--verbose`, extract the UUID/commit/kernel from one run, boot or fsck or diff as the cell requires); the env-gated e2e ports keep the failure-as-skip contract (`PHASE5_*`, `UCORE_*`, `FEDORA_REG_*`); the canary static checks pin the GPT geometry so drift fails a test, not a boot.

- [ ] **Step 1: Write the failing tests** — the env-gated ports from `offline_build_test.go`, `repoless_e2e_test.go`, `e2e_test.go` (they skip without the env; verify the skip), and the canary static contract tests (they run: they compose a small synthetic disk through task 7's emit path).
- [ ] **Step 2: Run them to verify they fail (or skip).**
- [ ] **Step 3: Implement the tests and the workflow edits.** Workflow YAML cannot run locally; mirror the existing cells' structure exactly and note the first CI run as verification.
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `test(pipeline): port the e2e cells and wire the workflows`

### Task 9: exit audit, roadmap corrections, cutover checklist

**Files:**
- Modify: `docs/plans/2026-12-27-rust-phase5.md` (the 5d corrections paragraph)
- Create: the exit audit under `.superpowers/sdd/<plan>/` (never committed)

- [ ] **Step 1: Exit audit** — map every test in `internal/cli`, `internal/cleanup`, and `internal/pipeline` (eleven test files, ~4,000 lines) to its Rust home; any Go test without a home is a finding, not a footnote. Explicitly verify the env-gated set is complete.
- [ ] **Step 2: Roadmap corrections** — record every divergence taken (the log-line decision, the child-kill seam shape, the btrfs error wording if adapted, any pipeline-step divergences) with one line of reasoning each.
- [ ] **Step 3: Cutover checklist** — read the spec's cutover criteria and record which items are green locally, which need repeated CI runs, and which belong to phase 6.
- [ ] **Step 4: Full gate set on the branch tip**, then the whole-branch review per the standing process.

---

## Standing process (not plan tasks)

Worktree under `~/.worktrees/`, SDD execution with a fresh implementer and a fresh reviewer per task, whole-branch review with one fix wave and scoped re-reviews, rebase onto main and fast-forward merge, gates controller-verified on merged main. Nothing is pushed; the main checkout stays untouched until the merge. The three workflows' first Rust-cell CI runs are the post-merge verification of task 8's YAML.

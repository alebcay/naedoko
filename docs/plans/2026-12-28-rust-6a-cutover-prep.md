# Rust rewrite, phase 6a: cutover prep — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close every local gap that today keeps the cutover criteria from being checkable in CI, without touching the Go tree or the Go cells. Four gaps exist: the two XFS real-image verification gates have no Rust home, the golden writer build has no Rust-side hash pin, there is no release workflow, and the Rust cells still run their four in-process oracles through `go test`. After this wave the Rust cells are self-sufficient, the goldens are pinned to Rust output, and a tag push can ship prebuilt binaries. The Go deletion itself is wave 6b, gated on repeated CI green per the cutover checklist.

**Branch:** `rust-6a` from `main` at `9830aea`, worktree `~/.worktrees/rust-6a`.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 6 (cutover: re-pin the goldens, add the release workflow, delete Go, update the docs — this wave delivers the first two and the enabling wiring for the third), cutover criteria at :390-407, migration mechanics at :409-438 (release workflow, `cargo install --git`, versioning, licensing). The roadmap `docs/plans/2026-12-27-rust-phase5.md` carries the 5a-5d corrections and the open follow-up "wire the Go-exact selinux oracle gate into CI" that task 4 closes. The 5d cutover checklist (`.superpowers/sdd/2026-12-28-rust-5d-pipeline-cli/cutover-checklist.md`, uncommitted archive) records which criteria need repeated CI runs; this wave is the local half of that list.

**Standing context:** the owner approved the staged cutover on 2026-12-28. Wave 6a merges and is pushed; CI accumulates the repeated green runs (oracle, boot gate and variety cells, one canary against `latest`, two fuzz nights, two suite runs); wave 6b (Go deletion, docs rewrite, version bump, tag `v0.2.0`) is planned just-in-time once the criteria hold. Nothing in this wave blocks a push: it adds tests and CI steps only, changes no emitted bytes, and leaves every Go job and every existing `go test` step byte-identical.

## Global Constraints

- The Go jobs in `oracle.yml`, `boot.yml`, `canary.yml`, and all of `ci.yml` stay byte-identical. The five existing `go test` invocations inside the Rust cells (`oracle-rust`, `oracles-rust`) stay byte-identical: they are the cross-validation the repeated-green window depends on. Wave 6b deletes them; this wave only adds cargo steps beside them.
- No crate under `crates/naedoko` (the pipeline, CLI, cleanup) changes at all. Emitted disk bytes and the three byte-pinned log lines are frozen. The only Rust code added lives in `crates/naedoko-xfs/tests/` and `crates/naedoko-ext4/tests/`.
- Env-gated tests keep failure-as-skip for local runs: an unset gate variable skips with a printed message, a set variable that names an unreadable or missing fixture fails loudly (Go `t.Fatal` parity). The house skip messages print to stderr (`eprintln!`), so the CI steps merge streams with `2>&1` before `tee` and grep the captured file for the skip message; the step order and `tee`+grep pattern mirror the existing Go gate steps.
- Skip message spelling is pinned so the CI grep stays stable: new gates print `skip: <VAR> not set` at line start (matching `oracle_ref_repo.rs`). The existing `oracle_flatten.rs` (`skip: set CONTAINERFS_IMAGE=...`) and `oracle.rs` (`SKIP: set SELINUX_FCONTEXTS, ...`) messages are matched as-is by a grep that covers both spellings; do not rewrite them.
- New test files carry `#![allow(clippy::unwrap_used, clippy::expect_used)]` like the sibling integration tests. No new workspace dependencies. No new `std::process::Command` call sites anywhere.
- The release workflow triggers on tag pushes only, never on branches. Actions are pinned by full SHA with version comments, `persist-credentials: false`, minimal per-job permissions (`contents: write` only where the release is created). The workflow must pass the pinned zizmor (`1.33.1`, the version `zizmor.yml` installs) run locally with `uvx --from zizmor==1.33.1 zizmor .github/workflows/release.yml`.
- Workspace conventions: ordered collections only; overflow checks on; clippy `unwrap_used`/`expect_used` denied outside tests; `missing_docs` denied; rustdoc on everything public; conventional commits; never amend; no push; nothing under `.superpowers/` committed or referenced from committed files.
- Gate set per task and per merge (run them; do not report from memory): `cargo test --workspace` (raised timeout 600 s), `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`, `sh hack/check-exec-command.sh`, `sh hack/check-ordered-collections.sh`, `sh hack/check-pure-rust.sh`, `gofmt -l .`, `go vet ./...`, `go test -short ./...`, plus `zizmor` for task 3.

## Review Focus

1. **Fixture lifetimes in the cells.** The existing `go test` steps own the cleanup `rm` calls (`rm "$WORK/xfs-root.img"`, `rm -rf "$WORK/imgdir"`). A cargo step placed after such a step sees a missing fixture and fails. Every new cargo step runs immediately before its `go test` counterpart.
2. **Silent skip is the failure mode.** A cell that reports green while an oracle skipped proves nothing. Each cargo step greps its captured output for the skip message and fails the step when it appears. The reviewers re-run a step's logic against a deliberately unset variable to confirm the grep bites.
3. **The golden pin must pin the same build.** The Go equivalence test pins one entry set, one image size, one UUID, and the writer parameters `FileEXT4Image` computes. A Rust test that drifts on any parameter (block size, inode size, features, journal, inode count) pins a different build and the comparison is void. The reviewer verifies each parameter against the Go anchor, then verifies two builds hash identical.
4. **The release workflow must not be able to ship a wrong binary.** The `--ver` smoke check must fail when the tag and `crate::VERSION` disagree; the install-verify job must fail when `cargo install --git` cannot build the tagged tree; the workflow must not trigger on any branch push.
5. **The XFS port must fail loudly under CI conditions.** The cells always set `XFS_REAL_IMAGE`; an unreadable path must panic, not skip. The var-skeleton gate keeps its print-only shape (Go parity): the walk itself is the check.

---

### Task 1: port the XFS real-image gates into naedoko-xfs

**Files:**
- Create: `crates/naedoko-xfs/tests/real_image.rs`

**Anchors:** `internal/disk/xfs_realimage_test.go` (the full verify plus node-count walk), `internal/disk/xfsvar_check_test.go` (the two-deep `/ostree` and `/boot` listing). The Go tests read the whole file with `os.ReadFile`; the port mirrors that with `std::fs::read` into `naedoko_block::InMemory::with_data`, which keeps the test off host-filesystem mutations (the image is read, never written).

**Interfaces:**
- Consumes: `naedoko_xfs::verify::verify_image(&dyn BlockDevice)`, `naedoko_xfs::verify::walk_image(&dyn BlockDevice) -> Result<BTreeMap<String, NodeInfo>, XfsError>`, `naedoko_block::InMemory`.
- Produces: a `real_image` integration-test binary with two tests, both gated on `XFS_REAL_IMAGE`.

**Behavior pins:**
- Gate variable `XFS_REAL_IMAGE`. Unset or empty: print `skip: XFS_REAL_IMAGE not set` to stderr and return (early return, not `#[ignore]`, matching the house pattern in `oracle_ref_repo.rs`). Set: `std::fs::read` the path; a read error panics with the path and error (Go `t.Fatal` parity; CI always sets the variable).
- `real_image_verifies`: verify the image with `verify_image`, then `walk_image`, then print `verified <N> nodes` where N is the walked node count (the map length). Any verify or walk error fails the test.
- `real_image_var_skeleton`: `walk_image`, then collect the paths that start with `/ostree` or equal `/boot`, keep those whose depth after trimming the leading `/` is at most two and whose remainder is non-empty, print each kept path. No assertion beyond the walk succeeding (print-only diagnostic, Go parity).
- Both tests run from one `cargo test -p naedoko-xfs --test real_image -- --nocapture --test-threads=1` invocation; serial execution keeps the two walks from interleaving output and halves peak memory. Task 4 wires that into the cells.

- [ ] **Step 1: Write the failing tests** — both gates with the env unset first assert the skip path prints and returns; then with the variable pointed at a missing file assert the panic (a `#[should_panic]`-style check or a subtest that runs the body and expects the panic; keep it in the same file, env manipulation through a helper that runs the logic on a given path so the tests do not mutate process env).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the two gated tests.**
- [ ] **Step 4: Workspace suite green with the variable unset (both tests skip); full gate set.**
- [ ] **Step 5: Commit** — `feat(xfs): port the real-image verification gates`

### Task 2: re-pin the golden writer build to the Rust ext4 writer

**Files:**
- Create: `crates/naedoko-ext4/tests/write_equivalence.rs`

**Anchor:** `internal/disk/ext4_equivalence_test.go`. The pinned build: image size 16 MiB (`16 * 1024 * 1024`), filesystem UUID `2072a727-9a3f-4cd8-a7ba-50837b076245`, entries `/dir` (dir, 0755, root:root), `/data` (regular file, content `naedoko ext4 equivalence\n`, 0600, uid 1000, gid 1000, xattr `security.selinux` = `system_u:object_r:var_lib_t:s0\x00`), `/data-link` (second path of the hardlink group with `/data`), `/link` (symlink to `/data`, 0777). The writer parameters are whatever `FileEXT4Image` computes at that size; read `internal/disk` to pin them exactly (block size, inode size, 64bit, metadata_csum, journal, inode count) and pass the same values through `FormatParams`.

**Behavior pins:**
- Build the entry set through the crate writer API (`Writer::format`, `mkdir`, `write_file`, `symlink`, `link` for the hardlink group, `finish`) on an `InMemory` device.
- Hash the image bytes with SHA-256 and pin the digest as a named constant. Pin the Rust output whatever it is: the cutover criterion says the golden hashes are re-pinned to the Rust output, and the full-disk comparison is excluded (fresh UUIDs per build) while this build has a fixed UUID and is comparable. If the digest matches Go's `c580e0bf…` the test documents cross-implementation equivalence; if it differs, the divergence and its reason are recorded in the roadmap (task 5) and the constant pins the Rust bytes.
- Build the same image a second time in the same test and assert both digests are equal: the "two runs produce identical SHA-256" criterion is machine-checked on every run, not only across CI runs.
- Keep the test memory-backed; no host filesystem writes.

**Also:** the per-crate golden vectors (gvariant encode goldens, the ext4 reader fixtures and `SMOKE_WRITER_SHA256`, the fat/qcow2/gpt/erofs/xfs vectors) already pin Rust output by construction; the two-run property is inherent to constant comparison. Record the sweep as a table in the roadmap (task 5): for each crate, the test file that pins golden bytes and the pin's origin. No new tests for this half.

- [ ] **Step 1: Write the failing test** — entry set and parameters pinned from the Go anchor, digest constant placeholder.
- [ ] **Step 2: Run it to verify it fails, then discover the digest** and write the constant.
- [ ] **Step 3: Add the double-build assertion.**
- [ ] **Step 4: Full gate set.**
- [ ] **Step 5: Commit** — `test(ext4): pin the golden writer build equivalence digest`

### Task 3: add the release workflow

**Files:**
- Create: `.github/workflows/release.yml`

**Behavior pins from the spec's migration mechanics:**
- Trigger: `on: push: tags: ['v*']` and nothing else. No branch triggers, no schedules.
- Build job (matrix `ubuntu-latest`, `macos-latest`, `windows-latest`, `continue-on-error` off): checkout (pinned `actions/checkout` SHA, `persist-credentials: false`, `permissions: contents: read` at job level), `rustup show`, `cargo build --release --locked`, then a smoke step that runs the built binary's `--ver` and asserts the reported version equals the tag version (`"${GITHUB_REF_NAME#v}"`); the assertion is the tag/`crate::VERSION` drift guard. Package the binary with `LICENSE` and `README.md` into `naedoko-<tag>-<target-triple>.tar.gz` (unix) or `.zip` (windows), taking the triple from the runner (`rustc -vV` parse or a per-OS map, implementer's choice, documented in the step). Upload the package as the step's output for the release job (artifact actions pinned by SHA, or `actions/upload-artifact` with `persist-credentials`-safe settings).
- Release job (needs [build, verify-install], `permissions: contents: write`): create the GitHub release with the three artifacts using the preinstalled `gh` CLI (`gh release create "$GITHUB_REF_NAME" <artifacts> --title "naedoko <version>" --notes-file` from the tag annotation, falling back to `--generate-notes`), no third-party release action.
- Install-verify job (needs build, one Linux leg): `cargo install --git "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" --tag "$GITHUB_REF_NAME" naedoko`, then run the installed binary's `--ver` and assert the version matches. This proves the spec's `cargo install --git` install path on every tag. Verify-install needs build; release needs [build, verify-install] so the install check gates publication.
- The workflow passes the pinned zizmor locally: `uvx --from zizmor==1.33.1 zizmor .github/workflows/release.yml` (and over the whole `.github/workflows/` tree, since existing files are untouched they must stay clean).

**Note:** the version bump to `0.2.0` and the tag are wave 6b. This workflow stays inert until a tag exists; its correctness beyond the local gates is proven by the first tag push, which is the cutover release itself. Keep every step's failure loud (the smoke and install asserts) so a bad tag fails before the release publishes, or with the release visible and the job red where `gh release create` ordering requires it; prefer asserting before publishing.

- [ ] **Step 1: Write the workflow.**
- [ ] **Step 2: Validate:** zizmor clean locally; YAML parses; the trigger block matches the pin above; every action reference pinned by SHA with a version comment.
- [ ] **Step 3: Full gate set.**
- [ ] **Step 4: Commit** — `ci: add the release workflow for tagged builds`

### Task 4: run the Rust in-process oracles inside the Rust cells

**Files:**
- Modify: `.github/workflows/oracle.yml` (the `oracle-rust` job), `.github/workflows/canary.yml` (the `oracles-rust` job)

**Behavior pins:**
- Four new steps per cell, each placed immediately before its `go test` counterpart so the existing cleanup `rm` calls keep their position and the fixtures are alive for both implementations:
  1. XFS reader: `XFS_REAL_IMAGE="$WORK/xfs-root.img" cargo test --release -p naedoko-xfs --test real_image -- --nocapture --test-threads=1 2>&1 | tee xfs-realimage-rust.out`, then fail if the output contains the skip message.
  2. Flatten oracle: `CONTAINERFS_IMAGE="$WORK/imgdir" CONTAINERFS_EXPORT="$WORK/export.tar" cargo test --release -p naedoko-ostree --test oracle_flatten -- --nocapture --test-threads=1 2>&1 | tee flatten-rust.out`, skip-grep.
  3. Real-repo oracle: `OSTREE_REF_TAR="$WORK/imgdir" cargo test --release -p naedoko-ostree --test oracle_ref_repo -- --nocapture --test-threads=1 2>&1 | tee realrepo-rust.out`, skip-grep.
  4. Matchpathcon oracle: the same `SELINUX_FCONTEXTS`/`SELINUX_HOMEDIRS`/`SELINUX_LOCAL`/`SELINUX_SUBS`/`SELINUX_SUBS_DIST`/`SELINUX_ORACLE`/`SELINUX_PATHS` exports the Go step uses, then `cargo test --release -p naedoko-selinux --test oracle -- --nocapture --test-threads=1 2>&1 | tee selinux-rust.out`, skip-grep.
- Each step greps its captured file for its gate's distinctive skip phrase, unanchored, and fails the step when it appears: `XFS_REAL_IMAGE not set`, `set CONTAINERFS_IMAGE`, `OSTREE_REF_TAR not set`, `set SELINUX_FCONTEXTS`. Unanchored is load-bearing: libtest prints the `test <name> ... ` prefix without a trailing newline, so a test's first output lands mid-line and an anchored `^skip:` grep misses the three existing oracle tests (their messages carry no leading newline). The `2>&1` before `tee` is also load-bearing: the skip messages print via `eprintln!` to stderr, and a stdout-only pipe never captures them.
- `--release` reuses the job's existing `cargo build --release` artifacts for the library code and keeps the debug-profile double build off the runner; the workspace release profile carries `overflow-checks = true`, so nothing is lost.
- The existing `go test` steps, the `Set up Go` step, the `GOMEMLIMIT` job env, and every Go job stay byte-identical. No change to `boot.yml` (its Rust cells boot QEMU images and have no in-process gates). No change to the extraction steps.
- The canary `oracles-rust` cell mirrors the same four steps with its own fixture paths; check that cell's variable names before editing (`$WORK` there is a separate scratch directory).

- [ ] **Step 1: Write the steps into both cells.**
- [ ] **Step 2: Validate:** every new step's fixture exists at that point in the job (trace the `rm` calls); every skip-grep pattern matches the actual test message; `set -o pipefail` behavior (the GitHub `shell: bash` default) propagates the cargo exit code through `tee`; the `2>&1` merge sits before `tee` so stderr skip messages land in the captured file.
- [ ] **Step 3: Full gate set** (the workflows are not runnable locally; the reviewer traces the YAML by hand against the job's step order).
- [ ] **Step 4: Commit** — `ci: run the Rust in-process oracles in the Rust cells`

### Task 5: records

**Files:**
- Modify: `docs/plans/2026-12-27-rust-phase5.md` (append a `## 6a records (2026-12-28, at wave exit)` section)

**Content pins:**
- The golden writer build outcome: the pinned digest, whether it matches Go's `c580e0bf…`, and the divergence reason if not.
- The per-crate golden pin sweep table: crate, pinning test, pin origin (byte-exact Go parity or Rust-first).
- The XFS real-image gate port note (the `XFS_REAL_IMAGE` gates now have Rust homes; the cells run both until 6b).
- The closure of the 5a-era roadmap follow-up "wire the Go-exact selinux oracle gate into CI" (task 4 wires the Rust oracle into the Rust cells; the Go-exact gate itself stays until 6b).
- The release workflow record and the staged-cutover ruling (wave 6a merges and is pushed; CI accumulates the repeated green; wave 6b deletes Go).

- [ ] **Step 1: Write the records from the wave's actual outcomes.**
- [ ] **Step 2: Full gate set.**
- [ ] **Step 3: Commit** — `docs: record the 6a cutover prep outcomes`

## Wave exit

- Controller-verified gates on the tip, ff-merge to main, archive the wave under `.superpowers/sdd/2026-12-28-rust-6a-cutover-prep/`, update the 5d cutover checklist's status table (XFS gates ported, goldens re-pinned, release workflow present, Rust cells self-sufficient).
- **Handoff to the owner (post-push CI accumulation, mapped to the spec's cutover criteria):**
  - `rust.yml` green on the push, then green again on any later run: criteria 1 (workspace tests on three operating systems) and 6 (two golden runs identical).
  - `oracle.yml` Rust cell green on the pinned digest on the push-triggered run plus the nightly schedule and at least one manual dispatch: criterion 2.
  - `boot.yml` gate cells green on the nightly schedule and at least one manual dispatch; variety cells via `workflow_dispatch` with `inputs.variety` (or the Sunday schedule): criterion 3.
  - `canary.yml` green once via `workflow_dispatch` against the moving `latest`: criterion 4 and the static canary contracts (criterion 7).
  - `rust-fuzz.yml` clean twice via `workflow_dispatch` or two nights: criterion 5.
  - The manual live `bootc upgrade`/`switch` gate on a built disk: owner item, documented as passed before the `v0.2.0` tag.
- Wave 6b (planned just-in-time once the criteria hold): delete the Go module, `ci.yml`, and the Go jobs; drop the `go test` steps and `setup-go` from the Rust cells; rename the Rust jobs and update the `file-issue` needs; clean the Go half of `hack/check-exec-command.sh`; rewrite `AGENTS.md`, `README.md`, `docs/architecture.md`, `docs/ext4-writer.md` provenance, `CONTRIBUTING.md`, `CHANGELOG.md`; drop the `gomod` ecosystem from `dependabot.yml`; bump `crate::VERSION` and `Cargo.toml` to `0.2.0`; tag `v0.2.0` and let the release workflow ship; document the manual live gate.

# Rust rewrite, phase 6b: the cutover — deletion and docs — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Delete the Go module, the Go CI cells, and the Go toolchain requirements, and rewrite the living documentation for the Rust tree. After this wave the repository builds one tool, the workflows run Rust cells only, and the docs describe the Rust crates. The version bump, the tag, and the release ship stay with the owner and are not part of this wave (ruling of 2026-12-29, recorded in the 6a plan).

**Branch:** `rust-6b` from `main`. The base is the tip at execution time; the wave changes no Rust code, so no emitted bytes change.

**Precondition:** the owner confirms the repeated-green state of the cutover criteria before execution starts. At plan time every criterion has its first green runs: the workspace is green on all three operating systems (`750c26d`), the oracle workflow is green on the re-pinned digest, the boot gate and variety cells are green, one canary run is green against the moving `latest`, two fuzz runs are clean, the golden pins are machine-checked in every suite run, and the manual live `bootc upgrade`/`switch` gate passed (roadmap, 2026-12-29). Repetition across days is the owner's call.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 6 (delete Go, update the docs), migration mechanics at :409-438 (same repository, Go deleted at cutover; install paths move to prebuilt binaries and `cargo install --git`). The 5d-era cutover checklist maps the criteria; the 6a records in `docs/plans/2026-12-27-rust-phase5.md` carry the live-gate and first-CI findings.

## Investigation answers (owner items, 2026-12-29)

**Stable toolchain only, no rustup at build time.** All three runner
images (ubuntu-24.04, windows-2022, macos-15-arm64) preinstall Rust
1.100.1, Cargo 1.100.1, and rustup 1.29.3, which is exactly the pinned
channel, so `rustup show` is currently a fast no-op and the runners
could build the tree with no setup step at all. Dropping the pin and
floating on the runner image's stable is mechanically feasible but
gives up two protections: the spec mandates a pinned toolchain with an
N-2 MSRV policy, and a floating toolchain exposes main to clippy lint
drift when the runner image updates with no code change (tonight's
`io_other_error` finding showed how new lints surface). Ruling: keep
the pin and keep `rustup show`; the cost today is zero seconds, and the
pin is what makes CI runs comparable. Revisit only if the spec's
toolchain policy changes.

**Composefs-native backend and composefs-rs.** The backend bootc
documents at `bootc-composefs.7` replaces the ostree storage backend
with a composefs-rs-managed repository: a different sysroot layout
under `/composefs`, `composefs.digest=` kernel arguments with fs-verity
enforcement, V1 and V2 EROFS formats, and sealed UKI support. That is
a major pipeline mode, comparable in scope to the ostree pipeline
itself, and does not belong in this deletion wave. Disposition: a
separate feature wave after 6b, built on composefs-rs (the reference
Rust implementation, MIT OR Apache-2.0, MSRV 1.88), which is what
bootc itself uses. Inside that wave, reuse composefs-rs for image and
repository creation. Our first-party erofs crates stay: the reader
extracts `.ostree.cfs` deployments from images that use composefs
within the ostree backend, a job composefs-rs does not provide, and it
carries a fuzz target and the `fsck.erofs` oracle. Swapping the
`.ostree.cfs` emission to composefs-rs is possible in principle (both
produce composefs-format EROFS) but changes the emitted bytes and
buys nothing until the native backend lands; the boot cells and the
fsck.erofs oracle would re-verify any swap. This wave does not touch
`naedoko-erofs`.

## Global Constraints

- No Rust source or test file changes. No emitted byte changes. The two byte-pinned extraction lines and the final `created` line stay byte-identical; the renamed workflow cells keep running the exact steps they run today, minus the deleted Go steps.
- The spec documents and the Go-era plan documents stay as historical records. Their `internal/` references resolve against the git history before this wave; the wave does not rewrite them. Code comments that name `internal/` paths stay for the same reason: they record where behavior was ported from.
- The workflow surgery must keep the `file-issue` alerting covering every remaining cell: after the renames, its `needs` and its result conditions list exactly the surviving jobs.
- The workflow surgery must keep the byte-pinned extraction forms working: the renamed cells still run `./target/release/naedoko` and the same `sed`/`grep`/`tee` steps.
- The docs rewrite states facts that remain true after the deletion. Where a living doc cites a Go file as the anchor of current behavior, the rewrite points at the Rust crate that carries the behavior now.
- Workspace conventions unchanged: ordered collections only, overflow checks on, clippy gates, `missing_docs`, conventional commits, never amend, no push by the agent, nothing under `.superpowers/` committed.
- Gate set per task and per merge, redefined for the single-tool tree: `cargo test --workspace` (600 s timeout), `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, the pinned-toolchain windows-target clippy (`RUSTUP_TOOLCHAIN=1.100.1 cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`), `cargo deny check`, `sh hack/check-exec-command.sh`, `sh hack/check-ordered-collections.sh`, `sh hack/check-pure-rust.sh`, and zizmor over `.github/workflows/` when those files change. The gofmt, go vet, and go test gates end with the Go module.

## Review Focus

1. **The deletion is complete.** No `*.go`, `go.mod`, or `go.sum` remains; no live doc, workflow, or script invokes a Go toolchain; `bin/` and `tests/` are gone; the dependabot `gomod` block is gone.
2. **The cells still prove the tool.** The renamed cells keep their step order, fixture lifetimes, skip-greps, and extraction forms; only the Go steps and the `Set up Go` steps are removed; the `file-issue` job needs and conditions name exactly the surviving jobs.
3. **The docs are true.** AGENTS.md's commands and gate list match the real tree; README's install paths match the release workflow; `docs/ext4-writer.md` records the sources the Rust crate was written from and drops the go-diskfs provenance chain to the git history.
4. **No orphan fixtures.** Nothing under `crates/` references a deleted path in non-comment code; the exec-purity and pure-rust gates pass with their Go halves removed.

---

### Task 1: delete the Go module and the deprecated directories

**Files:**
- Delete: `cmd/` (1 file), `internal/` (182 files, 51k lines), `go.mod`, `go.sum`, `bin/`, `tests/`

**Steps:**
- [ ] **Step 1:** Verify nothing under `crates/` references the deleted paths outside comments (`grep -rn "internal/" crates --include="*.rs" | grep -v "//\|//!"` prints nothing load-bearing).
- [ ] **Step 2:** `git rm -r` the trees and files.
- [ ] **Step 3:** Gate set (the Go gates end here; document their removal in the task report).
- [ ] **Step 4: Commit** — `chore: delete the Go module and the deprecated directories`

### Task 2: workflow surgery — delete the Go cells, rename the Rust cells

**Files:**
- Delete: `.github/workflows/ci.yml`
- Modify: `.github/workflows/oracle.yml`, `.github/workflows/boot.yml`, `.github/workflows/canary.yml`, `.github/dependabot.yml`

**Steps:**
- [ ] **Step 1:** oracle.yml: delete the `oracle` job; rename `oracle-rust` to `oracle`; drop its `Set up Go` step and the five `go test` steps and the now-unused `GOMEMLIMIT` env; keep every other step byte-identical.
- [ ] **Step 2:** boot.yml: delete `build`, `gate`, `variety`; rename `build-rust`, `gate-rust`, `variety-rust` to `build`, `gate`, `variety`; keep the artifact names, matrices, and step bodies identical.
- [ ] **Step 2b:** Extract the now-single Rust oracle body and the boot-gate body into reusable workflows shared by oracle.yml and canary.yml, so the two workflows stop carrying near-identical job bodies (deferred here because the Go/Rust split disappears only after the deletion).
- [ ] **Step 3:** canary.yml: delete `oracles` and `boot`; rename `oracles-rust` and `boot-rust`; update `file-issue`'s `needs` and its result conditions to the surviving jobs; keep the alert text shape.
- [ ] **Step 4:** dependabot.yml: drop the `gomod` block.
- [ ] **Step 5:** Validate: YAML parses; zizmor clean; trace every renamed job's steps end to end; confirm the extraction steps survive unchanged.
- [ ] **Step 6:** Gate set.
- [ ] **Step 7: Commit** — `ci: delete the Go cells and rename the Rust cells`

### Task 3: gate script and ignore-file cleanup

**Files:**
- Modify: `hack/check-exec-command.sh`, `.gitignore`

**Steps:**
- [ ] **Step 1:** check-exec-command.sh: remove the Go scanning half (the `*.go` grep and its allowlist entries); keep the Rust allowlist and the header's Rust rules; restate the one permitted production subprocess (`podman save`/`docker save` in `crates/naedoko-oci-image/src/resolve.rs`) and the test entries with their comments.
- [ ] **Step 2:** .gitignore: drop the `/naedoko` Go-binary entry if the path now means the Rust binary's old location only; keep the rest.
- [ ] **Step 3:** Gate set.
- [ ] **Step 4: Commit** — `chore(hack): drop the Go half of the exec-purity gate`

### Task 4: rewrite the living documentation

**Files:**
- Modify: `AGENTS.md`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/architecture.md`, `docs/code-layout.md`, `docs/ext4-writer.md`, `docs/bootable-offline.md`, `docs/erofs.md`, `docs/xfs.md`, `docs/seed-manifest.md`, `docs/troubleshooting.md`

**Content pins:**
- `AGENTS.md`: what this is (Rust-only), the build and test commands (`cargo build --release`, `cargo test --workspace`), the redefined gate list from this plan's Global Constraints, the layout section rewritten for `crates/`, the hard rules recast (exec purity Rust-only; memory-backed tests recast for Rust APIs; the ext4 provenance rule replaced by the ext4-writer.md rewrite; the Go-freeze line deleted), the release section pointing at `crate::VERSION` with the tag as the owner's decision, and a note that `internal/` references in historical documents and comments resolve against git history.
- `README.md`: install paths become the release workflow's prebuilt binaries and `cargo install --git` from a tag; the build-from-source section becomes cargo; behavior claims stay as they are.
- `CONTRIBUTING.md`: the gate list and workflow pointers match the new tree.
- `CHANGELOG.md`: one entry for the cutover naming the implementation change; no release claim beyond it.
- `docs/architecture.md`: rewrite around the crate map (`crates/naedoko-block` through `crates/naedoko`), the pipeline stages, and the oracle/boot/canary cells; carry over the still-true sysroot and boot-content sections, re-anchored to the Rust modules.
- `docs/code-layout.md`: rewrite or fold into architecture.md; decide per file.
- `docs/ext4-writer.md`: record the sources the Rust crate was written from (the format references and the recorded semantics); the go-diskfs provenance chain moves to a single sentence pointing at git history.
- `docs/bootable-offline.md`, `docs/erofs.md`, `docs/xfs.md`, `docs/seed-manifest.md`, `docs/troubleshooting.md`: replace Go path anchors with the Rust modules that carry the behavior; keep the operational content.

- [ ] **Step 1:** Write the rewrites, file by file, verifying every factual claim against the tree.
- [ ] **Step 2:** Sweep: `grep -rn "go build\|go test\|gofmt\|go vet\|go install\|internal/" AGENTS.md README.md CONTRIBUTING.md CHANGELOG.md docs/*.md` prints nothing unexplained (the spec and plan files under `docs/specs/` and `docs/plans/` are exempt history).
- [ ] **Step 3:** Gate set.
- [ ] **Step 4: Commit** — `docs: rewrite the living documentation for the Rust tree`

### Task 5: records and the exit audit

**Files:**
- Modify: `docs/plans/2026-12-27-rust-phase5.md` (the closure paragraph), `docs/plans/2026-12-28-rust-6a-cutover-prep.md` (a pointer line only if needed)

**Steps:**
- [ ] **Step 1:** Roadmap closure: one paragraph recording the deletion, the renamed cells, the gate-list change, and the criteria state at execution time.
- [ ] **Step 2:** Exit audit: the deletion is complete (Review Focus 1), the cells prove the tool (2), the docs are true (3), no orphan fixtures (4); record the audit in the task report.
- [ ] **Step 3:** Gate set on the tip.
- [ ] **Step 4: Commit** — `docs: record the 6b cutover closure`

## Wave exit

- Controller-verified gates on the tip, ff-merge to main, archive the wave under the SDD workspace, update the 5d cutover checklist to its final state (all criteria, the manual gate passed, the deletion done).
- **Handoff to the owner:** push main; the first runs of the renamed cells are the workflow verification; close the `go_modules` dependabot pull request on the repository (its branch dies with the module); the version bump, the tag, and the release ship remain yours whenever you choose to cut them.

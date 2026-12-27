# Rust rewrite, phase 5b: naedoko-oci-image — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver `naedoko-oci-image`: image input resolution for docker-save directories, docker-save archives, OCI layouts and registry refs through podman or docker, with the `SafeEntry` tar validation layer, backend detection and the tar-extractor fuzz target.

**Architecture:** Translation of `internal/image` and `internal/backend`. The crate turns any input form into one owned `Extraction`: the layer tar paths, the config JSON, the manifest JSON with its digest, the manifest SHA-256 and the canonical ref. A `SafeEntry` adapter sits over the `tar` crate's entry iterator: path shapes are validated before any downstream type sees them, and only directories and regular files are extracted, matching the Go skip-versus-reject behavior exactly. The extraction owns its temp directory behind a drop guard, so error paths cannot leak. OCI index, manifest and config types come from `oci-spec`; the docker-save `manifest.json` is hand-rolled, as the spec requires.

**Tech Stack:** the phase 1-4 workspace conventions; new workspace dependencies `tar`, `serde_json`, `hex`, `oci-spec` (the `image` feature); existing `flate2` (gzip sniffing), `serde`, `sha2`, `thiserror`. Dev: `tempfile`. Subprocess: `std::process::Command` for `podman save` / `docker save`, the only permitted call site, registered in the exec-purity gate's allowlist. Fuzz: `cargo-fuzz` target over the tar validator.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 5, the crate architecture row for `naedoko-oci-image` (origin `internal/image`, `internal/backend`), the constraint that registry pulls stay the only permitted subprocess, the type-level guarantee row for the `SafeEntry` tar extractor, the fuzzing section (the tar extractor is one of the five named targets), and the external corpora row for OCI and docker-save (conformance fixtures plus real `podman save` output). The roadmap `docs/plans/2026-12-27-rust-phase5.md` records the phase split, the rulings and the builder calls this plan follows.

## Global Constraints

- The standing directive: the Go tree anchors behavior; algorithms, implementation and organization are idiomatic Rust.
- Translation sources: `internal/image/extract.go` and `internal/image/manifest.go` (resolution and extraction), `internal/backend/detect.go` (classification). The comments in `manifest.go:47-52` record why `manifest.json` is treated as attacker-controlled; port that posture.
- Resolution dispatch, frozen from `extract.go:137-169`: a directory containing `manifest.json` resolves as a docker-save directory; a directory containing `index.json` resolves as an OCI layout; an existing file resolves as a docker-save archive, gzip-sniffed; the `oci://` prefix resolves an OCI layout at the path; `docker://`, `docker-archive:` and bare registry refs resolve through the container tool. A local path wins over a registry ref (`extract.go:156`).
- Extraction invariants, frozen from `extract.go:462-515` and `manifest.go:53-65`: names equal to `.`, absolute names, `..`-prefixed names and raw leading slashes are rejected; a containment prefix check runs as a second belt; only directories and regular files are extracted, and symlinks, hardlinks, devices, xattrs and whiteouts are skipped, not rejected; the manifest's `Config` and `Layers` members are validated through `resolveInDir` against absolute or escaping paths; OCI digests are sanitized against `/` and `\..` substrings.
- OCI layout invariants, frozen from `extract.go:325-425`: the `org.opencontainers.image.ref.name` annotation is required; only `sha256` regular blobs resolve; zstd-compressed manifests fail loudly with a named error, not a skip; blobs enter the extraction through `linkOrCopy` (a hard link with a copy fallback, so Windows stays supported).
- `canonicalRef` is the first repo tag; a missing tag is a hard error (`extract.go:123-128`). The docker-save OCI manifest is synthesized deterministically (`dockerSaveManifestJSON`, `extract.go:63-100`); OCI layouts keep their real manifest.
- The `Extraction` lifecycle: the temp directory is created under the system temp directory with the Go prefix `.bootc-offline-*`, is owned by a drop guard, and disappears on every error path. Port the temp-leak test. Signal-safe child cleanup is deliberately out of scope here and lands in 5d with `signal-hook`; the roadmap records that boundary.
- Subprocess purity: `std::process::Command` appears exactly once, for `podman save -o <target> <ref>` or the docker equivalent, with `podman` preferred through a `which`-style lookup (`extract.go:255-323`). The call site enters the allowlist in `hack/check-exec-command.sh` with a comment, in the task that creates it. Nothing else spawns a process, in the crate or its tests.
- Ordered collections only; overflow checks on; `clippy::unwrap_used`/`expect_used` denied outside tests; `missing_docs` denied on public items; rustdoc on everything public; conventional commits (`feat(image): ...`); fix commits never amend; implementers never push; nothing under `.superpowers/` is committed.
- Tests use `tempfile` and synthesize their docker-save and OCI inputs in code, as the Go tests do. The env-gated real-`podman` test follows the wave-3 failure-as-skip pattern (`crates/naedoko-xfs/tests/oracle.rs`): absent tool or absent environment skips, and an empty environment value skips rather than fails.
- Gate set per task and per merge: `cargo test --workspace`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check` (new dependencies enter the audit), the three `hack/check-*.sh` gates, and the Go gates. Run them; do not report them from memory.

## Review Focus

1. Tar path traversal: absolute names, `.` and `..` components, raw leading slashes, Windows drive-letter shapes, PAX long names that decode to escaping paths. The validator must reject the shape before any downstream type sees it. Pinned by the ported unsafe-path tests (task 1).
2. Skip-versus-reject drift: symlinks, hardlinks, devices and whiteouts are skipped; bad path shapes are rejected. Confusing the two changes what images build. Pinned by type-table tests (task 1) and the ported extraction tests (task 3).
3. Digest and ref confusion: non-sha256 digests, zstd manifests, missing `ref.name` annotation, digest strings containing path separators. Pinned by the ported OCI rejection tests (task 4).
4. Dispatch precedence: a bare ref that names an existing local path resolves locally; prefix forms route correctly; a missing file is not silently treated as a registry ref. Pinned by dispatch tests (tasks 3 and 6).
5. Temp-directory leaks: every error path, including failures inside resolution after the directory exists, removes the tree. Pinned by the ported leak test (task 3).

---

### Task 1: crate scaffold, SafeEntry validator, tar extraction

**Files:**
- Create: `crates/naedoko-oci-image/Cargo.toml`, `crates/naedoko-oci-image/src/lib.rs`, `crates/naedoko-oci-image/src/extract.rs`, `crates/naedoko-oci-image/src/safe_entry.rs`
- Create: `crates/naedoko-oci-image/fuzz/Cargo.toml`, `crates/naedoko-oci-image/fuzz/fuzz_targets/extract.rs`
- Modify: the workspace `Cargo.toml` membership and `[workspace.dependencies]` (`tar`, `serde_json`, `hex`, `oci-spec`)

**Interfaces:**
- Produces:

```rust
pub struct SafeEntry { /* validated: kind (Directory | RegularFile), normalized name, size, header fields */ }
pub fn extract_tar(dst: &Path, reader: impl Read) -> Result<(), ImageError>; // validates each entry to a SafeEntry, then writes dirs and regular files only
pub fn validate_tar(reader: impl Read) -> Result<u64, ImageError>;         // drives the same validation, counts accepted entries, writes nothing
pub fn maybe_gzip(file: &mut std::fs::File) -> std::io::Result<impl Read + '_>; // magic 0x1f8b sniff, seek-back
pub enum ImageError { /* named variants: UnsafePath { name }, Traversal { path }, UnsupportedCompression, BadDigest { digest }, MissingRefTag, BadManifest { detail }, Tool { tool, detail }, Io(#[from] std::io::Error) */ }
```

The internal validation adapter maps raw tar entries to `SafeEntry` or an error before any write; extraction consumes only `SafeEntry` values, which is the spec's type-level guarantee.

- [ ] **Step 1: Write the failing tests** — the path-shape rejection table (`.`, absolute, `..`-prefixed, raw leading slash, containment breach), the type table (directories and regular files pass; symlinks, hardlinks, devices, fifos are skipped), gzip sniffing (magic `0x1f8b` versus raw tar), and the extraction round-trip into a `tempfile` directory.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the scaffold, the validator and the extraction.** The validator is pure; the extraction consumes only `SafeEntry`.
- [ ] **Step 4: Write the fuzz target body** — feed arbitrary bytes through `validate_tar`; assert no panic; no disk writes in the body.
- [ ] **Step 5: Tests green; crate and fuzz target join the workspace; full gate set.**
- [ ] **Step 6: Commit** — `feat(image): add the SafeEntry tar extractor`

### Task 2: docker-save manifest parsing

**Files:**
- Create: `crates/naedoko-oci-image/src/manifest.rs`

**Interfaces:**
- Consumes: task 1's `ImageError`.
- Produces: `struct DockerSaveManifest { config, repo_tags, layers }` parsed through `serde_json`, the `resolve_in_dir` guard (absolute and escaping `Config`/`Layers` paths are rejected), `docker_save_manifest_json(config_path, layers)` (the deterministic synthesized OCI manifest), `hash_file` (SHA-256 hex plus size), and `canonical_ref_from_repo_tags(tags, source)` (first tag; missing is `ImageError::MissingRefTag`).

- [ ] **Step 1: Write the failing tests** — ports of `manifest_test.go` and the manifest cases in `extract_test.go`: valid parse, escaping config path, escaping layer path, absolute path, missing tag, the synthesized manifest's stable JSON bytes (port the expected serialization).
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the manifest module.**
- [ ] **Step 4: Tests green; clippy clean.**
- [ ] **Step 5: Commit** — `feat(image): parse docker-save manifests defensively`

### Task 3: archive and directory resolution, the extraction lifecycle

**Files:**
- Create: `crates/naedoko-oci-image/src/resolve.rs`
- Test: `crates/naedoko-oci-image/tests/lifecycle.rs`

**Interfaces:**
- Consumes: tasks 1-2.
- Produces:

```rust
pub struct Extraction {
    pub layer_paths: Vec<std::path::PathBuf>,
    pub config_json: Vec<u8>,
    pub manifest_json: Vec<u8>,
    pub manifest_digest: String,
    pub manifest_sha256: String,
    pub canonical_ref: String,
    /* private: the owned temp directory */
}
```

with `Drop` removing the directory, plus `resolve_docker_save_dir(dir)` and `resolve_archive(path)` (gzip-sniffed dispatch, then docker-save extraction per `extract.go:185-253`), and the stashing of config and manifest copies into the extraction directory (`extract.go:34-55`).

- [ ] **Step 1: Write the failing tests** — ports of the docker-save directory and archive cases from `extract_test.go`: layer paths in order, config and manifest stashed, digests correct, and the leak test (resolution fails after the directory exists; nothing remains under the temp prefix; `Drop` cleans a successful extraction).
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the resolution and the drop-guard lifecycle.**
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(image): resolve docker-save directories and archives`

### Task 4: OCI layout resolution

**Files:**
- Modify: `crates/naedoko-oci-image/src/resolve.rs`

**Interfaces:**
- Consumes: task 3's `Extraction`; `oci_spec` index, manifest and config types.
- Produces: `resolve_oci_layout(dir)` per `extract.go:325-425`: index parse, required `org.opencontainers.image.ref.name` annotation, sha256-only digest validation with the sanitization rule, zstd rejection, blob import through `link_or_copy` (hard link with copy fallback), manifest bytes kept verbatim with their digest and SHA-256.

- [ ] **Step 1: Write the failing tests** — ports of the OCI cases from `extract_test.go`: a synthetic layout directory (index, manifest, config, two blobs) resolving end to end; missing annotation rejected; non-sha256 digest rejected; zstd manifest rejected loudly; a digest containing `/` or `..` rejected; blobs shared through hard links where the platform allows.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the layout resolution.**
- [ ] **Step 4: Tests green; clippy clean.**
- [ ] **Step 5: Commit** — `feat(image): resolve OCI layouts`

### Task 5: backend detection

**Files:**
- Create: `crates/naedoko-oci-image/src/detect.rs`

**Interfaces:**
- Consumes: nothing outside the crate (reads tar headers only).
- Produces:

```rust
pub enum Backend { Ostree, Composefs, Repoless }
pub fn detect(layer_paths: &[std::path::PathBuf]) -> Result<Backend, ImageError>;
```

per `detect.go:83-168`: composefs artifacts (`.ostree.cfs`, `rootfs.composefs`) classify as composefs; `sysroot/ostree/repo/config` classifies as ostree; a bootc marker without a repo classifies as repoless; anything else is an error. Header scan only, gzip-sniffed, no extraction.

- [ ] **Step 1: Write the failing tests** — ports of `detect_test.go`: each backend's marker set, precedence between markers when several layers carry different ones, the error case, gzip layers.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the detector.**
- [ ] **Step 4: Tests green; clippy clean.**
- [ ] **Step 5: Commit** — `feat(image): classify image backends from layer headers`

### Task 6: container-tool resolution and the public dispatch

**Files:**
- Modify: `crates/naedoko-oci-image/src/resolve.rs`, `crates/naedoko-oci-image/src/lib.rs`
- Modify: `hack/check-exec-command.sh` (the allowlist entry, with a comment)
- Test: `crates/naedoko-oci-image/tests/tool_oracle.rs`

**Interfaces:**
- Consumes: tasks 1-5.
- Produces: `pub fn resolve_image(image_ref: &str) -> Result<Extraction, ImageError>` implementing the frozen dispatch order, and the private `resolve_via_container_tool` (podman preferred over docker through a path lookup, `<tool> save -o <target> <ref>`, stderr captured into `ImageError::Tool`, then archive resolution of the saved file).

- [ ] **Step 1: Write the failing tests** — the dispatch table: each input form routes to its resolver; a bare ref naming an existing local path resolves locally; a nonexistent bare ref routes to the container tool; prefixes `oci://`, `docker://`, `docker-archive:` route correctly.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the tool resolution and the dispatch.** Add the `std::process::Command` call site and the allowlist entry in the same commit; the exec-purity gate must pass.
- [ ] **Step 4: Write the env-gated oracle test** — pull and resolve a small pinned image through the container tool; skip when the tool or the environment reference is absent or empty, per the failure-as-skip pattern.
- [ ] **Step 5: All tests green; the exec-purity gate green; full gate set.**
- [ ] **Step 6: Commit** — `feat(image): resolve registry refs through the container tool`

### Task 7: fuzz wiring and exit

**Files:**
- Modify: `.github/workflows/rust-fuzz.yml` (the new target joins the existing wiring)
- Modify: `docs/plans/2026-12-27-rust-phase5.md` (append the corrections paragraph)

**Interfaces:**
- Consumes: task 1's fuzz target.

- [ ] **Step 1: Wire the `extract` target into the fuzz workflow** the way the existing gvariant, qcow2, erofs and xfs targets are wired, with a corpus seeded from the crate's test inputs and a `max_len` bound.
- [ ] **Step 2: Run the full gate set** — workspace tests, fmt, clippy, deny, the three hack gates, the Go gates; run `cargo fuzz run` briefly over the seeded corpus locally if the toolchain allows, else state that the CI job owns it.
- [ ] **Step 3: Commit** — `ci(image): fuzz the tar extractor`
- [ ] **Step 4: Whole-branch review, then rebase onto main and fast-forward.**

### Exit

- Every ported Go test name from `extract_test.go`, `manifest_test.go` and `detect_test.go` has a green Rust counterpart or a recorded reason.
- The exec-purity gate passes with exactly one Rust `std::process::Command` call site, allowlisted with a comment.
- The fuzz target is wired into the fuzz workflow with a seeded corpus.
- The workspace gates and the Go gates are green, run and verified.

# Rust rewrite, phase 4b: naedoko-erofs — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver `naedoko-erofs`: the composefs/EROFS emitter, the structural verifier, and the foreign-artifact reader with compressed-inode decode, corpus-tested against libcomposefs assets and erofs-utils oracles.

**Architecture:** Translation for the first-party logic with an idiomatic Rust surface: the emitter (chunk-based uncompressed inodes, ibody xattrs, deterministic layout) and the structural verifier translate `internal/composefs`; the foreign-artifact reader keeps the first-party walk logic (budgets, cycles, redirect resolution) but its decode layer — inodes, dirents, compressed payloads — is written from the kernel's `erofs_fs.h` facts, because the Go walk decodes through go-diskfs code that this port does not translate. The crate defines its own input and output models; `stage.Tree` assembly and artifact tar-scanning are phase 5. Oracles run `mkfs.erofs` and `fsck.erofs` through podman locally and natively on Linux CI; fixtures commit as ground truth.

**Tech Stack:** the phase 1-4a workspace conventions; `lz4_flex` (block APIs, default features off) joins `zerocopy`, `bitflags`, `thiserror`, `flate2`. Dev: `tempfile`, plus `serde`/`toml` if the fixture manifests need them. No `naedoko-block` dependency: composefs images are metadata-only buffers.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 4, the crate architecture row for `naedoko-erofs` (emitter and verification reader; the reader covers naedoko's own chunk-based output and foreign artifacts that may use compressed inodes; LZ4 and deflate decode through pure-Rust crates; LZO fails loudly as the one recorded coverage gap; written from the EROFS format documentation, no go-diskfs reader code translated), the shared crate conventions, the external corpora section (libcomposefs Apache-2.0 assets with recorded SHA-256 expectations; the erofs-utils scenario list replayed; `fsck.erofs` in the oracle workflow) and the fuzzing section (the EROFS reader is one of the five named targets).

## Global Constraints

- The owner's directive, recorded 2026-12-25: the Go tree implementation serves as a behavioral anchor; do not blindly copy its algorithms, implementations, or organization. The Rust code is idiomatic and follows best practices. Concrete meaning: module boundaries are chosen for Rust (a `format.rs` owning all on-disk types, an `emit` module owning the spec model through rendering, a verifier and a reader that share the format types), error handling is a designed `ErofsError` taxonomy, collections are ordered, and no Go file shape is sacred.
- Provenance: `internal/composefs/emit.go`, `erofs.go`, `xattr.go` and `composefs.go` are first-party and translate (behavior anchor). Their underlying format facts come from the kernel's `include/uapi/linux/erofs_fs.h`, which the Go comments already cite; that header is the primary facts reference for the decode layer and for the on-disk structs (facts and constants only, original Rust). libcomposefs (https://github.com/containers/composefs, Apache-2.0) ships test assets — honggfuzz crash dumps and a should-fail set — that commit as fixture data with their recorded SHA-256 expectations; its headers serve as an Apache-2.0 cross-check of the format facts. No go-diskfs code is translated.
- Pinned format facts, verified against the Go sources: superblock at offset 1024; block size 4096; compact inode 32 bytes; dirent 12 bytes; xattr indexes 1-7 with prefixes `user.`, `trusted.`, `lustre.`, `security.`, `system.` (ACL indexes 2 and 3 are prefix-less); the long-name prefix bit 0x80 with mask 0x7f; the ibody header is 12 bytes (`h_name_filter` u32, `h_shared_count` u8, 7 reserved, then u32 shared ids) with inline entries 4-aligned after the shared array; shared entries live at `xattr_blkaddr * blocksize + id * 4`; the name-filter bit set means absent, and the emitter writes a zero filter (no XATTR_FILTER feature).
- Pinned budget facts: the walk budget is `4 entries per effective inode`, where `effective = min(declared inodes, image_size / 32)`, with a floor and a hard ceiling (port `walkBudgetFor`, composefs.go:181-194, including its floor and ceiling constants); the depth cap is `maxWalkDepth` (composefs.go:167-170). A hostile artifact must fail with a named budget or depth error, never hang or recurse unbounded.
- Scope boundary: `EmitImage`'s `stage.Tree` input becomes a crate-local `ImageSpec` (the phase 5 pipeline adapts stage trees to it); `BuildTree`'s `stage.Tree` output becomes a crate-local ordered `ReadTree` (phase 5 assembles the stage tree from it); `artifact.go` (tar-layer scanning for `.ostree.cfs`/`rootfs.composefs`, size caps) is phase 5 image plumbing and stays out of this crate.
- The reader covers two input classes: naedoko's own chunk-based uncompressed output, and foreign composefs artifacts that may use compressed inodes. LZ4 decodes through `lz4_flex::block`, deflate through `flate2` (rust backend), matching the coverage of the go-diskfs reader this port replaces; LZO fails loudly with a named `UnsupportedCompression` error — the one coverage gap, already recorded in the spec.
- Production dependencies: `zerocopy`, `bitflags`, `thiserror`, `flate2` (workspace entry, rust backend), `lz4_flex = { version = "0.11", default-features = false, features = ["std"] }` (block APIs only; the frame feature stays out; MIT OR Apache-2.0). No `naedoko-block`: emitted images are metadata-only `Vec<u8>`; the pipeline embeds them at phase 5. `cargo deny check` must stay green; `sh hack/check-pure-rust.sh` must stay green (both additions are pure Rust).
- The spec's shared crate conventions apply in full from the start: newtypes for NID, block and chunk numbers with checked arithmetic; zerocopy structs with explicit padding, const size assertions and offset-pinning tests derived from `erofs_fs.h`; a builder or consumed-by-value emit path where a lifecycle exists; rustdoc on all public items; ordered collections only; `clippy::unwrap_used`/`expect_used` denied outside tests; overflow checks on; no panics on data-dependent paths — invalid input fails with `ErofsError`.
- Determinism: the emitted image is a pure function of the `ImageSpec` (sorted node order, no wall-clock, no map iteration). A two-build SHA-256 self-pins in task 9. The Go `TestEmitDeterministic` ports as the always-on guard.
- Oracles are skip-if-absent, per AGENTS.md. Tool discovery order: `NAEDOKO_EROFS_UTILS` env var (a directory), then PATH, then podman with the pinned Fedora tag that `hack/ext4-gen.sh` uses (`fedora:41`; digest-pinning is a future nicety). The podman path runs `erofs-utils` in a container and needs the image pulled; the Linux CI job installs `erofs-utils` natively instead (task 8 wires this). Each oracle test file enters `hack/check-exec-command.sh` with a comment in the same task that creates it. Test files start with a one-sentence `//!` doc line then `#![allow(clippy::unwrap_used, clippy::expect_used)]`.
- Fixtures commit as ground truth: `hack/erofs-gen.sh` mirrors `hack/ext4-gen.sh` (podman, `fedora:41`, `dnf -y install erofs-utils`), generating `mkfs.erofs` reference images under `crates/naedoko-erofs/testdata/`; regeneration needs podman and network and is not part of CI. The libcomposefs assets commit under the same testdata tree with their recorded SHA-256 expectations.
- Workspace rules hold: `license.workspace = true`, `[lints] workspace = true`, conventional commits (`type(scope): subject` with scope `erofs`, `composefs`, `ci`, `hack` or `workspace`), fix commits never amend, implementers never push, never commit anything under `.superpowers/`.
- Integration shape, per the owner's preference: the branch rebases onto main and fast-forwards; no merge commits.
- docs/ gains `docs/erofs.md` in task 1: the format-reference note recording the on-disk facts, their `erofs_fs.h` provenance, the emitted feature set, and the coverage gap. The plan's corrections paragraph is appended at exit, as in 3b and 4a.

## Review Focus

1. Walk-time resource exhaustion on hostile artifacts: a crafted image with dirent cycles, diamond chains, deep nesting or an inflated inode count must hit the budget or depth cap and fail with a named error, never hang or exhaust memory. Pinned by the budget and cycle tests in tasks 6 and 7 and by the fuzz target in task 9.
2. Non-deterministic emission: node ordering, NID assignment or dirent sorting tied to anything but the sorted spec breaks byte reproducibility. Pinned by the determinism ports in tasks 4 and 5 and the two-build SHA-256 pin in task 9.
3. Compressed-decode mishandling: a truncated, corrupt or unsupported (LZO) payload must fail with its named error, and a valid LZ4 or deflate payload must decode to the exact original bytes. Pinned by the compressed-inode tests in task 7 and `fsck.erofs` on reference fixtures in task 8.
4. xattr layout mistakes: ibody alignment, shared-xattr addressing, the ACL flag, the filter semantics, or a name over the scheme tables. Pinned by the xattr ports in task 3, the offset pins in task 1, and the libcomposefs should-fail assets in task 8.
5. Chunk-boundary errors: file sizes at chunk edges, zero-byte files, redirect formats. Pinned by the chunk ports in task 5 and the `mkfs.erofs` reference round-trips in task 8.

---

### Task 1: Crate scaffold and the on-disk format foundation

**Files:**
- Modify: `Cargo.toml` (workspace dependency `lz4_flex`)
- Create: `crates/naedoko-erofs/Cargo.toml`, `crates/naedoko-erofs/src/lib.rs`, `crates/naedoko-erofs/src/format.rs`
- Create: `docs/erofs.md`

**Interfaces:**
- Produces: the crate skeleton with the `ErofsError` taxonomy in `lib.rs` (variants at minimum: `BadMagic`, `Truncated { needed: u64, have: u64 }`, `BudgetExceeded { budget: i64, path: String }`, `DepthCapExceeded { depth: u32 }`, `DirentCycle { path: String }`, `UnsupportedCompression { algo: u8 }`, `DecompressFailed { nid: Nid }`, `BadName { name: String }`, `BadObjectHash { hash: String }`, `MissingBacking { path: String }`, `MissingComposefsHeader`, `IbodyOverflow { name: String }`, `UnknownXattrScheme { name: String }`, `Io(#[from] std::io::Error)`), and `format.rs` with zerocopy on-disk structs: `Superblock`, `InodeCompact`, `InodeExtended`, `Dirent`, `XattrIbodyHeader`, `XattrEntry`, plus newtypes `Nid(u32)`, `BlockNo(u32)`, `ChunkIndex(u32)` with checked arithmetic. Constants: `SUPERBLOCK_OFFSET = 1024`, `BLOCK_SIZE = 4096`, `BLOCK_SIZE_BITS = 12`, `COMPACT_INODE_SIZE = 32`, `DIRENT_SIZE = 12`, the xattr index table with prefixes, the long-prefix bit and mask.

- [ ] **Step 1: Write the failing offset-pinning tests**

For each on-disk struct: a const assertion on `size_of` (superblock 128, compact inode 32, dirent 12, ibody header 12) and a test pinning each field's byte offset and endianness against the `erofs_fs.h` facts (read the header from the kernel source or the Go comments that cite it; cite the source line in each test's doc).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p naedoko-erofs`
Expected: FAIL, items not defined.

- [ ] **Step 3: Implement the scaffold, error taxonomy and format structs**

`docs/erofs.md` records: the format facts above, the `erofs_fs.h` provenance with the libcomposefs cross-check, the emitted feature set (chunk-based uncompressed inodes, ibody xattrs, zero name filter), and the LZO coverage gap. The workspace gains `lz4_flex` pinned as in the constraints.

- [ ] **Step 4: Run the full gate set**

Run: `cargo test -p naedoko-erofs && cargo clippy --workspace --all-targets -- -D warnings && cargo deny check && sh hack/check-pure-rust.sh && sh hack/check-ordered-collections.sh`
Expected: green; `cargo tree -e normal` shows lz4_flex without the frame feature.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/naedoko-erofs docs/erofs.md
git commit -m "feat(erofs): add the format foundation and error taxonomy"
```

### Task 2: The emitter input model and node collection

**Files:**
- Create: `crates/naedoko-erofs/src/emit/mod.rs`, `crates/naedoko-erofs/src/emit/model.rs`, `crates/naedoko-erofs/src/emit/collect.rs`
- Test: inline `#[cfg(test)]` in `collect.rs`

**Interfaces:**
- Consumes: task 1's `ErofsError` and newtypes.
- Produces: the public input model and collection:

```rust
pub struct ImageSpec { pub prefix: String, pub root: DirSpec }
pub enum EntrySpec { File(FileSpec), Dir(DirSpec), Symlink(SymlinkSpec), Whiteout(WhiteoutSpec) }
pub struct DirSpec { /* name, mode, uid, gid, xattrs, children: Vec<EntrySpec> */ }
pub struct FileSpec { /* name, mode, uid, gid, xattrs, content: FileContent */ }
pub enum FileContent { Object(String), Bytes(Vec<u8>) } // chunked redirect vs inline
pub struct SymlinkSpec { /* name, mode, uid, gid, xattrs, target: String */ }
pub struct WhiteoutSpec { /* name */ }
```

Field types are the implementer's call guided by the Go `emitNode` fields (emit.go:96-120); every field carries rustdoc. Collection flattens the tree into the ordered node list with validation (path shape, name bytes, uid/gid ranges, object-hash shape, xattr schemes), porting `collectEmitNodes`, `appendWhiteouts`, `checkXattrSchemes` and `synthesizeXattrs` (emit.go:235-350) — synthesis in this task, encoding in task 3.

- [ ] **Step 1: Write the failing tests**

Port from emit_test.go: `TestEmitEmptyTree` (:231), `TestEmitRootOnly` (:238), `TestEmitUidOutOfRange` (:545), `TestEmitMaliciousObjectHash` (:559), `TestEmitXattrUnknownScheme` (:512), plus path-shape cases (empty name, slash inside a name, name over the EROFS limit, duplicate paths).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p naedoko-erofs`

- [ ] **Step 3: Implement the model and collection**

- [ ] **Step 4: Run tests to verify they pass; clippy clean**

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-erofs
git commit -m "feat(erofs): add the input model and node collection"
```

### Task 3: xattr encoding

**Files:**
- Create: `crates/naedoko-erofs/src/emit/xattrs.rs`
- Test: inline `#[cfg(test)]`

**Interfaces:**
- Consumes: task 2's node model; task 1's `XattrIbodyHeader`/`XattrEntry`.
- Produces: ibody xattr encoding — index/prefix resolution (`xattrIndexFor`, xattr.go/xattrIndexPrefix), ibody entry layout with 4-alignment (`ibodyEntries`, emit.go:202-233), the ACL `has_acl` flag, oversize rejection with `IbodyOverflow`.

- [ ] **Step 1: Write the failing tests**

Port: `TestEmitXattrsPassThrough` (:477), `TestEmitXattrOversizedIbody` (:527), `TestEmitXattrACLSetsHasACLFlag` (:667), plus a unit table for index/prefix resolution including the long-name prefix bit.

- [ ] **Step 2: Run tests to verify they fail**

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run tests; clippy clean**

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-erofs
git commit -m "feat(erofs): encode inode-body xattrs"
```

### Task 4: Layout: NIDs, dirents, block accounting

**Files:**
- Create: `crates/naedoko-erofs/src/emit/layout.rs`
- Test: inline `#[cfg(test)]`

**Interfaces:**
- Consumes: tasks 2-3.
- Produces: deterministic layout — NID assignment (root dotdot handling per `TestEmitPaddedRootDotDotNID`, dotdot_nid_test.go:74), dirent planning with per-block packing (`planDirents`, emit.go:534-570) and bytewise name sorting (`TestEmitSortsDirents`), inode slot and block accounting (`layoutNodes`, emit.go:375-530) with the 32-byte slot floor.

- [ ] **Step 1: Write the failing tests**

Port: `TestEmitSortsDirents` (:427), `TestEmitLargeDirFlatPlain` (:445), `TestEmitInodeBlockPadding` (:588), `TestEmitPaddedRootDotDotNID` (dotdot_nid_test.go:74 — this test crafts padded-root images; port the crafting into a test-support module).

- [ ] **Step 2: Run tests to verify they fail**

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run tests; clippy clean**

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-erofs
git commit -m "feat(erofs): assign NIDs and plan dirent blocks"
```

### Task 5: Render and emit

**Files:**
- Create: `crates/naedoko-erofs/src/emit/render.rs`
- Modify: `crates/naedoko-erofs/src/emit/mod.rs` (the public entry)
- Test: inline `#[cfg(test)]`

**Interfaces:**
- Consumes: tasks 1-4.
- Produces:

```rust
/// Emits the composefs/EROFS image for the spec. Deterministic: the
/// output is a pure function of the spec. The image carries the
/// composefs header (ported verbatim from the Go emitter; its bytes
/// are pinned by test).
pub fn emit(spec: &ImageSpec) -> Result<Vec<u8>, ErofsError>;
```

The render ports `renderImage` (emit.go:580-679) plus `EmitImage`'s composition (emit.go:14-87): superblock, inode table, dirent blocks, chunk-based file inodes with the chunk format from `TestEmitFileRedirectAndChunks`/`TestEmitChunkBoundaries`, inline byte content, symlinks, whiteouts as char devices, the composefs header.

- [ ] **Step 1: Write the failing tests**

Port: `TestEmitImageStructure` (:108), `TestEmitFileRedirectAndChunks` (:255), `TestEmitZeroByteFile` (:312), `TestEmitChunkBoundaries` (:342), `TestEmitSymlink` (:366), `TestEmitDirXattrsAndNlink` (:397), `TestEmitComposefsHeader` (:618), `TestEmitDeterministic` (:573).

- [ ] **Step 2: Run tests to verify they fail**

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run tests; clippy clean**

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-erofs
git commit -m "feat(erofs): render deterministic composefs images"
```

### Task 6: The structural verifier

**Files:**
- Create: `crates/naedoko-erofs/src/verify.rs`
- Create: `crates/naedoko-erofs/tests/support/mod.rs` (the synthetic-image crafter ported from `internal/testutil/composefsfx`; test-only)
- Test: inline `#[cfg(test)]` in `verify.rs` plus the hostile-image tests under `tests/`

**Interfaces:**
- Consumes: task 1's format types; the composefs header from task 5.
- Produces:

```rust
/// Validates the image's structural invariants: superblock, composefs
/// header, dirent connectivity, budgets and depth caps. Fails with a
/// named ErofsError on any violation.
pub fn validate(image: &[u8]) -> Result<(), ErofsError>;

/// Parses the image into an ordered map from path to node info.
pub fn parse(image: &[u8]) -> Result<BTreeMap<String, NodeInfo>, ErofsError>;

pub struct NodeInfo { /* nid, kind, mode, uid, gid, size, xattrs: the fields phase 5 needs */ }
```

The walk ports `Parse`/`Validate`/`parseWalk`/`parseDirentBlock` (erofs.go:49-412) and `parseSuperblock`/`readInodeXattrs` (xattr.go:63-196), with the budget formula and depth cap from the constraints.

- [ ] **Step 1: Write the failing tests**

Port: `TestParseRejectsMissingComposefsHeader` (emit_test.go:651), `TestParseRejectsTamperedDotDot` (dotdot_nid_test.go:133), the budget suite (walk_budget_test.go: `TestWalkBudgetFor` :245, `TestParseBudgetScalesWithInodes` :273, `TestParseBudgetStopsDiamondChain` :341, `TestParseSmallDiamondStillParses` :354, `TestParseDepthCapStopsRootLoop` :376). The diamond/loop images come from the ported crafter in `tests/support`.

- [ ] **Step 2: Run tests to verify they fail**

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run tests; clippy clean**

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-erofs
git commit -m "feat(erofs): verify emitted image structure"
```

### Task 7: The foreign-artifact reader with compressed-inode decode

**Files:**
- Create: `crates/naedoko-erofs/src/reader.rs`
- Test: inline `#[cfg(test)]`

**Interfaces:**
- Consumes: tasks 1 and 6 (format types, budget logic shared with the verifier; the synthetic-image crafter from `tests/support` for the hostile-walk tests).
- Produces:

```rust
/// A resolved backing object: the path is relative to the object store.
pub type ResolveObject<'a> = &'a mut dyn FnMut(&str) -> Result<Vec<u8>, std::io::Error>;

/// The walked artifact, ordered by path; phase 5 assembles the stage
/// tree from it.
pub fn walk(image: &[u8], prefix: &str, resolve: ResolveObject<'_>) -> Result<ReadTree, ErofsError>;

pub struct ReadTree { pub entries: BTreeMap<String, ReadEntry> }
pub struct ReadEntry { /* kind, mode, uid, gid, xattrs, content — the fields walkDir feeds the stage tree */ }
```

The walk logic (budgets, cycle rejection, ancestor tracking, redirect-to-object-hash resolution, whiteout handling, `withoutComposefsXattrs` filtering) ports `BuildTree`/`walkDir`/`objectHashFromRedirect` (composefs.go). The decode layer — inode variants including compact and extended, chunk-based and inline data, compressed payloads — is written from `erofs_fs.h` facts, NOT translated from go-diskfs. LZ4 block decode via `lz4_flex::block`; deflate via `flate2`; any other algorithm (including LZO) fails with `UnsupportedCompression`.

- [ ] **Step 1: Write the failing tests**

Port: `TestBuildTreeComposefs` (composefs_test.go:59), `TestBuildTreeComposefsMissingBacking` (:149), `TestBuildTreeComposefsRejectsGarbage` (:159), `TestBuildTreeBudgetStopsDiamondChain` (walk_budget_test.go:306), `TestBuildTreeSmallDiamondStillWalks` (:323), `TestBuildTreeRejectsDirentCycle` (walk_cycle_test.go:14). New tests for the decode layer: a hand-crafted LZ4-compressed inode round-trips to the exact original bytes (craft with `lz4_flex::block::compress`); a truncated LZ4 payload fails with `DecompressFailed`; an LZO-marked inode fails loudly with `UnsupportedCompression`; a deflate payload decodes through `flate2`.

- [ ] **Step 2: Run tests to verify they fail**

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run tests; clippy clean**

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-erofs
git commit -m "feat(erofs): read foreign artifacts with compressed inodes"
```

### Task 8: Corpus, fixtures and oracles

**Files:**
- Create: `hack/erofs-gen.sh` (mirrors `hack/ext4-gen.sh`: podman, `fedora:41`, `dnf -y install erofs-utils`, `mkfs.erofs` per scenario manifest)
- Create: `crates/naedoko-erofs/testdata/` (committed: the mkfs reference fixtures and the libcomposefs assets with recorded SHA-256s)
- Create: `crates/naedoko-erofs/tests/oracle.rs`
- Modify: `hack/check-exec-command.sh` (exclusion for the new file), `.github/workflows/rust.yml` (Linux job: `apt-get install -y erofs-utils`)

**Interfaces:**
- Consumes: `emit`, `validate`, `parse`, `walk` from tasks 5-7.
- Produces: the oracle suite and the committed corpus.

- [ ] **Step 1: Write the fixture generator and generate the corpus**

`hack/erofs-gen.sh` builds reference images with `mkfs.erofs` across the erofs-utils scenario list the spec names: xattr layouts, xattrs crossing block boundaries, chunk-based inodes, long names. The libcomposefs assets (honggfuzz crash dumps, the should-fail set) download from the tagged release or the repository tree at https://github.com/containers/composefs and commit with a SHA-256 manifest.

- [ ] **Step 2: Write the oracle tests**

`tests/oracle.rs`, skip-if-absent with the discovery order from the constraints (env var dir, PATH, podman): `fsck.erofs` on an emitted image exits clean; `fsck.erofs` on each committed mkfs reference fixture exits clean (they are valid foreign inputs); the should-fail set fails `validate` or `fsck.erofs` with named errors; `parse` and `walk` read the mkfs fixtures back and recover the staged trees; the honggfuzz dumps never panic the reader (errors are fine). One always-on test asserts the recorded SHA-256s of every committed asset.

- [ ] **Step 3: Update the gates and CI**

The exec-gate exclusion with a comment; the `rust.yml` Linux apt line gains `erofs-utils`.

- [ ] **Step 4: Run everything**

Run: `cargo test -p naedoko-erofs && sh hack/check-exec-command.sh`
Expected: green locally with podman present; CI Linux runs the tools natively.

- [ ] **Step 5: Commit**

```bash
git add hack/erofs-gen.sh crates/naedoko-erofs/testdata crates/naedoko-erofs/tests/oracle.rs hack/check-exec-command.sh .github/workflows/rust.yml Cargo.lock
git commit -m "test(erofs): add the mkfs reference corpus and erofs-utils oracles"
```

### Task 9: Fuzz target, determinism pin and phase exit

**Files:**
- Create: `crates/naedoko-erofs/fuzz/` (mirrors the qcow2 fuzz layout: own workspace `Cargo.toml`, `rust-toolchain.toml` pin, `fuzz_targets/reader.rs`, seeded `corpus/reader/`, committed `Cargo.lock`)
- Modify: `.github/workflows/rust-fuzz.yml` (run the erofs `reader` target)
- Modify: `docs/plans/2026-12-25-rust-erofs.md` (corrections paragraph, only if execution found defects)

**Interfaces:**
- Consumes: `walk`, `validate`, `parse`, `emit`.
- Produces: the phase 4b exit proof.

- [ ] **Step 1: Write the fuzz target**

`reader.rs`: arbitrary bytes through `validate` (errors fine, panics bugs), then `walk` with a resolver that fails every lookup (the fuzz harness never resolves backing objects), reading the whole tree. Seed the corpus with emitted images, one mkfs reference fixture, and the honggfuzz dumps.

- [ ] **Step 2: Write the determinism self-pin**

Two `emit` calls on a fixed non-trivial `ImageSpec` produce byte-identical output, pinned as a named SHA-256 constant; a third build on the mkfs fixture manifest confirms `parse` recovers the same tree both times.

- [ ] **Step 3: Run the full gate set**

Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all --check && cargo deny check && sh hack/check-exec-command.sh && sh hack/check-pure-rust.sh && sh hack/check-ordered-collections.sh`
Expected: green; oracles run locally via podman or native tools.

- [ ] **Step 4: Run the Go gates to confirm the frozen window**

Run: `gofmt -l . && go vet ./... && go test -short ./...`
Expected: unchanged, green (this plan touches no Go code).

- [ ] **Step 5: Append the corrections paragraph if execution found plan defects, then commit**

```bash
git add crates/naedoko-erofs/fuzz .github/workflows/rust-fuzz.yml docs/plans/2026-12-25-rust-erofs.md
git commit -m "test(erofs): pin determinism and fuzz the reader"
```

## Corrections recorded after execution

Task 8 assumed the reader accepts plain mkfs.erofs output. Plain EROFS has no composefs header, so bytes 0..32 are zero padding. The oracle patches the header in memory before parse and walk. Three of four mkfs scenarios recover fully. The chunk-based scenario is out of contract because plain EROFS uses device-block chunks while composefs artifacts always redirect. This is documented in docs/erofs.md.

The kernel header moved during the phase. The old path include/uapi/linux/erofs_fs.h now returns 404 on master. The facts come from fs/erofs/erofs_fs.h. docs/erofs.md and test citations use the current path.

The compressed decode has a loud-error floor. UnsupportedCompressedLayout covers fragment inodes, big pclusters, interlaced placement, extent records, and compact 2-byte indexes above 4 KiB lclusters. The floor is recorded so task 8 fixtures at default mkfs settings stay within the decodeable set.

Non-0padding LZ4 streams use a trailing-zero trim. A pathological unpadded stream that ends in zero literals is trimmed incorrectly and fails with DecompressFailed rather than decoding to wrong bytes.

FileContent changed from Object(String) to Object { hash, size }. The plan carried only the hash. The Go anchor sets en.size from the content length at emit.go:266 and enforces the u32::MAX bound at emit.go:435. Task 4 added the size field to match.

ErofsError gained variants beyond the at-minimum list. BadOwner reports uid or gid outside the 16-bit compact inode range. FileTooLarge reports a file larger than u32::MAX for u32 i_size. DirentOverflow reports a name that does not fit in a dirent block. UnsupportedCompressedLayout reports the decode floor above.

2026-12-26, final review: three divergences from the Go anchor are now recorded in docs/erofs.md. The emitter errors when the root NID does not fit the superblock's u16 rootnid_2b field where the Go emitter silently truncates (emit.go:619); unreachable at sane sizes. Files above u32::MAX error with FileTooLarge instead of switching to extended inodes; the Go anchor errors too, so this is anchor parity. The reader skips root-level whiteout char devices after validating them where the Go BuildTree errors on the missing redirect; the skip is load-bearing because the crate's own V1 output carries the 256-entry whiteout stub table and could not be walked back without it.

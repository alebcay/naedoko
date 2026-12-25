# Rust rewrite, phase 4a: the disk container trio — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver `naedoko-qcow2`, `naedoko-fat` and `naedoko-gpt`, and prove the phase 4 exit for the trio: `qemu-img check` clean on a disk composed from all three.

**Architecture:** Translation, not spec-driven work: `internal/disk/qcow2.go` and `internal/esp/fat32.go` are first-party Go code and stay the behavioral anchors, while the Rust surface is idiomatic (thiserror enums, `naedoko_block::BlockDevice` sinks, newtypes and builders, checked arithmetic, ordered collections). The GPT crate is new code over the adopted `gptman` dependency, pinning the two-partition layout that `internal/pipeline/offline_disk.go` hard-codes. A dev-only composition crate stands in for the phase 5 binary crate: it builds a FAT32 ESP inside a GPT disk, wraps that in qcow2, and validates the result with `qemu-img`, `mtools` and fsck, all skip-if-absent.

**Tech Stack:** the phase 1-3 workspace conventions; `gptman` (default features off) and `flate2` (rust backend) join the workspace dependencies. Dev: `tempfile`, plus the three sibling crates inside the composition crate only.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 4 (qcow2, fat, gpt in that order), the crate architecture table, the shared crate conventions, the ecosystem reuse audit (gptman adopted, qcow2 and FAT32 writers stay first-party) and the external corpora section (qemu-iotests invariants inform unit tests; `qemu-img check` and convert round-trips stay as oracles).

## Global Constraints

- Translation with an idiomatic surface. The Go sources are the behavioral authority; the Go API shapes are not. Concretely: no file-path entry points (callers own files; the crates sink to `BlockDevice`), no short-read `io.ReaderAt` semantics, no `map[string][]byte` inputs, no error strings as errors. Recorded 2026-12-25 by the project owner: "even if translating from Go, don't translate over directly unless it is a good fit in Rust."
- The three deliberate divergences from the Go behavior, decided in planning: (1) the qcow2 reader loads L2 entries on demand, never preallocated, so a hostile header cannot force a huge allocation (the Go reader preloads every cluster entry; the Rust reader is fuzz-facing). (2) `BlockDevice::read_at` is full-buffer-or-error, so the qcow2 reader errors past the virtual size instead of returning short reads with EOF. (3) the GPT crate adopts gptman's protective MBR rather than Go's hand-rolled CHS bytes; the semantics (type 0xEE entry, 0x55AA signature, whole-disk coverage) are pinned by test.
- Translation sources, with the facts they own: `internal/disk/qcow2.go` (the 72-byte big-endian v2 header, cluster bits 9..=22 with default 16, the 2^62 total-size cap, refcount blocks of 32768 entries, the copied flag 1<<63, the compressed flag 1<<62, the offset mask 0x00fffffffffffe00, 512-byte compressed-span sectors, zero-cluster skipping); `internal/esp/fat32.go` (8.3-only names, the 1980-01-01 date pins with zero times, FSInfo free-cluster accounting, the EOC and media constants, the u32 size-field limit, capacity rejection); `internal/pipeline/offline_disk.go` and `internal/pipeline/offline_bootable.go` (ESP at LBA 2048, 512 MiB ESP, root at LBA 1050624, 33-sector backup region, the two labels, `rootPartitionType`'s arch table with the kernel-version fallback).
- Production dependencies: `naedoko-block`, `thiserror`, `zerocopy`, and for qcow2 `flate2` with `default-features = false, features = ["rust_backend"]` (raw DEFLATE for compressed clusters; the Go comment calls it "a raw deflate stream, no zlib header"). For gpt: `gptman = "3"` with `default-features = false` (keeps the Linux-only nix feature out; zero runtime dependencies otherwise). No format crate depends on another format crate; only the composition crate sees all three. `cargo deny check` must stay green; both additions are MIT OR Apache-2.0.
- Workspace rules hold: `license.workspace = true`, `[lints] workspace = true`, `overflow-checks = true`, ordered collections only, `clippy::unwrap_used`/`expect_used` denied outside tests, `missing_docs` denied on public items, rustdoc on everything public. All arithmetic is checked; invalid input fails with the crate's error enum, never a panic.
- Determinism: nothing reads wall-clock time. The FAT dates are pinned (creation 1980-01-01, modification time zero, modification and access dates 1980-01-01), GUIDs are caller-supplied, file emission is in sorted path order, and the qcow2 output is a pure function of the raw input. Identical inputs produce identical bytes; the composition crate pins this with SHA-256.
- Oracle tests are skip-if-absent, per AGENTS.md. They never gate on a host without the tool. Each oracle test file enters the `hack/check-exec-command.sh` exclusion list in the same task that creates it, with a comment. Tool discovery mirrors `crates/naedoko-ext4/tests/tools.rs` (env var first, then PATH, then known prefixes; no LookPath). Test files start with a one-sentence `//!` doc line then `#![allow(clippy::unwrap_used, clippy::expect_used)]`.
- Scope boundary: `BuildESP`'s shim-config generation, `assembleDisk`, `convertToQCOW2`'s atomic-rename wrapper and any root-filesystem content are phase 5 pipeline logic. The Go tree is untouched by this plan; it stays the shipped tool until cutover. The composed-disk test uses deterministic pattern bytes as the root partition content, not a filesystem.
- No new fixtures and no container harness in this plan: every input is synthetic and in memory or a sparse temp file. Podman and limactl are reserved for the erofs and xfs plans.
- Execution: worktree branch `2026-12-25-rust-disk-trio`, subagent-driven with per-task review, merge to local main, no push. Commits follow the AGENTS.md conventional format, scope `qcow2`, `fat`, `gpt`, `block`, `compose`, `ci` or `workspace`. Fix commits, never amend. Implementer subagents never push and never commit anything under `.superpowers/`.
- docs/ needs no update from this plan: the Go documents describe the Go tool and change at cutover; the Rust documentation is rustdoc. A corrections paragraph may be appended to this plan at exit, as in phase 3b.

## Review Focus

1. Refcount or L2 inconsistency on images that outgrow the first refcount block (32768 clusters, so a virtual size past 2 GiB at the default 64 KiB clusters). `qemu-img check` exists to catch exactly this. Pinned by the refcount-growth test in task 3 and the qemu-img oracles in tasks 5 and 10.
2. FAT free-cluster accounting drift: the FSInfo free count, the FAT chains and the allocated clusters disagree, so firmware or fsck sees a corrupt filesystem. Pinned by the FSInfo assertions in task 7, the read-back round trip in task 7, and the mtools and fsck oracles in task 8.
3. GPT placement and type-GUID errors: the backup header not at the last sector, the entry array overlapping partition data, or a type GUID written in display order instead of the on-disk mixed-endian order (the classic 4F68BCE3... vs E3BC684F... trap). Pinned by the byte-level GUID test, the gptman read-back and the protective-MBR assertions in task 9, and qemu-img in task 10.
4. Non-determinism: iteration order, time or GUID regeneration leaking into output bytes. Pinned by the two-build identity tests in tasks 9 and 10.
5. Corrupt or hostile qcow2 headers: a huge virtual-size field, offsets past the file, or a truncated compressed stream must fail with a named error, not panic, abort or allocate wildly. Pinned by the header-bound tests in task 4, the checked arithmetic everywhere, and the fuzz target in task 5.

---

### Task 1: Workspace scaffold: four crates, two dependencies

**Files:**
- Modify: `Cargo.toml` (workspace dependencies: `flate2`, `gptman`)
- Create: `crates/naedoko-qcow2/Cargo.toml`, `crates/naedoko-qcow2/src/lib.rs`
- Create: `crates/naedoko-fat/Cargo.toml`, `crates/naedoko-fat/src/lib.rs`
- Create: `crates/naedoko-gpt/Cargo.toml`, `crates/naedoko-gpt/src/lib.rs`
- Create: `crates/naedoko-compose-tests/Cargo.toml`, `crates/naedoko-compose-tests/src/lib.rs`

**Interfaces:**
- Produces: empty library crates `naedoko-qcow2`, `naedoko-fat`, `naedoko-gpt`, each with a crate-level doc line and nothing public yet, plus `naedoko-compose-tests` marked `publish = false` with dev-dependencies on the three crates, `naedoko-block` and `tempfile`. The workspace gains `flate2 = { version = "1", default-features = false, features = ["rust_backend"] }` and `gptman = { version = "3", default-features = false }`.

- [ ] **Step 1: Create the four crates with workspace-standard manifests**

Each `Cargo.toml` copies the `naedoko-ext4` pattern: `edition.workspace = true`, `license.workspace = true`, `[lints] workspace = true`, the crate's own dependencies under `[dependencies]`. Each `src/lib.rs` holds one `//!` doc sentence describing the crate.

- [ ] **Step 2: Run the full gate set**

Run: `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo deny check && sh hack/check-pure-rust.sh && sh hack/check-exec-command.sh && sh hack/check-ordered-collections.sh`
Expected: all pass. `cargo tree -e normal` shows gptman with no nix and flate2 with miniz_oxide only.

- [ ] **Step 3: Commit**

```bash
git add Cargo.toml Cargo.lock crates/naedoko-qcow2 crates/naedoko-fat crates/naedoko-gpt crates/naedoko-compose-tests
git commit -m "feat(workspace): scaffold the disk container crates"
```

### Task 2: qcow2 geometry, header and error taxonomy

**Files:**
- Create: `crates/naedoko-qcow2/src/lib.rs` content (consts, `Qcow2Error`, geometry functions)
- Test: inline `#[cfg(test)]` in `lib.rs`

**Interfaces:**
- Consumes: `naedoko_block::BlockDevice`, `thiserror`.
- Produces:

```rust
pub const MAGIC: [u8; 4] = *b"QFI\xfb";
pub const DEFAULT_CLUSTER_BITS: u32 = 16;
pub const MIN_CLUSTER_BITS: u32 = 9;
pub const MAX_CLUSTER_BITS: u32 = 22;
pub const MAX_TOTAL_SIZE: u64 = 1 << 62;

#[derive(Debug, Error)]
pub enum Qcow2Error {
    BadMagic { found: [u8; 4] },
    UnsupportedVersion { version: u32 },
    InvalidClusterBits { bits: u32 },
    VirtualSizeTooLarge { size: u64 },
    SourceTooShort { needed: u64, available: u64 },
    RefcountTableOutOfRange { offset: u64, file_size: u64 },
    L1TableOutOfRange { offset: u64, file_size: u64 },
    L2TableOutOfRange { offset: u64, file_size: u64 },
    CompressedClusterCorrupt { cluster: u64 },
    Io(#[from] std::io::Error),
}

/// Rounds a virtual size up to a whole cluster count and returns
/// (total_size, clusters); rejects cluster bits and sizes out of range.
pub fn geometry(virtual_size: u64, cluster_bits: u32) -> Result<(u64, u64), Qcow2Error>;
```

The geometry module also carries the private placement math ported from `newQCOW2Writer` (qcow2.go:84-138): header cluster, refcount table clusters, refcount block count from the cluster total, L1 size, and the host-cluster bump order. Big-endian encoding uses zerocopy byte-order types or explicit `to_be_bytes`; either way one place owns all encoding.

- [ ] **Step 1: Write the failing tests**

Port `TestQCOW2Writer_TotalSize` (qcow2_test.go:13) as `total_size_rounds_up_to_clusters`, plus new table-driven cases: cluster bits 9 and 22 accepted, 8 and 23 rejected with `InvalidClusterBits`; a virtual size above `MAX_TOTAL_SIZE` rejected with `VirtualSizeTooLarge`; a header encode test asserting the exact 72 bytes for one fixed input (magic `QFI\xfb`, version 2, cluster bits 16, and the computed size, L1 and refcount offsets per the layout comment in qcow2.go:14-31).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p naedoko-qcow2`
Expected: FAIL, items not defined.

- [ ] **Step 3: Implement consts, `Qcow2Error`, `geometry`, header encode**

Translate the math from `newQCOW2Writer` directly; checked arithmetic throughout.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p naedoko-qcow2`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-qcow2
git commit -m "feat(qcow2): add geometry, header and error types"
```

### Task 3: qcow2 writer: refcounts, L1/L2, sparseness, streaming

**Files:**
- Create: `crates/naedoko-qcow2/src/write.rs`
- Test: inline `#[cfg(test)]` in `write.rs`

**Interfaces:**
- Consumes: task 2 geometry and errors; `naedoko_block::BlockDevice`.
- Produces:

```rust
/// Converts a raw disk image into a sparse qcow2 v2 image. Reads
/// `virtual_size` bytes from `src` cluster by cluster; zero clusters
/// stay unallocated (L2 entry and refcount zero). Streams: memory use
/// is one cluster plus the tables.
pub fn convert_raw<S: BlockDevice + ?Sized, D: BlockDevice + ?Sized>(
    dst: &mut D,
    src: &S,
    virtual_size: u64,
    cluster_bits: u32,
) -> Result<(), Qcow2Error>;
```

- [ ] **Step 1: Write the failing tests**

Four tests, first three on `InMemory` devices: `sparse_clusters_skipped` (port of qcow2_sparse_test.go:11; parse the emitted file's L1/L2/refcount structure with byte-level reads in the test and assert zero entries for zero clusters and set entries with the copied flag for data clusters), `all_zero_image_is_small` (port of qcow2_sparse_test.go:45; the output size equals the computed header, table and refcount-block footprint with no data clusters), `thin_round_trip` (port of qcow2_test.go:105: data scattered at cluster edges, then read back with a test-local qcow2-to-raw expander and compared). The fourth, `refcount_growth_past_first_block`, uses `naedoko_block::SparseFile` via `tempfile` with a virtual size of 5 GiB (81920 clusters at 64 KiB, past two refcount blocks): assert the refcount table carries three live block offsets and the file stays small because most clusters are zero. Also `short_source_fails_cleanly`: `src` smaller than `virtual_size` fails with `SourceTooShort`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p naedoko-qcow2`
Expected: FAIL, `convert_raw` not defined.

- [ ] **Step 3: Implement `convert_raw`**

Port `ConvertRawToQCOW2` (qcow2.go:153-296): stream cluster by cluster, skip zero clusters, allocate host clusters in the Go order (refcount blocks first per the placement math, L1, L2s, data), set L2 entries with `qcow2CopiedFlag`, refcount 1 per allocated cluster, then write header, refcount table, refcount blocks, L1, L2s. The `UnexpectedEof` from `read_at` maps to `SourceTooShort`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p naedoko-qcow2 && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS, no warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-qcow2
git commit -m "feat(qcow2): write sparse v2 images from block devices"
```

### Task 4: qcow2 reader: mapping, holes, compressed clusters

**Files:**
- Create: `crates/naedoko-qcow2/src/read.rs`
- Test: inline `#[cfg(test)]` in `read.rs`

**Interfaces:**
- Consumes: task 3's writer for round-trip tests; `flate2` raw DEFLATE (`flate2::read::DeflateDecoder`).
- Produces:

```rust
pub struct Qcow2Reader<B: BlockDevice> { /* src, virtual_size, cluster bits, L1 table */ }

impl<B: BlockDevice> Qcow2Reader<B> {
    /// Validates the header and the L1 table against the device size.
    /// L2 entries load on demand; nothing is preallocated per cluster.
    pub fn open(src: B) -> Result<Self, Qcow2Error>;
    pub fn virtual_size(&self) -> u64;
}

impl<B: BlockDevice> BlockDevice for Qcow2Reader<B> { /* read_at, size */ }
```

- [ ] **Step 1: Write the failing tests**

Port from qcow2_test.go: `rejects_bad_magic` (:73) and `rejects_too_short` (:80) with the exact variants; `reader_read_at` (:126) covering unaligned offsets, reads crossing cluster boundaries, unallocated clusters reading as zeros, and `read_at` past the virtual size erroring per the `BlockDevice` contract; `compressed_cluster` (:219) building a hand-crafted compressed descriptor (encode with `flate2::write::DeflateEncoder`, then place the descriptor with the compressed flag and the 512-byte-sector span per `compressedSpan`, qcow2.go:452-461) and reading it back; plus `round_trips` running the writer output of several sizes through the reader and comparing bytes. Also `round_trip_fuzz_seeds`: the deterministic PRNG loop port of qcow2_fuzz_test.go:12 with seed 42 and the Go size list (65536, 65537, 131072, 196608, 20 MiB, 20 MiB + 1), implemented with a small test-local xorshift or LCG to avoid a dependency. Finally `hostile_header_rejected`: a header claiming a 2^60 virtual size on a 4 KiB device fails or reads without allocating per-cluster state.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p naedoko-qcow2`
Expected: FAIL, `Qcow2Reader` not defined.

- [ ] **Step 3: Implement the reader**

Port `openQCOW2` (qcow2.go:375-450) for validation, then `ReadAt`/`readSegment` (qcow2.go:475-532) with the on-demand L2 change: resolve `l1[l1_index]`, read the 8-byte L2 entry at the mapped offset, then zero-fill, follow, or decompress (`decompressCluster`, qcow2.go:534-549, via `DeflateDecoder` over the span bytes; short or corrupt streams yield `CompressedClusterCorrupt`). `size()` returns the virtual size; out-of-range reads error like `naedoko_block::InMemory` does.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p naedoko-qcow2`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-qcow2
git commit -m "feat(qcow2): read v2 images with compressed clusters"
```

### Task 5: qcow2 fuzz target and qemu-img oracles

**Files:**
- Create: `crates/naedoko-qcow2/fuzz/Cargo.toml`, `crates/naedoko-qcow2/fuzz/rust-toolchain.toml`, `crates/naedoko-qcow2/fuzz/fuzz_targets/reader.rs`, `crates/naedoko-qcow2/fuzz/corpus/` (seeded), `crates/naedoko-qcow2/fuzz/Cargo.lock`
- Create: `crates/naedoko-qcow2/tests/oracle.rs`
- Modify: `hack/check-exec-command.sh` (exclusion for `crates/naedoko-qcow2/tests/oracle.rs`)
- Modify: `.github/workflows/rust-fuzz.yml` (run the `reader` target), `.github/workflows/rust.yml` (Linux job: `apt-get install qemu-utils mtools dosfstools`)

**Interfaces:**
- Consumes: task 4's `Qcow2Reader`, task 3's `convert_raw`.
- Produces: the `reader` cargo-fuzz target (mirrors the `naedoko-gvariant` fuzz directory shape exactly, including the toolchain pin) and the oracle module used again in task 10 (`tests/oracle.rs` exports nothing; it is a self-contained integration test).

- [ ] **Step 1: Write the fuzz target**

`reader.rs`: arbitrary bytes into `naedoko_block::InMemory`, `Qcow2Reader::open`; if open succeeds, read the whole virtual range in 4 KiB chunks and one read past the end. No panics, no aborts; errors are fine. Seed `fuzz/corpus/` with the writer's output for three inputs (all zeros, patterned data, one hand-built compressed cluster image).

- [ ] **Step 2: Write the oracle test**

`tests/oracle.rs`: build a 64 MiB raw image (patterned regions and zero regions), `convert_raw` to a `SparseFile` under `tempfile`, then, skip-if-absent: `qemu-img check` output contains "No errors were found"; `qemu-img info` reports the 64 MiB virtual size; `qemu-img convert -O raw` back to a second file whose SHA-256 equals the source's. Discovery mirrors `crates/naedoko-ext4/tests/tools.rs` (`NAEDOKO_QEMU_IMG` env var, then PATH, then known prefixes); no LookPath.

- [ ] **Step 3: Update the gates and CI**

`hack/check-exec-command.sh`: one exclusion line with a comment naming the file and the tools it runs. `rust-fuzz.yml`: a `cargo fuzz run reader -- -max_total_time=300` step and the artifacts path, copying the gvariant step shape. `rust.yml`: the Linux job installs `qemu-utils`, `mtools`, `dosfstools` in one apt step (used by tasks 8 and 10 as well), guarded by `runner.os == 'Linux'`.

- [ ] **Step 4: Run everything**

Run: `cargo test -p naedoko-qcow2 && sh hack/check-exec-command.sh && cargo fmt --all --check`
Expected: PASS, gate clean. Locally `qemu-img` exists at `/opt/homebrew/bin`, so the oracle runs; on hosts without it the test reports skip.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-qcow2 hack/check-exec-command.sh .github/workflows/rust-fuzz.yml .github/workflows/rust.yml
git commit -m "test(qcow2): add the reader fuzz target and qemu-img oracles"
```

### Task 6: fat32 model: paths, 8.3 names, builder, validation

**Files:**
- Create: `crates/naedoko-fat/src/lib.rs` (builder, `FatError`), `crates/naedoko-fat/src/names.rs`
- Test: inline `#[cfg(test)]` in both files

**Interfaces:**
- Produces:

```rust
#[derive(Debug, Error)]
pub enum FatError {
    InvalidGeometry { size_bytes: u64 },
    BadPath { path: String },
    InvalidName { name: String },
    NameCollision { name: String },
    FileTooLarge { size: u64 },
    CapacityExceeded { needed_bytes: u64, available_bytes: u64 },
    Io(#[from] std::io::Error),
}

pub struct Fat32Image { /* model: ordered tree, files in BTreeMap order */ }

impl Fat32Image {
    /// size_bytes is the partition size; hidden_sectors lands in the BPB
    /// (the ESP passes 2048). Rejects geometry outside the FAT32
    /// cluster range.
    pub fn new(size_bytes: u64, hidden_sectors: u32) -> Result<Self, FatError>;
    /// Adds one file at a slash-separated relative path, creating
    /// intermediate directories. Validated eagerly: path shape,
    /// 8.3-ability, case-insensitive uniqueness, the u32 size-field limit.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<&mut Self, FatError>;
}
```

`names.rs` owns `to83` (fat32.go:167-191) and the path rules from `addFile` (fat32.go:119-165). `write_into` arrives in task 7; the builder is usable but not emittable yet.

- [ ] **Step 1: Write the failing tests**

Port `TestTo83` (fat32_test.go:155) as the full table-driven `to83` test, `TestFAT32RejectsCaseInsensitiveNameCollisions` (:126) as `NameCollision`, and `TestFAT32RejectsFileBeyondSizeField` (:107) as `FileTooLarge`. Add path-shape cases from the Go validation: empty path, empty component, leading or trailing slash, `.` or `..` components.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p naedoko-fat`
Expected: FAIL.

- [ ] **Step 3: Implement the model**

`BTreeMap` for children; every collection ordered. The 8.3 fold and charset rules come straight from `to83`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p naedoko-fat && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-fat
git commit -m "feat(fat): add the file model and 8.3 name handling"
```

### Task 7: fat32 allocation and emission, with the round-trip harness

**Files:**
- Create: `crates/naedoko-fat/src/emit.rs`
- Test: inline `#[cfg(test)]` in `emit.rs` (includes the test-local read-back parser)

**Interfaces:**
- Consumes: task 6's `Fat32Image` model.
- Produces:

```rust
impl Fat32Image {
    /// Streams the complete filesystem to `dst`: boot sector, FSInfo,
    /// both FATs, the directory clusters, the file data. Consumes the
    /// builder. Deterministic: the byte output depends only on the
    /// model and the constructor arguments.
    pub fn write_into<D: BlockDevice + ?Sized>(self, dst: &mut D) -> Result<(), FatError>;
}
```

- [ ] **Step 1: Write the failing tests**

Port `TestFAT32ImageRoundTrip` (fat32_test.go:14) exactly: the seven EFI-shaped files including the multi-cluster 910 KB GRUB blob, written to an `InMemory` device of 512 MiB with 2048 hidden sectors, then read back by a test-local parser ported from `newFAT32Reader` (fat32_test.go; it follows the FAT chains and directory entries; it lives under `#[cfg(test)]`). Port `TestFAT32FSInfoFreeCount` (:86) as first-principles assertions: the FSInfo free count equals the data-cluster total minus allocated clusters, and both FAT copies are identical. Port `TestFAT32OverCapacityFailsCleanly` (:63) as `CapacityExceeded` with no panic. Add `dates_are_pinned`: the volume-label and file entries carry creation date 0x0021, modification time zero, modification and access dates 0x0021.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p naedoko-fat`
Expected: FAIL, `write_into` not defined.

- [ ] **Step 3: Implement allocation and emission**

Port `allocate`, `writeBootSectors`, `writeFATs`, `writeDirectories`, `writeFileData` (fat32.go:216-502) with the constants from fat32.go:33-54. One `write_at` path per region; cluster-sized buffers; no full-image buffer.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p naedoko-fat`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-fat
git commit -m "feat(fat): write FAT32 images with FSInfo accounting"
```

### Task 8: fat32 oracles: mtools and fsck

**Files:**
- Create: `crates/naedoko-fat/tests/oracle.rs`
- Modify: `hack/check-exec-command.sh` (exclusion for the new file)

**Interfaces:**
- Consumes: task 7's `write_into`.
- Produces: nothing used later; self-contained validation.

- [ ] **Step 1: Write the oracle test**

Build the round-trip file set into a `SparseFile` under `tempfile`. Skip-if-absent, in order: `mdir -i <img> ::/EFI/...` lists every added path (the listing is compared against the expected names); `mcopy -i <img> ::/<path> -` (or to a temp file) for each file, byte-compared against the input; `fsck_msdos -n` (macOS) or `fsck.vfat -n` (Linux) exits zero. Discovery: PATH plus known prefixes; mtools sits in `/opt/homebrew/bin` on this host. No LookPath.

- [ ] **Step 2: Run everything**

Run: `cargo test -p naedoko-fat && sh hack/check-exec-command.sh`
Expected: PASS locally with mtools and fsck_msdos present; gate clean.

- [ ] **Step 3: Commit**

```bash
git add crates/naedoko-fat/tests/oracle.rs hack/check-exec-command.sh
git commit -m "test(fat): validate images with mtools and fsck"
```

### Task 9: the block cursor and the GPT layout module

**Files:**
- Create: `crates/naedoko-block/src/cursor.rs`; modify `crates/naedoko-block/src/lib.rs` (module declaration)
- Create: `crates/naedoko-gpt/src/lib.rs`
- Test: inline `#[cfg(test)]` in both new files

**Interfaces:**
- Consumes: `gptman`, `naedoko_block::BlockDevice`.
- Produces:

```rust
// naedoko-block
pub struct BlockCursor<'a> { /* borrowed device + position */ }
impl<'a> BlockCursor<'a> {
    pub fn new(dev: &'a mut dyn BlockDevice) -> Self;
}
impl Read, Write, Seek for BlockCursor<'a>  // seek past EOF allowed like a sparse file

// naedoko-gpt
pub const SECTOR_SIZE: u64 = 512;
pub const ESP_START_LBA: u64 = 2048;
pub const ESP_SIZE_SECTORS: u64 = 1_048_576; // 512 MiB
pub const BACKUP_SECTORS: u64 = 33;
pub const ESP_LABEL: &str = "EFI System Partition";
pub const ROOT_LABEL: &str = "root";

pub mod type_guid {
    /// On-disk mixed-endian byte arrays; the canonical names are in the
    /// rustdoc of each constant.
    pub const EFI_SYSTEM_PARTITION: [u8; 16];
    pub const LINUX_FILESYSTEM: [u8; 16];
    pub const LINUX_ROOT_X86_64: [u8; 16];
    pub const LINUX_ROOT_ARM64: [u8; 16];
}

/// Port of rootPartitionType (offline_disk.go:17-41): the type describes
/// the image, never the build host; an empty arch falls back to the
/// kernel-version suffix (.x86_64, .aarch64); unknown arches get the
/// generic Linux filesystem type.
pub fn root_partition_type(arch: &str, kernel_version: &str) -> [u8; 16];

pub struct DiskLayout {
    pub total_bytes: u64,
    pub disk_guid: [u8; 16],
    pub esp_guid: [u8; 16],
    pub root_guid: [u8; 16],
    pub root_type_guid: [u8; 16],
}

#[derive(Debug, Error)]
pub enum GptError {
    DiskTooSmall { total_bytes: u64 },
    Gptman(#[from] gptman::Error),
    Io(#[from] std::io::Error),
}

/// Writes the protective MBR, the two partition entries, the primary
/// and backup headers and entry arrays at the fixed naedoko LBAs.
pub fn write_gpt<D: BlockDevice + ?Sized>(dst: &mut D, layout: &DiskLayout) -> Result<(), GptError>;
```

- [ ] **Step 1: Write the failing tests for `BlockCursor`**

Seek, read, write and bounds behavior over `InMemory`, including a seek past EOF followed by a write extending nothing (the device size governs). Run to see them fail, implement, run to see them pass.

- [ ] **Step 2: Write the failing tests for the layout module**

`root_partition_type` table ported from `TestRootPartitionType` (offline_disk_test.go:157-185) and the image-architecture fallback from `TestOfflineBuildRootPartitionTypeFollowsImageArchitecture` (:186), including the amd64-image-on-any-host rule. `guid_endianness`: each constant equals a test-local mixed-endian expansion of its canonical string ("4F68BCE3-E7CD-4DA1-BA5B-C654B2B52E42" expands to `[0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe7, 0xa1, 0x4d, ...]`). `write_gpt` on a 1 GiB `InMemory`: gptman's own `GPT::find_from` through a `BlockCursor` reads back two entries with the fixed LBAs (2048, 1050624), sizes, labels and GUIDs; byte-level assertions on the protective MBR (0xEE at offset 446, 0x55AA at 510, LBA start 1, size covering the disk capped at 0xFFFFFFFF); the backup header sits at the last sector. `disk_too_small_errors` and `deterministic_given_guids` (two writes, byte-identical output).

- [ ] **Step 3: Implement `BlockCursor`, then the layout module**

`write_gpt` builds a `gptman::GPT` with `GPT::new_from` over the `BlockCursor`, sets the two entries at partition numbers 1 and 2, and writes the table and the protective MBR with gptman's own functions. The root size is `total_bytes / 512 - 1050624 - 33` sectors; `DiskTooSmall` fires when that is not positive. Where gptman's defaults (entry count, usable LBAs) disagree with the pinned layout, the pinned layout wins; assert the outcome, not the intention.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p naedoko-block -p naedoko-gpt && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit (two commits: block, then gpt)**

```bash
git add crates/naedoko-block && git commit -m "feat(block): add a seekable cursor over block devices"
git add crates/naedoko-gpt && git commit -m "feat(gpt): pin the two-partition layout over gptman"
```

### Task 10: composition crate, determinism pins, phase exit

**Files:**
- Modify: `crates/naedoko-compose-tests/src/lib.rs` (doc line only), its `Cargo.toml` if dependencies changed
- Create: `crates/naedoko-compose-tests/tests/composed_disk.rs`
- Modify: `hack/check-exec-command.sh` (exclusion for the new file)
- Modify: `docs/plans/2026-12-25-rust-disk-trio.md` (corrections paragraph, only if execution found defects)

**Interfaces:**
- Consumes: `convert_raw` (task 3), `Fat32Image::write_into` (task 7), `write_gpt` and `DiskLayout` (task 9), `naedoko_block::{InMemory, SparseFile, BlockCursor}`.
- Produces: the phase 4a exit proof.

- [ ] **Step 1: Write the failing composition test**

One test builds the whole disk with fixed GUIDs and a fixed file set: a 512 MiB ESP image via `Fat32Image` into a `SparseFile` under `tempfile`; a 1 GiB raw `SparseFile` with `write_gpt`, the ESP copied in at LBA 2048 and deterministic pattern bytes (SHA-256-derived) filling the root partition exactly; then `convert_raw` to qcow2. Assertions, skip-if-absent for the tools: `qemu-img check` prints "No errors were found"; `qemu-img convert -O raw` round-trips byte-identical (SHA-256 compare); `mdir -i <raw>@@1048576` lists the ESP files through the partition offset. Always-on assertions: the GPT parses back (gptman through `BlockCursor`) with both entries at the pinned LBAs; two builds produce identical SHA-256 for the qcow2 output, pinned as a named constant.

- [ ] **Step 2: Run everything**

Run: `cargo test --workspace && sh hack/check-exec-command.sh && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo deny check && sh hack/check-pure-rust.sh && sh hack/check-ordered-collections.sh`
Expected: all green; qemu-img and mtools run on this host.

- [ ] **Step 3: Run the Go gates to confirm the frozen window**

Run: `gofmt -l . && go vet ./... && go test ./...`
Expected: unchanged, green (this plan touches no Go code).

- [ ] **Step 4: Append the corrections paragraph if execution found plan defects, then commit**

```bash
git add crates/naedoko-compose-tests hack/check-exec-command.sh docs/plans/2026-12-25-rust-disk-trio.md
git commit -m "test(compose): pin composed-disk determinism and qemu-img checks"
```

## Corrections recorded after execution

- Task 3 and task 8 Files blocks omitted the Cargo.toml and Cargo.lock companions that wiring the tempfile dev-dependency requires. Manifest and lock companions belong to the task that needs them. Fixed by 996fc40 and carried in 0183acb.
- Task 5 fuzz-harness wording "read the whole virtual range" is amended: the walk is clamped to 16 MiB as a fuzz-budget bound, plus one past-end read at the true virtual size. Fixed in b7640f7.
- Task 5 Files block omitted the sha2 dev-dependency the oracle needs for its SHA-256 compares.
- The local toolchain moved to clippy 1.100 during execution, surfacing manual_div_ceil (fixed by 6fd3677) and for_kv_map (fixed by 4799b70) in mid-flight commits. The CI toolchain pin should expect drift between gate runs.
- Task 9 BlockCursor signature became generic with a default parameter (BlockCursor<'a, D: BlockDevice + ?Sized = dyn BlockDevice>) to keep write_gpt's ?Sized bound without unsafe. The plan Interfaces text showed the simpler signature.
- The reader rejects in-bounds placements that differ from the exact naedoko layout, reporting them with the table-range errors; the Go reader bounds-checks only. Deliberate hardening, now documented in Qcow2Reader::open's rustdoc.
- The refcount entries per block derive from cluster_size/2, not the hardcoded 32768 the plan named; at the default cluster bits the values coincide, and the plan's "refcount blocks of 32768 entries" described the default-bits case, not the general rule. Go carries the latent non-default-bits bug; this port does not.
- Task 6's path-shape rejections (empty component, leading/trailing slash, . and .. components) are stricter than the Go anchor, which trims or skips them; the plan misattributed them to Go validation. The stricter rules stand.
- The plan's "streams: one cluster plus the tables" wording for convert_raw was inaccurate; the writer carries a cluster read buffer, a zero-detection buffer and O(clusters) allocation state, as the Go anchor does.

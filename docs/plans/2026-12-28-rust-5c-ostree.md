# Rust rewrite, phase 5c: naedoko-ostree — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver `naedoko-ostree`: the OSTree object-store reader (load, decompress, parse, walk, closure, selection), the repo synthesizer that turns a labeled `naedoko-stage` tree into a byte-exact bare-split-xattrs repository, and the container-layer flattener that turns image layer tars into a `naedoko-stage` tree.

**Architecture:** The Go tree in `internal/ostree` and `internal/containerfs` is the behavioral specification only. Module layout, data structures and algorithms follow idiomatic Rust: the store is one `BTreeMap` keyed by an object identity instead of five parallel maps; parsed objects borrow or own their data where each is natural; the Go walker's function-pointer struct becomes a source trait plus a visitor trait; the Go `HasMode` sentinel flag becomes a payload enum; the GVariant byte-building in `synth.go` becomes `naedoko-gvariant` `Value` construction plus the existing encoder, whose normal form the 5a goldens already pin. Layer tars enter as readers, so tests stay memory-backed; only the disk-writing `write_repo` test touches a temp directory. The crate depends on `naedoko-gvariant` and `naedoko-stage` plus codec crates; it does not depend on `naedoko-oci-image` in the main graph.

**Tech Stack:** the phase 1-4 workspace conventions; existing workspace dependencies `flate2` (zlib, rust backend), `tar`, `sha2`, `hex`, `thiserror`; new workspace dependencies: the LZMA-alone decoder picked by the task 1 spike, `base64` (PAX xattr records, task 7), `libc` (unix-only umask, task 6). Dev: `tempfile`, `naedoko-selinux` (labeling integration, task 8), `naedoko-oci-image` (env-gated oracles, tasks 5 and 8). Fuzz: one `cargo-fuzz` target over the object parsers, wired into `rust-fuzz.yml`. No new `std::process::Command` call sites: both oracles consume files given through environment variables.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 5, the crate architecture row for `naedoko-ostree` (origin `internal/ostree`, `internal/containerfs`), the fuzzing section (the OSTree object parser is one of the five named targets), and the constraint that `ostree-rs`/`ostree-ext` stay reference implementations. The roadmap `docs/plans/2026-12-27-rust-phase5.md` records the phase split, the rulings and the 5c outline this plan elaborates.

## Global Constraints

- The standing directive, restated by the owner for this plan: the Go tree anchors **behavior**. Code organization, data structures and algorithms are idiomatic Rust. Do not mirror Go file shapes, struct layouts or function-pointer wiring where a Rust-native design is clearer; where a Rust design changes observable behavior, that is a divergence and must be rustdoc'd and recorded in the roadmap corrections.
- Behavioral references: `internal/ostree/{loader,decompress,real_objects,tree_walk,closure,select,synth}.go`, `internal/containerfs/flatten.go`. Consumer contract (5d will wire these): `internal/pipeline/offline_build.go:452-572`, `internal/pipeline/repoless.go:41-100`, `internal/pipeline/offline_materialize.go:108-155`.
- Roadmap rulings that bind this crate:
  - Non-UTF-8 names fail loudly here, before any downstream type sees them. The decoder already rejects non-UTF-8 strings, so the parsers inherit the loud failure; the crate rustdoc records the divergence from Go's raw-byte strings.
  - The LZMA1-alone decoder pick (`lzma-rs` vs `lzma-rust`/`lzma-rust2`) is made in 5c by a spike, judged on decode-only coverage of the `.lzma` alone format, the pinned vectors below, purity (no `-sys`, no C code), and `cargo deny`. Record the pick and reason in the crate rustdoc and the roadmap.
  - Named error variants per the workspace convention; the Go package's ad-hoc wrapped errors become an `OstreeError` enum that grows per task.
  - Ordered collections only. The closure set, the store maps and the synthesis dedup all affect emitted bytes; `BTreeMap`/`BTreeSet` everywhere.
  - Env-gated oracles fail as skip: `OSTREE_REF_TAR` (synthesis against the real Fedora bootc repo) and `CONTAINERFS_IMAGE` + `CONTAINERFS_EXPORT` (flattening against a podman export). Absent or empty environment values skip.
  - Hostile-input budgets from the xfs wave-1 note: the 64 MiB decompression cap is enforced before buffering, and the gvariant decoder's depth/member/element caps bound nested metadata. The loader intentionally keeps arbitrarily large `.file` payloads (they are real file content) — this is Go parity, not a gap.
- Workspace conventions: `license.workspace = true`, `[lints] workspace = true`, overflow checks on, `clippy::unwrap_used`/`expect_used` denied outside tests, `missing_docs` denied on public items, rustdoc on everything public, conventional commits (`feat(ostree): ...`, `test(flatten): ...`), no amend, no push, nothing under `.superpowers/` committed.
- Tests are memory-backed: tar inputs are built over in-memory cursors. The one exception is `write_repo`'s test, which writes a real repository to a `tempfile` directory because it tests a disk-writing function; it is `#[cfg(unix)]` (symlink creation needs privileges on Windows, the pipeline never calls `write_repo`, and the Linux job is the authority for emitted images). Record the gating in the roadmap corrections.
- Gate set per task and per merge: `cargo test --workspace` (raised timeout, about 600s), `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check` (new dependencies enter the audit), the three `hack/check-*.sh` gates, and the Go gates. Run them; do not report them from memory.
- Task 6 adds `libc` as a direct unix dependency (umask) and must add the scoped allowlist entry to `hack/check-pure-rust.sh` in the same commit, mirroring the existing `cpufeatures`/`tar` chain comments.

## Review Focus

1. Hostile metadata objects: decompression bombs versus the 64 MiB cap; truncated LZMA streams; a raw metadata object whose first byte collides with the `0x5d`/`0x78` magics (Go sniffs and attempts decompression; the attempt fails loudly — pin this as intended); deeply nested gvariant bounded by the decoder caps. Pinned by the task 1 decompression tests and the fuzz target.
2. Skip-versus-reject drift: the loader skips non-object entries and malformed object names but fails on IO errors and layer context; the parsers skip malformed entries exactly where Go does (per shape, listed in task 3) and error on member-count and integer failures; the flattener rejects unsafe paths, devices and unsupported kinds, but skips empty names and lets whiteouts remove absent paths silently. Pinned by the loader, parser and flatten test ports.
3. Cycle versus DAG: a dirtree reachable through two parents is a legal DAG and keeps walking; a dirtree pointing back into its own root-to-leaf path is a cycle and errors. Pinned by the two walk tests.
4. Synthesis determinism: sorted children, `BTreeMap` iteration order, content-addressed dedup, the xattrs-link-per-file rule, timestamp alignment. The same tree must produce the same commit checksum. Pinned by the determinism test, the object-count dedup test, and the `OSTREE_REF_TAR` oracle.
5. Cross-implementation byte fidelity: every parser and encoder against the GLib golden objects, and the LZMA decompressor against the Go-produced vectors below. Pinned by the golden tests and the vectors.

---

### Task 1: crate scaffold, decompression, the LZMA pick

**Files:**
- Create: `crates/naedoko-ostree/Cargo.toml`, `crates/naedoko-ostree/src/lib.rs`, `crates/naedoko-ostree/src/decompress.rs`
- Modify: the workspace `Cargo.toml` (`[workspace.dependencies]`: the LZMA pick, later `base64` and `libc`)

**Interfaces:**
- Produces:

```rust
/// Magic-sniffed OSTree object decompression. Empty input passes
/// through; 0x5d means LZMA1-alone; 0x78 means zlib; anything else is
/// raw. Output is capped at `MAX_METADATA_BYTES` (64 MiB).
pub fn decompress_object(data: &[u8]) -> Result<Vec<u8>, OstreeError>;
pub const MAX_METADATA_BYTES: usize = 64 << 20;
pub enum OstreeError { /* seed variants: Decompress { what: &'static str, source: ... }, TooLarge { what: &'static str, limit: usize }, Io(#[from] std::io::Error), ... */ }
```

- The spike: run both candidate LZMA crates against the pinned vectors before writing any production code. Both candidates must decode vector 0 and vector 1 below, reject the truncated-header vector, and expose a decode path that can stop at a byte cap without buffering the full expansion. Judge additionally on license, maintenance, `unsafe` usage and `cargo deny`. If neither candidate decodes the vectors, stop and report — do not force a pick.

Pinned cross-implementation LZMA vectors (produced by the Go `ulikunitz/xz` writer, the same library the Go tree uses; both decode in the Rust test):

- Vector 0 decodes to `test content for LZMA compression`:
  `5d00008000ffffffffffffffff003a194ace1cf6b7ffad14370ea246fb88acc4e13408b1fc37498d662b9bd56b448c56f7bda9ffe7dca000`
- Vector 1 decodes to the golden `DirMetaEtc` object bytes (`00`×10 `41e8` `security.selinux\0system_u:object_r:etc_t:s0\0` `112d`):
  `5d00008000ffffffffffffffff00006b8eaec5bef37909237e5f63a27fb3319d0d19afbb7c4cabc37be7c8db343d1b3adac62317ddee6b2975fbd2700fa36d45e99da364fffff79c0000`
- Truncated-header vector, must error: `5d00008000ffffffffffffffff` (matches the Go invalid-data case in `decompress_test.go:36-39`).

Behavior pins from `decompress.go`: empty input returns empty; magic sniffing only looks at byte 0; the cap is inclusive (`maxMetadataBytes` decodes fine, one byte more fails, and the error names the limit — port `TestDecompressObjectAllowsUpToLimit` and `TestDecompressObjectRejectsZlibBomb` with the same payloads); zlib goes through `flate2::read::ZlibDecoder`; decompression errors wrap their source with a `what` naming LZMA or zlib.

- [ ] **Step 1: Write the failing tests** — ports of `decompress_test.go` (all five tests), with the pinned LZMA vectors as hex constants and zlib fixtures built in-test through `flate2`'s encoder. Record the vectors' provenance in a comment (Go `ulikunitz/xz` output, generated 2026-12-28).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Run the spike.** Add both LZMA candidates as scratch dev-dependencies, drive them from a scratch test against the vectors, compare. Remove the loser. Record the pick and reason in `src/decompress.rs` rustdoc.
- [ ] **Step 4: Implement the crate scaffold and `decompress.rs`.** The cap reads through a limited reader and errors before buffering past the cap.
- [ ] **Step 5: Tests green; crate joins the workspace; full gate set** (the pure-rust gate must show no `-sys` crate and no unapproved libc path from the new dependency).
- [ ] **Step 6: Commit** — `feat(ostree): add the crate scaffold and object decompression`

### Task 2: the object store and layer loading

**Files:**
- Create: `crates/naedoko-ostree/src/store.rs`, `crates/naedoko-ostree/src/load.rs`

**Interfaces:**
- Consumes: task 1's `OstreeError`.
- Produces:

```rust
pub enum ObjectKind { File, FileXattrsLink, DirTree, DirMeta, Commit }
pub struct ObjectId { pub kind: ObjectKind, pub hash: String } // 64 hex chars, stored verbatim as spelled in the tar
pub struct Object { pub data: Arc<[u8]>, pub mode: u32, pub uid: u32, pub gid: u32, pub symlink: Option<String> }
/// Repository compression mode from the repo config `mode=` line.
pub struct RepoMode { /* Bare, BareSplitXattrs, and any other spelling; `is_bare()` mirrors Go's `strings.HasPrefix(mode, "bare")` */ }
pub struct ObjectStore { /* BTreeMap<ObjectId, Object> + RepoMode; public get/insert/counts so the pipeline can inject the merge commit */ }
pub fn load_object_store(layers: impl IntoIterator<Item = LayerSource>) -> Result<ObjectStore, OstreeError>;
pub fn load_object_store_paths(layers: &[std::path::Path]) -> Result<ObjectStore, OstreeError>; // convenience wrapper; missing files error with the path
pub struct LayerSource { pub name: String, pub reader: Box<dyn std::io::Read> }
```

Behavior pins from `loader.go`:
- Object path recognition (`loader.go:62-86`): the last three path components must be `objects/<dir>/<file>`; the file splits at its last dot; the extension must be one of `.file`, `.file-xattrs-link`, `.dirtree`, `.dirmeta`, `.commit`; the hash is `dir + basename-without-extension`, must be 64 hex chars, and hex validation accepts both cases. The hash is stored **verbatim** (Go never lowercases; the dirtree parser produces lowercase references, so an uppercase-spelled object simply never matches — rustdoc this quirk as anchor-faithful). Implement the lexical clean that Go gets from `filepath.Clean` in-crate; the path shape rules are the behavior, not the cleaning algorithm.
- Any entry whose base name is `config` is read and scanned for `mode=` lines (trimmed, last one wins) instead of being stored; a read error on a config entry is silently ignored (`loader.go:152-162`). This applies to a `config` file at any depth.
- Everything else that does not parse as an object path is skipped without error.
- Tar entry metadata: mode is masked `& 0o7777`; uid/gid convert through `u32::try_from` and a too-large uid/gid is a **named error** (Go stored `int`; the stage tree carries `u32`; this loud failure is a recorded divergence); the symlink flag and link target come from the tar entry kind and linkname.
- Later layers overwrite earlier entries with the same identity (last writer wins, `loader.go:179-190`).
- Gzip layers are sniffed by the `1f 8b` magic and wrapped transparently; the sniff reads a two-byte prefix and chains it back in front of the reader (the same helper serves `load` and `flatten`).
- `.file` payloads are loaded whole with no size cap — Go parity, real file content.

- [ ] **Step 1: Write the failing tests** — ports of `loader_test.go` (all five), with tars built over in-memory cursors: path-parse table (valid objects, non-object paths, bad extensions, short hashes, non-hex, nested `objects/` at depth), single-layer load with content and tar metadata, gzip layer, last-writer-wins across layers, symlink file entries, config `mode=` extraction, and the uid-overflow error.
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement `store.rs` and `load.rs`.**
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(ostree): add the object store and layer loading`

### Task 3: real-object parsers and the fuzz target

**Files:**
- Create: `crates/naedoko-ostree/src/parse.rs`, `crates/naedoko-ostree/fuzz/Cargo.toml`, `crates/naedoko-ostree/fuzz/fuzz_targets/parse_objects.rs`, `crates/naedoko-ostree/fuzz/corpus/parse_objects/`
- Create: `crates/naedoko-ostree/testdata/golden/` — byte-identical copies of `crates/naedoko-gvariant/testdata/golden/{manifest,Commit.gv,DirMetaEtc.gv,DirMetaRoot.gv,DirTreeEtc.gv,DirTreeEmpty.gv,DirTreeRoot.gv,XattrsLinkATxt.gv}` with a provenance comment (cross-crate testdata is not importable; the source of truth remains `tests/fixtures/gen_golden.c`).

**Interfaces:**
- Consumes: `naedoko_gvariant::{decode, Value}` and the golden testdata.
- Produces:

```rust
pub struct CommitInfo<'a> { /* metadata: BTreeMap<&'a str, Value<'a>>, parent: Option<String>, related: Vec<RelatedRef>, subject: String, body: String, timestamp: u64, tree_hash: Option<String>, dir_meta_hash: Option<String> */ }
pub fn parse_commit(data: &[u8]) -> Result<CommitInfo<'_>, OstreeError>;
pub struct DirMeta { pub uid: u32, pub gid: u32, pub mode: u32, pub xattrs: BTreeMap<String, Vec<u8>> } // owned: small, copied out
pub fn parse_dir_meta(data: &[u8]) -> Result<DirMeta, OstreeError>;
pub enum TreeEntryChild { File { hash: String }, Dir { tree_hash: String, meta_hash: String } }
pub struct TreeEntry { pub name: String, pub child: TreeEntryChild }
pub fn parse_dir_tree(data: &[u8]) -> Result<Vec<TreeEntry>, OstreeError>;
pub fn parse_xattrs_link(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, OstreeError>;
pub fn metadata_string<'a>(metadata: &BTreeMap<&'a str, Value<'a>>, key: &str) -> String;
```

Behavior pins from `real_objects.go`:
- Pinned type strings: commit `(a{sv}aya(say)sstayay)`, dirmeta `(uuua{say})`, dirtree `(a(say)a(sayay))`, xattrs-link `a{say}`. Integers read through `Value::u32_be`/`u64_be` (OSTree's big-endian convention).
- Member-count floors error (commit `< 8` members, dirmeta `< 4`, dirtree `< 2`); integer read failures error with the field named.
- Skip tolerance, exactly where Go skips: dirtree file entries whose hash is not 64 hex; dirtree dir entries where either hash is not 64 hex; xattr dict entries with fewer than two children; commit related entries whose child tuple lacks two members. Where Go skips, Rust skips — no new rejections.
- Xattr names trim one trailing NUL; an empty name after the trim is skipped; values are verbatim bytes (SELinux NULs included, never trimmed).
- Hash fields are only set when the byte array is exactly 32 bytes (`bytesToSHA256Hex`); otherwise the field stays absent/empty.
- Parent commit: present only when the `ay` member decodes to 32 bytes.
- `metadata_string` ports `MetadataString`: variant unwrap, basic strings joined, arrays of basics joined with spaces, otherwise the `<kind>` rendering, missing key yields `""`.
- Non-UTF-8 names fail loudly through the decoder's string handling; wrap the `DecodeError` in `OstreeError::Parse` with the object kind named.

- [ ] **Step 1: Write the failing tests** — ports of `golden_objects_test.go` (all seven) reading the `.gv` testdata, plus a port of `TestGVariantFixtureRoundTrip` (`select_test.go:58-80`): build a commit through `naedoko_gvariant::encode` with a hand-built `Value` (timestamp `0x0102030405060708`, tree hash `aa`×32, dirmeta hash `bb`×32, a `version` string metadata entry), parse it, assert the fields. This test retires the Go `gvfixtures` builder by using the production encoder as the fixture factory.
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement `parse.rs`.**
- [ ] **Step 4: Write the fuzz target** — arbitrary bytes through `decompress_object`, then through all four parsers; assert no panic. Seeds: the `.gv` goldens, the two LZMA vectors, one zlib-compressed golden, the truncated-header vector, and byte-truncated and byte-flipped variants of each (about ten seeds, following the 5b corpus layout).
- [ ] **Step 5: Run the target over the seeds clean; tests green; full gate set.**
- [ ] **Step 6: Commit** — `feat(ostree): add the real-object parsers and the fuzz target`

### Task 4: tree walk, reachability closure, commit selection

**Files:**
- Create: `crates/naedoko-ostree/src/walk.rs`, `crates/naedoko-ostree/src/closure.rs`, `crates/naedoko-ostree/src/select.rs`

**Interfaces:**
- Consumes: task 2's `ObjectStore`/`ObjectKind`, task 3's parsers, task 1's `decompress_object`.
- Produces:

```rust
/// Raw-byte object access for the walker. Metadata objects come back
/// under the store's compression policy; file objects come back raw.
pub trait ObjectSource {
    fn metadata(&self, id: &ObjectId) -> Result<Vec<u8>, OstreeError>;
    fn file(&self, hash: &str) -> Result<FileContents, OstreeError>;
}
pub struct FileContents { pub data: Arc<[u8]>, pub mode: u32, pub uid: u32, pub gid: u32, pub symlink: Option<String> }
/// Callbacks for the walk. Both default to no-ops, mirroring Go's
/// optional function fields.
pub trait Visitor {
    fn on_dir(&mut self, path: &str, meta: &DirMeta) -> Result<(), OstreeError> { Ok(()) }
    fn on_entry(&mut self, entry: &WalkEntry) -> Result<(), OstreeError> { Ok(()) }
}
pub struct WalkEntry { pub path: String, pub data: Option<Arc<[u8]>>, pub mode: u32, pub uid: u32, pub gid: u32, pub link_target: Option<String>, pub object_hash: String }
pub fn walk_commit(source: &dyn ObjectSource, visitor: &mut dyn Visitor, commit: &str) -> Result<(), OstreeError>;
/// Store adapter applying the compression policy: raw when the repo
/// mode is bare, decompressed otherwise (closure.go:58-61,
/// offline_materialize.go:114-121).
pub struct StoreSource<'a>(/* wraps &ObjectStore */);
pub fn collect_closure(store: &ObjectStore, roots: &[String]) -> Result<BTreeSet<String>, OstreeError>;
pub fn select_commit(store: &ObjectStore) -> Result<String, OstreeError>;
```

Behavior pins from `tree_walk.go`, `closure.go`, `select.go`:
- The walk parses the commit first; a missing root tree or root dirmeta errors (`tree_walk.go:58-63`); an empty dirmeta hash on the root falls back to `0755/0/0` (`loadDirMeta`, `tree_walk.go:170-179`).
- `on_dir` fires before a directory's children; directory paths are absolute with no trailing slash, root is `/`; child paths join as `/parent/name` (`joinPath`).
- Cycle detection: the current root-to-leaf dirtree path only. A dirtree seen twice through different branches keeps walking (diamond DAG). The cycle error names the dirtree hash and the path.
- File entries resolve through `file()`; symlink entries carry no data, only the target. The Go `WalkerEntry.Name` field is never set by the walker and is deliberately omitted.
- Missing objects error with the kind and hash; walk errors carry the path where the failure happened.
- `collect_closure`: empty roots means every commit in the store; no commits at all errors; the returned set records every hash whose load succeeded (commit, dirtree, dirmeta, file). Xattrs-link objects are covered by hash sharing with their `.file` objects — port the rationale comment from `closure.go:10-22`.
- `select_commit`: newest commit by big-endian timestamp; ties resolve to the lexicographically smaller hash; zero commits errors; decompression and parse failures propagate with the hash named. Iteration order from the `BTreeMap` is deterministic; keep the explicit tie-break comparison so the rule is anchor-faithful rather than order-dependent.

- [ ] **Step 1: Write the failing tests** — ports of `tree_walk_test.go` (all seven, including the golden walk, the missing-object cases, the cycle rejection, and the diamond DAG), `closure_test.go` (all three), and `select_test.go` (`TestSelectCommitPicksNewest`, `TestSelectCommitEmpty`, `TestSelectCommitCorrupt`). Stores are built in memory through the public insert API.
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement `walk.rs`, `closure.rs`, `select.rs`.** The closure is a recording `ObjectSource` wrapper over `StoreSource` plus a no-op visitor; the walk stays closure-free.
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(ostree): add the tree walk, closure, and commit selection`

### Task 5: object synthesis

**Files:**
- Create: `crates/naedoko-ostree/src/synth/mod.rs`, `crates/naedoko-ostree/src/synth/checksum.rs`
- Create: `crates/naedoko-ostree/tests/synth.rs`, `crates/naedoko-ostree/tests/oracle_ref_repo.rs`
- Modify: `crates/naedoko-ostree/Cargo.toml` (dev-dependency `naedoko-oci-image`, used only by the oracle)

**Interfaces:**
- Consumes: `naedoko_gvariant::encode` with pinned type strings, `naedoko_stage::Tree`.
- Produces:

```rust
pub fn synth_file_checksum(uid: u32, gid: u32, mode: u32, symlink_target: Option<&str>, xattrs: &BTreeMap<String, Vec<u8>>, content: &[u8]) -> String;
pub fn synth_xattrs_link(xattrs: &BTreeMap<String, Vec<u8>>) -> Vec<u8>;       // a(ayay), sorted by name
pub fn synth_dir_meta(uid: u32, gid: u32, mode: u32, xattrs: &BTreeMap<String, Vec<u8>>) -> Vec<u8>; // (uuua(ayay))
pub struct SynthFileEntry { pub name: String, pub checksum: String }
pub struct SynthDirEntry { pub name: String, pub tree_checksum: String, pub meta_checksum: String }
pub fn synth_dir_tree(files: &[SynthFileEntry], dirs: &[SynthDirEntry]) -> Vec<u8>; // (a(say)a(sayay)), order preserved
pub enum SynthMetaValue { Str(String), Bool(bool), U64(u64), Bytes(Vec<u8>) } // type chars s, b, t, ay
pub struct SynthMetaEntry { pub key: String, pub value: SynthMetaValue }
pub struct SynthRelatedEntry { pub key: String, pub checksum: String }
pub struct SynthCommitInput { /* metadata: Vec<SynthMetaEntry>, parent: Option<String>, related, subject, body, timestamp, tree_checksum, meta_checksum */ }
pub fn synth_commit(input: &SynthCommitInput) -> Result<Vec<u8>, OstreeError>; // (a{sv}aya(say)sstayay)
pub enum SynthBody { File { data: Arc<[u8]>, mode: u32 }, Symlink { target: String }, Metadata } // Metadata defaults to mode 0644 on write
pub struct SynthObject { pub hash: String, pub kind: ObjectKind, pub uid: u32, pub gid: u32, pub body: SynthBody }
pub struct SynthRepo { pub objects: Vec<SynthObject>, pub commit: String }
pub struct SynthOptions { pub subject: String, pub body: String, pub timestamp: u64, pub metadata: Vec<SynthMetaEntry> }
pub fn synthesize_repo(tree: &naedoko_stage::Tree, opts: &SynthOptions) -> Result<SynthRepo, OstreeError>;
impl ObjectStore { pub fn from_synth_repo(repo: &SynthRepo) -> ObjectStore; } // bare-split-xattrs mode, content Arcs shared, never copied
```

Behavior pins from `synth.go`:
- The file-header checksum frames the `(uuuusa(ayay))` variant as a 4-byte big-endian body size plus four zero padding bytes, then hashes header plus content (`synth.go:37-79`). The empty symlink target is the encoder's empty-string member; nothing special-cases it.
- Mode composition: directories `0o40000 | node.mode`; files `0o100000 | node.mode`; symlinks `0o120000 | 0o777` with nil content and the target in the header. The rdev member is always zero.
- Xattrs serialize through the `BTreeMap`'s sort order; every file and symlink gets a `.file-xattrs-link` object under its own checksum, even when it has no xattrs.
- Dirtree children sort bytewise by path; the files array precedes the dirs array; entries keep the order they are given.
- Commit validation: tree checksum must be 64 hex, meta checksum must be empty or 64 hex, parent must be empty or 64 hex; violations are named errors (Go's two `fmt.Errorf` checks).
- Dedup is content-addressed per `(hash, kind)`; the final object list sorts by `(hash, kind)`.
- `from_synth_repo` sets the repo mode to bare-split-xattrs and shares the content `Arc`s (the flattened ucore tree measured 3.34 GiB; copying would double it).
- Determinism: same tree plus same options yields the same commit checksum and object multiset.

Pinned golden values for the tests (`internal/testutil/golden/golden.go`): `FileHeaderRegChecksum = 7c491fb7c368485e746601b12f1c5c8953466258c9489d4b8e34b6e37d8350e3`, `FileHeaderSymlinkChecksum = 6360016f3a20ca5457979a73868a63a1c93b718af9f5883dde70ada44d4a94cd`, plus the file hashes, dirmeta/dirtree hashes and object bytes already in the golden testdata and the gvariant manifest.

- [ ] **Step 1: Write the failing tests** — ports of the remaining `synth_test.go` cases (`TestSynthXattrsLinkEmpty`, `TestSynthXattrsLinkSortedByName`, `TestSynthDirTreePreservesEntryOrder`, `TestSynthFileChecksumGolden`, `TestSynthFileChecksumMatchesReferenceRepoVector`) and `synth_repo_test.go:TestSynthesizeRepoObjects` (determinism run, the golden `/a.txt` checksum, the per-file xattrs-link, the symlink object, the dirmeta dedup counts).
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the synth modules** on top of the gvariant encoder; port `gvPad`/offset-table logic only if the encoder's normal form does not already cover it (the 5a `encode_golden.rs` goldens prove it does for every object type here).
- [ ] **Step 4: Write the env-gated oracle** — port of `synth_realrepo_test.go:TestSynthMatchesReferenceRepo`: `OSTREE_REF_TAR` points at a docker-save archive; skip when unset or empty; resolve through `naedoko_oci_image::resolve_image` (dev-dependency), load the store, then for every dirmeta and dirtree: parse, re-encode, byte-compare; assert every `.file` checksum matches its object name; errors name the object.
- [ ] **Step 5: Tests green (oracle skips without the env); full gate set.**
- [ ] **Step 6: Commit** — `feat(ostree): add repo synthesis from a stage tree`

### Task 6: writing the repository and the round trip

**Files:**
- Create: `crates/naedoko-ostree/src/write.rs`, `crates/naedoko-ostree/tests/roundtrip.rs`
- Modify: `hack/check-pure-rust.sh` (scoped `libc` allowlist entry for this crate's umask path)

**Interfaces:**
- Consumes: task 5's `SynthRepo`, task 2's `load_object_store`.
- Produces:

```rust
impl SynthRepo {
    /// Writes objects/<xx>/<62>.<type>, refs/heads/default and the
    /// repository config into `dir`. Ownership is never set (an
    /// unprivileged process cannot chown); modes carry the object's
    /// recorded permission word including setuid/setgid/sticky.
    pub fn write_repo(&self, dir: &Path) -> Result<(), OstreeError>;
}
```

Behavior pins from `synth.go:396-442`:
- Layout: `refs/heads`, `refs/remotes`, `tmp`, `extensions` directories at `0755`; config file `[core]\nrepo_version=1\nmode=bare-split-xattrs\n` at `0644`; `refs/heads/default` holding `commit + "\n"` at `0644`; object shards `objects/<hash[:2]>` at `0755`.
- Symlink objects are written as symlinks (after removing any existing path); their permission word needs no default.
- Metadata objects (dirmeta, dirtree, commit, xattrs-link) default to `0644`; `.file` objects keep their recorded mode, including `0000` — the `SynthBody` enum carries this rule so no `HasMode` sentinel exists.
- The process umask is cleared for the duration of the write and restored afterwards (a guard struct with `Drop`), because symlink modes inherit the umask on BSD/macOS and an OSTree symlink object must read back `0777`. `libc::umask` under `#[cfg(unix)]`; a no-op elsewhere.

- [ ] **Step 1: Write the failing test** — port of `synth_repo_test.go:TestSynthesizeRepoRoundTrip`, made honest: synth the fixture tree, `write_repo` into a `tempfile` directory, walk the written directory, pack it into an in-memory tar (preserving each object's mode, uid, gid, symlink targets), load through `load_object_store`, parse the commit, walk to the objects, and compare type/mode/uid/gid/content/target/xattrs against the input tree (port the comparison block at `synth_repo_test.go:277-325`). Assert the repo mode reads back `bare-split-xattrs`. Assert a written symlink reads back mode `0777` while the process umask is nonzero (set the umask in the test, restore it after — this pins the umask handling). The whole test is `#[cfg(unix)]`; record the gating in the roadmap corrections in task 9.
- [ ] **Step 2: Run it to verify it fails.**
- [ ] **Step 3: Implement `write.rs`** and add the pure-rust gate entry in the same commit.
- [ ] **Step 4: Test green; full gate set** — the pure-rust gate must pass with the new `libc` entry, and `cargo tree --target x86_64-pc-windows-msvc -e normal` must show no `libc` (umask is unix-only).
- [ ] **Step 5: Commit** — `feat(ostree): write a synthesized repository to disk`

### Task 7: flattening, part one — layer application

**Files:**
- Create: `crates/naedoko-ostree/src/flatten.rs`

**Interfaces:**
- Consumes: `naedoko_stage::{Tree, NodeKind}`, the `tar` crate, `base64`.
- Produces:

```rust
pub struct FlattenStats { /* layers, directories, files, symlinks, xattrs, hardlinks, whiteouts, opaque_dirs, content_bytes */ }
pub fn flatten(layers: impl IntoIterator<Item = LayerSource>) -> Result<(naedoko_stage::Tree, FlattenStats), OstreeError>;
pub fn flatten_paths(layers: &[std::path::Path]) -> Result<(naedoko_stage::Tree, FlattenStats), OstreeError>;
```

Behavior pins from `flatten.go:44-150, 227-302` (part one):
- Entry names normalize into relative paths: repeated `./` prefixes and one trailing `/` strip; `.` alone becomes empty; `/.`-segments and `//` collapse only when present. `validRelPath` then rejects absolute paths, empty paths, and `.`, `..` or empty segments — those are hard errors (`UnsafeEntryPath`).
- Empty names after normalization skip silently.
- Gzip layers sniff and wrap like the loader (shared in-crate helper).
- PAX xattrs (`flatten.go:155-184`): keys prefixed `SCHILY.xattr.` carry the record bytes verbatim; keys prefixed `LIBARCHIVE.xattr.` base64-decode (standard alphabet, optional `b64:` prefix), falling back to the raw record bytes when decoding fails; empty names skip. PAX xattrs apply to directory, file, symlink and hardlink entries alike. Read them through the `tar` crate's pax-extension records as bytes; the Go `PAXRecords` string round-trip is byte-equivalent.
- Type transitions: an existing node of a differing kind is removed before the upsert (the upper layer wins regardless of the lower type).
- Directories, regular files (including the legacy regular typeflag) and symlinks upsert onto the tree with the entry's mode (unmasked — Go parity; the loader masks, the flattener does not), uid, gid and PAX xattrs. Symlink targets are kept verbatim, relative or absolute.
- Devices, fifos and unsupported entry kinds error naming the kind and, for devices, the major/minor (this lands in part two's tests but the match arms belong to the entry application).
- Stats: surviving directories/files/symlinks/xattrs come from `Tree::stats` after the run; hardlinks, whiteouts and opaque dirs count during replay; `content_bytes` sums surviving file content lengths.

- [ ] **Step 1: Write the failing tests** — ports of the part-one `flatten_test.go` cases: `TestFlattenSingleLayer`, `TestFlattenLaterLayerOverrides`, `TestFlattenDotSlashPrefix`, `TestFlattenDirMetadataLastLayerWins`, `TestFlattenTypeTransitions`, `TestFlattenPAXXattrs`, `TestFlattenPAXXattrsOnDirAndSymlink`, `TestFlattenGzipLayer`, `TestFlattenRejectsUnsafePaths`, `TestFlattenEmptyNameSkipped`, `TestFlattenLayerNotFound` (against `flatten_paths`), `TestFlattenDevicesAreErrors`. Tars are built over in-memory cursors with a small test helper for headers, modes, uid/gid and PAX records.
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the part-one surface of `flatten.rs`** (entry application with the whiteout and hardlink arms stubbed to error; part two fills them).
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(ostree): flatten container layers onto a stage tree`

### Task 8: flattening, part two — whiteouts and hardlinks; labeling integration and the flatten oracle

**Files:**
- Create: `crates/naedoko-ostree/tests/labeling.rs`, `crates/naedoko-ostree/tests/oracle_flatten.rs`
- Modify: `crates/naedoko-ostree/Cargo.toml` (dev-dependencies `naedoko-selinux`, `naedoko-oci-image`)

**Interfaces:**
- Consumes: task 7's `flatten`; `naedoko_selinux` for the integration test; `naedoko_oci_image` for the oracle.

Behavior pins from `flatten.go:189-296` (part two):
- Whiteouts, in order of checks: a char-device entry with major 0 and minor 0 removes the path named by the entry itself; a **regular** entry whose base name starts `.wh.` is a whiteout — `.wh..wh..opq` removes all children of the parent directory (a missing parent is fine), any other `.wh.<target>` removes `/parent/target`; a `.wh.` prefix with an empty target is an error; removing an absent path is silent. A **directory** named `.wh.*` is not a whiteout and is stored under its literal name — pin this quirk.
- Hardlinks: the link target normalizes like an entry name and must be a clean relative path (error otherwise); a dangling target errors ("the data entry must come first"); a file target materializes a second file sharing the target's content `Arc` with the link entry's own mode, uid, gid and PAX xattrs; a symlink target materializes another symlink with the target's target string and the link entry's uid/gid (this is how bootc images alias the repository's symlink `.file` objects); a directory target errors; every applied hardlink increments the counter.
- Labeling integration (port `containerfs/labeling_test.go`): flatten the three-layer synthetic image (embedded policy, `subs_dist`, capability xattr, whiteouts), label the flattened tree through the crate's own policy matcher as the pipeline does, and assert the resulting contexts including the substitution path and the whiteout interaction.
- The flatten oracle (port `flatten_oracle_test.go`): `CONTAINERFS_IMAGE` (docker-save archive or directory) plus `CONTAINERFS_EXPORT` (a podman export tar); skip when either is unset or empty; flatten the image, replay the export, and diff the trees with the Go test's normalization rules; port `TestDiffTreesNormalizedDirUsesLayerMetadata` as a unit test of the diff helper.

- [ ] **Step 1: Write the failing tests** — ports of the part-two `flatten_test.go` cases (`TestFlattenWhiteoutDeletes`, `TestFlattenWhiteoutDeletesSymlink`, `TestFlattenOpaqueDir`, `TestFlattenOpaqueMarkerOnMissingDir`, `TestFlattenLegacyCharDeviceWhiteout`, `TestFlattenHardlink`, `TestFlattenHardlinkChain`, `TestFlattenHardlinkDotSlashLinkname`, `TestFlattenHardlinkToSymlink`, `TestFlattenDanglingHardlinkIsError`, `TestFlattenHardlinkToDirectoryIsError`, `TestFlattenStatsCounters`), then `labeling.rs`, then `oracle_flatten.rs`.
- [ ] **Step 2: Run them to verify they fail** (the oracle skips without the env).
- [ ] **Step 3: Implement the whiteout and hardlink arms.**
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(ostree): apply whiteouts and hardlinks during flattening`

### Task 9: fuzz wiring, exit audit, roadmap corrections

**Files:**
- Modify: `.github/workflows/rust-fuzz.yml` (add the `crates/naedoko-ostree` working-directory steps, corpus comment and artifact path, mirroring the 5b entry)
- Modify: `docs/plans/2026-12-27-rust-phase5.md` (corrections paragraph)
- Create: the exit audit under `.superpowers/sdd/2026-12-28-rust-5c-ostree/` (never committed)

- [ ] **Step 1: Wire the fuzz target** into the workflow; run the corpus seeds locally clean.
- [ ] **Step 2: Exit audit** — map every test in `internal/ostree/*_test.go` and `internal/containerfs/*_test.go` to its Rust home. Explicitly verify the pilot-era files are already covered in `naedoko-gvariant` and record the mapping: `gvariant_type_test.go`, `gvariant_depth_test.go`, `ay_roundtrip_test.go`, `synth_commit_normal_test.go`, the `TestSynthXattrsLinkGolden`/`TestSynthDirMetaGolden`/`TestSynthDirTreeGolden`/`TestSynthCommitGolden` goldens, and `select_test.go:TestGVariantFixtureRoundTrip` (re-homed in task 3). Any Go test without a Rust home is a finding, not a footnote.
- [ ] **Step 3: Roadmap corrections** — record with one line of reasoning each: the LZMA pick and its evidence; the uid/gid overflow loud failure; the `write_repo` test's unix gating; the omitted `WalkerEntry.Name`; the verbatim-hash-case quirk; the `RepoMode` shape; the flattener's unmasked mode (Go parity).
- [ ] **Step 4: Full gate set on the branch tip**, then the whole-branch review per the standing process.

---

## Standing process (not plan tasks)

Worktree under `~/.worktrees/`, SDD execution with a fresh implementer and a fresh reviewer per task, whole-branch review with one fix wave and scoped re-reviews, rebase onto main and fast-forward merge, gates controller-verified on merged main. Nothing is pushed; the main checkout stays untouched until the merge.

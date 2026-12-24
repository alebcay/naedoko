# Rust rewrite, phases 1 and 2: scaffold and gvariant pilot — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stand up the Cargo workspace with its gates and CI, and deliver the `naedoko-gvariant` crate: a golden-tested, fuzzed GVariant decoder that the later ostree crate builds on.

**Architecture:** A Cargo workspace grows under `crates/` beside the frozen Go module. The `naedoko-block` crate supplies the block-device abstraction every format crate will use. The `naedoko-gvariant` crate ports the decoder in `internal/ostree/gvariant.go` (naedoko's own code, no provenance restriction), with two pinned semantic tightenings: malformed framing is rejected instead of tolerated, and strings validate UTF-8. Golden fixture bytes already exist as GLib-generated Go constants in `internal/testutil/golden`; a small Go helper re-emits them as language-neutral files. Random-tree fixtures come from a new mode of `tests/fixtures/gen_golden.c`, which needs GLib and runs in a container or on a host that has it.

**Tech Stack:** Rust stable, edition 2024, cargo workspace, `thiserror`, `tempfile` (dev), cargo-fuzz, cargo-deny, GitHub Actions on ubuntu, macOS and Windows runners.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`. The design's Constraints, Crate architecture, Type-level guarantee program, Test and gate program, Phasing (1 and 2) and Risks sections carry the authority. This plan implements phase 1 (scaffold) and phase 2 (pilot).

## Global Constraints

- Pure Rust: no C-library bindings. Workspace dependencies are limited to the design's list; this plan needs only `thiserror` in production and `tempfile`, `cargo-fuzz`, `cargo-deny` in development.
- Every crate: `license.workspace = true`, set to `Apache-2.0 OR MIT` in `[workspace.package]`.
- `[profile.release] overflow-checks = true` at the workspace root.
- Ordered collections only: no `HashMap` or `HashSet` anywhere under `crates/*/src`. Use `BTreeMap`, `BTreeSet`, `Vec`.
- `cargo fmt --all --check` clean, `cargo clippy --workspace --all-targets -- -D warnings` clean, `clippy::unwrap_used` and `clippy::expect_used` denied outside test code (each `tests/*.rs` starts with `#![allow(clippy::unwrap_used, clippy::expect_used)]`), `missing_docs` denied on all public items.
- `MAX_DEPTH = 128`, matching `maxGVDepth` in the Go decoder.
- Go production code is frozen: this plan does not modify any `internal/` or `cmd/` Go file. `tests/fixtures/gen_golden.c` gains modes without changing its default stdout output. New Go tooling lives under `hack/`.
- Tests are memory-backed; the only temp-file tests are `naedoko-block`'s `SparseFile` tests, through the `tempfile` crate.
- Decoder parity rule: identical results to `internal/ostree/gvariant.go` on normal-form input (everything GLib serializes). Two divergences are pinned in task 6: malformed framing returns `DecodeError` where the Go decoder tolerates and continues (its treat-as-empty paths), and `s`/`o`/`g` payloads must be valid UTF-8 ending in NUL. Object-path and signature grammar are not validated, matching the Go decoder.
- Commits follow AGENTS.md conventional format, for example `feat(gvariant): reject malformed array framing`.
- GLib-generated fixture files are committed; regenerating them requires GLib ≥ 2.60 and is not part of CI.
- The Rust toolchain is pinned in `rust-toolchain.toml` to the current stable version at implementation time (`rustc --version`); later updates are deliberate commits.

## Review Focus

1. Hostile type strings nested past the depth cap must return `TypeError::TooDeep` before recursion exhausts the stack. Pinned by `depth_cap_at_128` in task 4 and the `parse_type` fuzz target in task 10.
2. Truncated buffers, offsets pointing past the buffer, partial fixed-size array elements and non-normal offset tables must return `DecodeError`, never panic, never silently decode as empty. Pinned by the rejection tests in task 6, the GLib corrupt-offset vectors in task 8, and the `decode` fuzz target in task 10.
3. Non-UTF-8 or NUL-less strings inside otherwise well-framed data must return `DecodeError::InvalidUtf8` / `MissingNul`. Pinned by task 5's string tests.
4. Unaligned buffers: OSTree packs objects unaligned, so `decode` must work from any byte offset with no alignment assumption on the input. Pinned by `unaligned_buffer_decode` in task 6.
5. Empty payloads (empty arrays, empty tuple, empty `ay`, zero-byte input for fixed-size types) must decode to correct empty structures or `Truncated`, never panic. Pinned by the empty-value tests in tasks 5 and 6.

---

### Task 1: Workspace scaffold, block trait, in-memory backend, CI

**Files:**
- Create: `Cargo.toml` (workspace root), `rust-toolchain.toml`, `rustfmt.toml`, `crates/naedoko-block/Cargo.toml`, `crates/naedoko-block/src/lib.rs`, `crates/naedoko-block/tests/inmemory.rs`, `.github/workflows/rust.yml`
- Modify: `.gitignore` (add `/target`)

**Interfaces:**
- Produces (used by task 2 and, later, every format crate):

```rust
use std::io;

pub trait BlockDevice {
    fn size(&self) -> u64;
    /// Reads exactly buf.len() bytes; errors if any part lies past the end.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    /// Writes exactly buf.len() bytes; extends the device when needed.
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()>;
}

pub struct InMemory { /* private */ }
impl InMemory {
    pub fn new(size: u64) -> InMemory;      // zero-filled
    pub fn with_data(data: Vec<u8>) -> InMemory;
}
impl BlockDevice for InMemory { /* ... */ }
```

- [ ] **Step 1: Write the failing tests** in `crates/naedoko-block/tests/inmemory.rs`

Tests: `roundtrip_write_read` (write `0xA5` bytes at offset 3, read back), `read_past_end_errors`, `write_extends_size` (write past `size()`, assert new `size()` and zero-filled gap), `hole_reads_zero` (fresh 64-byte device, read before any write). Use `#![allow(clippy::unwrap_used, clippy::expect_used)]` at the top of the test file.

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --workspace`
Expected: FAIL, no workspace / no package found.

- [ ] **Step 3: Create the scaffold and implement `BlockDevice` + `InMemory`**

Root `Cargo.toml`: `[workspace] resolver = "2" members = ["crates/*"]`; `[workspace.package] license = "Apache-2.0 OR MIT" edition = "2024"`; `[workspace.lints.clippy] unwrap_used = "deny" expect_used = "deny"`; `[workspace.lints.rust] missing_docs = "deny"`; `[workspace.dependencies] thiserror = "2"`; `[profile.release] overflow-checks = true`. Each crate applies `[lints] workspace = true` and `license.workspace = true`, `edition.workspace = true`.

`rustfmt.toml`: empty (defaults). `rust-toolchain.toml`: `[toolchain] channel = "<current stable>"`.

Use checked arithmetic in the bounds math (`offset.checked_add(buf.len() as u64)`), so an oversized offset is an `io::Error`, never a wrap.

- [ ] **Step 4: Run to verify tests pass and lints are clean**

Run: `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
Expected: all PASS.

- [ ] **Step 5: Add `.github/workflows/rust.yml`**

Triggers: push, pull_request. Matrix: `ubuntu-latest`, `macos-latest`, `windows-latest`. Steps: checkout; `rustup show` (installs the pinned toolchain); `Swatinem/rust-cache@v2`; `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo test --workspace`.

- [ ] **Step 6: Commit and verify CI**

```bash
git add Cargo.toml rust-toolchain.toml rustfmt.toml .gitignore crates/naedoko-block
git commit -m "feat(block): add the block device trait and the in-memory backend"
git add .github/workflows/rust.yml
git commit -m "ci: add the rust workflow for the cargo workspace"
```

Push and confirm the workflow is green on all three operating systems. Phase 1 exit requires this green run.

### Task 2: SparseFile backend

**Files:**
- Create: `crates/naedoko-block/tests/sparse_file.rs`
- Modify: `crates/naedoko-block/src/lib.rs`, `crates/naedoko-block/Cargo.toml` (dev-dependency `tempfile`)

**Interfaces:**
- Consumes: `BlockDevice` from task 1.
- Produces:

```rust
pub struct SparseFile { /* private */ }
impl SparseFile {
    /// Creates (or truncates) the file at path with the given size.
    pub fn create(path: &std::path::Path, size: u64) -> io::Result<SparseFile>;
}
impl BlockDevice for SparseFile { /* seek + read_exact / write_all */ }
```

- [ ] **Step 1: Write the failing tests** in `tests/sparse_file.rs`

`sparse_file_roundtrip` (temp dir, write then read), `hole_is_zero` (write one byte at offset `1 << 20`, read back offset 0..8 and assert zeros), `length_matches_size` (`size()` equals the created size), `read_past_end_errors`.

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p naedoko-block`
Expected: FAIL, `SparseFile` not found.

- [ ] **Step 3: Implement `SparseFile`**

`create` opens the file and calls `set_len(size)`. `read_at`/`write_at` use `Seek` + `read_exact`/`write_all` on `std::fs::File`; holes read as zeros naturally. No `unsafe`, no platform-specific extensions needed.

- [ ] **Step 4: Run to verify tests pass**

Run: `cargo test -p naedoko-block && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-block
git commit -m "feat(block): add the sparse file backend"
```

### Task 3: The Rust gates

**Files:**
- Create: `hack/check-ordered-collections.sh`, `hack/check-pure-rust.sh`, `deny.toml`
- Modify: `hack/check-exec-command.sh`, `.github/workflows/rust.yml`

**Interfaces:**
- Produces: three gate scripts and a `deny.toml` that the CI job from task 1 runs after the test step. `hack/check-exec-command.sh` keeps its existing Go behavior and gains a Rust scan.

- [ ] **Step 1: Extend `hack/check-exec-command.sh` with a Rust scan**

After the existing Go grep, add a second check: `grep -rnE 'std::process::Command|process::Command' --include='*.rs' crates/` must find nothing. The allowlist starts empty; the podman/docker pull site arrives in phase 5 and will be added with a comment then. The Go allowlist section stays byte-identical.

- [ ] **Step 2: Self-test the exec gate**

Temporarily add `std::process::Command::new("x");` to `crates/naedoko-block/src/lib.rs`, run `sh hack/check-exec-command.sh`, expect exit 1 naming the site, revert. Run again on the clean tree, expect `check-exec-command: OK`.

- [ ] **Step 3: Write `hack/check-ordered-collections.sh`**

`grep -rnE '\b(HashMap|HashSet)\b' --include='*.rs' crates/*/src` must find nothing; exit 1 naming sites otherwise. Same self-test pattern: plant `use std::collections::HashMap;` in a crate, expect failure, revert, expect OK.

- [ ] **Step 4: Write `hack/check-pure-rust.sh`**

`cargo tree --workspace -e normal --prefix none | grep -E '(^| )[^ ]+-sys($|-[0-9])'` must find nothing (exit 1 on match). Self-test: add `libc = "0.2"` temporarily to `naedoko-block`, expect failure, revert, expect OK.

- [ ] **Step 5: Write `deny.toml` and wire the gates into CI**

`deny.toml`: licenses allow `Apache-2.0`, `MIT`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`; advisories and bans with `multiple-versions = "warn"`. Add CI steps to `rust.yml`: the three `hack/check-*.sh` scripts and `cargo deny check` (install cargo-deny with `cargo install cargo-deny --locked`).

- [ ] **Step 6: Run all gates and commit**

Run: `sh hack/check-exec-command.sh && sh hack/check-ordered-collections.sh && sh hack/check-pure-rust.sh && cargo deny check`
Expected: all OK.

```bash
git add hack/ deny.toml .github/workflows/rust.yml
git commit -m "ci: add the exec-purity, ordered-collections and pure-rust gates"
```

### Task 4: gvariant crate and the type parser

**Files:**
- Create: `crates/naedoko-gvariant/Cargo.toml`, `src/lib.rs`, `src/ty.rs`, `tests/type_parse.rs`

**Interfaces:**
- Consumes: nothing from the workspace.
- Produces:

```rust
// src/lib.rs
pub const MAX_DEPTH: usize = 128;
mod decode; mod ty; mod value;
pub use decode::{decode, DecodeError};
pub use ty::{Kind, Type, TypeError};
pub use value::Value;

// src/ty.rs
pub enum Kind { Basic, Maybe, Array, Tuple, DictEntry, Variant }

pub enum TypeError {
    Empty, Unterminated, Trailing,
    BadDictKey(char), BadChar(char), TooDeep,
}

pub struct Type { /* owned */ }
impl Type {
    pub fn parse(s: &str) -> Result<Type, TypeError>;
    pub fn as_str(&self) -> &str;
    pub fn kind(&self) -> Kind;
    /// Alignment in bytes: a power of two, 1..=8.
    pub fn alignment(&self) -> u64;
    /// Some(size) for fixed-size types; Some(0) for '()'; None for variable-size.
    pub fn fixed_size(&self) -> Option<u64>;
    /// Element type for Maybe and Array.
    pub fn element(&self) -> Option<&Type>;
    /// Member types for Tuple and DictEntry.
    pub fn members(&self) -> &[Type];
}
```

The reference implementation is `internal/ostree/gvariant.go` (`parseGVariantTypeAt`, `basicTypeSizes`, `maxGVDepth`) and `docs/ostree-format-reference.md`. This is naedoko's own code; translate freely.

- [ ] **Step 1: Write the failing tests** in `tests/type_parse.rs`

`parses_all_basic_types` (every one of `bynqihuxtdsogv` plus `m`, `a`, `(`, `{` forms), `parses_ostree_object_types` (`(uuua(ayay))`, `(a(say)a(sayay))`, `(a{sv}aya(say)sstayay)` with correct `members()` and `element()`), `alignment_and_fixed_size` (`b` 1/1, `q` 2/2, `t` 8/8, `s` alignment 1 and `None`, `ai` alignment 4, `(ii)` `Some(8)`, `()` `Some(0)`), `rejects_unterminated_tuple` (`"(ii"`), `rejects_trailing_input` (`"sX"`), `rejects_invalid_dict_key` (`"{vy}"`), `rejects_empty`, `depth_cap_at_128` (129 nested `(` around `i` is `TooDeep`; 128 parses).

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p naedoko-gvariant`
Expected: FAIL, crate has no `ty` module yet (start with `lib.rs` exposing the module tree so the test compiles against `Type`).

- [ ] **Step 3: Implement `Type` and `TypeError` in `src/ty.rs`**

Recursive-descent parser mirroring the Go one. The depth counter threads through both `parseType` and later `decode`; `MAX_DEPTH` caps both. Store enough to answer `alignment` and `fixed_size` without reparsing (mirror Go's `finalizeType`).

- [ ] **Step 4: Run to verify tests pass**

Run: `cargo test -p naedoko-gvariant && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-gvariant
git commit -m "feat(gvariant): parse gvariant type strings"
```

### Task 5: Decoder basics: scalars, strings, fixed-size tuples

**Files:**
- Create: `crates/naedoko-gvariant/src/value.rs`, `src/decode.rs`, `tests/decode_basics.rs`
- Modify: `crates/naedoko-gvariant/src/lib.rs`

**Interfaces:**
- Consumes: `Type`, `Kind`, `MAX_DEPTH` from task 4.
- Produces (this task's slice of the enum; task 6 adds the composite variants):

```rust
// src/value.rs
pub enum Value<'a> {
    Bool(bool),
    Byte(u8),
    Int16([u8; 2]), Uint16([u8; 2]),
    Int32([u8; 4]), Uint32([u8; 4]),
    Int64([u8; 8]), Uint64([u8; 8]),
    Double(f64),
    Str(&'a str), ObjectPath(&'a str), Signature(&'a str),
    Tuple(Vec<Value<'a>>),
}

// src/decode.rs
pub enum DecodeError {
    Truncated,      // fewer bytes than the type needs
    SizeMismatch,   // more bytes than a fixed-size type needs
    MissingNul,     // s/o/g without the terminating NUL
    InvalidUtf8,    // s/o/g payload not valid UTF-8
    InvalidMaybe,
    BadFraming,     // offset table out of range or not normal
    TooDeep,
}

pub fn decode<'a>(ty: &Type, bytes: &'a [u8]) -> Result<Value<'a>, DecodeError>;
```

Integer variants keep raw bytes so callers apply either byte order (GVariant little-endian, OSTree metadata big-endian). `Double` decodes little-endian to `f64` directly; the OSTree big-endian quirk never applies to doubles. This task implements `Bool` through `Signature` and fixed-size tuples, including `()` and alignment padding between members. Everything is bytewise: no alignment assumption on the input buffer.

- [ ] **Step 1: Write the failing tests** in `tests/decode_basics.rs`

`decodes_scalars` (`"i"` with `[1,0,0,0]` is `Uint32`/`Int32` little-endian bytes `[1,0,0,0]`; `"b"` nonzero is true; `"t"` 8 bytes; `"d"` round-trips a value through `f64::to_bits`), `decodes_string` (`"ab\0"` is `Str("ab")`), `rejects_string_without_nul` (`[0x61, 0x62]` is `MissingNul`), `rejects_invalid_utf8` (`[0xff, 0x00]` is `InvalidUtf8`), `decodes_fixed_tuple` (`"(ii)"`), `decodes_empty_tuple` (`"()"` with empty input is `Tuple(vec![])`), `pads_member_alignment` (`"(ix)"`: the `x` bytes land at offset 8), `rejects_truncated` (`"i"` with 3 bytes is `Truncated`), `rejects_size_mismatch` (`"i"` with 5 bytes is `SizeMismatch`), `decode_depth_cap` (nested `"(b(b(...)))"` past `MAX_DEPTH` is `TooDeep`).

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p naedoko-gvariant decode_basics`
Expected: FAIL, `decode` not implemented.

- [ ] **Step 3: Implement `decode` for the basic kinds**

Mirror `decodeGVariantAt` / `decodeBasic` from the Go decoder. Exact-size checks for every fixed-size type. Strings: the payload must end in NUL and be valid UTF-8; the borrowed `&str` excludes the NUL.

- [ ] **Step 4: Run to verify tests pass**

Run: `cargo test -p naedoko-gvariant && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-gvariant
git commit -m "feat(gvariant): decode scalars, strings and fixed-size tuples"
```

### Task 6: Decoder composites: arrays, dict entries, variants, maybes

**Files:**
- Create: `crates/naedoko-gvariant/tests/decode_composites.rs`
- Modify: `src/value.rs`, `src/decode.rs`

**Interfaces:**
- Consumes: task 5's `decode`, `Value`, `DecodeError`.
- Produces: the completed `Value` enum plus `decode` for every kind:

```rust
pub enum Value<'a> {
    /* task 5 variants unchanged, plus: */
    Bytes(&'a [u8]),                                  // 'ay'
    Array { element: Type, items: Vec<Value<'a>> },
    DictEntry(Box<Value<'a>>, Box<Value<'a>>),
    Variant(Box<Value<'a>>),
    Maybe(Option<Box<Value<'a>>>),
}
```

Framing rules (all documented in `docs/ostree-format-reference.md` and the `gvfixtures.go` comments, verified against GLib): array offset tables sit at the tail in forward order; tuple offset tables sit at the tail in reverse order (last variable member's end first); the last variable member of a tuple needs no stored offset; variants are child bytes, one NUL, then the type string (the type string is the suffix after the last NUL); a maybe of a fixed-size element is 0 or exactly the element size, a maybe of a variable-size element is child bytes plus one trailing NUL; `'ay'` decodes to `Bytes` borrowing the input.

Divergence pins (recorded in the crate docs): where the Go decoder returns an empty value for partial fixed-array remainders, out-of-range `lastEnd`, or non-normal offset tables, the Rust decoder returns `BadFraming`. Normal-form input decodes identically in both.

- [ ] **Step 1: Write the failing tests** in `tests/decode_composites.rs`

Decode-structure tests with these exact vectors: `decodes_string_array` (`"as"` with bytes `66 6f 6f 00 62 61 72 00 73 65 00 04 08 0b` is `["foo", "bar", "se"]`, GLib's own test vector), `decodes_tuple_with_variable_members` (`"(sss)"` with `61 62 00 63 64 00 65 66 00 06 03` is `("ab", "cd", "ef")`, the GLib-verified tuple-table case), `decodes_syus` (`"(syus)"` with `73 74 72 00 aa 00 00 00 01 01 01 01 74 68 65 65 6e 64 00 04` is `("str", 0xaa, 0x01010101, "theend")`; the three `00` bytes after `aa` are the alignment padding before the 4-byte `u`), `decodes_bytestring_array` (`"ay"` with 32 bytes borrows the slice), `decodes_empty_arrays` (`"as"` and `"ay"` with empty input), `decodes_dict_entry_array` (`"a{sv}"` with `6b 00 00 00 00 00 00 00 78 00 00 73 0c` is one entry `"k"` to `Str("x")`), `decodes_variant` (`"v"` with `61 62 00 00 73` is `Str("ab")` wrapped), `decodes_maybe_fixed` (`"mi"` with 4 bytes and with 0 bytes), `decodes_maybe_variable` (`"ms"` with `61 62 00 00` is `Just("ab")`).

Rejection tests: `rejects_partial_fixed_array` (`"ai"` with 2 bytes is `BadFraming`), `rejects_offset_past_end`, `rejects_non_normal_table` (table size not a multiple of the offset size), `rejects_bad_maybe_size`. Unaligned-input test: `unaligned_buffer_decode` re-runs the `"(sss)"` vector from a slice starting at offset 1 of a larger buffer and asserts the same values.

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p naedoko-gvariant decode_composites`
Expected: FAIL, composite variants not implemented.

- [ ] **Step 3: Implement the composite decode paths**

Mirror `decodeArray`, `decodeTuple`, `decodeVariant`, `decodeMaybe` from the Go decoder, replacing each treat-as-empty path with `Err(DecodeError::BadFraming)`. Offset reads are `checked` arithmetic; every offset is bounds-checked against the buffer before use.

- [ ] **Step 4: Run to verify tests pass**

Run: `cargo test -p naedoko-gvariant && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-gvariant
git commit -m "feat(gvariant): decode arrays, dict entries, variants and maybes"
```

### Task 7: Byte-order accessors and golden OSTree fixtures

**Files:**
- Create: `hack/goldenbin/main.go`, `crates/naedoko-gvariant/testdata/golden/` (generated), `crates/naedoko-gvariant/tests/decode_golden.rs`
- Modify: `crates/naedoko-gvariant/src/value.rs`, `crates/naedoko-gvariant/Cargo.toml` (testdata is not a dependency; no change needed if included via `env!("CARGO_MANIFEST_DIR")`)

**Interfaces:**
- Consumes: `decode` and `Value` from tasks 5 and 6.
- Produces:

```rust
impl Value<'_> {
    pub fn u32_le(&self) -> Option<u32>;
    pub fn u64_le(&self) -> Option<u64>;
    pub fn u32_be(&self) -> Option<u32>;
    pub fn u64_be(&self) -> Option<u64>;
}
```

- [ ] **Step 1: Write `hack/goldenbin/main.go`**

A `main` package that imports `github.com/alebcay/naedoko/internal/testutil/golden` and writes `crates/naedoko-gvariant/testdata/golden/`: one `<Name>.gv` file per byte constant (`XattrsLinkATxt`, `DirMetaRoot`, `DirMetaEtc`, `DirMetaEmpty`, `DirTreeEtc`, `DirTreeEmpty`, `DirTreeRoot`, `Commit`) and a `manifest` with lines `gv\t<name>\t<type-string>` and `hash\t<name>\t<hex>` for every `*Hash` constant. Type strings are literals in the helper (`a(ayay)`, `(uuua(ayay))`, `(a(say)a(sayay))`, `(a{sv}aya(say)sstayay)`). No `os/exec`. Run `go run ./hack/goldenbin` and commit the generated files.

- [ ] **Step 2: Write the failing tests** in `tests/decode_golden.rs`

A small helper parses `manifest`. Tests: `golden_dirmeta` (`DirMetaRoot` is uid 0, gid 0, mode `0o755` through `u32_be`, empty xattrs; `DirMetaEtc` carries the `security.selinux` xattr with value `system_u:object_r:etc_t:s0\0`), `golden_dirtree` (`DirTreeRoot` has files `[a.txt, link.txt]` and dirs `[etc, empty]`, each 32-byte hash matching the manifest hashes), `golden_commit` (metadata `version` is `"45.20261216.1"`, `ostree.bootable` is true, parent is empty, related has one entry `"example.related"`, subject is `"Test commit"`, body is `"Body line one\nBody line two"`, timestamp `u64_be` is `0x1122334455667788`, tree and dirmeta hashes match `DirTreeRootHash` and `DirMetaRootHash`), `accessors_byte_order` (`Uint32([0x11,0x22,0x33,0x44])`: `u32_be()` is `0x11223344`, `u32_le()` is `0x44332211`).

- [ ] **Step 3: Run to verify it fails**

Run: `cargo test -p naedoko-gvariant decode_golden`
Expected: FAIL, accessors missing.

- [ ] **Step 4: Implement the four accessors**

Straightforward byte assembly from the raw integer bytes; `None` on variant mismatch.

- [ ] **Step 5: Run to verify tests pass**

Run: `cargo test -p naedoko-gvariant && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS. These fixtures are GLib-produced bytes: passing them is the golden-test half of the phase 2 exit.

- [ ] **Step 6: Commit**

```bash
git add hack/goldenbin crates/naedoko-gvariant
git commit -m "test(gvariant): decode the golden ostree objects from glib bytes"
```

### Task 8: GLib vector corpus and rejection vectors

**Files:**
- Create: `crates/naedoko-gvariant/tests/glib_vectors.rs`

**Interfaces:**
- Consumes: `decode` and `Value` from tasks 5 and 6.
- Produces: nothing; this task only adds tests.

- [ ] **Step 1: Write the tests** in `tests/glib_vectors.rs`

Port the serialiser test-case table from GLib's `glib/tests/gvariant.c` as decode assertions: the `"as"`, `"(syus)"` and `"a(sss)"` vectors with their exact byte strings and expected structures (the `"a(sss)"` vector is three `(say)`-style string tuples with offsets `0x17 0x2e 0x3a`; take the byte data verbatim from the GLib source). Port the corrupt-offset vectors from the `test_normal_checking_array_offsets` family the same way: each must decode to `Err(DecodeError::BadFraming)`, never panic. GLib normalizes these; the Rust decoder rejects them, per the pinned divergence. Skip the byteswap and grammar-validation tables: the crate has no byteswap and validates only NUL plus UTF-8, matching the Go decoder.

- [ ] **Step 2: Run to verify they pass (or fix decode where they legitimately fail)**

Run: `cargo test -p naedoko-gvariant glib_vectors`
Expected: PASS. A failure here means a framing bug in tasks 5 or 6, not a bad test.

- [ ] **Step 3: Commit**

```bash
git add crates/naedoko-gvariant/tests/glib_vectors.rs
git commit -m "test(gvariant): port the glib serialiser vectors and corrupt-offset cases"
```

### Task 9: Random-tree generator and print differential

**Files:**
- Modify: `tests/fixtures/gen_golden.c`
- Create: `crates/naedoko-gvariant/testdata/random/` (generated), `crates/naedoko-gvariant/tests/print_differential.rs`
- Modify: `crates/naedoko-gvariant/src/value.rs`

**Interfaces:**
- Consumes: `decode` and `Value` from tasks 5 and 6.
- Produces:

```rust
impl Value<'_> {
    /// Matches g_variant_print output with default flags.
    pub fn print(&self) -> String;
}
```

- [ ] **Step 1: Add the `--random` mode to `gen_golden.c`**

`./gen_golden --random <count> <seed> <outdir>`: a `GRand` seeded PRNG picks values from a type pool (`b`, `y`, `n`, `q`, `i`, `u`, `x`, `t`, `d`, `s`, `ay`, `as`, `a{sv}`, `v`, `ms`, `mi`, `(is)`, `(a{sv}say)`, nesting up to depth 5) and builds them through the public `GVariantBuilder` API. String values use a newline-free alphabet. For each value the mode writes `random-<i>.gv` (the serialized bytes), `random-<i>.type` (the type string) and `random-<i>.print` (one line, `g_variant_print` output). The default no-argument mode must remain byte-identical; verify by regenerating and diffing against `internal/testutil/golden/golden.go` on a host or container with GLib. Generate 64 values with seed 1 into `testdata/random/` (container: `podman run --rm -v "$PWD":/w fedora:45 sh -c "dnf -y install gcc glib2-devel && cd /w && cc -o /tmp/gen tests/fixtures/gen_golden.c \$(pkg-config --cflags --libs glib-2.0) && /tmp/gen --random 64 1 crates/naedoko-gvariant/testdata/random"`) and commit them.

- [ ] **Step 2: Write the failing test** in `tests/print_differential.rs`

For each `random-<i>` triple: `Type::parse(type-file)`, `decode`, then assert `value.print()` equals the `.print` file's line. The committed GLib strings are the oracle; match them exactly.

- [ ] **Step 3: Run to verify it fails**

Run: `cargo test -p naedoko-gvariant print_differential`
Expected: FAIL, `print` not implemented.

- [ ] **Step 4: Implement `Value::print`**

Iterate the committed `.print` strings to learn the exact format (number formatting, quoting, separators, `just`/`nothing`, bytestring rendering); make the implementation match them all.

- [ ] **Step 5: Run to verify tests pass**

Run: `cargo test -p naedoko-gvariant && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add tests/fixtures/gen_golden.c crates/naedoko-gvariant
git commit -m "test(gvariant): differential-test random glib trees against print output"
```

### Task 10: Fuzz targets and the nightly fuzz workflow

**Files:**
- Create: `crates/naedoko-gvariant/fuzz/Cargo.toml` and `fuzz/fuzz_targets/parse_type.rs`, `fuzz/fuzz_targets/decode.rs` (cargo-fuzz layout), `crates/naedoko-gvariant/fuzz/corpus/parse_type/`, `crates/naedoko-gvariant/fuzz/corpus/decode/`, `.github/workflows/rust-fuzz.yml`
- Modify: `.gitignore` (ignore `crates/*/fuzz/{artifacts,coverage}`, keep the committed corpus)

**Interfaces:**
- Consumes: `Type::parse` and `decode` from tasks 4 through 6.
- Produces: two fuzz targets and a nightly CI job. Design rule: any fuzz crash is a release blocker.

- [ ] **Step 1: Initialize fuzzing and write the targets**

`parse_type`: interpret the input bytes as a `&str` (skip invalid UTF-8 input); `Type::parse` must not panic. `decode`: split the input at the first `0x00` byte into a type string and a payload; if `Type::parse` succeeds, `decode` must not panic (returning `Err` is fine). Both targets assert nothing; they exist to find panics.

- [ ] **Step 2: Seed the corpus**

Write seed files into the committed corpus directories: each golden fixture as `<type-string>\0<payload>`, plus the GLib vectors from tasks 6 and 8 and every rejection case (the rejection seeds are what makes the fuzzer reach the framing paths).

- [ ] **Step 3: Run locally**

Run: `cargo fuzz run parse_type -- -max_total_time=60` and `cargo fuzz run decode -- -max_total_time=60`
Expected: clean exit, no crashes.

- [ ] **Step 4: Add `.github/workflows/rust-fuzz.yml`**

Schedule `30 4 * * *` plus `workflow_dispatch`; `ubuntu-latest`; install cargo-fuzz (`cargo install cargo-fuzz --locked`); run both targets with `-max_total_time=300`; upload the artifacts directory always. Continue on error is not set: a crash fails the job.

- [ ] **Step 5: Commit**

```bash
git add crates/naedoko-gvariant/fuzz .github/workflows/rust-fuzz.yml .gitignore
git commit -m "test(gvariant): fuzz the type parser and decoder nightly"
```

### Task 11: Phase exit verification

**Files:**
- No source files. This task runs the gates and checks the design's exit criteria.

- [ ] **Step 1: Run the full local gate set**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && sh hack/check-exec-command.sh && sh hack/check-ordered-collections.sh && sh hack/check-pure-rust.sh && cargo deny check`
Expected: all green.

- [ ] **Step 2: Check the design's phase 1 and 2 exit criteria**

Phase 1: green CI on all three operating systems. Phase 2: golden tests green (tasks 7 and 8), fuzz clean (task 10, local run plus the first nightly job). Both must hold. The canary and oracle workflows are untouched by this plan and keep running against the Go binary.

- [ ] **Step 3: Report**

Report the gate output and the phase 1/2 checklist. Anything failing goes back to the owning task before the next plan (phase 3, the ext4 crate) is written.

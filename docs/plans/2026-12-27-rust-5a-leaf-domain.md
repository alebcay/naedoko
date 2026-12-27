# Rust rewrite, phase 5a: leaf domain crates — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the GVariant encoder inside `naedoko-gvariant`, plus the three leaf domain crates `naedoko-stage`, `naedoko-selinux` and `naedoko-seed`, with the Go test suites ported.

**Architecture:** Translation of first-party Go code behind idiomatic Rust surfaces. The encoder consumes the decoder's own `Value<'_>` type, so round-trip and golden tests cross-check both sides in one crate. The stage crate is pure data with no I/O: a `BTreeMap` of canonical absolute paths to nodes with `Arc<[u8]>` content. The selinux crate is the `selabel_file` port with a literal fast path; the seed crate is manifest loading, its own deliberately lighter file-contexts matcher, the label cascade and injection into a stage tree. All four are independent of the image and pipeline layers; only seed depends on stage.

**Tech Stack:** the phase 1-4 workspace conventions; existing crates unchanged except `naedoko-gvariant`. New workspace dependencies: `regex` (selinux, seed), the `uuid` `v4` feature (seed machine-id). Existing `serde`, `toml`, `thiserror`. Dev: `tempfile` (seed source-file tests). Oracle: env-gated `matchpathcon` differential test, skip-if-absent.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 5, the crate architecture rows for `naedoko-gvariant` (encoder addition, the "further argument settled after the decoder shipped" section), `naedoko-stage`, `naedoko-selinux` and `naedoko-seed`, the shared crate conventions, and the GVariant corpus section. The roadmap `docs/plans/2026-12-27-rust-phase5.md` records the phase split, the rulings and the builder calls this plan follows.

## Global Constraints

- The standing directive: the Go tree anchors behavior; algorithms, implementation and organization are idiomatic Rust. Do not mirror Go file shapes; module boundaries are Rust-native.
- Translation sources: `internal/ostree/gvariant_write.go` and `internal/ostree/synth.go` lines 200-232 (encoder framing and the commit slot rule), `internal/stage/stage.go` (the tree), `internal/selinux/selinux.go` (the labeler), `internal/seed/manifest.go`, `policy.go`, `label.go`, `inject.go`. The comments in these files are first-party records; port the format facts they state.
- Encoder framing, from `gvariant_write.go:3-34`: tuple members pack back to back with no padding except what fixed-size alignment forces (the commit's `t` is 8-aligned); a tuple's offset table sits at the very end with entries in reverse member order, slot 0 last, slot values relative to the tuple start; fixed-size members consume no slot; a variable-sized last member gets a start slot but no end slot. Arrays of variable-sized elements align each element to its type's alignment and end with an ascending offset table, one entry per element, holding that element's end. Empty arrays serialize to zero bytes. All slots in one table share the smallest width that fits (1, 2 or 4 bytes), little-endian. A variant is the child bytes, a NUL, and the child's type string. Strings are NUL-terminated; `ay` members are raw bytes with no framing of their own.
- The libostree normal-form slot rule, from `synth.go:210-225`: each offset records its member's end before alignment padding, not the next member's start after it. `TestSynthCommitSlotFourMatchesRealCommit` pins slot 3 (body end before the 8-alignment padding) against a real commit.
- OSTree stores uid, gid, mode and timestamps big-endian inside the little-endian container. The decoder's raw-byte `Value::Uint32`/`Uint64` variants and their `u32_be`/`u64_be` accessors exist for this; the encoder writes raw integer bytes as given, so BE payloads pass through unchanged.
- Encoder caps match the decoder's: `MAX_DEPTH` 128, `MAX_MEMBERS` 4096, `MAX_ELEMENTS` 1,000,000. Hand-built values that exceed them fail with a named error; no panics on any data-dependent path.
- Stage rulings (roadmap builder calls): paths and xattr names are `String`; node content is `Arc<[u8]>`; `ObjectHash` is `Option<String>` where Go used the empty string; modes are masked `0o7777`; xattrs are `BTreeMap<String, Vec<u8>>` with values verbatim, including any trailing NUL on `security.selinux`.
- `Normalize` rejects non-absolute paths, `.`, `..`, empty segments and components longer than 255 bytes (`stage.go:80-102`); the canonical form has no trailing slash except the root `/`.
- Selinux rulings: entries are pre-sorted `(input, line)` descending so the first match is the last line in the file; literal entries are detected through `simplifyRegex` with the curated escape set (`selinux.go:194-226`) and served from an ordered literals map before the regex pass; lookup normalizes the key (collapse `//`, drop a trailing `/`), then applies `.subs` and `.subs_dist` in a chain, literal first, regex after, `<<none>>` returns no match. Wildcard substitutions must match whole path components (`selinux.go:382-389`). Regexes compile anchored as `(?s)^(?:pattern)$`; the Rust `regex` crate is RE2-lineage like Go's `regexp`, so the patterns port unchanged.
- Seed rulings: the seed crate keeps its own file-contexts matcher (longest stem, then rank, then last order — `policy.go:213-265`); do not unify it with `naedoko-selinux`. Validation regexes verbatim from `manifest.go:55-57`: name `^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`, machine id `^[0-9a-f]{32}$`, label `^[A-Za-z0-9_]+$`. Stanza paths must start `/var/` or `/etc/` (`manifest.go:166`); `/var/lib/dbus/machine-id` is reserved for the `machine_id` field; unknown TOML keys are errors; `schema_version` defaults to 1 and only 1 is accepted; a stanza carries exactly one of `content` or `source`; duplicate stanza paths are errors; mode defaults come from `buildFileStanza` (`manifest.go:157-202`) and are pinned by the ported tests.
- Injection facts: the SELinux xattr is `security.selinux` = `system_u:object_r:<type>:s0\0`; `/var/` stanzas land under `StaterootVar` = `/ostree/deploy/default/var` add-only (collision is an error), `/etc/` stanzas upsert into the deployment etc; seeding `/etc` fails when `prepare-root.conf` declares transient etc; `InjectMachineIDKarg` appends `systemd.machine_id=` to the BLS entry's options line; a missing machine id is generated as 32 hex characters from 16 random bytes.
- Ordered collections only; overflow checks on; `clippy::unwrap_used`/`expect_used` denied outside tests (test files carry exactly those two allows and no blankets); `missing_docs` denied on public items; rustdoc on everything public; conventional commits (`feat(stage): ...` and the like); fix commits never amend; implementers never push; nothing under `.superpowers/` is committed.
- Gate set per task and per merge: `cargo test --workspace`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`, the three `hack/check-*.sh` gates, and the Go gates (`gofmt -l .`, `go vet ./...`, `go test -short ./...`). Run them; do not report them from memory.
- Env-gated oracle: `internal/selinux/oracle_test.go` runs against real `matchpathcon` output under `SELINUX_FCONTEXTS`, `SELINUX_ORACLE`, `SELINUX_PATHS`; the port skips when the variables are absent, and treats an empty environment as a skip, not a failure.

## Review Focus

1. Encoder byte drift against libostree's serialization: slot placement before padding, reverse table order, the 8-aligned timestamp, big-endian payloads. Pinned by the golden hex vectors ported from `synth_test.go` and `synth_commit_normal_test.go` (tasks 2).
2. Round-trip asymmetry: a decoded non-normal-form buffer must re-encode to bytes that re-decode to the same value, never panic or truncate. Pinned by round-trip tests over the crate's existing GLib vector corpus (task 1) and the synth goldens (task 2).
3. Path-shape validation gaps: empty segments, trailing slashes, `.`, `..`, components over 255 bytes, non-canonical forms. Pinned by the ported `Normalize` and add/upsert rejection tests (task 3).
4. Hardlink grouping wrongness: a group key that ignores any of object hash, mode, uid, gid or the full xattr set either splits or merges the wrong files. Pinned by the ported `HardlinkGroups` tests plus a case with identical files but differing xattrs (task 5).
5. Label cascade order and the fallback warning: explicit stanza label, tree xattr, policy match, labeled parent chain (with the dbus floor), policy catch-alls, `etc_t`/`var_t` defaults. Pinned by the ported `resolveLabel` tests including the `<<none>>` and warning legs (task 10).

---

### Task 1: GVariant encoder core

**Files:**
- Create: `crates/naedoko-gvariant/src/encode.rs`
- Modify: `crates/naedoko-gvariant/src/lib.rs` (export `encode` and `EncodeError`)

**Interfaces:**
- Consumes: the existing `Type`, `Value<'_>`, `MAX_DEPTH`, `MAX_MEMBERS`, `MAX_ELEMENTS`.
- Produces: `pub fn encode(ty: &Type, value: &Value<'_>) -> Result<Vec<u8>, EncodeError>` and `pub enum EncodeError { TypeMismatch { expected: String, found: String }, DepthCapExceeded, LimitExceeded { what: &'static str } }`. The encoder validates the value against the type, infers the child type for `Value::Variant` from the wrapped value, and writes raw integer bytes as given.

- [ ] **Step 1: Write the failing tests** — round-trip over the crate's GLib vector corpus (decode each vector, encode, re-decode, compare values) plus unit cases: fixed-size tuples, strings and object paths (NUL termination), `ay` raw members, nested tuples, empty arrays serialize to zero bytes, offset width selection (1, 2, 4 bytes), and the type-mismatch and depth-cap errors.
- [ ] **Step 2: Run to verify they fail** — `cargo test -p naedoko-gvariant` (items undefined).
- [ ] **Step 3: Implement `encode.rs`** — standard GVariant framing per the constraints; offsets record member ends before padding; tuple tables in reverse member order; fixed-size members and fixed-size-element arrays take no slot; slot width smallest fitting, little-endian.
- [ ] **Step 4: Tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(gvariant): add the encoder with round-trip tests`

### Task 2: Encoder variants, dicts and the synth goldens

**Files:**
- Modify: `crates/naedoko-gvariant/src/encode.rs`
- Test: `crates/naedoko-gvariant/tests/encode_golden.rs`

**Interfaces:**
- Consumes: task 1's `encode`.
- Produces: full coverage of `Value::{Variant, DictEntry, Maybe, Array}` framing; byte-exact goldens for the four OSTree object shapes.

- [ ] **Step 1: Write the failing golden tests** — port `TestSynthXattrsLinkGolden` (`a{say}`), `TestSynthDirMetaGolden` (`(uuua{say})` with BE uid/gid/mode), `TestSynthDirTreeGolden` (`(a(say)a(sayay))`), `TestSynthCommitGolden` and `TestSynthCommitNormalForm` (`(a{sv}aya(say)sstayay)`, including the `a{sv}` metadata with 8-aligned variants), copying the expected hex vectors verbatim from `internal/ostree/synth_test.go` and `synth_commit_normal_test.go`; hand-build the `Value` trees in the tests. Also port `TestSynthCommitSlotFourMatchesRealCommit`'s slot-3 assertion as a framing-level check.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the remaining framing** — variants (child bytes, NUL, type string), dict entries, maybe, variable-element arrays with their ascending tables; any divergence from the goldens is a bug in the framing, not in the vectors.
- [ ] **Step 4: Golden and round-trip tests green; full gate set.**
- [ ] **Step 5: Commit** — `test(gvariant): pin the libostree normal form with synth goldens`

### Task 3: naedoko-stage scaffold, normalization, the add family

**Files:**
- Create: `crates/naedoko-stage/Cargo.toml`, `crates/naedoko-stage/src/lib.rs`
- Modify: the workspace `Cargo.toml` membership

**Interfaces:**
- Produces:

```rust
pub struct Tree { /* BTreeMap<String, Node> */ }
pub struct Node {
    pub kind: NodeKind,            // Directory | File | Symlink
    pub mode: u32,                 // masked to 0o7777
    pub uid: u32,
    pub gid: u32,
    pub xattrs: BTreeMap<String, Vec<u8>>,
    pub content: Arc<[u8]>,        // File
    pub target: String,            // Symlink
    pub object_hash: Option<String>,
}
pub fn normalize(path: &str) -> Result<String, StageError>;
impl Tree {
    pub fn new() -> Self;
    pub fn add_directory(&mut self, path: &str, mode: u32, uid: u32, gid: u32, xattrs: BTreeMap<String, Vec<u8>>) -> Result<(), StageError>;
    pub fn add_file(&mut self, path: &str, content: Arc<[u8]>, mode: u32, uid: u32, gid: u32, xattrs: BTreeMap<String, Vec<u8>>, object_hash: Option<String>) -> Result<(), StageError>;
    pub fn add_symlink(&mut self, path: &str, target: &str, uid: u32, gid: u32, xattrs: BTreeMap<String, Vec<u8>>, object_hash: Option<String>) -> Result<(), StageError>;
}
```

plus `StageError` with named variants for each invariant (`PathExists`, `ParentNotDirectory`, `BadPath`, `DirNotEmpty`, `TypeMismatch`). `normalize` and the `add_*` family follow `stage.go:77-256`; `ensure_parents` creates missing directories outermost-first with the mode bits Go uses (`stage.go:142-164`).

- [ ] **Step 1: Write the failing tests** — ports of the `Normalize` table (`stage_test.go`), `AddDirectory`, `AddFile`, `AddSymlink` success and error cases: existing path, parent not a directory, path under a file, non-canonical input, 255-byte component boundary.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the scaffold, error taxonomy, `normalize`, `ensure_parents`, the add family.**
- [ ] **Step 4: Tests green; crate joins the workspace; full gate set.**
- [ ] **Step 5: Commit** — `feat(stage): add the tree, normalization and the add family`

### Task 4: upsert, delete, remove, accessors

**Files:**
- Modify: `crates/naedoko-stage/src/lib.rs`

**Interfaces:**
- Consumes: task 3's `Tree`, `Node`, `StageError`.
- Produces: `upsert_directory`, `upsert_file`, `upsert_symlink` (docker last-writer-wins, replace same type only, `stage.go:258-352`), `delete` (refuses non-empty directories), `remove` (missing path is not an error, returns whether it removed), `remove_children` (opaque-dir support, returns the count), `node`, `has`, `paths` (bytewise sorted), `len`, `stats`, `set_root_attributes` (`stage.go:473-484`).

- [ ] **Step 1: Write the failing tests** — ports of the upsert replacement and type-conflict cases, whiteout-driven `remove` cases, `remove_children` counts, `paths` ordering, `stats` counts, root attribute mutation.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the upsert family, delete, remove, remove_children and the accessors.**
- [ ] **Step 4: Tests green; clippy clean.**
- [ ] **Step 5: Commit** — `feat(stage): add upsert, removal and accessors`

### Task 5: hardlink groups, subtree operations, validation

**Files:**
- Modify: `crates/naedoko-stage/src/lib.rs`

**Interfaces:**
- Consumes: tasks 3-4.
- Produces: `hardlink_groups` (group key: object hash, mode, uid, gid, the full xattr set; members after the first reference the representative, `stage.go:486-529`), `validate` (`stage.go:531-551`), `clone_subtree`, `move_subtree`, `merge`, `strip_object_hash(prefix)` (`stage.go:553-695`).

- [ ] **Step 1: Write the failing tests** — ports of the hardlink grouping cases (add one where two identical files differ only in xattrs and must not group), the clone/move/merge round-trips including cross-prefix collisions, the `StripObjectHash` semantics on deployment `/etc`, and `Validate`'s invariants.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the five operations.** Content sharing must survive clone and move: nodes share `Arc<[u8]>`, only the map entries move.
- [ ] **Step 4: All stage tests green; full gate set.**
- [ ] **Step 5: Commit** — `feat(stage): add hardlink groups and subtree operations`

### Task 6: naedoko-selinux parsing and entry model

**Files:**
- Create: `crates/naedoko-selinux/Cargo.toml`, `crates/naedoko-selinux/src/lib.rs`
- Modify: the workspace `Cargo.toml` membership and `[workspace.dependencies]` (`regex = "1"`)

**Interfaces:**
- Produces:

```rust
pub enum Kind { Any, Reg, Dir, Lnk, Chr, Blk, Soc, Fifo }
pub struct Labeler { /* entries, literals, subs, dist_subs */ }
impl Labeler {
    pub fn new(file_contexts: &[u8], homedirs: &[u8], local: &[u8], subs: &[u8], subs_dist: &[u8]) -> Result<Self, SelinuxError>;
}
```

with `Kind::from_str` per `stringToKind` (`selinux.go:50-75`), the entry model (pattern, literal fast-path key, kind, context, input index, line), `parse_file` per `selinux.go:159-192`, `simplify_regex` with the curated escape set (`selinux.go:194-226`), `parse_subs` (`selinux.go:363-394`), and the `(input, line)` descending sort (`selinux.go:106-146`). `SelinuxError` is a named-variant enum; parse errors carry file and line context.

- [ ] **Step 1: Write the failing tests** — ports of the file_contexts parsing table: kinds column, `<<none>>`, malformed lines, multi-file precedence, the literal detection cases (escaped dots, anchors, character classes that defeat literalization), and the subs parsing including malformed pairs.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the scaffold and parsing.**
- [ ] **Step 4: Tests green; crate joins the workspace; full gate set.**
- [ ] **Step 5: Commit** — `feat(selinux): add file_contexts parsing`

### Task 7: selinux lookup and the oracle

**Files:**
- Modify: `crates/naedoko-selinux/src/lib.rs`
- Create: `crates/naedoko-selinux/tests/oracle.rs`

**Interfaces:**
- Consumes: task 6's `Labeler`.
- Produces: `Labeler::lookup(&self, path: &str, kind: Kind) -> Result<Option<String>, SelinuxError>` with `normalize_key`, the substitution chain (`subs` then `subs_dist`, `selinux.go:294-342`), literals before regexes, kind-qualified entries with `Kind::Any` fallback, and `<<none>>` as no match.

- [ ] **Step 1: Write the failing tests** — ports of the lookup table: last-line-wins ordering, kind filtering, key normalization, the substitution chain including whole-component wildcards and the chained `.subs` then `.subs_dist` application, `<<none>>`, and the literal fast path.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement lookup and its helpers.**
- [ ] **Step 4: Write the env-gated oracle test** — port `oracle_test.go` under `SELINUX_FCONTEXTS`/`SELINUX_ORACLE`/`SELINUX_PATHS`; absent or empty variables skip; the test is a differential against the recorded `matchpathcon` output.
- [ ] **Step 5: All selinux tests green; full gate set.**
- [ ] **Step 6: Commit** — `feat(selinux): add lookup with substitutions and the matchpathcon oracle`

### Task 8: naedoko-seed manifest

**Files:**
- Create: `crates/naedoko-seed/Cargo.toml`, `crates/naedoko-seed/src/manifest.rs`
- Modify: the workspace `Cargo.toml` membership and the `uuid` entry (add the `v4` feature)

**Interfaces:**
- Produces:

```rust
pub struct Manifest { pub schema_version: u32, pub machines: Vec<Machine> }
pub struct Machine { pub name: String, pub machine_id: String, pub files: Vec<FileStanza> }
pub struct FileStanza { pub path: String, pub mode: u32, pub content: Vec<u8>, pub label: String }
impl Manifest {
    pub fn load(path: &Path) -> Result<Self, SeedError>;
    pub fn select(&self, node: &str) -> Result<&Machine, SeedError>;
}
```

`load` parses TOML through serde with `deny_unknown_fields`, validates the schema version (default 1, only 1), the three regexes, the `/var/`/`/etc/` prefixes, the reserved machine-id path, the exactly-one-of `content`/`source` rule (a `source` reads the file at load time), the mode default, and duplicate stanza paths. `select` finds the machine for `--node` (`manifest.go:204-220`). `SeedError` carries the manifest path and stanza context.

- [ ] **Step 1: Write the failing tests** — ports of `manifest_test.go`: `TestLoadValid`, `TestLoadRejects`, `TestLoadRejectsDuplicateStanzaPath`, `TestLoadRejectsBadPathPrefix`, `TestSchemaVersionDefault`, `TestSchemaVersionUnknown`, `TestSchemaVersionWrongType`, `TestSchemaVersionTypoRejected`, `TestSelect`, `TestLoadExampleSeedManifest` (the committed example manifest). Source-file stanzas use `tempfile`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the manifest module and scaffold the crate.**
- [ ] **Step 4: Tests green; crate joins the workspace; `cargo deny` accepts the `uuid` `v4` feature; the pure-Rust gate stays green; full gate set.**
- [ ] **Step 5: Commit** — `feat(seed): add the TOML manifest`

### Task 9: the seed policy matcher

**Files:**
- Create: `crates/naedoko-seed/src/policy.rs`

**Interfaces:**
- Consumes: nothing outside the crate.
- Produces: `struct Policy` with `new(main: &[u8], local: &[u8], subs_dist: &[u8], subs: &[u8]) -> Policy` and `match_path(&self, path: &str, is_dir: bool) -> Option<String>` per `policy.go`: `parse_file_contexts_lines` with `<<none>>` as an empty type, `parse_fc_flags` (dir-only, file-only, never), stem extraction, catch-all detection (`policy.go:38-56`), the substitution rules, and the ranking: longest stem wins, then rank, then last order (`policy.go:213-265`). This parser is deliberately separate from `naedoko-selinux`; the divergence is recorded in the module rustdoc.

- [ ] **Step 1: Write the failing tests** — ports of `policy_test.go`: line parsing, flags, stem ranking, tie-breaks, substitutions, `<<none>>`, and the catch-all subtree rules.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the matcher.**
- [ ] **Step 4: Tests green; clippy clean.**
- [ ] **Step 5: Commit** — `feat(seed): add the file-contexts policy matcher`

### Task 10: label resolution and injection

**Files:**
- Create: `crates/naedoko-seed/src/label.rs`, `crates/naedoko-seed/src/inject.rs`
- Modify: `crates/naedoko-seed/src/lib.rs`

**Interfaces:**
- Consumes: task 8's `Manifest`/`Machine`/`FileStanza`, task 9's `Policy`, `naedoko_stage::Tree`.
- Produces: `pub const STATEROOT_VAR: &str = "/ostree/deploy/default/var";`, `pub fn selinux_type_from_xattr(value: &[u8]) -> Option<String>`, `resolve_label` (the cascade per `label.go:45-127`: explicit stanza label, tree xattr on the exact node, the policy match, the labeled parent chain with the dbus subtree floor, policy catch-alls, `etc_t`/`var_t` defaults), `pub fn seed(tree: &mut Tree, machine: &Machine, deploy_prefix: &str, log: &mut impl FnMut(String)) -> Result<String, SeedError>` (`inject.go:140-241`, returns the machine id, generating one when empty), `pub fn inject_machine_id_karg(tree: &mut Tree, machine_id: &str, bls_path: &str) -> Result<(), SeedError>`, plus `etc_is_transient`, `tree_has_file_contexts`, `booted_to_tree` and `generate_machine_id` (16 random bytes as 32 hex characters through `uuid`'s `v4` bytes).

- [ ] **Step 1: Write the failing tests** — ports of `label_test.go` (`TestSelinuxTypeFromXattr`, `TestResolveLabel`, `TestResolveLabelPolicyOrder`, `TestResolveLabelNone`) and `inject_test.go` (`TestInjectMachineIDKarg`, its no-options-line case, `TestSeedMapsRootAncestorsIntoSubtrees`, `TestSeedVarStanza`, `TestSeedVarStanzaIsAddOnly`, `TestSeedEtcStanzaUpserts`, `TestSeedGeneratesMachineID`, `TestSeedPinnedMachineID`, `TestEtcIsTransient`, `TestSeedRejectsEtcStanzaOnTransientEtc`, `TestSeedWarnsOnDefaultLabelFallback`).
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement the label cascade and injection.** Directories are created outermost-first with the SELinux xattr; `/var/` is add-only, `/etc/` upserts.
- [ ] **Step 4: All seed tests green; full gate set; the Go gates still green.**
- [ ] **Step 5: Commit** — `feat(seed): add label resolution and injection`

### Exit

- Every ported Go test name from `stage_test.go`, `selinux_test.go`, `manifest_test.go`, `policy_test.go`, `label_test.go` and `inject_test.go` has a green Rust counterpart or a recorded reason.
- The encoder goldens are byte-exact; the round-trip corpus is green.
- The workspace gates and the Go gates are green, run and verified.
- Append the corrections paragraph to `docs/plans/2026-12-27-rust-phase5.md`.
- A whole-branch review closes the plan; then rebase onto main and fast-forward.

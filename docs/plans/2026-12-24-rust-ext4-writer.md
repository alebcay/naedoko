# Rust rewrite, phase 3b: the ext4 writer — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the `naedoko-ext4` writer: deterministic, spec-driven ext4 emission that the phase 3a reader extracts back and e2fsprogs validates.

**Architecture:** A typestate builder over `naedoko_block::BlockDevice`: `format` writes the static metadata, the populate methods buffer entries, `finish` materializes directories, flushes bitmaps and free counts, and consumes the builder. File content streams to the device as it is written; every other structure is buffered. The oracle is the same scenario manifests the reader corpus uses: the writer builds each description tree, the reader extracts it back, and the manifest-derived expectation must match. e2fsck and debugfs validate the same images where the tools exist. The writer emits htree directories above one block, per the design matrix and the phase 3a deferral, with half-MD4 hashes and collision handling.

**Tech Stack:** the phase 1-3a workspace conventions; `sha2` joins `zerocopy`, `bitflags`, `crc`, `uuid`, `thiserror` and `naedoko-block`. Dev: `serde`, `toml`, `tempfile`.

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 3, the ecosystem reuse audit and the determinism rules. `docs/ext4-writer.md` holds the six recorded semantics; the writer emits them all. The phase 3a plan (`2026-12-24-rust-ext4-reader.md`) hands four items to this plan: hash computation for htree directories, zero times, e2fsck and debugfs in the test suite, and writer emission parity with the reader's parse scope.

## Global Constraints

- Spec-driven: no code is translated from `internal/ext4` or go-diskfs. The format references are the kernel docs at https://docs.kernel.org/filesystems/ext4/ (super.html, group_descr.html, inodes.html, dynamic.html, the directory pages, journaling.rst) plus `docs/ext4-writer.md` and `internal/ext4/ext4.md`. One recorded exception: the kernel docs do not spell out the directory hash algorithm, so its application rules are read as facts from the MIT-licensed `internal/ext4/dirhash.go` and `internal/ext4/md/md4.go` (the license notice is in `docs/ext4-writer.md`). Facts and constants only, original Rust, and the conformance vectors pinned in task 10 are data.
- Production dependencies limited to `zerocopy`, `bitflags`, `crc`, `uuid`, `thiserror`, `sha2` and `naedoko-block`. Dev: `serde`, `toml`, `tempfile`. `cargo deny check` must stay green; `sha2` is MIT OR Apache-2.0.
- Workspace rules hold: `license.workspace = true`, `[lints] workspace = true`, `overflow-checks = true`, ordered collections only (`BTreeMap`/`BTreeSet`/`Vec`), `clippy::unwrap_used`/`expect_used` denied outside tests, `missing_docs` denied on public items.
- The writer never panics. Invalid input fails with `Ext4Error`. Four variants join the taxonomy: `NoSpace` (no block, inode, bucket or extent level left), `BadPath` (a path that is not absolute, is empty or `.` or `..`, holds an empty component, a NUL or a slash inside a name, a name over 255 bytes, or names a path that already exists), `IsADirectory` (a `link` target), `TooManyLinks` (a link count above 65535). All arithmetic is checked.
- The six recorded semantics, verbatim from `docs/ext4-writer.md`: inodes are 512 bytes (256 is a matrix option) with `i_extra_isize` fixed at 32; xattrs are written into the inode body and spill to an external block; `lost+found` is created at format (mode 0700, root:root); hard links share the inode and increment `i_links_count`; every inode-creation path writes zero for mtime, atime, ctime and crtime; the format sets the VERITY ro_compat bit (0x8000).
- The two determinism rules: the four superblock times (`s_wtime`, `s_mtime`, `s_mkfs_time`, `s_lastcheck`, with their extra bytes) are epoch zero, and the HTREE seed is the first 16 bytes of SHA-256 over the UUID bytes, read as four little-endian u32 words. Identical inputs must produce identical bytes. Allocation is first-fit from group 0; entries are written in bytewise path order; nothing depends on wall-clock time or on any unordered collection (none exists).
- The writer's feature policy: on — 64bit (a knob), extents, flex_bg (`s_log_groups_per_flex` 16), filetype, dir_index, huge_file, large_file, dir_nlink, extra_isize, sparse_super, metadata_csum (a knob), csum_seed when metadata_csum, ext_attr, has_journal (a knob), VERITY. Off — resize_inode and everything else the corpus does not name (`s_reserved_gdt_blocks` 0; Go parity, because the Go writer drops reserved GDT blocks on 64bit). `s_def_hash_version` is 1, half-MD4. Backups of the superblock and group descriptors land in the sparse_super groups: 1, 3, 5, 7, 9, and further powers of 3, 5 and 7 as the group count allows.
- Typestate: a `Writer` only exists after `format`; every populate spec carries its creation-time xattrs, so no xattr post-pass exists; `finish` consumes the builder. The root is created at `format` from a `DirSpec`, because the root is a format-time inode.
- Writer scenarios do not chase byte parity with the mke2fs fixtures. The manifest and source tree are the oracle. Determinism is pinned against the writer's own output.
- fuse2fs stays out of this plan. The design lists it as an optional Linux validator that never gates macOS or Windows; a later plan may add it.
- Tests stay hermetic: `InMemory` devices, committed manifests and trees, no host filesystem effects. `tests/tools.rs` runs `e2fsck` and `debugfs` as skip-if-absent checks, which AGENTS.md permits; both enter the `hack/check-exec-command.sh` allowlist with comments. Regenerating fixtures needs podman and is not part of this plan.
- Test files start with a one-sentence `//!` doc line then `#![allow(clippy::unwrap_used, clippy::expect_used)]`.
- Commits follow the AGENTS.md conventional format. Fix commits, never amend. Implementer subagents never push.

## Review Focus

1. Free-space accounting drift: the bitmaps, the per-group descriptor counts and the superblock totals disagree, so e2fsck fails an image the reader accepts. Pinned by the first-principles count assertions in task 3 and the tools oracle in task 15.
2. Checksum coverage mistakes: the superblock, descriptors, inode records (where `i_extra_isize` moves the high half), dirent tails, dx tails, xattr blocks or bitmaps are covered wrongly, so the reader rejects the writer's own output. Every round-trip test makes the reader verify every checksum it reads; tasks 2, 3 and 4 add first-principles assertions for the seed and the records.
3. Non-determinism: allocation or entry order tied to anything but sorted input breaks the golden SHA-256. Pinned by the two-build identity assertions in task 16.
4. Geometry variants breaking silently: `bs-1k` (`s_first_data_block` 1), `bs-2k`, `no-64bit` (high words must be zero, `s_desc_size` 32), `inode-256` (`i_extra_isize` still 32), `no-metacsum` (checksum fields zero, verification off). Pinned by the matrix scenarios in task 14.
5. Input validation gaps: an empty name, a 256-byte name, a NUL, a `/` inside a name, a duplicate path, a link to a directory, a link count past 65535, a tree too large for the format parameters. Each must fail with its named error, never panic, never emit a partial image that a later `finish` could make look valid. Pinned in tasks 4, 6, 8 and 13.

---

### Task 1: Writer scaffold: parameters, error variants, the hash seed

**Files:**
- Create: `crates/naedoko-ext4/src/write/mod.rs`, `crates/naedoko-ext4/tests/write_params.rs`
- Modify: `crates/naedoko-ext4/src/error.rs`, `crates/naedoko-ext4/src/lib.rs`, `crates/naedoko-ext4/Cargo.toml`, `Cargo.toml`

**Interfaces:**
- Produces:

```rust
pub mod write;   // src/lib.rs

// src/write/mod.rs
pub struct FormatParams {
    pub uuid: [u8; 16],
    pub blocks: u64,
    pub block_size: u32,          // 1024, 2048 or 4096
    pub inode_size: u16,          // 256 or 512
    pub inodes: Option<u32>,      // None: one inode per 16 KiB of filesystem
    pub volume_name: String,
    pub ext64bit: bool,
    pub metadata_csum: bool,
    pub has_journal: bool,
}
pub struct DirSpec { pub mode: u32, pub uid: u32, pub gid: u32, pub xattrs: XattrList }
pub struct FileSpec { pub mode: u32, pub uid: u32, pub gid: u32, pub xattrs: XattrList, pub content: FileContent }
pub struct SymlinkSpec { pub mode: u32, pub uid: u32, pub gid: u32, pub xattrs: XattrList, pub target: String }
pub struct FileContent { pub size: u64, pub runs: Vec<(u64, Vec<u8>)> }   // (offset, bytes), runs ordered, non-overlapping
pub fn hash_seed(uuid: &[u8; 16]) -> [u32; 4];

// src/error.rs: Ext4Error gains NoSpace, BadPath, IsADirectory, TooManyLinks
```

The spec `mode` fields carry permission bits only, for example `0o755`; the writer ORs in the type bits.

- [ ] **Step 1: Write failing tests** in `tests/write_params.rs`

`seed_derives_from_uuid`: `hash_seed` of the smoke UUID `0d5b1c82-9f4a-4c1e-8a7b-2f3d5e6f7081` (bytes `0d5b1c829f4a4c1e8a7b2f3d5e6f7081`) is `[0x493044e3, 0xd03b3626, 0x13a5540f, 0xb68c5aa5]`; the all-zero UUID gives a different, also pinned, seed (compute it once with `shasum -a 256` and paste the four words). `params_reject_bad_geometry`: block sizes 512 and 8192, inode sizes 128 and 1024, and zero blocks all fail with `BadGeometry` (validated by a `FormatParams::validate` helper this task adds). `error_variants_display`: each new variant renders its message.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add Cargo.toml crates/naedoko-ext4
git commit -m "feat(ext4): scaffold the writer parameters and error taxonomy"
```

### Task 2: Geometry and superblock emission

**Files:**
- Create: `crates/naedoko-ext4/src/write/layout.rs`, `crates/naedoko-ext4/tests/write_superblock.rs`
- Modify: `crates/naedoko-ext4/src/superblock.rs` (derive `IntoBytes` on `RawSuperblock`, keep the `FromBytes` derives and the existing const assertions green), `crates/naedoko-ext4/src/write/mod.rs`

**Interfaces:**
- Consumes: task 1's `FormatParams`, the reader's `Superblock`, `Features` bitflags and `csum::crc32c`.
- Produces:

```rust
impl<'a> Writer<'a> {
    pub fn format(device: &'a mut dyn BlockDevice, params: &FormatParams, root: DirSpec) -> Result<Writer<'a>, Ext4Error>;
    pub fn finish(self) -> Result<(), Ext4Error>;   // this task: a stub that flushes nothing yet
}
// src/write/layout.rs
pub(crate) struct Geometry { pub groups: u32, pub blocks_per_group: u32, pub inodes_per_group: u32, /* per-group metadata placement */ }
```

`format` computes the geometry (`blocks_per_group` = 8 × block size; groups = ceil(blocks / blocks_per_group); `inodes_per_group` from the `inodes` policy in task 1, even across groups), rejects geometry the device cannot hold with `BadGeometry`, then writes the primary superblock and group descriptors plus their backup copies. Each backup superblock sits at its group's `first_data_block` offset, byte 1024 within that block, with the descriptors after it. The `root` spec is stored for task 5.

Field policy (kernel doc super.html; the reader's `RawSuperblock` names every field): `s_state` 1 (clean), `s_errors` 1, `s_rev_level` 1, `s_first_ino` 11, `s_desc_size` 64 when 64bit else 32, `s_checksum_type` 1, `s_def_hash_version` 1, `s_log_groups_per_flex` 16, `s_first_data_block` 1 exactly when block size is 1024, `s_log_block_size` and `s_log_cluster_size` = log2(block_size / 1024), `s_blocks_per_group` and `s_clusters_per_group` = 8 × block size, `s_want_extra_isize` 32, `s_min_extra_isize` 32, `s_reserved_gdt_blocks` 0, `s_creator_os` 0, `s_mkfs_time`/`s_mtime`/`s_wtime`/`s_lastcheck` 0 with their extra bytes and `s_kbytes_written` 0, `s_uuid` = params, `s_volume_name` = params (zero-padded, max 16 bytes, reject longer with `BadPath`), `s_hash_seed` = `hash_seed(params.uuid)`, feature masks from the Global Constraints policy, `s_checksum_seed` = `crc32c(!0, uuid)` when metadata_csum else 0, `s_free_*` counters 0 for now (task 3 fills them), and `s_checksum` at offset 0x3FC = `crc32c(s_checksum_seed, sb[0..0x3FC])` when metadata_csum else 0. Backup copies set `s_block_group_nr` to their own group.

- [ ] **Step 1: Write failing tests** in `tests/write_superblock.rs`

`reader_opens_formatted_image`: format the smoke geometry (blocks 4096, 4k, 512-byte inodes, the smoke UUID), finish, then `FileSystem::open` succeeds. `superblock_fields_match_policy`: parse the image with `Superblock::parse` and assert the policy fields; assert the four times are zero in the raw record and `s_block_group_nr` is 0. `checksum_seed_matches_rule`: `sb.checksum_seed()` equals `crc32c(!0, uuid)`; recompute `s_checksum` first-principles from the raw bytes. `backup_copies_written`: format a 1k-block, 32 MiB filesystem (four groups, so backup groups 1 and 3 exist); the magic sits at byte 1024 of each backup superblock's block with the right `s_block_group_nr`, and the descriptors follow; groups 2 and 4 hold no copy. `no_64bit_zeroes_hi_fields`: with `ext64bit` false, the `*_hi` words and `s_desc_size` 32 are asserted, and the reader still opens the image.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): format the superblock, descriptors and backup copies"
```

### Task 3: Allocation and free accounting

**Files:**
- Create: `crates/naedoko-ext4/src/write/alloc.rs`, `crates/naedoko-ext4/tests/write_alloc.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs` (bitmaps, descriptor free counts and superblock counters join `finish`)

**Interfaces:**
- Consumes: task 2's `Geometry` and `Writer::format` state; the reader's `Block`, `Inode`, `Group` newtypes and `group::descriptor_checksum`.
- Produces:

```rust
pub(crate) struct Alloc { /* per-group block and inode bitmaps, first-fit cursors */ }
impl Alloc {
    pub(crate) fn mark_block(&mut self, block: Block);
    pub(crate) fn alloc_extent(&mut self, blocks: u64) -> Result<(Block, u32), Ext4Error>;  // contiguous run; NoSpace when none
    pub(crate) fn alloc_inode(&mut self) -> Result<Inode, Ext4Error>;
    pub(crate) fn free_blocks(&self) -> u64;
    pub(crate) fn free_inodes(&self) -> u64;
}
```

Per-group placement: within group g the block bitmap, then the inode bitmap, then the inode table, each aligned up from the group's first block, data after. `format` marks the superblock, GDT, bitmaps, tables and backup copies used. `finish` writes both bitmaps (with their descriptor checksum fields `bg_*_bitmap_csum_*` = `crc32c(s_checksum_seed, bitmap bytes)` when metadata_csum), the per-group free counts and `bg_used_dirs_count`, and the superblock's `s_free_blocks_count` and `s_free_inodes_count` (lo and hi), then re-checksums every descriptor copy and the superblock copies. With metadata_csum off, every checksum field is zero.

- [ ] **Step 1: Write failing tests** in `tests/write_alloc.rs`

`metadata_blocks_marked_and_counted` (first-principles, kit style): after format plus finish, each group's bitmap popcount matches the known metadata set, `bg_free_blocks_count` equals capacity minus popcount, `bg_free_inodes_count` equals the table size minus the 11 allocated inodes in group 0 (1 through 10 reserved, 11 `lost+found`) and the full table size in every other group, and the superblock totals equal the sum over groups. `allocation_is_first_fit`: two `alloc_extent` calls return ascending, non-overlapping runs; rebuilding the same image twice produces identical bitmap bytes. `exhaustion_fails_cleanly`: a request larger than the free space fails `NoSpace` without changing any bitmap or count, and `alloc_inode` past the table fails the same way.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): allocate blocks and inodes with exact free counts"
```

### Task 4: Inode records

**Files:**
- Create: `crates/naedoko-ext4/src/write/inode.rs`, `crates/naedoko-ext4/tests/write_inode.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs`

**Interfaces:**
- Consumes: the reader's `inode.rs` constants (`I_EXTRA_ISIZE_OFFSET`, `I_CHECKSUM_LO_OFFSET`, `I_CHECKSUM_HI_OFFSET`), `inode::inode_checksum`, and task 3's `alloc_inode`.
- Produces:

```rust
pub(crate) struct NewInode {
    pub mode: u16, pub uid: u32, pub gid: u32, pub links: u16,
    pub flags: u32, pub i_block: [u8; 60], pub size: u64,
    pub blocks_512: u64, pub xattrs: XattrList,   // xattrs are stored now, emitted in task 12
}
impl Writer<'_> {
    pub(crate) fn write_inode(&mut self, spec: NewInode) -> Result<Inode, Ext4Error>;
}
```

The record is a zeroed inode-size buffer with the fields written little-endian at the reader's offsets: `i_mode`, `i_uid` lo at 0x02 and hi in osd2, `i_gid` lo at 0x16 and hi in osd2, `i_size_lo` at 0x04 and `i_size_high` at 0x6C, `i_links_count` at 0x1A, `i_blocks_lo` at 0x1C with the high word in osd2, `i_flags` at 0x20, `i_block` at 0x28, `i_generation` 0 at 0x64, `i_dtime` and every time field 0, `i_extra_isize` 32 at 0x80 for both inode sizes, and the checksum pair computed by the reader's `inode_checksum`. Records stay buffered; `finish` writes the tables.

- [ ] **Step 1: Write failing tests** in `tests/write_inode.rs`

`reader_reads_written_inode`: after format, write one `NewInode` (mode 0100644, uid 1000, gid 1000, size 7, links 1, empty extent header in `i_block`), finish, then `read_inode` returns exactly those fields; `atime`, `ctime`, `mtime` and `crtime` are all 0; `generation` 0 and `extra_isize` 32. `checksum_rule_covers_extra_fields`: recompute the checksum first-principles over the buffered record with the pair zeroed, for both 512- and 256-byte inodes. `inode_256_keeps_extra_isize`: with inode size 256 the same assertions hold; cross-check the committed `inode-256` fixture's root record, which carries `i_extra_isize` 32 at offset 0x80. `no_metacsum_writes_zero_checksum`: with `metadata_csum` false the pair is zero and the reader still reads the inode.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): write inode records with zero times"
```

### Task 5: Journal, root, lost+found

**Files:**
- Create: `crates/naedoko-ext4/src/write/journal.rs`, `crates/naedoko-ext4/tests/write_format_content.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs`

**Interfaces:**
- Consumes: tasks 2 through 4.
- Produces:

```rust
pub(crate) fn journal_blocks(blocks: u64, block_size: u32) -> u64;
```

Journal size (Go parity): `journalBlocks = max(1024, min(102400, blocks/32))`; the byte size is `journalBlocks × block_size` clamped into [4 MiB, 128 MiB]; the block count is recomputed from the clamped size. `format` allocates the journal as one extent, zeroes its blocks, writes the jbd2 superblock at its first block, and writes the inode 8 record (mode 0100600, root:root, size = journal bytes, `i_blocks` in 512-byte units, EXTENTS flag, zero times).

jbd2 superblock facts (kernel journaling doc; Go parity in `internal/ext4/journal.go`): 1024 bytes, every field big-endian; magic 0xC03B3998 at 0x00, block type 2 at 0x04, sequence 0 at 0x08; `s_blocksize` at 0x0C; `s_maxlen` at 0x10 = journal block count; `s_first` 0, `s_start` 0, `s_errno` 0; feature compat 0 at 0x24, incompat at 0x28 = 0x10 (checksum v3) when metadata_csum else 0, ro_compat 0; the filesystem UUID at 0x30; `s_nr_users` 1 at 0x40; everything else zero; `s_checksum` at 0xFC = crc32c(!0, bytes 0..0x3FC with the field zeroed), stored big-endian.

`format` also registers the root (inode 2, mode 040000 | root spec mode) and `lost+found` (inode 11, mode 040700, root:root, one data block) with the directory materializer that task 8 builds; their inode records are written now, their blocks at `finish`.

- [ ] **Step 1: Write failing tests** in `tests/write_format_content.rs`

`journal_inode_reads`: `read_inode(8)` is a regular file of the computed size with the EXTENTS flag and zero times; `ExtentMap::from_inode` covers the journal run; the size matches `journal_blocks(4096, 4096) × 4096` = 4 MiB for the smoke geometry. `journal_superblock_bytes`: raw asserts at the pinned offsets, for both checksum settings. `root_and_lost_found_records`: `read_inode(2)` carries the root spec's mode (040755 for 0o755) and `read_inode(11)` is 040700 root:root. `journal_off_writes_nothing`: with `has_journal` false, inode 8's record is zero and the compat bit is clear.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): format the journal, root and lost+found"
```

### Task 6: File content and extent trees

**Files:**
- Create: `crates/naedoko-ext4/src/write/extent.rs`, `crates/naedoko-ext4/tests/write_file.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs`

**Interfaces:**
- Consumes: task 1's `FileSpec`, task 3's `alloc_extent`, task 4's `write_inode`, the reader's `ExtentMap`, `EXTENTS_FLAG` and extent constants.
- Produces:

```rust
impl Writer<'_> {
    pub fn write_file(&mut self, path: &str, file: FileSpec) -> Result<Inode, Ext4Error>;
}
// src/write/extent.rs: turns allocated runs into on-disk extent trees
pub(crate) fn build_extent_tree(extents: &[(u32 /*logical*/, u32 /*len*/, Block, bool /*written*/)]) -> Result<Tree, Ext4Error>;
```

Content policy: runs are clipped to `FileContent.size`, must be ordered and non-overlapping (`BadPath` otherwise); each run's blocks are allocated with `alloc_extent`, written to the device at `write_file` time (a partial tail block zero-padded); `i_size` is `size`; `i_blocks` counts 512-byte sectors of allocated blocks. The tree builder merges adjacent extents, caps `ee_len` at 32768, fills root and index nodes (`eh_magic` 0xF30A, root `eh_max` 4, node `eh_max` = (block_size − 12) / 12, `eh_generation` 0), splits into index levels when a level overflows, computes every node checksum (`crc32c` over the node with the inode number and generation appended, at the tail position the reader verifies), and rejects depth above 5 with `NoSpace`. An empty file writes the empty extent header into `i_block`. Path validation lands here first: the checks from the Global Constraints' `BadPath` entry, applied to every populate method from this task on.

- [ ] **Step 1: Write failing tests** in `tests/write_file.rs`

`round_trips_smoke_file`: write `tree/hello.txt`'s bytes, finish, then `read_file` returns them exactly; `i_size` and the mode match the spec. `empty_file_reads_empty`: size 0, no extents, `read_file` is empty. `deep_tree_round_trips`: a synthetic 12-run file builds a depth-1 tree that the reader walks; every run's bytes read back. `rejects_overlapping_runs` and `rejects_bad_paths`: `BadPath` for overlapping runs, a relative path, an empty component, a 256-byte name, and a duplicate write of one path. `node_checksums_verified_by_reader`: the reader's `ExtentMap` accepts every node the writer builds (it verifies each checksum itself).

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): write file content with extent trees"
```

### Task 7: Sparse files

**Files:**
- Create: `crates/naedoko-ext4/tests/write_sparse.rs`
- Modify: `crates/naedoko-ext4/src/write/extent.rs`, `crates/naedoko-ext4/tests/harness/mod.rs` (expose the manifest's `Sparse` runs to the writer tests)

**Interfaces:**
- Consumes: task 6's `write_file`; the `sparse` scenario's `[[sparse]]` records.
- Produces: hole handling in `build_extent_tree`: gaps between runs become unwritten extents (`ee_len` with the high bit set), merged like written ones.

- [ ] **Step 1: Write failing tests** in `tests/write_sparse.rs`

`sparse_scenario_round_trips`: build the sparse scenario from its manifest runs (4 MiB file, one run at the start, one at the end), finish; `read_file` returns 4 MiB with the runs exact and the holes zero; `i_size` is 4 MiB while `i_blocks` covers only the run blocks plus metadata; the reader's `block_at` reports the hole blocks as unwritten. `leading_and_trailing_holes`: runs that do not start at offset 0 and do not reach `size`.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): write sparse files with unwritten extents"
```

### Task 8: Linear directories

**Files:**
- Create: `crates/naedoko-ext4/src/write/dir.rs`, `crates/naedoko-ext4/tests/write_dir.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs` (`mkdir`, and `finish` materializes every buffered directory)

**Interfaces:**
- Consumes: task 3's allocator, task 4's records, the reader's `dir.rs` constants (`DIRENT_HEADER_SIZE`, `TAIL_SIZE`, `TAIL_REC_LEN`, `TAIL_FILE_TYPE`, `DX_DOT_REC_LEN`), `csum::crc32c`.
- Produces:

```rust
impl Writer<'_> {
    pub fn mkdir(&mut self, path: &str, dir: DirSpec) -> Result<Inode, Ext4Error>;
}
```

Each directory buffers its child dirents in a `BTreeMap`; `finish` lays them out. Linear layout: `.` and `..` first (rec_len 12 each, per `DX_DOT_REC_LEN`), then children in bytewise name order, each record's `rec_len` = align_up(8 + name_len, 4), the last record's `rec_len` extended to the block end minus the 12-byte tail, the tail (`det_rec_len` 12, `det_reserved_ft` per the reader constant) carrying `crc32c(s_checksum_seed, block bytes plus inode number and generation, at the tail position)`. One block is added while the entries do not fit. `i_size` is the total data bytes; the EXTENTS and INDEX flags come from tasks 6 and 11. `mkdir` validates the path, allocates the inode, writes the record, counts the directory in `bg_used_dirs_count`, and increments the parent's link count (its own record is buffered, so the update is in place); a subdirectory's `..` names the parent. The root and `lost+found` blocks materialize here too.

- [ ] **Step 1: Write failing tests** in `tests/write_dir.rs`

`smoke_tree_lists`: build the smoke tree (one file, one empty directory), finish; `list_dir(root)` returns `lost+found`, the file and the empty directory with the right file types; `read_file` on the file works; root's link count is 3. `dirs_scenario_round_trips`: the `dirs` scenario built from its manifest; `list_dir` on every manifest directory returns exactly its children; modes and uid/gid match the `[[override]]` records; every directory's link count is 2 plus its subdirectories. `dot_and_dotdot_present`: `list_dir` skips them, but raw block asserts show `.` naming the directory and `..` naming the parent. `tail_checksum_first_principles`: recompute one block's tail with the harness kit. `used_dirs_counted`: `bg_used_dirs_count` equals the directory count per group, root and `lost+found` included.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): assemble linear directories"
```

### Task 9: Symlinks

**Files:**
- Create: `crates/naedoko-ext4/tests/write_symlink.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs`

**Interfaces:**
- Consumes: task 4's records, task 6's extent builder, the reader's `FAST_SYMLINK_LIMIT` (60 bytes).
- Produces:

```rust
impl Writer<'_> {
    pub fn symlink(&mut self, path: &str, spec: SymlinkSpec) -> Result<Inode, Ext4Error>;
}
```

Fast: a target of at most 60 bytes sits in `i_block` as raw bytes, no extents. Slow: the target is file content through the task 6 path, one extent, `i_size` = target length. The parent dirent's file type is 7.

- [ ] **Step 1: Write failing tests** in `tests/write_symlink.rs**

`fast_and_slow_round_trip`: targets of 1, 60 and 61 bytes; `read_symlink` returns each exactly; the 60-byte one has no extents, the 61-byte one has one. `symlinks_scenario_round_trips`: the scenario built from its manifest, including the long `[[symlink]]` pattern target; `list_dir` shows every symlink with file type 7.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): write fast and slow symlinks"
```

### Task 10: The directory hash

**Files:**
- Create: `crates/naedoko-ext4/src/write/dirhash.rs`, `crates/naedoko-ext4/tests/write_dirhash.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs`

**Interfaces:**
- Produces:

```rust
pub(crate) fn dirhash(name: &[u8], seed: &[u32; 4]) -> (u32, u32);   // (major, minor), half-MD4, hash version 1
pub(crate) fn hash_words(name: &[u8], out: &mut [u32], unsigned: bool);
```

Application rules, as facts from the kernel algorithm mirrored in the MIT-licensed `internal/ext4/dirhash.go` and `md/md4.go`: `hash_words` splits the name into 4-byte little-endian words; a short chunk is padded with the chunk length in each spare byte (`"abc"` packs to `0x03616263, 0x03030303, 0x03030303, 0x03030303`); signed packing (version 1) sign-extends bytes at 0x80 or above. Half-MD4 processes 32-byte chunks as 8 words: the state starts at `[0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]` or the seed when the seed is not all zero; the transform is the first half of the MD4 compression function over 8 words (the round constants and shift schedule are facts in `md/md4.go`); the major hash is state word 1 and the minor hash state word 2. Adjustment: `major &= !1`, and `0xfffffffe` becomes `0xfffffffc`.

- [ ] **Step 1: Write failing tests** in `tests/write_dirhash.rs`

Conformance, pinned verbatim (seed nil means the default state):

| name | seed | major | minor |
|---|---|---|---|
| `abc` | nil | 0xd196a868 | 0xc420eb28 |
| `` (empty) | nil | 0xefcdab88 | 0x98badcfe |
| `1234567890123456789012345678901` | nil | 0xc4db1f78 | 0xea23921b |
| `12345678901234567890123456789012` | nil | 0xfa6cc63e | 0x2f77bd1c |
| `123456789012345678901234567890123` | nil | 0xdc0c2dec | 0x5ca23365 |
| `same-name` | `11111111 22222222 33333333 44444444` | 0x8aebf604 | 0x66ce48fe |
| `same-name` | `00000000 00000001 00000000 ffffffff` | 0xb7b44c20 | 0x3cb6a3d3 |
| `\x80\x81\x82\x83\x84` | nil | 0x8bab0498 | 0xc326632d |

Plus `hash_words` vectors: `""` → four zero words; `"a"` → `0x01010161, 0x01010101, 0x01010101, 0x01010101`; `"ab"` → `0x02026162, 0x02020202, 0x02020202, 0x02020202`; `"abc"` and `"abcd"` per the rule above; `"abcdefghijklmnopq"` → `0x61626364, 0x65666768, 0x696a6b6c, 0x6d6e6f70`; the signed form of `\x80\x81\x82\x83\x84` → `0x7f808183, 0x05050484, 0x05050505, 0x05050505`; a 256-byte name fills the 65th word of a 80-word output with `0x01010100`. And `adjustment_floor`: a crafted input whose raw major hash is odd comes back even.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): implement the half-MD4 directory hash"
```

### Task 11: htree directories

**Files:**
- Create: `crates/naedoko-ext4/tests/write_htree.rs`
- Modify: `crates/naedoko-ext4/src/write/dir.rs`

**Interfaces:**
- Consumes: task 10's `dirhash` and `hash_seed`, the reader's dx constants (`DX_ENTRY_SIZE`, `DX_TAIL_SIZE`, `DX_ROOT_INFO_OFFSET`, `DX_ROOT_COUNTLIMIT_OFFSET`, `DX_NODE_COUNTLIMIT_OFFSET`, `INDEX_FLAG`, `MAX_INDIRECT_LEVELS`), `csum::crc32c`.
- Produces: indexed layout in the directory materializer.

Policy: a directory whose entries exceed one data block gets an index; smaller directories stay linear. The root block is a `dx_root`: the fake dirent header (`inode` 0, `rec_len` = block size), `dx_root_info` (`hash_version` 1, `info_length` 8, `indirect_levels` 0, flags 0), the countlimit pair, `.` and `..` as real dirents (`rec_len` 12 per `DX_DOT_REC_LEN`), then the direct map of `(major hash, leaf block)` entries, ending with the dx tail (`dt_reserved` 0, checksum `crc32c` over the block plus inode number and generation, at the tail position the reader verifies). Leaves are ordinary dirent blocks from task 8, their entries sorted by major hash, then bytewise by name for equal hashes; entries with the same hash share one leaf. The map's `limit` is its capacity, `count` the entries used. More leaves than the root map holds fails `NoSpace`; `indirect_levels` stays 0 (the corpus cannot exceed it: `many-files` needs about eight leaves against roughly 500 map slots at 4k).

- [ ] **Step 1: Write failing tests** in `tests/write_htree.rs`

`many_files_round_trips`: build the `many-files` scenario from its manifest (1200 files), finish; the reader's `list_dir` walks the htree and returns every entry; `read_file` on a sample matches; root's INDEX flag is set and its data blocks are leaf blocks, not a linear dirent block. `collision_names_share_a_leaf`: search short names (bounded loop, a few thousand tries at most) until two share the major hash under the smoke UUID's derived seed, write both into one directory, finish; the reader returns both. `small_dirs_stay_linear`: the smoke root holds a plain dirent block. `dx_checksum_first_principles`: recompute the root's tail with the harness kit.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): index large directories with the htree"
```

### Task 12: Extended attributes

**Files:**
- Create: `crates/naedoko-ext4/src/write/xattr.rs`, `crates/naedoko-ext4/tests/write_xattrs.rs`
- Modify: `crates/naedoko-ext4/src/write/inode.rs` (records now emit their xattrs), `crates/naedoko-ext4/src/xattr.rs` (share the name-prefix table with the writer as `pub(crate)`)

**Interfaces:**
- Consumes: the reader's `xattr.rs` constants (`XATTR_MAGIC`, `ENTRY_SIZE`, `BLOCK_HEADER_SIZE`, `H_CHECKSUM_OFFSET`, `MIN_IBODY_SIZE`) and the name-prefix table; task 3's allocator.
- Produces: ibody and external emission for every `write_inode` call.

Layout: with a non-empty list, the ibody area starts at inode offset 128 + `i_extra_isize` with the magic, then entries (name index from the prefix table, name suffix, value offset from the area end) growing down and values growing up; entries are sorted by name. When the list does not fit the ibody, the whole list moves to one external block; a list too large for either fails `BadPath`, because it is an input error, not exhaustion. The external block carries the header (`h_magic`, `h_refcount` 1, `h_blocks` 1, `h_hash` 0, `h_checksum` per the reader's coverage rule, reserved zero), the same entry/value layout in the block, and `i_file_acl` set to the block number. An empty list writes no header at all. Checksums: the inode checksum covers the ibody area; the block checksum covers the block minus the checksum field.

- [ ] **Step 1: Write failing tests** in `tests/write_xattrs.rs`

`small_list_stays_ibody`: one `security.selinux` pair (the staging label from `harness::expected::SELINUX_LABEL`) reads back through `xattrs()`; the inode checksum still verifies (the reader does it); `file_acl` is 0. `xattrs_scenario_round_trips`: the scenario from its manifest; every `[[xattr]]` record reads back exactly, and the multi-kilobyte value in the manifest spills to an external block (`file_acl` non-zero, the reader verifies its checksum). `empty_list_writes_no_header`: no magic anywhere in the record's extra area. `names_use_prefix_indices`: `security.`, `trusted.` and `user.` names store their prefix as the index byte; round-trip equality pins it.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): write ibody and external xattrs"
```

### Task 13: Hard links

**Files:**
- Create: `crates/naedoko-ext4/tests/write_link.rs`
- Modify: `crates/naedoko-ext4/src/write/mod.rs`

**Interfaces:**
- Consumes: task 8's dirent buffering, task 4's buffered records.
- Produces:

```rust
impl Writer<'_> {
    pub fn link(&mut self, existing: Inode, path: &str) -> Result<Inode, Ext4Error>;
}
```

`link` adds a dirent for `existing` under `path`, increments the inode's `i_links_count` in its buffered record (the checksum is recomputed at `finish`), and returns the same `Inode`. A directory target fails `IsADirectory`; a count above 65535 fails `TooManyLinks`; the path checks are `BadPath`. The xattrs stay with the inode, shared by every name.

- [ ] **Step 1: Write failing tests** in `tests/write_link.rs`

`hardlinks_scenario_round_trips`: the scenario from its manifest; every member of a `[[hardlink]]` group reads the same content and carries the group size as its link count; group members' xattrs are the representative's. `link_rejects_directory`: `link(root_inode, "/x")` fails `IsADirectory`. `too_many_links_fails`: linking one inode 65535 times works, the 65536th fails `TooManyLinks`, and the written image still round-trips (the reader verifies the record checksums). `nlink_checksum_updates`: after two links the reader still verifies the inode checksum (it recomputes it), proving the rewrite. `root_xattrs_survive`: the root spec's xattrs read back through `xattrs(2)` — the format-time path, not a post-pass.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): link paths onto shared inodes"
```

### Task 14: The writer round-trip harness

**Files:**
- Create: `crates/naedoko-ext4/tests/writer_round_trip.rs`, `crates/naedoko-ext4/tests/harness/writer_input.rs`
- Modify: `crates/naedoko-ext4/tests/harness/mod.rs` (`pub mod writer_input;`)

**Interfaces:**
- Consumes: the whole writer API, the 3a harness (`Manifest`, `expected::derive`, the scenario loader).
- Produces:

```rust
// tests/harness/writer_input.rs
pub struct WritableTree { pub root: DirSpec, pub entries: Vec<(String, Entry)>, pub hardlinks: Vec<Vec<String>> }
pub enum Entry { Dir(DirSpec), File(FileSpec), Symlink(SymlinkSpec) }
pub fn writable_tree(manifest: &Manifest, name: &str) -> WritableTree;   // staging rules mirror expected.rs
```

The derivation mirrors `expected.rs` exactly: git's mode rules (0644 files, 0755 directories, 0777 symlinks), root:root, the staging selinux label on every staged path, `[[override]]`, `[[xattr]]`, `[[sparse]]` runs and `[[symlink]]` patterns, `[[hardlink]]` groups (the representative is the entry, the members are `link` calls). `lost+found` never appears: `format` creates it. The test formats with the manifest's geometry and UUID, `inodes` set to the entry count plus 64, features per the writer policy plus the variant's `features_off` deltas, populates, finishes, and asserts `extract_tree() == expected::derive(...)`.

- [ ] **Step 1: Write failing tests** in `tests/writer_round_trip.rs`

`round_trips_<scenario>` for all twelve scenarios, plus the five geometry variants through the same loop (the matrix asserts their extra invariants: `bs-1k`'s `s_first_data_block` 1, `bs-2k`, `no-64bit`'s zero high words and `s_desc_size` 32, `inode-256`'s `i_extra_isize` 32, `no-metacsum`'s zero checksum fields). `zero_times_everywhere`: for every scenario, spot-check the root, one file and one symlink: all four times are 0. `verity_bit_set`: every writer image carries ro_compat 0x8000. `rejects_duplicate_path` and `rejects_tree_too_large`: `BadPath` for a duplicate, `NoSpace` for a tree with more inodes than the format parameters hold.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "test(ext4): round-trip every scenario through the writer"
```

### Task 15: External oracles: e2fsck and debugfs

**Files:**
- Create: `crates/naedoko-ext4/tests/tools.rs`
- Modify: `hack/check-exec-command.sh` (the Rust allowlist gains its entries), `crates/naedoko-ext4/Cargo.toml` (tempfile dev-dependency), `Cargo.toml`

**Interfaces:**
- Consumes: task 14's harness; `std::process::Command` behind the allowlist.

Both tools run per scenario image, written from the `InMemory` buffer to a tempfile. A spawn that fails with `ErrorKind::NotFound` prints one skip line and returns; anything else is a failure. e2fsck: `e2fsck -fn <image>` must exit 0. debugfs read-back: `debugfs -R "rdump / <dir>" <image>` dumps the tree; every directory name, file byte and symlink target must match the manifest derivation. The allowlist entries carry their comments:

```sh
# crates/naedoko-ext4/tests/tools.rs: the Rust writer's external
# oracles (e2fsck -fn, debugfs rdump), LookPath-free, skipped without
# the e2fsprogs tools; the crate itself stays pure.
```

- [ ] **Step 1: Write the tests** in `tests/tools.rs`

`e2fsck_accepts_<scenario>` and `debugfs_reads_back_<scenario>` for all twelve scenarios plus the five variants, each skipping when its tool is absent. On a host with e2fsprogs the whole set runs; the commit message notes the run.

- [ ] **Step 2: Run to verify they pass on a host with the tools (or skip cleanly without). Edit the gate. Verify and commit.**

```bash
git add hack Cargo.toml crates/naedoko-ext4
git commit -m "test(ext4): validate writer output with e2fsck and debugfs"
```

### Task 16: Determinism self-pin and phase-3b exit

**Files:**
- Create: `crates/naedoko-ext4/tests/write_determinism.rs`
- Modify: `docs/ext4-writer.md` (a short section recording the Rust writer's provenance: spec-driven, the dirhash fact exception, no go-diskfs translation)

**Interfaces:**
- Consumes: task 14's harness.

- [ ] **Step 1: Write failing tests** in `tests/write_determinism.rs`

`two_builds_are_identical`: every scenario and variant builds twice into fresh buffers; the buffers are byte-equal. `golden_sha_is_pinned`: the smoke scenario's SHA-256 equals `SMOKE_WRITER_SHA256`, a constant this task adds empty; run once, paste the printed digest, run again. `seed_changes_with_uuid`: the same tree under two UUIDs differs (the seed and the htree placement move), and the digest of each is stable.

- [ ] **Step 2: Run the full local gate set and the phase-3b exit check**

Run: `gofmt -l . && go vet ./... && go test ./... && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && NAEDOKO_FULL_REGRESSION=1 cargo test -p naedoko-ext4 && sh hack/check-exec-command.sh && sh hack/check-ordered-collections.sh && sh hack/check-pure-rust.sh && cargo deny check`
Expected: all green. Phase 3b exit: every scenario and variant round-trips through the writer, e2fsck and debugfs validate them where the tools exist, two builds of any input are byte-identical, and the golden digest is pinned. CI verifies the three-OS matrix after the controller pushes.

```bash
git add docs crates/naedoko-ext4
git commit -m "test(ext4): pin writer determinism and close phase 3b"
```

## Corrections recorded after execution

2026-12-25: the final review wave corrected several facts this plan had pinned, and the code is the authority. The jbd2 superblock carries block type 4 (`JBD2_SUPERBLOCK_V2`, not 2) with `s_first` and `s_sequence` 1. `s_log_groups_per_flex` stores the logarithm of the flex-group count, so the value is 4, not 16, and `s_checksum_type` is 1 only when metadata_csum is on. `i_gid` sits at 0x18 with its high half at 0x7A, next to `i_uid`'s high half at 0x78, not at 0x16. Directory dirents carry file_type 2 for `.`, `..` and directory children. Fast symlinks hold targets strictly below 60 bytes. Sparse holes are implicit gaps between runs, so `block_at` reports no mapping for them rather than an unwritten extent. Xattrs are placed ibody first and only the suffix that does not fit moves to the external block, not the whole list. The superblock checksum is seeded from `!0` directly, not from `s_checksum_seed`.

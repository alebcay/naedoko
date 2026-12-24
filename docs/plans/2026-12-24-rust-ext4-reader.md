# Rust rewrite, phase 3a: the ext4 reader and its corpus — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the `naedoko-ext4` reader and the mke2fs-based corpus it is validated against: original, spec-driven code that extracts the exact tree each reference image was built from.

**Architecture:** The design's phase 3 splits in two. This plan is the first half: the corpus and the reader. Scenarios are committed as a source tree plus a TOML manifest; a `hack/` generator compiles them into ext4 images inside a container (mke2fs for geometry, debugfs for what mke2fs cannot express, e2fsck -fD to force htree indexing). The images are committed fixtures. The reader is written from the kernel ext4 documentation and must extract the declared tree back; the manifest is the oracle, so the tests are hermetic and run everywhere. The writer is phase 3b and nothing here writes filesystem structures except the test-support builder for deep extent trees.

**Tech Stack:** the phase 1-2 workspace conventions; `zerocopy` (packed on-disk structs), `bitflags` (feature flags), `crc` with `CRC_32_ISCSI` (metadata_csum), `uuid`, `thiserror`, `naedoko-block`; podman with a Fedora image and e2fsprogs for fixture generation (not part of CI).

**Spec:** `docs/specs/2026-12-23-rust-rewrite-design.md`, phase 3 and the ecosystem reuse audit. The six recorded semantics live in `docs/ext4-writer.md`; the reader must parse all of them (512-byte inodes with `i_extra_isize`, ibody xattrs, hardlink groups, zero times, the VERITY bit, lost+found) even though only the writer (phase 3b) produces them deliberately.

## Global Constraints

- Spec-driven: no go-diskfs code is translated. The format references are the kernel docs at https://docs.kernel.org/filesystems/ext4/ (super.html, group_descr.html, inodes.html, dynamic.html and the directory pages), `docs/ext4-writer.md`'s recorded semantics, and `internal/ext4/ext4.md` as in-repo secondary documentation. Facts and documentation only; never copy code from `internal/ext4`.
- Pure Rust: production dependencies limited to `zerocopy`, `bitflags`, `crc`, `uuid`, `thiserror`, and `naedoko-block`. Dev: `tempfile`.
- Every crate: `license.workspace = true` (Apache-2.0 OR MIT), `[lints] workspace = true`, `overflow-checks = true` in release, ordered collections only (`BTreeMap`/`BTreeSet`/`Vec`; the grep gate enforces it), `clippy::unwrap_used`/`expect_used` denied outside tests, `missing_docs` denied on public items.
- The reader rejects malformed input with `Ext4Error`, never panics, never wrong-succeeds. Every offset from disk is bounds-checked before use; every count is checked arithmetic on newtypes.
- Reader scope equals the corpus matrix plus what the phase-3b writer will emit. Explicitly out of scope: inline data, bigalloc, encryption, meta_bg, journal internals (the journal inode is parsed like any inode and never followed). Unsupported incompatible feature bits fail `FileSystem::open` with `BadFeatureSet`.
- Fixtures are committed under `crates/naedoko-ext4/testdata/scenarios/`; regeneration requires podman and e2fsprogs and is not part of CI. Reference fixtures do not chase byte-determinism; the manifest and source tree are the oracle, and times are never asserted for reference images (zero times are a writer semantic verified in phase 3b).
- The generator lives in `hack/` (shell is fine; `bin/` and `tests/` stay off limits). Tests are hermetic: they read committed fixtures only. e2fsck and debugfs enter the test suite in phase 3b, not here.
- Test files start with a one-sentence `//!` doc line then `#![allow(clippy::unwrap_used, clippy::expect_used)]`.
- Commits follow AGENTS.md conventional format. Fix commits, never amend. Implementer subagents never push.
- Kernel-docs offset facts used in tests are pinned in the plan or cited by URL in the code comment; the implementer verifies each against the fetched documentation.

## Review Focus

1. Truncated images cut at every structural boundary (mid-superblock, mid-group-descriptor, mid-inode, mid-extent-node, mid-dirent) must return `Ext4Error::Truncated`, never panic. Pinned by the parametrized truncation test in task 13, which every scenario runs against its fixture in `NAEDOKO_FULL_REGRESSION` mode and the smoke fixture always.
2. Corrupt geometry from a mutated superblock (zero or wrapped `s_blocks_per_group`, group count overflow, inode table beyond device size) must fail `BadGeometry` without huge allocations. Pinned by hand-mutated superblock bytes in task 3 and group descriptors in task 4.
3. Corrupt extent trees (depth beyond the format's 5, `ee_len` of zero, index loops) must fail `BadExtent`. Pinned by synthetic mutations in task 7.
4. Directory corruption (`rec_len` below the 8-byte entry minimum, `rec_len` past the block end, dirent pointing past the inode count) must fail `BadDirectory`; the checksum tail entry is data, not an entry to return. Pinned in task 8.
5. Wrong magic, empty device, or a non-ext4 buffer must fail `NotExt4` with a clear message. Pinned in task 1 and re-checked by the truncation sweep.

---

### Task 1: Crate scaffold, newtypes, error taxonomy

**Files:**
- Create: `crates/naedoko-ext4/Cargo.toml`, `src/lib.rs`, `src/error.rs`, `src/ty.rs`, `tests/open.rs`

**Interfaces:**
- Consumes: `naedoko_block::BlockDevice` (with `InMemory` for tests).
- Produces:

```rust
// src/ty.rs — checked newtypes; every arithmetic op returns Result or Option
pub struct Block(pub u64);   // 0-based
pub struct Inode(pub u32);   // 1-based, ext4 numbering
pub struct Group(pub u32);   // 0-based

// src/error.rs
pub enum Ext4Error {
    NotExt4, BadFeatureSet, BadGeometry, Truncated,
    ChecksumMismatch, BadInode, BadExtent, BadDirectory, BadXattr,
    Io(std::io::Error),
}

// src/lib.rs
pub struct FileSystem<'a> { /* borrows the device and the parsed superblock */ }
impl<'a> FileSystem<'a> {
    pub fn open(device: &'a dyn BlockDevice) -> Result<FileSystem<'a>, Ext4Error>;
}
```

- [ ] **Step 1: Write failing tests** in `tests/open.rs`

`open_rejects_empty_device`, `open_rejects_non_ext4_buffer` (1024 bytes of 0xFF at offset 1024), `open_rejects_short_device` (a 512-byte device). All expect `NotExt4` or `Truncated`.

- [ ] **Step 2: Run to verify they fail**

Run: `cargo test -p naedoko-ext4`
Expected: FAIL, crate absent.

- [ ] **Step 3: Implement the scaffold**

`FileSystem::open` reads offset 1024, checks `s_magic == 0xEF53` (little-endian at superblock offset 0x38), and returns `NotExt4` otherwise; full parsing arrives in task 3. The newtypes carry checked helpers the later tasks need (`Block::checked_add`, `Inode::offset_in(table_start, inode_size)` and friends); no `From<u64>` conversions that can wrap.

- [ ] **Step 4: Verify and commit**

Run: `cargo test -p naedoko-ext4 && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all --check`

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): scaffold the reader crate with newtypes and errors"
```

### Task 2: Scenario format, generator harness, smoke fixture

**Files:**
- Create: `hack/ext4-gen.sh`, `crates/naedoko-ext4/testdata/scenarios/smoke/tree/hello.txt`, `crates/naedoko-ext4/testdata/scenarios/smoke/manifest.toml`, `crates/naedoko-ext4/testdata/scenarios/smoke/smoke.img` (generated), `crates/naedoko-ext4/tests/harness/mod.rs` (test-support module: manifest loader, fixture loader)
- Modify: `crates/naedoko-ext4/src/lib.rs` (geometry accessors on `FileSystem`)

**Interfaces:**
- Produces: the scenario schema and generator, used by every later fixture task. Manifest:

```toml
[fs]
blocks = 4096                 # fs size in blocks
block_size = 4096             # 1024 | 2048 | 4096
inode_size = 512              # 256 | 512
features = "64bit,flex_bg,metadata_csum,extent,has_journal,dir_index,huge_file,sparse_super,large_file,dir_nlink,extra_isize,resize_inode"
uuid = "0d5b1c82-9f4a-4c1e-8a7b-2f3d5e6f7081"
hash_seed = "00112233445566778899aabbccddeeff"
reindex = false               # true runs `e2fsck -fD` to force htree indexes

[[override]]                  # exact metadata git cannot hold
path = "/hello.txt"
mode = 0o644
uid = 0
gid = 0

[[xattr]]                     # mke2fs -d cannot set xattrs
path = "/hello.txt"
name = "security.selinux"
value_hex = "73797374656d5f753a..."   # names and values are byte strings

[[hardlink]]                  # git cannot represent hardlinks
paths = ["/a.txt", "/link-to-a.txt"]
```

The scenario directory also holds `tree/`, a real directory tree (files, directories, symlinks) that mke2fs `-d` packs. Expected extraction = `tree/` (names, contents, symlink targets, exec bit) + `[[override]]` (exact mode/uid/gid; everything else defaults mode 0644/0755 by exec bit, uid/gid 0) + `[[xattr]]` + `[[hardlink]]` groups + the automatic `lost+found` directory (mode 0700).

- Generator: `sh hack/ext4-gen.sh <scenario-dir>` runs podman with a pinned Fedora tag, `dnf -y install e2fsprogs`, stages `tree/`, runs `mke2fs` with the manifest geometry (`-b`, `-I`, `-O features`, `-U uuid`, `-E hash_seed`, `-d staging-tree`, `-F`, block count), applies debugfs fixups (`sif` for overrides, `ea_set` for xattrs, `ln` for hardlink members), runs `e2fsck -fD` when `reindex = true`, and writes `<scenario-dir>/<name>.img`. Determinism is not required; committed bytes are ground truth.

- [ ] **Step 1: Write the scenario, the manifest, and the generator; generate the smoke fixture and commit it**

The smoke scenario: 4096 blocks of 4k, 512-byte inodes, the full default feature set, one file `hello.txt` (about 100 bytes) and one directory `empty-dir/`. Verify with `debugfs -R "ls -l /" smoke.img` inside the container that the tree landed.

- [ ] **Step 2: Write failing tests** in `tests/harness/mod.rs` (manifest loader, strict) and `tests/open.rs`

`smoke_opens_and_reports_geometry`: open the fixture, assert block size 4096, inode size 512, feature bits from the manifest parse to true, block count matches.

- [ ] **Step 3: Implement geometry accessors and the harness, verify, commit**

Run: `cargo test -p naedoko-ext4 && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all --check`

```bash
git add hack/ext4-gen.sh crates/naedoko-ext4/testdata crates/naedoko-ext4
git commit -m "feat(ext4): add the scenario generator and the smoke fixture"
```

### Task 3: Superblock

**Files:**
- Create: `crates/naedoko-ext4/src/superblock.rs`, `tests/superblock.rs`
- Modify: `src/lib.rs`, `src/error.rs`

**Interfaces:**
- Produces:

```rust
pub struct Superblock { /* zerocopy-backed, or parsed into owned fields; the choice is the implementer's, with a code comment */ }
impl Superblock {
    pub fn parse(bytes: &[u8; 1024]) -> Result<Superblock, Ext4Error>;
    pub fn block_size(&self) -> u64;           // 1024 << s_log_block_size
    pub fn blocks_count(&self) -> u64;         // 64-bit-aware
    pub fn inodes_count(&self) -> u64;
    pub fn inode_size(&self) -> u16;
    pub fn blocks_per_group(&self) -> u32;
    pub fn inodes_per_group(&self) -> u32;
    pub fn group_count(&self) -> u32;          // ceil(blocks / blocks_per_group), checked
    pub fn first_data_block(&self) -> u32;     // 1 when block_size == 1024
    pub fn features(&self) -> Features;       // bitflags: compat, ro_compat, incompat
    pub fn checksum_seed(&self) -> u32;        // s_checksum_seed, or derived from UUID when zero, per kernel docs
    pub fn desc_size(&self) -> u16;            // s_desc_size, minimum 32, 64 when 64bit
}

bitflags! { pub struct FeaturesCompat: u32 { const HAS_JOURNAL = 0x4; const RESIZE_INODE = 0x10; const SPARSE_SUPER2 = 0x200; /* ... */ } }
bitflags! { pub struct FeaturesRoCompat: u32 { const SPARSE_SUPER = 0x1; const LARGE_FILE = 0x2; const GDT_CSUM = 0x10; const EXTRA_ISIZE = 0x40; const VERITY = 0x8000; /* ... */ } }
bitflags! { pub struct FeaturesIncompat: u32 { const FILETYPE = 0x2; const EXTENTS = 0x40; const FLEX_BG = 0x200; const META_BG = 0x10; const _64BIT = 0x80; const META_CSUM = 0x400; /* ENCRYPT 0x10000, INLINE_DATA 0x8000 rejected */ } }
```

- [ ] **Step 1: Write failing tests** in `tests/superblock.rs`

`parses_smoke_geometry` (manifest-derived values), `offsets_match_kernel_docs` (hand-asserted bytes: `s_inodes_count` at 0x0, `s_magic` 0xEF53 little-endian at 0x38, `s_blocks_per_group` at 0x20, `s_inode_size` at 0x58, `s_log_groups_per_flex` at 0x174, VERITY bit is ro_compat 0x8000 at 0x5C+4 — verify every offset against the fetched kernel doc before writing the assertion), `rejects_unknown_incompat_features` (a hand-mutated byte sets ENCRYPT; open fails `BadFeatureSet`), `rejects_zero_blocks_per_group` (mutated byte; `BadGeometry`).

- [ ] **Step 2: Run to verify they fail. Implement per the kernel docs. Verify and commit.**

Run: `cargo test -p naedoko-ext4 && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all --check`

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): parse the superblock and feature flags"
```

### Task 4: Group descriptors

**Files:**
- Create: `crates/naedoko-ext4/src/group.rs`, `tests/group.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces:

```rust
pub struct GroupDesc { block_bitmap: Block, inode_bitmap: Block, inode_table: Block,
                       free_blocks: u32, free_inodes: u32, used_dirs: u32, checksum: u32 }
impl FileSystem<'_> {
    pub fn group_count(&self) -> u32;
    pub fn group_descriptor(&self, group: Group) -> Result<GroupDesc, Ext4Error>;
}
```

- [ ] **Step 1: Write failing tests** in `tests/group.rs`

`group_count_matches_geometry`, `descriptor_locations_are_in_range` (bitmaps and tables inside the device), `checksums_verify_under_metadata_csum` (crc32c of the descriptor bytes with the superblock checksum seed and the group number folded in, exactly as the kernel doc's `ext4_group_desc_csum` specifies — verify the algorithm against the fetched doc), `rejects_desc_size_below_32`, `rejects_inode_table_beyond_device` (mutated fixture bytes in memory → `BadGeometry`).

- [ ] **Step 2: Run to verify they fail. Implement (32-byte and 64-byte descriptor layouts, table located at `first_data_block + 1` for 1k block sizes or inside block 0 otherwise — follow `s_first_data_block`; under `meta_bg` the primary table still covers group 0, which is all the reader needs; cite the doc). Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): parse and verify group descriptors"
```

### Task 5: Inodes

**Files:**
- Create: `crates/naedoko-ext4/src/inode.rs`, `tests/inode.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces:

```rust
pub struct InodeData {
    pub mode: u16, pub uid: u32, pub gid: u32,   // uid/gid combine _lo and _hi
    pub size: u64, pub links: u32,               // i_links_count (u16) — hardlinks read here
    pub flags: u32, pub block_count: u64,
    pub block: [u8; 60],                          // raw i_block; extent header when EXTENTS
    pub atime: i64, pub ctime: i64, pub mtime: i64, pub crtime: i64, // raw seconds; never asserted for fixtures
    pub generation: u32, pub extra_isize: u16,
}
impl FileSystem<'_> {
    pub fn read_inode(&self, ino: Inode) -> Result<InodeData, Ext4Error>;
}
```

- [ ] **Step 1: Write failing tests** in `tests/inode.rs`

`root_inode_matches_manifest` (inode 2 is a 040755 directory; smoke's `hello.txt` inode has the manifest's mode/size), `lost_plus_found_exists` (inode 11 by default, 0700), `inode_checksum_verifies` (crc32c over the inode bytes plus inode number and generation, positioned per the kernel doc's metadata_csum inode checksum rule — the 512-byte-geometry `i_extra_isize` interacts with the checksum position; verify against the doc and against a debugfs `stat` printout in the container), `rejects_inode_number_zero` and `rejects_inode_beyond_count` (`BadInode`).

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): parse inodes with metadata_csum verification"
```

### Task 6: Extent trees, depth 0, and file content

**Files:**
- Create: `crates/naedoko-ext4/src/extent.rs`, `tests/extent.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces:

```rust
// The map from file offset to device block; the reader's core lookup.
pub struct ExtentMap { /* resolved extents: (logical_block, phy_block, len, unwritten) */ }
impl ExtentMap {
    pub fn from_inode(inode: &InodeData) -> Result<ExtentMap, Ext4Error>;   // depth-0 in this task
    pub fn block_at(&self, logical: u64) -> Option<(Block, bool)>;          // (physical, unwritten)
}
impl FileSystem<'_> {
    pub fn read_file(&self, ino: Inode) -> Result<Vec<u8>, Ext4Error>;      // unwritten reads as zeros; blocks past the last extent read as zeros
}
```

- [ ] **Step 1: Write failing tests** in `tests/extent.rs`

`reads_smoke_file_content` (bytes equal `tree/hello.txt`), `header_magic_is_f30a` (eh_magic 0xF30A little-endian; assert from the fixture), `unwritten_extents_read_as_zero` (mutate an ee_len high bit in an in-memory copy; content zeros, no error), `rejects_ee_len_zero`, `rejects_logical_blocks_out_of_order`.

- [ ] **Step 2: Run to verify they fail. Implement. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): read depth-0 extent trees and file content"
```

### Task 7: Deep extents and sparse files

**Files:**
- Create: `crates/naedoko-ext4/testdata/scenarios/sparse/` (tree with a 4 MiB sparse file: `truncate -s 4M`, one data run at the start and one at the end), `tests/extent_deep.rs`
- Modify: `src/extent.rs`

**Interfaces:**
- Consumes: task 6's `ExtentMap`.
- Produces: index-node traversal in `ExtentMap::from_inode` (depth up to 5), plus a test-support builder `tests/extent_deep.rs` assembles synthetic images in memory (not production code).

- [ ] **Step 1: Write failing tests** in `tests/extent_deep.rs`

`sparse_file_reads_zero_holes` (generate the `sparse` scenario; the middle reads as zeros, both data runs read back exactly), `synthetic_depth_one_and_five_walk` (the test builder hand-assembles an inode with a depth-1 and a depth-5 tree in a minimal in-memory device; content reads correct), `rejects_depth_beyond_five`, `rejects_index_node_pointing_to_itself`.

- [ ] **Step 2: Generate the sparse fixture, run the tests, implement traversal, verify, commit.**

```bash
git add hack crates/naedoko-ext4/testdata crates/naedoko-ext4
git commit -m "feat(ext4): traverse deep extent trees and read sparse holes"
```

### Task 8: Linear directories

**Files:**
- Create: `crates/naedoko-ext4/src/dir.rs`, `tests/dir.rs`, `crates/naedoko-ext4/testdata/scenarios/dirs/` (nested directories, an empty directory, a 50-deep path, one 255-byte name)
- Modify: `src/lib.rs`

**Interfaces:**
- Produces:

```rust
pub struct RawDirEntry { pub name: Vec<u8>, pub ino: Inode, pub kind: u8 }
impl FileSystem<'_> {
    pub fn list_dir(&self, ino: Inode) -> Result<Vec<RawDirEntry>, Ext4Error>;
    pub fn lookup(&self, dir: Inode, name: &[u8]) -> Result<Inode, Ext4Error>;   // linear scan in this task; htree-aware in task 10
}
```

- [ ] **Step 1: Write failing tests** in `tests/dir.rs`

`lists_smoke_root` (entries include `.`, `..`, `hello.txt`, `empty-dir`, `lost+found`), `deep_paths_resolve` (generate the `dirs` scenario; walk to the 50-deep leaf), `long_name_resolves` (255 bytes), `checksum_tail_is_not_an_entry` (metadata_csum tail entry skipped; assert the raw block tail bytes exist but the listing excludes them), `rejects_rec_len_below_eight`, `rejects_rec_len_past_block_end` (in-memory mutations).

- [ ] **Step 2: Generate the `dirs` fixture, run, implement, verify, commit.**

```bash
git add hack crates/naedoko-ext4
git commit -m "feat(ext4): read linear directories with checksum tails"
```

### Task 9: Symlinks

**Files:**
- Create: `crates/naedoko-ext4/testdata/scenarios/symlinks/` (one symlink under 60 bytes, one over 4 KiB backed by extents), `tests/symlink.rs`
- Modify: `src/lib.rs` (a `read_symlink`-shaped accessor or a kind on `InodeData`; implementer's choice, documented)

- [ ] **Step 1: Write failing tests** in `tests/symlink.rs`

`fast_symlink_target_from_iblock` (target stored in `i_block`, size = target length), `slow_symlink_target_from_extents` (the 4 KiB-plus target reads through the extent map), `generate the fixture, run, implement, verify, commit.`

```bash
git add hack crates/naedoko-ext4
git commit -m "feat(ext4): read fast and slow symlinks"
```

### Task 10: htree directories

**Files:**
- Create: `crates/naedoko-ext4/testdata/scenarios/many-files/` (1200 files in one directory, `reindex = true`), `tests/htree.rs`
- Modify: `src/dir.rs`, `src/lib.rs`

**Interfaces:**
- Produces: htree-aware `list_dir` and `lookup` (full traversal of `dx_root` and `dx_node` index blocks collecting every leaf block; `lookup` may stay a linear scan over collected leaves — hash computation is a phase-3b writer concern and stays out).

- [ ] **Step 1: Write failing tests** in `tests/htree.rs`

`lists_all_1200_files` (each name resolves and each file reads back its content), `dot_entries_replaced_by_dx_root` (the root's first block parses as `dx_root` with `dx_count` entries; dot and dotdot live in the fake dirent entries — verify against the kernel doc's directory-index page), `rejects_dx_count_beyond_block`, `rejects_leaf_block_referenced_twice` (in-memory mutation → `BadDirectory`).

- [ ] **Step 2: Generate the `many-files` fixture (the generator's `e2fsck -fD` step must have indexed the directory; verify with a debugfs dump that the root block starts with the dx magic), run, implement, verify, commit.**

```bash
git add hack crates/naedoko-ext4
git commit -m "feat(ext4): traverse htree directories"
```

### Task 11: Extended attributes

**Files:**
- Create: `crates/naedoko-ext4/src/xattr.rs`, `crates/naedoko-ext4/testdata/scenarios/xattrs/` (a file with two small xattrs fitting ibody, a file with one 4 KiB value forcing the external block), `tests/xattr.rs`
- Modify: `src/lib.rs`, `src/inode.rs`

**Interfaces:**
- Produces:

```rust
pub type XattrList = Vec<(Vec<u8>, Vec<u8>)>;   // name, value; byte strings (names carry their NUL on disk, not in the API)
impl FileSystem<'_> {
    pub fn xattrs(&self, ino: Inode) -> Result<XattrList, Ext4Error>;
}
```

- [ ] **Step 1: Write failing tests** in `tests/xattr.rs`

`ibody_xattrs_round_trip` (the two small pairs equal the manifest's `[[xattr]]` values, NUL-terminated on disk, not in the API), `external_block_xattrs_round_trip` (the 4 KiB value), `external_block_checksum_verifies` (metadata_csum xattr-block tail), `rejects_value_offset_out_of_block`, `rejects_entries_past_header_end` (in-memory mutations). Generate the fixture, run, implement, verify, commit.

```bash
git add hack crates/naedoko-ext4
git commit -m "feat(ext4): read ibody and external-block xattrs"
```

### Task 12: Hardlink groups

**Files:**
- Create: `crates/naedoko-ext4/testdata/scenarios/hardlinks/` (three paths sharing one inode, `[[hardlink]]` in the manifest), `tests/hardlink.rs`
- Modify: `src/walk.rs` scaffolding if convenient

- [ ] **Step 1: Write failing tests** in `tests/hardlink.rs`

`links_count_is_three` (all three inode numbers are equal; `InodeData::links == 3`), `all_paths_read_same_content` (each path's `read_file` returns the same bytes), `extraction_reports_one_group` (the expected tree carries exactly one hardlink group; all group members share `nlink == 3`). Generate, run, implement, verify, commit.

```bash
git add hack crates/naedoko-ext4
git commit -m "feat(ext4): read hardlink groups"
```

### Task 13: Tree extraction and the round-trip harness

**Files:**
- Create: `crates/naedoko-ext4/src/walk.rs`, `tests/round_trip.rs`
- Modify: `src/lib.rs`, `tests/harness/mod.rs`

**Interfaces:**
- Produces:

```rust
pub enum TreeKind { File { content: Vec<u8> }, Directory, Symlink { target: String } }
pub struct TreeEntry { pub path: String, pub kind: TreeKind, pub mode: u32, pub uid: u32, pub gid: u32, pub nlink: u32, pub xattrs: XattrList }
impl FileSystem<'_> {
    pub fn extract_tree(&self) -> Result<Vec<TreeEntry>, Ext4Error>;   // sorted by path; lost+found included
}
```

The round-trip harness derives the expected `Vec<TreeEntry>` from the manifest + tree + overrides + xattrs + hardlink groups (paths in one group share an inode; assert via `nlink` and identical content), and asserts equality with `extract_tree()` for every scenario present so far (smoke, sparse, dirs, symlinks, many-files, xattrs, hardlinks).

- [ ] **Step 1: Write failing tests** in `tests/round_trip.rs`

`round_trips_<scenario>` for each of the seven scenarios, plus `truncation_sweep_never_panics`: for the smoke fixture, truncate at every 64-byte boundary from 0 to the superblock end and at structural boundaries (each group descriptor, each inode table block, the first data block), asserting `Err` and never panic — always for smoke, and for every scenario under `NAEDOKO_FULL_REGRESSION=1`.

- [ ] **Step 2: Run to verify they fail. Implement `extract_tree`. Verify and commit.**

```bash
git add crates/naedoko-ext4
git commit -m "feat(ext4): extract the full tree and round-trip every scenario"
```

### Task 14: Matrix expansion and phase-3a exit

**Files:**
- Create: `crates/naedoko-ext4/testdata/scenarios/bs-1k/`, `bs-2k/`, `inode-256/`, `no-64bit/`, `no-metacsum/` (five variants of the smoke + dirs scenario set with the named geometry deltas), `tests/matrix.rs`
- Modify: `hack/ext4-gen.sh` if the variants need generator switches

- [ ] **Step 1: Generate the five variant fixtures; each round-trips in `tests/matrix.rs`**

`no-metacsum` drops `metadata_csum` from features: checksum verification must be skipped (the reader checks the feature flag, and the `gdt_csum`-era legacy path is not implemented — the manifest decides, and the test asserts plain extraction). `bs-1k` exercises `first_data_block == 1` and the superblock living in block 1. `inode-256` exercises the smaller inode with no `i_extra_isize` field present (extra_isize reads as absent; ibody space shrinks accordingly — verify against the doc).

- [ ] **Step 2: Run the full local gate set and the phase-3a exit check**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && NAEDOKO_FULL_REGRESSION=1 cargo test -p naedoko-ext4 && sh hack/check-exec-command.sh && sh hack/check-ordered-collections.sh && sh hack/check-pure-rust.sh && cargo deny check`
Expected: all green. Phase 3a exit: reference-image round-trips green for all twelve scenarios, `NAEDOKO_FULL_REGRESSION` truncation sweep green, CI green on the three-OS matrix after the controller pushes.

```bash
git add hack crates/naedoko-ext4
git commit -m "test(ext4): expand the corpus to the geometry matrix"
```

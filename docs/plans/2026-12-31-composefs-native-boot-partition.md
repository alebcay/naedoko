# Composefs-native boot partition: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development or superpowers:executing-plans
> to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** give composefs-native disks a `boot`-labeled ext4 partition
carrying the real `/boot`, matching the bootc-image-builder table, so
FCOS-family images find `/dev/disk/by-label/boot` and the 90-second
generator stall disappears.

**Architecture:** the native pipeline keeps writing `/boot` into the
staged tree, then splits it off into a second tree before emission; the
GPT gains an optional third partition; the BLS entry, bootuuid.cfg, and
kernel paths move to boot-partition-relative forms; bootc's
`systemd.mount-extra` karg mounts the partition at `/boot`. Ostree and
repoless backends keep the two-partition layout byte-for-byte.

**Tech Stack:** pure Rust; `naedoko-stage`, `naedoko-gpt`,
`naedoko-ext4`, the pipeline crates; no new dependencies, no new
subprocesses.

**Spec:** the approved design in the 2026-12-31 session conversation
(option C, with the owner's exclusion of the remote rebuild/KVM
verification, which the owner runs personally after the merge).

**Status:** executed. The task commits are `63f25d8` (stage split), `6e34af5` (GPT), `de022d5` (emission and assembly), `9c24228` (pipeline wiring), `748262f` (BLS forms), `2e59f0d` (e2e), and `d775c3e` (compose pin and oracle), with review-fix commits interleaved and the documentation landing last on the `feat/composefs-native-boot-partition` branch. The two-partition layout for ostree and repoless remains byte-pinned, while the native three-partition layout is re-pinned.

## Global Constraints

- Byte pins hold for existing modes: the ostree/repoless two-partition
  GPT layout, the ext4 golden writer digest, the compose full-disk pin
  `26aec091…`, the three pinned log lines, and the
  `staged deployment for commit <64-hex>` staging line must not change.
- Native pins are re-pinned: the compose full-disk native pin
  `1f6ad357…` changes; the native image digest `8ab1345f…` must NOT
  change (the composefs blob never contains `/boot`; every task that
  can touch it re-verifies).
- The native staging line
  `staged composefs-native deployment <128-hex> (kernel <kver>)` keeps
  its form.
- Tests stay memory-backed; no host filesystem contact, no symlinks,
  no xattrs on the host.
- No new `std::process::Command` call sites; `hack/check-*.sh` stay
  green.
- AGENTS.md gate set on the tip before merge; conventional commits,
  imperative subjects, scope names the crate.

## Rulings (owner-approved in conversation)

1. **Scope: composefs-native only.** Ostree/repoless keep the
   two-partition layout and the fstab opt-out.
2. **Table:** ESP 512 MiB (vfat, `EFI-SYSTEM`) + boot 1 GiB (ext4,
   volume name `boot`, `LINUX_FILESYSTEM` type GUID, GPT partition
   name `boot`) + root (rest). This matches
   `osbuild/image-builder data/distrodefs/bootc-generic/imagetypes.yaml`.
3. **Karg:** mirror bootc `bootc_composefs/boot.rs:849-863`:
   `systemd.mount-extra=UUID=<bootfs-uuid>:/boot:ext4:ro`, appended to
   the BLS options after the `composefs.digest` karg and before the
   console pair.
4. **Paths:** BLS `linux`/`initrd`/`fdtdir` paths drop the `/boot`
   prefix (the boot fs root is `/boot`); both bootuuid.cfg copies (ESP
   and boot fs `grub2/bootuuid.cfg`) point at the boot fs UUID for
   native.
5. **Root tree:** keeps its `/boot` directory node (mode, labels) with
   the children moved out; it is the mountpoint.
6. **Verification beyond CI:** the owner rebuilds the ucore disk and
   KVM-boots it personally; no CI boot cell for native in this wave.

## Review Focus

- Hardlink groups spanning `/boot` and the root tree split into two
  independent groups; each filesystem keeps its own copy. Pinned by
  the Task 1 split test.
- `--disk-size` too small for ESP+boot+root (below ~1.55 GiB) must
  fail with the existing `GptError::DiskTooSmall`-class error, not a
  short write. Pinned by the Task 2 three-partition size test.
- The two-partition layout stays byte-identical when no boot image is
  passed. Pinned by the unchanged Task 2 gpt tests and the compose
  ostree pin.
- BLS paths must lose the `/boot` prefix only for native; the ostree
  BLS keeps `/boot/ostree/...`. Pinned by Task 5 entry tests and the
  Task 7 oracle grep.
- The mount-extra karg form must be exactly
  `systemd.mount-extra=UUID=<uuid>:/boot:ext4:ro` (bootc's ordering:
  after digest, before console). Pinned by Task 5 and the Task 7
  oracle grep.

---

### Task 1: `Tree::split_off` in naedoko-stage

**Files:**
- Modify: `crates/naedoko-stage/src/lib.rs`
- Test: same file, `#[cfg(test)] mod tests` (memory-backed only)

**Interfaces:**
- Produces: `pub fn split_off(&mut self, path: &str) -> Result<Tree, StageError>`
  — moves the subtree at `path` into a new `Tree` whose root node
  carries the source directory node's mode, uid, gid, and xattrs and
  whose children are re-keyed with `path` stripped; the source tree
  keeps its directory node at `path` with children removed. Errors on
  a missing path and on `"/"`.

- [ ] **Step 1: Write failing tests**

Test names and assertions:
- `split_off_moves_children_and_strips_prefix`: tree with
  `/boot/loader/entries/e.conf` and `/boot/grub2/grub.cfg`; after
  `split_off("/boot")`, the returned tree has
  `/loader/entries/e.conf` and `/grub2/grub.cfg`, and the source has
  `has("/boot")` true with no children under it.
- `split_off_preserves_dir_attrs_and_labels`: `/boot` dir mode 0755
  with xattr `security.selinux`; returned tree root carries the same
  mode and xattr; source `/boot` node keeps them too.
- `split_off_keeps_hardlink_identity_inside`: two nodes under `/boot`
  sharing a backing object stay one group in the returned tree
  (`hardlink_groups()` length 1).
- `split_off_breaks_cross_tree_hardlink`: one node under `/boot` and
  one outside sharing a backing object; after the split each tree
  reports them as separate single files.
- `split_off_missing_path_errors`, `split_off_root_errors`.

- [ ] **Step 2: Run tests, verify they fail**

Run: `cargo test -p naedoko-stage split_off`
Expected: compile error (method does not exist).

- [ ] **Step 3: Implement `split_off`**

Implementation outline: collect `keys_under(path)`, take the directory
node's attributes, construct the new tree by moving the same node
`Arc`s (preserve backing-object identity) re-keyed without the
prefix, then `remove_children(path)` on the source. Follow the
existing `move_subtree`/`remove_children` internal patterns.

- [ ] **Step 4: Run the full crate tests**

Run: `cargo test -p naedoko-stage`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(stage): add Tree::split_off for partition-tree splits"
```

### Task 2: Three-partition GPT layout in naedoko-gpt

**Files:**
- Modify: `crates/naedoko-gpt/src/lib.rs`
- Test: same file, existing tests module

**Interfaces:**
- Produces:
  - `pub const BOOT_SIZE_SECTORS: u64 = 2_097_152;` (1 GiB)
  - `pub(crate) const BOOT_LABEL: &str = "boot";`
  - `DiskLayout` gains `pub boot_guid: Option<[u8; 16]>`
  - `write_gpt`: with `boot_guid: Some(g)`, partition 2 is the boot
    partition (`type_guid::LINUX_FILESYSTEM`, start
    `ESP_START_LBA + ESP_SIZE_SECTORS`, size `BOOT_SIZE_SECTORS`,
    name `boot`) and partition 3 is root starting at
    `ESP_START_LBA + ESP_SIZE_SECTORS + BOOT_SIZE_SECTORS`; with
    `None`, the current two-partition layout byte-for-byte.

- [ ] **Step 1: Write failing tests**

- `three_partition_layout_is_written`: `boot_guid: Some([...])`;
  assert via `gptman` reads: partition 2 spans
  `[1050624, 1050624+2097152)`, name `boot`, type
  `LINUX_FILESYSTEM`; partition 3 starts at `3147776` and ends at
  `total_sectors - BACKUP_SECTORS - 1`.
- `three_partition_too_small_disks_error`: total bytes that leave no
  root sectors after ESP+boot assert `GptError::DiskTooSmall`.
- Update every existing `DiskLayout` construction to
  `boot_guid: None` and run the existing tests unchanged: they pin the
  two-partition bytes.

- [ ] **Step 2: Run tests, verify failures**

Run: `cargo test -p naedoko-gpt`
Expected: new tests fail; existing tests pass after the `None` edit.

- [ ] **Step 3: Implement**

Extend `write_gpt` with the boot branch per the Interfaces block; keep
the `None` path identical (same LBA arithmetic, same partition
indices).

- [ ] **Step 4: Run crate tests + downstream compile**

Run: `cargo test -p naedoko-gpt && cargo check -p naedoko`
Expected: PASS (naedoko fails to compile until Task 3 sets
`boot_guid`; if so, note it and let Task 3 fix it — the field is
`Option`, so `DiskLayout` constructions in naedoko-compose-tests and
e2e.rs also need `boot_guid: None`/`Some` edits in this step).

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(gpt): add the optional boot partition to the disk layout"
```

### Task 3: Boot image emission and three-partition assembly

**Files:**
- Modify: `crates/naedoko/src/pipeline/emit.rs`, `crates/naedoko/src/pipeline/disk.rs`
- Test: `crates/naedoko/src/pipeline/emit.rs` tests module,
  `crates/naedoko/src/pipeline/disk.rs` tests module

**Interfaces:**
- Consumes: Task 2 `DiskLayout.boot_guid`, `BOOT_SIZE_SECTORS`.
- Produces:
  - `emit::ext4_format_params(size, uuid, volume_name: &str)` (root
    callers pass `"root"`; bytes unchanged)
  - `pub fn emit::write_boot_image(boot_path: &Path, tree: &Tree, size: u64, uuid: &str) -> Result<(), EmitError>`
    — ext4 only, volume name `boot`, size `BOOT_SIZE_SECTORS * 512`
  - `pub fn disk::assemble_disk(raw_path, esp_path, boot_path: Option<&Path>, root_path, disk_gib, root_type_guid, verbose, w)`
    — with `Some`, the GPT layout carries a generated `boot_guid`, the
    boot image is copied at the boot partition offset, and the verbose
    line prints
    `creating GPT disk <path> (ESP 512 MiB, boot 1024 MiB, root <N> MiB)`;
    with `None` the current bytes and the current line
    `(ESP 512 MiB, root <N> MiB)` are unchanged
  - `pub fn disk::root_partition_bytes_with_boot(disk_gib: i64) -> u64`
    — subtracts ESP and boot; `root_partition_bytes` stays for the
    two-partition path

- [ ] **Step 1: Write failing tests**

- `write_boot_image_labels_volume_boot`: build a small tree, write via
  `write_boot_image` to an `InMemory`-backed path, read back the ext4
  superblock volume name and assert `boot`, and assert the UUID.
- `assemble_disk_with_boot_places_partitions`: assemble with
  `Some(boot_path)` on an `InMemory`/sparse raw device; parse with
  `gptman`: three entries, boot bytes at offset `1050624*512` match
  the boot image, root at `root_start`.
- `assemble_disk_without_boot_unchanged`: existing assembly test
  output byte-compared against a golden assembled without this change
  (capture the digest before the change).

- [ ] **Step 2: Run, verify failures**

Run: `cargo test -p naedoko pipeline::emit pipeline::disk`
Expected: new tests fail to compile (signatures).

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run, verify pass** — same command.

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(pipeline): emit the boot image and assemble three partitions"
```

### Task 4: Native pipeline wiring (split, UUID, ESP, assembly call)

**Files:**
- Modify: `crates/naedoko/src/pipeline/mod.rs`,
  `crates/naedoko/src/pipeline/store.rs` (MetaInputs construction
  only), every `MetaInputs` construction site:
  `crates/naedoko/tests/e2e.rs`, `crates/naedoko/tests/pipeline_native.rs`,
  `crates/naedoko-compose-tests/tests/composed_disk.rs`
- Test: `crates/naedoko/tests/pipeline_native.rs`

**Interfaces:**
- Consumes: Task 1 `split_off`, Task 3 `write_boot_image` and
  `assemble_disk` signature.
- Produces:
  - `MetaInputs { rootfs_uuid: String, bootfs_uuid: String }` — the
    new field is used only by the native tail; other backends ignore
    it
  - `OfflineImageMeta` carries `bootfs_uuid: String` as well (Task 5 review accepted this deviation from the initial plan, which had listed only `MetaInputs`)
  - mod.rs flow for native: after the seed step,
    `let boot_tree = tree.split_off("/boot")?;` (the seed ran before
    the split, so machine-id kargs land in the boot tree); the ESP
    build passes the bootfs UUID instead of the rootfs UUID
    (`write_esp_image(&esp_path, &tree, &deploy_prefix, if native {
    &bootfs_uuid } else { &rootfs_uuid })`); the boot image is
    written between the ESP and the root; `assemble_disk` receives
    `Some(&boot_image)`.
  - New pub seam in store.rs:
    `pub fn split_boot_tree(tree: &mut Tree) -> Result<Tree, PipelineError>`
    — wraps `Tree::split_off("/boot")`; mod.rs calls it in the native
    branch, tests call it directly.
  - New verbose lines, native branch only:
    `boot filesystem UUID <uuid>` (printed next to the root UUID line
    once the backend is known) and
    `writing ext4 boot filesystem`.

- [ ] **Step 1: Write failing tests** in `pipeline_native.rs`:

- `native_split_leaves_empty_boot_and_moved_children`: after
  `build_offline_tree_from_layers` + `store::split_boot_tree`, the
  boot tree has
  `/loader/entries/composefs-0.conf` and
  `/bootc_composefs-<digest>/vmlinuz-<kver>`, and the root tree has
  `has("/boot")` with no children.
- `native_composefs_digest_unchanged`: the digest for the fixture
  stays `8ab1345f…` after the split (the blob excludes `/boot`).
- Update existing MetaInputs call sites with a fixed
  `bootfs_uuid` value (for example
  `22222222-2222-2222-2222-222222222222`).

- [ ] **Step 2: Run, verify failures** — `cargo test -p naedoko --test pipeline_native`.

- [ ] **Step 3: Implement** the wiring per the Interfaces block.

- [ ] **Step 4: Run, verify pass** — full
  `cargo test -p naedoko` to catch ostree-mode regressions (the
  ostree path must produce identical trees and logs).

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(pipeline): split the native boot tree onto a boot partition"
```

### Task 5: Native BLS, bootuuid, and mount-extra karg forms

**Files:**
- Modify: `crates/naedoko/src/pipeline/boot.rs`
- Test: same file tests module + `crates/naedoko/tests/pipeline_native.rs`

**Interfaces:**
- Consumes: `MetaInputs.bootfs_uuid` (Task 4).
- Produces:
  - `bls_options_native_with_kargs(uuid, digest_hex, arch, kver,
    extra_kargs, boot_uuid)` — appends
    ` systemd.mount-extra=UUID=<boot_uuid>:/boot:ext4:ro` after the
    digest karg, before the console pair
  - Native BLS entry paths: `linux
    /bootc_composefs-<id>/vmlinuz-<kver>`, `initrd
    /bootc_composefs-<id>/initramfs-<kver>.img`, optional
    `fdtdir /bootc_composefs-<id>/dtb` — no `/boot` prefix; the
    ostree forms at `boot.rs:246` stay untouched
  - Native `grub2/bootuuid.cfg` (written into the tree, lands on the
    boot fs) carries the bootfs UUID.

- [ ] **Step 1: Write failing tests**

- `native_bls_paths_are_boot_partition_relative`: entry content
  contains
  `linux /bootc_composefs-<digest>/vmlinuz-<kver>` and the initrd
  form; asserts it does NOT contain `linux /boot/`.
- `native_options_carry_mount_extra_after_digest`: options line ends
  `composefs.digest=v1-sha512-12:<hex>
  systemd.mount-extra=UUID=<boot-uuid>:/boot:ext4:ro
  console=tty0 console=ttyS0,115200n8` for the x86 fixture.
- `native_bootuuid_carries_boot_fs_uuid`.
- `ostree_bls_paths_unchanged`: existing ostree entry test still pins
  `linux /boot/ostree/default-<commit>/vmlinuz-<kver>`.

- [ ] **Step 2: Run, verify failures** — `cargo test -p naedoko pipeline::boot`.

- [ ] **Step 3: Implement** the three form changes.

- [ ] **Step 4: Run, verify pass** — `cargo test -p naedoko`.

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(boot): use boot-partition paths and the mount-extra karg natively"
```

### Task 6: e2e native expectations and full-disk check

**Files:**
- Modify: `crates/naedoko/tests/e2e.rs`
- Test: same file

**Interfaces:**
- Consumes: Tasks 1–5.

- [ ] **Step 1: Update `e2e_native_layout_tmt_expectations`**

The tree assertions under `/boot/...` move to the split boot tree
(loader/entries, bootc_composefs payload, grub2 files, `.0` compat
paths); the root tree keeps `/state`, `/composefs`, and an empty
`/boot`. `EXPECTED_NATIVE_DIGEST_TMT` stays `8ab1345f…`.

- [ ] **Step 2: Update the GPT carve helper**

`gpt_partitions_for_path` (e2e.rs:132) returns the two-partition
tuple for ostree; add a native variant that returns all three
(start/size per partition by type GUID) and use it in the
`NAEDOKO_NATIVE_E2E` full-disk path: assert boot partition start
`1050624`, size `2097152`, root start `3147776`, the boot fs volume
  name `boot` via the
ext4 reader, the root `/boot` empty, and the BLS content on the boot
fs.

- [ ] **Step 3: Run** — `NAEDOKO_NATIVE_E2E=1 cargo test -p naedoko --test e2e e2e_native -- --nocapture`; also without the env var (tree-only path).
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git commit -m "test(e2e): assert the native three-partition disk layout"
```

### Task 7: Compose pin re-pin and native oracle workflow

**Files:**
- Modify: `crates/naedoko-compose-tests/tests/composed_disk.rs`,
  `.github/workflows/native-oracle.yml`
- Test: the compose test itself

**Interfaces:**
- Consumes: Tasks 1–5.

- [ ] **Step 1: Update `build_native_full`**

Split the tree after the pipeline build (call the Task 4 seam), write
the boot image with the fixed bootfs UUID and
`root_partition_bytes_with_boot`, assemble three partitions with a
deterministic `boot_guid` (for example 16 bytes of `0x22`), and print
the new digest. Re-pin `EXPECTED_QCOW2_SHA256_NATIVE` from the
computed value. The ostree compose test and `26aec091…` stay
untouched. Two builds must still be byte-identical (existing
`native two builds diverged` check).

- [ ] **Step 2: Update the workflow**

In the carve step: `sfdisk` partitions length 3;
`esp_start=2048`, `esp_size=1048576`, `boot_start=1050624`,
`boot_size=2097152`, `root_start=3147776`; carve `boot.img` and run
`e2fsck -fn` on it. In the layout-assertion step: move the
`/boot/...` debugfs checks from `root.img` to `boot.img`; check the
volume name via `dumpe2fs -h` grep `Filesystem volume name:   boot`;
on `root.img` assert `/boot` exists and is empty; the BLS karg grep
gains the
`systemd.mount-extra=UUID=...:/boot:ext4:ro` check. Follow the
debugfs lessons already in the memory note (grep
`File not found by ext2_lookup`; `stat` for symlinks; no
`ls:` greps). Run `actionlint -ignore SC2251` and `zizmor`.

- [ ] **Step 3: Run** — `cargo test -p naedoko-compose-tests`; actionlint; zizmor.

- [ ] **Step 4: Commit**

```bash
git commit -m "test(compose-tests): re-pin the native disk and the oracle carve"
```

### Task 8: Documentation

**Files:**
- Modify: `docs/composefs-native.md`, `docs/architecture.md`,
  this plan (status line)

- [ ] **Step 1:** Update the native layout sections: three-partition
  table, boot fs contents, mount-extra karg, bootuuid pointing at the
  boot fs, the running-system `/boot` view, and the physical-vs-
  running diagram. Plain prose per AGENTS.md; no new log lines
  beyond the two added in Task 4.
- [ ] **Step 2:** `sh hack/check-*.sh`, fmt, clippy (host + windows),
  `cargo deny check`, full `cargo test --workspace`; fix findings.
- [ ] **Step 3: Commit**

```bash
git commit -m "docs(composefs-native): describe the boot partition layout"
```

## Post-merge (owner-run, out of scope for the wave)

The owner rebuilds the ucore `.native` image and the disk on the
remote machine and KVM-boots it: expected result is no
`dev-disk-by\x2dlabel-boot` wait and a straight path to
`localhost login:`.

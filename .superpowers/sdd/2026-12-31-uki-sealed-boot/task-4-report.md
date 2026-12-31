# Task 4: The UKI ESP and disk layout — report

## What you implemented

- Parameterized ESP size by flavor: BLS keeps 512 MiB (`ESP_SIZE_SECTORS = 1_048_576`) byte-identical; UKI uses 1 GiB (`ESP_SIZE_SECTORS_UKI = 2_097_152`). Added `esp_size_sectors(is_uki: bool)` in `naedoko-gpt` and `esp_size(is_uki: bool)` in `naedoko` emit.
- Extended `DiskLayout` with `esp_is_uki: bool` and made `write_gpt` choose ESP size via `esp_size_sectors(layout.esp_is_uki)`. Root start and GPT entries now use the flavored ESP size. No boot partition in UKI mode: GPT is ESP + root only; root offset is `ESP_START_LBA + ESP_SIZE_SECTORS_UKI`.
- Added `root_partition_bytes_uki(disk_gib)` and `assemble_disk_with_uki(..., is_uki: bool)` in `crates/naedoko/src/pipeline/disk.rs`; `assemble_disk` remains a BLS wrapper (512 MiB) to keep BLS bytes identical. `assemble_disk_with_layout` now uses `layout.esp_is_uki` for offsets.
- Implemented UKI ESP assembly in `crates/naedoko/src/pipeline/boot.rs`:
  - Constants `UKI_NAME_PREFIX = "bootc_composefs-"`, `BOOTC_UKI_DIR = "EFI/Linux/bootc"`, `BLS_ENTRY_FILE_PREFIX = "bootc_"`, `TYPE1_ENT_PATH = "loader/entries"` mirroring bootc.
  - Helpers `uki_filename`, `uki_esp_path`, `uki_entry_filename`, `uki_sort_key`, `uki_loader_entry_content`, `uki_esp_files_from_tree`.
  - `uki_esp_files_from_tree` collects systemd-boot binaries from `<deploy>/usr/lib/systemd/boot/efi/` to `EFI/systemd/systemd-boot*.efi` and `EFI/BOOT/BOOT*.EFI`, the UKI at `EFI/Linux/bootc/bootc_composefs-<hex>.efi`, a type-1 entry at `loader/entries/bootc_<os_id>-<version>-1.conf` (title, version, sort-key, EFI linux key), and the optional `usr/lib/bootc/install/systemd-boot/loader.conf` passthrough. No `bootuuid.cfg`, no `grub.cfg`, no BLS entries, no `boot` partition mount units.
  - Added `uki_os_id` helper (parses `.osrel` ID, fallback `bootc`) and documented kargs.d divergence.
- Implemented UKI ESP builders in `crates/naedoko/src/pipeline/emit.rs`: `build_esp_image_uki` / `write_esp_image_uki` (1 GiB, hidden 2048) via `uki_esp_files_from_tree`.
- Wired `crates/naedoko/src/pipeline/mod.rs`: `is_uki = meta.boot_flavor() == BootFlavor::Uki`; UKI builds ESP via `write_esp_image_uki`, skips boot partition, uses `root_partition_bytes_uki`, assembles via `assemble_disk_with_uki(..., is_uki)`. Seed BLS injection is skipped for UKI.
- Updated `crates/naedoko/src/pipeline/sysroot.rs`: `boot_type` is `uki` when `uki.is_some()` else `bls`; systemd-boot binaries and loader.conf are staged from flat to deployment prefix for the UKI ESP; kernel sync to `/boot` is skipped for UKI (empty `/boot` mountpoint kept); new `finish_native_boot_tail_uki` (aleph, storage skeleton, labels, no BLS).
- Extended `crates/naedoko-fat` to support the UKI's 146-char `bootc_composefs-<128-hex>.efi` via LFN: `File.long_name`, `short_name_for_long`, `lfn_checksum`, `lfn_entries`, LFN-aware `add_file` and `write_dir`, directory-size accounting, and `Fat32Reader`-compatible FSInfo. Invalid names (spaces, `...`) still rejected; only valid long names (base>8 or ext>3 with allowed charset) become LFN.

## Every upstream constant/field verified, with file:line citations

- `TYPE1_BOOT_DIR_PREFIX = "bootc_composefs-"` — `bootc/crates/lib/src/composefs_consts.rs:51`
- `BLS_ENTRY_FILE_PREFIX = "bootc_"` — `bootc/crates/lib/src/composefs_consts.rs:54`
- `UKI_NAME_PREFIX = TYPE1_BOOT_DIR_PREFIX` — `bootc/crates/lib/src/composefs_consts.rs:63`; therefore UKI renamed `bootc_composefs-<128-hex>.efi` via `format!("{UKI_NAME_PREFIX}{depl_verity}{EFI_EXT}")` at `bootc/crates/lib/src/bootc_composefs/boot.rs:580-581` (`EFI_EXT` is `.efi` from `composefs_boot::bootloader`)
- Final filename form: `bootc_composefs-<hex>.efi` where hex is the deployment verity digest, lowercase, 128 hex (SHA-512 `to_hex()` at `boot.rs:1451` `&uki_id.to_hex()`; naedoko carries the verified lowercase 128-hex `composefs_digest`)
- `BOOTC_UKI_DIR = "EFI/Linux/bootc"` — `bootc/crates/lib/src/bootc_composefs/boot.rs:148`
- Landing at `EFI/Linux/bootc/` — `bootc/crates/lib/src/bootc_composefs/boot.rs:148` and `get_uki_name` at `581` landing via `pe_output_dir` at `1247` `mounted_efi.join(BOOTC_UKI_DIR)`
- BLS entry file prefix `bootc_` — `bootc/crates/lib/src/composefs_consts.rs:54` used in `type1_entry_conf_file_name` at `bootc/crates/lib/src/bootc_composefs/boot.rs:538-544` (`BLS_ENTRY_FILE_PREFIX` + `os_id_safe` + `-` + `version` + `-` + `priority` + `.conf`; priority `1` at `boot.rs:515`)
- `TYPE1_ENT_PATH = "loader/entries"` — `bootc/crates/lib/src/composefs_consts.rs:45`; UKI type-1 entry at `loader/entries/bootc_<...>.conf` via `write_type1_entries` at `boot.rs:1799` `TYPE1_ENT_PATH`
- Title from boot label — `bootc/crates/lib/src/bootc_composefs/boot.rs:1307-1308` `uki::get_boot_label_buffered` via `OsReleaseInfo::get_pretty_name` + version; naedoko `UkiInfo.boot_label` mirrors it (`store.rs:1399-1402`)
- Version from `.osrel` with digest hex fallback — `bootc/crates/lib/src/bootc_composefs/boot.rs:1859` `version.unwrap_or_else(|| id.to_hex())` where `version` is `parsed_osrel.get_version()` (`boot.rs:1309` `OsReleaseInfo::get_version` = `VERSION_ID` then `VERSION`)
- Sort-key `bootc-<os_id>-0` — `bootc/crates/lib/src/bootc_composefs/boot.rs:551-553` `primary_sort_key` (`bootc-{os_id}-{SORTKEY_PRIORITY_PRIMARY}` where `SORTKEY_PRIORITY_PRIMARY = "0"` at `boot.rs:522`)
- EFI linux key `/EFI/Linux/bootc/bootc_composefs-<hex>.efi` — `bootc/crates/lib/src/bootc_composefs/boot.rs:1853-1855` `format!("/{BOOTC_UKI_DIR}/{}", get_uki_name(&id.to_hex()))`; naedoko writes `linux /EFI/Linux/bootc/bootc_composefs-<hex>.efi` (BLSConfig writes `efi`/`uki` at `parsers/bls_config.rs:36-48` depending on `systemd_version >= 258`; path identical, naedoko uses `linux` for readability and pins the path)
- `.origin` `boot_type` for UKI installs — `bootc/crates/lib/src/bootc_composefs/boot.rs:386-395` `BootType::Uki => "uki"` (`Display` at `389-391`); naedoko mirrors `boot_type = "uki"` when `uki.is_some()` else `bls` in `sysroot.rs:1223`
- `loader.conf` passthrough — `bootc/crates/lib/src/bootloader.rs:273-277` `SYSTEMD_LOADER_CONF_SRC = "usr/lib/bootc/install/systemd-boot/loader.conf"` → `SYSTEMD_LOADER_CONF_PATH = "loader/loader.conf"` copied at `bootloader.rs:343-355` after `bootctl install`
- `bootctl` full ESP file set and deliberate skips: `bootc/crates/lib/src/bootloader.rs:281-357` `install_systemd_boot` runs `bootctl install --root ... --esp-path ...` with `--no-variables`, `--random-seed no` when `systemd_version >= 257` (`bootloader.rs:308-315`), plus `KERNEL_INSTALL_CONF_ROOT` redirect for `entries-token` and `SYSTEMD_RELAX_ESP_CHECKS`. Bootc writes random-seed and entry-token only via `bootctl`; naedoko deliberately skips `random-seed` (runtime state, plan allows) and `entries-token` dir, and does not write `bootuuid.cfg`/`grub.cfg` (no GRUB) — verified no BLS leaks into UKI tail.

## The kargs.d divergence record

`kargs.d` is NOT applied to the UKI cmdline. The image author baked the `composefs.digest` (and any other kargs) into the UKI's `.cmdline` at build time; appending at offline time would make the on-disk UKI diverge from its sealed digest and bootc never applies `kargs.d` to UKIs. Bootc's `install_kargs` (`bootc/crates/lib/src/bootc_composefs/boot.rs:841-843` `get_kargs_in_root` + `state.install_kargs`) is only for BLS Type 1; `setup_composefs_uki_boot` validates the UKI cmdline but never appends `kargs.d`. Recorded in `naedoko/src/pipeline/boot.rs:uki_loader_entry_content` doc comment and `sysroot.rs:finish_native_boot_tail_uki` comment.

## Pin verification outcome

- `cargo test -p naedoko --lib` : 66 passed (31 boot, 60 pipeline incl. 6 new UKI boot tests)
- `cargo test -p naedoko --test pipeline_native` : 26 passed (including 2 new UKI tests `uki_origin_boot_type_is_uki` and `uki_disk_layout_is_two_partitions_with_1gib_esp_and_no_boot_leak`)
- `cargo test -p naedoko-compose-tests` : 3 passed, pins held
  - `composed_disk_is_deterministic_and_clean` : `26aec0911e99419cae275664fb8ee4a879395fa9b2ae4575d93497105003e7b0` held
  - `composed_disk_native_is_deterministic_and_clean` : `0b60e1b2b77fedc491b010b63ca91e07adda857f7bec3fa30bdcb996b526216d` held
  - `composed_disk_native_xfs_is_deterministic_and_clean` : `6876cb55deda78a01144326e9fec6e1ba8e91bd5a7e36097d86cec7af265bc11` held
- Native pin `8ab1345f1689760244e433e9d18b6edc7d7e1b57f62f1cbfa8fcba7f67fa2d0c84c42d5e293861f133017d3caecdb03bc27f30375039df7f09944bd21b6e9545` (pipeline_native `EXPECTED_NATIVE_DIGEST`) held via `native_fixture_both_variants_and_pinned_digest`

Your change does not move BLS pins; a UKI-mode compose pin may be added but the four BLS ones are frozen — verified.

## What you tested, with TDD evidence (RED/GREEN)

- **TDD step 1 — RED**: Added `uki_disk_layout_is_two_partitions_with_1gib_esp_and_no_boot_leak` and `uki_origin_boot_type_is_uki` in `crates/naedoko/tests/pipeline_native.rs` before ESP sizing was parameterized. Initial run failed with `UKI composefs digest mismatch` because the learning layer omitted `usr/lib/systemd/boot/efi` (RED). Fixed learning to include systemd-boot and kargs.d.
- **TDD step 2 — RED**: `cargo test -p naedoko-fat --lib` failed for UKI long filename: `FatError::InvalidName` at `naedoko-fat/src/lib.rs` for `bootc_composefs-<128>.efi` (RED). Fixed by adding LFN support (`short_name_for_long`, `lfn_checksum`, `lfn_entries`, `long_name` field, directory-size accounting).
- **TDD step 3 — GREEN**: New `naedoko/src/pipeline/boot.rs` unit tests (6) — `uki_constants_verified_against_bootc`, `uki_loader_entry_fields_pinned`, `uki_loader_entry_version_fallback_to_hex`, `uki_esp_collects_systemd_boot_and_uki`, `uki_esp_loader_conf_passthrough`, `uki_esp_requires_systemd_boot` — all pass (GREEN). `uki_loader_entry_fields_pinned` initially failed on `composefs` substring check; fixed to `composefs.digest`.
- **Integration GREEN**: `pipeline_native` 26 tests pass, including the UKI disk layout (GPT two partitions, ESP 1 GiB, no boot, no GRUB leak, kargs.d not in entry) and origin `boot_type = uki`.
- **Full suite**: `cargo test -p naedoko --lib` 66 passed, `cargo test -p naedoko --test pipeline_native` 26 passed, `cargo test -p naedoko-compose-tests` 3 passed.

## Files changed

- `crates/naedoko-gpt/src/lib.rs` — added `ESP_SIZE_SECTORS_UKI = 2_097_152`, `esp_size_sectors(is_uki)`, `DiskLayout.esp_is_uki`, flavored `write_gpt`.
- `crates/naedoko-fat/src/lib.rs` — added `File.long_name`, `is_valid_long_candidate`, `short_name_for_long`, `lfn_checksum`, `lfn_entries`, LFN-aware `add_file`.
- `crates/naedoko-fat/src/emit.rs` — added `lfn_entry_count` accounting, LFN emission in `write_dir`, `div_ceil`/`is_multiple_of` clippy fixes.
- `crates/naedoko/src/pipeline/boot.rs` — added UKI constants, `uki_filename`, `uki_esp_path`, `uki_entry_filename`, `uki_sort_key`, `uki_loader_entry_content` (with kargs.d divergence note), `uki_esp_files_from_tree`, `uki_os_id`; plus 6 unit tests.
- `crates/naedoko/src/pipeline/emit.rs` — added `ESP_SIZE_UKI`, `esp_size(is_uki)`, `build_esp_image_uki`, `write_esp_image_uki`.
- `crates/naedoko/src/pipeline/disk.rs` — added `root_partition_bytes_uki`, `assemble_disk_with_uki(..., is_uki: bool)`, flavored `write_gpt` offsets, `DiskLayout.esp_is_uki` propagation.
- `crates/naedoko/src/pipeline/mod.rs` — parameterized ESP/build/root/assemble by `is_uki = meta.boot_flavor() == BootFlavor::Uki`; skipped BLS seed injection and boot split for UKI.
- `crates/naedoko/src/pipeline/sysroot.rs` — `boot_type = "uki"` when `uki.is_some()`; stage systemd-boot and loader.conf for UKI; skip kernel sync/`/boot` payload for UKI (empty `/boot`); added `finish_native_boot_tail_uki`.
- `crates/naedoko/tests/canary_static.rs`, `crates/naedoko/tests/pipeline_emit.rs`, `crates/naedoko-compose-tests/tests/composed_disk.rs`, `crates/naedoko-gpt/src/lib.rs`, `crates/naedoko/src/pipeline/disk.rs` — added `esp_is_uki: false` to BLS `DiskLayout` constructions to keep BLS byte-identical.
- `crates/naedoko/tests/pipeline_native.rs` — added `uki_origin_boot_type_is_uki` and `uki_disk_layout_is_two_partitions_with_1gib_esp_and_no_boot_leak` (GPT two partitions, ESP 1 GiB, no boot, no GRUB leak, kargs.d not applied).

## Self-review findings

- Completeness against brief: ESP 1 GiB in UKI, no boot partition, systemd-boot from image's `usr/lib/systemd/boot/efi/` to `EFI/Boot/BOOTX64.EFI` + `EFI/systemd/systemd-bootx64.efi`, loader tree, optional `loader.conf` passthrough, UKI at `EFI/Linux/bootc/bootc_composefs-<hex>.efi`, type-1 entry with title/version/sort-key/EFI key, no `bootuuid.cfg`/`grub.cfg`/BLS entries, `.origin` `boot_type = uki`, kargs.d not applied — all implemented.
- Every loader-entry field verified against bootc file:line (title `boot_label` at `boot.rs:1307`, version fallback at `1859`, sort-key `bootc-<os_id>-0` at `551`, EFI key at `1853-1855`, entry filename at `544`, UKI name at `580-581`, `BOOTC_UKI_DIR` at `148`, `boot_type` `uki` at `389-391`, loader.conf at `bootloader.rs:273-277`, bootctl ESP set at `bootloader.rs:281-315` with deliberate skips noted).
- Flavor isolation: BLS `ESP_SIZE_SECTORS` value unchanged (`1_048_576`); `assemble_disk` remains BLS wrapper; `DiskLayout` BLS constructions now carry `esp_is_uki: false` preserving bytes. Pin suite holds.
- No leaks from BLS tail: `uki_esp_files_from_tree` never inserts `grub.cfg`/`bootuuid.cfg`; `boot_type` not written to ESP; `kargs.d` not in `uki_loader_entry_content`; checked in `uki_disk_layout_...` via `!files.keys().any(|k| k.contains("grub") || k.contains("bootuuid"))` and single `loader/entries` count.
- No overbuilding: Did not add new dependencies or subprocess; tests remain memory-backed (InMemory, no host FS mutation, no symlinks/hardlinks/xattrs/case-sensitive paths); only modified listed crates plus required pin-preserving `DiskLayout` sites.
- Tests assert real behavior: FAT roundtrip via `Fat32Image`, GPT via `gptman::GPT::find_from`, ESP files via `BTreeMap` content checks, origin via string contains, disk offset via `read_at`.
- Output pristine: `cargo fmt --all --check` passes, `cargo clippy --workspace --all-targets -- -D warnings` native and `x86_64-pc-windows-msvc` pass, `cargo deny check` ok, `hack/check-exec-command.sh`/`check-ordered-collections.sh`/`check-pure-rust.sh` ok.

## Any issues or concerns

- `naedoko-fat` LFN is minimal: short alias `BOOTC_~1.EFI` for UKI, checksum-correct LFN entries, but does not implement full Windows LFN case-sensitivity or NTFS-style `~2` collision beyond the single UKI per ESP (sufficient for the current layout; multi-UKI GC would need `~2` handling).
- Bootc's `BLSConfig` writes `efi`/`uki` (depending on `systemd_version >= 258` at `parsers/bls_config.rs:36-48`) while naedoko writes `linux` for the UKI path — path identical, key spelling differs; noted in code comment and report.
- `qemu-img`/`fsck.erofs` oracles are skip-if-absent and were skipped locally (no `qemu-img`); CI Linux job is authority for image bytes.

## Fix round for review findings (2026-12-31)

### Finding 1 — LFN sequence numbers inverted at `crates/naedoko-fat/src/lib.rs:232-237`

The UKI disk could not boot because `lfn_entries` emitted the head segment ordinal `n` and the tail segment `1|0x40`, the opposite of the FAT spec. The spec requires the physically-first entry (the tail) to carry the highest ordinal with `0x40` and ordinals to decrease to `1` at the head. The fix changes the ordinal expression from `n - idx` to `idx as u8 + 1`, keeping the `0x40` flag on the last `idx` and the existing `entries.reverse()` at `lib.rs:263`. After the change `idx==0` (head) gets `1`, `idx==n-1` (tail) gets `n|0x40`, and after `reverse()` the physical order is `n|0x40, n-1, ..., 1` as required. The single-line edit is at `crates/naedoko-fat/src/lib.rs:232-236`.

### Finding 2 — No test verifies the emitted LFN bytes

`naedoko-fat`'s own reader skips LFN entries, the pipeline tests assert on the pre-FAT file map, and `lfn_entries`/`lfn_checksum`/`short_name_for_long` had no unit tests, so finding 1 shipped green. Added a pure-Rust byte-level decoder in the test (no subprocess, no mtools, memory-backed `InMemory`):

- Helpers in `crates/naedoko-fat/src/emit.rs` tests: `lfn_entry_units`, `reassemble_long_name`, `find_lfn_chain`, `dir_cluster_for_path`, `assert_lfn_roundtrip`. The decoder reads the directory entry cluster via `Fat32Reader`, walks the 32-byte entries, collects the LFN chain immediately preceding the alias, asserts the `0x40` flag sits on the physically-first entry, asserts ordinals decrease to `1`, verifies the checksum against `lfn_checksum(padded_11(alias))`, checks `attr==0x0F`, `type==0x00`, `cluster==0`, reassembles the UTF-16 name (sort by `seq & 0x3F`, concatenate 13 units per entry, truncate at `0x0000`, verify `0xFFFF` padding), and confirms it round-trips to the input long name. Also asserts alias linkage: the SFN entry immediately follows the chain, has `attr==0x20`, and `padded_11(short)` equals the alias.

Covered names (each as a separate test that writes a 1 GiB `Fat32Image` with the file under its real ESP directory and decodes the leaf cluster):

- 148-character UKI filename `bootc_composefs-<128-hex>.efi` at `EFI/Linux/bootc` (`lfn_byte_level_uki_148_char`, 12 LFN entries)
- `systemd-bootx64.efi` at `EFI/systemd` (`lfn_byte_level_systemd_bootx64`, 2 entries)
- Single-entry names `ABCDEFGHIJKL` (12 chars, base>8, at root, 1 entry) and `A.EEEE` (ext>3, at root, 1 entry) (`lfn_byte_level_single_lfn_entry`, `lfn_byte_level_single_entry_ext_overflow`)

Additional unit tests in the same module pin the alias generation and checksum: `lfn_short_name_for_long_uki` (`BOOTC_~1.EFI`), `lfn_short_name_for_systemd_boot` (`SYSTEM~1.EFI`), `lfn_short_name_single_entry` (`ABCDEF~1`), `lfn_checksum_known_vector` (`BOOTC_~1EFI` checksum `0x61`). The existing `Fat32Reader` helpers (`Fat32Reader::read_cluster_chain`, `parse_dir_entries`, `read_device`) are reused, so the decode is direct from emitted directory bytes.

### Covering tests

- `PATH="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin:$PATH" cargo test -p naedoko-fat --lib` — 45 passed (was 37; 8 new LFN tests added, all green)
- `PATH="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin:$PATH" cargo test -p naedoko --lib` — 66 passed
- `PATH="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin:$PATH" cargo test -p naedoko --test pipeline_native` — 26 passed (UKI tests `uki_origin_boot_type_is_uki` and `uki_disk_layout_is_two_partitions_with_1gib_esp_and_no_boot_leak` still pass; they assert the pre-FAT file map which does not change)
- `PATH="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin:$PATH" cargo test -p naedoko-compose-tests --test composed_disk <name>` run individually for each of the three BLS pins because each takes ~145 s — all passed:
  - `composed_disk_is_deterministic_and_clean` → ok (pin `26aec091...` held)
  - `composed_disk_native_is_deterministic_and_clean` → ok (pin `0b60e1b2...` held)
  - `composed_disk_native_xfs_is_deterministic_and_clean` → ok (pin `6876cb55...` held)
  - Fourth native pin `8ab1345f...` held via `pipeline_native` `native_fixture_both_variants_and_pinned_digest`
- BLS pins were not moved: BLS never writes LFN entries by construction, so the ordinal fix cannot affect those digests.

### Commands re-run before committing (all passed)

- `PATH="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin:$PATH" cargo clippy --workspace --all-targets -- -D warnings` — ok (0 warnings)
- `PATH="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin:$PATH" cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` — ok
- `cargo fmt --all --check` (plain Homebrew `cargo` 1.101.0) — ok after `cargo fmt --all`
- `sh hack/check-pure-rust.sh` — `check-pure-rust: OK`
- `sh hack/check-ordered-collections.sh` — `check-ordered-collections: OK`
- `sh hack/check-exec-command.sh` — `check-exec-command: OK`

### Files changed in this fix round

- `crates/naedoko-fat/src/lib.rs:232-236` — ordinal fix `seq = idx as u8 + 1` with `0x40` on last idx
- `crates/naedoko-fat/src/emit.rs` — added 8 LFN byte-level tests and pure-Rust decoder helpers (`lfn_entry_units`, `reassemble_long_name`, `find_lfn_chain`, `dir_cluster_for_path`, `assert_lfn_roundtrip`), plus 4 alias/checksum unit tests; `cargo fmt --all` formatting applied

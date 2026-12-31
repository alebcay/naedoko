# UKI/sealed boot: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development or superpowers:executing-plans
> to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** give composefs-native disks a UKI boot flavor: images that
ship a prebuilt UKI boot through systemd-boot with the UKI's embedded
composefs digest verified against the staged image, with no boot
partition and no UKI generation or signing in naedoko.

**Architecture:** a boot flavor of the existing composefs-native
backend. Detection finds a UKI in the image; a bounded PE section
reader extracts the UKI's `.cmdline`/`.osrel`; the digest gate
verifies the embedded composefs digest; the ESP carries systemd-boot
(installed from the image's own binaries), the UKI renamed by
deployment id, and a type-1 loader entry. The BLS flavor stays the
default when no UKI is present.

**Tech Stack:** pure Rust; no new dependencies or subprocesses; the
PE reader is first-party with ukify-built UKIs as external oracles.

**Spec:** the owner-approved rulings of the 2026-12-31 conversation,
the bootc contract (crates/lib/src/bootc_composefs/{boot,boot_artifact}
and crates/lib/src/kernel.rs in bootc-src), and composefs-boot's UKI
parsing (oracle).

## Rulings (owner-approved)

1. **Copy-only UKIs.** naedoko never generates or signs PEs; the
   image prebuilds the UKI (the sealed-image ecosystem flow). Signing
   stays with the image build or a post-build owner step; the
   fs-verity digest chain stays the integrity gate.
2. **ESP size 1 GiB in UKI mode** (holds the UKI plus bootc's staged
   upgrade UKIs); the BLS flavor keeps 512 MiB.
3. **Empty `/boot` in the composefs image** for both flavors (bootc
   `transform_for_boot` parity — naedoko's commit tree currently
   misses this; see Task 2). `/sysroot` joins the emptied list.
   Native pins re-pin once more, deliberately.
4. **V1 only**: the UKI cmdline's `composefs.digest=v1-sha512-12` is
   verified; a V2 form is read but not verified (bootc embeds both
   for legacy clients).
5. **Fail closed**: a UKI without a composefs digest in `.cmdline`,
   or a mismatch, hard-fails the build (bootc parity: "No composefs
   cmdline found in UKI").
6. **`root=` via GPT auto-discovery**: the UKI cmdline is baked at
   image build and cannot carry the per-disk UUID; the root
   partition type GUID naedoko already writes does the discovery.

## The upstream contract (verified against bootc-src)

- **Discovery** (bootc `kernel.rs find_uki_path`): a UKI is any
  `/boot/EFI/Linux/*.efi` not ending `.addon.efi`; its version is the
  filename stem.
- **Digest gate** (bootc `boot.rs parse_uki_cmdline`): the `.cmdline`
  section's composefs candidates are parsed; the deployment id must
  come from them ("No composefs cmdline found in UKI or UKI Addons"
  otherwise); an insecure (`?`-prefixed) digest requires explicit
  opt-in.
- **ESP layout**: the UKI is renamed
  `bootc_composefs-<128-hex>.efi` (`UKI_NAME_PREFIX` +
  deployment verity digest) and lands at `EFI/Linux/bootc/`
  (`BOOTC_UKI_DIR`). A type-1 loader entry at `loader/entries/`
  (`BLS_ENTRY_FILE_PREFIX = "bootc_"`) carries title = the UKI's
  boot label, version from `.osrel` (fallback: the digest hex),
  sort-key `bootc-<os_id>-0`, and the EFI key
  `/EFI/Linux/bootc/bootc_composefs-<hex>.efi` as the `linux` line.
- **systemd-boot**: installed from the image by `bootctl install`
  (naedoko replicates the file writes): `EFI/Boot/BOOTX64.EFI` +
  `EFI/systemd/systemd-bootx64.efi` from the image's
  `/usr/lib/systemd/boot/efi/`, the `loader/` tree, and the image's
  optional `usr/lib/bootc/install/systemd-boot/loader.conf` copied to
  `loader/loader.conf`.
- **No boot partition** for UKI installs (image-builder parity: UKIs
  go to the ESP; "bootc installs the UKI into the ESP, so the /boot
  partition of our default table is unnecessary").
- **Composefs image**: `transform_for_boot` (composefs-ctl) empties
  `/boot`, `/sysroot`, `/run` — the UKI at image `/boot` therefore
  never enters the composefs image, which is how the embedded digest
  stays valid.

## Global Constraints

- Ostree/repoless pins hold byte-identically: `26aec091…`, the ext4
  golden writer digest, the three log lines, both staging-line forms.
- BLS-native pins re-pin only where Task 2's `/boot`/`/sysroot`
  emptying changes fixture bytes (the current fixtures carry empty
  `/boot` and `/sysroot`, so the pins may not move — verify, and if
  they move, record why).
- Tests memory-backed; no new `std::process::Command`; AGENTS.md gate
  set on the tip in debug AND release.

---

### Task 1: The PE section reader (naedoko-uki crate)

**Files:**
- Create: `crates/naedoko-uki/src/lib.rs` (DOS header, PE/COFF,
  optional header PE32+, section table; section extraction by name)

**Steps:**
- [ ] TDD: parse a minimal PE (mirror bootc's
  `bootc_utils::create_minimal_pe` shape) — section names,
  virtual_size vs raw_size, misaligned offsets; extract `.cmdline`
  (bytes), `.osrel` (text), `.uname` (text). Errors: not-MZ, bad
  PE magic, truncated headers, missing section (a distinct
  `MissingSection` error bootc's flow treats as empty cmdline).
- [ ] Boot-label derivation from `.osrel` PRETTY_NAME (verify the
  exact form against the composefs-boot crate — fetch from crates.io
  as the oracle; it is the parser bootc calls).
- [ ] Oracles: build UKIs with `ukify` in a container (the
  erofs-oracle pattern) and assert naedoko-uki extracts the same
  section bytes; pin one synthetic minimal UKI in `testdata/`.
- [ ] Commit: `feat(uki): add the PE section reader`

### Task 2: Composefs-image `/boot` and `/sysroot` parity

**Files:**
- Modify: `crates/naedoko/src/pipeline/store.rs` (`commit_tree_with`)

**Steps:**
- [ ] Extend the emptied toplevels to cover `/boot` and `/sysroot`
  alongside `/run` (keep `tmp`, `proc`, `sys`, `dev`; cite
  composefs-oci design.rs "Emptied directories for boot" and record
  the divergence if naedoko's list must stay wider).
- [ ] Verify the BLS-native pins: if fixtures carry empty `/boot` and
  `/sysroot` the digests hold; if they move, re-pin and record.
- [ ] Add a test: an image with `/boot/leftover` and
  `/sysroot/leftover` produces a composefs image without them.
- [ ] Commit: `fix(pipeline): empty boot and sysroot in the composefs image`

### Task 3: UKI detection and the digest gate

**Files:**
- Modify: `crates/naedoko-oci-image/src/detect.rs` (UKI discovery
  rules), `crates/naedoko/src/pipeline/{store.rs,sysroot.rs}`
  (flavor plumbing, gate)

**Steps:**
- [ ] Detection records a UKI found under `/boot/EFI/Linux/*.efi`
  (non-addon) during the same buffered pass; the native backend
  carries a boot flavor (BLS default, Uki when a UKI is present).
  Non-native backends never see a UKI.
- [ ] The gate: parse the UKI's `.cmdline` via naedoko-uki; require
  `composefs.digest=v1-sha512-12:<hex>`; hard-fail on absence,
  mismatch (named error carrying both hexes), or an insecure `?`
  form (refuse — no opt-in in naedoko). The computed digest remains
  the deployment id.
- [ ] Extract `.osrel` for the boot label and version.
- [ ] Tests: UKI present → Uki flavor; UKI absent → BLS; missing
  digest → error; mismatch → error naming both digests; insecure →
  error.
- [ ] Commit: `feat(native): detect the image UKI and verify its digest`

### Task 4: The UKI ESP and disk layout

**Files:**
- Modify: `crates/naedoko/src/pipeline/{emit.rs,disk.rs,mod.rs}`,
  `crates/naedoko-gpt/src/lib.rs`, `crates/naedoko-fat` (ESP sizing),
  `crates/naedoko/src/pipeline/boot.rs` (the UKI tail)

**Steps:**
- [ ] UKI mode: no boot partition; ESP 1 GiB (GPT layout: ESP +
  root only; the two-partition `None` path with a different ESP
  size — parameterize `ESP_SIZE_SECTORS` by flavor).
- [ ] ESP assembly: systemd-boot binaries from the image
  (`/usr/lib/systemd/boot/efi/`) to `EFI/Boot/BOOTX64.EFI` and
  `EFI/systemd/systemd-bootx64.efi`; `loader/` tree; the image's
  optional `loader.conf` passthrough; the UKI at
  `EFI/Linux/bootc/bootc_composefs-<hex>.efi`; the type-1 entry at
  `loader/entries/bootc_<...>.conf` with the pinned fields (title,
  version, sort-key, EFI linux key). The ESP UUID bootuuid stub is
  NOT written (no GRUB); verify nothing else in the BLS tail leaks
  into the UKI tail (no grub.cfg, no bootuuid.cfg, no BLS entries).
- [ ] The `.origin` boot_type for UKI (verify bootc's BootType value;
  mirror it).
- [ ] kargs.d handling: NOT applied to the UKI cmdline (the image
  author baked the cmdline); naedoko neither appends nor verifies
  kargs beyond the digest gate. Record this as a deliberate
  divergence from the BLS tail.
- [ ] Commit: `feat(native): assemble the UKI boot disk`

### Task 5: Oracles, pins, docs, gates

**Steps:**
- [ ] Compose pin: a UKI fixture (minimal PE with the correct
  embedded digest, like bootc's create_minimal_pe) through the full
  pipeline; two-build determinism; the BLS pins untouched.
- [ ] e2e: the UKI disk layout (GPT two partitions, ESP contents,
  the UKI bytes, the loader entry, no /boot partition); the oracle
  workflow gains a UKI cell or extends the native cell.
- [ ] ukify oracle: a real UKI (container-built) converted end to
  end where the digest matches — the strongest proof; skip-if-absent
  like the fsck.erofs oracle.
- [ ] Update docs/composefs-native.md (UKI flavor section),
  docs/architecture.md, the roadmap; note that boot verification on
  hardware is the owner's KVM test (systemd-boot + UKI + GPT
  auto-discovery).
- [ ] Full gate set debug + release; whole-branch review; merge.

## Open items the implementer verifies against upstream

- `get_boot_label`'s exact derivation (composefs-boot's uki module).
- `EFI_EXT` (`.efi`) and the BLS entry filename form
  (`bootc_<what>.conf`).
- bootctl's full ESP file set (random-seed, entries-token dir).
- The `.origin` boot_type value for UKI installs.

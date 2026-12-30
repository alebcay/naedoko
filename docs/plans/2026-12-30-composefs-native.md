# Composefs-native backend: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development or superpowers:executing-plans
> to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** add a pipeline mode that converts a composefs-native bootc
image (no ostree repository anywhere) into a bootable qcow2 disk,
offline, following bootc's own composefs backend contract, so the
resulting disk boots through the same `bootc-root-setup.service` path
a booted-and-upgraded host uses.

**Status:** planning. Nothing here is executed yet; the owner rules on
the decisions in the Rulings section before the wave starts.

**Research base:** the three briefs under
`.superpowers/composefs-native/` (bootc's upstream contract from
bootc.dev and the bootc source; the composefs-rs API surface; this
repo's seam map). Upstream moved to `github.com/bootc-dev/bootc`;
composefs-rs lives at `github.com/composefs/composefs-rs`.

## The upstream contract (what we must produce)

From `bootc-composefs(7)` and bootc's `bootc_composefs` module
(stable since bootc v1.16.0, upgrade guarantee; one production
adopter):

- **No `/ostree/repo`.** The storage lives at `/sysroot/composefs`
  (mode 0700): `meta.json` (`algorithm: fsverity-sha512-12`,
  `erofs_formats: {default: 1, extra: [2]}`), `objects/<2-hex>/<126-hex>`
  (content-addressed by SHA-512 fs-verity digest), `images/<128-hex>`
  (EROFS image entries), `streams/` (OCI splitstreams).
- **Deployments** at `/sysroot/state/deploy/<deployment-id>/` with
  `etc/`, `var/`, and `<deployment-id>.origin`; a
  `/run/composefs/staged-deployment` marker.
- **Boot chain:** kernel args `composefs.digest=v1-sha512-12:<hex>`
  (V1) or `composefs=<hex>` (V2), `?`-suffixed when verity is
  optional; consumed by `bootc-root-setup.service` via the image's
  own initramfs (dracut module `51bootc`, opt-in; kernel needs
  `erofs` + `overlay`). The mount is overlayfs-assembled (no
  in-kernel composefs driver); failure stops boot via
  `initrd-root-fs.target`.
- **Image side:** the image ships NO prebuilt blobs. It ships the
  marker (`/usr/lib/composefs/setup-root-conf.toml`, possibly empty,
  and no ostree `prepare-root.conf`) or a UKI; the digest is
  precomputed at image build time (`bootc container
  compute-composefs-digest`); the host tool builds the EROFS image
  and object store at deploy time and staging fails on digest
  mismatch.
- **Formats:** V1 is the default (byte-identical to
  `mkcomposefs --min-version=1`, padded for pre-6.12 EROFS kernels);
  V2 (composefs-rs legacy) is the fallback. All objects carry
  SHA-512 fs-verity enforced at mount.

## Rulings (owner decisions embedded as recommendations)

1. **First-party emission; composefs-rs as oracle, not dependency.**
   The 6b-era disposition said "reuse composefs-rs for image and
   repository creation". The research changed the picture:
   composefs-rs's creation path depends on OpenSSL, tokio, and zstd
   (the pure-Rust gate would need a broad exception), Windows cannot
   compile it, and off-Linux creation is undocumented — while this
   repo's CI builds all three operating systems and its emitter
   already produces V1-class composefs images (the `ComposefsHeader`
   and whiteout-stub family are in place, byte-verified against
   `fsck.erofs`). The missing pieces are bounded and pure-Rust:
   a userspace SHA-512 fs-verity Merkle (composefs-rs's own
   implementation is ~250 lines and needs no ioctls), the
   digest-carrying metacopy payload, the repository layout writer,
   and the image-ID/karg computation. composefs-rs remains in the
   loop as a skip-if-absent ORACLE (its `dumpfile` output and digest
   goldens cross-check ours), matching the repo's first-party-emitter
   pattern.
2. **The image's own digest is the correctness gate.** Because the
   image precomputes the composefs digest at build time, naedoko
   reads it, emits the blob, verifies its computed digest matches,
   and fails hard on mismatch. The subject image is a built-in
   oracle; no external pin is stronger.
3. **V1 only.** Our emitter's format is already V1-class;
   V2/Epoch2 (extended inodes) is out of scope — it is the legacy
   composefs-rs format, kept upstream only as a fallback. `meta.json`
   still declares the `erofs_formats.default: 1` shape.
4. **Unsealed BLS path in wave one; UKI/sealed boot is a follow-up.**
   The core chain is BLS entries + `composefs.digest=` kargs + the
   subject's own initramfs. systemd-stub/PCR-12 sealing is a separate
   wave.
5. **Detection, not a flag.** The CLI stays at nine flags; the mode
   is detected from the image (`setup-root-conf.toml` marker, no
   `prepare-root.conf`, no repo) exactly as the other backends are.
6. **New pins, no perturbation.** The existing three log lines and
   every digest pin stay byte-identical for existing modes. The
   native mode gets its own verbose staging line (carrying the
   digest and kernel version for the workflow extraction forms),
   its own `sed`/`grep` forms in new workflow cells, and its own
   fixture digests.

## Global constraints

- The three existing byte-pinned log lines and all existing digest
  pins (ext4 golden writer, compose full-disk, erofs determinism,
  xfs determinism) hold unchanged for existing modes.
- Workspace lints: `unwrap_used`/`expect_used` denied; release
  `overflow-checks` on; ordered collections only; `missing_docs`
  denied. The fs-verity Merkle implementation is pure Rust (sha2
  crate, already a workspace dependency).
- No new `os/exec` call sites; the composefs-rs oracle check, if
  wired into tests, follows the skip-if-absent tool pattern with an
  allowlist entry.
- Cross-platform CI: the new code must build on linux, macOS, and
  windows (no `std::os::unix` in the emission path; FICLONE-style
  object writes are a Linux optimization we do not need — objects
  are written plainly).
- Tests stay memory-backed.
- Conventional commits, one behavior per commit, tests pin every
  new behavior. Nothing under `.superpowers/` is committed except
  via the archive rule (the briefs are ignored scratch).

## Task breakdown (wave one)

- **T1 — Detection and the image contract.** Extend
  `naedoko_oci_image::detect` with `Backend::ComposefsNative`:
  marker `/usr/lib/composefs/setup-root-conf.toml` present, no
  `prepare-root.conf`, no repo config. Re-examine the
  `ComposefsWithoutRepo` error (that shape may now be a native
  image, not an error). Verify in-task where the precomputed digest
  lives in a real image (config label, setup-root-conf.toml, or UKI
  addon) and read it. Tests: detection fixtures for all four
  backends; the digest-metadata reader with a synthetic fixture.
- **T2 — fs-verity Merkle and digest computation (pure Rust).** A
  new module (in `naedoko-erofs` or a sibling crate, decided at
  implementation) implementing the userspace SHA-512 fs-verity
  Merkle per the fsverity spec; the `v1-sha512-12:<hex>` karg form;
  the digest-carrying metacopy payload. Cross-check against
  composefs-rs's published digest_stability goldens and, where
  available, the `dumpfile` output as a skip-if-absent oracle test.
  Pin our own golden digests.
- **T3 — The repository writer.** `/sysroot/composefs` layout:
  `meta.json`, `objects/<2>/<126>` content-addressed store, the
  EROFS image placement under `images/`, the staged-deployment
  marker; deployments at `/sysroot/state/deploy/<id>/{etc,var}` and
  the `.origin` file (format verified against bootc's tmt test
  expectations). Objects carry fs-verity digests per the contract.
  Tests: layout fixtures, digest-keyed object addressing, hard
  errors on mismatch.
- **T4 — The pipeline mode.** Branch at the three dispatch sites
  (store load vs synthesis, repo staging, deployment build): the
  native mode flattens layers directly (the repoless flatten
  machinery), builds the deployment tree, emits the composefs image
  via the first-party emitter into the repository, verifies the
  digest (ruling 2), and writes the native boot tail: BLS entries
  with `composefs.digest=` kargs, no `ostree=` karg, no refs, no
  ostree `.origin` refspec. Reuse: `/etc` seeding, var setup,
  kernel sync, ESP build, rootfs emission, seed injection (re-path
  `deploy_prefix`). SELinux labeling for the new skeleton. The
  native staging line (ruling 6) with its own pin.
- **T5 — Oracles and fixtures.** A synthetic composefs-native
  subject fixture built with our own toolchain (image marker +
  precomputed digest so the built-in oracle exercises);
  `fsck.erofs` on the emitted blob (carve + fsck, as today);
  composefs-rs `dumpfile` cross-check as a skip-if-absent gate;
  the full-disk compose pin for a native fixture; e2e env-gated
  layout assertions.
- **T6 — CI and docs.** New workflow cells (own sed/grep forms for
  the native staging line; offline oracles in wave one);
  `architecture.md` gains the mode section; a
  `docs/composefs-native.md` reference (the contract, the kargs,
  the layout); `docs/composefs-support.md` is corrected or folded
  (the research flagged it as superseded and partly inaccurate).
- **T7 — Records.** Roadmap record; the 6b-era disposition note
  amended with the ruling-1 rationale.

## Out of scope (follow-ups)

- UKI/sealed boot (systemd-stub, PCR 12, ukify).
- V2/Epoch2 extended-inode emission (legacy; permanently out of
  scope per the owner ruling).
- A QEMU boot cell for the native mode (needs a subject initramfs
  with the `51bootc` dracut module; reassess when a registry image
  adopts the backend or the fixture grows dracut).
- Switching the `.ostree.cfs` emission to any external tool.

## Verification and exit

- Full gate set on the tip; the fuzz-build gate; zizmor if
  workflows change.
- Existing modes: every existing pin and the full suite green.
- Native mode: detection tests, Merkle/digest goldens, the
  digest-mismatch hard error, repository layout fixtures,
  fsck.erofs on the blob, the native full-disk pin, and the new
  staging-line pin all green.

## Open items to verify in-task (not blockers)

- The exact deployment-id semantics (`<id>` naming: image ID?
  digest?) and the `.origin` format for the native backend.
- Where the precomputed digest lives in the image (ruling 2's
  reader) — confirm against a real `bootc container
  compute-composefs-digest` output.
- Whether `streams/` is required on our disks (it is the OCI
  splitstream area; our offline layout may not need it — verify
  against bootc's tmt test's mounted expectations).
- The kernel/module floor for the boot gate (erofs + overlay +
  metacopy support) — relevant only to the follow-up boot cell.

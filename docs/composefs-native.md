# Composefs-native format reference

This document describes the disk format that naedoko emits for
composefs-native bootc images. It records the upstream contract,
the on-disk layout, and the citations the implementation relies on.

Upstream is `bootc` (`github.com/bootc-dev/bootc`, formerly
`containers/bootc`) and `composefs-rs`
(`github.com/composefs/composefs-rs`). The mode has been stable
since bootc v1.16.0. See `bootc-composefs(7)` and the
`bootc_composefs` module in the bootc tree for the canonical account.

Naedoko's emitter follows the first-party pattern: it produces
V1-format-compatible, fsck.erofs-verified EROFS images (lineage:
`mkcomposefs --min-version=1` V1 format), uses composefs-rs as a
skip-if-absent oracle, and does not link against it. V1 is the only
format emitted; see below for the rationale.

## Detection

The pipeline detects the backend from tar headers only, without
extracting layer content. The rules match
`internal/backend/detect.go` in the Go anchor.

- Presence of `sysroot/ostree/repo/config` classifies as ostree.
- Presence of a composefs artifact (`.ostree.cfs`,
  `*.cfs`/`*.composefs` at a known path) together with a repo config
  classifies as composefs (EROFS image backed by the OSTree repository).
- A composefs artifact without a repo config is an error
  (`ComposefsWithoutRepo`), not a native image.
- The native marker `usr/lib/composefs/setup-root-conf.toml` with no
  repo config, no `prepare-root.conf` (`usr/lib/ostree/prepare-root.conf`
  or `etc/ostree/prepare-root.conf`), and no composefs artifact
  classifies as `ComposefsNative`. The marker may be empty; its
  presence is the signal, and `setup-root-conf.toml` is what bootc
  checks (`bootc_composefs`).
- Presence of `usr/bin/bootc`, `usr/libexec/bootc`, or
  `usr/lib/bootc/install/` without a repo and without the native
  marker classifies as `Repoless` (the image carries no pre-materialized
  repository; the pipeline synthesizes objects from the flattened
  container filesystem with OCI semantics and labels them with the
  image's own SELinux policy).

## Partition layout

Composefs-native disks have three GPT partitions in the BLS flavor and two in the UKI flavor. Ostree, composefs and repoless disks keep two. The layout matches bootc-image-builder at `osbuild/image-builder data/distrodefs/bootc-generic/imagetypes.yaml` and the first-party GPT writer at `crates/naedoko-gpt/src/lib.rs:1-10`.

- ESP at LBA 2048, 512 MiB for BLS and 1 GiB for UKI, FAT32, GPT name `EFI System Partition`, type GUID `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` (`crates/naedoko-gpt/src/lib.rs:20-27`, `crates/naedoko-gpt/src/lib.rs:32`, `crates/naedoko-gpt/src/lib.rs:42-46`). Firmware boots from this partition. The running system mounts it at `/boot/efi` when needed. The UKI flavor uses 1 GiB to hold the UKI plus bootc's staged upgrade UKIs; BLS keeps 512 MiB.
- Boot at LBA 1050624, 1 GiB, ext4, volume label `boot`, GPT name `boot`, type GUID `0FC63DAF-8483-4772-8E79-3D69D8477DE4` (`crates/naedoko-gpt/src/lib.rs:25-27`, `crates/naedoko-gpt/src/lib.rs:38`, `crates/naedoko-gpt/src/lib.rs:48-52`, `crates/naedoko-gpt/src/lib.rs:192-200`). The pipeline formats it as ext4 with volume name `boot` (`crates/naedoko/src/pipeline/emit.rs:629-636`, `crates/naedoko/src/pipeline/emit.rs:605-614`). `crates/naedoko-gpt/src/lib.rs:155-165` places the boot partition at `ESP_START_LBA + ESP_SIZE_SECTORS` and the root after it, and `crates/naedoko/src/pipeline/disk.rs:207-212` sizes the root as total minus ESP and boot.
- Root at LBA 3147776, rest of the disk minus the 33-sector backup region, ext4 or XFS, GPT name `root` (`crates/naedoko-gpt/src/lib.rs:201-209`). It holds the composefs repository and deployment state.

UKI disks have no boot partition (`crates/naedoko-gpt/src/lib.rs:25-27` `ESP_SIZE_SECTORS_UKI`, `crates/naedoko/src/pipeline/disk.rs:216-227` `root_partition_bytes_uki`). The ESP is 1 GiB and the root fills the remainder minus the 33-sector backup region. The digest gate verifies the UKI's embedded `composefs.digest=v1-sha512-12:<hex>` against the staged image; absence, mismatch, or insecure `?` form hard-fails the build. Accepted divergences from bootc's `bootctl install`: the loader entry uses the `linux` key (upstream writes `efi`/`uki` per systemd version; sd-boot accepts `linux` on all versions), single-alias LFN (one UKI per build; `NameCollision` fails closed), `kargs.d` is not applied to the UKI cmdline (the image author bakes it), `systemd.machine_id` karg injection is skipped for UKI disks (`crates/naedoko/src/pipeline/mod.rs:505` gates it on `BootFlavor::Bls`; the booted machine-id comes from `/var` only, not the cmdline), and the `bootctl` ESP file set naedoko deliberately skips (random-seed and similar are runtime state). Boot verification on hardware is the owner's KVM test (systemd-boot plus UKI plus GPT auto-discovery).

The labeled boot partition satisfies the FCOS-family `coreos-boot-mount-generator`. That generator waits up to 90 seconds for `/dev/disk/by-label/boot` when the image has no `/etc/fstab` entry for `/boot`. The 1 GiB ext4 partition with label `boot` provides the device the generator expects.

## Repository layout at `/composefs` (physical disk) / `/sysroot/composefs` (running system)

The native mode writes no `/ostree` repository tree. On the physical disk the root partition holds `/composefs` with mode 0700 at its own root and `/state` alongside it, while the boot partition holds the boot content described below. The boot partition is separate, so the physical view has three partitions but the repository and deployment state remain on the root partition. After boot the initramfs mounts the root partition at `/sysroot` and opens `composefs` and `state/deploy` relative to that mount (`bootc-src/crates/initramfs/src/lib.rs` `open_upgrade(sysroot_fd, "composefs")` and `open_dir(&sysroot, "state/deploy")`). Systemd then mounts the boot partition at `/boot` from the `systemd.mount-extra` karg in the BLS entry (`crates/naedoko/src/pipeline/boot.rs:681-697`, `crates/naedoko/src/pipeline/mod.rs:420`). The TMT mounted checks therefore assert `$MNT/composefs` and `$MNT/state/deploy` on the mounted root. The running system sees `/boot` as the mounted boot partition, while `/sysroot` still contains `composefs` and `state`.

### `meta.json`

`meta.json` is a pretty-printed JSON object with a trailing newline.
It is hand-rolled without `serde_json` to pin exact bytes.

```json
{
  "version": 1,
  "algorithm": "fsverity-sha512-12",
  "features": {
    "compatible": [],
    "read-only-compatible": [
      "v1_erofs"
    ]
  },
  "erofs_formats": {
    "default": 1,
    "extra": [
      2
    ]
  }
}
```

Field meanings, with citations to the composefs-rs source:

- `version` is 1 (`cfsrs-src/crates/composefs/src/repository.rs:341-475`,
  `RepoMetadata`).
- `algorithm` is `fsverity-sha512-12`
  (`hashvalue.rs:226-364`, `Algorithm::SHA512` display). The `-12`
  is `log2` of the 4096-byte block size, not a hash truncation length.
  Digests are the full 64-byte SHA-512 value.
- `features.read-only-compatible` contains `v1_erofs`, the format family
  for V1 images. `compatible` is empty.
- `erofs_formats.default` is 1 (V1) and `extra` contains 2. The extra
  entry declares dual-format capability so that a V2-aware reader
  accepts the repository; the emitted images remain V1.

The file is labeled `system_u:object_r:usr_t:s0` through the seed's
static SELinux pass, the same path that labels the rest of the
repository skeleton.

### `objects/<2>/<126>`

Every file payload is content-addressed by its SHA-512 fs-verity digest.
The store path is `objects/<2-hex>/<126-hex>`, where the first two hex
chars are the high byte of the digest and the remainder are the
remaining 126 hex chars of the 128-char lower-case hex encoding.

```
objects/ab/cdef...   # 126 chars after the shard prefix
```

From `hashvalue.rs:104-117`
(`to_object_pathname = "{:02x}/{}", b[0], hex::encode(&b[1..])`).
Files are written plainly, without FICLONE or reflink: the store is a
Linux optimization we do not need, and plain writes keep the emission
cross-platform.

The per-file digest is the fs-verity Merkle over the raw file bytes.
The Merkle is implemented in pure Rust (`sha2` crate) following the
linux fsverity specification; the same hasher is used for image digests.
The implementation lives in `crates/naedoko-erofs/src/fsverity.rs`.

### `images/<128-hex>`

The composefs EROFS image is not copied into `images/`. The entry is a
symlink whose target points at the corresponding object store entry:

```
images/<128-hex> -> ../objects/<2>/<126>
```

From `repository.rs:2960-2975`
(`write_image`: `images/<hex>` symlink to `../objects/<2>/<126>`).
The symlink-relative computation follows `repository.rs:3182-3217`
(`symlink_impl`).

The image itself is the EROFS filesystem emitted by the first-party
writer in `crates/naedoko-erofs`. Its on-disk details are documented in
`docs/erofs.md`.

### `streams/`

The composefs-rs repository format includes a `streams/` subtree for
OCI splitstream content (`repository_format.rs:196-377`,
`repository.rs:44-377`). Bootc writes it when it needs OCI splitstreams;
the offline disk does not need it. Bootc only reads `streams/` when
resolving OCI manifests via splitstream GC roots, and the offline disk
has no OCI registry to pull. The TMT expectations in
`bootc-src/crates/lib/src/testutils.rs:93-113` assert only
`composefs/images/` and `state/deploy/`, never `streams/`.

Naedoko never creates `streams/` on the emitted disk.

## Deployment state at `/state/deploy/<id>/` (physical) / `/sysroot/state/deploy/<id>/` (running)

Each deployment directory is named after the image digest, the 128-hex
fs-verity digest of the EROFS image itself:

```
state/deploy/<128-hex>/           # physical disk root
  etc/                    # populated from the image's /usr/etc
  var -> ../../os/default/var
  <128-hex>.origin         # INI with [origin], [boot], [image]
```

Citations: deployment id is `id.to_hex()` where `id: Sha512HashValue`
is the composefs image digest
(`bootc-src/crates/lib/src/bootc_composefs/update.rs:203,252,305,382,486`,
`write_composefs_state` in `state.rs:258-336`).

On composefs systems the physical storage location is `/composefs/bootc/storage` at the disk root (`/sysroot/composefs/bootc/storage` after mount) with a compat symlink at `/ostree/bootc -> ../composefs/bootc` (`bootc-src/crates/lib/src/podstorage.rs:7-10`, `store/mod.rs:195-234`). The offline disk reproduces that layout.

The shared mutable state lives at `state/os/default/var` on the physical disk (`/sysroot/state/os/default/var` after mount), a
single `var` that the deployment's `var` symlink points at. The pipeline
creates the parent directories `state`, `state/deploy`,
`state/os`, `state/os/default` at the disk root idempotently before staging entries.

### `.origin`

The `.origin` file carries three INI sections:

```ini
[origin]
container-image-reference=ostree-unverified-image:docker://quay.io/example/os:latest
bootc-source-image=  # omitted on fresh offline installs — source and target refs equal
[boot]
boot_type = bls
digest = sha256:<hex>
[image]
manifest_digest = sha256:<hex>
```

Citations: `[origin]` and `container-image-reference` from
`state.rs:258-336`; omitting `bootc-source-image` when source equals
target from `state.rs:305-310`; `digest` is SHA-256 over the
vmlinuz plus initramfs bytes (the kernel payload naedoko syncs into
`/boot/bootc_composefs-<id>/`).

No `/run/composefs/staged-deployment` marker is written to the disk.
It is a transient in `/run` (`composefs_consts.rs:2-4`,
`COMPOSEFS_TRANSIENT_STATE_DIR = "/run/composefs"`,
`COMPOSEFS_STAGED_DEPLOYMENT_FNAME = "staged-deployment"`), created at
staging time in `state.rs:339-351` and read by `status.rs:965-1007` at
boot.

### Boot partition layout and `/boot` mount

The pipeline stages the boot content in the in-memory tree under `/boot`, then splits it into a separate boot tree before emission (`crates/naedoko/src/pipeline/mod.rs:477-481` via `crates/naedoko-stage/src/lib.rs` `split_off`). The boot tree becomes the 1 GiB ext4 boot filesystem (`crates/naedoko/src/pipeline/mod.rs:502-510`, `crates/naedoko/src/pipeline/emit.rs:605-614`), and the root tree keeps an empty `/boot` directory as the mountpoint. The root filesystem therefore has `/boot` present but no children.

On the boot partition the layout is

```
/loader/entries/composefs-0.conf               # BLS entry
/loader.0/entries/composefs-0.conf             # compat copy for seed injection
/bootc_composefs-<id>/vmlinuz-<kver>
/bootc_composefs-<id>/initramfs-<kver>.img
/bootc_composefs-<id>/.vmlinuz-<kver>.hmac     # when present
/bootc_composefs-<id>/dtb                      # when present
/grub2/grub.cfg
/grub2/bootuuid.cfg
/grub2/grubenv
/efi                   # ESP mountpoint (running: /boot/efi)
```

The compat copy at `loader.0` exists because seed injection writes via `loader.0` for ostree modes. Native writes both paths so the seed step can inject machine-id kargs before the split lands in the boot tree (`crates/naedoko/src/pipeline/mod.rs:420`, `crates/naedoko/src/pipeline/boot.rs:726-740`).

BLS `linux`, `initrd` and `fdtdir` paths are boot-partition-relative and have no `/boot` prefix

```
linux /bootc_composefs-<id>/vmlinuz-<kver>
initrd /bootc_composefs-<id>/initramfs-<kver>.img
fdtdir /bootc_composefs-<id>/dtb
```

(`crates/naedoko/src/pipeline/boot.rs:778-784`). The boot filesystem is mounted at `/boot`, so these paths resolve from its root. The ostree BLS form keeps `/boot/ostree/...` and is unchanged (`crates/naedoko/src/pipeline/boot.rs:246`).

`grub2/bootuuid.cfg` on the boot partition carries the boot filesystem UUID

```
set BOOT_UUID="<bootfs-uuid>"
```

(`crates/naedoko/src/pipeline/boot.rs:820-822`). The ESP copy at `EFI/fedora/bootuuid.cfg` carries the same value for native, while ostree modes carry the root filesystem UUID (`crates/naedoko/src/pipeline/mod.rs:493-497`, `crates/naedoko/src/pipeline/emit.rs:498-501`). The ESP grub stub at `EFI/fedora/grub.cfg` first tries `search --fs-uuid` with that `BOOT_UUID`, and falls back to `search --label boot` (`crates/naedoko/src/pipeline/emit.rs:457`). The fallback now matches the labeled boot partition.

## Digest forms and kernel arguments

Two digest values circulate:

- The per-object digest: fs-verity SHA-512 of each file's raw bytes,
  stored as the object address and carried in the EROFS metacopy
  payload (`trusted.overlay.metacopy` + `trusted.overlay.redirect`).
- The image digest: fs-verity SHA-512 of the raw EROFS image bytes,
  used as the deployment id and the boot karg.

The verification rule is that the staged image digest must match the
precomputed digest the image ships. When the image label
`containers.composefs.digest` is present the pipeline verifies against
it; when absent it computes the digest at staging time. A mismatch is a
hard error and the build fails.

A sealed UKI is a second seal of the same digest. Detection records the
first non-addon `/boot/EFI/Linux/*.efi` (bootc `find_uki_path`
semantics, `crates/lib/src/kernel.rs`) only for the composefs-native
backend, so non-native backends never see a UKI. The pipeline reads the
UKI from the flattened tree before `/boot` is emptied and requires its
`.cmdline` to carry `composefs.digest=v1-sha512-12:<128-hex>` matching
the staged image. The legacy `composefs=<hex>` form is read but not
verified (bootc embeds both for legacy clients). A missing digest, a
mismatch, or a `?`-prefixed insecure digest is a hard error; the
computed digest stays the deployment id. The boot label and version
come from the UKI's `.osrel` section.

Acceptance forms for the precomputed value in
`crates/naedoko-oci-image/src/composefs_digest.rs`:

- Bare `128-hex` (lower or mixed case, normalized to lower).
- Karg form `v1-sha512-12:<128-hex>` or `v2-sha512-12:<128-hex>`,
  with optional leading `?` for insecure (verity-optional) mode.
- Legacy label `composefs.digest` is also accepted.

Citations: `hashvalue.rs:1-200` for `FsVerityHashValue`, `Sha512HashValue`,
`to_hex`, `to_object_pathname`; `hashvalue.rs:202-364` for
`Algorithm::SHA512` (`Display = "fsverity-sha512-12"`);
`repository.rs:2965` for `images/{id.to_hex()}`;
`composefs-boot/src/cmdline.rs:1-345` for `KARG_V2`,
`KARG_COMPOSEFS_DIGEST`, `ComposefsCmdline::V1/V2`, `verity_suffix()` and
the `?` insecure prefix rule (`cmdline.rs:148-198`).

The boot karg is the V1 form:

```
composefs.digest=v1-sha512-12:<128-hex>
```

V2 uses `composefs=<hex>`. Naedoko emits V1 only.

The full BLS `options` line for native is

```
root=UUID=<uuid> rw [<kargs.d entries>] composefs.digest=v1-sha512-12:<hex> systemd.mount-extra=UUID=<boot-uuid>:/boot:ext4:ro [console=tty0 console=ttyS0,115200n8]
```

The `systemd.mount-extra` karg is appended after the digest karg and before the console pair, mirroring `bootc bootc_composefs/boot.rs:849-863` (`crates/naedoko/src/pipeline/boot.rs:681-697`). At boot systemd mounts `UUID=<boot-uuid>` at `/boot` as ext4 read-only.

Image kargs come from `usr/lib/bootc/kargs.d/*.toml` (sorted by
filename, filtered by `match-architectures` when present), inserted
after `root=UUID=... rw` and before the digest karg per
`bootc-src/crates/lib/src/bootc_kargs.rs:110-126` and
`boot.rs:841-847`. The console pair is appended on x86_64 (when
`arch == "amd64"` or `kver` ends with `.x86_64`).

No `ostree=` karg is emitted. The `ostree=` line belongs to the
ostree/composefs deployment modes and is absent here.

## V1-only stance

Naedoko emits only V1 (byte-identical to `mkcomposefs --min-version=1`,
the padded EROFS layout for pre-6.12 kernels). V2 and Epoch2
(composefs-rs's extended-inode legacy) are out of scope and are
intentionally not emitted, per the plan's ruling 3. They remain
upstream only as a fallback. `meta.json` still declares
`erofs_formats` with `extra=[2]` so that a V2-aware reader accepts the
repository; the images on the disk are V1.

Verification relies on `fsck.erofs` against the carved image bytes
(from `objects/<2>/<126>` via the `images/<128>` symlink) and on
golden-vector pins (empty, `hello world`, `kernel-data`,
`initramfs-data` object digests; `simple hello` and `empty root` image
digests). The oracle follows in
`crates/naedoko-erofs/src/fsverity.rs` and `crates/naedoko/tests`.

## Digest parity with composefs-oci

Naedoko's composefs image is byte-identical to `composefs-oci` 0.10.0's
`mkfs_erofs_versioned(V1)`. The wave that closed this gap is documented in
`docs/composefs-parity.md`, which records the dumpfile comparison plane,
the transform and labeling rules, and the EROFS serialization contract. The
parity fixture in `crates/naedoko/tests/pipeline_native.rs` builds a
synthetic tree with real mtimes, hardlinks, symlinks, inline and external
files, capability xattrs, and a multi-block directory, then asserts byte
equality against the `composefs-ctl` 0.10.0 container oracle.

## What is still `docs/erofs.md`

The on-disk EROFS format (superblock, inode layouts, dirents, xattr
ibody, whiteout stubs, chunk-based layout, divergence notes) continues
to live in `docs/erofs.md`. The `ComposefsHeader`, metacopy and
whiteout family there are the same structures referenced here; this
document adds only the native dispatch sites and the repository shape.

## Relationship to `docs/composefs-support.md`

`docs/composefs-support.md` is kept as a pointer to this document. It
was correct at the time of writing for the go-diskfs era and now
records the disposition: the planned parser there is superseded by the
first-party emitter described above, and the format facts there drift
from the current V1 oracle-pinned emission. This note stays so that
links from older commits still direct readers to the current reference.

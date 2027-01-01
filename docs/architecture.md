# Architecture

> Status: the Rust workspace under `crates/` is the sole implementation.

## Design philosophy

1. Reliability over features — simple, well-understood operations.
2. Transparency over magic — each stage is a separate crate with no
   hidden state.
3. CI-native — unprivileged operation; no root, no loop devices.
4. Offline — no network access to the image under construction; no
   running the image's installer.

## How it works

No mode flag — the backend is detected from the image headers and the
command line stays image plus output:

- `ostree`, `composefs`, and `repoless` images follow the original
  path: resolve the `sysroot/ostree` objects or synthesize them from the
  flattened container filesystem, walk the commit closure, and stage
  the deployment.
- `composefs-native` images (marker
  `usr/lib/composefs/setup-root-conf.toml`, no `prepare-root.conf`,
  no `ostree/repo` config — `crates/naedoko-oci-image/src/detect.rs`)
  take the native path described below.

Classic and repoless path:

```
resolve image → extract only sysroot/ostree/** → compute the commit
closure → prune the repo → build the sysroot tree in memory → ESP from
in-image shim/GRUB2 → GPT + sparse qcow2
```

```
OCI image ref  (docker://..., oci://..., ./extracted-dir, ./archive.tar)
        │
        ▼  crates/naedoko-oci-image — docker-save / OCI layout resolution
Container layers (tarballs) — only sysroot/ostree/** is kept
        │
        ▼  crates/naedoko-ostree + crates/naedoko-gvariant — GVariant decoder
OSTree object store: commit / dirtree / dirmeta / .file / .file-xattrs-link
        │
        ▼  crates/naedoko-ostree — transitive closure from all commits
Repository pruned to the commit closure (43,745 objects for a Fedora 45
reference; the .file-xattrs-link objects never ship — the repository is
mode=bare, so the xattrs sit on the .file objects themselves)
        │
        ▼  crates/naedoko (pipeline) + crates/naedoko-stage
In-memory sysroot tree:
  - repository objects written once, deployment hardlinks to them
  - kernel/initramfs/.hmac/dtb synced into /boot, BLS entries, boot symlinks
  - /etc seeded from /usr/etc; stateroot /var populated
  - .origin + .bootc-aleph.json + boot.0->boot.0.1 + refs
        │
        ├──────────────────┐
        ▼                  ▼
crates/naedoko-fat (FAT32)   crates/naedoko-ext4 or crates/naedoko-xfs
ESP (shim/GRUB2 from          (first-party writers)
in-image payloads)            - GPT via crates/naedoko-gpt + gptman
                              - SELinux contexts at file-creation time
                              - ibody/shortform xattrs, hardlinks, lost+found, zero mtimes
        │                  │
        └────────┬─────────┘
                 ▼
         GPT + sparse qcow2 via crates/naedoko-qcow2
         (ESP 512 MiB at 1 MiB + Linux-root)
```

The sysroot layout matches a stock OSTree/bootc installation: `/boot`
(ESP mountpoint, BLS entries, GRUB2), `/ostree/repo` (bare, hardlinked
into the deployment), `/ostree/deploy/...` (the deployment plus `.origin`),
and `/ostree/boot.0 -> boot.0.1`. The kernel command line carries the
stock parameters (`root=UUID=... rw ostree=/ostree/boot.0/default/<commit>/0`);
composefs engagement is determined by the emitted `.ostree.cfs` and the
initrd's `prepare-root.conf`. The native layout is different — see the
composefs-native mode section below.

## Crate map

All crates live under `crates/`. Each has a one-line role taken from its
`src/lib.rs` documentation.

| Crate | Role |
|-------|------|
| `naedoko` | Binary crate — CLI parsing in `src/cli.rs`, pipeline orchestration in `src/pipeline/`, version in `src/lib.rs` |
| `naedoko-oci-image` | Image input resolution — docker-save directories and archives, OCI layouts, registry refs through podman/docker |
| `naedoko-ostree` | OSTree object-store reader — decompression, GVariant objects, tree walk, closure, layer loading, commit selection, container filesystem flattening and object synthesis |
| `naedoko-gvariant` | GVariant type-string parser and value decoder |
| `naedoko-stage` | In-memory sysroot tree used to assemble the bootc sysroot without touching the host filesystem |
| `naedoko-selinux` | SELinux `selabel_file` port — `file_contexts` parsing and label lookup |
| `naedoko-seed` | Seed manifest loader for machine identity |
| `naedoko-ext4` | First-party ext4 reader and writer |
| `naedoko-xfs` | First-party XFS writer and verifier |
| `naedoko-erofs` | EROFS/composefs format — on-disk types, emitter, and reader |
| `naedoko-fat` | FAT32 writer for the ESP |
| `naedoko-gpt` | GPT partition writer |
| `naedoko-qcow2` | qcow2 writer and reader |
| `naedoko-block` | Block-device abstraction over a sparse host file |
| `naedoko-block-core` | `BlockDevice` trait shared by `naedoko-block` and `naedoko-testutil` |
| `naedoko-util` | Shared helpers — hex policies, path checks |
| `naedoko-testutil` | Memory-backed block device and test fixtures for tests and fuzz targets |
| `naedoko-compose-tests` | Disk composition integration tests |

## Pipeline stages

| Stage | Crate | Status |
|-------|-------|--------|
| Decompress OSTree objects | `naedoko-ostree` (LZMA/zlib/raw) | Done, tested |
| GVariant decode | `naedoko-gvariant` / `naedoko-ostree` | Done, golden-tested |
| Commit/dirtree/dirmeta/xattrs-link parse | `naedoko-ostree` | Done, golden-tested |
| Tree-walk engine | `naedoko-ostree` | Done, tested |
| Closure computation | `naedoko-ostree` (union of all commits) | Done, tested |
| Image layer loading | `naedoko-ostree` | Done, tested |
| Image resolution | `naedoko-oci-image` | Done, tested |
| Container filesystem flattening | `naedoko-ostree` (repoless path) | Done, tested |
| SELinux labeling | `naedoko-selinux` | Done, tested |
| Seed manifest | `naedoko-seed` | Done, tested |
| In-memory tree | `naedoko-stage` | Done, tested |
| ext4 creation | `naedoko-ext4` (first-party writer, see `docs/ext4-writer.md`) | Done |
| XFS creation | `naedoko-xfs` (first-party writer, `--filesystem=xfs`) | Done — boots to `fedora login:`, `xfs_repair -n` clean |
| ESP (FAT32) | `naedoko-fat` (shim/GRUB2 from the image) | Done |
| GPT assembly | `naedoko-gpt` + `naedoko-block` | Done |
| qcow2 container | `naedoko-qcow2` (v2, big-endian, sparse) | Done — `qemu-img check` clean |
| Composefs backend | `naedoko-erofs` (`.ostree.cfs` next to classic deployment) | Done — boots; engagement signalled by the erofs line |
| Btrfs root | descoped | Not supported — `--filesystem=btrfs` fails loudly |

## Container image structure (observed)

A `podman save` archive (for example Fedora bootc 45) looks like:

```
manifest.json                # per-image: Config, RepoTags, Layers[]
<hash>.tar                   # one tar per layer, in order
<hash>.json                  # image config (architecture, labels, history)
```

Each layer tar carries the OSTree objects under `sysroot/ostree/repo/objects/`:

```
sysroot/ostree/repo/
├── config
├── objects/
│   ├── 00/0a/0ab2...  (.file, .file-xattrs-link, .dirtree, .dirmeta, .commit)
│   └── ...
```

Only `sysroot/ostree/` from the layers is kept; the rest of the image is
deliberately discarded. Real rootfs paths (for example
`usr/lib/modules/.../dtbs/...`) appear as tar hardlinks to the
corresponding `.file` object — their content is delivered through the
object, never as a copy at the rootfs path.

For repository-less bootc images (ucore and similar), the layers carry
no `sysroot/ostree/repo/config`. The pipeline flattens the container
filesystem with OCI semantics, labels it with the image's own SELinux
policy, synthesizes the OSTree objects, and then follows the same path.

## OSTree object model (bare-split-xattrs mode)

Commit — GVariant: `(a{sv}aya(say)sstayay)`

```
[0] a{sv}    metadata dict (e.g. version, ostree.linux, ostree.commit)
[1] ay       parent commit hash (32 bytes; empty for initial commits)
[2] a(say)   related modules
[3] s        subject
[4] s        body
[5] t (BE)   timestamp, big-endian int64
[6] ay       root tree hash (32 bytes)
[7] ay       root dirmeta hash (32 bytes)
```

Dirmeta — GVariant: `(uuua(ayay))` — uid, gid, mode (BE uint32), xattrs.
Dirtree — GVariant: `(a(say)a(sayay))` — files (name plus sha256),
directories (name plus tree/dirmeta hashes).
File — raw bytes (no header). File-xattrs-link — GVariant `a(ayay)`.

Integer payloads are big-endian — dirmeta mode/uid/gid and the commit
timestamp are stored big-endian inside GVariant even though the generic
GVariant format uses little-endian.

## QCOW2 writer layout

`crates/naedoko-qcow2` writes a v2 (compat 0.10) qcow2 container:

```
[cluster 0]      72-byte header (big-endian), zero-padded
[cluster 1]      refcount table — 8-byte BE offsets to refcount blocks
[cluster 2]      refcount block — 16-bit BE refcount per cluster
[cluster 3]      L1 table — one 8-byte entry per L1 slot (bit 63 = copied)
[..]             L2 tables — clusterSize/8 entries each (bit 63 = copied)
[..]             data region — virtualSize bytes, tail cluster zero-padded
```

Images use no backing file, no compression, and no encryption. `qemu-img
check` reports no errors. The conversion from raw to qcow2 is sparse —
unwritten clusters are not allocated.

## Partition layout

Protective MBR plus GPT. For ostree, composefs and repoless images there are two partitions. Partition 1 is the ESP, FAT32, 512 MiB, `EFI System Partition` label, starts at 1 MiB. Partition 2 is the Linux root, ext4 or XFS, remainder of the disk, `root` label (`crates/naedoko-gpt/src/lib.rs:20-23`, `crates/naedoko-gpt/src/lib.rs:155-178` when no boot partition is present).

For composefs-native there are three partitions. Partition 1 is the ESP as above. Partition 2 is the boot partition, 1 GiB, ext4, volume label `boot`, GPT name `boot`, type GUID `0FC63DAF-8483-4772-8E79-3D69D8477DE4`, starts at 1 MiB + 512 MiB (`crates/naedoko-gpt/src/lib.rs:25-27`, `crates/naedoko-gpt/src/lib.rs:38`, `crates/naedoko-gpt/src/lib.rs:48-52`, `crates/naedoko-gpt/src/lib.rs:192-200`). Partition 3 is the root, ext4 or XFS, remainder minus the 33-sector backup region, `root` label (`crates/naedoko-gpt/src/lib.rs:201-209`). The bare filesystem sits at the partition offset. The filesystem UUIDs are recorded in the BLS entry (`options root=UUID=...` plus `systemd.mount-extra` for the boot mount on native).

The dedicated boot partition exists because FCOS-family images include `coreos-boot-mount-generator`. That generator waits for `/dev/disk/by-label/boot` when no `/etc/fstab` entry for `/boot` exists. The labeled boot partition matches the bootc-image-builder layout and removes the 90-second wait.

## Filesystem

The ext4 image is written by `crates/naedoko-ext4`. All files are
created with SELinux contexts at file-creation time (ibody xattrs; no
post-pass). For ostree and repoless images every inode carries mtime
zero (ostree's reproducible-build convention). For composefs-native
images the stage tree's `Node` carries the tar mtime (seconds and
nanoseconds) and the native transforms normalize emptied toplevels to
`/usr`'s mtime; the EROFS writer then emits compact or extended inodes
accordingly. See `crates/naedoko-stage/src/lib.rs` `Node` and
`crates/naedoko/src/pipeline/store.rs` `native_commit_tree`. Directories
are 0755 unless the commit says otherwise, and the deployment is
hardlinked into the repository (shared inodes equal the BIB-reachable
count). `lost+found` exists at inode 11.

The XFS image is written by `crates/naedoko-xfs` with a single
allocation group, 4 KiB blocks, and CRC32C on every metadata block.

## Boot content

The deployment tree is staged from the commit walk and the repository
objects:

- The committed tree becomes the deployment, with hardlinks into the
  repository for payload files. `/etc` is seeded from `/usr/etc` on
  first deployment. The stateroot `/var` is populated; the deployment's
  own `/var` stays empty for ostree to mount.
- The kernel, initramfs, `.hmac`, and device-tree blobs are synced
  from the deployment into `/boot`.
- BLS entries are written under `/boot/loader/entries/` with the
  `root=UUID=...` and `ostree=` parameters. `/boot/loader` is a
  symlink to `loader.0` as rpm-ostree requires.
- `.origin` carries the container image reference as an
  `ostree-unverified-registry` refspec. `.bootc-aleph.json` records the
  image digest and config. `refs/heads/default` and the
  `ostree/container/blob/` and `ostree/container/image/` refs point at
  the deployment commit so `bootc upgrade` and `bootc switch` resolve.
- The ESP is assembled from the shim and GRUB2 payloads found under
  `/usr/lib/efi` in the image, or from systemd-boot under
  `/usr/lib/systemd/boot/efi` for UKI images. `crates/naedoko-fat`
  writes a FAT32 image with LFN long-name support for the UKI's
  `bootc_composefs-<hex>.efi` name; the ESP layout matches what
  `bootc install` produces. GRUB config carries the `load_video`
  definition required on x86_64 and the BLS `blscfg` include.
- Composefs images carry `.ostree.cfs` (an EROFS image of the deployment)
  next to `.origin`. The composefs header at offset 0 and the chunk-based
  file layout are described in `docs/erofs.md`.

## Sysroot layout

The produced sysroot matches a stock OSTree/bootc installation:

```
/boot/                          # BLS entries, GRUB2, kernel/initramfs
/ostree/repo/                   # bare repository, hardlinked into deployment
/ostree/deploy/default/deploy/<commit>.0/  # deployment + .origin + .ostree.cfs
/ostree/boot.0 -> boot.0.1     # boot symlink chain
```

The system repository config is `mode=bare` with `bootloader=none` and
`bootprefix=true` so that `ostree admin deploy` and libostree's BLS
staging do not break on the composefs layout.

## Error handling

- Image resolution rejects absolute paths and `..` components; only
  regular files and directories are extracted.
- Object loading fails fast on manifest or layer errors and confines
  lookup to `objects/<2 hex>/<62 hex>.<ext>` paths.
- The tree walk fails on missing commit, tree, or dirmeta objects.
- The pipeline fails if the image has no OSTree commit, no kernel, or
  no ESP payload.
- `cargo test --workspace` covers the writers, readers, pipeline, and
  the end-to-end path (docker-save directory, archive, OCI layout).

## Security model

- Unprivileged end to end: no root, no loop devices, no mounts, no
  installer run.
- No network access to the image under construction (registry pulls use
  `podman`/`docker save`).
- The image is read-only; nothing is written outside the output path
  except the temporary work directory, which is removed on exit.
- SELinux xattrs are carried verbatim from the commit — the build host's
  policy is never consulted (the image carries contexts the host may not
  know). Verified byte-exact against the unpacked Fedora tree, including
  symlink xattrs and `security.capability`.

## Verification CI

Three workflows verify the emitted disks beyond the unit tests.

**Oracle** (`.github/workflows/oracle.yml`) runs on every push to `main`
and nightly at 02:00 UTC. It builds one ext4 disk and one XFS disk from
the digest-pinned subject image and checks them with external tools:
`qemu-img check`, `sgdisk -v`, `e2fsck -fn`, `xfs_repair -n` plus
`xfs_db`, `fsck.vfat -n`, and `fsck.erofs` on the `.ostree.cfs` artifact.
In-process oracles (podman-export flatten check, real-repo encoder gate,
matchpathcon comparison, XFS carved-root reader) draw fixtures from the
same image. The subject digest is resolved at run start and recorded in
the run summary.

**Boot** (`.github/workflows/boot.yml`) runs on every push to `main`
and nightly at 03:00 UTC (plus weekly variety cells on Sunday at
04:00 UTC). It builds one disk per matrix cell (ext4 and XFS on x86_64
and arm64) and boots each under QEMU TCG with UEFI firmware. A gate
cell is green only when the serial console shows three markers: the
kernel banner, systemd reaching multi-user target, and the composefs
engagement line (`erofs (device ...): mounted with root inode`). The
variety cells boot the same disks through the classic fallback
(`ostree.prepare-root.composefs=0`).

**Canary** (`.github/workflows/canary.yml`) runs monthly at 05:00 UTC
on the 1st and on manual dispatch. It runs the oracle pipeline and one
boot cell against the moving `quay.io/fedora/fedora-bootc:latest` tag.
The canary never gates a release; a failure opens an issue. A green
canary run against a digest newer than the oracle and boot pins permits
bumping those pins.

**Release** (`.github/workflows/release.yml`) runs on tag push (`v*`).
It builds release binaries for Linux, macOS, and Windows, verifies the
binary version against the tag, and publishes archives on the GitHub
release.

The **Rust** workflow (`.github/workflows/rust.yml`) runs on every push
and pull request. It checks formatting, clippy (native and
windows-target), tests on Linux, macOS, and Windows, and the exec-purity,
ordered-collections, pure-Rust, and fuzz-build gates.

Prebuilt binaries for all three platforms are published with each
release. The version in the binary comes from `crate::VERSION` in
`crates/naedoko/src/lib.rs` and must match the tag.

## Composefs

The deployment uses both layouts: the classic hardlink checkout (fallback)
is built as always, and the build additionally emits `.ostree.cfs` — an
EROFS image of the deployment — next to `.origin` in the deployment
directory. `ostree-prepare-root` mounts it at boot (over the repository's
objects, through overlayfs) when the initrd's `prepare-root.conf` enables
composefs (Fedora's default). See `docs/erofs.md` for the on-disk format.

The positive boot signal is the kernel line
`erofs (device ...): mounted with root inode @ nid N` in the boot console.
If composefs cannot engage, ostree silently falls back to the classic
checkout — boot-to-login alone does not prove the composefs path was
taken; the boot gate checks the console log for that line.

## Composefs-native mode

This mode is for bootc images that ship no `ostree/repo` at all.
Their storage is under `sysroot/composefs`; the host assembles an
overlay at boot via `bootc-root-setup.service` through the image's own
initramfs (dracut module `51bootc`, opt-in; kernel needs `erofs` and
overlayfs with metacopy, upstream since bootc v1.16.0). See
`docs/composefs-native.md` for the full format reference.

### Detection

Detection runs over tar headers only, without extracting content. Rules
follow `internal/backend/detect.go` with one addition:

- `usr/lib/composefs/setup-root-conf.toml` present (possibly empty),
  no `prepare-root.conf` (`usr/lib/ostree/prepare-root.conf` or
  `etc/ostree/prepare-root.conf`), and no `ostree/repo/config` in any
  layer -> `ComposefsNative`.
- A composefs artifact (`.ostree.cfs`, `*.cfs`/`*.composefs`) without a
  repo config remains `ComposefsWithoutRepo`, not native — the backing
  repo is required for that layout.
- `usr/bin/bootc` / `usr/libexec/bootc` / `usr/lib/bootc/install/`
  without a repo and without the native marker -> `Repoless`.
- Otherwise the existing `ostree` / `composefs` rules apply.

No CLI flag changes — the CLI still takes image and output only.

### Three seam sites

The pipeline branches at three sites after detection
(`crates/naedoko/src/pipeline/store.rs`,
`crates/naedoko/src/pipeline/sysroot.rs:assemble_native_sysroot_tree`,
`crates/naedoko/src/pipeline/boot.rs:write_loader_entries_tree_native`):

- Store load vs synthesis: ostree/composefs/repoless load or synthesize
  the OSTree repository from the commit closure; native flattens layers
  directly with OCI semantics (the repoless flatten path), labels with
  the image's own SELinux policy, and emits the composefs image via
  the first-party EROFS writer into the repository. The native emitter
  ports composefs 0.10.0's Epoch1 (V1) serialization byte for byte
  (`crates/naedoko-erofs/src/emit/v1.rs`; the contract is
  `docs/composefs-parity.md`), so a digest sealed by
  `bootc container ukify` at image build passes the conversion gate:
  hardlinked leaves share one nid with the real link count, files at or
  below 64 bytes serialize inline, xattrs used by more than one inode
  move to the shared table, and the whiteout stubs inherit the root's
  stat and SELinux label.
- Repo staging: classic modes write `ostree/repo` and hardlink the
  deployment into it; native writes `composefs` (meta.json,
  objects, image symlink) and `state/deploy/<id>/` at the disk root plus the
  shared `state/os/default/var` (running system sees them as `sysroot/composefs`, `sysroot/state/...` per initramfs).
- Deployment build: classic modes check out the commit, seed `/etc`
  from `usr/etc`, sync kernel to `/boot`, write BLS entries with
  `ostree=`; native populates deployment `etc` from flat `usr/etc`,
  moves flat `var` to the shared var, copies EFI payloads into the
  deployment for the ESP builder, syncs kernel to
  `/boot/bootc_composefs-<id>/`, and writes native BLS entries.

Reuse across modes: `/etc` seeding logic, var handling, kernel sync
helpers, ESP build (`crates/naedoko-fat`), rootfs emission
(`crates/naedoko-ext4` / `crates/naedoko-xfs`), seed injection (with
re-pathed `deploy_prefix`), GPT and qcow2, and SELinux labeling for
the new skeleton.

### Sysroot layout

Native does not produce `ostree/`. The root partition holds the composefs repository and deployment state, and the boot partition holds the boot content.

On the root partition

```
/composefs/                        # physical disk root partition (running: /sysroot/composefs/)
  meta.json              # algorithm, features, erofs_formats
  objects/<2>/<126>      # content-addressed by SHA-512 fs-verity
  images/<128-hex>       # symlink to ../objects/<2>/<126>
/state/deploy/<128-hex>/           # physical (running: /sysroot/state/deploy/)
  etc/                   # from image usr/etc
  var -> ../../os/default/var
  <128-hex>.origin       # [origin] [boot] [image]
/state/os/default/var               # physical (running: /sysroot/state/os/default/var)
/boot/                   # empty directory, mountpoint for the boot partition
```

On the boot partition (`crates/naedoko/src/pipeline/mod.rs:477-481`, `crates/naedoko/src/pipeline/emit.rs:605-614`)

```
/loader/entries/composefs-0.conf
/loader.0/entries/composefs-0.conf  # compat copy for seed injection
/bootc_composefs-<id>/
  vmlinuz-<kver>
  initramfs-<kver>.img
  .vmlinuz-<kver>.hmac
  dtb/                 # when present
/grub2/
  grub.cfg
  bootuuid.cfg          # carries boot filesystem UUID
  grubenv
/efi                    # ESP mountpoint (running: /boot/efi)
```

At boot the initramfs mounts the root partition at `/sysroot` and systemd mounts the boot partition at `/boot` via `systemd.mount-extra` (`crates/naedoko/src/pipeline/boot.rs:681-697`). The mounted view therefore has `/boot` populated from the boot partition while `/sysroot` contains `composefs` and `state`.

The `meta.json` shape and the `objects/` and `images/` symlink rules are
pinned in `docs/composefs-native.md` and in
`crates/naedoko-erofs/src/repo.rs`. No `streams/` directory is created
on the offline disk.

### Boot tail

The BLS entry carries `composefs.digest=` instead of `ostree=` and includes a `systemd.mount-extra` karg that mounts the boot partition at `/boot`:

```
title Fedora Linux 41 (composefs:0)
version 0
options root=UUID=<uuid> rw [<kargs.d>] composefs.digest=v1-sha512-12:<128-hex> systemd.mount-extra=UUID=<boot-uuid>:/boot:ext4:ro [console=tty0 console=ttyS0,115200n8]
linux /bootc_composefs-<id>/vmlinuz-<kver>
initrd /bootc_composefs-<id>/initramfs-<kver>.img
```

BLS `linux` and `initrd` paths are boot-partition-relative with no `/boot` prefix (`crates/naedoko/src/pipeline/boot.rs:778-784`). The `systemd.mount-extra` karg is added after the digest karg and before the console pair, matching `bootc bootc_composefs/boot.rs:849-863` (`crates/naedoko/src/pipeline/boot.rs:681-697`). `grub2/bootuuid.cfg` on the boot partition and `EFI/fedora/bootuuid.cfg` on the ESP both carry the boot filesystem UUID (`crates/naedoko/src/pipeline/boot.rs:820-822`, `crates/naedoko/src/pipeline/mod.rs:493-497`). The ESP grub stub falls back to `search --label boot` (`crates/naedoko/src/pipeline/emit.rs:457`) which now matches the boot partition.

Image kargs come from `usr/lib/bootc/kargs.d/*.toml` (sorted by name,
arch-filtered by `match-architectures`), inserted after
`root=UUID=... rw` and before the digest karg. The console pair is added
on `amd64` or when `kver` ends with `.x86_64`. No `ostree=` karg and no
`ostree` refs (`refs/heads/default`, `ostree/container/...`) are written.
The V1 karg form is the only one emitted; V2 (`composefs=<hex>`) is out
of scope for emission (kept upstream only as fallback).

The ESP layout and GRUB config match what `bootc install` produces,
with the same `load_video` include on x86_64 and `blscfg`.

### Digest rule and staging line

Every file object and the image itself are addressed by SHA-512 fs-verity
(the userspace Merkle in `crates/naedoko-erofs/src/fsverity.rs`). The
image digest is the hex encoding of the EROFS bytes' digest (128
lowercase hex chars) and doubles as the deployment id and the boot karg
value.

Precomputed digest: `containers.composefs.digest` in the OCI image config
(`crates/naedoko-oci-image/src/composefs_digest.rs`). The label may be
bare `128-hex`, `v1-sha512-12:<hex>` or `v2-sha512-12:<hex>`, with
optional `?` insecure prefix, normalized to bare lowercase hex. Legacy
`composefs.digest` is also accepted.

- When the label is present the pipeline verifies that the computed image
digest equals the label and fails hard on mismatch (hard error
`composefs digest mismatch: expected ..., computed ...`). The image's
own digest is the correctness gate.
- When the label is absent the pipeline computes the digest and logs it;
no verification happens.

In verbose mode the top-level pipeline (`crates/naedoko/src/pipeline/mod.rs`)
writes exactly one line with its own pin, distinct from the three existing
pins:

```
staged composefs-native deployment <128-hex> (kernel <kver>)
```

No trailing period, lowercase hex only, single spaces. The existing
`staged deployment for commit ...` line is untouched for other backends;
the native line has its own `sed`/`grep` extraction forms in the
workflow oracles. See `docs/composefs-native.md` for the karg forms and
the V1-only rationale.

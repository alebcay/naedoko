# Architecture Guide

> **Status (2026-12-18): working, single mode.** The tool builds bootable
> UEFI images from bootc container images, fully unprivileged and offline.
> The former appliance and BIB-style modes were removed on 2026-12-18.

## Design philosophy

1. **Reliability over features** — simple, well-understood operations.
2. **Transparency over magic** — each stage is a separate Go package with no
   hidden state.
3. **CI-native** — unprivileged operation; no root, no loop devices.
4. **Offline** — no network access to the image under construction; no
   running the image's installer.

## How it works

One mode only, no mode flags — the command line is just image + output:

resolve image → extract only `sysroot/ostree/**` → compute the commit
closure → prune the repo → build the sysroot tree in memory → ESP from
in-image shim/GRUB2 → GPT + sparse qcow2.

```
OCI image ref  (docker://..., oci://..., ./extracted-dir, ./archive.tar)
        │
        ▼  internal/image — docker-save / OCI layout resolution (pure Go)
Container layers (tarballs) — only sysroot/ostree/** is kept
        │
        ▼  internal/ostree — GVariant decoder
OSTree object store: commit / dirtree / dirmeta / .file / .file-xattrs-link
        │
        ▼  internal/ostree/closure.go — transitive closure from all commits
Repository pruned to the commit(s)' closure (43,745 objects for a Fedora 45
reference; the .file-xattrs-link objects never ship — the repository is
mode=bare, so the xattrs sit on the .file objects themselves)
        │
        ▼  internal/pipeline (offline_build.go + offline_materialize.go)
In-memory sysroot tree (internal/stage):
  - repository objects written once, deployment hardlinks to them
  - kernel/initramfs/.hmac/dtb synced into /boot, BLS entries, boot symlinks
  - /etc seeded from /usr/etc; stateroot /var populated
  - .origin + .bootc-aleph.json + boot.0->boot.0.1 + refs
        │
        ├──────────────────┐
        ▼                  ▼
internal/esp (FAT32)   internal/disk (bare ext4 via the first-party
ESP (shim/GRUB2 from    writer in internal/ext4 + upstream go-diskfs)
in-image payloads)      - GPT partition table + sparse qcow2 wrapper
                        - SELinux contexts written at file-creation time
                        - ibody xattrs, hardlinks, lost+found, zero mtimes
        │                  │
        └────────┬─────────┘
                 ▼
         GPT + sparse qcow2
         (ESP 512 MiB @ 1 MiB + Linux-root arm64 partition)
```

The sysroot layout matches a stock OSTree/bootc installation: `/boot`
(ESP mountpoint, BLS entries, GRUB2), `/ostree/repo` (bare, hardlinked
into the deployment), `/ostree/deploy/...` (the deployment + `.origin`),
and `/ostree/boot.0 -> boot.0.1`. The kernel command line carries the
stock parameters (`root=UUID=… rw ostree=/ostree/boot.0/default/<commit>/0`);
composefs engagement is determined by the emitted `.ostree.cfs` and the
initrd's `prepare-root.conf` (see "Composefs" below).

## What is implemented today

| Stage | Implementation | Status |
|---|---|---|
| Decompress OSTree objects | `internal/ostree/decompress.go` — LZMA/zlib/raw | ✅ Done, tested |
| GVariant decode | `internal/ostree/gvariant.go` — generic decoder | ✅ Done, golden-tested |
| Commit/dirtree/dirmeta/xattrs-link parse | `internal/ostree/real_objects.go` | ✅ Done, golden-tested |
| Tree-walk engine | `internal/ostree/tree_walk.go` | ✅ Done, tested |
| Closure computation | `internal/ostree/closure.go` — union of all commits' closures | ✅ Done, tested |
| Image layer loading | `internal/ostree/loader.go` | ✅ Done, tested |
| Image resolution | `internal/image/extract.go` + `manifest.go` | ✅ Done, tested |
| In-memory tree | `internal/stage/stage.go` — hardlinks, xattrs, zero mtimes | ✅ Done, tested |
| Repo pruning | `internal/pipeline/offline_build.go` (writes only closure objects) | ✅ Done, verified on reference image |
| ext4 creation | first-party writer in `internal/ext4` (ported from upstream go-diskfs; see `docs/ext4-writer.md`) — 512-byte inodes, ibody xattrs, hardlinks, zero mtimes | ✅ Done — byte-diff-identical deployment vs BIB reference |
| SELinux xattrs | ibody serialization in the first-party inode writer; verified byte-exact incl. symlinks and `security.capability` | ✅ Done — boots with SELinux enforcing |
| ESP (FAT32) | `internal/esp/` — minimal 8.3-name writer, shim/GRUB2 from the image | ✅ Done |
| QCOW2 writer | `internal/disk/qcow2.go` — v2, big-endian, sparse | ✅ Done — `qemu-img check` clean |
| GPT assembly | `internal/pipeline/offline_disk.go` + upstream `partition/gpt` | ✅ Done |
| Kernel sync + BLS | `internal/pipeline/offline_build.go` | ✅ Done |
| Composefs backend | emitted by the build (`internal/composefs`, `.ostree.cfs` next to the classic deployment) | ✅ Done — boots; engagement signalled by the erofs line |
| XFS root | pure-Go writer in `internal/disk` (`--filesystem=xfs`) | ✅ Done — boots to `fedora login:`, SELinux enforcing, `xfs_repair -n` clean |
| Btrfs root | descoped (Phase 6c); `--filesystem=btrfs` fails loudly with a pointer | ❌ Not supported |

## Container image structure (observed)

A `podman save` archive (e.g. Fedora bootc 45) looks like:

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
deliberately discarded. Real rootfs paths (e.g. `usr/lib/modules/.../dtbs/...`)
appear as tar hardlinks to the corresponding `.file` object — their content
is delivered via the object, never as a copy at the rootfs path.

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
Dirtree — GVariant: `(a(say)a(sayay))` — files (name + sha256), directories (name + tree/dirmeta hashes).
File — raw bytes (no header). File-xattrs-link — GVariant `a(ayay)`.

**Integer payloads are big-endian** — dirmeta mode/uid/gid and the commit
timestamp are stored big-endian inside GVariant even though the generic
GVariant format uses little-endian.

## QCOW2 writer layout

`internal/disk/qcow2.go` writes a v2 (compat 0.10) qcow2 container:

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

Protective MBR + GPT. Partition 1: ESP, FAT32, 512 MiB, `EFI System
Partition` label, starts at 1 MiB. Partition 2: Linux root (arm64 root
type on arm64 hosts), ext4, remainder of the disk, `root` label. The
bare ext4 filesystem sits at the partition offset. The filesystem UUID is
recorded in the BLS entry (`options root=UUID=...`).

## Filesystem

The ext4 image is written by the first-party ext4 writer
(`internal/ext4`, ported from upstream go-diskfs; see
`docs/ext4-writer.md`). All files are
created with SELinux contexts at file-creation time (ibody xattrs; no
post-pass), mtime/atime/ctime/btime are the Unix epoch (ostree's
reproducible-build convention), directories are 0755 unless the commit
says otherwise, and the deployment is hardlinked into the repository
(shared inodes = exactly the BIB-reachable count). `lost+found` exists at
inode 11. Upstream go-diskfs ships the read-only EROFS implementation
Phase 6 builds on; our writer is separate.

## Error handling

- `extractTar` rejects absolute paths and `..` components; only regular
  files and directories are extracted.
- `LoadObjectStore` fails fast on manifest/layer errors and confines
  object lookup to `objects/<2 hex>/<62 hex>.<ext>` paths.
- `WalkCommit` fails on missing commit/tree/dirmeta objects.
- The pipeline fails if the image has no OSTree commit, no kernel, or no
  ESP payload.
- `go test ./...` covers the writer, reader, builder, parser, loader, and
  the end-to-end path (docker-save dir/archive, OCI layout).

## Security model

- Unprivileged end to end: no root, no loop devices, no mounts, no
  installer run.
- No network access to the image under construction (registry pulls use
  `podman`/`docker save`, as before).
- The image is read-only; nothing is written outside the output path
  except the temporary work directory, which is removed on exit.
- SELinux xattrs are carried verbatim from the commit — the build host's
  policy is never consulted (the image carries contexts the host may not
  know). Verified byte-exact against the unpacked Fedora tree, including
  symlink xattrs and `security.capability`.

## Composefs

The deployment uses both layouts: the classic hardlink checkout (fallback)
is built as always, and the build additionally emits `.ostree.cfs` — an
EROFS image of the deployment — next to `.origin` in the deployment
directory. `ostree-prepare-root` mounts it at boot (over the repository's
objects, via overlayfs) when the initrd's `prepare-root.conf` enables
composefs (Fedora's default). Phase 6 of the plan
(`docs/plan-portable-offline.md`) delivered this.

Format notes (see `internal/composefs/emit.go`): the image starts with
the 32-byte composefs header at offset 0 (`magic=0xd078629a`, version 1,
`composefs_version=1` — libcomposefs refuses to mount an image without
it; the kernel-EROFS superblock stays at offset 1024). Regular files are
CHUNK_BASED with `EROFS_NULL_ADDR` chunks and `trusted.overlay.redirect`
xattrs pointing at the repository objects (content is never duplicated
into the image); directories/symlinks are FLAT_INLINE or FLAT_PLAIN
blocks; extended attributes are inline only; the image carries the 256
overlayfs whiteouts (`00`–`ff`, char device 0/0) at its root so the
repository's `objects/` directory can serve as the overlayfs backing
lower layer without its shard directories leaking into `/`
(`trusted.overlay.metacopy` on every regular file enables metacopy
redirection to the backing objects). The ext4 root filesystem sets the
read-only-compatible VERITY feature bit (`0x8000`, set at format time by
the first-party ext4 writer) so ostree can
enable fs-verity on `.ostree.cfs` at boot.

The positive boot signal is the kernel line
`erofs (device ...): mounted with root inode @ nid N` in the boot console.
If composefs cannot engage, ostree silently falls back to the classic
checkout — boot-to-login alone does not prove the composefs path was
taken; the boot gate checks the console log for that line.

## Roadmap

1. ~~Composefs backend (Phase 6)~~ — done; see "Composefs" above.
2. ~~XFS root filesystem (Phase 6c, `--filesystem=xfs`)~~ — done; ext4 stays default; Btrfs descoped.
3. Repository-less bootc images (Phase 8; ucore and other layered CoreOS derivatives): synthesize the OSTree repository from the flattened container filesystem and label it with the image's own SELinux policy, in pure Go. Scheduled 2026-12-19; see `docs/plan-portable-offline.md`.

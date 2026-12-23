# naedoko

苗床 (*naedoko*, "seedbed", pronounced nah-eh-doh-koh) — disks are
raised offline in the seedbed, then transplanted to machines.

Convert bootc container images into QCOW2 disk images.

The tool ships a single output mode:

- **Bootable image, offline and unprivileged** — builds a bootc-style
  bootable UEFI image with no root, no
  loop devices, no mounts and no installer run: the OSTree repository is
  read straight from the image layers (or, for bootc images that ship no
  repository, synthesized from the flattened container
  filesystem and labeled with the image's own SELinux policy), the
  deployment tree is assembled entirely in memory, and the ESP is
  assembled from the shim/GRUB2 binaries found inside the image. SELinux
  contexts and capabilities are restored verbatim. Output passes
  `qemu-img check` with no errors and boots to a login prompt.
  See [`docs/bootable-offline.md`](docs/bootable-offline.md).

> **Status (2026-12-18): end-to-end works.** The pipeline loads a bootc
> image (extracted docker-save directory, docker-save archive, OCI layout,
> or registry pull via podman/docker), parses the OSTree object store,
> walks the committed tree, prunes the repository to the commit's closure,
> writes a GPT + ESP + ext4 (or XFS) image, and wraps it in a qcow2
> container. The previous appliance and BIB-style modes were removed
> (2026-12-18); only the offline bootable mode remains. See the "Current
> status" table below and
> [`docs/architecture.md`](docs/architecture.md).

## Overview

```
OCI image (already-extracted docker-save directory, or ./archive.tar)
                  │
                  ▼
OSTree object store  (pure-Go parser)
  commit / dirtree / dirmeta / .file / .file-xattrs-link
                  │
                  ▼
Recursive tree walk
  files (content, mode, uid, gid) / directories / symlinks
                  │
                  ▼
raw GPT + ext4 image  (first-party ext4 writer + upstream go-diskfs)
    │            \\
    │             `--filesystem=xfs` → pure-Go XFS image (Phase 6c)
                  │
                  ▼
qcow2 container       (pure-Go v2 writer, big-endian)
```

The tool does **not** build bootc images itself. Build those first with
`bootc build`, then convert with this tool.

## Current status

| Component | Status |
|-----------|--------|
| OSTree LZMA/zlib/raw decompression | ✅ Complete, tested |
| GVariant decoder (commit / dirtree / dirmeta / xattrs-link) | ✅ Complete, verified against GLib 2.90 golden fixtures |
| Real OSTree object parsing (big-endian uints) | ✅ Complete, golden-fixture tested |
| Recursive tree walk (`parser/tree_walk.go`) | ✅ Complete, tested |
| Image layer loading and object extraction (`internal/ostree/loader.go`) | ✅ Complete, tested (incl. gzip layers, `objects/` confinement) |
| GPT + ext4 creation (first-party ext4 writer + upstream go-diskfs) | ✅ Complete |
| XFS root creation (pure Go, `--filesystem=xfs`) | ✅ Complete — booted to login on the real Fedora 45 image; SELinux enforcing; `xfs_repair -n` clean |
| Btrfs root | ❌ Descoped (fails loudly) |
| Symlink creation | ✅ Complete |
| Owned file writing (uid/gid/mode) | ✅ Complete — verified by read-back in tests |
| Directory creation with mode/uid/gid (incl. empty directories) | ✅ Complete |
| Pure-Go qcow2 v2 writer (header/refcount/L1/L2/data) | ✅ Complete — `qemu-img check` reports no errors |
| Test suite (`go test ./...`) | ✅ Passing, incl. end-to-end and qemu-img round-trip tests |
| CLI end-to-end wiring (image → qcow2) | ✅ Complete — docker-save dir/archive, `oci://` layout, `docker://` via podman/docker |
| SELinux/extended-attribute preservation | ✅ Byte-exact on the ext4 root |
| Bootable image, offline & unprivileged | ✅ Implemented and booted to a login prompt (arm64 and x86_64, QEMU) |
| Composefs backend | ✅ Complete — emits `.ostree.cfs` next to the classic deployment; boot gate passed |

## Requirements

| Tool | Purpose | Notes |
|------|---------|-------|
| Go 1.25+ | Building the tool | Required |
| `podman` or `docker` | Pulling images from registries | Optional — only needed to pull from registries |
| `qemu-img` | Validating output | Optional — used by round-trip tests |

No external tools are required at runtime (pure Go). You need `podman` or
`docker` only when pulling an image from a registry.

## Platform support

| Platform | Build + tests | Boot test | Notes |
|----------|---------------|-----------|-------|
| Linux    | ✅ CI `ubuntu-latest` | ✅ `Boot` workflow, nightly | QEMU TCG + UEFI (OVMF, AAVMF); the matrix covers x86_64 and arm64 with ext4 and XFS roots; `xfs_repair -n` available for XFS verification |
| macOS    | ✅ CI `macos-latest` | manual (QEMU + HVF) | development platform; whichever image is emitted is verified on Linux CI |
| Windows  | ✅ CI `windows-latest` | ❌ no boot test | CI runs the full suite except the `internal/pipeline` package, which exceeds the hosted runner's IO budget; ubuntu and macOS cover it; registry pull needs podman/docker |

The tool is pure Go and does not require Linux for building or testing.
The Linux CI jobs are the authority for anything that changes the
emitted images: the `oracle` workflow checks the emitted formats with
external tools, and the `boot` workflow
([`.github/workflows/boot.yml`](.github/workflows/boot.yml)) boots the
emitted disks under QEMU to a completed userspace, with kernel and
systemd output on the serial console. Windows runs the same
suite except the `internal/pipeline`
package, which builds multi-GiB disks and exceeds the hosted runner's
IO budget; ubuntu and macOS cover it.

## Installing

Clone and build:

```bash
git clone https://github.com/alebcay/naedoko
cd naedoko
go build -o naedoko ./cmd/naedoko
```

The resulting binary is self-contained. A fresh clone builds in plain
module mode with no local setup: the ext4 writer is first-party
([`internal/ext4`](internal/ext4); provenance in
[`docs/ext4-writer.md`](docs/ext4-writer.md)), and everything it uses
from go-diskfs comes from plain upstream modules. To install a specific
commit without a checkout:

```bash
go install github.com/alebcay/naedoko/cmd/naedoko@<commit>
```

The first tagged release, v0.1.0, follows the verification CI; until it
lands, pin a commit — no tag exists yet.

## Usage

```bash
naedoko [OPTIONS] <image-reference> <output-qcow2>
```

Arguments:

- `image-reference` — the image to convert:
  - a path to an extracted docker-save directory (contains `manifest.json`)
  - a path to an OCI layout directory (contains `index.json` and `blobs/`)
  - a path to a docker-save archive file (`.tar`, optionally gzip compressed)
  - `oci://<path>` — an OCI layout directory
  - `docker://<ref>` — a registry reference, pulled with `podman` or `docker save`
  - a bare registry reference (e.g. `ghcr.io/org/image:tag`) — pulled the same way
- `output-qcow2` — path for the output QCOW2 file

Options (may appear anywhere on the command line):

- `-h, --help` — show usage and exit
- `--ver, --version` — show version and exit
- `-v, --verbose` — verbose output
- `--disk-size=N` — size of the disk in GiB (default 10)
- `--filesystem=FS` — root filesystem: `ext4` (default), `xfs`
  (pure-Go XFS root; verified boot to `fedora login:` on the real Fedora 45
  image; `xfs_repair -n` clean) or `btrfs` (descoped: fails loudly)
- `--seed=PATH` — seed the machine identity from a seed manifest (TOML).
  [`examples/seed/basic.toml`](examples/seed/basic.toml) is a minimal
  manifest; [`docs/seed-manifest.md`](docs/seed-manifest.md) documents
  the format. The stanza files land in the image with modes and SELinux
  labels.
- `--node=NAME` — the machine from the manifest to seed; optional when
  the manifest holds exactly one machine
- `--` — stop flag parsing; everything after it is a positional argument

Exit codes:

- `0` — success
- `1` — runtime error (bad image, missing objects, write failure)
- `2` — command line error (bad or missing arguments)

The image is materialized in a temporary directory and removed on exit. See
[`docs/architecture.md`](docs/architecture.md) for the pipeline details.

## Testing

```bash
go test ./...
```

CI runs `go test -short ./...`: the multi-GB ext4 regression tests skip
in short mode, because they exhaust hosted-runner resources. On
Windows, CI runs every package except `internal/pipeline` (see
Platform support). Run the full suite without `-short` locally.

Tests cover the parser (against GLib-produced golden fixtures), the tree walker,
the layer loader, and the full offline pipeline: the end-to-end tests build a
synthetic image and verify the qcow2 output, including an ext4 read-back of the
deployment tree (file contents, modes, ownership, symlinks, SELinux xattrs).

Tests that need `qemu-img` skip gracefully if it is not available. The
ported ext4 suite behaves the same way: tests that need generated
fixtures or the e2fsprogs tools skip with reasons on hosts without
them (see [`docs/ext4-writer.md`](docs/ext4-writer.md)).

The golden GVariant fixtures are generated by `tests/fixtures/gen_golden.c`
(requires GLib, e.g. `pkg-config --modversion glib-2.0`).

## Bootable images (offline, unprivileged)

```bash
naedoko \
  quay.io/fedora/fedora-bootc:45 bootable.qcow2
```

Produces a GPT + ESP + OSTree-deployment layout entirely unprivileged and
without running the image's installer. Works natively on macOS and Linux.
Verified byte-exact SELinux contexts and `security.capability`
xattrs; boots to a login prompt. Design, requirements and caveats:
[`docs/bootable-offline.md`](docs/bootable-offline.md).

## Seeding machine identity

A manifest is the seed input: `machine_id` plus file stanzas whose
paths pick the destination. [`examples/seed/basic.toml`](examples/seed/basic.toml)
is a minimal manifest and
[`docs/seed-manifest.md`](docs/seed-manifest.md) documents the format.
Write one by hand or generate one per machine:

```bash
naedoko --seed=examples/seed/basic.toml \
  docker://quay.io/fedora/fedora-bootc:45 node-01.qcow2
```

Manifest generators live in other repositories: naedoko only reads
manifests. Whatever writes them owns the workload knowledge; this tool
knows none of it.

One generic image serves many machines. Build one disk per machine and
seed it with the identity of that machine: the machine ID plus
whatever files the manifest stanzas name. The manifest holds
`machine_id` and file stanzas; each stanza
path names the booted machine and picks the destination: `/var/...`
lands in the stateroot var, `/etc/...` lands in the deployment `/etc`
and replaces the image copy. Images with a transient `/etc` never read
that copy, and the build refuses `/etc` stanzas there.

`bootc upgrade` and `bootc switch` work on built disks, on both
backends; the seeded identity survives them. Every chunk layer's
caching ref is pre-staged, so an update skips the chunks it already
holds (for docker-save inputs through bootc's diff-id fallback) and
fetches only the changed layers. Label resolution follows the image's
SELinux policy — including the /var alias substitutions — so a stanza
without an explicit label gets the type restorecon would give it; the
build warns when neither the image nor the policy has a specific
answer.

The seed files carry modes and SELinux labels, because the build host
policy is never consulted: an explicit `label` wins, then the build
copies a type from the image tree, then a default applies. Never clone
a disk that has booted: its `/var` holds the identity and the state
of one machine. Convert to raw with `qemu-img convert` to write a
physical disk. The machine ID also rides the `systemd.machine_id=`
kernel argument of the BLS entry: with composefs, `/var` is not mounted
when PID 1 establishes the machine ID, so the boot partition carries the
value. The kernel argument is per-machine state written at seed time,
never image content.

## Output validation

```bash
qemu-img info output.qcow2   # inspect size, virtual size, format
qemu-img check output.qcow2  # validate container integrity (expects "No errors were found")
```

## Verification CI

The `oracle` workflow (`.github/workflows/oracle.yml`) runs on every
push to `main`, nightly at 02:00 UTC, and on manual dispatch. It
builds one ext4 disk and one XFS disk from a digest-pinned subject
image (`quay.io/fedora/fedora-bootc:45`, amd64 digest recorded in the
workflow env) and verifies the emitted disks with external tools:
`qemu-img check` on both qcow2 outputs, `sgdisk -v` and the partition
layout on each raw disk, `e2fsck -fn` on the ext4 root,
`xfs_repair -n` plus an `xfs_db` superblock check on the XFS root,
`fsck.vfat -n` on both ESPs, and `fsck.erofs` on the `.ostree.cfs`
artifact extracted with `debugfs`. The same run wires the env-gated
in-process oracles with fixtures from the same image: the matchpathcon
comparison (labels from `matchpathcon` run inside the image's own
container), the podman-export flatten oracle, the real-repo encoder
gate, and the XFS reader over the carved root.

The digest pin makes every run verify the same bytes. The moving
`latest` tag belongs to the monthly canary; a green canary run against
a newer image is the signal to bump the pin.

The `boot` workflow (`.github/workflows/boot.yml`) runs on every push
to `main`, nightly at 03:00 UTC, and on manual dispatch. It builds one
disk per matrix cell from the same digest-pinned subject (ext4 and XFS
roots on the x86_64 and arm64 images) and boots each under QEMU TCG
with UEFI firmware. A gate cell is green only when the serial console
shows the kernel banner (`Linux version`), systemd's
multi-user-target-reached line, and the composefs engagement line
(`erofs (device ...): mounted with root inode`): together they prove
the machine boots to a completed userspace through the composefs root.
Whether the serial login prompt also appears is recorded as an
observation and never gates the cell. The Sunday 04:00 UTC run adds
the variety cells: the same disks booted through the classic fallback
path, with `ostree.prepare-root.composefs=0` appended by the loader.
The variety cells never block a release.

The `canary` workflow (`.github/workflows/canary.yml`) runs monthly at
05:00 UTC on the 1st and on manual dispatch, never on a push. It runs
the same oracle pipeline and one boot cell (x86_64, ext4) against the
newest released subject: the registry's moving
`quay.io/fedora/fedora-bootc:latest` tag, which each job resolves once
to its linux/amd64 manifest digest before the first pull. The canary
never gates a release; it has no push or tag trigger, and a failure
opens an issue with the run link and the failing steps' log tail
instead. A green canary run against a digest newer than the oracle and
boot pins permits bumping those pins; the bump is a manual follow-up,
and the run summary records the digest the run used.

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the detailed pipeline,
[`docs/ostree-format-reference.md`](docs/ostree-format-reference.md) for the OSTree object formats, and [`docs/troubleshooting.md`](docs/troubleshooting.md) for common errors.
The ext4 writer is first-party ([`internal/ext4`](internal/ext4));
[`docs/ext4-writer.md`](docs/ext4-writer.md) records its origin, and
upstream go-diskfs supplies the erofs reader, GPT, and the backends.

## Composefs

Composefs support is planned; see
[`docs/composefs-support.md`](docs/composefs-support.md).

## License

Apache-2.0

# bootc-qcow2-builder

Convert bootc container images into QCOW2 disk images.

The tool ships a single output mode:

- **Bootable image, offline and unprivileged** — builds a bootc-style
  bootable UEFI image with no root, no
  loop devices, no mounts and no installer run: the OSTree repository is
  read straight from the image layers (or, for bootc images that ship no
  repository such as ucore, synthesized from the flattened container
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
raw GPT + ext4 image  (go-diskfs, in-memory backend)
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
| GPT + ext4 creation (go-diskfs) | ✅ Complete |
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
| Linux    | ✅ CI `ubuntu-latest` | ✅ | CI is the boot-verification authority for image changes; `xfs_repair -n` available for XFS verification |
| macOS    | ✅ CI `macos-latest` | manual (QEMU + HVF) | development platform; whichever image is emitted is verified on Linux CI |
| Windows  | ✅ CI `windows-latest` | ❌ no boot test | Tier 1: `go build ./...` + `go test ./...`; all tests are memory-backed; registry pull needs podman/docker |

The tool is pure Go and does not require Linux for building or testing.
The Linux CI job is the authority for anything that changes the emitted
images; Windows validates compilation and unit tests.

## Building

```bash
go build -o bootc-qcow2-builder ./cmd/bootc-qcow2-builder
```

The resulting binary is self-contained.

## Usage

```bash
bootc-qcow2-builder [OPTIONS] <image-reference> <output-qcow2>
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
- `--seed=PATH` — seed the machine identity of one node from a node table
  (TOML, see `examples/nodes.toml` in the main repository). Use together
  with `--node`. The identity files (machine ID, host name, network
  profile, hosts file, k3s role, credentials) land in the stateroot
  `/var` of the image, with modes and SELinux labels. The image k3s
  config is read from the image and merged, so its defaults stay in
  force.
- `--node=NAME` — the node from the table to seed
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

Tests cover the parser (against GLib-produced golden fixtures), the tree walker,
the layer loader, and the full offline pipeline: the end-to-end tests build a
synthetic image and verify the qcow2 output, including an ext4 read-back of the
deployment tree (file contents, modes, ownership, symlinks, SELinux xattrs).

Tests that need `qemu-img` skip gracefully if it is not available.

The golden GVariant fixtures are generated by `tests/fixtures/gen_golden.c`
(requires GLib, e.g. `pkg-config --modversion glib-2.0`).

## Bootable images (offline, unprivileged)

```bash
bootc-qcow2-builder \
  quay.io/fedora/fedora-bootc:45 bootable.qcow2
```

Produces a GPT + ESP + OSTree-deployment layout entirely unprivileged and
without running the image's installer. Works natively on macOS and Linux.
Verified byte-exact SELinux contexts and `security.capability`
xattrs; boots to a login prompt. Design, requirements and caveats:
[`docs/bootable-offline.md`](docs/bootable-offline.md).

## Seeding machine identity

A manifest is the seed input: `machine_id` plus file stanzas whose
paths pick the destination. Write one by hand
(`examples/seed/hci-01.toml` in the main repository shows the format)
or generate one per machine:

```bash
bootc-qcow2-builder \
  --seed=seeds/hci-01.toml \
  docker://localhost/ucore-hci-k3s:stable hci-01.qcow2
```

For a k3s cluster, `ucore-seedgen` writes the manifests from one
cluster table. It lives in `seedgen/` of the main repository and owns
all the k3s and ucore knowledge; this tool knows none of it:

```bash
go build -C seedgen -o ucore-seedgen .
podman run --rm --entrypoint /usr/bin/cat \
  localhost/ucore-hci-k3s:stable /etc/rancher/k3s/config.yaml \
  > config.yaml
ucore-seedgen --table=nodes.toml --image-config=config.yaml --out=seeds/
```

One generic image serves many machines. Build one disk per machine and
seed it with the identity of that machine: machine ID, host name,
network profile, hosts file, k3s role, and the SSH keys of the `core`
account. The manifest holds `machine_id` and file stanzas; each stanza
path names the booted machine and picks the destination: `/var/...`
lands in the stateroot var, `/etc/...` lands in the deployment `/etc`
and replaces the image copy. Images with a transient `/etc` never read
that copy, and the build refuses `/etc` stanzas there. The cluster
table that feeds the generator is `examples/nodes.toml`.

The tool carries no k3s or ucore knowledge; the generator owns it.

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
a disk that has booted: its `/var` holds the identity and cluster state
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

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the detailed pipeline,
[`docs/ostree-format-reference.md`](docs/ostree-format-reference.md) for the OSTree object formats, and [`docs/troubleshooting.md`](docs/troubleshooting.md) for common errors.

## Composefs

Composefs support is planned; see
[`docs/composefs-support.md`](docs/composefs-support.md).

## License

Apache-2.0

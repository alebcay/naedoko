# bootc-qcow2-builder

Convert bootc container images into QCOW2 disk images for CI environments.

The tool is implemented in pure Go. It parses the OSTree object store (bare-split-xattrs mode), walks the root filesystem tree, and writes an auto-sized GPT + ext4 filesystem into a qcow2 container. It runs unprivileged and works on Linux and macOS without the `ostree` binary, `mkfs.ext4`, `qemu-img`, or loop devices.

> **Status (2026): partially wired.** Every building block works and is
> tested — the pure-Go parser, the EXT4 writer, and the pure-Go qcow2 writer
> are all done and verified. However, the end-to-end CLI pipeline (image load
> → tree walk → file write → qcow2) is not wired yet. See the "Current status"
> table below and [`docs/architecture.md`](docs/architecture.md).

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
                  │
                  ▼
qcow2 container       (pure-Go v2 writer, big-endian)
```

The tool does **not** build bootc images itself. Build those first with
`bootc build`, then convert with this tool.

## Current status

| Component | Status |
|-----------|--------|
| OSTree LZMA/zlib/raw decompression | ✅ Complete |
| GVariant decoder (commit / dirtree / dirmeta / xattrs-link) | ✅ Complete |
| Real OSTree object parsing (big-endian uints) | ✅ Complete — verified against the real Fedora bootc image (65 layers, ~38k files) |
| Recursive tree walk (`parser/tree_walk.go`) | ✅ Code complete, not yet wired to CLI |
| Layer loading (`cmd/ostree/loader.go`) | ⚠️ Skeleton — manifest + layer-tar parsing work; untested end-to-end |
| GPT + ext4 creation (go-diskfs) | ✅ Complete |
| Symlink creation | ✅ Complete |
| Owned file writing (uid/gid/mode) | ✅ Complete |
| Pure-Go qcow2 v2 writer (header/refcount/L1/L2/data) | ✅ Complete — verified byte-for-byte against `qemu-img` |
| `QCOW2Builder` / `Execute` / `BuildImage` | ✅ Complete |
| Test suite (`go test ./...`) | ✅ Passing |
| CLI end-to-end wiring (image → qcow2) | ❌ Not yet wired |
| SELinux/extended-attribute writes | ❌ Not implemented |
| Symlink target resolution in CLI walk | ❌ Not yet wired |
| Bootloader / initrd handling | ❌ Not supported |
| Composefs backend | ❌ Planned — see `docs/composefs-support.md` |

## Requirements

| Tool | Purpose | Notes |
|------|---------|-------|
| Go 1.25+ | Building the tool | Required |
| `podman` or `docker` | Pulling images from registries | Optional — only needed to pull from registries |
| `qemu-img` | Validating output | Optional — used by round-trip tests |

The tool intentionally does **not** require `ostree`, `mkfs.ext4`, `mtools`, or loop devices at runtime.

## Building

```bash
cd cmd/ostree
go build -o bootc-qcow2-builder .
```

The resulting binary is self-contained.

## Usage

```bash
bootc-qcow2-builder [OPTIONS] <image-reference> <output-qcow2>
```

Arguments:

- `image-reference` — OCI image reference, e.g. `docker://ghcr.io/org/image:tag`, `oci://./path`, or a path to an already-extracted docker-save directory
- `output-qcow2` — path for the output QCOW2 file

Options:

- `-h, --help` — show usage
- `--ver, --version` — show version
- `-v, --verbose` — verbose output

> **Note**: the end-to-end path is **not fully wired**. The CLI currently prints the usage text and exits cleanly. The working pieces are exercised through `go test ./...` and the unit tests in `filesystem/` and `parser/`.

## Testing

```bash
cd cmd/ostree
go test ./...
```

Tests that need `qemu-img` skip gracefully if it is not available.

## Output validation

```bash
qemu-img info output.qcow2   # inspect size, virtual size, format
qemu-img check output.qcow2  # validate container integrity
```

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the detailed pipeline,
[`docs/ostree-format-reference.md`](docs/ostree-format-reference.md) for the OSTree object formats, and [`docs/troubleshooting.md`](docs/troubleshooting.md) for common errors.

## Composefs

Composefs support is planned; see
[`docs/composefs-support.md`](docs/composefs-support.md).

## License

Apache-2.0

# Self-Contained Implementation (historical)

> **Note (2026-12-18):** historical migration document. Paths and the
> file-level layout it references (`filesystem/diskfs_ext4.go`,
> `parser/`) no longer exist; see `docs/code-layout.md` and
> `docs/architecture.md` for the current state. The tool has since been
> reduced to a single mode with no mode flags; the appliance and
> BIB-style modes are gone.

## Goal

Make `bootc-qcow2-builder` fully self-contained: no external shell tools,
no root, no loop devices, no `ostree` binary, no `mkfs.ext4`.

## What is implemented

| Stage | Implementation | Status |
|-------|----------------|--------|
| OSTree object decompression (LZMA/zlib/raw) | `parser/decompress.go` | ✅ Pure Go |
| GVariant decoder | `parser/gvariant.go` | ✅ Pure Go, golden-tested |
| Commit/dirtree/dirmeta/xattrs-link parse | `parser/real_objects.go` | ✅ Pure Go, golden-tested |
| Tree-walk engine | `parser/tree_walk.go` | ✅ Pure Go, tested |
| Image layer loading | `loader.go` | ✅ Pure Go (plain + gzip layers), tested |
| Image resolution | `extract.go` | ✅ Pure Go (dir, archive, OCI layout) |
| EXT4 creation + file writes | `filesystem/diskfs_ext4.go` | ✅ Pure Go (go-diskfs) |
| QCOW2 container writer | `filesystem/qcow2.go` | ✅ Pure Go — `qemu-img check` clean |
| Builder orchestration | `filesystem/diskfs_qcow2.go` | ✅ Pure Go |
| CLI wiring | `main.go` | ✅ Pure Go |

## What requires external tools today

Only image loading:

| Stage | External tool | Status |
|-------|---------------|--------|
| Pulling from a registry | `podman`/`docker save` | ⚠️ Optional |
| Reading a docker-save archive | Pure Go (`archive/tar`) | ✅ Pure Go |

The tool's final image build requires no external tools.

## What is deferred

1. **SELinux/xattrs writes** — diskfs ext4 has no public `SetXattr`; files
   with xattrs are written without their xattrs. The walker reports the count
   of skipped xattrs with `-v`.
2. **Composefs backend** — detection + parsing; see
   `docs/composefs-support.md`.
3. **Memory optimization** — currently all objects are loaded in memory
   (~2 GB). A streaming approach is possible later.
4. **Bootloader / initrd** — out of scope for CI smoke testing.

## Dependencies

- `github.com/diskfs/go-diskfs` v1.9.6 — filesystem creation
- `github.com/ulikunitz/xz` — LZMA decompression
- Go stdlib: `archive/tar`, `encoding/json`, `crypto/sha256`, `encoding/hex`

## Risks

- SELinux/xattrs writes are not yet supported.
- On macOS, full image tests require qemu-img (Homebrew); tests that need it
  skip gracefully without it.
- The qcow2 writer produces v2 (compat 0.10) images. Readers that only
  support qcow2 v3 should be fine, since v2 is a subset.

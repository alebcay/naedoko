# Self-Contained Implementation

## Goal

Make `bootc-qcow2-builder` fully self-contained: no external shell tools,
no root, no loop devices, no `ostree` binary, no `mkfs.ext4`.

## What is implemented

| Stage | Implementation | Status |
|-------|----------------|--------|
| OSTree object decompression (LZMA/zlib/raw) | `parser/objects.go` | ✅ Pure Go |
| GVariant decoder | `parser/gvariant.go` | ✅ Pure Go |
| Commit/dirtree/dirmeta/xattrs-link parse | `parser/real_objects.go` | ✅ Pure Go |
| Tree-walk engine | `parser/tree_walk.go` | ✅ Pure Go |
| Image layer loading | `loader.go` | ⚠️ Skeleton |
| EXT4 creation + file writes | `filesystem/diskfs_ext4.go` | ✅ Pure Go (go-diskfs) |
| QCOW2 container writer | `filesystem/qcow2.go` | ✅ Pure Go |
| Builder orchestration | `filesystem/diskfs_qcow2.go` | ✅ Pure Go |
| CLI wiring | `main.go` | ❌ Not done |

## What requires external tools today

Only image loading:

| Stage | External tool | Status |
|-------|---------------|--------|
| Pulling from a registry | `podman`/`docker save` | ⚠️ Optional |
| Reading a docker-save archive | Pure Go (`archive/tar`) | ✅ Pure Go |

The tool's final image build requires no external tools.

## What is deferred

1. **CLI end-to-end wiring** — `main.go` → `LoadLayers` → `WalkCommit` →
   EXT4 → qcow2. Runnable by hand via `go test` today.
2. **Image pull** — `podman save`/`docker save` is retained as an optional
   helper for pulling images from registries. A pure-Go OCI pull is possible
   but out of scope for now.
3. **Composefs backend** — detection + parsing; see
   `docs/composefs-support.md`.
4. **SELinux/xattrs writes** — diskfs ext4 has no public `SetXattr`; files
   with xattrs will be written without their xattrs.
5. **Symlink target resolution** — symlink targets come from the tar entry
   `linkname`; wired into the tree-walk but not the CLI.
6. **Memory optimization** — currently all objects are loaded in memory
   (~2 GB). A streaming approach is possible later.

## Dependencies

- `github.com/diskfs/go-diskfs` v1.9.6 — filesystem creation
- `github.com/ulikunitz/xz` — LZMA decompression
- Go stdlib: `archive/tar`, `encoding/json`, `crypto/sha256`, `encoding/hex`

## Risks

- SELinux/xattrs writes are not yet supported.
- Symlink target resolution is not yet wired into the CLI.
- On macOS, full image tests require qemu-img (Homebrew).

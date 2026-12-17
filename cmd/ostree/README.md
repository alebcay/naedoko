# OSTree parser

Pure-Go implementation of OSTree repository parsing for bootc images.
Works on Linux and macOS without the `ostree` binary or loop devices.

This document reflects the actual state of the code.

## What is implemented

### Compression and object loading

- `parser/objects.go` — `DecompressObject` detects LZMA (`0x5d`), zlib (`0x78`),
  and raw content.
- `parser/gvariant.go` — generic GVariant decoder: tuples (fixed/variable
  members with GLib-style `(i, a, b, c)` constants), dictionary entries
  (`{key}value`), arrays (fixed/variable elements), variants, maybe, and
  basic scalars. Integer payloads are big-endian per OSTree's convention.
- `parser/real_objects.go` — real object parsers:
  - `ParseCommitReal` — commit metadata dict, parent hash, related objects,
    subject/body, big-endian timestamp, root tree hash, root dirmeta hash.
  - `ParseDirMeta` — uid/gid/mode + xattrs.
  - `ParseDirTree` — files (name, hash) and directories (name, tree, meta).
  - `ParseXattrsLink` — file xattrs.
- `parser/tree_walk.go` — recursive tree-walk engine with a callback-based
  interface.

### Filesystem

`filesystem/diskfs_ext4.go` — GPT partition table + ext4 filesystem creation
via go-diskfs. Unprivileged operation (in-memory backend).

- `WriteToFile` — writes a file with mode
- `WriteToFileWithOwnership` — writes a file with mode + uid/gid
- `CreateSymlink` — creates a symlink
- `RawImage` — returns the full raw disk image bytes after close

### QCOW2 writer

`filesystem/qcow2.go` — pure-Go v2 qcow2 writer:

- Header (72 bytes, big-endian)
- Refcount table (one entry per cluster)
- L1 table (one entry per L1 table)
- L2 tables (one entry per cluster)
- Data region (exactly virtual size, tail cluster zero-padded)

Produces images that round-trip byte-for-byte through `qemu-img convert -f
qcow2 -O raw`.

### Builder orchestration

`filesystem/diskfs_qcow2.go` — `QCOW2Builder` builds an ext4 image, wraps it
in a qcow2 container, and returns valid bytes. `Execute`/`BuildImage` aliases.

## What is not wired yet

- CLI extraction/walk/build pipeline
- SELinux/xattr writes (no public `SetXattr` in diskfs ext4)
- Symlink target resolution in the tree-walk
- Composefs backend

## Usage

```go
import "github.com/bootc-qcow2-builder/cmd/ostree/parser"

// Decompress an object
data, err := os.ReadFile("objects/ab/cdef...")
raw, err := parser.DecompressObject(data)

// Parse a real commit
commit, err := parser.ParseCommitReal(raw)

// Parse a dirmeta / dirtree / xattrs-link
meta, err := parser.ParseDirMeta(raw)
tree, err := parser.ParseDirTree(raw)
xattrs, err := parser.ParseXattrsLink(raw)
```

## Format reference

See [`docs/ostree-format-reference.md`](../../docs/ostree-format-reference.md) and
[`docs/architecture.md`](../../docs/architecture.md).

## Dependencies

- `github.com/ulikunitz/xz` — LZMA decompression
- `github.com/diskfs/go-diskfs` v1.9.6 — disk image manipulation

## Testing

```bash
cd cmd/ostree
go test ./...
```

# Architecture Guide

> **Status (2026-12): in progress.** The pipeline below describes the intended
> design. Every building block works and is tested today; the image-loading,
> tree-walk, and CLI stages are not wired end-to-end yet. See
> "What is implemented today" for the honest status of each stage.

## Design philosophy

1. **Reliability over features** — simple, well-understood operations.
2. **Transparency over magic** — each stage is a separate Go package with no
   hidden state.
3. **CI-native** — unprivileged operation; no root, no loop devices.

## Data flow (target)

```
┌─────────────────┐
│  OCI image ref  │  docker://..., oci://..., ./extracted-dir, ./archive.tar
└────────┬────────┘
         │ pure-Go extraction (archive/tar) — no ostree binary
         ▼
┌──────────────────────────────────┐
│  Container layers (tarballs)     │
│  - /sysroot/ostree/repo/objects  │
│  - /boot, /usr, /etc, ...        │
└────────────────┬─────────────────┘
                 │ pure-Go extraction
                 ▼
┌──────────────────────────────────┐
│  OSTree object store              │
│  - commit objects (GVariant)      │
│  - dirtree objects                │
│  - dirmeta objects                │
│  - .file content objects          │
│  - .file-xattrs-link objects      │
└────────────────┬─────────────────┘
                 │ pure-Go GVariant decoder
                 ▼
┌──────────────────────────────────┐
│  Recursive tree walk              │
│  - files (content, mode, uid, gid)│
│  - dirs  (mode, uid, gid)         │
│  - symlinks (tar linkname target) │
└────────────────┬─────────────────┘
                 │ go-diskfs
                 ▼
┌──────────────────────────────────┐
│  Raw GPT + ext4 image            │
│  - GPT partition table (34-sector header)
│  - Single ext4 partition          │
│  - Auto-sized from content        │
└────────────────┬─────────────────┘
                 │ pure-Go qcow2 writer
                 ▼
┌──────────────────────────────────┐
│  QCOW2 container                  │
│  - v2 format, big-endian          │
│  - Compatible with QEMU / KVM     │
└──────────────────────────────────┘
```

## What is implemented today

| Stage | Implementation | Status |
|---|---|---|
| Decompress OSTree objects | `parser/objects.go` — LZMA/zlib/raw | ✅ Done |
| GVariant decode | `parser/gvariant.go` — generic decoder (tuples, dict entries, arrays, variants, maybe, scalars) | ✅ Done |
| Commit / dirtree / dirmeta / xattrs-link parse | `parser/real_objects.go` — verified against the real Fedora bootc image | ✅ Done |
| Tree-walk engine | `parser/tree_walk.go` — recursive walk + callback interface | ✅ Code complete (not yet wired to CLI) |
| Image layer loading | `cmd/ostree/loader.go` — manifest parse + layer-tar parsing, last-writer-wins merge | ⚠️ Skeleton |
| ext4 creation | `filesystem/diskfs_ext4.go` — GPT + ext4, in-memory backend | ✅ Done |
| Symlink creation | `filesystem/diskfs_ext4.go` — `CreateSymlink` | ✅ Done |
| Owned file writing | `filesystem/diskfs_ext4.go` — `WriteToFileWithOwnership` | ✅ Done |
| QCOW2 writer | `filesystem/qcow2.go` — header/refcount/L1/L2/data, v2, big-endian | ✅ Done |
| Builder orchestration | `filesystem/diskfs_qcow2.go` — `Execute`/`BuildImage` | ✅ Done |
| CLI wiring | `main.go` | ❌ Not done |
| SELinux / xattr writes | — | ❌ Not done |
| Symlink target resolution in CLI walk | — | ❌ Not done |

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

Real rootfs paths (e.g. `usr/lib/modules/.../dtbs/...`) appear as tar hardlinks to the corresponding `.file` object — their content is delivered via the object, never as a copy of the content at the rootfs path.

## OSTree object model (bare-split-xattrs mode)

```
config:
[core]
repo_version=1
mode=bare-split-xattrs
```

Commit — GVariant: `(a{sv}aya(say)sstayay)`

```
[0] a{sv}    metadata dict (string -> variant)
     version, ostree.linux, ostree.bootable, ostree.container-cmd,
     rpmostree.inputhash, ostree.composefs.digest.v0, ...
[1] ay       parent commit hash (32 bytes; empty for initial commits)
[2] a(say)   related objects: (name, hash)
[3] s        subject
[4] s        body
[5] t (BE)   timestamp, big-endian int64
[6] ay       root tree hash (32 bytes)
[7] ay       root dirmeta hash (32 bytes)
```

Dirmeta — GVariant: `(uuua(ayay))`

```
[0] u (BE)   uid
[1] u (BE)   gid
[2] u (BE)   mode (e.g. 0o40755)
[3] a(ayay)  xattrs: per entry (name ay, value ay)
```

Dirtree — GVariant: `(a(say)a(sayay))`

```
[0] a(say)    files: (filename, sha256-32-bytes)
[1] a(sayay)  directories: (dirname, tree_hash, dirmeta_hash)
```

File — raw bytes (no header). For symlinks, content is empty; the target is in the outer tar entry's `linkname`.

File-xattrs-link — GVariant: `a(ayay)`. Per entry: `(name ay, value ay)` — keys/values with trailing NUL bytes (not NUL-terminated UTF-8 strings, unlike GVariant `s`).

**Integer payloads are big-endian** — dirmeta mode, uid/gid, and the commit timestamp are stored big-endian inside GVariant even though the generic GVariant format uses little-endian.

## QCOW2 writer layout

`filesystem/qcow2.go` writes a v2 qcow2 container:

```
[0 .. headerPad)   72-byte header, big-endian, zero-padded
[refcountOff..)    refcount table — 1 × 4-byte entry per data cluster
[l1Offset..)       L1 table — 1 × 8-byte entry per L1-slot
[l2Offset..)       L2 tables — clusterSize/8 entries each (16 KiB clusters = 2 KiB each)
[dataOffset..)     data region — virtualSize bytes, tail cluster zero-padded
```

Header fields (all big-endian): magic `QFI\xfb`, version 2, backing offset 0, explicit size not stored (reads virtual size from refcount table / L1 entries), cluster bits, L1 table offset, L1 table size. This layout was verified byte-for-byte against `qemu-img convert -f qcow2 -O raw`.

## Image extraction pipeline (target)

```go
manifest := ParseManifest(manifestPath)          // cmd/ostree/loader.go
store    := EmptyObjects()
for _, lay := range manifest.Layers {
    loadLayerInto(lay, store)                    // last-writer-wins
}
commit   := parseCommit(store.Commits[commitHash])
WalkCommit(ObjectLoader(store), FileResolver(store), writer, commit.TreeHash, commit.DirMetaHash)
rawImage := ext4FS.RawImage()
qcow2    := filesystem.WriteQCOW2Bytes(rawImage)
```

## Partition table

The EXT4 filesystem is wrapped in a GPT partition table (34-sector GPT header at sector 0-1, sector 1-33). Partition 1 = `LinuxFilesystem` starting at sector 34. go-diskfs's `gpt.Table` handles this; v1.9.6 is the pinned version.

## Filesystem

`filesystem/diskfs_ext4.go` uses go-diskfs for filesystem creation and file writes. All file writes go through diskfs's `Mkdir`/`OpenFile`/`Chmod` and a new `Chown` wrapper. The ext4 image is built in memory (`memoryBackend`) so it is unprivileged and runs on macOS.

## Error handling

- `LoadObjectStore` fails fast on manifest/layer errors.
- `WalkCommit` fails on missing commit/tree/dirmeta objects.
- `WriteQCOW2File` fails on truncation/write errors.
- `go test ./...` covers the writer, reader, builder, and parser.

## Resource profile

| Stage | Memory | Disk |
|---|---|---|
| Loading manifest + layers | ~2 GB for a large image | ~2 GB tar extraction |
| Building ext4 | image size + 10% uncompressed | — |
| Wrapping qcow2 | image size + 10% | ≈ image size |

## Security model

- No privileges required (no root, no loop devices).
- No network access needed for validation.
- The image is read-only; no writes outside the output path.

## Roadmap

1. Wire CLI to `ParseManifest` → `LoadObjectStore` → `WalkCommit` → `WriteQCOW2File`.
2. Add SELinux/xattrs-link writes (diskfs has no public `SetXattr`).
3. Symlink target resolution (already parsed; needs wiring into the CLI walk).
4. Composefs backend (`docs/composefs-support.md`).

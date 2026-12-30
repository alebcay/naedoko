# Composefs support

> This file is superseded. See `docs/composefs-native.md` for the current
> format reference and `docs/architecture.md` for the pipeline mode section.

## Disposition

This file was written under `naedoko:composefs` against the go-diskfs
tree and the pre-V1 composefs assumptions. Two parts of it are not true
for the current implementation and are no longer authoritative:

- The detection strategy (a `.composefs` glob at a handful of candidate
  paths) does not match the current detector. The detector now checks the
  composefs-native marker `usr/lib/composefs/setup-root-conf.toml` with
  no `prepare-root.conf` and no `ostree/repo/config`, and it preserves
  `ComposefsWithoutRepo` as an error for `.ostree.cfs` without a backing
  repo. The current rule lives in
  `crates/naedoko-oci-image/src/detect.rs`.
- The proposed parser path (Go superblock magic `0x434F4D50`,
  inode-table walk, pure-Go parser, phase plan) was not taken. The
  implementation follows ruling 1 of
  `docs/plans/2026-12-30-composefs-native.md`: first-party EROFS emission
  already in `crates/naedoko-erofs` with SHA-512 fs-verity, the repository
  writer in `crates/naedoko-erofs/src/repo.rs`, and the pipeline dispatch
  at `crates/naedoko/src/pipeline/{store,sysroot,boot}.rs`. The Go-anchored
  format notes (`docs/erofs.md`) and the citations that anchor them are
  the authority for on-disk facts.

What remains true is folded into `docs/composefs-native.md`:

- The upstream sources (bootc's `bootc-composefs` backend and
  composefs-rs) and the stability claim since bootc v1.16.0.
- The repository layout idea at `/sysroot/composefs` (objects by
  content address, images by id) — the names and the fs-verity basis are
  accurate, the exact `meta.json` fields, the `objects/<2>/<126>` shard
  rule, and the `images/<hex>` symlink rule with citations are now pinned
  in `docs/composefs-native.md` and in
  `crates/naedoko-erofs/src/repo.rs`.

Use `docs/composefs-native.md` and `docs/erofs.md` for any format work.
This pointer file stays so that links from older tags still direct readers
to the current reference.

## Original content

The file below is the content this document replaced. It is kept here
as context, not as a specification.

---

## Overview

**composefs** is a newer content-addressable filesystem format used by
Fedora/Red Hat for container images, adopted as an alternative to OSTree.

| Aspect | OSTree | composefs |
|--------|--------|-----------|
| Storage | Objects in `objects/` | Single `composefs` image file |
| Verification | SHA256 hashes | fsverity (kernel-verified) |
| Mount | FUSE or kernel module | Loop mount + composefs kernel module |
| Tooling | `ostree` CLI | `composefs` CLI + `mkcomposefs` |
| Adoption | Mature, broadly used | Newer, Fedora 39+ default |

bootc can produce images with either backend:

```bash
bootc build --format oci                # OSTree (current default)
bootc build --format oci --composefs    # composefs
```

## Original detection note

The proposal used Go with `os.Stat` checks for
`sysroot/ostree/repo/config` or `ostree/repo/config` (OSTree) and glob
checks for `*.composefs` at candidate paths (composefs). A pure-Go
composefs parser would have followed with superblock, inode table, and
file extraction.

The current detector is described above and the Go proposal was not
implemented.

## Original interface note

The proposal imagined a Go `Backend` interface with `Detect` and
`Checkout` and two implementations `OSTreeBackend` and
`ComposeFSBackend`.

The Rust pipeline instead has four backends (`Ostree`, `Composefs`,
`Repoless`, `ComposefsNative` in `detect.rs`) with three seam sites in
the store, repo staging, and deployment build branches. No new flag was
added; detection decides the mode.

## Original timeline

| Task | Effort |
|------|--------|
| Format research + superblock parsing | 8-16 hrs |
| Inode table parsing | 16-24 hrs |
| File extraction + metadata | 16-24 hrs |
| fsverity verification | 8-16 hrs (optional) |
| Integration + testing | 16-24 hrs |
| **Total** | **64-104 hrs** |

The timeline referred to the pure-Go parser effort. The first-party
Rust emitter already handled the V1 shape; the wave added the fs-verity
Merkle, the metacopy payload, the repository writer, and the three
pipeline seams instead.

## Original recommendation

1. **Phase 1 (current)**: OSTree support, complete and working
2. **Phase 2**: composefs detection + pure-Go parser, wired into the same
   checkout interface
3. **Phase 3**: full replacement of the OSTree-only pipeline with a
   backend-agnostic interface

The delivered path is described in
`docs/plans/2026-12-30-composefs-native.md` and in
`docs/architecture.md`.

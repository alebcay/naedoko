# Code layout and package guide

How the Go code in this repository is organized and what it does.

`naedoko` converts bootc container images to bootable QCOW2
disk images. It is pure Go: it parses the OSTree object store
(bare-split-xattrs mode) directly from the image layers and writes a GPT +
ESP + ext4 image into a qcow2 container. It runs fully unprivileged and
offline on Linux and macOS.

This document reflects the actual state of the code (2026-12-22).

## Module layout

```
cmd/naedoko/   main.go — thin: flags → dispatch
internal/cli/              command-line parsing, dispatch, usage (single mode)
internal/image/            resolveImage: docker-save / OCI layout resolution
internal/backend/          backend detection (OSTree vs composefs vs repo-less)
internal/containerfs/      docker/OCI layer flattener → stage.Tree (8a)
internal/selinux/          file_contexts labeler, libselinux-faithful (8b)
internal/composefs/        composefs EROFS reader → stage.Tree (6a), writer (6b)
internal/ostree/           pure-Go OSTree object-store reader
internal/stage/            generic in-memory filesystem tree (no OSTree deps)
internal/pipeline/         orchestration: offline build, GPT assembly, qcow2 conversion
internal/esp/              minimal FAT32 ESP writer
internal/disk/             ext4 bare writer, sparse qcow2 writer, GPT helpers
internal/ext4/             first-party ext4 writer, ported from upstream
                           go-diskfs (see docs/ext4-writer.md)
internal/bootable/         REMOVED 2026-12-18 (BIB-style mode)
internal/testutil/         fixtures (golden objects, synthetic bootc image, composefsfx)
hack/                      the exec-command purity gate
tests/                     shell smoke tests + GLib fixture generator
```

## internal/cli

Single mode, no mode flags. Parses `--disk-size=N`, `-v`,
`--ver/--version`, `-h/--help`. Resolves image reference and output path
(exactly 2 positionals), calls `pipeline.RunOfflineBootable`.

## internal/image

- `extract.go` — `ResolveImage(imageRef)` for docker-save directories,
  docker-save archives (optionally gzip), OCI layouts (`oci://`), and
  registry pulls via `podman`/`docker save`. Returns layer tar paths and
  the config blob; missing/unreadable layers fail fast.
- `manifest.go` — docker-save `manifest.json` parsing.

## internal/backend

- `detect.go` — `Detect(layerPaths)` examines layer tar headers (plain and
  gzip) and reports the image's backend: OSTree (a `sysroot/ostree/repo/config`
  entry is present), Composefs (a composefs artifact — `.ostree.cfs` anywhere,
  or `*.cfs`/`*.composefs` in the image root, `ostree/` or `sysroot/` areas —
  together with a repository config to back it), Repoless (a bootc marker
  entry — `usr/bin/bootc`, `usr/libexec/bootc`, `usr/lib/bootc/install/` —
  without a repository; Phase 8 synthesizes one), or an actionable error for
  anything else. A repository config always wins over the bootc marker. The
  composefs tools under `usr/` never count as artifacts.

## internal/containerfs

- `flatten.go` — `Flatten(layerPaths)` / `FlattenWithStats`: applies
  docker-save/OCI layer tars in manifest order to a `stage.Tree` with
  full OCI semantics — whiteouts (`.wh.<name>`, `.wh..wh..opq`, the
  legacy char-device-0/0 form), hardlinks with shared content (a
  hardlink naming a symlink inode materializes as a symlink; bootc
  image layers hardlink `/usr` paths onto the repository's symlink
  `.file` objects), verbatim symlink targets, cross-layer type
  transitions, PAX xattrs (`SCHILY.xattr.*` raw, `LIBARCHIVE.xattr.*`
  base64), gzip layers; unsafe paths and device entries are rejected.
  Verified against `podman export` of the real ucore image (all
  67,560 entries match).
- `flatten_oracle_test.go` — env-gated podman-export comparison
  (`CONTAINERFS_IMAGE`, `CONTAINERFS_EXPORT`). Directory entries whose
  export descriptor is the podman-normalized `0755 root:root` form
  are verified against the image layers (the last `TypeDir` entry,
  matching the flatten's last-writer-wins rule) instead of against
  the export, which podman's zstd:chunked unpacker may have
  defaulted; everything else is compared against the export directly.

## internal/selinux

- `selinux.go` — a faithful port of the libselinux 3.11 `selabel_file`
  backend: `NewLabeler(file_contexts, homedirs, local, subs, subsDist)`
  and `Lookup(path, kind)` → context. Literal entries win before
  regexes; regexes are anchored `^(?:pattern)$` with dotall and the
  last matching line wins; the type column filters by file kind;
  `<<none>>` means no label; substitutions apply `.subs` then
  `.subs_dist` (chained once, first matching rule, whole-component `*`
  wildcards, the `/` destination slash rule). Verified against
  `matchpathcon` inside the real image: 67,560/67,560 paths match
  exactly.
- `oracle_test.go` — env-gated matchpathcon comparison
  (`SELINUX_FCONTEXTS`, `SELINUX_HOMEDIRS`, `SELINUX_LOCAL`,
  `SELINUX_SUBS`, `SELINUX_SUBS_DIST`, `SELINUX_ORACLE`,
  `SELINUX_PATHS`).

## internal/ostree (synthesis)

- `gvariant_write.go` — the GVariant serializer for object synthesis:
  packed tuple members, reverse-order tuple offset slots,
  ascending per-element array offsets with shared widths, variant
  values as child+NUL+type-string. Rules verified byte-exact against
  the GLib goldens and the reference repository.
- `synth.go` — Phase 8c encoders (`SynthXattrsLink`, `SynthDirMeta`,
  `SynthDirTree`, `SynthCommit`, `SynthFileChecksum`) plus
  `SynthesizeRepo` (labeled stage.Tree → complete bare-split-xattrs
  repository, deterministic, content-addressed dedup), `WriteRepo`
  (objects/, refs/, config; umask cleared so macOS symlinks read back
  0777) and `StoreFromSynthRepo` (an `ObjectStore` view over the
  synthesized repository so the repo-backed pipeline consumes it
  unchanged; content slices shared, never copied).
- `synth_realrepo_test.go` — env-gated gate against the real Fedora
  bootc repository (`OSTREE_REF_TAR`).

## internal/composefs

- `emit.go` — `EmitImage(tree, prefix)`: emits `.ostree.cfs` (EROFS) from
  the deployment subtree — CHUNK_BASED regular files (redirect/metacopy
  xattrs, no content), inline/plain directories, inline symlinks,
  inline-only xattrs, 256 root-level overlayfs whiteouts,
  `trusted.overlay.opaque` on the root. Emitted images are self-checked
  with `Validate`.
- `erofs.go` — `Parse`/`Validate`: decodes an emitted image with kernel
  on-disk rules and verifies the format invariants (slots never cross a
  block, dirents bytewise sorted, whiteouts only at root).
- `composefs.go` — `BuildTree(image, resolve, prefix)`: walks the embedded
  EROFS image (upstream read-only reader) and materializes a `stage.Tree`.
  Regular files carry content from the backing store via
  `trusted.overlay.redirect`; directories/symlinks carry modes/owners/SELinux
  from the EROFS metadata. Composefs `trusted.overlay.*` xattrs are dropped
  from the materialized (classic) tree.
- `xattr.go` — self-contained EROFS ibody and shared-xattr parser (upstream
  exposes no xattr getter).
- `artifact.go` — `FindArtifact(layerPaths)`: locates and reads the
  `.ostree.cfs` artifact in the layers.

## internal/ostree

Pure-Go reader for OSTree object stores (safe to depend on; no internal
imports):

- `decompress.go` — LZMA/zlib/raw object decompression.
- `gvariant.go` — generic GVariant decoder (tuples, dict entries, arrays,
  variants, maybe, scalars). Big-endian integer payloads.
- `real_objects.go` — `ParseCommitReal`, `ParseDirMeta`, `ParseDirTree`,
  `ParseXattrsLink`.
- `tree_walk.go` — callback tree-walk engine (`TreeWalker`).
- `closure.go` — `CollectClosure`: transitive closure from all commits.
- `loader.go` — `LoadObjectStore`: layer loading + `objects/` confinement.
- `select.go` — commit selection (newest by timestamp, stable by hash).

## internal/stage

Generic in-memory tree: paths, modes, ownership, xattrs, hardlink groups,
byte-order-sorted serialization helpers. OSTree-independent — the
OSTree-specific materialization lives in `internal/pipeline/offline_materialize.go`.

## internal/pipeline

- `offline_build.go` — the build: tree construction, closure prune, kernel
  sync, BLS, ESP, GPT, qcow2. `RunOfflineBootable` is the entry. The
  backend detection branches: repo-backed images load the object store
  from their layers; repo-less bootc images (Phase 8d) get one
  synthesized by `repoless.go` and then share every later step.
- `repoless.go` — the Phase 8d repo-less path: `buildRepolessStore`
  (flatten 8a → fstab/var.mount injection → label 8b → bootc
  commit-tree transform → synthesize 8c), `injectRepolessFstab`
  (the /boot bind fstab opt-out and the var.mount unit for images
  that carry coreos-boot-mount-generator; see the Phase 8d progress
  log for the generator-conflict analysis), `labelRepolessTree`
  (contexts from the image's own policy, looked up on the container
  paths before the `/etc` → `usr/etc` remap), `repolessCommitTree`
  (the ostree-rs-ext `EXCLUDED_TOPLEVEL_PATHS` semantics verified
  against the reference commit) and `stageSynthRepo` (repository
  staged from memory; mode-0000 objects never touch the host
  filesystem).
- `offline_materialize.go` — commit → `*stage.Tree` (files, symlinks, dirs,
  xattrs from `.file-xattrs-link`).
- `offline_disk.go` — GPT assembly + sparse qcow2 conversion.
- `offline_bootable.go` — comment header delegating to offline_build.go.
- `offline_helpers.go` — xattrs-link application helpers.
- `run.go` — REMOVED 2026-12-18 (default/CI mode).

## internal/disk

- `ext4_bare.go` — bare ext4 image writer used by the offline pipeline
  (files, dirs, symlinks, hardlinks, SELinux xattrs at creation,
  `lost+found`).
- `qcow2.go` — sparse v2 qcow2 writer plus a lazy reader
  (`OpenQCOW2` serves the guest disk over `ReadAt`, decompressing
  compressed clusters on demand; `ReadQCOW2ImageBytes` is a thin
  wrapper that expands the whole disk).
- `fileentry.go` — `FileEntry` (shared between ext4 bare writer and pipeline).
- `diskfs_interface.go` — `Directory`, `Entry`, `EntryType` (retained for the
  Btrfs placeholder filesystem, which fails loudly until implemented).
- `types.go` — `FilesystemType` (ext4/xfs/btrfs enum).
- `diskfs_btrfs.go` — placeholder stub; fails loudly (`ErrNotImplemented`-class
  errors) until a real Btrfs writer lands (descoped from Phase 6c).
- `xfs.go`, `xfs_layout.go`, `xfs_write.go`, `xfs_format.go`, `xfs_ag.go`,
  `xfs_inode.go`, `xfs_dir.go` — pure-Go XFS (v5) root filesystem writer
  (Phase 6c): allocation groups, packed 512-byte AGF/AGI/AGFL sectors,
  short-form v5 btrees, short-form/BLOCK/LEAF1/NODE directories, dense
  inode numbering, two-level inobt with sibling chain, inline SELinux
  xattrs, zeroed log at the end of the last AG.
- `xfs_verify.go` — `VerifyXFSImage`: structural verifier used by the
  tests and the pipeline self-check (superblock/AG headers CRC, btree
  CRC and ordering, cntbt == bnobt cross-check, inobt tree walk,
  directory trees, extent maps, xattrs, hardlinks, link counts).
- `memory_backend.go` — in-memory backend for tests and image assembly.
- `readerat_backend.go` — read-only `backend.Storage` over an
  `io.ReaderAt` (a lazy `QCOW2Reader` feeds `ext4.Read` through it).
- `mode.go`, `types.go` — mode/type helpers.

## internal/esp

- `fat32.go` — minimal FAT32 writer (8.3 names, reproducible layout) for the
  EFI System Partition; consumes the image's shim/GRUB2 payloads.
- `esp.go` — ESP assembly orchestration (source shim/GRUB2 from the image,
  write FAT32 image).

## internal/ext4

The first-party ext4 writer, ported from the `filesystem/ext4`
subtree of upstream `github.com/diskfs/go-diskfs` with six local
changes inlined (512-byte inodes, ibody xattrs, `lost+found`,
`Link()`, deterministic times, the VERITY feature bit).
`docs/ext4-writer.md` records the origin, the license notice for the
copied subtree, the determinism guarantee, and the upstream-tracking
policy. The ported upstream test suite runs as ordinary tests;
fixture-dependent tests skip when the fixtures are absent (regenerate
with `testdata/buildimg-nodocker.sh`).

## Dependencies

- `github.com/ulikunitz/xz` — LZMA decompression
- `github.com/diskfs/go-diskfs` — plain upstream module: erofs reader, GPT, backends (the ext4 writer is ours)
- `github.com/google/uuid` — filesystem UUIDs
- `github.com/go-test/deep` — the ported ext4 suite's tests only

## Testing

```bash
go test ./...          # the whole module, including the ported ext4 suite
```

The parser tests use GLib-produced golden fixtures (see
`tests/fixtures/gen_golden.c` and `internal/testutil/golden/golden.go`). The
end-to-end tests build a synthetic bootc image and verify the qcow2 output
by reading the ext4 back. Tests that need `qemu-img` skip gracefully if it
is not available.

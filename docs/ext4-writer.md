# The ext4 writer — provenance record

`internal/ext4` reads and writes ext4 filesystems. It writes the ext4
root filesystem, the default root of the images naedoko emits. The
package is first-party code. This document records where it came from,
what it changes against its origin, and how it tracks upstream. The
package note (`internal/ext4/doc.go`) points here.

## Origin

The package is a port of the `filesystem/ext4` subtree of
`github.com/diskfs/go-diskfs` v1.9.6. naedoko also requires that module
unmodified: it supplies the erofs reader, the GPT partition code, and
the storage backends. The ext4 writer itself is ours.

History: the subtree first lived in this repository as a vendored,
patched copy of upstream (a never-published fork module). On 2026-12-22
the port replaced that arrangement. The patched subtree moved to
`internal/ext4`, the patch semantics were inlined, and the vendored
tree, the patchset and all the machinery around them (the verify,
refresh and test scripts, the CI steps, the workspace shim) were
deleted. The git history keeps the full record.

The copy was pure. Apart from import paths, the `.go` files matched
the vendored tree byte for byte at port time. Exactly three `.go`
deltas now separate the subtree from the vendored tree, all recorded
in this document: the determinism changes in `ext4.go` (the four
superblock times at epoch zero and the HTREE seed derived from the
filesystem UUID), the skip guards added to the test files, and the
new `doc.go`. A golden-image test pins the SHA-256 of a full writer
build (`internal/disk/ext4_equivalence_test.go`), so accidental
drift from the recorded bytes fails the build.

What was copied:

- `filesystem/ext4/` → `internal/ext4/` — the writer, the reader, the
  full upstream test suite, `crc/`, `md/`, `testdata/`, and the two
  upstream notes (`ext4.md`, `ext4-hash-spec.md`).
- `filesystem/internal/testutil/` → `internal/ext4/internal/testutil/`.
  Go's internal-package rules block the upstream import path from
  another module, so this helper travels with the port.
- `doc.go` was added: the package-level provenance note.

The subtree imports seven packages from the upstream module —
`backend`, `backend/file`, `filesystem`, `testhelper`, `sync`,
`util/bitmap`, `util/slices` — and uses them unmodified from upstream.

## License

naedoko is Apache-2.0 (see the root `LICENSE` file). The copied subtree
keeps its upstream license: **MIT**. The ported files carry no
per-file license headers, and the `LICENSE` copy that traveled with the
vendored tree was deleted with it. `internal/ext4/LICENSE` carries the
upstream file, byte-identical to v1.9.6. This document also reproduces
it in full (see the end of this document).

Some earlier internal records call the subtree Apache-2.0. They are
wrong. The upstream `LICENSE` file is the authority, and it is the MIT
notice reproduced below.

## The six inlined changes

The vendored tree carried an ordered patchset of eight patches against
upstream. Two of them are not writer semantics:

- **00 — test-fixture plumbing.** The upstream test suite was made
  runnable against fixtures generated without a privileged mount:
  `testdata/buildimg-nodocker.sh` (podman or docker plus e2fsprogs; no
  mount, no root) and test adaptations that derive
  fixture-dependent expectations from the fixture instead of
  hard-coding them. Test-only; it does not change output bytes.
- **07 — the vendored module path.** Died with the vendored tree. The
  port lives under naedoko's own module path, so no rename patch is
  needed.

Patches 01–06 changed writer behavior. They are inlined in
`internal/ext4`:

1. **Inode geometry** (01). Inodes are 512 bytes; upstream writes 256.
   `i_extra_isize` is fixed at 32 in the on-disk inode, and the inode
   size round-trips consistently. The larger inode body is what leaves
   room for the ibody xattrs below.
2. **In-inode (ibody) xattrs** (02). `FileSystem.SetXattrs` writes
   extended attributes into the inode body; the reader parses them
   back. Xattrs therefore survive every read-modify-write round trip
   (write, chmod, chown). A corrupt ibody is a hard error, never a
   silent drop. The on-disk layout follows the kernel's rules for
   ibody attributes; the implementation is `internal/ext4/xattr.go`
   and `internal/ext4/inode.go`. For the format itself, see the ext4
   documentation in the Linux source tree
   (`Documentation/filesystems/ext4/inodes.rst`).
3. **`lost+found` at format** (03). The writer creates `lost+found`
   (mode 0700, root:root) when it formats, like mke2fs.
4. **`Link()`** (04). Hard links to an existing inode: directories are
   rejected, nlink is incremented, the inode checksum is updated.
   Upstream returns `ErrNotImplemented` here. naedoko uses hardlink
   groups to share deployment payload inodes with the repository,
   which roughly halves the image content.
5. **Zero inode times** (05). Every inode-creation path writes
   `time.Unix(0, 0)` for mtime, atime, ctime and btime. This is
   ostree's reproducible-build convention, applied at creation so no
   later pass can forget it.
6. **The VERITY feature bit** (06). The format sets the
   read-only-compatible VERITY feature (ro_compat 0x8000) by default.
   ostree requires this bit to enable fs-verity on the composefs image
   at boot.

## Determinism

The vendored tree was never fully deterministic. Its patch 05 zeroed
the inode times only. The port's golden gate found the rest: the
superblock carries four wall-clock times, and the format wrote a random
HTREE hash seed. Six builds of one input produced six different images;
the differences stayed inside those bytes.

The port fixes both:

- The four superblock times — `s_wtime`, `s_mtime`, `s_mkfs_time`,
  `s_lastcheck`, with their high bytes — are epoch zero, like the inode
  times.
- The HTREE seed is derived from the filesystem UUID: the first 16
  bytes of SHA-256 over the UUID bytes. Identical UUIDs give identical
  seeds; different UUIDs still give different seeds.

Identical inputs now produce identical bytes. The golden test pins the
SHA-256 of a full image; no bytes are normalized away.

## Upstream tracking

There is no automatic sync and no byte-identity gate any more. The copy
is tracked like any other first-party code:

- Watch upstream go-diskfs for ext4 fixes worth having. Apply them to
  `internal/ext4` by hand (cherry-pick), keep the six inlined changes,
  and run `go test ./...`.
- The format target is stable, so upstream changes are expected to stay
  small and rare.
- The golden test and the ported upstream suite guard every change.

## Option B — giving the changes back to upstream

Four of the six semantics are upstreamable as they stand. This is the
submission plan carried over from the vendored-tree era:

| Upstream PR | Unblocks |
|---|---|
| Make inode size and `i_extra_isize` format-time options (defaults unchanged) | inode geometry |
| In-inode xattr support plus `SetXattrs` | ibody xattrs |
| Implement `Link()` | `Link()` |
| Create `lost+found` at format | `lost+found` |

If these land upstream, naedoko may later drop the port and use
upstream's implementation. The zero-times and VERITY changes stay
local policy either way: they are build-policy choices, not features
upstream would take as defaults. This give-back is a later track; it
is out of scope for the port.

## The test suite and the fixtures

The ported upstream suite runs as ordinary tests (`go test ./...`).
Tests that read `testdata/dist/*` skip, with a pointer to the
generator, when the fixtures are absent. Tests that exec `e2fsck`,
`debugfs` or `mkfs.ext4` skip when the tools are missing. Generate the
fixtures with `testdata/buildimg-nodocker.sh` (podman or docker; no
privileged mount). The upstream docker variant of the generator was
deleted with this change; `buildimg-nodocker.sh` is the generator.

## The Rust writer

`crates/naedoko-ext4` is a second implementation of the same format. It is spec-driven: the format reference is the kernel documentation at <https://docs.kernel.org/filesystems/ext4/> plus the six semantics recorded in this document. It is not a translation of `internal/ext4` or go-diskfs. One exception is the directory hash, whose algorithm the kernel docs do not spell out: the Rust writer reads those facts from `internal/ext4/dirhash.go` and `internal/ext4/md/md4.go`, both MIT-licensed. Like the Go writer, its specs carry the full 0o7777 permission set, so the setuid, setgid and sticky bits survive the write.

The two writers share the same oracle. Every scenario and variant round-trips through the Rust writer and the Rust reader. Where the tools exist, `e2fsck -fn` and `debugfs` validate the same images. Determinism is pinned by SHA-256: the smoke scenario's digest is recorded in `crates/naedoko-ext4/tests/write_determinism.rs` and two builds of any input are byte-identical.

The journal is one divergence in allocation order. Go's `allocateExtents` slow path fills largest-free-run-first per group; the Rust writer chunks the journal and file data first-fit, each chunk bounded by the largest run one group can grant (`max_alloc_run` in `crates/naedoko-ext4/src/write/mod.rs`). Both produce multiple extents when no group holds the whole journal, which is always the case from a few GiB up: the size-capped journal spans whole block groups. The block placement differs; the on-disk contract (jbd2 superblock at the first extent, inode 8 covering every journal block) is the same.

## License notice for `internal/ext4`

The following is the `LICENSE` file of `github.com/diskfs/go-diskfs`
v1.9.6, reproduced verbatim. It covers the copied subtree.

```
MIT License

Copyright (c) 2017 Avi Deitcher

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

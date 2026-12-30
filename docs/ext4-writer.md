# The ext4 writer

`crates/naedoko-ext4` writes and reads ext4 filesystems. It produces the
ext4 root filesystem, the default root of the images naedoko emits. This
document records where the crate came from, what it does, and how it
tracks upstream format changes.

## Sources

The format reference is the kernel ext4 documentation at
<https://docs.kernel.org/filesystems/ext4/>: superblock, block groups,
extents, HTREE directories, extended attributes, journal, and checksums.

The kernel documentation does not spell out the HTREE hash algorithm.
The directory hash constants and rules in the Rust writer are read as
facts from the MIT-licensed `internal/ext4/dirhash.go` and
`internal/ext4/md/md4.go` that the Go implementation carried. That is the
only code lineage the Rust crate inherits; it is not a translation of the
Go writer or of go-diskfs.

The six writer semantics that the Go tree inlined are recorded here as
the contract the Rust writer preserves: 512-byte inodes, in-inode (ibody)
xattrs, `lost+found` at format, `link()` for hardlink sharing between
the deployment and the repository, zero inode and superblock times, and
the VERITY ro-compat feature bit for composefs. The crate's own
documentation in `crates/naedoko-ext4/src/write/mod.rs` describes how
each is implemented.

Before this crate, a Go writer at `internal/ext4` carried the same
semantics, ported from the `filesystem/ext4` subtree of upstream
`github.com/diskfs/go-diskfs` v1.9.6. That history and its
provenance chain remain in git history.

## License

naedoko is Apache-2.0. The directory-hash code derived from
`internal/ext4/dirhash.go` and `internal/ext4/md/md4.go` is MIT, the
license of upstream go-diskfs. The MIT notice is reproduced below.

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

## How it works

The writer takes a filesystem size, a UUID, and a staged tree from
`crates/naedoko-stage`, and produces a complete ext4 image on a
`BlockDevice`:

- Inodes are 512 bytes (`i_extra_isize` 32). Extended attributes
  (SELinux contexts, capabilities) are serialized into the inode body
  at creation time, following the kernel's ibody layout. A corrupt
  ibody is a hard error, never a silent drop.
- The writer creates `lost+found` (mode 0700, root:root) at format time,
  like `mke2fs`.
- Hard links share an inode through `link()` with `nlink` and checksum
  updates. The pipeline uses this to share deployment payload inodes
  with the repository, which roughly halves image content.
- Every inode time (mtime, atime, ctime, btime) and every superblock
  wall-clock time (`s_wtime`, `s_mtime`, `s_mkfs_time`, `s_lastcheck`)
  is the Unix epoch. The HTREE hash seed is derived from the filesystem
  UUID (first 16 bytes of SHA-256 over the UUID bytes). Identical
  inputs produce identical bytes.
- The VERITY feature bit (ro-compat `0x8000`) is set at format time so
  ostree can enable fs-verity on the emitted composefs image at boot.

Allocation is first-fit per block group, bounded by the largest run one
group can grant. The journal and file data are chunked the same way.
Metadata blocks (superblock, group descriptors, bitmaps, extent trees,
HTREE indexes) carry CRC32C checksums.

The reader in the same crate walks an ext4 filesystem on a `BlockDevice`
and rejects every malformed structure with a typed error. It is the
oracle for the writer: every scenario round-trips through writer and
reader, and where the host tools exist, `e2fsck -fn` and `debugfs`
validate the same images. Determinism is pinned by SHA-256 — a golden
test records the digest of the smoke scenario and two builds of any
input are byte-identical.

## Upstream tracking

There is no automatic sync. When the kernel ext4 documentation gains an
errata or a fix worth having, apply it to `crates/naedoko-ext4` by hand
and run `cargo test --workspace`. The format target is stable, so
changes are expected to stay small and rare. The determinism golden test
and the reader oracle guard every change.

The same applies to the directory-hash constants borrowed from
`internal/ext4/dirhash.go` and `internal/ext4/md/md4.go`: if the kernel
hash semantics change, update `crates/naedoko-ext4/src/write/dirhash.rs`
and record the change here.

## Verification

```bash
cargo test --workspace                          # unit + integration tests
cargo test -p naedoko-ext4 --test write_determinism  # determinism pin
```

Tests that need `e2fsck` or `debugfs` skip when the tools are absent.
Fixture-dependent tests skip when the corpus is absent.

## Historical note

The git history before the Rust cutover holds the full Go-era record:
the vendored fork of go-diskfs, the ordered patchset, the verify and
refresh scripts, the CI steps that served them, and the port commit that
moved the subtree to `internal/ext4` and inlined the six semantics. The
Rust crate replaces that implementation. The historical docs under
`docs/specs/` and `docs/plans/` keep their `internal/` references as
archival anchors.

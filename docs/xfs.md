# XFS format note

The XFS on-disk layout is defined in the first-party Go writer at
`internal/disk/xfs_format.go`, `xfs_ag.go`, `xfs_inode.go` and the
Linux kernel headers as a facts-only reference. This document records
the facts the `naedoko-xfs` crate relies on.

## Provenance

Primary format reference is the Go writer in this repository:

- `internal/disk/xfs_format.go:8-47` — CRC-32C table with polynomial
  `0x82F63B78` and `crc32c` with seed `0xFFFFFFFF` and final XOR
  `0xFFFFFFFF` (`xfs_format.go:41-47`), `verifyCRC` zeroing four
  bytes at the stored offset (`xfs_format.go:31-38`), constants at
  `60-118`, superblock struct at `120-180`, encode at `182-247`,
  decode at `249-316`.
- `internal/disk/xfs_ag.go:13-38` AGF, `108-127` AGI, `191-198` AGFL,
  each encode at `40-68`, `129-154`, `200-213` with CRC at `0xd8`,
  `0x138`, `0x20` respectively, btree header at `240-251` and
  `257-273` with CRC at `0x34`.
- `internal/disk/xfs_inode.go:9-34` dinode core layout (`0x00` magic
  `IN`, `0x64` CRC LE, core `176` bytes, total `512`), attribute
  shortform at `73-138`, extent record at `169-201`, inode encode at
  `224-309`.

Kernel cross-check is `fs/xfs/libxfs/xfs_format.h` (torvalds/linux):
`struct xfs_dsb` for the superblock, `struct xfs_agf` at line 344,
`struct xfs_agi` at line 381, `struct xfs_agfl` at line 412,
`struct xfs_btree_block` at line 600. Kernel lines drift; Go lines
are authoritative for offsets.

## Pinned writer geometry

From `xfs_format.go:60-72` and the plan Global Constraints:

- Block size 4096 (`xfsBlockSize`). Inodes 512 bytes, 8 per block
  (`xfsInodesPerBlock`), 64 per chunk (`xfsInodesPerChunk`).
- One allocation group (`xfsAGCount = 1`) spanning the disk so
  `fsb = (agno << agblklog) | agbno` is linear. `agblklog` is
  `log2(agblocks)` from the superblock.
- Internal log 1024 blocks (4 MiB) all zeros.
- Superblock magic `XFSB` `0x58465342` at `0x00`, per-AG magics
  `XAGF` `0x58414746`, `XAGI` `0x58414749`, `XAFL` `0x5841464c`,
  btree magics `AB3B` `0x41423342`, `AB3C` `0x41423343`,
  `IAB3` `0x49414233`, dinode magic `IN` `0x494e` at `0x00`.
- Directory magics `XDB3` `0x58444233`, `XDD3` `0x58444433`,
  `XDF3` `0x58444633`, DA3 node `0x3ebe`, leaf1 `0x3df1`,
  leafn `0x3dff`, address shift `3`, leaf dblock `8388608`,
  free dblock `16777216`.
- Null AG block `0xffffffff`.
- Inode core `176` bytes, total `512`, data fork at `176`.

## Pinned feature set

On: v5 CRCs, ftype, attr2, projid32bit, lazy superblock counters.
Off: finobt, rmapbt, reflink, parent pointers, metadir, bigtime,
META_UUID (`sb_meta_uuid` stays zero, `agf_btreeblks` counts no extra
blocks). Reader accepts the same set from foreign mkfs images; v4
CRC-less images are out of scope and fail with `UnsupportedFeature`
or `BadMagic` because bootc root filesystems are v5.

## CRC coverage rules

Each metadata block class carries a CRC-32C over the whole block
with the four CRC bytes zeroed before hashing (`xfs_format.go:31-38`).
The stored field is little-endian; all other fields are big-endian.

- Superblock CRC at `0xe0` LE (`xfs_format.go:244-245`).
- AGF CRC at `0xd8` LE (`xfs_ag.go:64-65`), AGI at `0x138` LE
  (`xfs_ag.go:150-151`), AGFL at `0x20` LE (`xfs_ag.go:209-210`).
- Btree header CRC at `0x34` LE (`xfs_ag.go:271`), covering the
  4096-byte block with CRC field zeroed.
- Inode CRC at `0x64` LE (`xfs_inode.go:297-298`), covering the
  512-byte inode with CRC field zeroed.

Seed is `0xFFFFFFFF` (`~0`) with final XOR `~0` (`xfs_format.go:42,
`crc ^ 0xFFFFFFFF`), the standard CRC-32C/ISCSI (`crc::CRC_32_ISCSI`
via workspace `crc` crate). Polynomial `0x82F63B78` is the reflected
Castagnoli polynomial. Rust helper `crc32c` matches the Go table
exactly; workspace `crc` crate is used directly without the ext4
seed-continuation workaround because XFS blocks use the plain
checksum over the zeroed block.

## Determinism rules

From `internal/disk/xfs.go:1-18` verbatim: log is zeros; inodes are
assigned breadth-first from root; blocks come from a bump allocator;
every timestamp is epoch; nothing depends on wall-clock time. Image
is pure function of spec, size and UUID. Two-build SHA-256 self-pins
in final task.

## v4 out of scope

XFS v4 images carry no CRCs. Writer never emits v4. Reader rejects
v4 with named error; bootc roots are v5 only. This matches plan
feature policy and keeps CRC verification mandatory.

## Reader robustness notes

Reader carries entry budget (4 per effective inode, floor and ceiling,
adapted from composefs walker) and depth cap. Every allocation
derives from image-bounded quantities, never declared sizes alone.
Geometry fields validated before trust (bounds, magics, AG window).
Checked arithmetic everywhere, no unsafe, ordered collections only.

Names and symlink targets must be valid UTF-8. XFS stores raw bytes,
but the reader returns String and the pipeline compares UTF-8 paths,
so a non-UTF-8 name fails with the named `BadName` error instead of
a lossy conversion. This is a recorded divergence from the Go reader,
whose strings carry raw bytes.

The nlink check exempts the real-time bitmap and summary inodes that
the superblock names, not fixed inode numbers.

## mkfs corpus

The committed mkfs.xfs fixtures are the 4 feasible cells of the
matrix under mkfs.xfs 6.9.0 (fedora:41):

- agcount 2, 4
- blocksize 1024, 4096
- inodesize 512, CRC on

So 2 × 2 × 1 = 4 images, ag{2,4} × bs{1024,4096} × is512.
Each image is 400 MiB (mkfs 6.x enforces ≥ 300 MiB) and is stored as
`<name>.img.gz` produced with `gzip -9n` for deterministic output;
the sha256-manifest hashes the .gz bytes.

Infeasible cells omitted:

- agcount 1: mkfs.xfs 6.x requires at least 2 AGs.
- inodesize 256 with CRC: mkfs.xfs 6.x requires 512 when CRC is on.

The staged tree for each fixture exercises empty, small, medium,
large, huge directories, deep nesting, long names, symlinks, and
multi-chunk inode counts (≈ 600 inodes).

## xattr staging gap

mkfs.xfs proto files cannot stage xattrs. The mkfs corpus therefore
carries no xattrs. The reader's xattr decode is covered by writer
round-trips which emit shortform xattrs and are verified by walk and
unit tests. Loop-mount generation of xattr-bearing fixtures is future
work.

## Open requirement: foreign node-format directories

The reader's node-format (leafn) directory decode still assumes the
writer's consecutive-leaf layout (leaves at `DIR_LEAF_DBLK+1` onward).
The committed corpus contains no foreign node-format directories, so
this path has no corpus coverage and would fail foreign images that
use that format with a named `BadDir`. Covering leafn with corpus
fixtures or targeted unit tests is an open requirement.

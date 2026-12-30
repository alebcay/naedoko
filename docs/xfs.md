# XFS format note

The XFS on-disk layout is defined in the first-party writer in
`crates/naedoko-xfs` and the Linux kernel headers as a facts-only
reference. This document records the facts the `naedoko-xfs` crate
relies on.

## Provenance

Primary format reference is the writer in this repository:

- `crates/naedoko-xfs/src/format.rs` — CRC-32C table with
  polynomial `0x82F63B78` and `crc32c` with seed `0xFFFFFFFF` and final
  XOR `0xFFFFFFFF`, `seal` zeroing four bytes at the stored
  offset, constants, superblock struct, encode and decode.
- `crates/naedoko-xfs/src/ag.rs` — AGF, AGI, AGFL, each encode
  with CRC, btree header with CRC.
- `crates/naedoko-xfs/src/inode.rs` — dinode core layout
  (`0x00` magic `IN`, `0x64` CRC LE, core `176` bytes, total `512`),
  attribute shortform, extent record, inode encode.

Kernel cross-check is `fs/xfs/libxfs/xfs_format.h` (torvalds/linux):
`struct xfs_dsb` for the superblock, `struct xfs_agf` at line 344,
`struct xfs_agi` at line 381, `struct xfs_agfl` at line 412,
`struct xfs_btree_block` at line 600. Kernel lines drift; the Rust
writer's source is authoritative for offsets in this tree. The original
Go writer that defined these layouts lives in git history under
`internal/disk/`.

## Pinned writer geometry

From the writer constants and the plan Global Constraints:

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
with the four CRC bytes zeroed before hashing
(`crates/naedoko-xfs/src/format.rs` `seal` and `crc32c`).
The stored field is little-endian; all other fields are big-endian.

- Superblock CRC at `0xe0` LE (`crates/naedoko-xfs/src/format.rs`
  `Superblock.crc`).
- AGF CRC at `0xd8` LE (`crates/naedoko-xfs/src/format.rs` `Agf.crc`),
  AGI at `0x138` LE (`crates/naedoko-xfs/src/format.rs` `Agi.crc`),
  AGFL at `0x20` LE (`crates/naedoko-xfs/src/format.rs` `Agfl.crc`).
- Btree header CRC at `0x34` LE (`crates/naedoko-xfs/src/format.rs`
  `BtreeHeader.crc`), covering the 4096-byte block with CRC field zeroed.
- Inode CRC at `0x64` LE (`crates/naedoko-xfs/src/format.rs`
  `Dinode.crc`), covering the 512-byte inode with CRC field zeroed.

Seed is `0xFFFFFFFF` (`~0`) with final XOR `~0`
(`crates/naedoko-xfs/src/format.rs` `CRC32C_ALG` via
`crc::CRC_32_ISCSI`), the standard CRC-32C/ISCSI. Polynomial
`0x82F63B78` is the reflected Castagnoli polynomial. Rust helper
`crc32c` matches the original table exactly; workspace `crc` crate is
used directly without the ext4 seed-continuation workaround because
XFS blocks use the plain checksum over the zeroed block. A block whose
stored CRC does not match the computed one fails verification with the
`Crc` error.

## Determinism rules

From `crates/naedoko-xfs/src/write.rs` verbatim: log is zeros; inodes are
assigned breadth-first from root; blocks come from a bump allocator;
every timestamp is epoch; nothing depends on wall-clock time. Image is
pure function of spec, size and UUID on a zeroed device; the writer
never clears file tails inside allocated extents, the reserved AG gap
past the inode btree, or free space, so a reused non-zero device keeps
stale bytes there and is out of contract. A two-build SHA-256
self-check pins determinism (`tests/determinism.rs`).

## v4 out of scope

XFS v4 images carry no CRCs. Writer never emits v4. Reader rejects
v4 with named error; bootc roots are v5 only. This matches plan
feature policy and keeps CRC verification mandatory.

## Writer input validation

plan() rejects the inputs the reader would refuse on decode, with
aligned error wording: an xattr name that is empty after its
namespace prefix (kernel `xfs_attr_shortform_verify` rejects
namelen 0), NUL in an xattr name (`xfs_attr_namecheck`, `BadName`),
an empty symlink target and NUL in a symlink target (kernel
`xfs_readlink` requires 1..=1024 bytes), and a regular file whose
block count exceeds the bmbt per-extent maximum `XFS_MAX_BMBT_EXTLEN`
(`FileTooLarge`, since the writer emits one extent per file; the Go
anchor wraps the 21-bit count instead). A tree, payload, or
metadata set that does not fit its fixed area (the image, an inode
fork, one directory block) fails with `NoSpace`.

## Reader robustness notes

The walk charges three image-derived budget legs. Two fire at
enqueue time: every discovered child costs one entry against the
entry budget, and every queued item costs its full path length
against a bytes ceiling. The entry budget stays 4 per effective
inode with a floor and a ceiling, adapted from the composefs walker.
The bytes ceiling is derived from the image, `dblocks * blocksize`
under checked arithmetic, because paths repeat parent prefixes, so
queued path bytes grow quadratically with depth while the names cost
image bytes only once. The third leg charges every directory-block
and symlink read against a reads ceiling of twice the image size: a
legal walk reads each directory block about once because extents are
disjoint, so twice the image bytes leaves a constant factor of
headroom, while a walk that re-reads one shared range across many
inodes fails with `BudgetExceeded` during the walk, before the
post-walk disjointness check. The depth cap is 512 and fires at
enqueue, before the queue
materializes; a deeper child fails with `DepthCapExceeded`. A
writer-legal image with very deep nesting and long names, far
beyond bootc root shapes, can fail the walk with `BudgetExceeded`.
This is deliberate. The budget follows the erofs decode cap
(`docs/erofs.md`): the reader allocates no more than the image
can hold.

Every allocation derives from image-bounded quantities, never
declared sizes alone. Fork offsets are bounded by the literal area
and local payloads by the inode slot, the kernel
`xfs_dinode_verify_forkoff` rule. Superblock geometry is held to
the kernel `xfs_validate_sb_common` bounds: blocksize a power of
two in 1024..=65536, the v5 CRC floor of
`XFS_MIN_CRC_BLOCKSIZE` (the kernel accepts 512 only for v4, and
this reader accepts v5 only), inodesize a power of two in 256..=65536,
declared `inopb` equal to `blocksize / inodesize`, `agblocks` at
most `2^agblklog`, `dblocks` inside `agcount * agblocks`, and
`dblocks * blocksize` inside the device. Per-AG structures are
checked against the true per-AG length, and inode numbers are
checked for AG base overflow. Free-space btree records must be
disjoint within each tree, and the two trees must agree: the bnobt
and the cntbt carry the same record multiset, and the bnobt total
equals `agf.freeblks`. Checked arithmetic everywhere, no unsafe,
ordered collections only.

Data-fork extents of all node kinds join one disjointness set:
regular files, directories and symlinks. Hardlink aliases insert
once. For extent-format forks of any kind, the declared size must
fit inside the data-fork extent bytes.

Names and symlink targets must be valid UTF-8. XFS stores raw
bytes, but the reader returns String and the pipeline compares
UTF-8 paths, so a non-UTF-8 name fails with the named `BadName`
error instead of a lossy conversion. The check covers directory
data entries, shortform directories, shortform xattr names and
symlink targets. This is a recorded divergence from the Go reader,
whose strings carry raw bytes.

Directory names follow the kernel `xfs_dir2_namecheck`: '/' and NUL
fail with `BadName`. The kernel passes a length-0 name; rejecting
the empty name is this reader's own stricter rule, so an entry can
never smuggle a path separator or an empty component into a walk
key.
Xattr names follow the kernel `xfs_attr_namecheck`: NUL fails,
while '/' stays legal in the xattr namespace. Symlink targets may
not contain NUL; the kernel reader does not check this, a recorded
divergence.

Symlink sizes are bounded to 1..=1024 bytes, the kernel
`xfs_readlink` range (`XFS_SYMLINK_MAXLEN`); a violation fails
with `BadInode`, because the inode itself is malformed.
Local-format targets read from the inode. Extent-format targets
read from the data fork, and the extents must cover the declared
size without holes or overlaps.

The attribute fork decodes only `FMT_LOCAL` shortform entries.
`FMT_EXTENTS` and `FMT_BTREE` fail with `UnsupportedFeature`; no
silent misparse. Namespaces follow the kernel. `XFS_ATTR_ROOT`
maps to `trusted.`, `XFS_ATTR_SECURE` maps to `security.`, and an
entry with no namespace bit maps to `user.`. The parent-pointer
bit `XFS_ATTR_PARENT` (0x08) fails with `UnsupportedFeature`. Any
bit outside the namespace mask, or `XFS_ATTR_ROOT` and
`XFS_ATTR_SECURE` together, fails with `BadInode`.

The nlink check exempts the real-time bitmap and summary inodes
that the superblock names (`sb.rbmino`, `sb.rsumino`), not fixed
inode numbers.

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

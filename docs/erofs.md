# EROFS format note

The EROFS on-disk layout is defined in the kernel at
`fs/erofs/erofs_fs.h`. This document records the facts the
`naedoko-erofs` crate relies on and how the crate emits images.

## Provenance

The primary format reference is `fs/erofs/erofs_fs.h` from the
Linux kernel tree (torvalds/linux), pinned to commit
`e87827da8c351db0de504534e6aa17be3014bc25` (2026-06-21):
`EROFS_SUPER_OFFSET` at line 13, `struct erofs_super_block` at
line 54, `struct erofs_inode_compact` at line 161,
`struct erofs_inode_extended` at line 177,
`struct erofs_xattr_ibody_header` at line 205,
`struct erofs_xattr_entry` at line 232, `struct erofs_dirent` at
line 281. The crate's `format.rs` and the reader cite this header for the
same facts; the comments were used as the first-pass anchor and
checked against the header source. The Go implementation that carried
the same citations lives in git history under `internal/composefs/`.

The header drifts on master, so every line citation in this
document, in `format.rs` and in `reader.rs` refers to the pinned
commit above. Two facts already drifted there: the superblock
`BUILD_BUG_ON` at line 449 pins the struct at 144 bytes (it grew
a field after the 128-byte base), while this crate's read
contract stays the 128-byte struct with `sb_extslots == 0`, and
the struct-size `BUILD_BUG_ON` block sits at lines 449-458.

The libcomposefs project (containers/composefs, Apache-2.0) provides
additional cross-checks for composefs-specific behavior such as the
`0xd078629a` composefs header magic and the
`trusted.overlay.redirect`/`trusted.overlay.metacopy` xattr
conventions. That repository is the external corpus for fixture
verification, not a format authority.

## Pinned on-disk facts

- Superblock base size 128 bytes at offset 1024
  (`EROFS_SUPER_OFFSET` 1024, `sb_extslots == 0` gives
  `128 + sb_extslots * 16`). On the pinned commit the kernel
  `BUILD_BUG_ON` at line 449 pins the struct itself at 144 bytes
  because it grew a field; this crate's read contract stays the
  128-byte base struct.
- Block size 4096 (`BLOCK_SIZE_BITS` 12).
- Compact inode 32 bytes, extended inode 64 bytes.
- Dirent 12 bytes (`__le64 nid`, `__le16 nameoff`, `__u8 file_type`,
  `__u8 reserved`).
- Xattr ibody header 12 bytes (`__le32 h_name_filter`,
  `__u8 h_shared_count`, `__u8 h_reserved2[7]`, then
  `__le32 h_shared_xattrs[]`).
- Xattr entry 4 bytes (`__u8 e_name_len`, `__u8 e_name_index`,
  `__le16 e_value_size`).
- Xattr name indexes 1-7: 1 `user.`, 2 `system.posix_acl_access`, 3
  `system.posix_acl_default`, 4 `trusted.`, 5 `lustre.`, 6 `security.`,
  7 `system.`. Indexes 2 and 3 are full names with no prefix.
- Long-name prefix bit `0x80` and mask `0x7f` on `e_name_index`
  (header lines 224-225).
- Ibody header layout is `h_name_filter` u32, `h_shared_count` u8, 7
  reserved bytes, then u32 shared ids. Inline entries are 4-aligned
  after the shared array. Shared entries live at
  `xattr_blkaddr * blocksize + id * 4` with the same entry layout.

## Emitted feature set

The crate emits only the subset that composefs needs:

- Regular files are `EROFS_INODE_CHUNK_BASED` with a 4-byte block array
  where every entry is `EROFS_NULL_ADDR` (`0xffffffff`): the file
  carries no data, the content lives in the OSTree repository and is
  referenced by `trusted.overlay.redirect` and an empty
  `trusted.overlay.metacopy`.
- Directories are `FLAT_INLINE` when the dirent data fits in one block
  alongside the inode, otherwise `FLAT_PLAIN` with a separate dirent
  block. Entries are bytewise sorted and include `.` and `..`.
- Symlinks are `FLAT_INLINE`.
- Whiteouts are 256 char devices (rdev 0/0, mode 020644, selinux
  `system_u:object_r:root_t:s0`) named `00`..`ff` at the root, plus
  `trusted.overlay.opaque` on the root directory.
- Extended attributes are inline only. The shared xattr area is unused
  (`xattr_blkaddr == 0`). No xattr name filter bitmap is emitted and
  the `XATTR_FILTER` feature is not set, so `h_name_filter` is zero.
- UIDs and GIDs are 16-bit compact values. All mtimes are the epoch.
- Spec modes are masked to the permission and special bits (`0o7777`)
  at collect, matching the Go emitter's `permBits`, before the type
  bits are ORed into `i_mode`.

## Divergences from the Go anchor

The deliberate behavior differences from the Go anchor follow. The
emitter errors when the root NID does not fit the superblock's 16-bit
`rootnid_2b` field, where the Go emitter silently truncates it
(`emit.go:619`); the case is unreachable at sane sizes and failing
beats writing a wrong root. Files larger than `u32::MAX` error
with `FileTooLarge`: full composefs V1 could represent them with
extended inodes, but this emitter writes compact inodes only and
the Go anchor errors too, so this is anchor parity. The reader
skips root-level whiteout char devices after validating them,
where the Go `BuildTree` treats them as regular files and errors
on the missing redirect; the skip is load-bearing because this
crate's own V1 output carries the 256-entry whiteout stub table
and could not be walked back without it.

The verifier validates a chunk array once per nid and reuses the
result for every dirent that references the same file. The Go
`parseWalk` (`erofs.go:164`) rescans the array on every revisit,
which is quadratic when M entries share one K-chunk file; the
budget charges per walked entry, not per unique nid, in both
implementations, so the memo changes asymptotics, not budget
semantics.

The emitter's collection walk uses an explicit worklist with the
same 512-level depth cap as the verifier and the reader, so a spec
nested deeper fails with `DepthCapExceeded`. The Go collector
recurses and survives on growable Go stacks; Rust cannot, and the
cap keeps a hostile spec from aborting the process.

The superblock geometry is pinned: `blkszbits` must be 12 and
`meta_blkaddr` must be 0, or `parse` and `walk` fail with
`InvalidStructure`. This crate's emitter and every mkfs.erofs
fixture in the corpus write 12/0, but the Go walk accepted 9..=16
and any `meta_blkaddr` while hardcoding 4096-byte geometry in its
inode, image-size and chunk math, so a foreign geometry
mis-decoded silently; the rejection is deliberate.

The reader cross-checks each dirent's `file_type` against the
child inode's mode and fails with `InvalidStructure` on a
mismatch, the same check the verifier already enforces. The Go
`walkDir` dispatches on stat mode and cannot trip over the
disagreement the way the eager reader can.

Inline xattr entries are bounded by the inode body: an entry
whose name or value would cross the end of the ibody fails with
`InvalidStructure` even when the bytes exist elsewhere in the
image, matching the kernel's `xattr_isize` iteration bound. The
Go `parseXattrEntry` bounds against the whole image and accepts
such an entry, sourcing the value from the adjacent inode slots.

A redirect that does not yield a 64-hex-char object name fails
with `BadName` before the host resolver callback runs, so a
resolver that trusts its argument never receives
attacker-controlled bytes. The Go anchor resolves first and
derives the hash afterwards; the pre-validation is deliberate
hardening.

## Coverage gap

LZMA (algorithm id 1) and ZSTD (algorithm id 3) are not supported:
EROFS defines no LZO algorithm, so those two are the gaps. A
foreign artifact that uses either fails with
`ErofsError::UnsupportedCompression { algo }`. LZ4 is decoded
through `lz4_flex::block` and deflate (id 2) through `flate2` with
the `rust_backend` feature, matching the coverage of the go-diskfs
reader that this crate replaces.

Compressed decode is capped by the image. The kernel demand-pages
compressed files, so a sparse file whose index table describes
gigabytes of hole lclusters is ordinary; this reader materializes
whole files eagerly, so it credits each index entry one block of
decoded output. A file whose lclusters are 4096 bytes (every image
mkfs.erofs and this emitter produce) is never rejected, because the
cap then equals the format's own maximum, but a hostile table of
1 MiB hole lclusters cannot decode past 512 times (COMPRESSED_FULL)
or 2048 times (COMPACT) the image size. A declared size beyond the
cap stops the extent walk and fails with `DecompressFailed`. The Go
anchor never decompresses, so the cap is a reader-only divergence.

Chunk-based content is supported only through the composefs redirect
model: regular files must carry `trusted.overlay.redirect` with an
`EROFS_NULL_ADDR` chunk array whose data is resolved from the object
store. Plain-EROFS chunked data with device-block chunk addresses and
no redirect is outside the two input classes (emitted composefs images
and foreign flat/compressed artifacts) and fails predictably with
`ErofsError::BadName` mentioning the missing redirect on walk and the
non-null chunk address on parse. Revisit this boundary if the pipeline
ever needs to mount plain-EROFS chunked images.

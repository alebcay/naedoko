# Composefs digest parity spec

This document pins the serialization contract behind the composefs
digest that a sealed UKI embeds, so naedoko's computed digest can match
it byte for byte. It covers what the digest is computed over, the tree
transforms that run first, the dumpfile text format used as the
comparison plane, and the EROFS serialization rules. The wave's task
list is in `docs/plans/2026-12-31-uki-digest-parity.md`; each task cites
the divergence items at the end of this document.

## Provenance

The contract sources, all verified byte-identical to what bootc pins:

- `composefs` crate 0.10.0 (the library; the dumpfile writer, the tree
  model and the EROFS writer). crates.io tarball sha256
  `4d7e1513737dcf10ea93c116fe1de51f5160d782cdb78cd4399895069338f47b`,
  matching bootc's `Cargo.lock`. Cited below as `composefs/src/...`.
- `composefs-oci` crate 0.10.0 (the pull and image-assembly layer),
  sha256
  `6402e698c01b839294a2787128a2357c47886054d6d249136a54c80693fdad22`.
  Cited as `composefs-oci/src/...`.
- `composefs-ctl` crate 0.10.0 (re-exports the `composefs` crate:
  `src/lib.rs:18 pub use composefs;`), sha256
  `d0bf6a54f7f6e3db14b83f035a2f8625ad9826de188c861be5c9307e3e503314`.
- `composefs-boot` crate 0.10.0 (the boot transform and SELinux
  labeling), sha256
  `5cae88df3ad0f69be4b615b4921fd639c6a1fd1519209f780fd61a8c692fa5ca`
  (from crates.io `composefs-boot/0.10.0/download`). Cited as
  `composefs-boot/src/...`.
- bootc source, `github.com/bootc-dev/bootc`, the clone at
  `/tmp/bootc-src` (commit `37cc156681ec149e8183ad95918d6151c25c6546`)
  from the 2026-12-31 diagnosis. Cited as `bootc-src/crates/lib/src/...`.

Fetch a crate source with
`curl -sL https://crates.io/api/v1/crates/<name>/0.10.0/download | tar xz`.

## What the sealed digest covers

`bootc container ukify` and `bootc container compute-composefs-digest`
run the same code path
(`bootc-src/crates/lib/src/bootc_composefs/digest.rs:67-105`,
`compute_composefs_digest`):

1. `composefs::fs::read_container_root` reads the container root and
   applies `transform_for_oci` (`composefs/src/fs.rs:950-961`).
2. `fs.transform_for_boot(&repo)` applies the boot transform
   (`composefs-boot/src/integration.rs:86-108`).
3. `fs.compute_image_id(erofs_version)` serializes the tree as an EROFS
   image and returns the fs-verity digest of the whole image
   (`composefs/src/filesystem_ops.rs:123-148`, `composefs/src/fsverity/mod.rs:65`).

The repository used for the computation is configured with
`Algorithm::SHA512` and a single EROFS format
(`digest.rs:42-43`), so the sealed digest is the 64-byte SHA-512
fs-verity value, printed as 128 lowercase hex chars.

The digest depends on the EROFS format version. The CLI default is V1
(`bootc-src/crates/lib/src/cli.rs:648-653`, `ErofsVersionArg::V1`), and
the UKI flavor seals the `composefs.digest=v1-sha512-12:<hex>` kernel
argument. The ucore UKI also embeds the legacy V2 digest under
`composefs=<hex>`; that value is a different serialization of the same
tree and the gate binds only the V1 form. naedoko's gate reads the V1
karg (`crates/naedoko/src/pipeline/store.rs:1230-1290`).

The deploy path produces the same view: `composefs-oci`'s
`generate_boot_image` calls `transform_for_boot`
(`composefs-oci/src/boot.rs:181`) and the storage path's
`create_filesystem` calls `transform_for_oci`
(`composefs-oci/src/image.rs:156`). A digest computed at image build
time therefore equals the digest bootc computes at deploy time, and
naedoko's conversion gate compares against the same bytes.

## Tree transforms, in order

Order matters; each step sees the previous step's output.

1. Xattr filtering at read time. The default
   `XattrFiltering::AllowlistOnly` keeps only `security.capability`
   and strips everything else, including any `security.selinux` that
   leaked from the build host
   (`composefs/src/generic_tree.rs:13-32`,
   `CONTAINER_XATTR_ALLOWLIST`). This runs inside
   `transform_for_oci` via `filter_xattrs`.

2. `transform_for_oci` (`composefs/src/generic_tree.rs:961-997`):
   - `copy_root_metadata_from_usr`: the root `/` inherits `/usr`'s
     mode, uid, gid, mtime (seconds and nanoseconds) and xattrs
     (`generic_tree.rs:851-871`). This is why the root dir carries
     `/usr`'s mtime in the ground-truth dump.
   - `canonicalize_run`: `/run` is emptied and its mtime set to
     `/usr`'s (`generic_tree.rs:936-959`). `/run` content in the
     image does not survive.
   - `filter_xattrs` per the mode above.
   - `compact`: leaves orphaned by the emptied directories are
     dropped from the leaves table.

3. `transform_for_boot` (`composefs-boot/src/integration.rs:86-108`):
   - `get_boot_resources` extracts the boot entries (UKIs, BLS
     snippets) from `/boot`; the digest path discards them.
   - `empty_toplevel_dirs`: `/boot` and `/sysroot` are emptied and
     their mtimes set to `/usr`'s
     (`integration.rs:29-45`,
     `REQUIRED_TOPLEVEL_TO_EMPTY_DIRS = ["boot", "sysroot"]`). No
     other toplevel is touched: `/tmp`, `/proc`, `/sys` and `/dev`
     keep their content and their own mtimes.
   - `compact` again.
   - `selabel` applies the image's own SELinux policy (below).

## SELinux labeling: the ruling

Question: does the digest's image carry the layer xattrs as-is, or
does bootc gap-fill unlabeled files (and symlinks) before writing it?

Ruling: the digest view carries `security.capability` from the layers
as-is, and `security.selinux` is regenerated from the image's own
policy for every node. There is no gap-fill step and no path where
layer SELinux labels survive: the allowlist filter in step 1 strips
them before the labeling pass runs.

The labeling pass is `composefs-boot/src/selabel.rs:598-620`
(`selabel`), called by `transform_for_boot`
(`integration.rs:97`):

- The policy is read from the image tree itself:
  `/etc/selinux/config` names the policy type
  (`SELINUXTYPE=targeted` in the ucore image), and the specs come from
  `/etc/selinux/<type>/contexts/files/file_contexts`,
  `file_contexts.local` and `file_contexts.homedirs`, with aliases
  from `file_contexts.subs` and `file_contexts.subs_dist`
  (`selabel.rs:370-404`). Later entries win: the pattern list is
  reversed so the last match has the highest priority
  (`selabel.rs:393-395`).
- Every node is relabeled, symlinks included: the lookup key is the
  path bytes plus one file-type code (`d`, `-`, `l`, ...,
  `selabel.rs:411-417` and `464-471`). A matched path gets the label
  inserted as raw context bytes with no trailing NUL
  (`selabel.rs:420-429`). An unmatched path has any existing label
  removed. `<<none>>` matches suppress labeling.
- When the image carries no policy at all (no `/etc/selinux/config`
  or no `file_contexts`), every label is stripped
  (`selabel.rs:538-542`).
- Hardlinked paths that would receive different labels are split into
  separate leaves (`selabel.rs:474-499`).

The deploy-side code the question cites labels the host's storage, not
the image tree. `podstorage.rs:259` (`CStorage::ensure_labeled`)
relabels the bootc-owned `containers-storage` directory tree on the
target with the host policy for those storage paths, guarded by a
`LABELED` stamp file. `lsm.rs:475-487` (`ensure_labeled_inner`) is the
gap-fill helper behind it: it relabels only files whose
`security.selinux` xattr is absent, and `lsm.rs:581-645`
(`ensure_dir_labeled_recurse`) walks host directories with it. Its
call sites are the ostree install path
(`bootc-src/crates/lib/src/install.rs:1403` and `:2530`,
`rootfs.physical_root`) and the bound-image storage
(`install/completion.rs:323`). The pull-order note at
`bootc_composefs/repo.rs:291` defers that storage labeling to the end
of the install so layer pulls are not relabeled file by file. None of
these paths touch the composefs image tree: the tree only flows
through `composefs_oci::pull` into `create_filesystem` or
`generate_boot_image`, which apply the transforms above.

Consequences for naedoko (Task 4 implements this):

- Keep `security.capability` from the tar layers verbatim.
- Set `security.selinux` on every node from the image's own policy,
  symlinks included, with the file-type code in the lookup key.
- Write labels as raw context bytes without a trailing NUL
  (naedoko's labeler currently appends one; divergence item 5).
- Remove labels from unmatched paths; strip all labels when the image
  has no policy.
- Read the policy type from `/etc/selinux/config` rather than assuming
  `targeted` (divergence item 7).

An image whose layers carry no SELinux xattrs still ends up fully
labeled when the image carries its own policy, because the policy lives
in the tree. "Unlabeled" is only the no-policy state.

## The dumpfile format

The dumpfile is the comparison plane: it is a lossless-enough text view
of the tree, written by `composefs/src/dumpfile.rs`
(`write_dumpfile`, `write_dir`, `write_leaf`, `write_entry`,
`write_hardlink`). naedoko's emitter mirrors it in
`crates/naedoko/tests/dumpfile.rs`.

One row per path:

```
path size mode nlink uid gid rdev mtime payload content digest [key=value]...
```

- `path`: the absolute path, escaped.
- `size`: byte size for files, target length for symlinks, 0 for
  directories.
- `mode`: permission bits OR the type bits, printed in octal with no
  prefix: `40755` for a 0755 directory, `100644` for a file, `120777`
  for a symlink, `41777` for a sticky 1777 directory.
- `nlink`: 2 plus the number of subdirectories for a directory
  (`dumpfile.rs:324-333`); the real link count for a leaf.
- `rdev`: 0 except for device nodes.
- `mtime`: `secs.nanos` in plain decimal.
- `payload`: the object-store pathname `<2-hex>/<126-hex>` for
  external files, the symlink target for symlinks, `-` otherwise.
- `content`: the literal bytes for inline files, `-` otherwise.
- `digest`: the full 128-hex fs-verity SHA-512 value for external
  files, `-` otherwise.
- xattrs: one `key=value` field each, in key byte order.

Row forms:

- Regular files at or below 64 bytes are inline: content in the
  `content` column, payload and digest `-`
  (`composefs/src/lib.rs:96`, `INLINE_CONTENT_MAX_V0 = 64`; applied at
  `composefs/src/fs.rs:618`). Larger files are external with the
  fs-verity object id.
- Symlinks are ordinary rows with mode `120777` and the target in the
  payload column (`dumpfile.rs:268-279`).
- Hardlinks: for a leaf whose nlink exceeds 1, the first occurrence in
  walk order prints a full row with the real nlink; every later
  occurrence prints
  `path 0 @120000 - - - - 0.0 target - -`
  (`dumpfile.rs:283-296`, `356-374`). The `@120000` marker is the
  hardlink row, not a symlink form.
- Walk order is depth-first pre-order with children sorted by name
  bytes (`dumpfile.rs:323-354` over `Directory::sorted_entries`,
  `composefs/src/generic_tree.rs:358`, a `BTreeMap<Box<OsStr>>`).
- Escaping (`dumpfile.rs:29-98`): named escapes `\\`, `\n`, `\r`,
  `\t`; `\xHH` for bytes outside `!`..=`~` (so a space is `\x20`);
  empty fields print `-`; a literal `-` prints `\x2d`. `=` is escaped
  as `\x3d` only inside xattr key/value fields.

The per-file digest is the fs-verity value over the file bytes:
SHA-512, 4096-byte Merkle blocks with zero padding, hashed into an
fs-verity descriptor of `version=1, hash_algorithm=2,
log_blocksize=12, salt_size=0, data_size=<size>, root_hash=<64 bytes
padded>, salt=[0;32], reserved=[0;144>`
(`composefs/src/fsverity/digest.rs:186-197`). naedoko's
`ObjectDigest` implements the same Merkle
(`crates/naedoko-erofs/src/fsverity.rs`), and the ucore oracle shows
the per-file digest columns agree today.

## The EROFS serialization (format V1)

The digest's bytes are the EROFS image `mkfs_erofs_inner` produces
(`composefs/src/erofs/writer.rs:2167-2217`). V1 is Epoch1: byte
compatible with C `mkcomposefs --min-version=1`, compact inodes, BFS
inode order, whiteout table, `composefs_version=1` in the header
(`composefs/src/erofs/format.rs:305-325`). V2 (Epoch2) is the legacy
composefs-rs layout with extended inodes and DFS order; where the two
differ the V1 rule is the one bound here.

Image layout, in write order (`writer.rs:1790-1841`):

1. Composefs header, magic `0xd078629a`, version 1, padded to 1024
   bytes.
2. EROFS superblock: magic `0xE0F5E1E2`, `blkszbits = 12`,
   `feature_compat = MTIME | XATTR_FILTER`, root nid, inode count,
   block count, `build_time`/`build_time_nsec`, and for Epoch1
   `xattr_blkaddr` pointing at the shared xattr table
   (`writer.rs:1804-1815`, `format.rs:447-462`).
3. Inode table, one inode per allocated nid, padded to a 32-byte slot
   boundary after the last inode.
4. Shared xattr table.
5. Data blocks, padded to 4096.

Superblock `build_time` is the minimum mtime across all inodes in
Epoch1 and 0 in Epoch2 (`writer.rs:1784-1788`). With real mtimes the
minimum is usually 0 (the ucore tree keeps 17090 nodes at `0.0`), so
the field is stable.

Inode allocation is breadth-first from the root: the root is nid 0,
and each directory's sorted entries push their children in order
(`writer.rs:1391-1560`, `InodeCollector::collect_tree`). Hardlinked
leaves get one nid at their canonical (first in DFS order) occurrence;
later occurrences reuse it (`writer.rs:1470-1504`). Epoch2 uses DFS
instead (`writer.rs:1673-1679`).

Compact versus extended inode (`writer.rs:842-874`,
`fits_in_compact`): an inode is compact (32 bytes) when its mtime
equals the tree minimum second and nanosecond, nlink, uid and gid fit
u16, and size fits u32; otherwise extended (64 bytes). Extended
inodes carry `mtime` as u64 seconds plus `mtime_nsec` as u32
(`format.rs:600-611`), so the serialization preserves full
nanosecond mtime. Compact inodes store none; they read back the
superblock build time. With naedoko's current all-zero mtimes every
inode qualifies as compact, which is one reason the bytes diverge
before Task 2 lands.

Directories: entries are split into 4096-byte blocks with a tail of at
most 2048 bytes inlined in the inode; `.` and `..` come first, then
the children in name byte order; each block writes all dirent headers
first, then all names (`writer.rs:514-573`). Directory nlink is
2 plus the subdirectory count.

Xattrs (`writer.rs:460-511`, `1690-1772`): each inode keeps local
xattrs and references into a shared table. Pairs used by more than one
inode move to the shared table. Epoch1 sorts local xattrs by full key
and writes the shared table in descending full-key order (C parity,
`writer.rs:1718-1745`); Epoch2 keeps ascending natural order. Xattr
names map to EROFS prefix indices (`format.rs:643-688`): `user.` = 1,
`trusted.` = 4, `security.` = 6, and the rest go through the
long-name form.

External files carry two writer-added xattrs ahead of the tree's own
(`writer.rs:1162-1198`): `trusted.overlay.metacopy` with the
`OverlayMetacopy` payload (version 0, the length byte, flags 0,
digest algorithm 2, then the 64-byte SHA-512 digest,
`composefs/src/erofs/composefs.rs:13-34`) and
`trusted.overlay.redirect` with `/<2-hex>/<126-hex>`
(`writer.rs:1174`). Tree-supplied `trusted.overlay.*` xattrs are
escaped to `trusted.overlay.overlay.*` (`writer.rs:1200-1210`). In
Epoch1 the root directory additionally gets
`trusted.overlay.opaque` = `y` (`writer.rs:2097-2104`).

Chunk-based files: external file data is not in the image. The inode
is chunk-based with the chunk index table inline in the inode or in a
data block; the chunk size comes from the file size
(`compute_chunk_bitsize`, `writer.rs:654-688`: the smallest power of
two at least the file size, floored at 4096). There is no compression
anywhere in a composefs image; directories and inline tails are raw
bytes.

Whiteouts: in Epoch1 the writer adds 256 root-level character-device
stubs (`add_overlay_whiteouts`, `writer.rs:2176-2185`) to the cloned
tree it serializes. The stubs exist only in the EROFS bytes, never in
the dumpfile. User-supplied whiteouts (chardev with rdev 0) are
escaped to regular files with overlay xattrs
(`writer.rs:1455-1538`).

Padding: inodes align to 32-byte slots; FlatInline tails and promoted
symlinks pad so inline data does not straddle a 4096 block boundary
(`writer.rs:885-1049`); the data region starts at a 4096 boundary.

The writer is two-pass (`writer.rs:2199-2214`): a layout pass records
every offset, and an emit pass writes the bytes from those offsets.
Nothing depends on wall-clock time or memory layout, so the image is
deterministic for a given tree and format version.

## The divergence list

The oracle run of 2026-12-31 against the local ucore image
(`localhost/ucore-hci-k3s-uki:stable`) compares naedoko's staged tree
dump with the bootc dumpfile: 68328 rows on both sides, zero path-set
differences. The categories the oracle pins were:

- mtime: 49178 rows (item 1), closed by Task 2.
- xattr_selinux_nul: 68328 rows (item 5), closed by Task 4.
- nlink: 5624 rows (item 4), closed by Task 5 (the flatten records tar
  hardlink identity as a shared leaf key; the dumpfile emitter prints
  the real nlink and `@120000` rows).

Since Task 5 the pinned signature is the empty list on the ucore image:
its 68328-row dumps are row-identical. The serialization rules above
are implemented by the native emitter
(`crates/naedoko-erofs/src/emit/v1.rs`), which the byte-parity oracle
in `crates/naedoko/tests/pipeline_native.rs`
(`native_composefs_byte_parity_fixture`) proves byte-identical to
composefs 0.10.0's `mkfs_erofs_versioned(V1)` through the
`cfs-dumpfile-oracle` helper (composefs 0.10.0 in a container;
`mkcomposefs --from-file` with SHA-512 object ids, which the CLI
hardcodes to SHA-256). The oracle image is reproducible from
`hack/cfs-dumpfile-oracle.Containerfile`.

### Remaining known divergences

Two collector-side validations diverge from composefs. Both surface as
a named hard error before any bytes are emitted; neither produces
wrong bytes.

1. uid/gid above 65535. naedoko rejects the node at collection with
   `BadOwner` (`crates/naedoko-erofs/src/emit/collect.rs:162-169`,
   `check_uid_gid`). composefs accepts the tree and emits an
   extended inode for that node
   (`composefs-0.10.0/src/erofs/writer.rs:842-874`, `fits_in_compact`
   checks `st_uid`/`st_gid > u16::MAX` and falls through to the
   64-byte extended form at `writer.rs:1096-1125` with full u32
   uid/gid). Unreachable on the ucore image: the highest uid/gid in
   its tree is 993.

2. `lustre.*` xattrs. naedoko rejects the node at collection with
   `UnknownXattrScheme` (`crates/naedoko-erofs/src/emit/collect.rs:197-205`,
   `check_xattr_schemes` via `xattr_index_for` in
   `crates/naedoko-erofs/src/emit/xattrs.rs:42-64`, which has no
   `lustre.` arm). composefs encodes `lustre.*` through the raw
   index-0 fallback for V1 images
   (`composefs-0.10.0/src/erofs/writer.rs:468-487`,
   `InodeXAttrs::add` skips `XATTR_PREFIXES[5]` (`lustre.`) when
   `epoch == Epoch1` so the name falls through to `XATTR_PREFIXES[0]`
   `b""`; `composefs-0.10.0/src/erofs/format.rs:677-696` defines the table
   and documents the V1 exclusion). The writer itself handles the raw
   fallback correctly; only the collector validation diverges.
   Unreachable on the ucore image: no `lustre.*` xattr appears in
   bootc images.

## The dumpfile oracle

`crates/naedoko/tests/dumpfile.rs` holds the emitter, the comparator
and the oracle. The oracle regenerates bootc's dumpfile from the
local image with the image mounted read-only inside itself:

```sh
CIDFILE=$(mktemp)
podman run --platform linux/amd64 -u root \
  --cidfile "$CIDFILE" \
  --mount type=image,src=localhost/ucore-hci-k3s-uki:stable,target=/target \
  localhost/ucore-hci-k3s-uki:stable \
  bootc container compute-composefs-digest \
  --write-dumpfile-to /tmp/bootc.dump /target
# stdout is the digest; the dumpfile leaves the container via:
podman cp "$(cat "$CIDFILE")":tmp/bootc.dump .
podman rm "$(cat "$CIDFILE")"
```

The digest on stdout must equal the sealed value
`5d31c18b...` (full value pinned in the test); the test pins the
digest, the path sets, and the category signature (empty since Task 5).
On the arm64 development machine the emulated pass takes minutes. The
test skips when podman or the image is absent.

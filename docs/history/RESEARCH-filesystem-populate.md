# Research: Userspace Filesystem Population for XFS and Btrfs

Status: measured on 2026-12-14 as user `caleb`, without `sudo`.
Purpose: resolve whether the image builder can use XFS or Btrfs for the root
filesystem, instead of ext4 only.

## 1. Summary

Both filesystems have a userspace populate option today.

| Filesystem | Option | Added | Recommended minimum | State |
| --- | --- | --- | --- | --- |
| ext4 | `mke2fs -d <DIR>` | old | e2fsprogs 1.47 | mature |
| XFS | `mkfs.xfs -p <DIR>` | xfsprogs 6.17.0 (Oct 2025) | 6.19.0, tested on 7.1.1 | new, works |
| Btrfs | `mkfs.btrfs -r <DIR>` | btrfs-progs 4.x | 4.14.1, tested on 7.1 | mature |

No XFS patch is necessary. The feature exists upstream and is already used by
`systemd-repart` (see `/tmp/opencode/research/mkfs-util.c`, which calls
`mkfs.xfs -p <root>` for XFS).

One small Btrfs gap remains: device nodes get device number 0:0. Section 5
gives the optional patch scope.

## 2. Btrfs

### 2.1 Mechanic

```
mkfs.btrfs -f -r <DIR> <IMAGE>
```

`-r` and `--rootdir` are the same option. The man page states that the option
"does not require root permissions to write the new files or to mount the
filesystem".

Related options:

| Option | Effect |
| --- | --- |
| `-r, --rootdir DIR` | populate the top-level subvolume from `DIR` |
| `-u, --subvol TYPE:SUBDIR` | make a directory in `DIR` a subvolume (`rw`, `ro`, `default`, `default-ro`) |
| `--compress ALGO[:LEVEL]` | compress file data during populate (`zstd`, `lzo`, `zlib`) |
| `--reflink` | clone extents with `FICLONERANGE`; source and image must be on the same filesystem |
| `--shrink` | shrink the image to the minimum size after populate |
| `--inode-flags FLAGS:PATH` | set `nodatacow` or `nodatasum` on a path |
| `SOURCE_DATE_EPOCH` | reproducible timestamps, deterministic directory order |

The image file grows automatically when `DIR` does not fit the requested size.
`--shrink` then reduces it again.

### 2.2 Measured fidelity

Source tree on tmpfs inside `unshare -Ur -m`, image 900 MiB. Checks used
`btrfs inspect-internal dump-tree`.

| Property | Result | Evidence |
| --- | --- | --- |
| owner and group | preserved | `INODE_ITEM ... uid 0 gid 0` |
| mode, including setuid and setgid | preserved | `mode 100755`, `mode 120777` |
| modification, access, change time (seconds) | preserved | `atime`/`ctime`/`mtime` equal source |
| nanosecond part of times | lost (set to 0) | `stat_to_inode_item()` sets `.nsec = 0` |
| hardlinks | preserved | inode 260 has `links 2` and two `INODE_REF` names |
| symbolic links | preserved | `conf.sym` mode `120777`, target stored |
| FIFOs | preserved | inode 259 has type `FIFO` |
| device nodes | **incomplete** | `stat_to_inode_item()` sets `rdev` to 0 |
| sockets | not tested | generic inode path accepts them |
| `user.*` xattrs | preserved | `user.demo = hello` |
| `security.selinux` | preserved | `security.selinux = system_u:object_r:bin_t:s0` |
| `security.capability` | preserved | inode 264 has `security.capability` |
| POSIX ACLs | preserved | `system.posix_acl_access` xattr copied |
| sparse files | preserved | 8 MiB file, `size 8388608`, `nbytes 8192`, 2 extents |
| inode flags (`nodatacow`, `nodatasum`) | via `--inode-flags` only | not copied from source |
| project quota ID | not copied | not present in `btrfs_inode_item` path |

Source references (`btrfs-progs`, `mkfs/rootdir.c`):

- `stat_to_inode_item()` (around line 276) copies size, uid, gid, mode, times.
- `btrfs_set_stack_inode_rdev(dst, 0)` (line 301) always writes 0.
- `add_xattr_item()` (line 318) copies all xattrs from `llistxattr()`.
- `find_hard_link()` and `btrfs_add_link()` (around line 1990) handle hardlinks.
- `reproducible_*` (line 278) handles `SOURCE_DATE_EPOCH`.

### 2.3 Limits

1. Device nodes get `rdev` 0. A `/dev/null` copied this way becomes a character
   device with major 0, minor 0. This is a defect with a one-line fix (section
   5). It has low impact for bootc images, because `/dev` is empty in the image
   and the initramfs mounts a devtmpfs.
2. Sub-second timestamps are dropped.
3. Hardlinks that cross a `--subvol` boundary cannot be hardlinks.
4. `--reflink` does not work when the staging tree is on tmpfs (tmpfs has no
   `FICLONERANGE`). Do not use it in this design.
5. `otime` (birth time) is set to 0.

## 3. XFS

### 3.1 Prior and current work

Work exists. It is merged upstream.

- xfsprogs 6.17.0 (20 Oct 2025), `doc/CHANGES`:
  `proto: add ability to populate a filesystem from a directory (Luca Di Maio)`.
- The option reuses the old prototype-file parser:
  `mkfs.xfs -p <path>`. If `<path>` is a directory, `mkfs.xfs` walks it and
  creates the filesystem content. If it is a file, the old protofile format is
  used (`mkfs/proto.c`, `setup_proto()`).
- The man page documents `-p [file=]directory` and says content, timestamps,
  attributes, and extended attributes are preserved.
- `systemd-repart` uses this option today
  (`mkfs-util.c`, `streq(fstype, "xfs")` branch: `-p root`).
- A separate helper, `mkfs/xfs_protofile.py.in`, generates protofiles. It is not
  needed for directory input.

Follow-up fixes that matter for this design:

| Release | Fix |
| --- | --- |
| 6.18.0 | parent pointers available during protofile creation |
| 6.19.0 | "mkfs: fix protofile data corruption when in/out file block sizes don't match" |
| 7.0.x | fixes to protofile size, mode, and device encoding |
| 7.1.0 | "xfs_protofile: make nondirectory arguments actually work" |
| 7.3.0 | `xfs_protofile` fixes and localization |

Because 6.19.0 fixes a data corruption bug, the tool must require
`xfsprogs >= 6.19.0`, and must prefer `>= 7.1.1`. The local system has 7.1.1,
and all tests below used it.

### 3.2 Mechanic

```
mkfs.xfs -f -p <DIR> <IMAGE>
```

Useful modifiers:

- `-n parent=0` disables parent pointers (see 3.4).
- `-p <DIR>,atime=1` also copies atime. By default only mtime is copied.
- `-m reflink=1` is the modern default and is suitable.
- `SOURCE_DATE_EPOCH` fixes ctime and crtime for reproducible output
  (`libxfs/util.c`, `current_time()`).

### 3.3 Measured fidelity

Source tree on tmpfs inside `unshare -Ur -m`, image 1.2 GiB. Checks used
`xfs_db -c 'blockget -n' -c 'ncheck'` and `xfs_db -c 'inode N' -c 'p a'`.

| Property | Result | Evidence |
| --- | --- | --- |
| owner and group | preserved | `core.uid = 0`, `core.gid = 0` |
| mode, including setuid and setgid | preserved | `core.mode = 0100755` |
| mtime | preserved, with nanoseconds | `core.mtime.sec` and `.nsec` |
| atime | not copied by default; `atime=1` enables | `writetimestamps()` |
| ctime and crtime | build time, or `SOURCE_DATE_EPOCH` | `current_time()` |
| hardlinks | preserved | `core.nlinkv2 = 2` |
| symbolic links | preserved | `core.mode = 0120777` |
| FIFOs | preserved | `core.mode = 010644` (type FIFO) |
| sockets | accepted by code | `S_IFSOCK` branch |
| device nodes | accepted by code, not tested | `S_IFCHR`/`S_IFBLK` with `IRIX_MKDEV` |
| `user.*` xattrs | preserved | `demo = hello` |
| `security.selinux` | preserved with `secure = 1` | `selinux = system_u:object_r:bin_t:s0` |
| `security.capability` | preserved with `secure = 1` | 20-byte v2 capability |
| POSIX ACLs | preserved | `system.posix_acl_access`, 44 bytes, `secure = 0` |
| sparse files | preserved | 8 MiB file, `core.size = 8388608`, `nextents = 2`, `nblocks = 2` |
| parent pointers | on by default in 7.x | extra `parent` attrs per file |

Device nodes could not be created in the test environment: the container device
cgroup rejects `mknod` even in a user namespace. The source code path is clear
and has no visible blocker.

### 3.4 Parent pointers

`mkfs.xfs` 7.x enables parent pointers by default
(`mkfs/xfs_mkfs.c`, default `.parent_pointers = true`). Parent pointers are an
incompatibility feature. A filesystem with this feature does not mount on
kernels that do not support it.

Effect for this design:

- It adds one `parent` attribute per directory entry. In the test, a
  hardlinked file had 5 attributes instead of 4.
- Use `-n parent=0` to produce images that match older XFS layouts and older
  kernels. This was tested and works with `-p`: the superblock
  `features_incompat` changed from `0xeb` to `0x6b`, and the image kept
  `security.selinux` and `security.capability`.
- The image must not enable a feature that the target kernel cannot mount.
  Check the target kernel version, or always pass `-n parent=0`.

## 4. Comparison for the Image Builder

| Property | ext4 (`mke2fs -d`) | XFS (`mkfs.xfs -p`) | Btrfs (`mkfs.btrfs -r`) |
| --- | --- | --- | --- |
| Works unprivileged in a user namespace | yes | yes | yes |
| Writes to an ordinary file | yes | yes | yes |
| Owner, group, mode | yes | yes | yes |
| Hardlinks | yes | yes | yes, within a subvolume |
| Symlinks, FIFOs | yes | yes | yes |
| Device nodes | yes | yes (code path) | no (`rdev` = 0) |
| `security.selinux` | yes | yes | yes |
| `security.capability` | yes | yes | yes |
| POSIX ACLs | yes | yes | yes |
| Sparse files | yes | yes | yes |
| Nanosecond timestamps | yes | yes | no |
| Reproducible builds | `E2FSPROGS_FAKE_TIME` / `SOURCE_DATE_EPOCH` | `SOURCE_DATE_EPOCH` | `SOURCE_DATE_EPOCH` |
| Minimum tool version | e2fsprogs 1.47 | xfsprogs 6.19.0 (6.17.0 has the feature) | btrfs-progs 4.14.1 |
| Preferred for ucore | no (image default is XFS) | yes | optional |

## 5. Patch Scope

### 5.1 XFS

No patch is necessary. Use `mkfs.xfs -p <DIR>` with xfsprogs >= 6.19.0, and
prefer >= 7.1.1.

Optional follow-up for the tool, not for xfsprogs:

- Add a version check with a clear error message.
- Add `-n parent=0` unless the operator asks for parent pointers.
- Add `-p <DIR>,atime=1` only for byte-for-byte rebuild tests.

### 5.2 Btrfs (optional, low priority)

If device-node fidelity is required, patch `btrfs-progs`:

```
mkfs/rootdir.c, stat_to_inode_item():
-       btrfs_set_stack_inode_rdev(dst, 0);
+       btrfs_set_stack_inode_rdev(dst, st->st_rdev);
```

Scope:

- one line;
- one test in `tests/mkfs-tests/` that makes `null` (char 1:3) and `loop0`
  (block 7:0) with `mknod`, runs `mkfs.btrfs -r`, and checks `rdev` with
  `btrfs inspect-internal dump-tree`;
- a note in `Documentation/mkfs.btrfs.rst`;
- the test needs `mknod` permission, so it must run in the privileged test
  environment, not in the unprivileged CI job.

Second optional change: preserve `st_atim.tv_nsec`, `st_mtim.tv_nsec`, and
`st_ctim.tv_nsec` in `stat_to_inode_item()` (about 6 lines).

Effort: less than one day each. Neither change is needed for bootc images,
because OCI images normally have an empty `/dev`.

## 6. Effect on the Design

1. Do not force ext4. Support `--rootfs ext4|xfs|btrfs`.
2. Make XFS the default when the source image is ucore, because the ucore BIB
   manifest uses XFS for `/boot` and root. This removes the layout difference
   from BIB.
3. Add version gates:
   - `e2fsprogs >= 1.47`;
   - `xfsprogs >= 6.19.0` (tested on 7.1.1);
   - `btrfs-progs >= 4.14.1`.
4. Always pass `-n parent=0` for XFS unless the operator opts in. This keeps
   the image compatible with older kernels.
5. Add the filesystem type to the verification stage, because the debug tools
   differ (`debugfs` for ext4, `xfs_db` for XFS, `btrfs inspect-internal
   dump-tree` for Btrfs).

## 7. Commands Used

```
# XFS, unprivileged, inside a user namespace
mkfs.xfs -q -f -p "$STAGE/tree" "$OUT/xfs.img"

# XFS without parent pointers
mkfs.xfs -q -f -n parent=0 -p "$STAGE/tree" "$OUT/xfs.img"

# Btrfs, unprivileged
mkfs.btrfs -q -f -r "$STAGE/tree" "$OUT/btrfs.img"

# Verify XFS attributes and file layout
xfs_db -r -c 'blockget -n' -c 'ncheck' xfs.img
xfs_db -r -c 'inode <ino>' -c 'p core' xfs.img
xfs_db -r -c 'inode <ino>' -c 'p a' xfs.img
xfs_db -r -c 'sb 0' -c 'p features_incompat' xfs.img

# Verify Btrfs attributes and extents
btrfs inspect-internal dump-tree btrfs.img
```

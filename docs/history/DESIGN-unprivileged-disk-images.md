# Design: Disk Images from bootc Images Without Root or FUSE

Status: design proposal, based on measured experiments (see Appendix A).
Target: CI pipelines and other unprivileged environments.

## 1. Purpose

The tool must convert a bootc container image into a bootable disk image
(raw, qcow2, or compressed raw).

The tool must obey these limits:

- It must not need `sudo`, root, or a privileged container.
- It must not need FUSE (`fuse2fs`, `guestmount`, or equivalent).
- It must not need loop devices, device-mapper, or real block devices.
- It must not need a virtual machine.
- It must keep SELinux labels and file capabilities.

Section 2 shows why the current tools cannot obey these limits.
Section 3 gives the measured facts that make a different design possible.
Section 4 gives the design.

## 2. Current Approaches and Their Limits

### 2.1 bootc-image-builder (BIB)

BIB runs `osbuild` in a privileged container. The osbuild manifest for the
`ghcr.io/ublue-os/ucore-hci:stable` image shows the mechanism:

- `org.osbuild.loopback` sets up loop devices for each partition.
- `org.osbuild.mkfs.*` makes the filesystems.
- `org.osbuild.mount` mounts them below a staging tree.
- `org.osbuild.selinux` runs `setfiles` on the mounted tree.
- `org.osbuild.bootc.install-to-filesystem` runs
  `bootc install to-filesystem` on the mounted tree.

The current documentation requires
`sudo podman run --privileged ... bootc-image-builder`. This is the default
path, and it needs root on the host.

The layout in that manifest is:

| Partition | Content | Filesystem |
| --- | --- | --- |
| BIOS-BOOT | GRUB core image | none (raw) |
| EFI-SYSTEM | EFI binaries and GRUB config | vfat |
| boot | kernel, initramfs, loader entries | ext4 |
| root | OSTree deployment | XFS |

### 2.2 Rootless `--in-vm` (BIB and osbuild)

The recent rootless work runs the loop and mount stages inside a QEMU VM:

- BIB PRs #1184, #1189, #1191, #1204 add `--in-vm`.
- osbuild PRs #2396, #2402, #2546 add bubblewrap and user-namespace support.

This avoids host root. But it still starts a rootless `--privileged` podman
container, and it needs QEMU and `virtiofsd`. KVM is optional, so the build can
fall back to TCG and become very slow. It is not a simple unprivileged writer,
and a CI runner without `/dev/kvm` sees a large slowdown.

### 2.3 `bootc install`

`bootc install to-disk` refuses to run without a privileged container and
block-device access.

`bootc install to-filesystem <ROOT_PATH>` looks better, but the source shows
hard requirements in `crates/lib/src/install.rs`
(`install_to_filesystem_impl`):

- The target must be a mountpoint:
  `if let Some(false) = target_rootfs_fd.is_mountpoint(".")? { bail!() }`.
- It calls `bootc_mount::inspect_filesystem()` on the target. This needs a real
  mount and a real backing device.
- It calls `bootc_blockdev::list_dev()` on the backing device. The GRUB BIOS
  path needs the disk.
- It can re-exec itself for SELinux.

So bootc cannot write into a plain directory. A design that reuses bootc must
give it a mountpoint and a device. An unprivileged process cannot do that for
a file image.

### 2.4 `systemd-repart`

`systemd-repart --offline=yes` is the closest existing unprivileged builder:

- It does not use loop devices when it is offline.
- It can copy files, make directories, and make symlinks.
- `mkfs_supports_root_option()` accepts ext4, btrfs, vfat, and xfs. It uses
  `mke2fs -d`, `mkfs.btrfs -r`, `mkfs.vfat`, and `mkfs.xfs -p` respectively.
- `COPY_ALL_XATTRS` is used when it copies into the staging directory.

But `systemd-repart` does not do a bootc or OSTree deployment, does not write
loader entries or `fstab`, and does not install a bootloader. It is a partition
and filesystem writer, not a bootc installer.

### 2.5 `go-diskfs`

`github.com/diskfs/go-diskfs` is a pure-Go library. It can:

- read and write GPT and MBR partition tables;
- create FAT32 and ext4 filesystems;
- create files, directories, symlinks, hardlinks, FIFOs, and device nodes;
- set mode, owner, and times;
- read extended attributes.

It cannot:

- write extended attributes (`GetXattr` exists, `SetXattr` does not);
- write ACLs;
- create XFS or Btrfs;
- do an OSTree or bootc deployment;
- install a bootloader;
- guarantee sparse-file and hardlink fidelity at bootc scale.

`go-diskfs` is therefore a possible fallback for the ESP and for GPT, not a
base for the whole tool.

### 2.6 Other tools

- `mkosi` uses `systemd-repart` and `setfiles`, and it can build images without
  root in many cases. It does not deploy bootc/OSTree payloads.
- `bcvk to-disk` and `podman-bootc` start a container that installs itself. They
  still need a privileged container.
- `virt-make-fs` and `guestfish` need libguestfs, which uses a VM or FUSE.

Conclusion: no current tool meets all the limits. A new tool must combine
existing userspace filesystem tools with a reimplementation of the bootc
deployment steps.

## 3. Measured Facts That Enable the Design

All tests ran as an ordinary user (`caleb`). No `sudo` was used.

### 3.1 File metadata in a user namespace

Inside `unshare -Ur` (a user namespace with the caller mapped to root), an
ordinary directory can hold `security.capability` and `security.selinux`:

```
setcap cap_net_raw+ep f            -> OK
setfattr -n security.selinux \
  -v system_u:object_r:bin_t:s0 f  -> OK
```

This was true on the host btrfs filesystem and on tmpfs. The metadata pipeline
must not assume this: some kernels or filesystems reject `security.*` writes
from a user namespace. The design uses tmpfs for staging (see 4.5).

### 3.2 ext4 population with `mke2fs -d`

`mke2fs -F -t ext4 -d <DIR> <IMAGE>` preserves:

- owner and group;
- mode, including setuid and setgid;
- timestamps;
- hardlinks, symlinks, FIFOs, and device nodes that exist in `<DIR>`;
- `user.*` extended attributes;
- `security.selinux` and `security.capability` that are already on the files.

Measured result: a 300 MB root image and a 64 MB `/boot` image were made this
way, and `debugfs` showed the correct mode, label, and capability in the image.

Limit: Fedora e2fsprogs is built `--without-libarchive`. `mke2fs -d <tarball>`
fails. Tar input is also not useful, because upstream e2fsprogs copies only
`security.capability` and `gnu.translator` from a tar stream and skips SELinux
labels and ACLs. The design must stage a directory, not a tarball.

### 3.3 XFS and Btrfs population

Both XFS and Btrfs have a userspace populate option. Details and all measured
results are in `output/RESEARCH-filesystem-populate.md`.

- `mkfs.btrfs -r <DIR> <IMAGE>` (same as `--rootdir`) works unprivileged.
  Measured result: it preserved owner, group, mode, hardlinks, symlinks, FIFOs,
  sparse files, and all xattrs (`security.selinux`, `security.capability`,
  `system.posix_acl_access`, `user.*`). It sets cycle times to whole seconds
  and sets the inode `rdev` field to 0, so device nodes are not correct (low
  impact: bootc images have an empty `/dev`).
- `mkfs.xfs -p <DIR> <IMAGE>` works unprivileged since xfsprogs 6.17.0
  (Oct 2025, "proto: add ability to populate a filesystem from a directory").
  Measured result on 7.1.1: it preserved owner, group, mode, hardlinks,
  symlinks, FIFOs, sparse files, nanosecond times, and all xattrs including
  `security.selinux`, `security.capability`, and `system.posix_acl_access`.
  The tool must require xfsprogs `>= 6.19.0`, because that release fixes a
  block-size mismatch data corruption bug in the populate path.
  `mkfs.xfs` 7.x enables parent pointers by default. Pass `-n parent=0` unless
  the target kernel is known to support that incompatibility feature.
- `mkfs.vfat` plus `mtools` (`mcopy`, `mdir`) writes a FAT32 ESP without root.

### 3.4 SELinux relabeling without root

`setfiles` works inside the user namespace:

```
setfiles -m -F -r "$STAGE" -c "$STAGE/etc/selinux/targeted/policy/policy.NN" \
  "$STAGE/etc/selinux/targeted/contexts/files/file_contexts" "$STAGE"
```

Measured result: `/usr/bin/tool` got `system_u:object_r:bin_t:s0` and
`/etc/conf` got `system_u:object_r:etc_t:s0`. A `setcap` on the same tree
survived. The policy and the file contexts come from the image, not from the
host.

### 3.5 OSTree deployment without root

`ostree admin init-fs`, `ostree admin os-init`, and `ostree admin deploy` all
work inside `unshare -Ur` against a directory sysroot on tmpfs. The deploy
wrote `ostree/boot.1.1/<os>/<checksum>`, `ostree/deploy/<os>/deploy`,
`ostree/deploy/<os>/var`, and the loader entries.

`ostree container image deploy --sysroot <PATH> --stateroot <NAME> --image
<REF>` is the primitive that bootc uses to turn a container image into an
OSTree deployment. It needs only a sysroot path. This is the part of bootc that
the tool reuses. Milestone M0 must confirm its behavior for a registry image in
a user namespace (see 8).

### 3.6 GRUB BIOS installation without root

`grub2-bios-setup` normally fails because it guesses the host root device from
`/proc/self/mountinfo` and then tries to open `/dev/sdaN`. Two controls make it
work unprivileged:

1. Run it in `unshare -Ur -m` with a private mount namespace.
2. Bind-mount a synthetic file over `/proc/self/mountinfo`, and use a chroot
   with a `device.map` that maps `(hd0)` to the image file.

Measured result: `grub2-bios-setup -d /grubtest -m /device.map -s -f /gt.img`
wrote `boot.img` to the MBR, wrote `core.img` into the BIOS-BOOT partition,
patched the BIOS drive byte and the core sector, copied the GPT protective MBR,
and left the GPT valid (`sfdisk -l` still lists both partitions).

The UEFI path is simpler: copy `shim` and `grubx64.efi` from the image to the
ESP with `mcopy`. No root is needed.

Note: host copies of `/usr/lib/efi/...` are mode 0700 and unreadable by a normal
user. The EFI binaries must come from the image, where the staging user owns
them.

## 4. Design

### 4.1 Strategy

Use existing, well-tested tools, and drive them from one unprivileged process
inside a user namespace. Do not extend `go-diskfs` for version 1.

Each stage reads and writes ordinary files. The only kernel features used are:

- a user namespace (for root-like ownership and `security.*` writes);
- a private mount namespace (for the synthetic mountinfo and chroot);
- tmpfs (a staging filesystem that accepts the metadata).

### 4.2 Component diagram

```
  registry
     |
     v
 [1] skopeo copy        -> OCI layout (ordinary files)
     |
     v
 [2] umoci unpack / podman export
     |                   -> staging rootfs tree (UID 0 inside userns)
     v
 [3] ostree container image deploy --sysroot <stage>/sysroot
     |                   -> OSTree repo, deployment, loader entries
     v
 [4] configure          -> users, SSH keys, kargs, fstab, hostname
     |
     v
 [5] setfiles + setcap  -> SELinux labels, capabilities
     |
     v
 [6] mkfs               -> boot.img, root.img (ext4/xfs/btrfs), esp.img (vfat)
     |
     v
 [7] assemble           -> GPT + dd partitions + GRUB BIOS + UEFI payload
     |
     v
 [8] verify             -> sfdisk, blkid, fs-specific tool, optional QEMU boot
     |
     v
  disk.raw / disk.qcow2
```

### 4.3 Stage 1: pull

`skopeo copy docker://<REF> oci:<DIR>:<TAG>` writes an OCI layout with ordinary
files. It uses the caller's credentials and needs no root. Use `--all` only when
multi-arch output is needed; version 1 builds the host architecture by default.

### 4.4 Stage 2: unpack

Note: this stage is not on the primary path. `ostree container image deploy`
imports the image's OSTree commit directly from the OCI layout, so the build
does not need an unpacked tree. Keep this stage for the fallback path and for
`inspect --deep`. See `IMPLEMENTATION-PLAN.md` section 4.3.

`umoci unpack --rootless --image <DIR>:<TAG> <BUNDLE>` gives a rootfs tree with
the image's UIDs and GIDs. If `umoci` is not available, use
`podman create` + `podman export` and extract with
`tar --xattrs --xattrs-include='*' --numeric-owner`.

Rules:

- Extract as UID 0 inside the user namespace, so image ownership maps directly.
- Use a subordinate ID range that covers the image's UID and GID values. For
  usual bootc images this is only 0, but `/etc/subuid` and `/etc/subgid` must
  still allow the range.
- Reject the image if it contains an owner outside the mapped range, and print
  the missing range.

### 4.5 Stage 3: staging filesystem

Use tmpfs for the staging tree. Reasons:

- tmpfs accepts `security.*` writes from the owning user namespace on all
  kernels that allow unprivileged user namespaces.
- tmpfs is fast for the many small files in an OSTree checkout.
- No host filesystem policy can block the metadata.

Cost: the staging tree uses RAM. Provide `--stage-dir` so an operator can use a
disk-backed filesystem instead, and warn that this may drop `security.*`
attributes on some hosts. Report the required size from the image's compressed
and uncompressed sizes, and let the user set `--stage-size`.

The final images must be written outside the tmpfs mount, because a tmpfs mount
disappears with its mount namespace. Write them to the output directory that
the caller owns.

### 4.6 Stage 4: bootc deployment

Preferred path:

```
ostree container image deploy \
  --sysroot <stage>/sysroot \
  --stateroot <osname> \
  --imgref oci:<cache>:<tag> \
  --target-imgref <REF> \
  --karg <kargs...>
```

This reuses the same ostree-ext code that bootc uses, including:

- the OSTree repo and the deployment;
- the `/ostree/boot.1.1` links;
- the BLS loader entries in `/boot/loader/entries`;
- the `/etc/fstab` and `root=` handling;
- the origin file for later updates.

The sysroot is a plain directory, so the mountpoint and block-device checks in
`bootc install to-filesystem` do not apply.

Fallback path (only if M0 fails): build the same layout by hand with
`ostree commit` + `ostree admin deploy`, as proven in 3.5. This path gives less
compatibility with bootc's configuration handling and must be treated as
second-class.

Do not use the composefs backend in version 1. It needs `fs-verity`, which
needs privileges that the design does not have. Use the default OSTree backend.

### 4.7 Stage 5: configuration

Apply the same options that BIB exposes today, in this order:

1. Copy the image's `/etc` defaults from `/usr/etc` where the OSTree layout
   requires it.
2. Create users, groups, and `authorized_keys` (`--user`, `--ssh-key`).
3. Set the hostname.
4. Add kernel arguments.
5. Write `/etc/fstab` entries for `/boot` and the ESP with the UUIDs that stage
   6 will produce. To break the circular dependency, reserve the UUIDs first:
   generate a UUID for each filesystem, pass it to `mke2fs -U <uuid>` and
   `mkfs.vfat -i <id>`, and write `fstab` before the image exists.
6. Apply the SELinux mode: `--selinux-mode enforcing|permissive|disabled`.

`fstab` and loader-entry content must be generated before the filesystems are
made, because `mke2fs -d` reads a finished directory tree.

### 4.8 Stage 6: SELinux and capabilities

Order matters:

1. Finish all file content and all ownership changes.
2. Run `setfiles` with the image policy (3.4).
3. Apply file capabilities. Take them from the image's own metadata when the
   unpack step preserved `security.capability`; otherwise take them from the
   image's rpm/dpkg database, or from a policy file supplied by the operator.
4. Do not run `setfiles` again after this point.

If the image has no SELinux policy, skip step 2 and print a warning. Never use
the host policy: it labels files for the wrong distribution.

Implementation note (see `IMPLEMENTATION-PLAN.md` section 4.6): the primary
path imports the image's OSTree commit, and that commit already carries the
labels. Running `setfiles` over the deployment tree would write through
hardlinks into the repository. Label only files that the tool creates, and use
the whole-tree `setfiles` in the `ostree commit --tree=dir` fallback path only.

### 4.9 Stage 7: filesystems

| Target | Tool | Notes |
| --- | --- | --- |
| `boot.img` | `mke2fs -t ext4 -d <stage>/sysroot/boot` | ext4 stays the default for `/boot`; 1 GiB default |
| `root.img` | `--rootfs`: see below | size from image + 20 % |
| `esp.img` | `mkfs.vfat -F 32` + `mcopy` | 512 MiB default |

Root filesystem commands (`<root>` is `<stage>/sysroot`):

```
# ext4
mke2fs -F -t ext4 -U <uuid> -L <label> -m 0 -d <root> root.img

# xfs (xfsprogs >= 6.19.0; parent=0 keeps old-kernel compatibility)
mkfs.xfs -f -K -m uuid=<uuid> -L <label> -n parent=0 -p <root> root.img

# btrfs
mkfs.btrfs -f --nodiscard -U <uuid> -L <label> -r <root> root.img
```

Use these option sets for reproducibility:

- ext4: `-U <uuid>`, `-E hash_seed=<uuid>,root_owner=0:0`, `-m 0`,
  `-L <label>`, and `SOURCE_DATE_EPOCH` or `E2FSPROGS_FAKE_TIME`.
- XFS: `-m uuid=<uuid>`, `-L <label>`, `-n parent=0`, `-K` (no discard), and
  `SOURCE_DATE_EPOCH`.
- Btrfs: `-U <uuid>`, `-L <label>`, `--nodiscard`, and `SOURCE_DATE_EPOCH`.

Default for ucore images: XFS, because the BIB manifest uses XFS for `/boot`
and root. Keep ext4 available as a safe fallback.

Use `mke2fs -d`, `mkfs.xfs -p`, or `mkfs.btrfs -r` with the sysroot directory.
Do not use a tarball (3.2).

ESP contents:

- `EFI/BOOT/BOOTX64.EFI` (shim) and `EFI/BOOT/grubx64.efi`, or
  `EFI/systemd/systemd-bootx64.efi`;
- `EFI/fedora/` vendor directory, matching the image's `bootupd` metadata;
- `grub.cfg` that searches the boot filesystem by UUID.

Take the binaries from the unpacked image, not from the host (3.6).

### 4.10 Stage 8: assembly

1. `truncate -s <size> disk.raw`.
2. Write the GPT with the internal writer and fixed LBAs. Use `sfdisk --verify`
   in tests only; the tool does not depend on `sfdisk`, `sgdisk`, or `parted`.
3. Copy each filesystem image into its partition. Do not use `conv=sparse` for
   the final artifact unless the output format is known to support holes.
4. BIOS boot: run `grub2-bios-setup` with the technique in 3.6. The
   BIOS-BOOT partition holds `core.img`; the MBR holds `boot.img`.
5. UEFI boot: the ESP is already populated; no extra step.
6. Convert to qcow2 with `qemu-img convert` when requested. `qemu-img` needs no
   root.

All offsets come from one table (partition start in sectors), so the same table
drives `sfdisk`, `dd`, and the verifier.

### 4.11 Stage 9: verify

Minimum checks after assembly:

- `sfdisk -l disk.raw` shows the expected four partitions.
- `blkid` on each partition offset shows the expected filesystem and UUID.
- `debugfs -R 'stat /usr/bin/<file>'` on the root slice shows mode 0755 and no
  missing label.
- `debugfs -R 'ea_list /usr/bin/<file>'` shows `security.selinux`.
- `mcopy -i esp.img ::/EFI/BOOT/BOOTX64.EFI` reads the shim back.
- Optional: boot the image in QEMU with UEFI firmware and a serial console, and
  wait for `systemd` to reach `multi-user.target`. This needs no root.

Fail the build if any label or capability is missing when the image has an
SELinux policy.

## 5. Constraints

### 5.1 User namespaces must be enabled

If `unprivileged_userns_clone` is disabled, or a seccomp profile blocks
`unshare`, the tool cannot run. Detect this at startup and print a clear error.
Offer `--in-vm` as an explicit, documented fallback; do not make it the default.

### 5.2 Root filesystem choice and version gates

Version 1 supports `--rootfs ext4|xfs|btrfs` with the userspace populate
options in 3.3 and 4.9:

- XFS needs `xfsprogs >= 6.19.0` for the corruption fix in the `-p <DIR>`
  path. Builds on distributions with older xfsprogs must fail early with a
  clear error. Always pass `-n parent=0` unless the operator asks for parent
  pointers.
- Btrfs needs `btrfs-progs >= 4.14.1`. Device nodes are written with `rdev`
  0, so the tool must detect static device nodes in the staging tree and
  report them.
- ext4 needs `e2fsprogs >= 1.47`.

Use XFS by default when the source image's manifest uses XFS, so the result
matches BIB. Use ext4 when the target environment has an older xfsprogs.

### 5.3 RAM use

Staging on tmpfs costs RAM equal to the rootfs plus the filesystem images. A
2 GB image needs roughly 5 GB of peak RAM with the images held in memory. The
tool must stream the filesystem images to disk where possible
(`mke2fs` can target a file in the output directory directly), and it must
report the peak estimate.

### 5.4 GRUB behavior

`grub2-bios-setup` embeds `core.img` and relies on the BIOS-BOOT partition. The
technique depends on the tool's mountinfo parsing. Test it for each supported
GRUB version in CI. Keep a native embedding fallback in the backlog: write
`boot.img`, patch the core sector and the BIOS drive byte, and write the
blocklist into `core.img`. That fallback removes the chroot and the synthetic
mountinfo.

### 5.5 SELinux policy version

`setfiles -c` needs a policy that matches the image's userspace. Use the policy
inside the image. If the image contains a compiled policy from a newer
userspace than the host `setfiles` can read, run `setfiles` from the image
itself (`chroot` into the staging tree), not from the host.

### 5.6 No fs-verity, no composefs

The design cannot enable fs-verity without a privileged helper. Composefs
images therefore cannot be produced. State this in the tool's output and
documentation.

### 5.7 Device nodes

A user namespace cannot create device nodes when the container device cgroup
blocks `mknod` (`mknod` returns `EPERM`). This was true on the host filesystem
and on a tmpfs mounted inside the user namespace. bootc images normally have an
empty `/dev`, and the initramfs mounts a devtmpfs. If an image has static device
nodes, create them in the ext4 image with `debugfs -R 'mknod ...'` after
`mke2fs`. XFS writes device nodes from the source tree. Btrfs writes them with
`rdev = 0`. Do not fail the build for this; report it.

## 6. Alternatives Considered

| Option | Root | FUSE | VM | bootc semantics | Verdict |
| --- | --- | --- | --- | --- | --- |
| BIB default | yes | no | no | yes | rejected |
| BIB `--in-vm` | no | no | yes | yes | fallback only |
| `systemd-repart --offline` | no | no | no | no | reuse as a reference |
| `go-diskfs` | no | no | no | no | ESP/GPT only |
| This design | no | no | no | yes (via ostree-ext) | chosen |

## 7. Risks

| Risk | Effect | Control |
| --- | --- | --- |
| `ostree container image deploy` needs a capability we do not have | Stage 4 fails | M0 spike; fallback to `ostree commit` + `ostree admin deploy` |
| Host rejects `security.*` on tmpfs | Wrong labels | Fail the build; do not silently continue |
| GRUB version changes its mountinfo parsing | No BIOS boot | CI matrix over GRUB versions; native embed fallback |
| Image UID outside the subuid range | Wrong ownership | Preflight check with a clear error |
| tmpfs out of memory | Build fails late | Size estimate and early check |
| SELinux policy mismatch | Boot failure | Use the image policy; verify with `debugfs` |
| Kernel or CI policy blocks user namespaces | Tool cannot run | Detect and fail early; document `--in-vm` |

## 8. Milestones

**M0 - Feasibility spike (1 week).**
Confirm `ostree container image deploy --sysroot` inside `unshare -Ur` for
`quay.io/fedora/fedora-bootc:43` and for `ghcr.io/ublue-os/ucore-hci:stable`.
Measure time and RAM. Confirm that loader entries, `fstab`, and the origin file
are correct.

**M1 - filesystem writer (1-2 weeks).**
Stages 2, 3, 5, 6, and 7 for the root filesystem, `/boot`, and the ESP. Do ext4
first, then add XFS (`-p <DIR> -n parent=0`) and Btrfs (`-r <DIR>`). Verify
labels, capabilities, ACLs, hardlinks, and sparse files with `debugfs`,
`xfs_db`, `btrfs inspect-internal dump-tree`, and `mtools`.

**M2 - Assembly and BIOS boot (1 week).**
GPT, `dd`, and the `grub2-bios-setup` path. Produce a raw image that QEMU boots
in BIOS mode.

**M3 - UEFI boot (3 days).**
Copy shim and GRUB from the image; add the UUID-based `grub.cfg`. Boot in QEMU
with OVMF.

**M4 - CLI and CI integration (1 week).**
`--image`, `--output`, `--rootfs`, `--stage-size`, `--user`, `--ssh-key`,
`--karg`, `--selinux-mode`, `--format` (raw, qcow2). Add a GitHub Actions job
that runs on a standard runner without root.

**M5 - Hardening (1 week).**
Deterministic builds, allowlist of tools, version checks, clear errors, and the
verification stage as a mandatory gate.

## 9. Open Questions

1. Does `ostree container image deploy` work with a registry pull inside a user
   namespace with no `containers-storage`? M0 answers this.
2. Which GRUB versions accept the synthetic mountinfo? Test 2.06, 2.12, and the
   next release.
3. Do ucore images carry file capabilities in the OCI layers, or must they come
   from the RPM database? Check with `skopeo` plus `umoci`.
4. Does `mke2fs -d` preserve sparse files at bootc scale? Measure a 4 GB image
   with a sparse `/var`.
5. Can the tool write the filesystem images directly to their partitions in
   `disk.raw` to save memory? `mke2fs` accepts a block-offset file only through
   a loop device, so version 1 uses separate files plus `dd`.

## Appendix A: Experiments and Results

All commands ran as user `caleb`, without `sudo`.

| # | Test | Result |
| --- | --- | --- |
| 1 | `unshare -Ur` + `setcap` on host dir | capability written |
| 2 | `unshare -Ur` + `setfattr security.selinux` on host dir | label written |
| 3 | `mke2fs -t ext4 -d <tmpfs tree>` | mode 0755, label, capability preserved |
| 4 | `mke2fs -d <tarball>` on Fedora | fails: e2fsprogs built `--without-libarchive` |
| 5 | `mkfs.btrfs -r <tmpfs tree>` | label, capability, ACL, user xattr, hardlink, symlink, FIFO, sparse preserved; `rdev` 0; nsec 0 |
| 6 | `mkfs.xfs -p <tmpfs tree>` (7.1.1) | label, capability, ACL, user xattr, hardlink, symlink, FIFO, sparse, nsec preserved |
| 7 | `mkfs.xfs -n parent=0 -p <tree>` | works; `features_incompat` 0x6b, no parent attrs |
| 8 | `setfiles -c <image policy> -r <stage>` | `bin_t` and `etc_t` applied |
| 9 | `ostree admin init-fs/os-init/deploy` in userns | deployment and loader entries written |
| 10 | `ostree admin deploy` without `/usr/etc` | error "Preparing /etc: No such file or directory" |
| 11 | `ostree admin deploy` without `PRETTY_NAME` | error "No PRETTY_NAME or ID in /etc/os-release" |
| 12 | `mkfs.vfat` + `mcopy` | ESP written, `mdir` lists files |
| 13 | `grub2-bios-setup` with real `/proc/self/mountinfo` | fails: guesses `/dev/sda3` |
| 14 | bind mount of synthetic mountinfo over `/proc/self/mountinfo` in userns | works |
| 15 | `grub2-bios-setup` in chroot + `device.map` + synthetic mountinfo | MBR and core image written, GPT intact |
| 16 | `mknod` in userns on host dir and tmpfs | `EPERM` (device cgroup) |
| 17 | host `/usr/lib/efi/...` readable by user | no, mode 0700; use image files |
| 18 | `mkfs.xfs -d rootdir=...` | wrong option name; use `-p <directory>` |

Key numbers from test 14: `boot.img` written at sector 0, `core.img` written
into the 1 MiB BIOS-BOOT partition (sectors 2048-4095), `GRUB_BOOT_MACHINE_DRIVE_CHECK`
patched to `90 90`, and the core sector patched from 1 to 2560.

## Appendix B: Tool Requirements

Required on the host:

- `unshare` (util-linux >= 2.38) with `--map-users` and `--map-groups`, plus
  the `newuidmap`/`newgidmap` helpers;
- `skopeo` for the pull; `umoci` or `podman` for the fallback unpack only;
- `ostree` with the `container image deploy` subcommand (2026.4 tested);
- `e2fsprogs` >= 1.47 (`mke2fs`, `debugfs`, `e2fsck`);
- `xfsprogs` >= 6.19.0 for XFS (`mkfs.xfs -p`, `xfs_db`); 7.1.1 tested;
- `btrfs-progs` >= 4.14.1 for Btrfs (`mkfs.btrfs -r`,
  `btrfs inspect-internal`); 7.1 tested;
- `dosfstools` (`mkfs.vfat`) and `mtools`;
- `grub2-tools` (`grub2-mkimage`, `grub2-bios-setup`, `grub2-editenv`) for
  BIOS images;
- `setfiles` and `setcap`/`getcap` (`policycoreutils`, `libcap`);
- `useradd` with `--prefix` (shadow-utils 4.20 tested);
- `rpm` to read the image capability database;
- `qemu-img` for qcow2 output.

`sfdisk`, `sgdisk`, and `parted` are not required: the tool writes the GPT
itself. `dd` is not required either; the tool copies partitions with normal
file I/O.

Optional:

- `qemu-system-x86_64` and OVMF for the boot test.

Every tool must be checked at startup, with the minimum version in the error
message.

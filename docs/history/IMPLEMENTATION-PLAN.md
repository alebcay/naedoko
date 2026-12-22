# Implementation Plan: Unprivileged bootc Disk Image Builder

Working name: `bootc-unpriv` (binary: `bootc-unpriv`, short form `bcu`).
Status: plan for review. No code exists.
Companion documents:

- `output/DESIGN-unprivileged-disk-images.md` - design and measured facts.
- `output/RESEARCH-filesystem-populate.md` - ext4/XFS/Btrfs population details.

## 1. Goal and Scope

Build a tool that converts a bootc container image into a bootable disk image
(raw or qcow2) with no root, no FUSE, no loop devices, and no virtual machine.

Version 1 must:

1. Pull an image from a registry or an OCI layout.
2. Create an OSTree deployment with the same layout that bootc uses.
3. Apply users, SSH keys, kernel arguments, hostname, and SELinux mode.
4. Apply SELinux labels and file capabilities from the image.
5. Create ext4, XFS, or Btrfs root, ext4 `/boot`, and a vfat ESP.
6. Write a GPT and a bootable image for BIOS and UEFI.
7. Verify the result and print a clear report.

Version 1 does not:

- support composefs or fs-verity;
- support aarch64 (x86_64 only; add later);
- support multi-arch output (host architecture only);
- run image code. The only `chroot` is an empty helper tree for
  `grub2-bios-setup`, with host libraries bind-mounted read-only.
- replace BIB for privileged workflows.

## 2. Decisions

### 2.1 Decisions to lock now

| # | Decision | Choice | Reason |
| --- | --- | --- | --- |
| D1 | Language | Rust 2024 | Same ecosystem as bootc and bootupd; safe syscalls; single binary; easy `cap-std` use. Go is an acceptable swap, but `unshare` and file-descriptor work is easier in Rust. |
| D2 | Filesystem strategy | External mkfs tools, internal GPT and copy | The mkfs tools are mature and preserve metadata. GPT and image assembly are small, testable code. |
| D3 | Runtime dependency model | Host tools, pinned versions | Do not statically link e2fsprogs/xfsprogs/btrfs-progs. Check versions at startup. |
| D4 | Root filesystem default | XFS for ucore images, ext4 otherwise | Match the BIB manifest (`/boot` ext4, root XFS). |
| D5 | Bootloader | GRUB for BIOS and UEFI | The ucore images ship GRUB and bootupd data. |
| D6 | Namespace model | Re-exec self inside `unshare` | Simple, robust, and matches the proven experiments. |
| D7 | Distribution | RPM plus container image | CI users want a pinned toolset; host users want a package. |
| D8 | Host platform | Fedora-family only in v1 | The tool depends on `grub2-*` names and Fedora policy paths. Debian support is a later port, not a fork. |

### 2.2 Decisions that need review before coding

| # | Question | Recommendation |
| --- | --- | --- |
| Q1 | New repository or a subdirectory of the current workspace? | New repository, `bootc-unpriv`. Keep the research documents in `docs/`. |
| Q2 | Is `--in-vm` a v1 fallback? | No. Point users to BIB `--in-vm` and document the limit. |
| Q3 | Use `setfiles` at all? | Primary path: no. The imported OSTree commit carries the labels. Use `setfiles` only for the fallback path and for files that this tool creates. A `setfiles` from the image is not needed. |
| Q4 | Byte-for-byte reproducible images in v1? | Best effort. Guarantee identical content and metadata; add byte equality in v1.1. |

## 3. Architecture

### 3.1 Process and namespace model

The binary starts in the caller's namespace. It selects one of three modes:

| Mode | Condition | Action |
| --- | --- | --- |
| Inner | Already UID 0 in a non-initial user namespace (for example rootless podman) with an unconfined domain | Run the stages; only `unshare(CLONE_NEWNS)` for the GRUB step |
| Outer | Normal user | Re-exec via `unshare` with a two-block UID/GID map and a private mount namespace |
| Fail | `unshare` is blocked, or the map cannot cover the image | Print the reason and the needed `/etc/subuid`/`/etc/subgid` range |

Outer setup steps:

1. Read `/etc/subuid` and `/etc/subgid` for the caller. Require one block of
   65536 IDs. If the image has only UID/GID 0, a single mapping is sufficient
   and no subuid entry is needed.
2. Re-exec with a range map:

   ```
   unshare \
     --map-users 0:<uid>:1 --map-users 1:<subuid>:65536 \
     --map-groups 0:<gid>:1 --map-groups 1:<subgid>:65536 \
     --mount \
     bootc-unpriv --internal-inner --work <work> <original args>
   ```

   The map has two blocks: the caller maps to container root, and the subuid
   block maps container UIDs 1..65536. The kernel combines them into one
   mapping for the namespace. The `newuidmap` and `newgidmap` helpers do the
   work. They are setuid programs, but the caller does not become root on the
   host. Measured on util-linux 2.42.4: `chown 65536` succeeds and `chown 65537`
   fails, as expected.

3. In the inner process, verify that the map covers the image UIDs. Fail with
   the exact missing range when an image UID is above 65536.
4. Make all mounts private (`mount --make-rprivate /`).
5. Mount a tmpfs at `<work>/stage` with the requested size.
6. Set the umask to 0022.
7. Write a state file at `<work>/state.json`.
8. Run the stages.
9. On exit, unmount and remove the staging tree. With `--keep-staging`, copy
   `<work>/stage` to `<work>/kept` on disk before the unmount, because a tmpfs
   mount disappears with its mount namespace. The copy needs free space equal
   to the staging size.

The output directory must be outside the tmpfs mount. Reject an output path
inside `<work>/stage`. The work directory itself must be on a disk-backed
filesystem, not on tmpfs; the default is `mktemp -d /var/tmp/bootc-unpriv.XXXXXX`.
`/tmp` is often tmpfs on Fedora, so do not use it for the default.

Notes on the Inner mode:

- Rootless podman already gives a user namespace. Its map must cover the image
  UIDs. Preflight must read `/proc/self/uid_map` and compare it with the image.
- Rootless podman also sets `--setgroups=deny` in some versions. `chown` still
  works; `setgroups` is not used by the plan.
- An SELinux policy that assigns `container_t` to the process blocks writes of
  `security.selinux` labels. Preflight rejects that domain when the image
  carries labels (4.2). Inner mode is therefore limited to SELinux-disabled
  hosts, or to images without labels, in v1.

### 3.2 Stage pipeline

```
preflight -> source -> deploy -> configure -> boot-files -> label
          -> mkfs -> assemble -> grub-bios -> verify
```

`boot-files` writes the GRUB static configs into the boot tree and builds the
ESP image (`mkfs.vfat` plus `mcopy`). It must run before `mkfs`, because
`mkfs` builds `boot.img` from the boot tree. `label` runs after the last file
is written and before `mkfs` reads the tree. `grub-bios` needs the partition
table, so it runs after `assemble`. Only `grub-bios` needs its own mount
namespace.

Each stage:

- writes to a private directory under `<work>`;
- reports start/end events;
- is idempotent for a fresh `<work>`;
- has a unit-testable core.

State directories:

```
<work>/
  stage/            tmpfs: ostree sysroot; unpacked image on the fallback path
  boot-root/boot/   loader entries and grub2 (copied into boot.img)
  esp-tree/         EFI payload and static configs (copied into esp.img)
  images/           root.img, boot.img, esp.img, disk.raw (on disk, not tmpfs)
  kept/             --keep-staging copy of stage/ (on disk)
  meta.json         image digest, UUIDs, sizes, versions
  log/              per-stage logs
```

### 3.3 Module layout (Rust)

```
Cargo.toml
src/main.rs
src/cli.rs                 clap definitions, exit codes
src/error.rs               error type, stage context
src/preflight.rs           tool, version, namespace, space checks
src/ns.rs                  re-exec, tmpfs, cleanup, signal handling
src/source/mod.rs
src/source/pull.rs         skopeo, OCI cache
src/source/unpack.rs       umoci/podman, ownership and xattr checks
src/source/rpmdb.rs        file capabilities, package list
src/deploy.rs              ostree sysroot, deploy, origin, kargs
src/configure.rs           users, ssh keys, hostname, fstab, machine-id
src/label.rs               policy discovery, label new files, cap checks
src/fs/mod.rs              trait and selection
src/fs/ext4.rs
src/fs/xfs.rs
src/fs/btrfs.rs
src/fs/vfat.rs
src/disk/gpt.rs            internal GPT writer and parser
src/disk/layout.rs         partition model, sizes, alignment
src/disk/assemble.rs       pwrite copy, sparse handling, qcow2
src/boot/bios.rs           grub2-mkimage + grub2-bios-setup
src/boot/esp.rs            ESP image: mkfs.vfat, mcopy, volume ID
src/boot/uefi.rs           ESP payload selection from the image
src/boot/grubcfg.rs        bootupd-compatible static configs
src/verify/mod.rs          fs-specific checks, report
src/verify/boot.rs         QEMU boot test (optional)
tests/                     integration tests
spike/                     throwaway M0 scripts
packaging/                 RPM spec, Containerfile
docs/                      design, research, man page
```

## 4. Component Specifications

### 4.1 CLI

```
bootc-unpriv build --image <REF> --output <PATH> [OPTIONS]

  --rootfs ext4|xfs|btrfs      default: xfs when os-release ID is ucore, else ext4
  --format raw|qcow2            default: raw
  --size <BYTES>                disk size; default: computed
  --stage-size <BYTES>          tmpfs size; default: computed
  --work <DIR>                  work directory; default: mktemp -d /var/tmp/...
  --force                       replace an existing output file
  --stateroot <NAME>            default: default
  --user NAME[:SSH_PUBKEY]      repeatable
  --ssh-key PATH                repeatable
  --hostname NAME
  --karg KEY=VALUE              repeatable
  --selinux-mode enforcing|permissive|disabled
  --xfs-parent-pointers         keep the xfsprogs 7 default; off by default
  --no-imgref                   do not set the target image reference
  --source-date-epoch <SECONDS>
  --keep-staging
  --boot-test                   run QEMU after assembly
  --json                        machine-readable progress
  --offline                     do not use the network; use the OCI cache
  -v/--verbose

bootc-unpriv check             preflight only
bootc-unpriv version
bootc-unpriv inspect <IMAGE>   print partitions, fs, labels, sizes
```

Exit codes: 0 success, 1 build error, 2 usage error, 3 preflight error,
4 verification error, 130 interrupted.

### 4.2 Preflight

Checks, in one consolidated report at startup. The items marked (post-deploy)
run after the import and before `mkfs`.

1. Kernel: unprivileged user namespaces allowed. Test with
   `unshare --user --map-root-user true` in a child process, then test the
   two-block map from section 3.1.
2. (post-deploy) Namespace mapping: require a 65536-ID block. In Inner mode,
   read `/proc/self/uid_map` and `/proc/self/gid_map`. Scan the deployment tree
   and fail on any UID/GID that does not round-trip through the map.
3. (post-deploy) Source image: read the architecture and the OSTree or bootc
   markers from the OCI config. Reject a non-x86_64 image and a non-bootc
   image. Check `/usr/lib/os-release`, each
   `/usr/lib/modules/<kver>/vmlinuz`, and the initramfs. Warn, but continue,
   when a kernel has no initramfs.
4. Tools and versions:

| Tool | Minimum | Used for |
| --- | --- | --- |
| `skopeo` | 1.10 | image pull |
| `umoci` | 0.4.7 (or `podman` 4.4) | unpack (fallback) |
| `unshare`, `newuidmap`, `newgidmap` | util-linux 2.38, uidmap | user namespace and range map |
| `ostree` | has `container image deploy` (tested 2026.4) | deployment |
| `mke2fs`, `debugfs`, `e2fsck` | e2fsprogs 1.47 | ext4 |
| `mkfs.xfs`, `xfs_db`, `xfs_repair` | xfsprogs 6.19.0 (tested 7.1.1) | XFS |
| `mkfs.btrfs`, `btrfs`, `btrfsck` | btrfs-progs 4.14.1 (tested 7.1) | Btrfs |
| `mkfs.vfat`, `fsck.vfat`, `mcopy`, `mdir` | dosfstools 4.2, mtools 4.0 | ESP |
| `grub2-mkimage`, `grub2-bios-setup`, `grub2-editenv` | grub2-tools 2.06 | BIOS and UEFI boot |
| `setfiles` | policycoreutils 3.5 | SELinux |
| `setcap`, `getcap` | libcap 2.48 | capabilities |
| `useradd`, `usermod` | shadow-utils with `--prefix` | accounts |
| `rpm` | any version that reads the image database | capability cross-check |
| `qemu-img` | 7.0 | qcow2 output (optional) |
| `qemu-system-x86_64` | 7.0 | `--boot-test` (optional) |

   v1 supports Fedora-family hosts only, because it uses the Fedora tool names
   (`grub2-*`, `mkfs.xfs`) and Fedora SELinux policy paths. A version check must
   print the package that owns the tool. Debian names (`grub-mkimage`,
   `grub-install`) are out of scope for v1.

5. Space: staging estimate and output estimate. Read `statvfs` for free space
   and `statfs` for the filesystem type. Reject a work directory on tmpfs
   (`f_type == TMPFS_MAGIC`); the image files would consume RAM.
6. Output: not inside the staging directory; parent is writable; the file does
   not exist unless `--force`.
7. `--boot-test`: check that QEMU can run. Warn when `/dev/kvm` is not
   available; TCG is allowed but slow.
8. SELinux: read `/proc/self/attr/current`. When the image carries SELinux
   labels (it does for bootc images), require a domain that may relabel files
   (`unconfined_t` or `install_t`). Fail early under `container_t`, with a
   message that rootless podman is not supported for labeled images. This check
   is skipped when SELinux is disabled on the host.

### 4.3 Source

Pull:

- `skopeo copy docker://<REF> oci:<cache>:<tag>` (`--all=false` is the default).
- Pin by digest. The cache key is the manifest digest. `--offline` requires a
  cache hit.
- Read the manifest and the config. Store the digest, architecture, `ID`,
  `PRETTY_NAME`, and the kernel versions in `meta.json`.
- Reject a non-x86_64 image, and an image that is not a bootc image.
- Set the default root filesystem from `/usr/lib/os-release`: XFS for
  `ID=ucore` (the ucore and BIB layout), ext4 otherwise. `--rootfs` overrides
  it.

The primary path does not unpack the image. `ostree container image deploy`
reads the OCI layout and imports the OSTree commit that the bootc image carries.
That commit holds file content, ownership, mode, xattrs, SELinux labels, and
capabilities. From then on, the deployment tree is the source of truth, not a
separate `<stage>/rootfs`.

Unpack only for the fallback path, or for `inspect --deep`:

- `umoci unpack --rootless --image <cache>:<tag> <stage>/bundle`.
- Fallback: `podman create` + `podman export` + `tar --xattrs --numeric-owner`.
- Validate:
  - every UID/GID maps to the namespace;
  - no absolute symlink escapes during later tools (the image is trusted, but log);
  - `/usr/lib/os-release` exists and has `ID` and `PRETTY_NAME`.
- If the image has `/etc` and no `/usr/etc`, copy `/etc` to `/usr/etc`. This
  was a measured requirement in the spike.
- Run the label step from 4.6 on the unpacked tree.
- Write the rootfs tree to `<stage>/rootfs`.

### 4.4 Deployment

Commands, in order:

```
ostree admin init-fs --modern <stage>/sysroot
ostree admin os-init <stateroot> --sysroot <stage>/sysroot
ostree container image deploy \
  --sysroot <stage>/sysroot \
  --stateroot <stateroot> \
  --imgref oci:<cache>:<tag> \
  --target-imgref <source-ref> \
  --karg root=UUID=<root-uuid> \
  --karg boot=UUID=<boot-uuid> \
  --karg rw \
  --write-commitid-to <work>/commit-id
```

Rules:

- Use `--imgref` with the OCI layout, so the build uses the digest that the
  pull step verified. Do not pull a second time inside the deploy.
- Pass `--target-imgref` unless `--no-imgref` is requested. This keeps later
  `bootc upgrade` working.
- Always pass `--karg root=` and `--karg boot=` with the UUIDs that the mkfs
  stage will use.
- Fallback: `ostree commit --tree=dir=<rootfs> --bootable` plus
  `ostree admin deploy`. Use it only if the container deploy path fails; log a
  warning.
- Resolve the deployment directory from `ostree admin status` or from the
  commit ID: `<sysroot>/ostree/deploy/<stateroot>/deploy/<commit>.<index>`.
  The index is usually `.0`; do not hardcode it. Store the real path in
  `meta.json`.
- Compare the produced `/boot/loader/entries/*.conf` with the expected kargs.
- Move the boot tree out of the sysroot right after the deploy:
  `mkdir -p <work>/boot-root && mv <sysroot>/boot <work>/boot-root/boot`,
  then create an empty `<sysroot>/boot`. `mke2fs -d <sysroot>` would otherwise
  copy the loader entries into the root filesystem as well as into `/boot`.
  `boot-files` and `label` then work on `<work>/boot-root/boot`; the extra
  `boot-root` level lets `setfiles -r <work>/boot-root` see `/boot/...` paths.
- Do not run `bootc install`.

### 4.5 Configuration

All writes go to the deployment directory or to the shared var directory. Use a
temporary file plus `rename` for every change, so the new file is not a hardlink
to an OSTree object. Keep ownership, mode, and label on the new file.

Order matters:

1. Write or replace the two entries in `/etc/fstab` with the boot and ESP
   UUIDs. Keep any other lines that the image provides:

```
UUID=<boot-uuid>  /boot  ext4  defaults,ro  0 0
UUID=<esp-uuid>   /boot/efi  vfat  umask=0077,shortname=winnt  0 2
```

   bootc adds `ro` to the `/boot` options (`MountSpec::push_option("ro")`)
   because bootc and ostree own that filesystem; bootupd remounts it read-write
   for an update. Add the ESP line only when the image has no `/boot/efi`
   entry. Keep any other lines that the image provides.

2. Create users and groups with `useradd --prefix <deployment> --no-create-home`.
   This option changes `/etc/passwd`, `/etc/shadow`, and `/etc/group` under the
   prefix and does not call `chroot`. It is present in shadow-utils 4.20
   (confirmed on the test host). Probe `useradd --help` for `--prefix` at
   startup. Disable the mail spool first
   (`CREATE_MAIL_SPOOL=no` in the deployment's `/etc/default/useradd`),
   because `/var` in the deployment tree is shadowed at boot.
3. Create the home directory and `.ssh/authorized_keys` under the shared
   variable directory. Resolve the home path from the new passwd entry. Bootc
   images use `/var/home/<user>` (`/home` is a symlink to `var/home`), so the
   real path is `<sysroot>/ostree/deploy/<stateroot>/var/home/<user>`. The
   deployment's own `/var` is replaced by a bind mount of this directory at
   boot, so files written to the deployment tree would disappear. Copy
   `/etc/skel` into the new home, as `useradd -m` would. Set the home directory
   to mode 0700 and the key file to 0600, both owned by the user. Fallback:
   write the four account files directly, as BIB does.
4. Write `/etc/hostname` when requested.
5. Truncate `/etc/machine-id` to zero bytes.
6. Remove
   `<sysroot>/ostree/deploy/<stateroot>/var/lib/systemd/random-seed` when
   present. This is the shared var, not the deployment tree.
7. Apply `--selinux-mode` to `/etc/selinux/config` and to the kargs.

### 4.6 Labels and capabilities

Order:

1. Discover the policy in the deployment:
   `<deployment>/etc/selinux/<policy>/policy.<NN>` and
   `contexts/files/file_contexts`. Fail if `--selinux-mode` is enforcing and no
   policy exists.
2. Primary path: the imported commit already carries `security.selinux` on
   every file. Verify it; do not run `setfiles` over the whole deployment tree,
   because its files are hardlinks to the OSTree repository and a relabel would
   change repository objects and break their checksums.
3. Label only the files that this tool created or replaced. After all writes,
   pass that list to `setfiles -c <policy> <file_contexts> ...`:
   - deployment files (`/etc/*`): `-r <deployment>`;
   - shared var files (`/var/home/...`):
     `-r <sysroot>/ostree/deploy/<stateroot>`;
   - the boot tree: `-r <work>/boot-root` over
     `<work>/boot-root/boot`. The loader entries and GRUB files must have the
     `boot_t` type, as on a real `/boot`.

   Track the paths as the stages write them; do not scan `/etc`. A scan would
   also relabel hardlinked image files. The list includes `fstab`, `hostname`,
   `machine-id`, `selinux/config`, `default/useradd`, the
   passwd/group/shadow/gshadow files and their `-` backups, `.pwd.lock`, and
   `authorized_keys`.

   All such files are new inodes, so the relabel is safe.
4. Capabilities:
   - The commit carries `security.capability`; that is the source of truth.
   - Cross-check against the image RPM database. Probe
     `/usr/lib/sysimage/rpm` and `/usr/share/rpm`; RPM 6 and older use
     different defaults.
   - Do not run `setcap` on the deployment. A missing capability is a failed
     import; report it and point to the fallback path.
5. Fallback path: run `setfiles -F -r <rootfs> -c <policy> <file_contexts>
   <rootfs>` on the unpacked tree before `ostree commit`. Take capabilities
   from the unpacked tree, or from the RPM database.
6. Never run `setfiles` after the filesystem images are built.

The verify stage must count files with a label and compare the count to the
file count. Fail if any file under `/usr` has no `security.selinux`.

Deviation from the design document: design stage 6 assumed that labels are
lost during deployment and that the whole tree needs `setfiles`. That is true
for the fallback path (`ostree commit --tree=dir` from an unpacked tree), but
not for the primary path. The bootc image already stores the labels in its
OSTree commit, and `ostree container image deploy` imports that commit. A
whole-tree `setfiles` on the deployment would write through hardlinks into the
repository. Use the per-file label step above instead.

### 4.7 Filesystems

FS trait:

```
trait Filesystem {
    fn check(&self) -> Result<()>;
    fn make(&self, root: &Path, image: &Path, uuid: Uuid, label: &str) -> Result<()>;
    fn verify(&self, image: &Path) -> Result<Report>;
}
```

Per-filesystem commands (proven in the spikes):

```
ext4:  mke2fs -F -t ext4 -U <uuid> -L <label> -m 0 \
         -E hash_seed=<uuid>,root_owner=0:0 -d <root> root.img
xfs:   mkfs.xfs -f -K -m uuid=<uuid> -L <label> -n parent=0 -p <root> root.img
btrfs: mkfs.btrfs -f --nodiscard -U <uuid> -L <label> -r <root> root.img
vfat:  mkfs.vfat -F 32 -i <volid> -n EFI-SYSTEM esp.img
```

Rules:

- Root tree: `<stage>/sysroot`. It contains `/ostree` and an empty `/boot`.
- Boot tree: `<work>/boot-root/boot` (loader entries and `grub2/`). The ESP
  tree is `<work>/esp-tree`.
- The ESP FAT volume ID is the first 8 hex digits of the ESP partition GUID,
  without dashes and without the `0x` prefix.
- Build the ESP image in the `boot-files` stage with `mkfs.vfat` and `mcopy`.
- Pre-size each image file with `truncate` before `mkfs`. `mkfs.vfat` needs an
  existing file, and the other tools use the file size as the filesystem size.
- Set `SOURCE_DATE_EPOCH` (and `E2FSPROGS_FAKE_TIME` for old e2fsprogs).
- Run `mke2fs` with `-d` on a directory, never a tarball.
- Size root as `max(requested, estimated * 1.2)`. Estimate by summing file
  blocks and inode overhead. Fill the remaining disk space with root.
- Enforce per-filesystem minimum sizes before `mkfs`: XFS needs 300 MiB.
- After `mkfs`, check that the image file size still equals the reserved
  partition size. `mkfs.btrfs -r` grows the file when the content needs more
  space; treat that as a size-estimate failure, not as a success.
- Verify that the free space in the root image is at least 10%.
- `mkfs.xfs` must use `-n parent=0` unless `--xfs-parent-pointers` is set.

### 4.8 GPT and assembly

Internal GPT writer:

- protective MBR;
- primary header at LBA 1, entries at LBA 2..33;
- backup entries and header at the last 33 LBAs;
- 128 entries, 128 bytes each;
- CRC32 of entries and header;
- disk GUID and per-partition GUIDs from UUIDv5(image digest, role);
- no partition name encoding surprises (UTF-16LE);
- the last usable LBA is `disk_size/512 - 34`, so the root partition ends
  before the backup GPT.

Layout (defaults match the BIB manifest):

| Partition | Start | Size | Type GUID | Name | FS |
| --- | --- | --- | --- | --- | --- |
| BIOS-BOOT | 1 MiB | 1 MiB | 21686148-6449-6E6F-744E-656564454649 | BIOS-BOOT | none |
| EFI-SYSTEM | +1 MiB aligned | 127 MiB | C12A7328-F81F-11D2-BA4B-00A0C93EC93B | EFI-SYSTEM | vfat |
| boot | +1 MiB aligned | 384 MiB | 0FC63DAF-8483-4772-8E79-3D69D8477DE4 | boot | ext4 |
| root | +1 MiB aligned | rest | 0FC63DAF-8483-4772-8E79-3D69D8477DE4 | root | rootfs |

Assembly:

1. Create the output with `create_new`.
2. `set_len(disk_size)`.
3. Copy each filesystem image to its offset with `copy_file_range` or a
   `SEEK_HOLE`/`SEEK_DATA` loop. Keep holes sparse.
4. Write the GPT after the filesystems, to avoid overlap mistakes.
5. For `--format qcow2`, convert the assembled raw file with
   `qemu-img convert -f raw -O qcow2 <work>/images/disk.raw <output>`.
6. Run `sfdisk --verify` in tests only; the tool uses its own verifier.

### 4.9 Boot

BIOS:

1. Copy the image's GRUB modules into the boot tree:
   `<deployment>/usr/lib/grub/i386-pc` to
   `<work>/boot-root/boot/grub2/i386-pc`. The prefix is
   `(hd0,gpt<boot-index>)/grub2`, so GRUB loads `grub2/i386-pc/normal.mod` and
   the other modules from the boot partition at boot. Do not skip this copy:
   `grub2-mkimage` alone does not install modules on disk.
2. Build `core.img` with `grub2-mkimage` and the same module directory, so the
   embedded code and the on-disk modules have the same version. First compare
   the host `grub2-mkimage` version with `grub_version` in
   `<deployment>/usr/lib/grub/i386-pc/modinfo.sh`; fail on a mismatch. The
   image's modules must match the core that the host builds. Use the boot
   partition index from the layout, not a constant:
   ```
   grub2-mkimage -O i386-pc -d <deployment>/usr/lib/grub/i386-pc \
     -o core.img -p '(hd0,gpt<boot-index>)/grub2' \
     biosdisk part_gpt ext2 normal linux configfile \
     search search_fs_uuid search_label blscfg all_video
   ```
3. Run `grub2-bios-setup` after the GPT exists, in a child with its own mount
   namespace. Use the recipe that the spike proved:
   - chroot with `/usr`, `/lib`, `/lib64` bind-mounted;
   - synthetic `/proc/self/mountinfo` with the boot directory as `/dev/hd0`;
   - `device.map` with `(hd0) <image>`;
   - `-b <deployment>/usr/lib/grub/i386-pc/boot.img -c <core.img> -s -f
     -d <scratch-dir> -m <device.map> <image>`.

   The `-b` and `-c` options are required: `grub2-bios-setup` needs both the
   MBR image (`boot.img`) and the core image. The defaults look in `-d`, which
   is a scratch directory here. `-s` skips the filesystem probe. Start from the
   exact spike recipe and simplify it only after a test passes.
4. Verify that the MBR signature and the core image sectors are non-zero, that
   the core image is inside the BIOS-BOOT partition, and that the GPT still
   parses.

UEFI:

1. Copy the EFI payload from `<deployment>/usr/lib/efi/*/*/EFI/` to the ESP
   tree. Shim and grub2 are separate versioned directories; merge their
   contents. Older images store the payload in
   `<deployment>/usr/lib/ostree-boot/efi`; support that path too. Fail when the
   payload has more than one shim binary.
2. Keep the whole payload tree, including `EFI/BOOT/BOOTX64.EFI` (the
   removable-media fallback that firmware uses when NVRAM has no entry),
   `fbx64.efi`, and `EFI/<vendor>/grubx64.efi`. Do not copy only the vendor
   directory. The UEFI QEMU test depends on `EFI/BOOT/BOOTX64.EFI`.
3. Write the static configs:
   - `/boot/grub2/grub.cfg`: header, `grub-static-pre.cfg`, then
     `configs.d/*.cfg` in sorted order with begin/end markers (bootupd format);
   - `/boot/grub2/bootuuid.cfg`: `set BOOT_UUID="<boot-uuid>"`, mode 0600;
   - `/boot/grub2/grubenv`: `grub2-editenv grubenv create`;
   - `EFI/<vendor>/grub.cfg`: `grub-static-efi.cfg`;
   - `EFI/<vendor>/bootuuid.cfg`.
4. Set mode 0600 on `grub.cfg` and `bootuuid.cfg`.

The static config must match bootupd output. Add a test that compares the
generated files with the files from `bootupd` for the same inputs.

### 4.10 Verify

Checks:

| Area | Check |
| --- | --- |
| GPT | primary and backup headers valid; CRC correct; partitions do not overlap |
| ext4 | `e2fsck -fn`; `debugfs` label and capability probes |
| XFS | `xfs_repair -n`; `xfs_db` superblock and inode probes |
| Btrfs | `btrfs check --readonly` |
| vfat | `fsck.vfat -n`; `mdir` |
| SELinux | every file under `/usr` has `security.selinux`; `/boot` files have `boot_t`; no `unlabeled_t` |
| Capabilities | count matches the RPM database |
| Boot files | BIOS modules in `<work>/boot-root/boot/grub2/i386-pc`; loader entries exist; `grub.cfg` and `bootuuid.cfg` exist |
| Layout | partition UUIDs and labels match `meta.json` |

Optional boot test:

- `qemu-system-x86_64 -M q35 -m 2048 -display none -no-reboot \
   -drive file=disk.raw,format=raw -serial file:<work>/serial.log`;
- BIOS: default SeaBIOS; UEFI: OVMF;
- serial log must contain `login:` and `Reached target`;
- then run `bootc status` and `getenforce` over `-serial` with an
  auto-login user, or inspect the log only in v1.

### 4.11 State and data model

`meta.json` is the only state that survives a stage boundary:

```json
{
  "source": {"ref": "...", "digest": "sha256:...", "arch": "amd64", "id": "ucore"},
  "commit": "<ostree commit>",
  "stateroot": "default",
  "deployment": "ostree/deploy/default/deploy/<commit>.0",
  "disk": {
    "size": 10737418240,
    "gpt_disk_guid": "...",
    "partitions": [
      {"role": "bios-boot", "start": 2048, "size": 2048, "guid": "...", "type": "..."},
      {"role": "esp", "start": 4096, "size": 260096, "guid": "...", "type": "..."},
      {"role": "boot", "start": 264192, "size": 786432, "guid": "...", "type": "..."},
      {"role": "root", "start": 1050624, "size": 0, "guid": "...", "type": "..."}
    ]
  },
  "filesystems": {
    "root": {"type": "xfs", "uuid": "...", "label": "root"},
    "boot": {"type": "ext4", "uuid": "...", "label": "boot"},
    "esp":  {"type": "vfat", "uuid": "...", "volid": "1234ABCD"}
  },
  "kargs": ["root=UUID=...", "boot=UUID=...", "rw"],
  "source_date_epoch": 0,
  "tools": {"xfsprogs": "7.1.1", "e2fsprogs": "1.47.4"}
}
```

Rules:

- Derive every GUID and UUID with UUIDv5 from the image digest and the role:
  `fs-uuid:<role>` for filesystem UUIDs, `part-guid:<role>` for partition
  GUIDs, `disk-guid` for the disk. Two builds of the same digest therefore
  have the same identifiers.
- The ESP FAT volume ID is the first 8 hex digits of the ESP partition GUID.
- `size: 0` for the root partition means "fill the disk"; the layout stage
  computes the final value and writes it back.
- Use one struct `Layout` for the partition math and one `FsIds` for the
  identifiers. Both are pure functions of `meta.json`, so the unit tests do
  not need external tools.
- The verify report is a list of `{area, check, status, detail}` records. Write
  it to `<work>/verify.json` and print a short summary. Exit code 4 when any
  record is `fail`.

## 5. Phases, Tickets, and Estimates

Estimates are developer-days for one experienced developer. They include
tests but not review latency. Each ticket has one owner at a time. The default
owner is the tool maintainer; a second engineer reviews GPT, boot, and
filesystem tickets.

### Phase 0 - Spikes (5 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P0-1 | `ostree container image deploy --sysroot` for fedora-bootc and ucore in a user namespace, with the two-block UID/GID map | 2 | deployment, loader entries, origin, kargs; labels and caps present in the deployment; time and RAM recorded |
| P0-2 | Shell prototype: tmpfs stage + ext4 + BIOS + UEFI for ucore | 2 | image boots in QEMU BIOS and UEFI; SELinux enforcing in the guest |
| P0-3 | Replicate bootupd static GRUB configs | 1 | files match bootupd output |

Gate G0: a bootable ucore image from an unprivileged shell pipeline, with
SELinux enforcing and correct capabilities. Stop and rethink if this fails.

### Phase 1 - Skeleton (5 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P1-1 | Rust workspace, CLI, config, error model | 1.5 | `--help`, `check`, exit codes |
| P1-2 | Preflight checks and version gate | 1 | missing or old tool gives one clear error |
| P1-3 | Namespace re-exec with the two-block UID/GID map; tmpfs; cleanup; signals | 2 | Ctrl-C leaves no mounts or temp files; an image UID of 65536 is writable, 65537 fails with a clear message |
| P1-4 | JSON progress and logs | 0.5 | CI can parse stage events |

Gate G1: `bootc-unpriv check` passes and fails correctly; unit tests green.

### Phase 2 - Source and deploy (7 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P2-1 | OCI pull and cache | 1.5 | digest and arch recorded; offline reuse works |
| P2-2 | Unpack and validation (fallback path only) | 2 | ownership, xattrs, `/usr/etc` normalization |
| P2-3 | OSTree init and deploy from the OCI layout | 2 | deployment matches the P0-1 result; labels and caps present |
| P2-4 | Fallback commit + deploy | 1 | same loader entries |
| P2-5 | Users, SSH keys, hostname, machine-id | 0.5 | login works in the boot test |

Gate G2: the deployment tree passes a file-list, ownership, label, and
capability comparison with the image; boot test reaches a login prompt.

### Phase 3 - Metadata (3 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P3-1 | Capability cross-check against the RPM database | 1 | caps in the deployment match `rpm -qa` for a sample image |
| P3-2 | Policy discovery and labeling of new files | 1 | new `/etc` and `authorized_keys` files have the correct type; hardlinked files are unchanged |
| P3-3 | Metadata verification | 1 | fail on one missing label or cap |

Gate G3: `getenforce` in the booted image is `Enforcing`, and probing a known
capability file gives the expected result.

### Phase 4 - Filesystems (5 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P4-1 | FS trait, sizing, free-space check | 1 | output size is stable for a fixed image |
| P4-2 | ext4 writer | 1 | labels, caps, ACLs, sparse files preserved |
| P4-3 | XFS writer | 1 | `-n parent=0` default; old-kernel-compatible image |
| P4-4 | Btrfs writer | 1 | labels, caps, ACLs preserved; device-node warning |
| P4-5 | Deterministic UUIDs and labels | 1 | two builds have the same UUIDs |

Gate G4: all three filesystems pass verification.

### Phase 5 - Assembly and boot (7 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P5-1 | Internal GPT writer and parser | 1.5 | `sfdisk --verify` accepts the output |
| P5-2 | Disk size, copy, sparse handling | 1 | raw image, correct offsets, sparse output |
| P5-3 | BIOS GRUB installer | 2 | BIOS boot works for all three filesystems |
| P5-4 | UEFI payload and static configs | 1.5 | UEFI boot works for all three filesystems |
| P5-5 | Boot fixes and matrix cleanup | 1 | matrix green |

Gate G5: six images (3 filesystems x 2 firmware) boot in QEMU.

### Phase 6 - Verification and CI (5 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P6-1 | Verify stage and report | 1.5 | bad image fails with the failing check |
| P6-2 | QEMU boot harness | 1.5 | serial-log checks; timeout and cleanup |
| P6-3 | CI workflows | 1 | PR job on a runner with user namespaces |
| P6-4 | Nightly BIB parity job | 1 | normalized diff against BIB output |

Gate G6: PR CI passes; nightly parity is stable for one week.

### Phase 7 - Hardening and release (5 days)

| ID | Task | Estimate | Acceptance |
| --- | --- | --- | --- |
| P7-1 | Reproducibility fixes | 1.5 | same content and metadata across two builds |
| P7-2 | Errors, troubleshooting, docs | 1 | all known failure modes have a message |
| P7-3 | Man page and README | 1 | build, CI, and limits documented |
| P7-4 | RPM and container packaging | 1 | both run the check and a small build |
| P7-5 | Security and trust review | 0.5 | no image code run by default |

Total: 37 developer-days, about 8 weeks of work plus 1 week of buffer.

## 6. Test Plan

### 6.1 Unit tests (no external tools)

- GPT header and entry CRC; protective MBR; backup header placement.
- Partition arithmetic: alignment, overlap, disk size.
- UUIDv5 derivation and label/UUID stability.
- `fstab` and karg rendering.
- GRUB static config composition (golden file).
- Version parsing and preflight decisions.
- Size estimation with sparse and hardlinked inputs.

### 6.2 Component tests (external tools, no boot)

| Test | Needs | Assertion |
| --- | --- | --- |
| ext4 population | e2fsprogs | labels, caps, ACLs, sparse, hardlinks via `debugfs` |
| XFS population | xfsprogs | same via `xfs_db` |
| Btrfs population | btrfs-progs | same via `dump-tree` |
| ESP population | dosfstools, mtools | files listed by `mdir` |
| BIOS install | grub2-tools | MBR and core sectors written; GPT valid |
| Deploy | ostree | loader entries, origin, labels, and caps present |

Skip a test with a clear message when the tool is absent. CI always installs
all tools.

### 6.3 Integration matrix

| Axis | Values |
| --- | --- |
| Filesystem | ext4, xfs, btrfs |
| Firmware | BIOS, UEFI |
| Source image | `quay.io/fedora/fedora-bootc:43`, `ghcr.io/ublue-os/ucore-hci:stable` |
| Output | raw, qcow2 |

Run the full matrix nightly. Run one cell per PR: ucore + XFS + UEFI + raw.

### 6.4 BIB parity

Build the same source image with BIB on a privileged runner. Compare:

- partition table (UUIDs normalized);
- filesystem type per partition;
- file list from the OSTree deployment;
- SELinux label counts and capability list;
- loader entry kargs;
- `fstab`;
- GRUB config file list and the `grub2/i386-pc` module set.

A difference is a bug unless it is in the documented exception list (for
example, BIB may include host-specific timestamps).

### 6.5 Negative tests

- user namespaces disabled;
- xfsprogs 6.17 (must fail with the version message);
- output path inside the staging mount;
- disk smaller than the data;
- image with a UID outside the mapping;
- image with no SELinux policy and `--selinux-mode enforcing`;
- host domain `container_t` with a labeled image;
- interrupted build (SIGINT);
- read-only output directory;
- corrupt OCI layout.

### 6.6 Reproducibility test

Two builds with the same digest, `SOURCE_DATE_EPOCH`, and options must have:

- identical partition GUIDs and filesystem UUIDs;
- identical file lists, modes, ownership, labels, and caps;
- identical loader entries.

Byte equality is a stretch goal.

## 7. CI Plan

- Format, clippy, unit tests: any runner.
- Integration: Fedora 42/43 runner or container with user namespaces enabled.
- GitHub-hosted Ubuntu 24.04 restricts unprivileged user namespaces with
  AppArmor. The job must run `unshare --user --map-root-user true` as a gate.
  Use `ubuntu-22.04`, a Fedora runner, or a self-hosted runner. The CI setup
  may set `kernel.apparmor_restrict_unprivileged_userns=0`; the tool itself
  must never require root.
- Cache: OCI layouts keyed by digest; cargo registry.
- Artifacts: raw and qcow2 images, `meta.json`, verification report, serial log.
- Time budget: one image build under 10 minutes on a normal runner; fail the
  job above 20 minutes.

## 8. Risks

| Risk | Probability | Effect | Mitigation | Trigger |
| --- | --- | --- | --- | --- |
| `ostree container image deploy` fails in a namespace | Medium | Phase 2 blocked | P0-1 first; fallback `ostree commit` + `admin deploy` | G0 |
| GRUB mountinfo trick breaks on a new version | Medium | No BIOS boot | CI matrix; native embedding fallback | G5 |
| Host GRUB version differs from the image GRUB | Medium | BIOS boot fails (module version mismatch) | preflight compares `modinfo.sh` `grub_version` with `grub2-mkimage --version`; pin the host package | first boot test |
| GitHub runner blocks user namespaces | High | CI cannot run | Fedora runner or 22.04; document sysctl | first CI job |
| Image UIDs exceed the 65536 range | Low | Build fails | preflight range check; exact message | image test |
| SELinux denies `security.selinux` writes (confined domain) | Medium | Import or labeling fails | preflight checks `/proc/self/attr/current`; require `unconfined_t` or `install_t`; document rootless-podman limit | first confined run |
| SELinux policy mismatch | Medium | Boot failure | use image policy; verify labels | G3 |
| Stage RAM too high | Medium | OOM | size estimate; `--stage-size`; stream images to disk | P4-1 |
| BIB parity drift | Medium | Wrong layout | nightly diff | G6 |
| Device nodes in image | Low | Btrfs rdev 0 | detect and report; optional btrfs patch | P4-4 |

## 9. First Two Weeks (Sprint 0)

1. Create the repository, Rust workspace, CI skeleton, and the research docs.
2. Run P0-1 and write `spike/deploy.md` with the exact commands, timings, and
   the loader-entry output. Record whether `security.selinux` and
   `security.capability` survive the import.
3. Run P0-2 for ucore with ext4 and boot it in QEMU BIOS and UEFI.
4. Run P0-3 and diff the GRUB files against bootupd.
5. Hold the G0 review. Do not start P1 before G0 passes.
6. Start P1-1 and P1-2 in parallel with the review.

## 10. Definition of Done for Version 1

- `bootc-unpriv build --image <ucore> --output disk.raw` runs as a normal
  user on Fedora with no root and no FUSE.
- The image boots in QEMU with BIOS and UEFI.
- `bootc status` works; SELinux is enforcing; a known capability file has its
  capability.
- ext4, XFS, and Btrfs pass the same boot and metadata checks.
- The verification stage fails on a bad label, a missing capability, a bad
  GPT, or a damaged filesystem.
- CI runs on every PR; the nightly matrix and BIB parity job are green.
- The man page documents limits: x86_64 only, no composefs, no fs-verity,
  user namespaces required, tool version minimums.

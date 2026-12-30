# Bootable images, offline and unprivileged

Builds a bootc-style bootable UEFI image **without root, loop devices,
mounts, or running the image's installer**. Everything happens on regular
files in a temporary directory; the sensitive step — restoring SELinux
contexts — writes the attributes directly into the filesystem at
file-creation time and never consults the kernel's policy on the build
host.

```bash
naedoko quay.io/fedora/fedora-bootc:45 out.qcow2
```

There are no mode flags — the tool has a single mode, invoked with just
the image reference and the output path. On macOS it works natively — no
podman machine required.

Requirements: none beyond building and running the tool itself. You need
`podman` or `docker` only when pulling an image from a registry. amd64 and
arm64 are supported; the boot test needs a matching-architecture host (and
matching firmware), like everywhere else.

## What it does

```
bootc container image
        │
        ▼  resolve (docker-archive / OCI layout / extracted dir / podman|docker)
OSTree object store  (bare-split-xattrs)
        │
        ▼  extract only sysroot/ostree/** from the layers
in-memory bare repo (objects; hardlinks preserved)
        │
        ▼  commit closure + walk — no ostree checkout, no mounts
deployment tree (uid 0, modes, hardlinks into repo) — staged in memory
        │  + /etc seeded from /usr/etc (ostree's first-deploy merge)
        │  + stateroot /var populated, deployment /var left empty
        │  + kernel/initramfs/hmac/dtb synced into /boot
        │  + BLS entry, /boot/loader symlink, GRUB2 + bootuuid.cfg
        │  + .origin, .bootc-aleph.json, boot.0 -> boot.0.1, refs
        ▼  bare filesystem written directly with the
           first-party writer (crates/naedoko-ext4 or crates/naedoko-xfs);
           SELinux xattrs at file-creation time
disk.img (GPT: protective MBR, ESP 512 MiB at 1 MiB + Linux root)
        ▼
sparse qcow2 via crates/naedoko-qcow2 (zero clusters unallocated)
```

Verified end-to-end (arm64, QEMU/`edk2-aarch64-code.fd` +
hvf): **EDK2 → GRUB2 (shim) → Fedora Linux 45 reaches a `fedora login:`
prompt**, SELinux enforcing, and the image passes `qemu-img check` with no
errors. The deployment boots through the composefs path: the console log
shows `erofs (device 0:39): mounted with root inode @ nid 128.` between
`ostree-prepare-root.service` start and completion.

## Why the attributes are written into the filesystem directly

`ostree admin deploy` would restore the image's SELinux contexts itself,
but the kernel validates `security.selinux` values against the policy
loaded on the **build host**. A Fedora 45 image carries contexts that do
not exist in older host policies, so the checkout aborts with
`Invalid argument` part-way. This tool writes the attributes (including
symlink xattrs and `security.capability`) straight into the filesystem
image at file-creation time — so the image ships byte-exact contexts
regardless of what the build host knows, and the build host's SELinux
policy is never consulted. The injected values come from the image's own
`.file-xattrs-link` objects (verbatim, including trailing NULs), never
trimmed.

The writers that do this are `crates/naedoko-ext4` and
`crates/naedoko-xfs`; both serialize SELinux xattrs into the inode
at creation time.

## Requirements and caveats

- **Platform support.** The build and the unit tests are pure Rust and run
  everywhere Rust does: Linux (CI `ubuntu-latest`, boot-verification
  authority), macOS (CI `macos-latest`), and Windows (CI `windows-latest`).
  There is no Windows boot test; the Linux CI job is the authority for
  image changes. The integration tests are memory-backed so they pass on
  Windows (see `CONTRIBUTING.md`). `podman` or `docker` are needed only
  to pull images from registries and are Linux/macOS host tools in
  practice.
- **The root filesystem is ext4 by default.** `--filesystem=xfs` selects a
  first-party XFS root filesystem (boots the real Fedora 45 image to
  `fedora login:` with SELinux enforcing; `xfs_repair -n` clean). Btrfs is
  descoped: `--filesystem=btrfs` fails loudly with a pointer to the
  descope note. The default remains ext4 for maximum portability.
- **Only the installed OSTree deployment and the sysroot are produced.**
  No `bootc` install customization beyond defaults; kernel arguments are
  the stock ones (`root=UUID=<uuid> rw ostree=/ostree/boot.0/default/<commit>/0`)
  — no composefs-related kernel parameters; engagement comes from the
  emitted `.ostree.cfs` and the initrd's `prepare-root.conf` (Fedora's
  default enables it). The deployment carries both the classic hardlink
  checkout (fallback) and `.ostree.cfs` (see "Composefs" in
  `docs/architecture.md`). The positive signal is the kernel line
  `erofs (device ...): mounted with root inode @ nid N` in the boot
  console. If composefs cannot engage, ostree silently falls back to the
  classic checkout — boot-to-login alone does not prove the composefs
  path was taken.
- **The image is not booted during the build.** No processes from the
  image are executed.
- The build is **not** bit-reproducible: GUIDs (disk/partition/rootfs UUID)
  are random per run.
- About 6 GiB of free disk space is needed next to the output path (layers
  plus work directory plus root.img plus final conversion).
- About 40 s to build a Fedora 45 image on an Apple-silicon Mac.

## What this mode preserves

| Artifact | Preserved |
|----------|-----------|
| File ownership (uid/gid) | Written into the filesystem image |
| File modes (incl. 0444, 0555, 0750) | Preserved |
| Hardlinks | Preserved (repo and deployment share inodes) |
| Symlinks | Preserved (object store stores them as symlinks) |
| SELinux contexts (files, symlinks, dirs, repo objects) | Byte-exact |
| Capability xattrs | Byte-exact |
| mtimes | Unix epoch everywhere (ostree convention) |
| Repository completeness | Pruned to the commit closure; deployment byte-identical |

## What gets lost

- The deployment keeps both layouts; the composefs image is emitted
  unconditionally (bootable either way, subject to the boot gate).
- No `/boot/boot` empty directory or `bootupd-state.json` (the bootloader
  is installed from the image's own EFI payloads, not through bootupd).
- The bootc container storage skeleton (`/ostree/bootc/storage`) is
  created empty; `bootc upgrade` would re-create it.

## Troubleshooting

- `EDK2 ... no such device` / `failed to load Boot0001` — the firmware
  cannot see the ESP. Check that the image was built with this tool
  (protective MBR present), and that the ESP partition is type
  `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`.
- Boot drops into emergency mode with `ostree-prepare-root.service:
  Failed to mount composefs` — the emitted `.ostree.cfs` was rejected by
  the composefs mount (for example fs-verity unsupported on the root
  filesystem; the image sets the ext4 VERITY ro-compat feature bit so
  ostree can enable fs-verity at boot). ostree has no fallback when
  composefs is enabled and fails; the deployment itself is intact. If you
  need to bypass composefs once, append `ostree.prepare-root.composefs=0`
  to the kernel command line at the loader.
- `the image carries a partial OSTree repository` — some bootc-like
  images do (ostree `commitpartial` semantics). The build tolerates it;
  only missing objects in the commit's closure are an error.
- Registry pull fails — you need `podman` or `docker`. Local input does
  not: pass a docker-save directory, an OCI layout, or a `.tar` archive.

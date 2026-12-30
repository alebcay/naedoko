# Devlog

### Changed — Rust cutover (2026-12-29)

- The Go module is deleted. The Rust workspace under `crates/` is the
  sole implementation. CI now runs the Rust gates only: `cargo test
  --workspace`, `cargo fmt --all --check`, `cargo clippy` (native and
  windows-target), `cargo deny check`, `hack/check-exec-command.sh`,
  `hack/check-ordered-collections.sh`, `hack/check-pure-rust.sh`,
  `hack/check-fuzz-builds.sh`, and zizmor. The Go workflow cells are
  deleted and the Rust cells are renamed to unsuffixed names. The
  pre-cutover Go history remains in git history. The living
  documentation is rewritten for the Rust tree.

### Fixed — the flatten resolves hardlinks that name a symlink inode (2026-12-23)

- The Tier 2 oracle bring-up found that the current
  `quay.io/fedora/fedora-bootc:45` hardlinks `/usr` paths onto the
  repository's symlink `.file` objects (the iptables multi-call
  family, the deduplicated NVIDIA firmware). A hardlink entry whose
  target inode is a symlink is another name for that symlink: it
  materializes as a symlink with the same target string, not as a
  regular file. `FlattenWithStats` now upserts a symlink for such
  entries instead of failing the whole layer set; repository-less
  images that use this construct build instead of erroring.
- The podman-export oracle comparison verifies directory mode and
  ownership against the image layers whenever the exported descriptor
  is exactly `0755 root:root`. podman's zstd:chunked unpacker does
  not apply directory metadata from the layer TOC, so affected
  directories materialize as `0755 root:root` no matter what the
  image says (450 of 129,152 entries on the pinned image), and the
  export value alone cannot be told from a directory that genuinely
  is `0755 root:root`. The layer headers carry the truth in both
  cases — the last `TypeDir` entry, the same last-writer-wins rule
  the flatten applies — so nothing is skipped and a flatten
  regression on any directory fails the oracle.

### Changed — the ext4 writer becomes first-party (2026-12-22)

- The ext4 writer is first-party (`internal/ext4`), ported from the
  `filesystem/ext4` subtree of upstream go-diskfs with the former
  patchset's six writer semantics inlined. The vendored fork, the
  patchset, the verify/refresh/test scripts, the CI steps that served
  them, and the workspace shim are all gone. The provenance record —
  origin, the license notice for the copied subtree, the inlined
  changes, the upstream-tracking policy, the give-back plan — is
  `docs/ext4-writer.md`. The copied subtree is MIT-licensed (upstream
  go-diskfs's own license); records that called it Apache-2.0 were
  wrong, and the provenance doc corrects them.
- The module requires plain upstream `github.com/diskfs/go-diskfs` —
  the erofs reader, GPT, the backends — with no replace directive. A
  fresh clone builds in plain module mode; `go test ./...` runs the
  whole module, and the ported ext4 suite skips with reasons where the
  host has no fixtures or e2fsprogs tools.
- The writer is fully deterministic: inode times, the superblock's
  wall-clock times, and the HTREE hash seed (derived from the
  filesystem UUID) are all epoch- or UUID-derived, so identical inputs
  produce identical bytes. A golden test pins the full image hash.
- Publication shrinks to the naedoko repository alone: there is no
  fork module to publish, so the module path works as soon as the
  repository exists.

### Changed — bootc-qcow2-builder becomes naedoko (2026-12-22)

- The tool moves to its own repository; the module path is
  `github.com/alebcay/naedoko`.
- The seed manifest gains `schema_version`: a manifest without the key
  reads as schema version 1, and any other value fails the load.
- The go-diskfs fork is the required module (its path is recorded in
  the git history of this entry); the published `go.mod` carries no
  replace directive.
- Versioning restarts at the first tagged release, which follows the
  verification CI.

### Added — chunk-layer refs and matchpathcon labels (2026-12-22)

- The tool pre-stages the ostree-rs-ext object-set commit for every
  chunk layer it stages, with the layer's `ostree/container/blob/`
  ref. A bootc upgrade or switch skips the chunks it already holds
  instead of re-downloading them: a live switch from fedora-bootc:45
  to :46 fetched 58 of 65 layers (769.5 MB) where it previously
  fetched all 65 (1.0 GB). A same-tag update should share more (only
  the changed chunks differ), but that was not measured. The commit
  shape matches `Importer::finish_import_object_set` exactly — a flat
  tree of files named by their own checksum, the default dirmeta, a
  bare commit at timestamp zero — and the merge only resolves the
  ref. For docker-save inputs the layer digests this tool writes are
  the uncompressed diff-ids; the cache hits come through bootc's
  diff-id fallback, so an older bootc or ostree-rs-ext without that
  fallback gets no hits and downloads everything as before.
- Seed label resolution consults the image's SELinux policy the way
  restorecon does: the main `file_contexts` plus `file_contexts.local`
  and the `/var` alias substitutions (`file_contexts.subs_dist`), with
  anchored regexes, longest-stem priority, mode-matching constraints
  first, literal specs beating regex specs at equal stems
  (libsemanage's sort) and last-match wins. A specific rule answers
  between the exact-node inheritance and the parent chain; the policy's
  genuine blanket rules (pattern == stem or stem+".*" at a subtree
  root) answer only past the chain and still count as a fallback, so
  the warning keeps firing where the image and the policy have no
  specific answer. A `<<none>>` rule that wins the contest is the
  policy's deliberate exclusion of the path: no lower-priority rule —
  specific or blanket — labels it, the parent chain and the defaults
  decide, and the fallback warning keeps firing. Verified live:
  `/etc/hostname` boots with `hostname_etc_t` (Fedora's
  `/etc/.*hostname.*` rule), `/var/roothome/.ssh/authorized_keys` boots
  with `ssh_home_t` (through the `/var/roothome → /root` alias), and a
  file under Fedora's `/var/tmp/.* <<none>>` rule boots with the
  image's own `/var/tmp` type (`tmp_t`) while `matchpathcon` prints
  `<<none>>` for the path.

### Fixed — synthesized commits and the deployment /etc (2026-12-22)

- `SynthCommit` wrote the body string's start into tuple slot 4 where
  libostree writes its end, so every synthesized commit (the repoless
  commit, the repo-backed merge commit, and now the chunk commits) was
  not in GVariant normal form; `ostree fsck` rejected the repository.
  The slot now writes the end; a golden test pins the empty-commit
  bytes against GLib's serialization. `ostree fsck` passes on built
  disks, before and after a bootc switch, on both backends.
- The deployment `/etc` clone no longer shares inodes with the
  repository objects. PID 1 writes `/etc/machine-id` at boot; through
  the shared inode the write landed in the repo object and corrupted
  it. The build clears the ObjectHash of the `/etc` clone, matching
  libostree's copy-on-checkout for `/etc`.

### Fixed — bootc upgrade/switch works on repo-backed disks (2026-12-22)

Two gaps kept fedora-bootc-style (repo-backed) disks out of the
management plane. Both are fixed and verified live: `bootc upgrade` on
a seeded fedora-bootc disk pulls the image, stages the new deployment,
reboots onto it, and the seeded identity — hostname, hosts with
labels, the machine-id kernel argument — survives. See
`docs/plans/2026-12-21-files-only-seed-verification.md`.

- The deployment commit is a synthesized merge commit: the container
  commit's tree and timestamp, its selected metadata keys (`version`,
  `ostree.bootable`, `ostree.linux` and the composefs digest) plus the
  bootc keys (`ostree.manifest-digest`, `ostree.manifest`,
  `ostree.container.image-config`). The container commit stays the parent.
  Without the keys bootc failed with "Missing ostree.manifest-digest
  metadata on merge commit".
- The tool writes the container-store refs bootc resolves: the base
  layer blob ref (`ostree/container/blob/sha256_3A_<digest>`) points
  at the container commit, the image ref
  (`ostree/container/image/docker_3A__2F__2F_<escaped ref>`) at the
  merge commit, on both backends. Without the blob ref bootc failed
  with "Missing base image ref ostree/container/blob/…"; the image ref
  is the form bootc derives from the origin (an
  ostree-unverified-registry origin parses with the docker transport,
  so the display — and the ref — is docker://<ref>), and
  `bootc switch` resolves it when it prunes the deposed image.
- The system repository config gains `[sysroot] bootloader=none
  bootprefix=true`. `bootloader=none` stops a raw
  `ostree admin deploy` from running grub2-mkconfig on a composefs
  root, which it cannot probe and which aborted the deploy mid-way.
  `bootprefix=true` makes libostree stage BLS entries with the `/boot`
  prefix — the form GRUB needs when it reads from the root
  filesystem, which is this disk's layout (bootc installs use a
  separate `/boot` partition; this tool does not). Without it, a
  bootc upgrade staged unbootable entries for both deployments and
  bricked the boot.
- Deployment directories, kernel directories and refs are named by the
  merge commit; the tests derive them from `refs/heads/default`.

- Derived images (a `FROM` base plus `RUN`/`COPY` layers) still deploy
  the commit tree only on the OSTree backend; the build now prints a
  warning when such layers exist, because the stamped manifest would
  otherwise make bootc treat the base-only tree as the full image.

Also the deferred minors from the review:

- The label resolution matches the `/var/lib/dbus` subtree on whole
  segments; `/var/lib/dbus-broker` no longer gets the machine-id
  label.
- The composefs walk budget scales with the image inode count
  (twice the inodes the image can hold, floor 2^20, ceiling 2^23), so
  large legitimate images walk through while diamond-chain artifacts
  stay rejected.
- `ucore-seedgen` emits golden manifests under `testdata/golden`, and
  the tool's own suite loads them: the two programs cannot drift apart
  silently. `UPDATE_GOLDEN=1 go test ./...` regenerates.
- Manifests reject unknown keys; docs say modes are octal (`0o600`);
  `--seed` and `--node` accept the space form; the generator errors on
  a comment-only image config and on colliding output names; the
  example seeds no machine id of its own.

### Changed — the seed is files-only; the tool is workload-blind (2026-12-21)

`--seed` now works on any bootc image, k3s or not, ucore or not. The
design: `docs/specs/2026-12-21-files-only-seed-design.md`.

- The manifest replaces the cluster table. A manifest holds machines;
  each machine holds `machine_id` (32 hex characters, generated when
  empty) and `[[machines.files]]` stanzas with `path`, `mode`
  (default `0o600`), `content` or `source`, and an optional `label`.
  The old `[cluster]`/`[nodes.<name>]` schema is gone, with no legacy
  acceptance.
- The stanza path names the booted machine and picks the destination:
  `/var/...` lands in the stateroot var (add-only; a collision with
  image content fails the build), `/etc/...` lands in the deployment
  `/etc` and replaces the copy the image ships. Standard bootc images
  keep `/etc` stateful across deployments, so the second channel needs
  no image-side unit. A deployment whose `prepare-root.conf` declares a
  transient `/etc` never reads that copy; the build refuses `/etc`
  stanzas on it and points at `/var`.
- Labels: an explicit `label` wins, then the build inherits a type from
  the image tree (`/usr/etc` counterparts for `/etc` targets, the var
  skeleton for `/var` targets), then a default (`etc_t`, `var_t`). The
  built-in ucore label map is gone. The machine-id primitive keeps
  `system_dbusd_var_lib_t` as its fallback, and its `/var/lib/dbus`
  subtree ignores labels from outside the subtree. A fallback on an
  image that ships a policy logs a warning that names the path.
- The machine ID stays the one identity primitive: the
  `/var/lib/dbus/machine-id` file plus the `systemd.machine_id=`
  kernel argument.
- The k3s and ucore knowledge moved to `ucore-seedgen` (`seedgen/` in
  the ucore repository): token rules, roles, the k3s env file, the k3s
  config merge, the hosts file, the NM keyfile, the credential files
  (copied next to the manifests and referenced with `source`), the ucore
  paths and the ucore label map. It reads `examples/nodes.toml` and
  writes one manifest per machine; the tool reads the manifest and
  knows nothing about any of that.
- `--node` is optional when the manifest holds exactly one machine;
  the generator emits exactly one machine per manifest, so its output
  needs no `--node` at all.
- Removed about 1,300 lines of workload code and tests from the tool;
  they relocated to `seedgen` and still pass there.

### Fixed — second review pass: node-table validation, composefs walk budgets, boot-time scripts (2026-12-21)

A follow-up review of the same branch found six smaller defects. Every
Go fix ships with a regression test that fails on the previous code.

- The node table checked the token and `extra_env` for control
  characters, but wrote `interface`, `gateway` and `dns_servers`
  verbatim into the NetworkManager keyfile. A newline in any of them
  injected a second keyfile line into a root-owned profile that
  `provision-machine-identity` applies at each boot. `validate()` now
  applies the kernel's own device-name rules to `interface` (one to
  fifteen bytes, without '/', ':' or whitespace) and requires a plain
  IP address for `gateway` and every `dns_servers` entry. `tls_san`
  entries reject control characters, like the token does.
- The composefs walk rejected dirent cycles and capped the depth, but a
  hostile `.cfs` artifact could still chain diamond-shaped DAGs: two
  dirents per level, both pointing at the next level, so the number of
  walked paths doubles with every level. A few kilobytes of artifact
  then cost unbounded time and memory. `walkDir` and `parseWalk` now
  share a walk budget (`maxWalkEntries`, 2^20 entries). Legal sharing
  stays untouched: a three-level diamond chain walks and parses inside
  a 64-entry test budget.
- `parseWalk` (the `Validate`/`Parse` path) had no depth cap and no
  budget. A root dirent that loops back at the root passes the "."
  and ".." checks at every level and recursed until the goroutine
  stack was exhausted. It now shares `maxWalkDepth` and the walk
  budget with `walkDir`. This closes the `parseWalk` item of the
  "Known deferred" list in the review section below.
- `provision-machine-identity` created the NM connections directory
  with mode 0755, and re-chmod an existing one. The distribution
  ships the directory 0700: profiles hold credentials, and a wider
  mode lets every local user read the profile names. The mode is now
  0700.
- `ucore-grow-rootfs` left the growpart output file in `/tmp` at each
  boot. An EXIT trap now removes it on every exit path.
- The Containerfile now states the trust decision behind the etcd
  ports: the default firewalld zone holds every interface, so 2379/tcp
  and 2380/tcp stay open on all of them. Run the servers on a network
  where that is acceptable, or tighten the rules per site.

### Fixed — the built system repository is `mode=bare` (2026-12-21)

The container-embedded repositories use `mode=bare-split-xattrs`. The
builder copied that config into the built system repository. libostree
refuses content-object writes into a `bare-split-xattrs` repository
without an experimental environment variable, so `bootc switch` and
`bootc upgrade` failed on every built disk with `Writing content object:
Not allowed due to repo mode`. Both input paths (repo-backed and
repoless) now write `[core]\nrepo_version=1\nmode=bare\n`, and the
committed xattrs are attached to the `.file` objects themselves, as
real filesystem attributes — which is exactly what `bare` semantics
read. The `.file-xattrs-link` objects of the container-embedded format
are never written to the built repository: a booted system never reads
them, and dropping them saves roughly one inode per file (48k objects
on the reference image). Verified end to end: `bootc switch` stages and
boots a new deployment from a registry, and the machine identity
survives.

### Fixed — XFS single allocation-group geometry (2026-12-21)

The XFS writer declared four allocation groups but numbered data blocks
contiguously across the whole filesystem. The kernel decodes a
filesystem block as `(agno << sb_agblklog) | agbno` and rejects any
extent outside its own allocation group, so every extent in a window
tail (`agblocks` to `2^agblklog` per group, about 28% of the block
space) was invalid: on a real image every kernel module under
`/usr/lib/modules` read EIO. The writer now declares one allocation
group (`agcount=1`, `agblocks=dblocks`,
`agblklog=bits.Len(dblocks-1)`), which makes the existing linear layout
valid as-is. The Go verifier now rejects any extent whose window decode
leaves the superblock's own numbers, closing the shared-assumption blind
spot. Also two conformance fixes from `xfs_repair -n`: `sb_meta_uuid`
and `agf_btreeblks` are zero, as mkfs.xfs writes them. The AGF freelist
state now matches the kernel's own AG initializer (`flfirst=1`,
`fllast=0`, `flcount=0`, every AGFL entry `NULLAGBLOCK`), and the
verifier ports the kernel's `xfs_agfl_needs_reset` and entry-range
checks, so a freelist state the kernel would reset with a block-leak
warning fails the build instead. Verified live: a full grow-and-boot
cycle logs zero AGFL lines.

### Added — `--seed`/`--node`: per-machine identity seeding (2026-12-21)

`bootc-qcow2-builder --seed nodes.toml --node <name> <image-ref> <out.qcow2>`
writes the machine identity of one node into the stateroot `/var` of the
disk image it builds: machine ID, host name, static NetworkManager profile,
hosts file, k3s role (embedded-etcd init or join), and the `core` account
credentials named by the table. One generic image now serves a fleet of
bare-metal machines. Files carry modes and SELinux labels computed at seed
time (the build host policy is never consulted). The image's
`/etc/rancher/k3s/config.yaml` is read from the image and merged into the
per-node config, so image defaults like `selinux: true` stay in force. The
machine ID also lands on the `systemd.machine_id=` kernel argument of the
BLS entry (with composefs, `/var` is not mounted when PID 1 establishes
the machine ID, so the boot partition must carry the value). A
bad table (two init nodes, a non-CIDR address, an init node on DHCP without
DNS) fails the build before any disk is written.

### Fixed — hostile input images can no longer crash the build or escape the extraction directory (2026-12-21)

A full security and bug review (five package reviewers, every production file
read) found three classes of defects: a path escape in the docker-save
manifest parser, silent corruption in the XFS and composefs writers, and a
family of crashes on crafted input. Every fix ships with a regression test
that fails on the previous code.

Security:

- `manifest.json` in a docker-save archive could name `Config`/`Layers` paths
  outside the extraction directory (`../../etc/passwd`, absolute paths). The
  resolver read those host files, and the config was embedded verbatim into
  the output image's commit metadata — an exfiltration channel from the build
  host into a publishable artifact. `ParseManifest` now rejects absolute
  paths and any path that escapes the manifest directory; the error names the
  offending path.

Crash / DoS — crafted images now fail with clear errors:

- A dirtree object that references itself recursed forever in the tree walk
  (fatal stack overflow). The walk now tracks ancestors on the current path;
  legal DAG sharing still works (diamond test).
- A composefs `.cfs` artifact with a self-referential dirent recursed forever
  in `BuildTree`; `walkDir` now tracks directory nids and depth.
- A GVariant object nested deeper than 128 levels crashed the process; the
  decoder and type parser now enforce a depth cap.
- LZMA/zlib metadata objects and `.cfs` artifacts decompressed into memory
  without limits (bomb OOM); both are capped (64 MiB metadata, 1 GiB
  artifact).
- A directory with ~2048 data blocks panicked the XFS writer
  (`leaf1Capacity` underflowed and the LEAF1 check wrapped through
  `uint64`); the layout now falls back to NODE format with kernel-verified
  multi-free-index-block support (`xfs_dir2_db_to_fdb`, `free_max_bests`).
- An ESP payload larger than the partition panicked `writeFATs`; `allocate`
  now returns a capacity error and the FSInfo free count cannot underflow.

Silent corruption — builds that shipped bad disks now fail loudly:

- The XFS shortform attr fork accepted names/values over 255 bytes and forks
  larger than the inode literal area; the u8 length fields wrapped and the
  fork overwrote the inode core with a valid CRC. All three cases now error.
- File names over 255 bytes are rejected at `stage.normalize` and at the XFS
  writer boundary (matching NAME_MAX and kernel `xfs_dir2_namecheck`); a dir
  entry that cannot fit one block is an error, not a silent truncation.
- `system.*` xattrs on the XFS path were stored in the security namespace,
  silently dropping POSIX ACLs; the kernel keeps ACLs as trusted-namespace
  `SGI_ACL_FILE` values (verified against `fs/xfs/xfs_acl.c`). They are now
  rejected with an error naming that behavior; the ext4 path already stores
  them correctly.
- The composefs emitter hard-coded the root `..` dirent to nid 36; a root
  padded past block 0 left every top-level `..` pointing at a zero-filled
  hole, and the self-check passed it. The parent nid now resolves from the
  node map, and `Parse` asserts every `.` and `..` nid.
- XFS images below ~16.3 MiB underflowed the log/AG geometry and built
  unmountable images without an error; the real minimum (4169 blocks) is now
  enforced with signed arithmetic.

Lifecycle / CLI:

- Extraction temp directories register with `internal/cleanup` at creation
  (previously only after the pull), and the `podman`/`docker save` child dies
  on SIGINT/SIGTERM instead of surviving as an orphan.
- The output qcow2 is written to a temp file next to the destination and
  renamed into place; a failed or interrupted conversion no longer leaves a
  truncated file with a valid qcow2 header at the final path.
- The root partition type GUID follows the image architecture, not the build
  host's, so amd64 images built on arm64 get the x86-64 root GUID.
- A missing `vmlinuz` fails the build (the initramfs check was already loud).
- FAT32: files beyond the 32-bit size field and case-insensitive name
  collisions in one directory are rejected up front.
- `--version` prints to stdout; `--disk-size` accepts 2..4096 so the usage
  error fires at parse time.
- `hack/check-exec-command.sh` now also catches `exec.CommandContext` call
  sites.

Known deferred: layer-content size caps in `containerfs`/`ostree` loader
(must scale with `--disk-size`), a `parseWalk` cycle guard for untrusted
composefs inputs, and the pre-existing multi-AG XFS extent defect recorded on
2026-12-19.

### Fixed — x86_64 disks boot and use the serial console (2026-12-19)

Two faults in the boot chain, both invisible on arm64 (the only
architecture boot-tested until now) and both found by booting a real
ucore-hci x86_64 disk under OVMF on the Bluefin build host:

- GRUB aborted every BLS menuentry with `can't find command
  'load_video'` and the machine never reached the kernel. The blscfg
  module renders a load_video call into each menuentry it creates on
  x86 (grub-core/commands/blscfg.c), and GRUB aborts a script at a
  command it cannot resolve; the generated /boot/grub2/grub.cfg defined
  no such function. It now carries the definition bootc-image-builder
  writes (osbuild's org.osbuild.grub2 stage): `function load_video {
  insmod all_video }`, before blscfg. arm64 does not emit the call,
  which is why every arm64 boot passed.
- The BLS options line carried no console= arguments. arm64 gets its
  console through the device tree's stdout-path; an x86_64 kernel
  without console= arguments prints only to the VGA text console, so a
  headless machine (QEMU -nographic, a cloud instance, a serial
  console) showed nothing after GRUB. x86_64 images now get
  `console=tty0 console=ttyS0,115200n8` — the Fedora cloud-image
  convention; tty0 exists on every machine, so one without a serial
  port keeps a working console. arm64 is unchanged.

Verified live: the rebuilt 10-GiB ucore-hci disk (ext4) boots to the
login prompt under the stock QEMU/OVMF invocation, the whole boot
visible on the serial console, k3s running, flannel up. The same
verification exposed a pre-existing, separate defect in the XFS
writer: extent startblocks are recorded as absolute disk blocks, which
is invalid for bmbt records on a multi-AG filesystem once the tree
outgrows the first allocation group (~2.4 GiB of content on a 10-GiB
disk); the kernel rejects the read with EFSCORRUPTED and systemd
freezes. See internal/disk/xfs_layout.go (xfsAllocator.alloc) and
internal/disk/xfs_inode.go (xfsExtent.StartBlock). The ext4 path is
unaffected. A trial build with a single allocation group
(xfsAGCount = 1) writes startblocks that are valid by construction and
boots the same image to a login prompt; that change is deliberately
not part of this commit.

### Fixed — interrupted builds no longer leave staging directories behind (2026-12-19)

Interrupting a build (SIGINT/SIGTERM) killed the process without
running defers, leaving the hidden `.bootc-offline-*` staging
directory — with `esp.img`, `root.img` and `disk.raw`, tens of
gigabytes — next to the output file. New `internal/cleanup` package:
staging paths register at creation, the defers unregister them on the
normal paths, and signal handlers installed by the CLI drain whatever
remains registered on SIGINT, SIGHUP or SIGTERM before exiting with
the conventional 128+signal status (Ctrl+C = 130 on every platform).
The staging work directory and the image resolvers' extraction temp
directories both register. `BCB_KEEP_WORK=1` still keeps everything
for debugging, and its directories are exempt from signal cleanup.
Only SIGKILL cannot be intercepted. Verified live: interrupting a
real ucore build with SIGTERM and SIGINT exits 143/130 with zero
leftovers.

### Fixed — the management plane on built disks: origin refspec and merge-commit metadata (2026-12-19)

`bootc status`, `bootc upgrade` and `rpm-ostree status` did not work on
built disks. All fixed; verified live as root on the built ucore disk:

- The deployment origin carries a serialized `OstreeImageReference`
  (`container-image-reference=ostree-unverified-registry:<ref>`, the
  exact single-key form ostree-rs-ext `container/deploy.rs` writes)
  instead of the raw build-time input path. The ref comes from the
  input (registry-like references) or from the archive's `RepoTags`
  (docker-save) / `org.opencontainers.image.ref.name` (OCI layouts); an
  image without a tag fails the build with guidance instead of shipping
  an unmanageable disk. fedora-bootc:45 now stamps
  `ostree-unverified-registry:quay.io/fedora/fedora-bootc:45` —
  byte-identical to bootc-image-builder's origin.
- The synthesized repo-less commit carries real merge-commit metadata:
  a nonzero deterministic timestamp (the image config's `created`;
  rpmostreed only exposes the `timestamp` key when
  `ostree_commit_get_timestamp() > 0`, and rpm-ostree status aborts on
  its absence), the `version` label, `ostree.bootable`, and the
  ostree-rs-ext merge-commit trio `ostree.manifest-digest` /
  `ostree.manifest` / `ostree.container.image-config`. For docker-save
  inputs the manifest is a deterministic reconstruction (config +
  layer digests; a docker-archive does not carry the OCI manifest
  blob), so the digest is self-consistent rather than the original
  registry digest; OCI layouts keep their real manifest and digest.
- Container-store refs (`ostree/container/blob/<first layer digest>`
  and `ostree/container/image/docker://<ref>`, with the exact
  refescape encoding) point at the synthesized commit, so bootc's
  local image queries resolve (`query_image_commit` requires the
  first, `query_image` uses the second).
- Docker-save archive inputs now stash the image config JSON like
  directory inputs always did, so `.bootc-aleph.json` carries the real
  digest and label set.

Live results on the built ucore disk: `bootc status` prints the booted
image, digest and version with no errors; `bootc upgrade --check` runs
the full check and fails only at the (absent) registry behind
`localhost/ucore:latest`; `rpm-ostree status` prints the full
deployment — refspec, digest, version and commit timestamp — with no
abort. Health unchanged: `running`, zero failed units.

The fedora-bootc:45 regression baseline was re-blessed once after the
origin change (exactly two intended diffs: `.origin` and
`.bootc-aleph.json`; 93,883 other paths identical) and stays green
through the repo-less-only follow-ups.

### Fixed — Phase 8d boot follow-up: FCOS-family generator conflict (2026-12-19)

Images that ship `coreos-boot-mount-generator` (the Fedora CoreOS
family — ucore) expect a boot partition labeled "boot"; this tool's
layout keeps `/boot` on the root filesystem (like `bootc install
to-disk`). On such images the first boots reached the login prompt but
with `/var` read-only: that generator and ostree 2026.x's own
`boot_mount_generator` both claim `boot.mount` (systemd runs
generators in parallel), and the `EEXIST` aborts
`ostree-system-generator` before it can generate `var.mount`. Two
additions, applied only when the image carries the generator —
fedora-bootc and other plain bootc images are unaffected, and their
output stays regression-identical:

- An `/etc/fstab` entry for `/boot`
  (`/sysroot/boot /boot none ro,bind 0 0`) — the opt-out ostree's own
  source documents. It also removes the CoreOS generator's 90-second
  `LABEL=boot` device wait, and the bind is the same mount ostree's
  own boot.mount would create, so the unit the image's
  `RequiresMountsFor=/boot` consumers pull in mounts successfully.
  No UUID in the entry — the synthesized commit stays deterministic.
- A `var.mount` unit shipped in the deployment, mirroring the ostree
  generator's own output: the parallel-generator race makes the
  generator's `boot.mount` EEXIST nondeterministic; when the
  generator survives its /run unit takes precedence with identical
  content, and when it aborts the shipped unit mounts `/var`
  anyway. The canonical `loader -> loader.0` symlink layout is kept
  (rpm-ostree requires it).

Result on the real ucore image: boots to the login prompt with SELinux
enforcing (`getenforce` inside the guest), `systemctl is-system-running`
returns **running** with zero failed units, and the k3s stretch gate is
exceeded — `kubectl get nodes` inside the guest reports the node
`Ready control-plane`.

### Added — Phase 8d: repo-less bootc images build end to end (2026-12-19)

- `bootc-qcow2-builder` now builds bootable disks from bootc container
  images that ship no OSTree repository (ucore and other layered
  CoreOS derivatives). The pipeline flattens the container filesystem
  (8a), labels it with the image's own SELinux policy (8b), applies
  the bootc commit-tree semantics (8d), synthesizes the OSTree objects
  (8c) and then enters the existing repo-backed pipeline unchanged.
- The commit-tree semantics come from the bootc/ostree-container tar
  importer (ostree-rs-ext `lib/src/tar/write.rs`) and were verified
  against the reference fedora-bootc commit: the container `/etc`
  becomes the commit's `usr/etc` (so the container `/etc` **is** the
  deployment `/etc`), children of the runtime toplevels
  `run tmp proc sys dev` are dropped (the toplevels stay), and
  everything else — `/usr`, `/var`, the dangling
  `ostree → sysroot/ostree` symlink — is committed unchanged.
- `backend.Detect` gains a `Repoless` result (a bootc marker without a
  repository config); a repository config still wins, and plain
  non-bootc images still error. The repo-less commit is always the
  synthesized one; `ostree.StoreFromSynthRepo` feeds it to the
  unchanged checkout/reachability/xattrs code, and `stageSynthRepo`
  stages the repository from memory (mode-0000 objects such as
  `/etc/shadow` cannot round-trip through the host filesystem under
  an unprivileged user).
- Determinism: the same image always synthesizes the same commit
  checksum (timestamp 0, sorted children).
- Gates, all measured: the full always-on synthetic suite (ext4 +
  XFS end-to-end, tree shape, determinism, hardlink checkout, SELinux
  labels with the trailing NUL); the real ucore image — all 46,428
  files, 11,159 directories and 9,970 symlinks of the flattened
  container match the built deployment exactly, and the
  `--filesystem=xfs` build passes `VerifyXFSImage` and
  `qemu-img check`; the image's own ostree `fsck` validates the exact
  shipped commit (env-gated: `UCORE_IMAGE`); and the repo-backed
  fedora-bootc:45 output is regression-identical (93,885 paths, only
  the random rootfs UUID differing; env-gated: `FEDORA_REG_OLD_RAW` +
  `FEDORA_REG_NEW_RAW`).
- Test discipline (the Phase 6b/8a/8b/8c precedent): the new tests
  fail without 8d (verified in a scratch worktree at the pre-8d
  commit — undefined `Repoless`/`buildRepolessStore`, plus the
  runtime "ships no OSTree repository" error) and pass with it.

### Added — Phase 8c: OSTree object synthesis (2026-12-19)

- `internal/ostree` gained deterministic, byte-exact encoders for
  every bare-split-xattrs object — `.dirtree`, `.dirmeta`,
  `.file-xattrs-link`, `.commit` and the `.file` checksum (the
  length-prefixed file-header hash covering uid/gid/mode-with-type-
  bits/symlink-target/xattrs + content) — plus `SynthesizeRepo`,
  which turns a labeled stage.Tree into a complete repository
  (objects, refs/heads/default, config), and `WriteRepo` for
  directory output.
- The GVariant framing rules (reverse-order tuple slots, per-element
  array offsets, shared offset widths, variant type strings) were
  reverse-engineered from the GLib golden fixtures and the reference
  repository and are documented in the writer.
- `tests/fixtures/gen_golden.c` gained file-header/checksum vectors
  (mirroring libostree's `_ostree_file_header_new`); the golden
  fixtures were regenerated with GLib 2.90.2 in a Fedora container.
- Gates, all measured on real data: the golden fixtures pass
  byte-exact; the synthesized repo round-trips through the existing
  loader; the reference Fedora bootc repository reproduces
  **47,097/47,097 objects byte-exactly** (env-gated:
  `OSTREE_REF_TAR`); and the real ucore image — flattened (141
  layers), labeled (67,560/67,560), synthesized (103,828 objects) —
  passes the image's own `ostree fsck` (env-gated: `UCORE_IMAGE`,
  `UCORE_IMAGE_REF`; the repo is streamed in as a tar because
  virtiofsd cannot read mode-0000 objects like /etc/shadow).
- Test discipline (the Phase 6b/8a/8b precedent): the tests fail
  without 8c (verified in a scratch worktree at the pre-8c commit —
  undefined `Synth*` symbols) and pass with it.

### Added — Phase 8a/8b: container-filesystem staging + SELinux
labeling (2026-12-19)

- `internal/containerfs` (Phase 8a): flattens docker-save/OCI layer
  tars into the staged tree with full OCI semantics — whiteouts
  (`.wh.<name>`, `.wh..wh..opq`, the legacy char-device-0/0 form),
  hardlinks with shared content, verbatim symlink targets, cross-layer
  type transitions, PAX xattrs (`SCHILY.xattr.*`, `LIBARCHIVE.xattr.*`),
  gzip layers; unsafe paths and device entries are rejected. Gated
  against `podman export` of the real ucore image: all 67,560 entries
  (path, type, mode, uid/gid, symlink target, content sha256) match
  exactly. Memory on the real image: 4.86 GiB sys, 873 ms flatten —
  no lazy content handles needed.
- `internal/selinux` (Phase 8b): a faithful port of the libselinux
  3.11 `selabel_file` backend — literal-first matching, last-line
  overrides, kind filtering, anchored dotall regexes, `<<none>>`,
  substitution files with whole-component wildcards. Gated against
  `matchpathcon` inside the image: 67,560/67,560 paths match exactly,
  including the k3s policy labels from the image's own file_contexts.
- `internal/stage`: `Tree.Remove` (subtree delete, missing path is a
  no-op) and `Tree.RemoveChildren` (one-pass) for whiteout semantics.
- Test discipline (the Phase 6b precedent, applied to 8a/8b): the
  tests fail without the sub-phases and pass with them — verified in
  a scratch worktree at the pre-8a/8b commit (a3d711a), where the
  stage tests fail to build (`tr.Remove undefined`) and the
  containerfs/selinux packages do not exist. Coverage: 22 flattener
  unit tests, 1 flatten-then-label integration test, 29 labeler unit
  tests, 4 new stage tests, plus the two env-gated real-image oracles.

### Added — Phase 8 scheduled: repository-less bootc images (2026-12-19)

- Scoped the next phase (see `docs/plan-portable-offline.md`, "Phase 8
  — Repository-less bootc images"): build bootable disks from images
  that ship no OSTree repository (ucore and other layered CoreOS
  derivatives) by synthesizing the repository from the flattened
  container filesystem and labeling it with the image's own SELinux
  policy, in pure Go. Sub-phases: container-filesystem staging (8a),
  SELinux labeling (8b), OSTree object synthesis (8c), pipeline
  wiring and real-image boot gates on `localhost/ucore:latest` (8d).
  Estimated 5–10 days; spike-gated. Repo-backed images
  (fedora-bootc) keep today's path byte-for-byte.

### Fixed — composefs tools no longer misdetect the backend; repo-less
bootc images get an actionable error (2026-12-19)

- `internal/backend` matched any `*.cfs`/`*.composefs` file anywhere in
  the image layers as a composefs artifact. Images that ship the
  composefs tools (`usr/bin/mkcomposefs`, `usr/bin/mount.composefs`,
  `usr/bin/composefs-info` — ucore and other layered Fedora CoreOS
  derivatives) were misdetected as composefs-backed and failed with
  "composefs artifact present but no OSTree repository config found in
  layers". Artifact detection is now restricted to the artifact
  locations: the image root, the `ostree/` and `sysroot/` areas, and
  the unambiguous `.ostree.cfs` name. The composefs tools under `usr/`
  never count.
- Bootc container images that ship no OSTree repository at all (empty
  `sysroot`, dangling `ostree` symlink — the shape of ucore and other
  layered CoreOS images) now fail with a message that says exactly
  that, instead of the generic "not an OSTree/bootc image". Building
  disks from repository-less images remains unsupported; the message
  says so.
- Layer tar entry names with a `./` prefix are normalized before
  matching (docker-save layers sometimes carry them).
- Verified against the real images: `localhost/ucore:latest`
  (repo-less, k3s Containerfile on ucore-hci) now reports the
  repository gap; `fedora-bootc:45` still detects `ostree` and builds.

### Added — Phase 7: Windows Tier 1 CI + hardening (2026-12-18)

- New `windows-latest` CI job: `go build ./...` + `go test ./...`.
  Every test in the module is memory-backed, so the suite runs on
  Windows unmodified; all Windows test binaries cross-compile cleanly
  (verified with `GOOS=windows go vet ./...` and `go test -c`). The
  Windows job is compile + unit tests only — there is no Windows boot
  test; Linux CI remains the boot-verification authority.
- New `.gitattributes`: `*.go` and `*.sh` are pinned to LF on all
  checkouts (Windows line-ending conversion would break the shebangs
  and gofmt parity); binary test fixtures (`*.erofs`, `*.iso`, `*.sqs`)
  are marked `binary` so git never rewrites them.
- New `hack/check-exec-command.sh` + CI lint step: the tool must stay
  pure Go; the only permitted subprocess call sites are the documented
  `podman`/`docker save` registry pull (`internal/image/extract.go`)
  and feature-gated host-tool probes in tests. The gate fails CI on
  anything else.
- CI: the Linux/macOS `build-and-test` job no longer runs the
  Linux-only e2fsprogs install and go-diskfs fixture build on macOS
  (the apt-get step could never succeed there); those steps are Linux
  only, and the fork's test suite skips host-tool-dependent tests when
  e2fsck/debugfs are absent.
- Docs: platform support matrix in `README.md` and `docs/bootable-offline.md`
  (Linux = CI + boot authority; macOS = CI, development host; Windows =
  Tier 1 build/test); `CONTRIBUTING.md` documents the pre-push gates
  (`gofmt`, `go vet`, `go test ./...`, `hack/check-exec-command.sh`)
  and records the pure-Go / memory-backed rules.

### Changed — Vendored go-diskfs reorganized; code hygiene (2026-12-18)

- The vendored fork is now byte-identical to upstream v1.9.6 plus an
  ordered patchset (`third_party/patches/go-diskfs/`, 7 patches). Upstream
  tests are restored; fixtures are regenerated by `buildimg-nodocker.sh`
  (no privileged mount). `hack/verify-go-diskfs.sh` (byte-compare, CI),
  `hack/refresh-go-diskfs.sh`, `hack/test-go-diskfs.sh` added; fork docs in
  `third_party/go-diskfs/FORK.md`.
- The fork's own test suite passes in this environment; 4 tests that
  exec `e2fsck`/`debugfs` are skipped automatically when those tools are
  unavailable (CI installs e2fsprogs and runs everything).
- `ParseManifest` moved from `internal/ostree` to `internal/image`.
- OSTree-specific tree materialization (`BuildFromCommit`) moved from
  `internal/stage` to `internal/pipeline` (`offline_materialize.go`);
  `internal/stage` is now OSTree-independent.
- Dead public API removed from `internal/ostree/real_objects.go`.
- `hack/` directory added for development tooling.

### Added — Phase 6b: composefs deployment image emitted (2026-12-18)

- The build now emits `.ostree.cfs` next to the classic deployment: an
  EROFS/composefs image of the deployment subtree (mode 0644,
  `system_conf_t` label), validated structurally at build time. The
  classic hardlink checkout is still produced (input-faithful fallback).
- `internal/composefs/emit.go` — `EmitImage`: the image starts with the
  32-byte composefs header at offset 0 (`magic=0xd078629a`, version 1,
  `composefs_version=1`); libcomposefs refuses to mount an image without
  it. The EROFS superblock stays at offset 1024. CHUNK_BASED regular
  files with `EROFS_NULL_ADDR` chunk arrays and `trusted.overlay.redirect`
  (repo-object path) plus empty `trusted.overlay.metacopy` xattrs;
  FLAT_INLINE/FLAT_PLAIN directories (multi-block allowed, entries
  bytewise sorted, `.`/`..` present); FLAT_INLINE symlinks; inline
  xattrs only (no shared-xattr area, no name-filter bitmap, feature
  MTIME only); 256 overlayfs whiteouts (`00`–`ff`, char device 0/0,
  mode 020644) at the image root — required for the repository's
  `objects/` directory to serve as the overlayfs backing lower layer —
  and `trusted.overlay.opaque` on the image root. uid/gid limited to
  16-bit (compact inodes); oversized uids fail loudly. Images are
  byte-deterministic and self-checked with `Validate` before being
  written.
- `internal/composefs/erofs.go` — `Parse`/`Validate`: decodes an emitted
  image with kernel on-disk rules and checks the format invariants
  (slots never cross a block boundary, dirents bytewise sorted, name
  bounds, whiteouts confined to the root, `inos` count, inode type
  consistency with dirent file types). Used as the build-time self-check
  and by the integration tests.
- The ext4 root filesystem now sets the read-only-compatible VERITY
  feature bit (ro_compat `0x8000`; vendored go-diskfs fork patch
  `06-verity-ro-compat.patch`, set at format time by default) so
  ostree can enable fs-verity on the emitted image at boot.
- The kernel command line no longer carries `ostree.prepare-root.composefs=0`
  (which disabled composefs unconditionally); it matches the reference
  image's boot parameters (`root=UUID=… rw ostree=/ostree/boot.0/default/…`).
  Engagement is determined by the initrd's `prepare-root.conf` (Fedora's
  enables it); if composefs cannot engage, ostree silently falls back to
  the classic checkout — boot-to-login alone does not prove engagement;
  the positive signal is the kernel line `erofs (device ...): mounted with
  root inode @ nid N` in the boot console.
- Verified in-tree: emitted image parses with kernel on-disk rules; every
  redirect references a repository object present in the image; the
  emitted image mirrors the deployment (paths, modes, ownership,
  SELinux, symlink targets, file sizes); unit and integration tests
  (20+ new cases) fail without the 6b changes and pass with them.
- Verified on the real Fedora 45 bootc image (2026-12-18): the system
  boots to `fedora login:` with `erofs (device 0:39): mounted with root
  inode @ nid 128.` in the console log, kernel command line free of the
  composefs escape hatch (`ostree.prepare-root.composefs=0`), SELinux
  enforcing. Notably, the first attempt failed with
  `ostree-prepare-root: Failed to mount composefs: composefs: failed to
  mount: Invalid argument` — diagnosed as the missing 32-byte composefs
  header libcomposefs requires at image offset 0 (emitted since this
  change); the kernel log is silent in that case, which is why the boot
  gate requires the erofs line, not merely a successful login.
- Known limits (documented, not hidden): fs-verity digests are not
  computed (engagement works without them at the Fedora default
  `composefs.enabled=yes`; `composefs.enabled=verity` would require
  them); the real-world artifact with shared xattrs from mkfs.erofs
  still has no end-to-end reader test.

### Added — Phase 6c: XFS root filesystem (2026-12-18)

- `--filesystem=ext4|xfs|btrfs` on the offline mode: ext4 stays the
  default; `xfs` selects a pure-Go XFS (v5) writer; `btrfs` fails loudly
  with a pointer to the descope note. The tool remains fully unprivileged
  and offline; no host XFS tooling is used or required.
- `internal/disk` — new pure-Go XFS writer (`xfs_*.go`): 4 KiB blocks, 4
  allocation groups, secondary superblocks, packed 512-byte AGF/AGI/AGFL
  sectors, short-form v5 btrees for bnobt/cntbt/inobt, short-form and
  block/leaf/node directory formats (SF, BLOCK, LEAF1, NODE), dense inode
  numbering from 128, two-level inobt in AG 0 with a full sibling chain,
  512-byte inodes with inline SELinux xattrs (shortform format), zeroed
  log at the end of the last AG. All metadata blocks carry v5 CRC32C.
- Verified: Go-reader gates (`VerifyXFSImage`, extended to walk the whole
  inobt — root keys vs leaf first records, sibling chain, mask popcount
  vs freecount — and to cross-check cntbt against bnobt), the
  real-Fedora-45 image (102,193 entries) passes verification;
  `xfs_repair -n` is clean; `qemu-img check` clean; the real image boots
  to `fedora login:` with SELinux enforcing and zero kernel XFS errors;
  `systemd` machine-id initializes and `ostree-prepare-root` finishes.
- Three on-disk bugs found and fixed during the boot-gate bring-up:
  cntbt records carried `{blockcount, startblock}` swapped (the kernel's
  `xfs_alloc_fixup_trees` re-lookup failed with EFSCORRUPTED on every
  write allocation); inobt leaves were not sibling-linked (the kernel's
  inobt increment failed at leaf boundaries); no-attribute inodes were
  written with `di_aformat = 0` (xfs_repair flagged every one; mkfs.xfs
  uses 2).
- Known limits: Btrfs is descoped (loud stub); XFS images use a fixed
  4-AG/4 KiB/512-byte-sector minimal profile (no rmap/reflink/finobt,
  no quotas, no realtime); the XFS path is verified on Fedora 45 / qemu
  aarch64 only.

### Added — Phase 6c scheduled (2026-12-18)

- XFS/Btrfs root filesystems are Phase 6c (after 6b): a
  `--filesystem=ext4|xfs|btrfs` flag on the offline mode, ext4 the
  default. Real pure-Go XFS/Btrfs writers (or a spike-decided fallback,
  documented) replace the in-memory stubs; the BIB reference image is
  the parity oracle.

### Removed — Scope reduction: `--bootable-offline` is the only mode (2026-12-18)

- The tool is reduced to a single mode with no mode flags at all: the
  command line is just `bootc-qcow2-builder < image> <out.qcow2>`.
  Removed: `internal/bootable/` (podman/BIB runner), the default/CI
  appliance mode (`internal/pipeline/run.go` and `RunDefault`), the
  `--bootable`, `--bootable-offline` and `--filesystem` CLI flags,
  `QCOW2Builder` and `EXT4Filesystem` with their tests,
  `docs/bootable-images.md`, and the unused `SplitPath`/`EnsurePath`/
  `Validate*` helpers. The offline end-to-end tests now cover the single
  mode instead of the removed default mode. Documentation and CI are
  updated in the same change.
- XFS/Btrfs support stays: the stubs in `internal/disk` are intentional
  placeholders for future implementation (they fail loudly today). They
  are not deleted by the scope reduction.
- XFS/Btrfs implementation home decided: `--bootable-offline` gains a
  `--filesystem=ext4|xfs|btrfs` flag (ext4 default); real on-disk XFS/Btrfs
  writers in `internal/disk` when the work starts. The stubs are replaced
  by that work; `QCOW2Builder` is removed with `RunDefault`.
- The BIB reference image remains a verification oracle only; the tool
  never invokes BIB.

### Added — Phase 6 spike (2026-12-18)

- Read-only EROFS support already exists in the vendored go-diskfs
  (`filesystem/erofs`, new in v1.9.6). Phase 6a composefs-read will build
  on it instead of a new parser.
- The reference image's `.ostree.cfs` was fully decoded (EROFS layout,
  chunk-based files with `EROFS_NULL_ADDR`, `trusted.overlay.redirect` +
  `trusted.overlay.metacopy` xattrs). Phase 6b needs an EROFS writer;
  none exists upstream.
- ext4 needs `EXT4_FEATURE_RO_COMPAT_VERITY` (ro_compat 0x8000) set at
  format time so ostree can enable fs-verity on the emitted `.ostree.cfs`
  at boot.
- ostree silently falls back to the classic deployment when composefs
  setup fails at boot; boot-to-login alone cannot distinguish the paths.
  The reference image's boot log shows the positive signal — the kernel
  prints `erofs (device ...): mounted with root inode @ nid 36` during
  ostree-prepare-root — so the Phase 6b boot gate can assert that line
  positively instead of inferring engagement.

### Added — Phase 5b: zero mtimes (2026-12-18)

- Every inode in the built image (files, directories, symlinks) now carries
  the Unix epoch for mtime, atime, ctime and btime — ostree's
  reproducible-build convention, matching the reference image
  (`1969-12-31 19:00:00`). The vendored go-diskfs fork's inode-creation
  paths use `time.Unix(0, 0)`; no per-file Chtimes pass needed.
- Verification on the real Fedora 45 image: full sweep of all 102,191
  inodes via the Go ext4 reader — zero non-epoch timestamps;
  `qemu-img check` clean; deployment byte-identical to the pre-5b build
  (xattrs gate); boots to `fedora login:` with SELinux enforcing.

### Added — Phase 5a: repository pruned to the commit's closure (2026-12-18)

- The built image now contains exactly the objects reachable from the
  repository's commits: commit → dirtree → dirmeta → file closure,
  computed by walking the repo with the same walker used for xattrs.
  Unreachable payload objects are not written; `.file-xattrs-link`
  objects are never written (they exist only to carry xattrs at build
  time; BIB ships none either).
- The image ships 43,745 objects (38,353 payload files, 5,330 dirtrees,
  61 dirmetas, 1 commit) — byte-identical deployment payload, qemu-img
  check clean, boots to `fedora login:`.
- Multi-commit images keep the closure of every commit in the repository
  (wrapper and payload), matching BIB.

### Added — Phase 3a: hardlinked payload into the repository (2026-12-18)

- Deployment payload files are now hard links into the OSTree repository
  (`fs.Link` implemented in the vendored go-diskfs fork; verified:
  33,629 shared inodes across deployment and repo — the exact count of
  the reference image's payload). Image content halves (qemu-img check:
  44.43% → 20.82% allocated; build ~80 s → ~40 s).
- ext4 filesystems created by the tool now get a conventional
  `lost+found` directory (mode 0700, root:root), like mke2fs.
- Deployment boots to `fedora login:` in QEMU with SELinux enforcing;
  xattr byte-diff vs the previously verified image unchanged.

### Added — Phase 3: xattrs written into the ext4 image (2026-12-17)

- SELinux contexts and other xattrs are now written into the ext4 image at
  file-creation time (in-inode ibody xattrs; no external blocks, no debugfs,
  no mke2fs). The vendored go-diskfs fork (`third_party/go-diskfs/`,
  upstream v1.9.6, 2-line geometry delta + ibody serialization) provides
  `FileSystem.SetXattrs`; `internal/disk` applies them per file, directory,
  symlink, and the root inode. xattrs are stored in `ibody` with
  `e_value_offs` relative to the first entry, `e_hash` zero (e2fsck
  requires it), and name indices per the kernel mapping.
- The offline bootable image boots to `fedora login:` in QEMU with SELinux
  enforcing (verified on arm64 HVF). Deployment tree is byte-identical to
  the previously verified image; repo-object labels now match the genuine
  BIB reference image (`system_conf_t` on `.dirtree`/`.dirmeta`/`.commit`,
  committed contexts on payload objects, `user_tmp_t` leak gone).
- Repo object xattrs cover regular files, symlinks, directories, and
  metadata objects; repo objects get `security.selinux` from the committed
  `.file-xattrs-link` objects or the static repo label.
- `ostree`, `mke2fs`, `debugfs`, `unshare` and subuid/subgid are no longer
  required anywhere in the pipeline.
- `go mod edit -replace` pins the vendored fork; upstream License
  (Apache-2.0) retained in `third_party/go-diskfs/LICENSE`.

### Changed — repository reorganization (2026-12-17)

- The Go module moved to the repository root as
  `github.com/bootc-qcow2-builder` (was `github.com/bootc-qcow2-builder/cmd/ostree`;
  may be renamed later). Build with `go build -o bootc-qcow2-builder ./cmd/bootc-qcow2-builder`;
  test with `go test ./...` from the root; no more `cd cmd/ostree`.
- Single `internal/disk` package (was `filesystem`) holds ext4 + qcow2 +
  GPT-related writers; `internal/ostree` (was `parser`) holds the object
  store loader, GVariant decoder, object parsers and tree walker.
- `cmd/ostree/main.go` split: thin entrypoint in `cmd/bootc-qcow2-builder/main.go`,
  flags/dispatch/usage in `internal/cli/cli.go`; the appliance pipeline is
  `internal/pipeline/run.go` (`pipeline.RunDefault`).
- Test fixtures consolidated: `internal/testutil/{golden,gvfixtures,imagefixtures}`.
- The committed compiled binary was removed from version control.
- `docs/code-layout.md` replaces the former `cmd/ostree/README.md`; paths in
  docs updated to the new layout. See `docs/plan-portable-offline.md` for the
  full portability roadmap (Phase 1 done; `--bootable-offline` becomes
  portable and composefs-capable in later phases).

### Added — offline, unprivileged bootable image mode (2026-12-17)

- `--bootable-offline` — builds a bootable Fedora-style image with no root,
  no loop devices, no mounts and no installer run. The OSTree repository is
  read straight from the image layers; the committed tree is checked out
  with `ostree checkout --user-mode` (preserving modes, uid/gid and
  hardlinks) in a user namespace with a full subordinate id map; the
  deployment, `/etc` (seeded from `/usr/etc`), stateroot `/var`, kernel
  sync to `/boot`, BLS entry, GRUB2 + shim (from the image) and an ESP
  built by this tool's FAT32 writer; ext4 root packed with `mke2fs -d`;
  SELinux contexts and `security.capability` restored byte-exactly by a
  `debugfs` pass (the build host's SELinux policy is never consulted).
  Verified end to end on arm64 in QEMU: EDK2 → shim → GRUB2 → Linux 45
  ostree:0 → `fedora login:` prompt, `qemu-img check` clean. See
  `docs/bootable-offline.md`.
- `internal/esp/fat32.go` — minimal pure-Go FAT32 writer for the ESP
  (bootable directory tree; verified with fsck_msdos/fsck.vfat and macOS
  mount).
- `internal/esp/esp.go` — ESP assembly from the image's `/usr/lib/efi` trees
  (shim + GRUB2 payloads) plus generated shim fallback configuration.
- `internal/pipeline/offline_*.go` — the offline pipeline (parent/worker split
  across a user namespace), including the `debugfs` extended-attribute
  injector (`offline_helpers.go`) that bypasses SELinux policy validation,
  and GPT assembly with a protective MBR (`offline_disk.go`).
- Repo-format findings that made this possible: in `bare-split-xattrs`
  mode, file mode/uid/gid live on the repository object files themselves
  (not in the dirtree/commit/xattrs-link); the checkout hardlinks them
  into the deployment, so `mke2fs -d` preserves them; symlink objects are
  stored as symlinks in the object store; SELinux contexts are stored
  verbatim (with trailing NULs) in `.file-xattrs-link`.

### Added — bootable image mode (2026-12-17)

- `--bootable` — produces a BIB-style bootable qcow2: the image's own
  installer (`bootc install to-disk --generic-image --via-loopback`) partitions
  an ESP, creates the filesystems, deploys the OSTree stateroot, writes BLS
  entries, and installs the bootloader from the image (GRUB2 + shim via
  bootupd for Fedora images). The tool then converts the raw disk to a sparse
  qcow2. Verified to boot in QEMU (aarch64, EDK2 → GRUB2 → Fedora Linux 45
  ostree:0 entry → **login prompt**). See `docs/bootable-images.md`.
- `--disk-size=N` — size of the bootable disk in GiB (default 10).
- `--filesystem=xfs|ext4` — root filesystem of the bootable image
  (default `xfs`; the Fedora image ships no default, so one is required).
- `bootable.go` — orchestrates the installer: rootful podman on Linux,
  `podman machine ssh sudo podman` on macOS; passes
  `--platform linux/<host-arch>` (the installer cannot run under userspace
  emulation — see bootc-dev/podman-bootc#27).
- The install container runs with the host architecture, as BIB does.

### Changed — sparse qcow2 output (2026-12-17)

- `filesystem/qcow2.go` — the writer now skips data clusters that contain
  only zeros (L2 entry and refcount stay 0), so images with empty regions
  are substantially smaller. The reader walks L1/L2 and expands sparse
  clusters as zeros. This shrinks both appliance images and the bootable
  conversion (raw 10 GiB → qcow2 of a few GiB).

### Added — end-to-end pipeline (2026-12)

- `internal/image/extract.go` — image resolution: extracted docker-save directory,
  docker-save archive (`.tar`, optionally gzip), OCI layout directory (first
  manifest in `index.json`), and `podman`/`docker save` for registry
  references (`docker://`, or a bare reference). Tar extraction rejects
  absolute paths and `..` components and extracts regular files and
  directories only.
- `cmd/bootc-qcow2-builder/main.go` + `internal/cli/cli.go` — the CLI now runs the full pipeline: resolve image →
  load object store → select the newest commit → walk the committed tree →
  write files/symlinks/directories (with uid/gid/mode) → wrap in qcow2.
  Command-line flags are parsed GNU-style and may appear anywhere; unknown
  flags are rejected; `--` ends flag parsing; exactly two positional
  arguments are required. Verbose output goes to stderr.
- `filesystem/diskfs_ext4.go` — `CreateDirectoryWithOwnership`: directories
  are created with the mode and ownership from the dirmeta object, including
  empty directories. `Chmod` calls mask the mode to `0o7777`.
- `filesystem/diskfs_qcow2.go` — `FileEntry.IsDir` lets the builder create
  directories; file entries now carry uid/gid into `WriteToFileWithOwnership`;
  non-ext4 backends fail fast with a clear error; auto-size accounts for a
  4 KiB per-entry overhead.
- `parser/tree_walk.go` — directory callbacks use absolute, normalized paths
  (`/` for the root).
- `loader.go` — object paths are parsed as
  `objects/<2 hex>/<62 hex>.<ext>` and confined to `objects/`; hashes are
  validated as 64 hex chars; gzip-compressed layers (e.g. OCI blobs) are
  detected and decompressed; the loader is covered by unit tests.

### Fixed — qcow2 writer (2026-12)

- `filesystem/qcow2.go` — rewritten refcount handling to produce a valid
  qcow2 v2 (compat 0.10) image: the refcount table now stores 8-byte offsets
  to 16-bit big-endian refcount blocks, all clusters (metadata and data) are
  marked used, and L1/L2 entries carry the `copied` bit (63).
  `qemu-img check` reports **no errors** on images produced by this writer;
  `TestQCOW2Builder_QemuImgCheck` enforces this.
- `parser/gvariant.go` — the tuple decoder no longer panics on corrupt input
  (offset table bounds are validated before slicing).
- `internal/ostree/loader.go` — fixed a bug where object files under
  `objects/<2 hex>/<62 hex>.<ext>` were never recognized (the old code looked
  only at the base name and required 64 characters).

### Removed — fictional legacy text-format parsers

- `parser/types.go` (`ParseCommit`, git-style text format),
  `parser/objects.go` (`ParseTree`, `CheckoutTree`, `LoadObjectFromRepo`,
  `GetObjectContent`) and their tests were deleted. Nothing used them and the
  format never existed in OSTree. The real GVariant parsers
  (`parser/real_objects.go`) are unchanged.

### Added — test coverage (2026-12)

- Parser tests now use GLib 2.90-produced golden fixtures
  (`internal/golden/golden.go`, generated by `tests/fixtures/gen_golden.c`):
  commit, dirtree, dirmeta and xattrs-link decoding is verified against the
  reference implementation, including big-endian payloads.
- `parser/tree_walk_test.go` — end-to-end walk of a synthetic object store,
  including empty directories and error paths.
- `internal/ostree/loader_test.go` — object path confinement, gzip layers,
  last-writer-wins merge, symlink tar entries, manifest parsing.
- `internal/pipeline/e2e_test.go` — end-to-end conversions from a docker-save
  directory, a docker-save archive, and an `oci://` layout (gzip layer); the
  produced ext4 is read back and file contents, modes, uid/gid, symlink
  targets, and the empty directory are verified.
- `internal/image/extract_test.go` — flag parsing, tar path sanitization, image
  resolution, commit selection.

### Known limitations

- SELinux/xattrs writes not implemented (no public `SetXattr` in diskfs ext4);
  the walker counts skipped xattrs with `-v`
- Bootloader / initrd handling not supported
- Composefs backend not implemented
- All objects are loaded into memory (~2 GB for a typical image)
- Committed images are not mounted or booted in tests

## Earlier work (2026)

### Added — pure-Go OSTree parser (2026)

- `parser/gvariant.go` — generic GVariant decoder (tuples, dict entries,
  arrays, variants, maybe, basic scalars), with big-endian OSTree payload
  handling and GVariant framing rules. Fully tested.
- `parser/real_objects.go` — `ParseCommitReal`, `ParseDirMeta`,
  `ParseDirTree`, `ParseXattrsLink` (big-endian uints, xattrs, subject/body,
  timestamps, tree/dirmeta hashes).
- `parser/tree_walk.go` — recursive tree-walk engine with a callback-based
  interface.

### Added — pure-Go QCOW2 writer (2026)

- `filesystem/qcow2.go` — v2 qcow2 writer (header, refcount table/blocks, L1,
  L2, data region, big-endian).
- `filesystem/diskfs_qcow2.go` — `Execute`/`BuildImage` wraps the raw
  GPT+ext4 image in a qcow2 container and returns valid bytes.
- `filesystem/memory_backend.go` — `Bytes()` copy accessor.
- `filesystem/qcow2_fuzz_test.go` — randomized round-trips at boundary sizes.
- `filesystem/qcow2_integration_test.go` — `qemu-img` round-trip (skips
  gracefully if `qemu-img` is absent).

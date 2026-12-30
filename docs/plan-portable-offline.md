# Plan: portable, unprivileged `--bootable-offline`

**Status:** approved for implementation (2026-12-17). This document is the
authoritative plan; change it here, not in PR descriptions.

> **Addendum (2026-12-22):** the phases below are delivered. The
> vendored go-diskfs tree that this progress log describes is gone: the
> ext4 writer is first-party (`internal/ext4`) and the module requires
> plain upstream go-diskfs. Names of the vendored tree and its
> machinery refer to git history. Apart from reworded references to
> that tree, the log keeps its dated wording. See
> `docs/ext4-writer.md` for the provenance record.

## Progress log

### Exit cleanup: staging directories removed on interrupt (2026-12-19)

The `output/` directory kept leftover hidden staging directories
(`.bootc-offline-*` with `esp.img`/`root.img`, tens of gigabytes) when
a build was interrupted: the defers that remove them run on return,
error and panic, but a SIGINT/SIGTERM kill skips every defer.

New `internal/cleanup`: each staging path registers at creation and
unregisters when its defer removes it; `cli.Run` installs signal
handlers that drain whatever remains registered on SIGINT, SIGHUP or
SIGTERM and exit with the conventional 128+signal status
(os.Interrupt is SIGINT everywhere, so Ctrl+C yields 130 on every
platform). The staging work directory and the image resolvers'
extraction temp directories both register. `BCB_KEEP_WORK=1` still
skips cleanup entirely — for debugging — and such directories are not
registered, so a signal does not remove them either. Only SIGKILL
cannot be intercepted; that case stays documented.

Tests first (`internal/cleanup`): the registry (register / run /
unregister / missing paths), the handler's exit code, and — on unix —
a real self-SIGTERM end-to-end test that delivers the signal to the
test process itself (no exec; the exec-command gate stays clean). The
always-on pipeline and image tests gained regression guards: no
`.bootc-offline-*` next to a built output, the temp dir gone after
`Extraction.Close`, and the `BCB_KEEP_WORK` opt-out keeps its
directory through a `cleanup.Run()` drain. Red before implementation:
`undefined: Register / Run`. Live proof with the real binary on the
ucore image: interrupting a mid-build with SIGTERM and SIGINT exits
143/130 and leaves zero staging directories behind.

### Phase 8e complete — the management plane works on built disks (2026-12-19)

The verification entry below found two defects; fixing them uncovered
the full chain of what bootc and rpm-ostree require from a deployment
and its commit. Every requirement is traced to upstream source
(ostree-rs-ext `container/deploy.rs` and `container/store.rs`,
rpm-ostree `rpmostreed-deployment-utils.cxx`, the `refescape` encoding)
and synthesized, tests first. Verified live as root on the built ucore
disk:

- `bootc status`: **works** — `Booted image: localhost/ucore:latest`,
  `Digest: sha256:2b68c3d9…`, `Version: 45.20261201.3.2`. No errors.
- `bootc upgrade --check`: parses everything and reaches the actual
  registry fetch; it fails only because `localhost/ucore:latest` has
  no registry behind it (the guest's own traefik answers on :443). The
  local-image query path is fully wired — a real registry ref would
  proceed.
- `rpm-ostree status`: prints the complete deployment —
  `ostree-unverified-registry:localhost/ucore:latest`, the digest, the
  version and the commit timestamp. No abort, no "(error fetching
  image metadata)".
- `ostree admin status`: version shown; the origin prints as
  `<unknown origin type>`, exactly what real bootc systems print for
  container-origin deployments (libostree reads the refspec key, which
  ostree-rs-ext deliberately does not write).
- Health unchanged: zero failed units, `running`, the shipped
  var.mount unit, the read-only /boot bind.

What the fix adds:

1. **Origin refspec** (both paths): the origin holds
   `container-image-reference=ostree-unverified-registry:<ref>` — the
   exact single-key form ostree-rs-ext `container/deploy.rs` writes.
   The ref comes from the input (registry-like input) or the archive's
   `RepoTags` (docker-save) / `org.opencontainers.image.ref.name` (OCI
   layouts); a missing tag fails the build with guidance.
   fedora-bootc:45 now stamps `quay.io/fedora/fedora-bootc:45` —
   byte-identical to BIB's origin.
2. **Commit metadata** (repo-less): a nonzero deterministic timestamp
   (the image config's `created`, 2000-01-01 fallback), the `version`
   label, `ostree.bootable`, and the ostree-rs-ext merge-commit trio
   `ostree.manifest-digest` / `ostree.manifest` /
   `ostree.container.image-config`. For docker-save inputs the
   manifest is the tool's deterministic reconstruction (config + layer
   digests; a docker-archive does not carry the OCI manifest blob), so
   the digest is self-consistent rather than the original registry
   digest; OCI layouts keep their real manifest. Caveat recorded: for
   docker-save inputs `bootc upgrade` against a real registry will see
   a digest mismatch and treat the deployed image as outdated —
   acceptable next to a disk where the management plane does not run
   at all, and unavoidable without the original manifest bytes.
3. **Container-store refs** (repo-less):
   `ostree/container/blob/<first layer digest>` and
   `ostree/container/image/docker://<ref>` (exact refescape encoding)
   both point at the synthesized commit — `query_image_commit`
   requires the first to resolve, `query_image` uses the second.
4. Docker-save archive inputs now stash the image config JSON like
   directory inputs always did, so `.bootc-aleph.json` carries the
   real digest and label set.

Gates: behavioral red captured before each step (origin = raw input
path; commit timestamp 0; metadata `<nil>`; the live boot errors
walking the chain "Missing ':'" → "Missing ostree.manifest-digest" →
"Failed to find ostree.manifest metadata key"); all always-on tests
green; the ucore tree-match + XFS build gates pass with
origin/metadata/ref assertions added; the image's own ostree fsck
validates each new commit; the fedora-bootc:45 regression baseline
re-blessed once (exactly two intended diffs: `.origin` and
`.bootc-aleph.json`; 93,883 other paths identical) and green through
the repo-less-only follow-ups.

### Phase 8d verification follow-up: the management plane as root (2026-12-19)

One more QEMU boot of the same built ucore disk ran the root-level
commands no gate had exercised. The health results and the
generator-race fix are confirmed live:

- `systemctl status var.mount` + `findmnt`: the SHIPPED unit
  (`/usr/lib/systemd/system/var.mount`, not a generator /run unit)
  mounted /var from `/dev/vda2[/ostree/deploy/default/var]` (rw);
  `/boot` is the read-only `/sysroot/boot` bind from the injected
  fstab. `systemctl --failed`: zero units.
  `systemctl is-system-running`: running.
- `ostree admin status` loads the sysroot and the synthesized
  deployment, but prints `origin: <unknown origin type>` — the first
  symptom of defect 1 below.

Two real defects found — the tool stamps an origin and commit
metadata that bootc and rpm-ostree cannot use:

1. `bootc status` and `bootc upgrade --check` fail with `Reading
   deployment metadata: Missing ':' in <input path>`. The origin
   value is the raw input string
   (`offline_build.go`: `container-image-reference=<imageRef>`).
   bootc expects a serialized `OstreeImageReference`; ostree-rs-ext
   `container/deploy.rs` writes exactly one origin key:
   `container-image-reference=ostree-unverified-registry:<ref>`.
   The bare tar path has no prefix, so the parse fails.
2. `rpm-ostree status` aborts: `print_one_deployment` asserts
   `(g_variant_dict_lookup (dict, "timestamp", "t", &t))`.
   rpmostreed-deployment-utils.cxx inserts the `timestamp` key only
   when `ostree_commit_get_timestamp (commit) > 0`; the synthesized
   commit carries `Timestamp: 0` and an EMPTY metadata dict
   (`repoless.go` passes only Subject) — no `timestamp`, no
   `version`, no `ostree.bootable`, all of which real bootc commits
   carry (verified against the reference commit in the golden
   object tests).

Fix direction (upstream sources verified): stamp
`container-image-reference=ostree-unverified-registry:<ref>`, taking
the ref from the input (registry-like input) or from the archive's
RepoTags (docker-archive/dir; fedora-bootc-45.tar would then stamp
`quay.io/fedora/fedora-bootc:45` — byte-identical to the BIB
reference disk), and give the synthesized commit a nonzero
deterministic timestamp (the image config's `created`) plus `version`
and `ostree.bootable` metadata. Both changes alter output bytes on
both paths, so the fedora regression baseline needs a documented
re-bless and the boot gate must re-run. Until then, `bootc status`,
`bootc upgrade` and `rpm-ostree status` do not work on built disks;
boot, k3s, /var, /boot, SELinux and health are verified good.

### Phase 9 scheduled — XFS `bigtime` (2026-12-19)

Not started. The Phase 8d boot review left one known gap in the XFS
writer: it emits legacy signed-32-bit-second timestamps and leaves the
`bigtime` feature unset. Current `mkfs.xfs` on Fedora enables
`bigtime` by default (confirm against the oracle image when
implementing), so our filesystem differs from a native one at first
`xfs_info`, and any future non-zero mtime is capped at
2038-01-19T03:14:07Z. Scope, method and gates: see the Phase 9
section below. Estimate: ~1 day, low risk.

### Phase 8d complete (2026-12-19)

**Pipeline wiring + real-image gates** — `internal/backend` (the
`Repoless` result) and `internal/pipeline/repoless.go` (the bootc
commit-tree semantics, labeling, staging). A bootc container image that
ships no OSTree repository now builds through the whole pipeline:
flatten (8a) → label with the image's own policy (8b) → bootc
commit-tree transform (8d) → object synthesis (8c) → the unchanged
repo-backed pipeline (staging, checkout, /etc seeding, stateroot var,
kernel sync, BLS entries, composefs, ESP, ext4/XFS root, qcow2).

- **The `/etc` decision, from the bootc source** (ostree-rs-ext
  `lib/src/tar/write.rs`, `normalize_validate_path` — the importer the
  bootc/ostree-container tooling uses; cross-checked against
  `ostree-rs-ext/container/store.rs` and the bootc deploy.rs
  "composefs → ostree synthesis" notes): the container `/etc` is
  remapped to the commit's `usr/etc`; children of the runtime
  toplevels `run tmp proc sys dev` (`EXCLUDED_TOPLEVEL_PATHS`) are
  dropped while the toplevel directories stay; everything else is
  committed unchanged (`retain_var` semantics — `/var` stays in the
  commit with modern ostree). Verified against the reference
  fedora-bootc commit, which has exactly this shape: no `/etc`,
  `/usr/etc` with 3,061 entries, empty `run/tmp/proc/sys/dev`, all
  other toplevels present including the dangling
  `ostree → sysroot/ostree` symlink (resolved at boot when
  ostree-prepare-root binds the physical root at the deployment's
  `/sysroot`; ucore's container tree has the identical symlink). The
  existing pipeline step that seeds the deployment `/etc` from
  `/usr/etc` then makes the container `/etc` the deployment `/etc` —
  bootc semantics, unchanged code.
- **Labels are computed before the remap** (on the container paths,
  kind-aware), so `/usr/etc` carries the `/etc` contexts exactly like
  the reference repositories (rpm-ostree labels before its rename).
  The commit root dirmeta gets `root_t` (the reference commit root
  carries it; the ucore policy has `/ -d root_t`).
- **`backend.Detect` gains `Repoless`**: a bootc marker
  (`usr/bin/bootc`, `usr/libexec/bootc`,
  `usr/lib/bootc/install/…`) without a repository config returns
  `Repoless`; a repo config still wins (an image with both is
  repo-backed); plain non-bootc images still error. The repo-less
  commit is always the synthesized one — a repo-less image can only
  carry a stale `ostree.commit` label inherited from a base image
  (ucore carries neither `ostree.commit` nor `ostree.linux`; the
  kernel is derived from `/usr/lib/modules`).
- **`ostree.StoreFromSynthRepo`** turns the synthesized repository
  into an `ObjectStore` view, so reachability, commit selection,
  xattrs-link attachment and the deployment checkout run unchanged.
  Content slices are shared, not copied.
- **`stageSynthRepo`** stages the repository into the sysroot tree
  straight from memory: writing objects to the host and re-reading
  them would fail on mode-0000 objects (`/etc/shadow`) under the
  unprivileged build user. `.file-xattrs-link` objects are never
  staged (the repository is `mode=bare`, so the xattrs sit on the
  `.file` objects themselves); shard directories come from
  `ensureParents` (0755 root:root, like the reference).
- **Determinism:** the synthesized commit carries timestamp 0 and
  sorted children; two builds of the same image produce the same
  commit checksum (asserted by an always-on test).
- **Gates (all measured on real data):**
  1. Always-on synthetic tests (repo-less fixture in
     `internal/testutil/imagefixtures/repoless.go`): end-to-end ext4
     and XFS builds plus tree-shape/determinism assertions — the
     deployment `/etc` equals the container `/etc`, `/run`…`/sys` are
     empty, the stateroot var carries the container `/var`, SELinux
     labels carry the trailing NUL, the deployment payload is
     hardlinked into the staged repository, setuid survives.
  2. Real ucore (env-gated `UCORE_IMAGE`): **all 46,428 files,
     11,159 directories and 9,970 symlinks of the flattened container
     match the built deployment exactly** under the commit-tree
     semantics — zero mismatches.
  3. Real ucore `--filesystem=xfs` (env-gated): 30 GiB build,
     `VerifyXFSImage` clean, `qemu-img check` clean, `xfs_repair -n`
     clean (in a Fedora container against the extracted root
     partition).
  4. In-image ostree gate (the 8c rehearsal, now running the
     production repo-less path): the image's own ostree `fsck`/`log`/
     `ls` validate the exact commit the pipeline ships, `/usr/etc`
     included.
  5. Regression (env-gated, the TestXAttrDiff precedent):
     fedora-bootc:45 built with the pre-8d code and with 8d —
     **93,885 paths identical** (content, xattrs, modes, ownership,
     symlink targets; only the random rootfs UUID differs, normalized
     away). The repo-backed path is untouched.
  6. Boot (QEMU, HVF, arm64): boots to the login prompt with SELinux
     **enforcing** (`getenforce` inside the guest), `systemctl
     is-system-running` returns **running** — zero failed units — and
     the k3s stretch gate is **exceeded**: the node reports
     `Ready control-plane` (`kubectl get nodes` works inside the
     guest). The 7 audit denials are all from the image's own
     `coreos-sshd-gen` generator running in the policy's permissive
     `systemd_generic_generator_t` domain — none on boot-critical
     paths, and identical on any install of this image (the 8b oracle
     proved our labels match the image's own matchpathcon).
- **The boot found a real upstream interaction, fixed for
  FCOS-family images.** The first ucore boots reached the login
  prompt but with 49 failed services: `/var` was read-only. Root
  cause: ucore ships `coreos-boot-mount-generator` (the Fedora
  CoreOS boot-partition machinery), and this tool's layout — like
  `bootc install to-disk` — keeps `/boot` on the root filesystem
  with no fstab entry. That generator and ostree 2026.x's own
  `boot_mount_generator` both claim `boot.mount` (systemd runs
  generators in parallel); the `EEXIST` from ostree's
  `GLNX_LINK_TMPFILE_NOREPLACE` aborts `ostree-system-generator`
  before `fstab_generator` runs, so `var.mount` is never generated
  and `/var` stays the composefs read-only directory (dbus-broker,
  logind, machined, k3s, ssh-host-keys, random-seed all fail). Two
  additions, both applied only when the image carries the generator
  (fedora-bootc and other plain bootc images are unaffected, and
  their output stays regression-identical):
  1. an `/etc/fstab` entry for `/boot`
     (`/sysroot/boot /boot none ro,bind 0 0`) written into the
     commit's `usr/etc` before labeling — the opt-out ostree's own
     source documents. It makes the CoreOS generator exit before
     creating its unit (removing its 90-second `LABEL=boot` device
     wait), and its bind is the same mount ostree's own boot.mount
     would create, so the unit the image's `RequiresMountsFor=/boot`
     consumers pull in mounts successfully (referencing the root
     device would fail: it is already mounted on /sysroot). No UUID
     in the entry — the synthesized commit stays deterministic.
  2. a `var.mount` unit shipped in the deployment
     (`/usr/lib/systemd/system/var.mount` +
     `local-fs.target.requires/var.mount`), mirroring the
     ostree generator's own output. The parallel-generator race
     makes the generator's boot.mount EEXIST nondeterministic; when
     the generator survives, its /run unit takes precedence with
     identical content, and when it aborts, the shipped unit mounts
     /var anyway. The canonical `loader -> loader.0` symlink layout
     is kept everywhere (rpm-ostree requires it:
     `bootc status`/`rpm-ostree` fail with "Not a symbolic link:
     boot/loader" without it).
- **Fail-without/pass-with discipline** (verified in a scratch
  worktree at the pre-8d commit `170d03c`): `undefined: Repoless`
  (backend), `undefined: buildRepolessStore` (pipeline), and the
  compilable subset fails at runtime with the pre-8d "ships no OSTree
  repository… not supported yet (Phase 8)" error.
- Bugs caught while wiring: the synthesized-object staging created
  shard directories twice (`ensureParents` already creates them —
  "path already exists"); the ucore tree-match test initially
  compared `/var` against the deployment instead of the stateroot.

### Phase 8c complete (2026-12-19)

**OSTree object synthesis** — `internal/ostree/synth.go` +
`gvariant_write.go`: deterministic, byte-exact encoders for every
bare-split-xattrs object, plus the whole-tree synthesis.

- **Encoders:** `SynthXattrsLink` (a(ayay), strcmp-sorted),
  `SynthDirMeta` ((uuu@a(ayay)), BE uid/gid/mode), `SynthDirTree`
  ((a(say)a(sayay)), insertion order), `SynthCommit`
  ((a{sv}aya(say)sstayay), packed members, 8-aligned timestamp,
  reverse-order tuple slots), `SynthFileChecksum` (the .file object
  name: length-prefixed "(uuuus@a(ayay))" header + content, with the
  mode word including type bits and the xattrs in the hash).
  `SynthesizeRepo` walks a labeled stage.Tree bottom-up and emits
  .file/.file-xattrs-link/.dirmeta/.dirtree/.commit objects
  (content-addressed dedup; one link per file even when empty, like
  the reference repository); `WriteRepo` lays out objects/, refs/,
  config (umask cleared so BSD/macOS symlinks read back 0777).
- **GVariant framing rules** were reverse-engineered from the GLib
  golden fixtures and the reference repository and are documented in
  gvariant_write.go: tuple members pack back to back (the commit's
  timestamp is the one 8-aligned member), tuple offset slots sit at
  the very end in REVERSE member order (slot 0 is the last byte),
  arrays of variable-size elements align each element to the element
  alignment (a{sv} entries to 8) and end with ASCENDING per-element
  end offsets, offsets share the smallest width that fits the
  container total (body + n*width — an off-by-one at the 256-byte
  boundary reproduced only 3 of 47,097 reference objects wrong, which
  is how the rule was pinned), and 'v' values serialize as child +
  NUL + type string.
- **Gates (all measured on real data):**
  1. Always-on golden tests: every encoder byte-exact against the
     GLib-generated fixtures, extended with file-header/checksum
     vectors (gen_golden.c now mirrors libostree's
     _ostree_file_header_new; regenerated in a Fedora container).
  2. Round-trip: SynthesizeRepo → WriteRepo → tar → LoadObjectStore →
     commit walk → the input tree reproduced exactly (modes, owners,
     xattrs, content, symlink targets); determinism (two runs, same
     commit checksum).
  3. Env-gated reference gate (`OSTREE_REF_TAR`): **47,097/47,097
     objects byte-exact** — all 61 dirmetas, 5,330 dirtrees, 38,353
     xattrs-links re-encode identically and all 38,353 file checksums
     match their object names.
  4. Env-gated dress rehearsal (`UCORE_IMAGE`): the real ucore image
     (141 layers) flattened (67,560 nodes), labeled (67,560/67,560
     matched, zero without), synthesized (103,828 objects, commit
     7562050863e4…) and validated by the image's own ostree 2026.4:
     `fsck` passes full content integrity, `log`/`ls` work.
- Bugs found by the gates (fixed): the 256-byte offset-width
  boundary; macOS symlink mode 0755 (umask); Go's os.FileMode bit
  layout silently dropping setuid (goFileMode helper); mode-0000
  objects (/etc/shadow) confused with unset metadata modes; missing
  Uid/Gid in the test tar headers; virtiofsd cannot read mode-0000
  objects, so the dress rehearsal streams the repo as an in-memory
  tar into the container.
- Tests: 11 encoder unit tests, 2 synthesis/round-trip tests, 2
  env-gated real-image gates. **Fail without 8c, pass with it —
  verified in a scratch worktree at the pre-8c commit (7513131):
  `undefined: SynthRepo`, `undefined: SynthDirMeta`,
  `undefined: ostree.SynthesizeRepo` (build failures across both
  packages).**

### Phase 8a/8b complete (2026-12-19)

Both spikes and both sub-phases are gated on the real ucore image
(`localhost/ucore:latest`, 141 manifest-referenced layer tars; the saved
archive stores each layer file twice, 282 files total).

**8a — container-filesystem staging: DONE.**
`internal/containerfs` flattens docker-save/OCI layer tars into a
`stage.Tree`: manifest order, OCI whiteouts (`.wh.<name>`,
`.wh..wh..opq`), the legacy overlayfs-upperdir whiteout form
(char device 0/0), hardlinks (content shared, dangling = error),
symlinks kept verbatim, type transitions across layers, PAX xattrs
(`SCHILY.xattr.*` raw, `LIBARCHIVE.xattr.*` base64 — the ucore image
ships 9 surviving `security.capability` xattrs), gzip layers, unsafe
paths rejected, device/fifo entries rejected. 17 unit tests plus the
env-gated podman-export oracle.

- **Oracle gate: 67,560 entries match `podman export` exactly** — every
  path, type, mode, uid/gid, symlink target and content sha256; zero
  missing, zero extra, zero differing.
- **Memory spike: heap 4.00 GiB, sys 4.86 GiB** for the real image
  (3.34 GiB surviving content, 11,162 dirs, 46,429 files, 9,970
  symlinks; 3,422 hardlink entries and 5 whiteouts + 1 opaque marker
  applied). Flatten takes 873 ms. **Decision: the naive in-RAM
  content model is fine; lazy content handles are not needed.**
- New `stage.Tree.Remove` (any node + subtree, missing = no-op) and
  `stage.Tree.RemoveChildren` (one pass) support the whiteout
  semantics.
- Tests: 22 flattener unit tests, 1 flatten-then-label integration
  test (synthetic layered image carrying its own policy — the 8d
  flow), plus the env-gated podman-export oracle. **Fail without the
  8a/8b changes, pass with them — verified in a scratch worktree at
  the pre-8a/8b commit (a3d711a): the stage tests fail to build
  (`tr.Remove undefined`), and the selinux/containerfs packages fail
  to build (`undefined: Labeler`, `undefined: FlattenWithStats`).**

**8b — SELinux labeling: DONE.** `internal/selinux` ports the
libselinux 3.11 `selabel_file` backend faithfully: entries from
file_contexts (input 0) + .homedirs (1) + .local (2), later
inputs/lines override; exact-literal entries win before regexes;
regexes are anchored `^(?:pattern)$` with dotall and scanned in
(input, line) descending order (last matching line wins); the type
column filters by file kind; `<<none>>` means no label; substitutions
from .subs then .subs_dist (chained once, first matching rule,
whole-component `*` wildcards, the "/" destination slash rule).
29 unit tests plus the env-gated matchpathcon oracle; the same
fail-without/pass-with verification as 8a applies (the package does
not exist at the pre-8a/8b commit).

- **Oracle gate: 67,560/67,560 paths match `matchpathcon` exactly**
  (4.25 s). The plan asked for ≥ 10,000 paths with zero mismatches;
  the gate covers the whole image, zero mismatches, so the documented
  permissive+autorelabel fallback is NOT needed.
- Key discovery: `matchpathcon` lstats every path, and the paths exist
  inside the image container, so the oracle is kind-aware
  (S_IFREG/S_IFDIR/S_IFLNK). The pipeline must pass each node's real
  kind to `Lookup` (it naturally has it); a mode-0 comparison produced
  25+ false mismatches before this was understood.
- The k3s labels flow from the image's own policy
  (`/usr/s?bin/k3s -- container_runtime_exec_t`), proving the
  "image's file_contexts is authoritative, no hardcoded labels" rule.

### Phase 8 scheduled (2026-12-19)

Repository-less bootc images are the next phase: images that ship no
OSTree repository and are installed by `bootc` from the container
filesystem itself. Scope: "Phase 8 — Repository-less bootc images" in
the Phases section.

Trigger: the real user image `localhost/ucore:latest` (k3s HCI
Containerfile on `ghcr.io/ublue-os/ucore-hci:stable`) — 282 layers, no
`sysroot/ostree/repo/config` in any layer, empty `sysroot`, dangling
`ostree` symlink. The tool's backend detection was also fixed
(2026-12-19): the composefs tools (`usr/bin/mount.composefs`) no
longer count as composefs artifacts, and repo-less images fail with
an actionable message instead of a misleading one. Building disks from
such images is the Phase 8 deliverable; everything else about the
pipeline (composefs emission, ESP, XFS/ext4, qcow2, gates) is reused
unchanged.

### Scope reduction executed (2026-12-18)

The tool now ships a single mode with no mode flags at all: the command
line is just `naedoko <image> <out.qcow2>`. The following
were removed:

- `internal/bootable/` (podman/BIB runner — the only `exec.Command` path)
- `internal/pipeline/run.go` (the default/CI appliance mode) and its
  callers; `e2e_test.go` now covers the offline path end to end
- `QCOW2Builder` and `EXT4Filesystem` (`internal/disk/diskfs_qcow2.go`,
  `diskfs_ext4.go` + tests) — superseded by `ext4_bare.go` + qcow2 writer
- `--bootable`, `--bootable-offline` and `--filesystem` CLI flags — there
  is nothing to select, so there is no flag to pass
- `docs/bootable-images.md`; all mode-split references in docs rewritten
- XFS/Btrfs stubs retained (see below); `splitPath`/`EnsurePath`/`Validate*` helpers deleted

### Scope reduction decision (2026-12-18)

The tool is reduced to a single mode: `--bootable-offline`.

Background: the migration phases made the offline mode portable and
self-contained. With that work complete (phases 1-5b) and with BIB
covering every other use case, the remaining modes have no users and
only add maintenance, security surface (`exec.Command` call sites) and
confusion.

Decision:

- `--bootable-offline` is the only supported mode. All other modes
  (default/CI mode, `--bootable`) are removed.
- The BIB reference image remains the parity oracle for verification;
  the tool does not call out to BIB at build time.
- Removal work is pending; it is executed after this review is
  addressed (see Phase 7 and the review document
  `docs/history/review-2026-12.md`). Until removal lands, the other modes are
  deprecated, not supported.
- Consequences: `internal/bootable` (podman/BIB runner) and the default
  CI mode (`internal/pipeline/run.go`) are slated for deletion, along
  with the `--bootable` and `--filesystem` CLI flags and the callers of
  `RunDefault`.
- **XFS/Btrfs are retained (2026-12-18 clarification).** The stub
  implementations in `internal/disk` (`diskfs_xfs.go`, `diskfs_btrfs.go`)
  and the `FilesystemType` plumbing are intentional placeholders for
  future implementation work, not dead code to remove. They already
  fail loudly on any real use (`Create` returns an error; the
  `QCOW2Builder` rejects non-ext4 selection up front with
  "filesystem type %q is not supported yet"). Nothing deletes them.
- **XFS/Btrfs implementation home (2026-12-18 decision).** The offline
  pipeline (`--bootable-offline`) gets a `--filesystem=ext4|xfs|btrfs`
  flag; ext4 stays the default (output parity with today's images).
  Real XFS/Btrfs root writers are implemented in `internal/disk` when
  the work starts. The existing stubs are the placeholder for that
  work and will be replaced by real on-disk implementations (not merely
  "filled in" — they are fake in-memory models). QCOW2Builder becomes
  caller-less with the removal of `RunDefault` and is removed with it;
  it is not the implementation path.
- The `tests/*.sh` shell tests are mode-agnostic binary smoke tests
  (`--help`, `--version`, `go test ./...`); nothing there is removed
  for the scope reduction.
- Documentation, README, usage text and CI matrix are updated in the
  same change as the code removal.

### Phase 6a — complete (2026-12-18)

Composefs-read backend (6a) implemented and verified.

Delivered:

- `internal/backend`: `Detect(layerPaths)` — scans layer tars for the
  repository config (`sysroot/ostree/repo/config`) and composefs
  artifacts (base name ending in `.cfs`/`.composefs`); plain and gzip
  tars; returns OSTree or Composefs (or an error).
- `internal/composefs`: `BuildTree(image, resolve, prefix)` — builds a
  stage.Tree from a composefs EROFS image using upstream's read-only
  `filesystem/erofs` for structure + a self-contained ibody/shared
  xattr parser (upstream exposes no xattr getter). Regular files carry
  content from the backing store (redirect xattrs); directories/
  symlinks/files carry mode/uid/gid/selinux from the EROFS metadata;
  composefs-specific `trusted.overlay.*` xattrs are dropped for classic
  output. Colored by the 6b fixture style (inline xattrs worked out by
  hand from the reference `.ostree.cfs`).
- `internal/composefs/artifact.go`: `FindArtifact` locates and extracts
  the `.ostree.cfs` from layers.
- Pipeline: backend detection after image resolution; classic path
  unchanged; composefs path builds the deployment from the EROFS image
  against the staged repository objects (the repo is staged with a
  narrowed filter — `sysroot/ostree/repo/` only; arbitrary content
  elsewhere under sysroot/ostree no longer staged, fixing stray
  `.ostree.cfs` leaking into the output).
- `internal/testutil/composefsfx`: fixture EROFS builder used by tests.
- Tests: backend detection (7 cases), EROFS tree build (content from
  backing, modes, xattrs, symlinks, missing-backing error, garbage
  rejection), and a full integration gate — a synthetic composefs-input
  image builds end-to-end and its deployment subtree is identical to
  the classic build's (paths, contents, modes, uid/gid, xattrs,
  symlinks).
- All existing tests pass unchanged; the classic path is untouched.

Limits (documented, not hidden):

- No real-world composefs-input image exists to test against; the
  fixture proves the semantic end to end but the real artifact
  (`.ostree.cfs` with shared xattrs from `mkfs.erofs -E sharedxattrs`)
  is validated only by the unit xattr parser, not by a boot test yet.
  A boot test of a composefs-input build remains a manual gate.
- 6b (composefs WRITE output) is not implemented; output is always
  classic OSTree until 6b lands.

### Phase 6b — complete (2026-12-18)

Composefs WRITE path (6b) implemented and verified in-tree; real-boot
verification remains a manual gate.

Delivered:

- `internal/composefs/emit.go` — `EmitImage(tree, prefix)`: emits
  `.ostree.cfs` (EROFS) from the deployment subtree. Format mirrors the
  BIB reference artifact: CHUNK_BASED regular files with
  `EROFS_NULL_ADDR` chunk arrays (4 bytes per 4096-byte chunk) and
  `trusted.overlay.redirect` (repo-object path) + empty
  `trusted.overlay.metacopy`; FLAT_INLINE/FLAT_PLAIN directories
  (multi-block, bytewise-sorted entries, `.`/`..` present); FLAT_INLINE
  symlinks; inline ibody xattrs only (no shared area, no
  XATTR_FILTER bitmap, feature_compat = MTIME); all mtimes epoch 0;
  uid/gid limited to 16-bit. The image carries the 256 overlayfs
  whiteouts (`00`–`ff`) at its root — the backing layer is the
  repository's `objects/` directory, whose shard directories would
  otherwise leak into `/` — and `trusted.overlay.opaque` on the root
  directory. `.ostree.cfs` is added next to the classic checkout
  (mode 0644, `system_u:object_r:system_conf_t:s0`); the deployment
  remains functional without composefs (fallback) exactly as BIB
  produces both.
- `internal/composefs/erofs.go` — `Parse`/`Validate`: kernel-rule
  decoder + structural verifier (inode/dirent/ibody/chunk checks);
  used by EmitImage as a build-time self-check and by the integration
  tests. Any violation fails the build, never ships a broken image.
- ext4 superblock sets the read-only-compatible VERITY feature
  (0x8000) at format time (a local change in the vendored tree's patchset)
  so ostree can fs-verity-enable `.ostree.cfs` at boot.
- BLS command line no longer passes `ostree.prepare-root.composefs=0`;
  it matches the reference image (`root=UUID=… rw ostree=/ostree/boot.0/default/…`).
  Engagement is governed by the initrd's `prepare-root.conf` (Fedora
  default enables it).
- Tests (fail without the 6b changes, pass with them — verified in a
  scratch tree against the pre-6b state): unit tests for the emitter
  (structure, chunk math, symlinks, xattrs pass-through, whiteout
  presence/shape, root opaque marker, determinism, block-crossing
  packing, malformed inputs rejected) and integration tests (build
  emits `.ostree.cfs`; it mirrors the deployment — paths, modes,
  ownership, SELinux, symlink targets, sizes; every redirect references
  a repository object present in the image and matches the content
  sha256; BLS engages composefs; ext4 carries the VERITY bit).
- All pre-existing tests pass; the classic path behavior is unchanged
  apart from the emitted artifact.

Known limits (documented, not hidden):

- The boot gate has been run and passed on the real Fedora 45 bootc
  image (2026-12-18): the system boots to `fedora login:` with the line
  `erofs (device 0:39): mounted with root inode @ nid 128.` in the
  console log, kernel command line free of the composefs escape hatch
  (`ostree.prepare-root.composefs=0`), SELinux enforcing. The first
  attempt failed with `ostree-prepare-root: Failed to mount composefs:
  composefs: failed to mount: Invalid argument` — diagnosed as the
  missing 32-byte composefs header libcomposefs requires at offset 0;
  fixed and re-verified. ostree silently falls back to the classic
  deployment if composefs setup fails, so boot-to-login alone is not
  proof of engagement; the boot log line is the positive signal and is
  required as the gate.
- fs-verity digests are not computed. At boot with the Fedora default
  (`composefs.enabled=yes`), mounting succeeded without fs-verity on
  the objects; `composefs.enabled=verity` would require digests and is
  not supported by this output.
- No real-world composefs-input image was consumed by this change; the
  write path output is verified by the kernel-rule parser, by the
  mirror-image integration tests, and by a real boot of the emitted
  image (see above).
- The ext4 VERITY bit is set on all images (harmless on classic
  deployments; required for the composefs path).

### Phase 6c — XFS root filesystem (complete 2026-12-18)

XFS/Btrfs root filesystems were promoted from future work to Phase 6c
(after 6b). The decision gate resolved to **XFS only**: `internal/disk`
gained a pure-Go XFS (v5) writer behind `--filesystem=xfs`; Btrfs was
descoped for this session and `--filesystem=btrfs` fails loudly with a
pointer to the descope note. ext4 remains the default. The gate is a
QEMU boot of the real Fedora 45 bootc image to `fedora login:` with
SELinux enforcing (same bar as the BIB reference image), plus
`xfs_repair -n` and Go-reader verification of the on-disk structures.
See the Phase 6c completion entry below for what it took.

### Phase 6c completion report (2026-12-18)

The pure-Go XFS writer boots the real Fedora 45 bootc image to
`fedora login:` with SELinux enforcing (`audit: type=1404 ...
enforcing=1`), zero kernel XFS errors, machine-id initialized, and the
`serial-getty@ttyAMA0` login service alive. `xfs_repair -n` is clean
(only the benign "Would format log to cycle 3" note; the "bad attribute
format 0" warnings are gone). The reference image (`ref-root.img`,
bare `mkfs.xfs` XFS root, BIB output) served as the format oracle
throughout. All Go tests pass; the pipeline integration test builds a
bootable XFS image from a synthetic tree.

Three on-disk format bugs were found and fixed while bringing the boot
gate up; two of them were only diagnosable by booting:

1. **cntbt records field-swapped** (`xfs_write.go`): the cntbt leaf
   stored `{blockcount, startblock}` while the on-disk
   `xfs_alloc_rec` is always `{ar_startblock, ar_blockcount}`; only
   the cntbt key ordering (by length) differs from the bnobt. The
   kernel's cntbt lookup then picked a non-existent candidate extent
   and `xfs_alloc_fixup_trees` line 628 (`i != 1` on the bnobt
   re-lookup) returned `-EFSCORRUPTED` on every write allocation.
   Fixed to store identical bytes in both trees; the verifier now
   asserts cntbt == bnobt as multisets, in (length, startblock)
   leaf order. This was the cause of the boot-blocking
   write-allocation failure (machine-id, bootc file creation).
2. **inobt leaves not sibling-linked** (`xfs_write.go`): AG 0 has
   multiple inobt leaves (4) and they all declared
   `Leftsib=Rightsib=NULL`. The kernel's `xfs_btree_increment` rides
   `rightsib` across leaf boundaries, so the free-chunk scan hit the
   end of leaf 0 while chunks with free inodes lived in later leaves
   and returned EFSCORRUPTED from `xfs_ialloc.c:1324` on any inode
   allocation that crossed a leaf (machine-id, journald, ostree).
   Fixed to build the sibling chain (verified against the reference:
   `fs/xfs` `xfs_btree_increment`). The verifier now walks the whole
   inobt (root keys vs leaf first records, sibling chain, mask
   popcount vs freecount, tree-wide ascending startino) instead of
   the single-leaf special case.
3. **no-attribute inodes written with `di_aformat = 0`**
   (`xfs_inode.go`): mkfs.xfs always records the attribute area as
   EXTENTS (`aformat = 2`) when there are no attributes; `aformat = 0`
   made `xfs_repair` flag every no-attribute inode ("bad attribute
   format 0"). Fixed to `xfsFmtExtents` when the attribute area is absent;
   the real-image `xfs_repair -n` output is now free of these
   warnings.

Two false alarms were chased and cleared:

- The "only seen by one free space btree" repair warnings for AGs 1–3
  are fully explained by bug 1 (swapped cntbt records made repair
  account the wrong extents). The impossible `agi.Count = 61120` seen
  in one extraction was an artifact of the harness (bug 1's writer was
  fine; a guest-flushed stale AGI sector had overwritten the fresh
  image — see the build-xfs15 note below), not by the writer.
- A build (`build-xfs15`) poisoned itself by truncating and rewriting
  the qcow2 while a QEMU guest still had it open read-write; the
  guest's flushed stale AGF/AGI sectors landed on the fresh image.
  Rebuilt with the VM stopped; never rewrite a qcow2 with a guest
  attached. `qemu-img check` is clean.

Harness lessons (recorded so the gate stays honest): boot with
`-nographic` to serial; kill the VM before extracting the root
partition (`qemu-img convert -O raw`, take partition 2 via the GPT);
verify with the Go reader plus in-podman `xfs_repair -n`; boot again
and grep the console log for `fedora login:`, `enforcing=1` and zero
`Internal error`/`Corruption` lines. The stale QEMU holding the image
lock blocks `qemu-img convert` — check `lsof` first.

Scope outcome: XFS delivered; Btrfs descoped (fails loudly with a
pointer to the note); composefs/ext4 paths unchanged. Phase 7 (Windows
Tier 1 CI, LF pinning, CONTRIBUTING, CHANGELOG) remains.

### Vendored-tree restructure and code hygiene (2026-12-18)

The vendored go-diskfs tree now sits on a verifiable patch series, and
the misplaced code identified by the review was fixed.

Vendored tree:

- third_party/go-diskfs is byte-identical to upstream v1.9.6 plus
  `third_party/patches/go-diskfs/` (6 ordered patches):
  `00-test-fixtures` (make the upstream suite runnable against
  regenerated fixtures, plus `buildimg-nodocker.sh` — podman/docker,
  no mount, no privileges), `01-inode-geometry` (512-byte inodes,
  i_extra_isize=32, consistent round-trip), `02-ibody-xattrs`,
  `03-lost-found`, `04-link`, `05-zero-mtimes` (local-only).
- Upstream's full test suite is restored. Fixtures are regenerated by
  `buildimg-nodocker.sh` (no privileged mount; upstream's buildimg.sh
  needs one). Four local-only failures are environmental (tests exec
  `e2fsck`/`debugfs`, absent on macOS); `hack/test-go-diskfs.sh` skips
  exactly those, CI installs e2fsprogs and runs everything.
- `hack/verify-go-diskfs.sh` (byte-compare vs upstream+patchset; run in
  CI), `hack/refresh-go-diskfs.sh` (rebuild from a tag), `hack/test-go-diskfs.sh`.
- A document beside the vendored tree (preserved in git history) records
  the delta, the on-disk ibody
  format, fixture regeneration, rebase procedure and the upstream PR plan.
- The vendored tree was stale vs upstream: upstream v1.9.6 ships a read-only EROFS
  implementation — recorded in Phase 6 spike notes; Phase 6a will use it.

Internal packages:

- `ParseManifest` (OCI/docker-save manifest) moved from `internal/ostree`
  to `internal/image`; `internal/image` no longer imports OSTree code.
- The OSTree-specific tree materialization (`BuildFromCommit`,
  `xattrsCache`) moved from `internal/stage` to `internal/pipeline`
  (`offline_materialize.go`); `internal/stage` is OSTree-independent.
- `internal/stage` gained `SetRootAttributes` (applies commit root
  dirmeta onto the fresh root); used by the materializer.
- Dead public API removed from `internal/ostree/real_objects.go`
  (`ChildSHA256Hex`, `MetadataChild`, `ParseCommitMetadata`).
- Package docs updated (ostree, disk).

### Phase 6 spike outcome (2026-12-18, decision-complete)

Investigation into composefs feasibility, before writing Phase 6 tests.

Key findings:

- `github.com/diskfs/go-diskfs` v1.9.6 (already vendored) ships a
  **read-only EROFS implementation** (`filesystem/erofs`). Phase 6a
  should build on it instead of writing a parser from scratch.
  Composefs input → classic OSTree output becomes: read the EROFS
  artifact with upstream's code, walk it, yield the same `*stage.Tree`,
  then the existing pipeline applies unchanged.
- No upstream Go EROFS **writer** exists. Phase 6b still needs a
  minimal emitter.
- The reference image's `.ostree.cfs` was decoded: EROFS with
  `feature_compat = MTIME | XATTR_FILTER`, compact/extended inodes,
  regular files as `EROFS_INODE_CHUNK_BASED` with a single
  `startblk = 0xffffffff` (EROFS_NULL_ADDR) chunk per 2 MB, xattrs
  `trusted.overlay.redirect` (absolute basedir-relative path into the
  repo objects directory), `trusted.overlay.metacopy` (empty), plus
  `security.selinux`. Symlinks and small directories are
  `FLAT_INLINE`; other directories have flat dir blocks; directory
  entries are lexicographically sorted.
- ostree-prepare-root uses the composefs path when the deployment has
  `.ostree.cfs` AND the file can be fs-verity enabled at boot. ext4
  needs the read-only-compatible feature bit
  `EXT4_FEATURE_RO_COMPAT_VERITY = 0x8000` in its superblock — the
  vendored tree can set this bit at format time.
- ostree silently falls back to the classic hardlink deployment if any
  composefs step fails, so boot-to-login alone cannot distinguish
  "composefs engaged" from "fallback engaged". HOWEVER, the reference
  image's boot log (`bibb boot.log`, XFS root, ostree-prepare-root.service)
  shows the positive signal: the kernel prints
  `[   20.799767] erofs (device 0:39): mounted with root inode @ nid 36.`
  during ostree-prepare-root. If composefs engages on our build, the
  console log will show the same `erofs (device ...): mounted with root
  inode` line; if it falls back, the line is absent. Phase 6b boot gate:
  boot-to-login AND grep the console log for that erofs line. The
  remaining ambiguity (prepare-root fails -> fallback -> still boots) is
  mitigated by additionally failing the build if the erofs line is absent
  when a composefs deployment was emitted — documented, not hidden.
- Boot artifact status in the input image: the classic input carries
  no EROFS artifacts; composefs is decided at install time. The
  Detect() rule for composefs inputs (presence of `*.composefs` /
  `rootfs.composefs`) has no real-world image to test against yet; the
  fixture is synthesized by the Phase 6b emitter.
- fs-verity cannot be enabled from an unprivileged, mount-free
  builder. The emitted deployment can only become a composefs mount at
  boot if ostree's `FS_IOC_ENABLE_VERITY` succeeds at boot time, which
  is why the ext4 ro_compat bit is required. Whether ostree accepts
  the emitted image is verified by the boot test, with the caveat
  above.

Phase 6 scope is confirmed as 6a + 6b with the 6b spike complete;
tests are written next.

### Phase planning amendment (2026-12-18)

Two shortcomings from the Phase 2 review were placed by measurement, not
by intuition:

- **Mtime policy settled by measurement:** the BIB reference image carries
  every file at the Unix epoch (`1969-12-31 19:00:00`), ostree's
  reproducible-build convention → Phase 5b zeroes all mtimes.
- **Repository contents settled by measurement:** the BIB reference ships
  only the commit closure (~33.6k `.file` objects, ~5.4k `.dirtree`,
  62 `.dirmeta`, 66 commits — including the container wrapper commit), and
  **no `.file-xattrs-link` objects**; our image carried the full repo
  (~76k files + 76k links + ~10.7k trees).
- **Hardlink parity already done (Phase 3a):** 33,629 shared inodes.
- Placement decision: one new phase — **Phase 5 — Output parity with the
  BIB reference** (5a prune to closure, 5b zero mtimes) — inserted before
  composefs, because composefs (Phase 6) will reuse the same closure
  computation and mtime policy, and is the risky multi-day piece that
  should not land on a known-imperfect classic-OSTree output. Windows
  Tier 1 moves to Phase 7. External-tool removal is recorded as complete
  (remaining bits folded into Phase 7).
- Total effort ~15–23 days.

### Phase 1 — complete (2026-12-17)

Module re-rooted and layout normalized; behavior unchanged (mechanical
move + package renames + import rewrites).

Done:

- Root `go.mod` created: `module github.com/alebcay/naedoko` (same deps,
  `go 1.25.0`); stale `cmd/ostree/go.mod`/`go.sum` and the committed
  `naedoko` binary deleted; `go.mod`/`go.sum` regenerated.
  Package renames: `filesystem` → `internal/disk`, `parser` → `internal/ostree`
  (singular, no stutter), `internal/{golden,gvfixtures}` merged under
  `internal/testutil/`, shared e2e image fixtures under
  `internal/testutil/imagefixtures/`.
- `cmd/naedoko/main.go` — thin (calls `cli.Run`);
  `internal/cli/cli.go` — flags/dispatch/usage/`Version` (`0.3.0-dev`,
  `defaultBootable*` consts, `parseDiskSize` kept here);
  `internal/pipeline/run.go` — `RunDefault` (was `run`);
  `internal/ostree/select.go` — `SelectCommit` (was `selectCommit`);
  Empty `cmd/ostree/` tree removed.
  Commit-related tests moved: `internal/ostree/select_test.go`;
  `TestParseArgs` → `internal/cli/cli_test.go`; `TestParseDiskSize` →
  `internal/cli/cli_test.go`; image-fixture round-trip stays in
  `internal/ostree/select_test.go`.
- Imports rewritten to `github.com/alebcay/naedoko/internal/...`;
  entry points exported (`cli.Run`, `pipeline.RunDefault`,
  `pipeline.RunOfflineBootable`, `pipeline.RunOfflineBootableWorker`,
  `bootable.RunBootable`, `image.ResolveImage` + `Extraction.Close` with
  exported `LayerPaths`/`ConfigJSON`/`ManifestSHA256`, `esp.BuildESP`,
  `esp.WriteFAT32Image`); test helpers `BuildLayerTar` etc. shared via
  `internal/testutil/imagefixtures`.
- Hygiene files updated: `.gitignore`, `Makefile` (root build/test,
  `VERSION := 0.3.0-dev`), `.github/workflows/ci.yml` (root build/test, bare
  `gofmt`/`go vet`), `README.md`, `CONTRIBUTING.md` (new tree, release step
  → `internal/cli/cli.go`), `CHANGELOG.md` (reorganization note),
  `bin/README.md`, `docs/code-layout.md` (replaces
  `cmd/ostree/README.md`), `tests/test_{basic,ci}.sh`, `docs/` path references
  (`grep -rn "cmd/ostree"` is now clean).
- **Gate:** `go build ./...`, `go vet ./...`, `gofmt -l .` (clean),
  `go test ./...` — all green (12 packages). `--bootable-offline` behavior
  unchanged.

Known deviations from the plan sketch:

- One `internal/disk` package instead of separate `internal/ext4` +
  `internal/qcow2` (qcow2 writer depends on ext4 internals).
- `internal/testutil/{golden,gvfixtures,imagefixtures}` kept as
  subdirectories rather than a single flat `testutil`.

### Phase 2 — complete (2026-12-17)

`internal/stage` (in-memory tree) + pipeline rebuilt to run entirely in
memory; no ostree checkout, no unshare/userns, no mke2fs, no debugfs and no
host staging tree anywhere in the flow. The image builds on macOS (and any
platform, same as Linux).

Delivered:

- `internal/stage`: byte-keyed tree (`Node`, `Type`, xattrs, `ObjectHash`),
  added `Upsert*` methods for docker layer semantics (last-writer-wins);
  `BuildFromCommit` walks a commit into a tree with modes/uid/gid/xattrs
  (dirs from dirmeta, files from `.file` tar headers, file xattrs from
  same-named `.file-xattrs-link` objects — verified against the real repo
  on the podman machine); `CloneSubtree`/`MoveSubtree` for the /etc seed and
  the stateroot /var split; `HardlinkGroups()` recorded (grouped by
  `.file` hash + mode/uid/gid/xattrs tuple) but not emitted — go-diskfs
  ext4 has no `Link()` (nlink=1, matching the current mkfs-based image).
- `internal/disk`: `FileEXT4Image` — bare ext4 written into a sparse file
  at exactly the partition size with `Params{UUID, VolumeName:"root"}`;
  deterministic write order (parents before children); setuid/setgid/sticky
  round-trip via `unixFileMode` (go-diskfs Chmod reads `ModeSetuid`-style
  high bits, not 0o4000); `Xattrs` carried on `FileEntry` but not written to
  ext4 yet (Phase 3).
- `internal/esp`: `BuildESP` now takes a pre-collected EFI payload map;
  the pipeline collects it from the tree (works on any platform).
- `internal/pipeline`: `RunOfflineBootable` resolves the image, builds the
  sysroot tree in one process (repository objects, deployment checkout,
  /etc seed, stateroot var split, kernel sync incl. dtb, BLS/grub2 entries,
  OSTree boot symlinks, repo ref, `.origin`, `.bootc-aleph.json`, bootc
  storage skeleton, static SELinux skeleton labels), builds the ESP, writes
  the bare ext4 root, assembles GPT and converts to qcow2. No unshare, no
  subuid/subgid check, no external binaries.
- Integration test (`internal/pipeline/offline_build_test.go`) builds a
  fully synthetic bootc image (GVariant objects via gvfixtures, byte-exact
  layout from the golden fixtures) and verifies the GPT layout, the bare
  ext4 root read back via go-diskfs: kernel sync, BLS entry, deployment
  modes/owners, /etc seed, stateroot split, repo refs, origin, aleph,
  symlinks, setuid round-trip.
- Test fixtures: `internal/testutil/imagefixtures/bootc.go` renders the
  synthetic image; golden `XattrsLinkATxtHash = FileHashATxt` (the real
  bare-split-xattrs convention — the fixture previously named the link by
  its own hash, hiding a lookup bug).

Verification (real Fedora 45 image, macOS host, podman machine for
mnt/diff):

- Build (2 GB tar, ~140,544 entries, ~130k xattrs staged) in ~1:30.
- `qemu-img check`: no errors.
- Byte-diff vs the previous verified image (all paths: type, mode, uid,
  gid, content sha256, symlink targets): the only remaining differences
  are (a) first-boot artifacts present in the old (previously booted)
  image and absent by design in a fresh image (ssh host keys, machine-id,
  .updated stamps, bootupd-state, var/cache/*, lost+found) and (b) per-build
  random UUIDs in bootuuid.cfg / ostree-0.conf. On everything else the new
  image matches or beats the old one — ownership (sssd 993/polkit 998),
  setuid (4111), sticky (1777), shadow mode 0, grub2 configs 0600, deploy
  root 755, var/lib/rpm-state 775 all match the genuine BIB-built
  reference image, which the old tool got wrong.
- Boot smoke test (QEMU, hvf): EDK2 → GRUB2 → kernel → initramfs →
  ostree preparation-root → systemd starts; fails only at "set SELinux
  security context ... Permission denied" — exactly the missing xattrs
  (Phase 3, not Phase 2's scope).
- Bug fixes found by verification: `.origin` path doubled (`.0.0.origin`);
  setuid/sticky silently dropped by `os.FileMode(uint32)` → go-diskfs
  `Chmod` (new `unixFileMode` helper used by the appliance path too);
  layers repeating `sysroot/ostree/repo/` entries required last-writer-wins
  upsert in stage; golden fixture's xattrs-link naming fixed to the real
  convention.
- `only in new` is empty; `only in old` is 100% first-boot artifacts.

### Phase 3 — complete (2026-12-18)

SELinux contexts and xattrs are now written into the ext4 image at file
creation time; the image boots to `fedora login:` in QEMU with SELinux
enforcing.

Delivered:

- Vendored go-diskfs tree (`third_party/go-diskfs/`): upstream v1.9.6,
  `go mod edit -replace`, only needed packages (~1 MB, no testdata/tests).
  Delta: 512-byte inodes (`DefaultInodeSize`), `i_extra_isize=32`
  (frees the ibody region), ibody xattr serialization in `toBytes`
  (magic `0xEA020000`, entries after the magic growing up, values at the
  end of the inode growing down, `e_value_offs` relative to the first
  entry, `e_hash=0` as the kernel/e2fsck require, name indices per the
  kernel mapping), ibody population in `inodeFromBytes` (xattrs survive
  every read-modify-write round trip through `writeInode`, including
  Chmod/Chown), new public method `FileSystem.SetXattrs`.
- `internal/disk`: `FileEXT4Image` applies xattrs per file, directory,
  symlink, and the root inode (inode 2; `SetXattrs` handles `/` via the
  reserved root inode because io/fs cannot address it).
- Verification: synthetic-image integration tests assert xattrs
  byte-exactly (SELinux + capability, incl. on the root inode, symlinks,
  and after Chmod/Chown round trips). Against the real Fedora 45 image:
  `qemu-img check` clean, `e2fsck -n` clean, boots to `fedora login:` in
  QEMU (HVF, arm64) with SELinux enforcing; deployment tree is
  byte-identical to the previously verified image; repo-object labels now
  match the BIB reference (`system_conf_t` on `.dirtree`/`.dirmeta`/`.commit`;
  committed contexts on `.file` payload objects and `.file-xattrs-link`
  objects — the old build left those `user_tmp_t`). Only remaining
  differences vs the old verified image are the old image's broken repo
  labels (we are strictly closer to the reference) and the two first-boot
  directories.
- Manual byte-compare gate (`internal/pipeline/manual_xattrdiff_test.go`):
  compares every xattr between the previously verified image and a fresh
  build; passes with the expected-difference allowlist. Requires
  PHASE3_OLD_RAW/PHASE3_NEW_RAW; skips otherwise (never runs in CI).
- Bugs found by verification and fixed: `.file-xattrs-link` and symlink
  repo objects were silently skipped by `attachRepoObjectXattrs` (all
  38,353 reach the image now with the committed contexts — the old tool
  never labeled them and the staging leak had them `user_tmp_t`);
  repo metadata objects (`.dirtree`/`.dirmeta`/`.commit`) were unlabeled
  (now `system_conf_t`, matching the reference); a stale-mount red
  herring during verification (correct image appeared broken until read
  via debugfs).
- `ostree`, `mke2fs`, `debugfs`, `unshare`, subuid/subgid: zero references
  in the build; the tool is a pure Go program.

### Phase 3a — complete (2026-12-18)

Follow-up from the phase 2 review: the vendored tree made the two
ext4-bound shortcomings tractable.

Delivered:

- `fs.Link` implemented in the vendored tree (hard link to an existing inode;
  rejects directories; increments nlink and updates the inode checksum).
  The bare ext4 writer emits grouped paths sharing a `.file` object hash
  as hard links into the repository instead of duplicated bytes.
- Deployment payload is now a hard link into the repository: 33,629
  shared inodes (exactly the reference image's reachable payload count;
  previously ~2 GB of duplicated content, `nlink=1` everywhere).
- ext4 images created by the tool include the conventional `lost+found`
  directory (mode 0700, root:root), per mkfs.
- Verification: new disk-level tests (shared inodes, nlink ≥ 2, group
  validation, lost+found presence) plus an integration assertion that the
  deployment `/usr/bin/bash` shares an inode with its repo object;
  `qemu-img check` and `e2fsck -n` clean (including with shared inodes);
  image boots to `fedora login:` in QEMU with SELinux enforcing; xattr
  byte-diff against the previously verified image is unchanged
  (deployment tree identical; only the known old-image label
  differences).
- Effect: allocated content 44.43% → 20.82%; build ~80 s → ~40 s.

Not addressed (pipeline decisions, not bound to the vendored tree): repo object pruning
to the commit closure (BIB ships ~44k files vs our ~76k, plus 76k
xattrs-link objects), file mtimes from build time instead of the commit.

### Phase 5a — complete (2026-12-18)

Repository pruned to the commit's closure.

Delivered:

- `internal/ostree/closure.go`: `CollectClosure` computes the transitive
  closure (commit → dirtree → dirmeta → file) over every commit in the
  repository (union of closures — keeps wrapper and payload commits in
  multi-commit images).
- `stageRepositoryFromLayers` writes only closure objects. The
  `.file-xattrs-link` objects are never written: the repository is
  `mode=bare`, so the xattrs sit on the `.file` objects themselves
  (attached at staging time by `attachRepoObjectXattrs`), and a booted
  system never reads the links. Empty shard
  directories after pruning are removed (`stage.Delete`, empty
  directories only).
- `internal/testutil/imagefixtures`: `ExtraObjects` plants unreachable
  objects for verification.
- Tests (written first, all failed before implementation):
  closure kept in full (synthetic single-commit repo), unreachable
  objects dropped, `.file-xattrs-link` never shipped (this gate was
  reversed by Task 9 of the machine-identity plan, 2026-12-21: the
  links of kept `.file` objects now ship, and only unreachable ones are
  dropped), image-level check
  that unreachable objects don't land in the output and the reachable
  commit payload survives.
- Real Fedora 45 image verification: build 34 s; object inventory via Go
  reader: exactly 43,745 objects (38,353 payload, 5,330 dirtrees, 61
  dirmetas, 1 commit), zero xattrs-link objects; XAttrDiff: deployment
  byte-identical; boots to `fedora login:` in QEMU; `qemu-img check`
  clean; `e2fsck -n` clean; image alloc 20.38%.
- Note on fsck: the source image is a partial clone (ostree
  `commitpartial` semantics — some referenced objects are intentionally
  absent; nothing in the deployment references them). fsck on read-only
  mounts therefore fails by design on any build from this source — old
  images included; it is not a regression gate. Repository completeness
  is verified by walking the commit closure in Go (all objects parse;
  deployment byte-identical) plus the boot test.
- Stale VM mounts and a damaged scratch raw kept confusing mount-level
  verification; the authoritative checks are now the Go-reader gates.

### Phase 5b — complete (2026-12-18)

Zero mtimes.

Delivered:

- Inode creation paths in the vendored go-diskfs tree use `time.Unix(0, 0)`
  (symlinks, extent-allocated files, journal inode, non-extent files) —
  zero is applied at creation, not by a later Chtimes pass, so nothing can
  forget it.
- New manual-gate test `TestRealImageAllTimesZero` (env-gated on
  PHASE5B_IMAGE): sweeps every inode in the built image and asserts mtime,
  atime, ctime and btime are the epoch (102,191 entries checked: 0 bad).
- Synthetic integration test asserts the same over the fixture image;
  unit test `TestEXT4ImageAllTimesZero` covers dirs, symlinks and xattrs.
- Real image: qemu-img check clean; deployment byte-identical to the
  pre-5b build (xattr gate); boots to `fedora login:`; allocation 20.38%.
- FAT32/ESP note: epoch 0 is not representable in DOS date/time, and the
  ESP was out of scope — the gate covers the ext4 root.

### Phases 6–7 — complete (2026-12-18)

Phase 7 done 2026-12-18 (Windows Tier 1 CI shipped; see the Phase 7
section). Phase 6c done same day (see the "Phase 6c completion
report"). All phases 1–7 complete; 0.3.0 cut.

## Decisions locked in

- **One offline path.** No dual mode, no `debugfs`/`mke2fs` fallback kept
  alive after migration; the portable path replaces them. During development
  the previous Linux-only build serves as the *test oracle* only.
- **`--bootable-offline` is the only mode.** All other modes are removed
  (scope reduction recorded 2026-12-18; code removal pending). The
  reference BIB image is only a verification oracle; BIB is never
  invoked by the tool.
- **Module path:** `github.com/alebcay/naedoko` (tentative; may be renamed
  later).
- **Integration tests stay in shell** (`tests/*.sh`); **unit tests stay in
  Go** (`*_test.go`). No shell wrappers around unit tests.
- **Windows support: Tier 1** — `go build ./... && go test ./...` on a
  `windows-latest` runner. No Windows boot test; Linux CI remains the
  boot-verification authority. Host-FS-dependent Go tests are forbidden
  (memory backends only); `.gitattributes` pins LF line endings.
- **Composefs support (Phase 6):** fully in scope, both halves. Output is
  input-faithful: classic OSTree input → classic OSTree output; composefs
  input → composefs output. Not scoped down lightly; see Phase 6.
- **Classic OSTree remains the default** output for classic-OSTree input.

## Current state (as of this plan)

`--bootable-offline` works on Linux only, and only with Linux tooling:
`ostree checkout`, `mke2fs -d`, `debugfs` EA injection, `unshare` user magic,
subuid/subgid requirements. The image builds and boots to `fedora login:`.

The Go codebase already has, in usable form:

- a pure-Go OSTree object-store parser (bare-split-xattrs),
- GPT writer, FAT32 ESP writer, sparse qcow2 writer,
- ext4 image writer (via go-diskfs), read-back tested,
- in-memory test backends (no host filesystem needed for tests).

## Target layout

```
naedoko/
├── go.mod                          module github.com/alebcay/naedoko
├── cmd/naedoko/main.go — thin: flags → dispatch
├── internal/
│   ├── cli/        — flags, dispatch, usage (was package main)
│   ├── image/      — resolveImage, docker-archive/OCI handling
│   ├── ostree/     — ObjectStore, GVariant, commit/dirtree/dirmeta/xattrs, walker
│   ├── stage/      — in-memory FS tree (files/dirs/symlinks/xattrs, hardlinks by object hash)
│   ├── disk/       — ext4 bare writer, sparse qcow2 writer, GPT helpers
│   ├── esp/        — FAT32 ESP writer + ESP assembly (shim/GRUB2 from image + generated configs)
│   ├── pipeline/   — offline bootable orchestration
│   └── testutil/   — golden fixtures, helpers (was internal/golden, internal/gvfixtures)
├── tests/          — shell integration tests (paths updated for new layout)
├── docs/
└── .github/workflows/ci.yml
```

Idiomatic Go: short lowercase package names, no `_`, no stutter
(`disk.Image`, not `disk.DiskImage`), `internal/` because this is an
application, not a library.

## Phases

### Phase 1 — Re-root module, normalize layout (1–2 days, low risk)

1. Root `go.mod`: `module github.com/alebcay/naedoko`; delete `cmd/ostree/go.mod`.
2. Move files into target tree; split `package main` into `cmd/` + `internal/`.
3. Delete stale committed binary from index; fix `Makefile`, `.gitignore`,
   `ci.yml`, `README.md`, ~40 doc path references, `CHANGELOG.md`.
4. **Gate:** `go build`, `gofmt`, `go vet`, `go test ./...` all green. No
   behavior change. `--bootable-offline` still works on Linux.

### Phase 2 — Staged in-memory tree model (2–3 days, medium risk — the keystone)

1. New `internal/stage`: node model with mode/uid/gid/xattrs/hardlink groups
   (dedup by `.file` object hash); keys are raw bytes, never host paths — no
   case-insensitivity issues on any filesystem.
2. Pipeline builds the tree purely in memory; host staging dir and
   `unshare`/subuid machinery are removed from the flow entirely.
3. `stage` → Go ext4 writer (no xattrs yet; Phase 3 adds them).
4. **Gate:** Linux byte-diff of unpacked deployment vs current verified
   image; unit tests for the stage (hardlink dedup, case-variant filenames,
   xattr round-trip); `qemu-img check` clean.

### Phase 3 — ext4 xattr write path in Go (2–4 days, highest risk)

1. `internal/ext4`: xattr block serialization — entries sorted by name hash,
   4-byte-aligned values, correct `e_hash` per name index, `i_file_acl`
   wired, block CRC for `metadata_csum` (which is set).
2. Writer applies xattrs at file creation; the entire debugfs EA-injection
   pass is deleted.
3. **Gate (hard):** all ~104k xattrs byte-compared against the current
   verified image (scripted via `debugfs ea_get`); `qemu-img check`; **boot to
   `fedora login:` on Linux QEMU — not optional.**

### Phase 4 — Delete all external tool invocations — essentially complete (2026-12-18)

All `exec.Command("ostree"|"mke2fs"|"debugfs"|"unshare")` call sites and the
subuid/subgid machinery were removed in Phases 2–3; the build is a pure Go
program (verified on Linux and macOS). Remaining bits (CI `exec.Command`
grep gate, macOS suite verification) moved into Phase 7 hardening.

### Phase 5 — Output parity with the BIB reference (2–3 days, medium risk)

Two remaining shortcomings from the Phase 2 review, both about image
content parity with the BIB reference. They land **before** composefs:
Phase 6 reuses the same machinery (closure computation, mtime policy) and
should not start on top of a known-imperfect classic-OSTree output.

#### 5a — Prune the repository to the commit's closure (~1–2 days)

- Compute the reachable closure by walking the deployed commit with the
  existing walker (commit → dirtree/dirmeta/file/xattrs-link objects).
- **Do not write unreachable objects into the output.** The current build
  carries the full repo (~76k files + ~76k `.file-xattrs-link` + ~10k
  trees); the reference ships only the closure (~33.6k files, ~5.4k trees).
- **Drop `.file-xattrs-link` objects from the output entirely.** They
  exist only to feed xattrs at build time; nothing in a deployed system
  reads them, and BIB does not ship them.
- Expected effect: image ~1–1.5 GB smaller, build faster, output much
  closer to BIB's repo contents.
- Decision recorded by measurement: the reference carries the **container
  wrapper commit** (`1124e81a…`) and its closure in the repo — the
  deployed stateroot is named by the wrapper commit — so the closure
  walk keeps everything reachable from **both** commits (wrapper and
  payload), not just the payload one.
- **Gates:** deployed tree byte-identical to the current verified image;
  `ostree fsck` clean on the packed repo (or `ostree ls` on a mounted
  repo); `qemu-img check` clean; boot to `fedora login:`; image size
  recorded; xattr byte-diff unchanged.

#### 5b — Zero mtimes (~½ day)

- Ground truth measured on the reference image: every file carries
  **1969-12-31 19:00:00** (epoch 0) — ostree's reproducible-build
  convention. Our files carry build time instead.
- Fix: mtime/atime/ctime set to the zero time across the tree (writer
  uses `Chtimes` after each file write; symlinks too if the writer
  supports it, otherwise note the deviation).
- **Gates:** stat sweep shows epoch 0 everywhere; deployment tree
  otherwise identical to current image; boot test.

### Phase 6 — Composefs backend, full support (5–8 days, medium–high risk)

Input-faithful: classic OSTree input → classic OSTree output; composefs
input → composefs output.

- **6a — Backend interface + composefs READ (2–4 days, low–medium risk)**
  - `internal/backend`: `Detect(root)` — `sysroot/ostree/repo/config` →
    OSTree; `*.composefs` / `rootfs.composefs` → composefs.
  - `internal/composefs`: EROFS superblock → inode/dentry walk; files with
    external digest refs resolved against the repo's backing objects; yields
    the same `*stage.Tree` as the OSTree reader. fs-verity digest
    *verification* skipped initially (we build, not audit).
  - `internal/pipeline` detects backend after image resolution and picks the
    stage builder; downstream identical. Output at this milestone: classic
    OSTree. Ships usable and testable.

- **6c — XFS/Btrfs root filesystems (3–6 days, high risk, needs spike first)**

  **Decision made 2026-12-18: XFS implemented and boot-gated; Btrfs
  descoped. See the "Phase 6c completion report (2026-12-18)" entry.**
  The spike text below is kept for history.

  Scheduled 2026-12-18 (promoted from future work). Scope: a
  `--filesystem=ext4|xfs|btrfs` flag on the offline mode; ext4 remains
  the default. Real XFS/Btrfs root writers are implemented in
  `internal/disk` (the stubs are replaced by that work — they are fake
  in-memory models, not a skeleton).

  Spike first (same discipline as 6b):

  - Can XFS and Btrfs images be produced purely in Go, in-memory, or must
    we drive external tooling? Upstream go-diskfs has no XFS/Btrfs
    writers; `mkfs.xfs`/`mkfs.btrfs` are Linux-host tools. The tool's
    unprivileged/offline/portable tenets forbid them as a default; they
    can only ever be a documented Linux-only path with ext4 as the
    portable default.
  - XFS mkfs from scratch in Go is a large project (AGI/AGI/AGF, log,
    realtime section, inode btrees, quota, metadata checksums, dir
    hash...). Btrfs is larger (chunked devices, subvolumes, COW trees,
    checksums everywhere). A "minimal bootable XFS/Btrfs with our file
    set" subset may still be substantial.
  - Decision gate after the spike; if pure-Go is infeasible, fall back to
    a documented Linux-only external-tool path behind build tags, or
    re-scope with the user — do not silently ship a worse path, and keep
    ext4 the default either way.

  Gates (if implemented): the BIB reference image is XFS, so the parity
  oracle covers XFS — QEMU boot to `fedora login:` with SELinux
  enforcing, deployment xattr byte-diff, `qemu-img check` (and XFS's
  `xfs_repair -n` analogue or Go-reader gates), and for Btrfs likewise.
  Failure to boot is caught by the boot gate; e2fsck-style corruption is
  caught by Go-reader gates (the VM mount layer is untrustworthy, see
  Phase 5a notes).

- **6b — Composefs WRITE path (3–4+ days, high risk)**
  - Spike first: can `github.com/containers/composefs` (the upstream
    generator used by bootc) be driven in-memory, or must generation stage
    to disk? Either outcome is acceptable — but it determines whether the
    composefs-in→composefs-out path is portable.
  - Compute fs-verity digests for every file (userspace; generators don't
    need host kernel fs-verity).
  - Emit valid composefs filesystem (EROFS + external digest refs); ship the
    ostree repo objects unchanged (deployments reference them by digest).
  - **Gate:** composefs-backed input boots to `fedora login:` via
    `ostree-prepare-root.service` on the composefs path (no
    `composefs=0` flag), verified against the working reference image's
    behavior. Kernel cmdline reflects the backend.
  - A 5b here means the composefs write path; if the spike shows clean in-memory generation is impossible, fall back to
    disk staging used only on Linux for composefs-in→composefs-out (other
    platforms get classic-OSTree-out for composefs inputs, documented), or
    re-evaluate scope with the user — do not silently ship a worse path.

### Phase 7 — Windows Tier 1 + hardening (1–2 days) — COMPLETE 2026-12-18

Delivered:

1. `.gitattributes`: `*.go`, `*.sh` pinned to LF on all checkouts;
   binary fixtures (`*.erofs`, `*.iso`, `*.sqs`) marked `binary`.
2. `windows-latest` CI job: `go build ./...` + `go test ./...`.
   Verified locally via `GOOS=windows go build/vet/test -c` (the whole
   module and every test package compiles for Windows; the suite is
   memory-backed). No Windows boot test — Linux CI stays the
   boot authority. Bash integration tests remain Linux/macOS-only.
3. CI fixes folded in: the `build-and-test` matrix no longer runs the
   apt-get/e2fsprogs + fixture build on macOS (that step could never
   succeed there); `hack/check-exec-command.sh` gate wired into the
   lint job (pure-Go invariant; the registry-pull `podman`/`docker
   save` call in `internal/image/extract.go` is the only documented
   exception). Docs: platform matrix in `README.md` and
   `docs/bootable-offline.md`; `CONTRIBUTING.md` documents the
   pre-push gates; CHANGELOG cut to 0.3.0 (version bumped to 0.3.0).

Original scope (kept for history):

1. `.gitattributes`: `*.go`, `*.sh` → LF.
2. `windows-latest` CI job: `go build ./...` + `go test ./...`; bash
   integration tests remain Linux/macOS-only; no Windows boot test.
3. Docs: platform matrix (`--bootable-offline`: Linux/macOS/Windows;
   `--bootable`: Linux/macOS + podman); CONTRIBUTING updated (tests must be
   memory-backed); CHANGELOG 0.3.0.

### Phase 8 — Repository-less bootc images: pure-Go "bootc install" (5–10 days, high risk, spike-gated)

Scheduled 2026-12-19. Goal: `naedoko --filesystem=xfs
localhost/ucore:latest disk.qcow2` produces a bootable disk from an
image that ships no OSTree repository. Repo-backed images
(fedora-bootc) keep today's path byte-for-byte — this is a new input
mode, not a rewrite of the output.

`bootc install` does not need a repository in the image: it builds an
OSTree commit **from the flattened container filesystem**, labels it
with the image's own SELinux policy, and checks it out as the
deployment. The tool must do the same, in pure Go, offline, without
privileges. Everything after the synthesized repository exists is the
existing pipeline (Phase 6b composefs emission, ESP, XFS/ext4 root,
qcow2) and is reused unchanged.

#### 8a — Container-filesystem staging (1–2 days, medium risk) — COMPLETE 2026-12-19

Done in `internal/containerfs`; see the "Phase 8a/8b complete" progress
entry for the measured gates (podman-export oracle: 67,560/67,560;
memory spike: 4.86 GiB — no lazy handles). The scope below is kept for
history.

Flatten the docker-save/OCI layer tars into the staged tree, streamed,
never slurped:

- Apply layers in manifest order; OCI whiteouts (`.wh.<name>` deletes,
  `.wh..wh..opq` makes a directory opaque), symlinks with absolute
  targets kept verbatim, hardlinks, char/block devices error loudly
  (a bootc image has none), PAX extended headers ignored unless a
  real image needs them.
- No general whiteout code exists today (the composefs emitter's
  whiteouts are a different concept). This is new code in
  `internal/image`/`internal/pipeline`.
- **Memory spike (must run first):** `stage.Node.Content []byte` holds
  every file in RAM. The ucore image flattens to an estimated 8–11
  GiB. Measure a naive flatten on the real image; if it exceeds a
  ~16 GiB host budget, add lazy content handles (layer tar path +
  offset + size, streamed at write time) to the stage model before
  any other Phase 8 work starts.
- Gate: the flattened tree equals `podman export` of the same image —
  full entry list (path, type, symlink target, mode, uid/gid) plus
  per-file content hashes; every difference is explained or fixed.

#### 8b — SELinux labeling from the image's own policy (1.5–3 days, highest risk) — COMPLETE 2026-12-19

Done in `internal/selinux`; see the "Phase 8a/8b complete" progress
entry for the measured gate (matchpathcon oracle: 67,560/67,560 paths,
zero mismatches — the fallback is not needed). The scope below is kept
for history.

Container layers carry no SELinux xattrs; bootc assigns labels at
install time from the policy inside the image. Do the same:

- Parse `etc/selinux/targeted/contexts/files/file_contexts` (plus
  `file_contexts.local`) from the flattened tree: anchored POSIX
  extended-regex entries, file-type qualifiers (`--`, `-d`, `-l`,
  `-c`, `-b`, `-s`, `-p`), longest-match-wins as in libselinux's
  `matchpathcon`.
- The image's own file_contexts is authoritative — it already carries
  the k3s-selinux entries the user's Containerfile adds. No hardcoded
  labels.
- Gate (measured, not eyeballed): for ≥ 10,000 paths sampled across
  the ucore and fedora-bootc images, our labels match `matchpathcon`
  executed inside the image container (path list piped into
  `podman exec`), zero mismatches. Disagreements fix the matcher, not
  the sample.
- Fallback (documented, never silent): if regex fidelity falls short
  after the matcher work, fall back to a first-boot autorelabel
  (permissive first boot). Decision gate: the fallback ships only
  with the mismatch data attached.

#### 8c — OSTree object synthesis (1.5–3 days, medium-high risk) — COMPLETE 2026-12-19

Done in `internal/ostree` (`synth.go`, `gvariant_write.go`); see the
"Phase 8c complete" progress entry for the measured gates (golden
byte-exact encoders; 47,097/47,097 reference objects reproduced; the
real ucore image's synthesized repository passes the image's own
`ostree fsck`). The scope below is kept for history.

Write the objects the tool so far only reads
(`docs/ostree-format-reference.md` is the format source):

- Encoders for `.dirtree`, `.dirmeta`, `.file` (bare-split-xattrs: raw
  content object + `.file-xattrs-link` object carrying the labels
  from 8b), and `.commit` (GVariant, zlib-compressed metadata objects
  like the reference repo). Deterministic: epoch mtimes, stable child
  ordering — two builds of the same image produce the same commit
  checksum.
- The commit tree is the flattened container tree minus the runtime
  mount points (`/dev`, `/proc`, `/sys`, `/tmp`, `/run`) — confirm the
  exact exclusion set against the bootc source at 8c start.
- Stateroot `default`; refs and `boot.0` links exactly as the current
  writer emits them (`refs/heads/default`, `ostree/boot.0/...`), so
  the deployment layout is unchanged.
- Gate: the synthesized repo round-trips through our own readers (the
  pipeline consumes it end-to-end) **and** validates under the
  in-image `ostree` binary in a podman container (`ostree
  --repo=... fsck && ls && log`) before any boot is attempted.

#### 8d — Pipeline wiring + real-image gates (1–2 days) — COMPLETE 2026-12-19

Done in `internal/backend` (`Repoless`) and `internal/pipeline/repoless.go`;
see the "Phase 8d complete" progress entry for the measured gates (the
whole ucore container filesystem matches the deployment; the XFS build
passes verification; the in-image ostree validates the shipped commit;
the repo-backed output is regression-identical). The scope below is kept
for history.

- `backend.Detect` gains a `Repoless` result for bootc images without
  a repository; the pipeline synthesizes the repository (8c) and
  labels the tree (8b), then enters the existing pipeline unchanged.
- `/etc` handling differs from the repo-backed path (which seeds
  `/etc` from `/usr/etc` and errors when it is absent): the container
  `/etc` **is** the deployment `/etc` (bootc semantics; the user's
  Containerfile relies on it), with `/usr/etc` defaults merged for
  entries it lacks. Decide the merge details from the bootc source
  and record the decision here.
- Gates (hard, in order):
  1. `localhost/ucore:latest` builds with `--filesystem=xfs`;
     `qemu-img check` clean, `VerifyXFSImage` clean,
     `xfs_repair -n` clean.
  2. Boots to `fedora login:` with SELinux **enforcing**, zero
     SELinux denials against boot-critical paths in the audit log.
  3. Stretch: `k3s.service` reaches active state. If k3s fails for
     environment reasons (QEMU lacks something a cluster needs), the
     gate is "starts, fails for a stated non-SELinux reason".
  4. Regression: `fedora-bootc:45` output is byte-identical to the
     0.3.0 build (repo-backed path untouched).
- The ucore image joins fedora-bootc:45 as a standing real-image gate
  for future phases.

#### Risks

| Risk | Mitigation |
|---|---|
| matchpathcon fidelity (regex and longest-match edge cases) | 10k-path oracle against the image's own libselinux; permissive+autorelabel fallback with mismatch data attached |
| Memory blow-up flattening 282 layers (~8–11 GiB tree) | 8a spike measures first; lazy content handles if the budget is exceeded |
| rpm-ostree/bootc at runtime rejects the synthesized commit (metadata shape) | Validate with the in-image ostree before booting; match metadata to what the BIB reference disk carries |
| /etc merge semantics differ from bootc | Read the bootc source; verify against a bootc-installed disk; record the decision |
| Silent divergence from bootc install output | Optional oracle: BIB in a privileged podman container builds the same ucore image; compare deployment shape and labels |

Order: 8a → 8b → 8c → 8d. The 8a memory spike and the 8b
matchpathcon sample run before anything else; both must pass before
8c starts. Total: 5–10 days.

### Phase 9 — XFS `bigtime` timestamps (½–1 day, low risk) — SCHEDULED 2026-12-19, not started

The XFS writer (`internal/disk/xfs*.go`) writes a v5 filesystem with
the deliberately minimal feature set recorded in `xfs.go` — no
`bigtime` — and emits timestamps as legacy `{sec, nsec}` pairs, all
zero (determinism). Legacy pairs cannot represent a time after
2038-01-19T03:14:07Z, and current `mkfs.xfs` on Fedora enables
`bigtime` by default, so our output diverges from a native filesystem
at first `xfs_info`.

Scope:

- Superblock: set `XFS_SB_FEAT_INCOMPAT_BIGTIME` (bit 3 of
  `sb_features_incompat`).
- Inodes: set `XFS_DIFLAG2_BIGTIME` (bit 3 of `di_flags2`) and encode
  `di_atime`, `di_mtime`, `di_ctime` and `di_crtime` with the bigtime
  codec — each pair becomes one big-endian 64-bit nanosecond counter
  since the bigtime epoch (S32_MIN seconds, 1901-12-13T20:45:52Z; see
  `xfs_format.h`: `XFS_BIGTIME_EPOCH`, `xfs_inode_encode_bigtime`).
  Timestamps stay the epoch; only the encoding and the feature bits
  change, so output stays deterministic.
- The verifier (`xfs_verify.go`) learns the codec: `VerifyXFSImage`
  decodes both encodings and rejects mismatches.
- No other feature bits change (`nrext64`, `needsrepair` stay off).

Method (failing tests first, per house rules):

1. Codec unit tests in `internal/disk`: round-trip the boundaries —
   the bigtime epoch 1901-12-13T20:45:52Z, the 1970 epoch,
   2038-01-19T03:14:07Z, 2038-01-20, and the ~2486 upper bound —
   through encode/decode.
2. Writer tests (`xfs_test.go`): the superblock bit and `di_flags2`
   set, timestamps decoded back to the epoch. These fail today.
3. Real-image gates: the `XFS_REAL_IMAGE` tests, plus `xfs_repair -n`
   and `xfs_db` (timestamp decode) on the built image inside a Fedora
   container.

Gates: the ucore env-gated XFS build (`UCORE_IMAGE`) with
`VerifyXFSImage`, `qemu-img check`, `xfs_repair -n` in a Fedora
container, the in-image ostree `fsck`, and one QEMU boot to the login
prompt (fc45 kernels have `bigtime` since 5.10). The ext4
fedora-bootc regression gate is unaffected — ext4 output does not
change.

## Total effort

Phases 1–7: ~15–23 days of focused work. Phase 8 (scoped 2026-12-19)
adds 5–10 days. Phase 9 (scheduled 2026-12-19): ~1 day.

## Risk register

| Risk | Mitigation |
|---|---|
| ext4 xattr serialization (name hash/CRC ordering) yields silently bad images | Byte-compare vs reference image per entry; Linux boot gate at Phase 3 |
| ext4 xattr write is the only piece needing kernel-compat semantics | Reference `fs/ext4/xattr.c` directly; our reader (`parser`-style) round-trips first |
| Hardlink dedup conflates files sharing content | Dedup key = `.file` object hash — OSTree's own identity rule; same tuple (owner, mode, xattrs) required |
| Windows CI rot / host-dependent tests sneak in | CONTRIBUTING rule + Windows CI job fails the PR || Composefs generation (6b) turns out hard or requires disk staging | Spike at 6b kickoff; fallback = Linux-only staging for that path, or re-scope with user |
| Reference image is composefs-backed; our classic-OSTree test oracle is stale once 6b lands | Keep a known-good classic-OSTree reference image around; add composefs reference in Phase 6 |
| Scope creep into `--bootable` (podman) mode | Out of scope; it stays as-is |
| Renaming `github.com/alebcay/naedoko` later | Mechanical: single `go.mod` + sed |
| Phase 8: matchpathcon fidelity (SELinux label matcher) | ≥ 10k-path oracle against the image's own libselinux; permissive + autorelabel fallback, never silent |
| Phase 8: memory blow-up flattening a 282-layer image (~8–11 GiB tree) | 8a spike measures before design; lazy content handles if the budget is exceeded |
| Phase 8: runtime rejects the synthesized commit | Validate with the in-image ostree before any boot; match metadata to the BIB reference disk |

## Reference datum

The flattened-tree entry counts for the 10 GiB
`quay.io/fedora/fedora-bootc:45` subject, recorded when the Go
implementation completed this plan: 96,212 entries — 74,465 files,
8,190 directories, 13,557 symlinks, 96,155 xattrs. The Rust port
proved its flattened tree byte-identical against this summary.

## Out of scope

- `--bootable` (BIB / podman) mode — deprecated; removal is part of the
  scope reduction recorded 2026-12-18 and is pending.
- Windows boot test (Linux CI is the boot authority).
- fsverity verification of input images.
- Performance work beyond eliminating staging copies.
- Any dual/legacy mode left in the shipped tool.

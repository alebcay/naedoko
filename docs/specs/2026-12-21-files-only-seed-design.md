# Files-only seed: a generic identity injector

Date: 2026-12-21
Status: approved approach, design pending review
Supersedes: the k3s-coupled seeding of `2026-12-21-machine-identity-design.md`
(the image-side units and boot flow of that document stay in force)

## Intent

`bootc-qcow2-builder` converts any bootc container image into a bootable
qcow2 disk. The `--seed` option must work on any such image, not only on
the ucore-hci k3s image. Today it does not: the seeder is built from k3s
and ucore-hci knowledge, and a seeded build of an image without
`/etc/rancher/k3s/config.yaml` fails outright (`internal/seed/generate.go`,
`FilesFor`: "the image carries no k3s config to merge").

The decision: the tool keeps only what a generic bootc image can consume.
The k3s and ucore knowledge moves to a companion generator in the main
repository. The schema breaks now; the fleet is small.

## Goals

- `--seed` works on any bootc image, k3s or not, ucore or not.
- The tool holds no workload knowledge: no k3s, no cluster rules, no
  NetworkManager keyfile generation, no ucore paths.
- One command keeps building a seeded disk: the generator emits a
  manifest, the tool injects it.
- Machine identity survives `bootc switch` and `bootc upgrade` on both
  /etc regimes (below).

## Non-goals

- No Ignition replacement. `examples/provision.bu` stays as the Ignition
  channel.
- No templating language in the manifest. Content is literal bytes or a
  file on the build host.

## Anti-goals

- The tool must not regain workload semantics. A `role`, `token` or
  `flannel-iface` field in the tool schema is a design failure.
- The tool must not carry a per-image label map again. Labels come from
  the manifest or from the image itself.

## Constraints

- The build stays unprivileged, offline and pure Go.
- The only persistent, deployment-independent storage in a bootc sysroot
  is the stateroot `/var` and the deployment kernel arguments.
- Two /etc regimes exist, and the manifest must serve both:
  - ucore-hci made /etc transient. Identity lives in `/var`; image-side
    units (`provision-machine-identity` and friends) apply it at boot.
  - Standard bootc images keep /etc persistent and stateful. ostree's
    three-way merge carries deployment-/etc content across `bootc
    upgrade` and `bootc switch`. Identity can live in the deployment
    /etc and needs no image-side unit.
- `systemd.machine_id=` is consumed by systemd itself. It works on every
  systemd image with no unit at all. It is the one identity primitive the
  tool may keep.

## Approaches considered

1. **Conditional k3s.** Run the k3s layer only when the image carries a
   k3s config. Smallest change, but a seeded general image would carry
   /var files that nothing reads. The seed would silently do nothing
   beyond the machine-id argument. Rejected.
2. **Layers and profiles.** A generic identity core, k3s as a workload
   section, profiles that pick destinations and labels. Works, but keeps
   a schema with workload sections and a profile registry in the tool.
   Rejected for weight: the tool would still know what a cluster is.
3. **Files-only generic seed.** The manifest declares files; the tool
   injects them. All k3s and ucore knowledge moves to a companion
   generator. Chosen. The tool becomes workload-blind; the path in the
   manifest picks the destination; the image policy or the manifest
   picks the label. No profiles needed.

## Design

### Manifest schema (TOML)

```toml
# One manifest may hold several machines; --node selects one.

[[machines]]
# The selector key for --node. A valid host name. No other meaning.
name = "hci-01"
# Optional. 32 lowercase hex characters. The build generates a value
# when the field is empty. The build writes the value to
# /var/lib/dbus/machine-id (mode 0600) and appends
# systemd.machine_id=<value> to the options line of the BLS entry.
machine_id = ""

  [[machines.files]]
  # The booted-machine path. /var/... lands in the stateroot var;
  # /etc/... lands in the deployment /etc.
  path = "/var/lib/ucore/hostname"
  # Optional, default 0o600.
  mode = 0o600
  # Exactly one of content and source.
  content = "hci-01\n"
  # Optional. The SELinux type, without the system_u:object_r: prefix
  # and the :s0 suffix.
  label = "var_lib_t"

  [[machines.files]]
  path = "/var/lib/k3s/config.yaml"
  mode = 0o600
  # A file on the build host, relative to the manifest or absolute.
  source = "hci-01/k3s-config.yaml"
```

### Field rules

- `name`: required, unique in the manifest, matches the existing
  host-name rule (`internal/seed/config.go`, `nameRe`).
- `machine_id`: optional. Empty means generate (crypto/rand, 32 hex).
  Non-empty must match `^[0-9a-f]{32}$`.
- `path`: required. Must start with `/var/` or `/etc/`. The tree writer's
  `normalize` rules apply (no `..`, no empty segments, NAME_MAX, no
  NUL). The path `/var/lib/dbus/machine-id` is reserved for the
  `machine_id` field; a file stanza that names it is an error.
- `mode`: optional, default `0o600`, range `0..0o7777`.
- `content` and `source`: exactly one. `content` is any TOML string; the
  bytes are opaque to the tool. `source` is read at build time; a
  missing file fails the build.
- `label`: optional, matches `^[A-Za-z0-9_]+$`.
- Owner is always `0:0`. Not a field.
- A machine may hold only a `machine_id`; the build then seeds the
  machine-id file and the kernel argument. A manifest must hold at
  least one machine.

### Destinations

The booted-machine path decides the tree location:

- `/var/x` → `/ostree/deploy/default/var/x` (stateroot var). Add-only:
  a path that already exists in the tree fails the build. The image
  owns its var skeleton; a collision is a mistake.
- `/etc/x` → `/ostree/deploy/default/deploy/<commit>.0/etc/x`
  (deployment etc). Upsert: the deployment /etc is cloned from the
  image's /usr/etc during the build, and a stanza replaces that copy.
  This is the intended use (a custom /etc/hosts, an NM profile).
- Missing parent directories are created with mode 0755, owner 0:0,
  and a resolved label.

### Label resolution

For each stanza and each created parent directory, in order:

1. An explicit `label` on the stanza wins.
2. Else inherit from the image: for an /etc target, walk the deployment
   `/usr/etc` counterpart chain (file first, then parents); for a /var
   target, walk the stateroot var skeleton parent chain. The first
   existing node with a `security.selinux` xattr supplies the type.
3. Else the default: `etc_t` under /etc, `var_t` under /var.

A wrong label is a boot-time fault, not a build-time one; the tool must
warn when resolution ends at the default and the target image is
SELinux-enabled (it carries a file_contexts policy). Parsing file_contexts
to run a full matchpathcon is a follow-up, not part of this design; the
generator supplies explicit labels for the ucore paths in the meantime.

### SELinux xattr format

Unchanged: `system_u:object_r:<type>:s0` plus a trailing NUL
(`internal/seed/inject.go`).

### Machine ID

Unchanged mechanics, now the only identity primitive:

- `/var/lib/dbus/machine-id`, mode 0600, content `<id>\n`.
- `systemd.machine_id=<id>` appended to the options line of
  `/boot/loader.0/entries/ostree-0.conf` (`InjectMachineIDKarg`).
- Deployment kernel arguments persist in the sysroot, so the argument
  survives `bootc switch`/`bootc upgrade` (verified live by the
  machine-identity plan, Task 9).
- The file and its parent directories take the SELinux type
  `system_dbusd_var_lib_t` when neither the manifest nor the image
  supplies one; the resolution order is the one below, with this type
  as the final fallback instead of `var_t`. The label is part of the
  primitive, like the path and the mode. The anti-goal bans a per-image
  label map, not the one type of the one file the tool owns.

### CLI

- `--seed=<manifest>` and `--node=<name>`: unchanged pairing rule.
- `--node` may be omitted when the manifest holds exactly one machine.
- Usage text states the two destinations and the two /etc regimes.

### Validation (tool side, the complete list)

Manifest structure, field rules above, path safety, machine-id format,
label charset, source readability, and one destination rule:

- An `/etc` stanza is an error when the target deployment declares a
  transient `/etc`. ostree's `prepare-root` then builds `/etc` as an
  overlay over `usr/etc` and never reads the deployment `/etc`
  (`otcore_mount_etc`), so the stanza would silently do nothing. The
  tool detects the regime from the deployment's
  `/usr/lib/ostree/prepare-root.conf`: ucore-hci writes
  `transient = true` there (Containerfile). No file or no transient
  key means a persistent `/etc`, and the stanza is allowed. The error
  message points the operator at `/var`.

Nothing else. There are no cluster rules, no role rules, no address
rules: file content is opaque bytes, so the value-level injection risks
(newlines in keyfiles, token control characters) move to the generator,
which is the layer that interprets values.

### The companion generator (main repository)

A small Go program, module in the main repository (name:
`ucore-seedgen`, exact CLI is left to the plan). Contract:

- Input: the cluster table (the current `examples/nodes.toml` schema)
  and the image k3s config file (extracted by the operator or by the
  generator; mechanics left to the plan).
- Output: one manifest per machine (or one multi-machine manifest; left
  to the plan).
- It owns, and the current `internal/seed` code relocates there:
  token generation and the multi-node refusal, roles and the
  one-init-node rule, the init-needs-static-IP rule, the k3s env file,
  the k3s config merge (flannel-iface, node-ip, tls-san), the hosts
  file, the NetworkManager keyfile, the credential files
  (`authorized_keys`, `shadow_core` become `source` stanzas at
  `/var/lib/ucore/`), the ucore paths, the ucore label map, and the
  value validation (device-name rules, IP rules, control character
  rules).
- Its test suite is the relocated `internal/seed` test set, adapted.

### What is deleted from the tool

`Cluster`, `Node`, role/token/extra_env handling, `hostsFile`,
`nmKeyfile`, `envFile`, `k3sConfig`, `GenerateToken`, the built-in
`labelFor` map, and their tests. `internal/seed` keeps: manifest
parsing, validation, label resolution, injection (both destinations),
machine-id handling, `InjectMachineIDKarg`. The package name stays
`seed`; the CLI flag stays `--seed`.

### Testing

- Unit: parsing, every field rule, both destinations, add-only vs
  upsert, label resolution (explicit, inherited, default), machine-id
  generation, the reserved-path conflict, the transient-/etc refusal.
- End to end: a synthetic image without any k3s content, seeded, must
  build and the seeded files must appear in the ext4 root with the
  right modes, labels and BLS argument. This test fails on the current
  code; it is the motivating red test.
- Live acceptance (gates the /etc destination): boot a seeded disk
  under QEMU from an image with a persistent /etc, confirm the seeded
  /etc files and their `security.selinux` labels on the booted machine,
  run `bootc upgrade`, and confirm both survive. The design's /etc
  claim — the three-way merge carries content and labels across
  upgrades — is verified this way, not assumed. The prior plan's
  two-node QEMU harness is the base.
- The existing seeded e2e test (`seed_pipeline_test.go`) is rewritten
  against a manifest and moves its k3s expectations to the generator's
  suite.

### Migration

One break, no legacy acceptance:

1. Tool: new manifest schema, both injection channels, label
   resolution; delete the k3s/ucore code and tests listed above.
2. Main repo: the generator, with the relocated code and tests.
3. Examples: `examples/nodes.toml` becomes the generator input;
   `examples/seed/` gains a hand-written manifest example.
4. Docs: tool README seed section, main README, CHANGELOG.
   `examples/provision.bu` is unchanged.

Sizing: tool about 3-4 days (the live acceptance test included),
generator about 1-2 days.

## What is left to the builder

- The generator's CLI surface and output layout (one manifest per
  machine vs one multi-machine manifest).
- How the generator obtains the image k3s config (a flag with a
  pre-extracted file is acceptable).
- The exact warning text for default-label fallbacks.
- The file_contexts matchpathcon follow-up (separate change).

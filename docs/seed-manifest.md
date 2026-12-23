# The seed manifest

A seed manifest is a TOML file. It tells naedoko which files to put
into a disk image, and which machine identity to seed. naedoko only
reads manifests; it never writes one. Write them by hand, or generate
them with a tool.

```bash
naedoko --seed=examples/seed/basic.toml \
  docker://quay.io/fedora/fedora-bootc:45 node-01.qcow2
```

A manifest holds one or more machines. `--node` selects one machine
when the manifest holds several. A manifest with one machine needs no
`--node`.

The parser (`internal/seed`, `Load`) validates the whole manifest
before the build starts. It rejects every key the schema does not
know, at every level. A typo cannot silently change a build.

## Top-level keys

```toml
schema_version = 1

[[machines]]
# ... the machines
```

### `schema_version`

The format version of the manifest. Optional. The value must be the
integer `1`:

- No key: the manifest reads as version 1. Hand-written manifests
  without the key keep working.
- `schema_version = 1`: accepted.
- Any other integer (`0`, `2`, `-1`): the load fails with an error
  that names the key and the value. naedoko never guesses at a format
  it does not know.
- A value of the wrong type (`"1"`, `true`, `1.5`): the TOML decode
  fails.
- A misspelled key (`schema_versoin`): the load fails as an unknown
  key.

Tools that generate manifests must always write `schema_version = 1`.
When the format changes, naedoko bumps the version.

### `machines`

Required. An array of tables. It holds at least one machine; a
manifest without machines fails the load. Machine names must be
unique; a name that appears twice fails the load.

## Machine fields

```toml
[[machines]]
name = "node-01"
machine_id = ""

  [[machines.files]]
  # ... the file stanzas
```

- `name` — required, and unique in the manifest. A host name: 1 to 63
  characters; letters, digits and hyphens; it starts and ends with a
  letter or a digit. It is the selector key for `--node`. naedoko
  gives it no other meaning.
- `machine_id` — optional. 32 lowercase hex characters. An empty value
  or an absent key tells the build to generate a value. The build
  writes the value to `/var/lib/dbus/machine-id` (mode 0600) and
  appends `systemd.machine_id=<value>` to the options line of the BLS
  entry. A file stanza cannot own this path; see `path` below.
- `files` — optional. An array of file stanzas. A machine may hold
  only a `machine_id` and no files.

## File stanzas

```toml
  [[machines.files]]
  path = "/var/lib/example/hostname"
  mode = 0o600
  content = "node-01\n"
  label = "var_lib_t"
```

### `path`

Required. The path in the booted machine. It must start with `/var/`
or `/etc/`. The prefix picks the destination:

- `/var/...` lands in the stateroot var
  (`/ostree/deploy/default/var/...`), which ostree mounts at `/var` at
  boot. The write is add-only: a path that already exists in the image
  fails the build. The image owns its var skeleton; a collision is a
  mistake.
- `/etc/...` lands in the deployment `/etc` and replaces the copy the
  image ships. When the image declares a transient `/etc`
  (`/usr/lib/ostree/prepare-root.conf` holds `[etc] transient = true`),
  the booted system never reads the deployment copy. The build then
  refuses an `/etc` stanza; put the file under `/var/` instead.

The path must be safe and normalized: no `..`, no empty segments, and
each segment at most 255 bytes. Missing parent directories are created
with mode 0755, owner 0:0.

`/var/lib/dbus/machine-id` is reserved for the `machine_id` field. A
stanza that names it fails the load.

### `mode`

Optional. The file mode. The default is `0o600`; the range is `0` to
`0o7777`. Write the value as a TOML octal literal: `0o600`, not `600`.
A plain TOML number is decimal, so `600` means `0o1130`.

### `content` and `source`

Exactly one of the two. `content` is a TOML string; the bytes are
opaque to naedoko. `source` names a file on the build host, relative
to the manifest or absolute. The build reads the file when it loads
the manifest, so a missing file fails before any image work starts.
An empty `source` is an error.

### `label`

Optional. The SELinux type, without the `system_u:object_r:` prefix
and the `:s0` suffix: `var_lib_t`, not
`system_u:object_r:var_lib_t:s0`. Letters, digits and underscores
only.

The resolution order:

1. An explicit `label` on the stanza wins.
2. Else the image supplies the type: the shipped file itself, the
   SELinux policy of the image (its `file_contexts` rules, matched the
   way restorecon matches them), or the nearest labeled parent
   directory.
3. Else the defaults: `etc_t` under `/etc`, `var_t` under `/var`. The
   build warns when it must use a default on an SELinux-enabled image.
   The warning also fires when a blanket answer supplied the type: the
   label of `/etc` or `/var` itself, or a catch-all rule of the policy.

The image's `selinux/config` selects the policy that supplies the type
(its SELINUXTYPE line); without a config the `targeted` policy
directory is preferred, else the first in sorted order.

One exception belongs to the machine-id primitive: `/var/lib/dbus` and
everything below it take `system_dbusd_var_lib_t` when neither the
manifest nor the image supplies a type. The type is part of the
primitive, like the path and the mode.

The file owner is always `0:0`. It is not a field.

## The example

[`examples/seed/basic.toml`](../examples/seed/basic.toml) is the
smallest complete manifest. A test loads it with the parser, so it
stays valid. Copy it to start a manifest of your own.

The design record of the files-only seed lives in
[`docs/specs/2026-12-21-files-only-seed-design.md`](specs/2026-12-21-files-only-seed-design.md).

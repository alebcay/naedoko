# Files-Only Seed Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `--seed` into a generic files-plus-machine-id injector that works on any bootc image, and move the k3s/ucore knowledge to a `ucore-seedgen` generator in the main repository.

**Architecture:** The tool reads a manifest of machines; each machine holds an optional `machine_id` and file stanzas whose booted-machine paths pick the tree destination (`/var/...` → stateroot var, add-only; `/etc/...` → deployment etc, upsert). Labels resolve explicit → image inheritance → default. `ucore-seedgen` reads the old cluster table and emits one manifest per machine. A live QEMU acceptance test gates the `/etc` destination.

**Tech Stack:** Go 1.x, BurntSushi/toml (parsing and encoding), gopkg.in/yaml.v3 (generator only), QEMU/OVMF for the live gate.

**Spec:** `bootc-qcow2-builder/docs/superpowers/specs/2026-12-21-files-only-seed-design.md` — read it first; this plan argues from it.

## Global Constraints

- The build stays unprivileged, offline and pure Go; no new `exec.Command` call sites (`hack/check-exec-command.sh` must stay green).
- No legacy schema acceptance: the old `[cluster]`/`[nodes.<name>]` tool schema is deleted, not translated.
- Every comment, error message and doc uses ASD-STE100 (short sentences, active voice).
- The SELinux xattr value is always `system_u:object_r:<type>:s0` plus one NUL byte.
- Default stanza mode is `0o600`; mode range is `0..0o7777`.
- SELinux types in manifests carry no prefix and no `:s0` suffix (`^[A-Za-z0-9_]+$`).
- Per task: `gofmt -l` clean, `go vet ./...` clean, full `go test ./...` green, one commit.
- Tasks 1-4 run in `bootc-qcow2-builder/`; tasks 5-6 create `seedgen/` at the repository root.

## Review Focus

Input classes the spec implies but no ordinary test exercises; each line's test is pinned to its owning task.

1. A stanza path that merely starts with the prefix text (`/etcy/hosts`, `/varfoo/x`, `/usr/bin/x`) must be rejected — prefix match is on the `/var/` or `/etc/` segment, not bytes. Test: Task 1, `TestLoadRejectsBadPathPrefix`.
2. Two stanzas with the same path in one machine must be an error, not a silent overwrite. Test: Task 1, `TestLoadRejectsDuplicateStanzaPath`.
3. `--seed` without `--node` on a multi-machine manifest must be a usage error. Test: Task 4, `TestRunSeedUsageErrors` case `no node, two machines`.
4. An `/etc` stanza on a deployment whose `prepare-root.conf` declares a transient `/etc` must fail the build and point at `/var`. Test: Task 3, `TestSeedRejectsEtcStanzaOnTransientEtc`.
5. A stanza whose label falls back to the default while the image ships an SELinux policy must log a warning that names the path. Test: Task 3, `TestSeedWarnsOnDefaultLabelFallback`.

---

### Task 0: Preflight

**Files:** none created.

- [ ] **Step 1: Commit the pending working-tree changes**

The tree holds the uncommitted review fixes (findings 1-6) from the earlier session. Commit them as one commit so task commits stay clean.

Run: `cd /Users/caxu/ucore && git status --short`
Expected: only `.superpowers/`, `output/disk.qcow2` and `seedgen/`-related entries may remain untracked after the commit.

- [ ] **Step 2: Verify the suite is green before starting**

Run: `cd /Users/caxu/ucore/bootc-qcow2-builder && gofmt -l internal/ && go vet ./internal/... ./cmd/... && go test ./internal/...`
Expected: no gofmt output, vet clean, all tests pass.

---

### Task 1: Manifest parsing and validation

**Files:**
- Create: `bootc-qcow2-builder/internal/seed/manifest.go`
- Create: `bootc-qcow2-builder/internal/seed/manifest_test.go`
- Modify: `bootc-qcow2-builder/internal/stage/stage.go` (export `normalize` as `Normalize`)
- Test: `bootc-qcow2-builder/internal/seed/manifest_test.go`

**Interfaces:**
- Consumes: `stage.Normalize(path string) (string, error)` (this task exports it; stage-internal callers keep behavior).
- Produces:
  ```go
  type FileStanza struct {
      Path    string   // booted-machine path, starts "/var/" or "/etc/"
      Mode    uint32   // 0..0o7777, default 0o600
      Content []byte   // resolved from content= or source=
      Label   string   // "" or an SELinux type
  }
  type Machine struct {
      Name      string
      MachineID string // "" = generate at seed time
      Files     []FileStanza
  }
  type Manifest struct{ Machines []*Machine }
  func Load(path string) (*Manifest, error)
  func (m *Manifest) Select(node string) (*Machine, error)
  ```

- [ ] **Step 1: Write the failing tests**

`manifest_test.go` covers, through `Load` on written TOML files:
- Valid single machine with `machine_id`, one `content` stanza, one `source` stanza (file written next to the manifest), one stanza without `mode` (default `0o600`).
- Rejections, each asserting a named substring: no machines; duplicate machine name; bad machine name (`hci_01`); bad `machine_id` (`NotHex`); reserved path `/var/lib/dbus/machine-id`; path outside `/var/` and `/etc/` (`/usr/bin/x`); prefix-text path (`/etcy/hosts`, `/varfoo/x`); unsafe path (`../x`, a 256-byte segment); `mode` over `0o7777`; both `content` and `source`; neither; missing `source` file; bad label charset (`var-lib_t!`); duplicate stanza path in one machine (Review Focus 1, 2).
- `Select`: by name; unknown name; empty node with one machine returns it; empty node with two machines errors with `--node`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /Users/caxu/ucore/bootc-qcow2-builder && go test ./internal/seed/ -run TestLoad`
Expected: FAIL (functions undefined).

- [ ] **Step 3: Export `stage.Normalize` and implement `manifest.go`**

In `stage.go`, rename `normalize` to `Normalize` and update the package-internal callers (mechanical).
`manifest.go`: parse with BurntSushi into raw structs (`content` string, `source` string); validate per the spec's field rules; resolve `source` (relative to the manifest's directory, or absolute) into `Content` with `os.ReadFile`; keep the `nameRe` and `machineIDRe` expressions from the current `config.go`. `Select` implements the pairing rules above. Validation must run `stage.Normalize` on every stanza path and require the `/var/` or `/etc/` result prefix.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/seed/ ./internal/stage/`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bootc-qcow2-builder/internal/seed/manifest.go bootc-qcow2-builder/internal/seed/manifest_test.go bootc-qcow2-builder/internal/stage/stage.go
git commit -m "seed: files-only manifest parsing and validation"
```

---

### Task 2: Label resolution

**Files:**
- Create: `bootc-qcow2-builder/internal/seed/label.go`
- Test: `bootc-qcow2-builder/internal/seed/label_test.go`

**Interfaces:**
- Consumes: `stage.Tree.Node(path)`, `stage.Tree.AddDirectory`.
- Produces:
  ```go
  func selinuxTypeFromXattr(v []byte) (string, bool)
  func resolveLabel(tree *stage.Tree, target string, deployUsrEtc string) (label string, fellBackToDefault bool)
  ```

- [ ] **Step 1: Write the failing tests**

Build `stage.Tree` fixtures by hand. Cases:
- `selinuxTypeFromXattr`: `system_u:object_r:net_conf_t:s0\x00` → `net_conf_t`; wrong prefix or missing NUL → false.
- `/etc/hosts` with `/usr/etc/hosts` present and labeled → inherits its type.
- `/etc/NetworkManager/system-connections/x` with only `/usr/etc/NetworkManager` present → inherits the parent's type.
- `/var/lib/k3s/config.yaml` with the stateroot var skeleton carrying `/var/lib/k3s` labeled → inherits.
- Nothing present: `/etc/x` → `etc_t` + fellBack; `/var/x` → `var_t` + fellBack.
- `/var/lib/dbus/machine-id` with nothing present → `system_dbusd_var_lib_t` + fellBack (the machine-id fallback covers the whole `/var/lib/dbus` subtree).

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/seed/ -run 'Label|Xattr'`
Expected: FAIL.

- [ ] **Step 3: Implement `label.go`**

Resolution order per the spec: for `/etc/x` look up `deployUsrEtc + x`, then walk parents; for `/var/x` look up the stateroot var path, then walk parents. First existing node with a parseable `security.selinux` xattr wins. Otherwise the default, with the `/var/lib/dbus` fallback.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/seed/`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bootc-qcow2-builder/internal/seed/label.go bootc-qcow2-builder/internal/seed/label_test.go
git commit -m "seed: image-derived label resolution"
```

---

### Task 3: Seed injection with both destinations

**Files:**
- Modify: `bootc-qcow2-builder/internal/seed/inject.go` (add `Seed`; keep `Inject` and `InjectMachineIDKarg` until Task 4)
- Test: `bootc-qcow2-builder/internal/seed/inject_test.go` (add cases)

**Interfaces:**
- Consumes: Task 1 `Machine`/`FileStanza`; Task 2 `resolveLabel`; `stage.Tree` `Has`, `Node`, `AddDirectory`, `AddFile`, `UpsertFile`.
- Produces:
  ```go
  const StaterootVar = "/ostree/deploy/default/var" // unchanged
  func etcIsTransient(conf []byte) bool
  func Seed(tree *stage.Tree, m *Machine, deployPrefix string, logf func(string, ...interface{})) (machineID string, err error)
  ```

- [ ] **Step 1: Write the failing tests**

Cases through `Seed` on hand-built trees (a `deployPrefix` with `/etc`, `/usr/etc`, and a `prepare-root.conf`):
- `/var` stanza: file lands at `StaterootVar` path with stanza mode and resolved label; missing parents created `0o755` with resolved labels; a stanza whose path already exists errors (add-only).
- `/etc` stanza: file lands at `deployPrefix + "/etc/..."` and **replaces** a pre-existing node (upsert semantics).
- `machine_id` empty: returns 32 hex chars, writes `/var/lib/dbus/machine-id` (0600, `system_dbusd_var_lib_t`), parents labeled.
- `machine_id` pinned: same file content, returns the pinned value.
- `etcIsTransient`: accepts both `transient = true` and `etc.transient = true` forms, any section, ignores comments; false for persistent or absent keys.
- Transient refusal (Review Focus 4): tree with `prepare-root.conf` transient + one `/etc` stanza → error contains `transient` and `/var`.
- Default-label warning (Review Focus 5): tree with a `file_contexts` node under `/usr/etc/selinux/` and a stanza that falls back → `logf` receives a line naming the path and `label=`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/seed/ -run 'Seed|EtcIsTransient'`
Expected: FAIL.

- [ ] **Step 3: Implement `Seed` and `etcIsTransient` in `inject.go`**

`deployPrefix` is the deployment directory (for example `/ostree/deploy/default/deploy/<commit>.0`); `/etc` stanzas map to `deployPrefix + "/etc" + rest`, `/var` stanzas to `StaterootVar + rest` (keep the `ancestorsOf` pattern; create each missing parent with `0o755`, owner `0:0`, resolved label before `AddFile`). An explicit `Label` on the stanza wins over `resolveLabel`; `resolveLabel` runs only for stanzas and parents without one. `/var` uses `AddFile` (add-only); `/etc` uses `UpsertFile`. Generate the machine id with `crypto/rand` when empty. The transient check reads `deployPrefix + "/usr/lib/ostree/prepare-root.conf"` once when any `/etc` stanza exists. The SELinux-enabled check scans `tree.Paths()` for a path containing `/selinux/` and ending `/contexts/files/file_contexts`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/seed/`
Expected: PASS (old `Inject` tests included).

- [ ] **Step 5: Commit**

```bash
git add bootc-qcow2-builder/internal/seed/inject.go bootc-qcow2-builder/internal/seed/inject_test.go
git commit -m "seed: Seed writes files to both destinations with resolved labels"
```

---

### Task 4: Cutover — pipeline, CLI, deletion of the k3s seeder

**Files:**
- Modify: `bootc-qcow2-builder/internal/pipeline/offline_build.go` (seed step)
- Modify: `bootc-qcow2-builder/internal/cli/cli.go`, `bootc-qcow2-builder/internal/cli/usage.go`
- Modify: `bootc-qcow2-builder/internal/pipeline/seed_pipeline_test.go` (rewrite), `bootc-qcow2-builder/internal/cli/cli_test.go`
- Delete: `bootc-qcow2-builder/internal/seed/config.go`, `generate.go`, `config_test.go`, `generate_test.go`
- Delete from `inject.go`: the old `Inject` (keep `Seed`, `InjectMachineIDKarg`, `ancestorsOf`, `selinuxXattr`)

**Interfaces:**
- Consumes: Tasks 1-3 (`Load`, `Select`, `Seed`, `InjectMachineIDKarg`).
- Produces: `pipeline.SeedSpec{ Machine *seed.Machine }` — the CLI selects the machine; the pipeline seeds it.

- [ ] **Step 1: Write the failing tests**

- `seed_pipeline_test.go` rewrite: `DefaultSyntheticBootcImage()` carries **no** k3s config; extend it with `/usr/etc/hosts` labeled `system_u:object_r:net_conf_t:s0` (so the e2e exercises inheritance). Build it with a manifest that holds one machine with a pinned `machine_id`, `/var/lib/ucore/hostname` (`content`, `0o600`) and `/etc/hosts` (`content`, `0o644`, no explicit label). Assert in the ext4 root: both files with modes and labels (`var_lib_t`, `net_conf_t` inherited), `/var/lib/dbus/machine-id` with `system_dbusd_var_lib_t`, and the BLS `systemd.machine_id=` argument. This test fails on the current code (the motivating red test).
- `cli_test.go`: extend `TestRunSeedUsageErrors` with `no node, two machines` → exit 2 naming `--node` (Review Focus 3); add `single machine, no --node` → proceeds past selection (fails later on the image, exit 1, not 2).

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/pipeline/ ./internal/cli/`
Expected: FAIL (API mismatch).

- [ ] **Step 3: Implement the cutover**

`cli.go`: load with `seed.Load`; select with `manifest.Select(opts.seedNode)`; build `SeedSpec{Machine: m}`; drop the `cfg.Nodes` check. `usage.go`: describe the two destinations and the two `/etc` regimes in four lines. `offline_build.go`: replace the step-3a block — `machineID, err := seed.Seed(tree, seedSpec.Machine, deployPrefix, logf)`, then `seed.InjectMachineIDKarg(tree, machineID, "/boot/loader.0/entries/ostree-0.conf")`. Delete the files listed above; the deletion removes the `GenerateToken`, `FilesFor`, k3s merge and label-map code from the tool.

- [ ] **Step 4: Run the whole suite**

Run: `cd /Users/caxu/ucore/bootc-qcow2-builder && gofmt -l internal/ && go vet ./internal/... ./cmd/... && go test ./internal/... && ./hack/check-exec-command.sh`
Expected: all clean, all pass.

- [ ] **Step 5: Commit**

```bash
git add -A bootc-qcow2-builder/internal/seed bootc-qcow2-builder/internal/pipeline bootc-qcow2-builder/internal/cli
git commit -m "seed: switch the tool to the files-only manifest"
```

---

### Task 5: Generator — cluster table (main repository)

**Files:**
- Create: `seedgen/go.mod` (`module ucore-seedgen`, deps `github.com/BurntSushi/toml v1.6.0`, `gopkg.in/yaml.v3 v3.0.1`)
- Create: `seedgen/table.go`, `seedgen/main.go`, `seedgen/table_test.go`

**Interfaces:**
- Consumes: the current `bootc-qcow2-builder/internal/seed/config.go` validation code, relocated verbatim (including the device-name, IP, control-character and token rules).
- Produces:
  ```go
  type Cluster struct { Name, Token, AuthorizedKeys, ShadowCore string; DNS bool }
  type Node struct { Name, Role, MAC, IP, Gateway, Interface, MachineID string; DNSServers, TLSSan, ExtraEnv []string }
  type Table struct { Cluster Cluster; Nodes map[string]*Node }
  func LoadTable(path string) (*Table, error)
  func (t *Table) GenerateToken(w io.Writer) (string, error) // relocated behavior: single node generates and prints once; multi node without a token refuses
  ```

- [ ] **Step 1: Write the failing tests**

Relocate `config_test.go` (all cases: valid table, every error case, the example-file load, credential-file cases, token tests) into `seedgen/table_test.go`, pointing `LoadTable` at `../examples/nodes.toml`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /Users/caxu/ucore/seedgen && go test ./...`
Expected: FAIL (module empty).

- [ ] **Step 3: Implement `table.go` and a stub `main.go`**

`table.go` is the relocated `config.go` body with the two renames above. `main.go` parses `--table`, `--image-config`, `--out` and exits with a "not implemented" error for now.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./... && gofmt -l . && go vet ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add seedgen/
git commit -m "seedgen: cluster table parsing and validation"
```

---

### Task 6: Generator — manifest emission

**Files:**
- Create: `seedgen/emit.go`, `seedgen/emit_test.go`
- Modify: `seedgen/main.go` (complete the CLI)

**Interfaces:**
- Consumes: Task 5 `Table`/`GenerateToken`; the relocated generation logic from the current `generate.go` (`envFile`, `k3sConfig`, `nmKeyfile`, `hostsFile`, `labelFor`).
- Produces: `func EmitManifest(t *Table, node string, imageK3sConfig []byte) (*MachineDoc, error)` where `MachineDoc` is the TOML-encoding struct: `name`, `machine_id`, and `[[files]]` entries (`path`, `mode`, `content` or `source`, `label`).

- [ ] **Step 1: Write the failing tests**

For the valid two-node table plus a small image k3s config, assert the emitted `MachineDoc` for `hci-01`:
- Stanzas: `/var/lib/ucore/hostname` (0600, `var_lib_t`), `/var/lib/k3s/env` (0600, `var_lib_t`), `/var/lib/k3s/config.yaml` (0600, `etc_t`, merged content holds `flannel-iface`, `node-ip`, `selinux: true`), the NM keyfile (0600, `NetworkManager_etc_rw_t`), `/var/etc/hosts` (0644, `net_conf_t`) when `dns = false`.
- Credentials become `source` stanzas at `/var/lib/ucore/authorized_keys` and `/var/lib/ucore/shadow-core` (0600, `var_lib_t`) pointing at the copied file names.
- `machine_id` passes the table value through (or stays empty).
- TOML round-trip: encode with BurntSushi, assert the bytes contain `[[machines.files]]` and a `path = "/var/lib/k3s/env"` line; assert every emitted path starts `/var/` or `/etc/`, every mode is in range, every label matches `^[A-Za-z0-9_]+$` (schema-drift guard).
- Adapt the relocated `generate_test.go` behavior cases (env file content for init and server roles, `extra_env`, the no-token failure, the merge failure on an empty image config).

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./...`
Expected: FAIL.

- [ ] **Step 3: Implement `emit.go` and complete `main.go`**

`emit.go` relocates the generation functions and the `labelFor` map, and emits explicit labels per stanza (the map values). `main.go`: `--out` defaults to `seeds/`; for each node write `seeds/<name>.toml` containing exactly one `[[machines]]` entry; copy `authorized_keys`/`shadow_core` into `seeds/` (mode `0600`) and reference them relatively; print a generated token exactly once.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./... && gofmt -l . && go vet ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add seedgen/
git commit -m "seedgen: emit per-machine seed manifests"
```

---

### Task 7: Examples, docs, changelog

**Files:**
- Create: `examples/seed/hci-01.toml`
- Modify: `examples/nodes.toml` (header: this file feeds `ucore-seedgen`)
- Modify: `bootc-qcow2-builder/README.md` (seed section), `README.md` (seed section), `bootc-qcow2-builder/CHANGELOG.md`

- [ ] **Step 1: Write the example manifest**

`examples/seed/hci-01.toml`: one machine, pinned `machine_id`, `content` stanzas for `/var/lib/ucore/hostname`, `/var/etc/hosts` (0644, `net_conf_t`), the NM keyfile (`0o600`, `NetworkManager_etc_rw_t`), and a `source` stanza for `/var/lib/ucore/authorized_keys`. Verify it loads: write a temporary Go test or use the built CLI with a bad image ref and check the error is the image, not the manifest.

- [ ] **Step 2: Update the docs**

README sections describe the two-step flow (`ucore-seedgen` then `bootc-qcow2-builder --seed`), the two destinations, and the two `/etc` regimes. CHANGELOG gains one section under `## Unreleased` for the schema break and the generator, in the house style.

- [ ] **Step 3: Verify and commit**

Run: `cd /Users/caxu/ucore/bootc-qcow2-builder && go test ./internal/...`
Expected: PASS.

```bash
git add examples/ README.md bootc-qcow2-builder/README.md bootc-qcow2-builder/CHANGELOG.md
git commit -m "docs: the files-only seed workflow"
```

---

### Task 8: Live acceptance gate (QEMU)

**Files:**
- Create: `docs/superpowers/plans/2026-12-21-files-only-seed-verification.md` (results log)

**Interfaces:**
- Consumes: everything above; the two-node QEMU harness and OVMF flow from the prior plan (`docs/superpowers/plans/2026-12-21-machine-identity-image.md`).

- [ ] **Step 1: ucore-hci regression (transient /etc, /var channel)**

Build the ucore-hci image, run `seedgen --table=examples/nodes.toml --out=seeds/`, build `seeds/hci-01.toml` with the tool, boot under OVMF/QEMU, and verify on the serial console: the host name is `hci-01`, `/etc/NetworkManager/system-connections/hci-01.nmconnection` is staged 0600, `/etc/hosts` holds the cluster entries, `/etc/machine-id` and the `systemd.machine_id=` kernel argument agree, and `k3s.service` is active.

- [ ] **Step 2: fedora-bootc /etc channel (persistent /etc)**

Pull a stock persistent-`/etc` bootc image (for example `quay.io/fedora/fedora-bootc:45`), write a manifest with a pinned `machine_id`, `/etc/hostname`, `/etc/hosts`, and one NM profile, build, boot, and verify with `ls -Z` that the files exist with correct content and labels.

- [ ] **Step 3: bootc upgrade survival (the gate)**

Inside the same VM, run `bootc upgrade` (or `bootc switch` to a second tag), reboot, and re-verify content and labels. If the seeded `/etc` content or labels do not survive, STOP: the spec forbids shipping the `/etc` channel unverified. Record the outcome in the verification doc either way.

- [ ] **Step 4: Record results and commit**

```bash
git add docs/superpowers/plans/2026-12-21-files-only-seed-verification.md
git commit -m "verify: live acceptance of the files-only seed"
```

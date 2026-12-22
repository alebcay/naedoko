# Repo-Backed Management Plane + Deferred Minors Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `bootc upgrade`/`bootc switch` work on repo-backed disks (fedora-bootc), and clear the eight deferred minors.

**Architecture:** F1 reuses the proven repoless machinery: synthesize a merge commit (same tree as the container commit, plus the bootc metadata keys) and deploy that instead of the raw container commit. F2 is empirical: after F1, a live `bootc upgrade` decides whether boot entries staged at runtime boot on their own (libostree inherits bootconfig) or need the `[sysroot] bootloader` setting and a boot-path alignment; the plan stops and asks if the alignment would require a separate `/boot` partition.

**Tech Stack:** Go, QEMU/OVMF for the live gates.

**Spec:** `bootc-qcow2-builder/docs/superpowers/specs/2026-12-21-files-only-seed-design.md` (goals section) and the findings in `docs/superpowers/plans/2026-12-21-files-only-seed-verification.md`.

## Global Constraints

- Unprivileged, offline, pure Go; `hack/check-exec-command.sh` stays green.
- ASD-STE100 for comments, errors, docs.
- Per task: gofmt clean, vet clean, suites green, one commit.
- Tasks 1-5, 7 run in `bootc-qcow2-builder/` or `seedgen/`; task 6 needs QEMU and podman (both present on this host).

## Stop condition

If the live gate (task 6) shows that booting runtime-staged deployments requires a separate `/boot` partition, stop and present the options. Do not change the partition layout silently.

---

### Task 1: seed minor cleanups (M8, M9, M19)

- [ ] RED: `label_test.go` — `/var/lib/dbus-broker/x` resolves to `var_t`, not the machine-id label; `inject_test.go`/`label_test.go` unchanged otherwise.
- [ ] GREEN: `label.go` — the dbus floor and fallback match `== "/var/lib/dbus"` or prefix `"/var/lib/dbus/"`.
- [ ] RED→GREEN: `treeHasFileContexts` loses its unused `deployPrefix` parameter (call sites updated).
- [ ] M19: lift the duplicate-stanza-path case out of `TestLoadRejects` into its own `TestLoadRejectsDuplicateStanzaPath`.
- [ ] Suites green; commit.

### Task 2: walk budget scales with the image (M17)

- [ ] RED: `walk_budget_test.go` — a chain whose superblock declares many inodes walks past the old fixed cap (set `maxWalkEntries` low, inos high); a hostile chain still rejected.
- [ ] GREEN: the budget limit becomes `max(maxWalkEntries, 4*sb.inos)` in `BuildTree` and `Parse`.
- [ ] Suites green; commit.

### Task 3: golden manifest pair + mode docs + README (M12, M14, M16)

- [ ] `seedgen` gains a golden test: emit manifests for a fixed two-node table, compare byte-for-byte with `seedgen/testdata/golden/*.toml` (`UPDATE_GOLDEN=1` rewrites).
- [ ] Tool-side test loads `../../../seedgen/testdata/golden/hci-01.toml` with `seed.Load` — schema drift between generator and tool fails someone's suite.
- [ ] Docs: `mode` must be written `0o…` (usage text + example comment).
- [ ] READMEs: manifest first, generator second; how to build `ucore-seedgen` and extract `config.yaml`.
- [ ] Suites green; commit.

### Task 4: merge-commit synthesis for repo-backed inputs (F1)

- [ ] RED: a repo-backed pipeline test builds the synthetic repo-backed image and asserts the staged refs/heads/default commit object carries `ostree.manifest-digest`, `ostree.manifest`, `ostree.container.image-config`, `ostree.bootable` and `version`, and that the deployment prefix and boot symlinks use the synthesized hash.
- [ ] GREEN: new `synthMergeCommit(store, containerCommit, cm repolessCommitMeta)` in `offline_build.go` (or helpers): parse the container commit with `ParseCommitReal`, carry its metadata/timestamp/subject/body, add the bootc keys, `ostree.SynthCommit` with `Parent` = container commit and the container's tree/meta hashes; register the object in the store; stage it into `/ostree/repo/objects/`; the deployment uses the new hash.
- [ ] Extend `SynthMetaValue` with an `ay` (byte-array) type if the container commit carries such metadata values.
- [ ] Suites green; commit.

### Task 5: repo config gets a bootloader policy (F2 part 1)

- [ ] RED→GREEN: `bareRepoConfig` gains `[sysroot] bootloader=none` (raw `ostree admin deploy` no longer runs grub2-mkconfig); the pipeline tests assert the config text.
- [ ] Suites green; commit.

### Task 6: live gates (F1+F2, ucore regression, M18)

- [ ] Build fedora-bootc:45 with a seeded manifest; boot; run `bootc upgrade` (network via slirp); verify it stages, reboots, and the seeded files/labels/machine-id survive. This decides F2's remainder.
- [ ] ucore regression: rebuild + boot + k3s + identity assertions stay green.
- [ ] M18: in the fedora-bootc round, drop explicit labels from one `/etc` stanza; verify the always-printed warning on the serial output and the inherited label on the booted machine.
- [ ] Record results in the verification doc; if the stop condition hits, stop and present options.
- [ ] Commit the verification doc update.

### Task 7: CHANGELOG + README updates

- [ ] CHANGELOG: the management-plane fix replaces the known-limitation note (or scopes it, per task 6's outcome).
- [ ] Commit.

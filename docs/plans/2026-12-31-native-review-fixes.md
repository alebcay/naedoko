# Composefs-native review fixes: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:subagent-driven-development or superpowers:executing-plans
> to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** fix the accepted findings of the find-bugs and
code-simplifier review of the composefs-native surface, with all pins
either holding or re-pinned deliberately.

**Architecture:** correctness fixes first (detection semantics,
injection hardening, labeling, seed paths, meta.json shape), then the
safe simplifications on top, then re-pins and gates. The four
byte-pin-risky consolidations are deferred and recorded.

**Tech Stack:** pure Rust; no new dependencies or subprocesses.

**Spec:** the reconciled findings of the 2026-12-31 review (eight
agents: six find-bugs, two simplifiers), verified against upstream
bootc, composefs-rs, the OCI image-spec, and e2fsprogs sources.

## Global Constraints

- Ostree/repoless pins hold byte-identically: `26aec091…`, the ext4
  golden writer digest, the three log lines, both staging-line forms,
  `8ab1345f…`.
- The native compose pin re-pins where fixes change root-filesystem
  bytes (labeling, meta.json, etc/.updated); the new pin is computed
  and recorded. The xfs pin re-pins likewise.
- Tests memory-backed; no new `std::process::Command`; AGENTS.md gate
  set on the tip in debug AND release.

---

### Task 1: Detection semantics (detect.rs)

- [ ] Two-pass per layer: fold the layer's whiteouts/opaques against
  the accumulated state first, then insert the layer's non-whiteout
  entries (OCI layer.md: whiteouts only affect lower layers). Add
  tests: same-layer whiteout-after-marker must not delete the marker
  (both directions: prepare-root-after-opaque must stay Repoless;
  marker-after-whiteout must stay ComposefsNative).
- [ ] Apply the same two-pass model to `flatten.rs`'s whiteout fold
  (same class; content assembly must agree with detection). Verify
  all existing pins hold (real fixtures never relied on the buggy
  order; the test helpers sort names).
- [ ] Restrict the repo-config alias: `.wh.ostree` no longer clears
  `sysroot/ostree/**` (only the `sysroot/ostree → ostree` direction
  applies to the config set; composefs artifacts keep both directions
  since both spellings are recordable). Update
  `detect_whiteout_alias_ostree_clears_sysroot` to the corrected
  semantics and add the symlink-only-removal case (must stay Ostree).
- [ ] `.ostree.cfs` gets the same directory restriction as the
  suffix branch (root, `ostree/**`, `sysroot/**` only). Test: a stray
  `usr/share/doc/pkg/.ostree.cfs` does not count.
- [ ] Artifact gate accepts hardlink tar entries
  (`is_file() || is_hard_link()`); bootc marker requires
  `!is_dir()`. Tests for both.
- [ ] Empty image config errors (BadManifest) instead of yielding
  Absent; add the `labels` alias to the digest/config parsers so both
  read the same key set. Tests.

### Task 2: Injection and error-swallowing (boot.rs, sysroot.rs, mod.rs)

- [ ] Validate `canonical_ref` on the native path (promote
  `validate_canonical_ref` to pub(crate), call before OriginSpec).
  Test: a newline tag errors the native build.
- [ ] `collect_kargs_d` rejects kargs containing `\n`, `\r`, or NUL
  with a named error (mirroring `validate_pretty_name`). Test.
- [ ] kargs.d parse failures propagate (remove the silent `continue`);
  add `deny_unknown_fields` to `KargsConfig` to match upstream bootc.
  Tests: typo'd TOML, missing `kargs` key, unknown field all error.
- [ ] Native kver-scan: replace `unwrap_or_default()` with `?`.
- [ ] Native PRETTY_NAME: propagate the validation error instead of
  the silent digest fallback; resolve the dangling comment.
- [ ] Seed machine-id injection: propagate failures; no silent
  compat-only seeding. Test the failing-injection path.
- [ ] Fix the stale comment at sysroot.rs:1525 (describes a function
  that does not exist).

### Task 3: Labeling (label.rs)

- [ ] Add `/composefs/bootc` to the storage labeling pass.
- [ ] Label the object store: shard dirs and payload files
  (`system_conf_t`), mirroring the ostree pass; correct the false
  comment.
- [ ] Verify `/state/os/default/var` against bootc's own policy
  (fetch bootc-src state/initramfs sources); align with the ostree
  twin (`var_t`) if bootc expects it; otherwise document the
  divergence.
- [ ] Re-pin the native ext4 + xfs compose pins; update any
  xattr-asserting tests and the oracle workflow greps.

### Task 4: Seed paths (naedoko-seed)

- [ ] `booted_to_tree` native branch: key on the disk-root
  `/state/deploy/` prefix and map `/var` stanzas to
  `/state/os/default/var`; no alien `/ostree` paths.
- [ ] Native transient-`/etc` refusal: parse `[etc]` from
  `usr/lib/composefs/setup-root-conf.toml` and refuse `/etc` stanzas
  when transient (the marker file already gates detection; parse its
  content here). Tests: a /var stanza lands under
  /state/os/default/var; a /etc stanza on a transient-etc native
  image errors.

### Task 5: meta.json and origin shape (repo.rs, docs)

- [ ] Emit `read-only-compatible` (kebab-case) per composefs-rs
  serde. Verify against bootc's own writer whether `extra: [2]`
  stays (if bootc writes FormatConfig with extra, keep; if it uses
  single(V1), emit `{"default": 1}` only). Update the exact-bytes
  test, the doc example, and re-pin.
- [ ] Fix the doc's `.origin` `[boot]` digest key (`digest`, not
  `boot_digest`).
- [ ] `DeploymentId::from_hex` validates (128 lowercase hex) or the
  invalid state is unrepresentable.
- [ ] Drop `etc/.updated` when cloning usr/etc into the deployment
  (mirror bootc's initialize_state). Test.

### Task 6: Workflow and small hardening

- [ ] Fix the fsck skip-gate: grep the real skip message, drop
  `|| true`, correct or drop the `NAEDOKO_EROFS_UTILS` path.
- [ ] Add the dump-on-symlink assumption comment (>=60-byte target).
- [ ] Karg parse: malformed descriptors (`v3-`, `sha1-`,
  `sha512-16/99`) error instead of `continue` (upstream parity);
  single `split_cmdline` pass. Tests.
- [ ] Hex decode diagnostics report the byte value, not Latin-1.
- [ ] hasher `add_block`: debug_assert + documented panic contract.

### Task 7: Safe simplifications (behavior-preserving)

- [ ] `MarkerSets` struct in detect.rs (after Task 1's semantics fix).
- [ ] One `hex_encode`; shared sharded-path helper; digest impl
  macro; `to_karg` four-arm collapse.
- [ ] `render_origin_ini` single literal; repo entry constructors.
- [ ] Dead parameters (`_layer_paths`, `_manifest_json`); dummy-const
  removal; metacopy redundant length check; gpt dead tuple.
- [ ] `apply_paths` dedupe; `deploy_prefix`/`esp_uuid` helpers;
  `commit_tree_with` mode enum; flatten log helper.
- [ ] Narrative comments pruned to decisions (per AGENTS.md).

### Task 8: Re-pins, docs, gates

- [ ] Compute and record the new native ext4 + xfs pins; update
  e2e/oracle expectations that changed for a reason (labels,
  meta.json).
- [ ] Update docs/composefs-native.md and the roadmap: the fixes, the
  deferred risky consolidations (recorded), the deferred decoy
  matching.
- [ ] Full gate set debug + release; windows clippy via CI.

## Deferred (recorded in the roadmap, not fixed)

- The four byte-pin-risky consolidations (loader entries,
  sync-kernel, subtree copies, repo-entry loops) — need a byte-diff
  harness; the code documents the deliberate separation.
- Function-splitting proposals for `run_inner` and
  `assemble_native_sysroot_tree`.
- `ends_with` decoy matching in predicates (Go-anchor-faithful).

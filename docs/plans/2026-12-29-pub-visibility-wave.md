# Pub-visibility wave (2026-12-29)

Authority: `.superpowers/audit/pub-visibility-analysis.md` (inventory of
26 foreign-test-only pub items, ~45 own-test-blocked items, zero
consumers, one broken fuzz target). The owner approved the four
proposed waves. One branch, four tasks: C and A and D parallel over
disjoint files, B after A (shared test files).

## The ruling (Task C's content, recorded here as its authority)

The readers and verifiers of the format crates are deliberate public
verification API. Their consumers are the pipeline's integration
tests, which verify emitted disk images through them, the crates' own
oracle suites, and the fuzz targets. They are not demotion
candidates. Named surfaces: `naedoko-xfs::verify` (`verify_image`,
`walk_image`, `NodeKind`), `naedoko-erofs::verify` (`validate`,
`parse`), the `naedoko-ext4` reader (`FileSystem` and its types),
`naedoko-qcow2::read` (`Qcow2Reader` and its methods),
`naedoko-ostree::flatten` (`flatten`, `LayerSource` — fuzz entry
surface), the `naedoko-gvariant` decoder's introspection surface
(`Type` methods, `Kind`, `TypeError`, `MAX_DEPTH`, `Value::print`),
and the `naedoko-ostree` loader/store surface (`normalize_entry_name`,
`valid_rel_path`, `load_object_store`, `UmaskHoldGuard`, `write_repo`).

Test-support APIs with no production consumer are deliberate
test-support surface: `naedoko-block`'s `InMemory` moves to a dev-only
testutil crate (Task B); `naedoko-oci-image`'s
`resolve_image`/`resolve_docker_save_dir` (and the resolution steps
`resolve_archive`/`resolve_oci_layout`/`docker_save_manifest_json`)
stay and are documented as fixture APIs.

Fuzz-target entry points are inherently pub: fuzz harnesses are
separate crates and cannot see `pub(crate)`.

With this ruling, every pub item in the workspace is either
production-consumed, documented verification or test-support surface,
or a demotion candidate that Task A or B removes. The `selinux`
crate's surface is explicitly out of scope: its freeze is a separate
owner decision.

## Global constraints

- No emitted-byte changes: this wave touches pub visibility,
  rustdocs, tests, test scaffolding, and CI only. Every digest pin
  (ext4 golden writer, compose full-disk, erofs determinism, the three
  log lines) holds unchanged.
- Workspace lints, no new external dependencies (naedoko-testutil is
  workspace-internal), no new `os/exec` sites, tests stay
  memory-backed, nothing under `.superpowers/` is ever committed.
- Conventional commits, imperative subjects. Where a test assertion
  changes to an independent literal, cite the spec source in a
  comment.
- Task D touches `.github/workflows` and `AGENTS.md`; the zizmor gate
  runs at wave exit because workflows change.

## Tasks

- **T-C** (worktree `pv-task-c`): rustdoc the ruling onto each named
  surface (module docs naming the role and consumer classes); no
  signature changes.
- **T-A** (worktree `pv-task-a`): rewrite the constants/trivia
  assertions to independent values (qcow2 `MAGIC`, gpt `SECTOR_SIZE`,
  gpt `type_guid::*`, xfs `EntrySpec::is_dir`), demote those items,
  fix the broken `validate_tar` fuzz import (pub again, rustdoc naming
  the fuzz consumer), and treat the zero-consumer leftovers
  (delete-or-demote, compiler-verified; selinux excluded).
- **T-D** (worktree `pv-task-d`): `hack/check-fuzz-builds.sh` gate
  script (cargo check per fuzz workspace), CI step on the Linux cell,
  `AGENTS.md` gate list.
- **T-B** (wave worktree, after A lands): new `naedoko-testutil`
  crate holding `InMemory`; dev-dependency wiring and import rewrites
  at ~50 sites; `naedoko-block`'s pub surface reduces to production
  API.
- **T5** (controller): roadmap record, full gate set including
  zizmor, ff-merge to main, push.

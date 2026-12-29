# Find-bugs fix wave (2026-12-29)

Authority: `.superpowers/findbugs/2026-12-29-fullpass-report.md` (ten
Medium, about twenty-four Low findings, every Medium verified against the
code). The owner ordered all Medium and Low findings fixed. This plan
records the task split, the rulings each fix needs, and the gate plan.

## Goal

Fix every Medium and Low finding from the full-workspace find-bugs pass
in one wave. Hostile-input behavior gets stricter; benign-input output
stays byte-identical. Divergences from the Go anchor that this creates
are rustdoc'd at the divergence site and recorded in the wave record in
`docs/plans/2026-12-27-rust-phase5.md` (the controller writes the record,
tasks never edit it).

## Global constraints

- Every byte pin holds: the ext4 golden writer build digest, the
  compose-tests full-disk digest, the xfs and erofs determinism pins, and
  the three byte-pinned log lines. Benign inputs must produce
  byte-identical output to `5206b5b`. Hostile-input rejection paths are
  new errors, never changed bytes.
- Workspace lints: `unwrap_used`/`expect_used` denied; release
  `overflow-checks` on, so all hostile-derived arithmetic is checked.
- No new `os/exec` call sites. No new external dependencies; the only
  new dependency edge is workspace-internal (`naedoko-seed` ->
  `naedoko-selinux`, ruling 7).
- One finding per commit where sensible, conventional format, imperative
  subject. A test pins every fixed behavior.
- Tasks touch only the crates and files their brief lists. The roadmap,
  `.superpowers/`, and other crates' files are out of bounds.

## Rulings

1. **ostree LZMA limit (M1).** Pass a real memory limit to
   `LzmaReader::new_mem_limit` sized from `MAX_METADATA_BYTES` plus
   decoder overhead, not `u32::MAX`. This restores the Go anchor's
   loud-rejection behavior rather than diverging from it.
2. **ostree walk budget (M2).** Charge the budget per entry visit, add a
   decompressed-metadata-bytes leg with a fixed 1 GiB ceiling (the
   ostree store has no bounded device to derive from; the ceiling is a
   product constant, rustdoc'd), and add a bounded LRU memo (128
   entries) so honest revisits of one dirtree do not re-decompress it.
   Extend the budget cross-references the sibling readers carry.
3. **ostree symlink type (M3).** Carry `is_symlink` on `WalkEntry` and
   branch on it in the pipeline consumer. A symlink with an empty target
   errors at materialize time with a named error; the Go anchor emits an
   empty-target symlink, but the writers already reject empty targets,
   so the error at the boundary is the honest behavior. Rustdoc the
   divergence.
4. **BLS PRETTY_NAME (M4).** Reject os-release PRETTY_NAME values that
   contain control characters (newline, carriage return, NUL, and the
   rest of C0) with a named pipeline error. BLS has no escape syntax, so
   rejection is the only sound option. The Go anchor shares the flaw;
   rustdoc the divergence.
5. **kver validation (M5).** Validate kver against
   `[A-Za-z0-9._+-]+` at both sources (the `ostree.linux` label and
   module directory names) with a named error. Real kernel versions
   (Fedora, RHEL, local `+` versions) fit. Rustdoc the divergence.
6. **build_dir depth (M6).** Cap the composefs spec builder recursion at
   1024 directory levels with a named error. The Go anchor relies on
   growable goroutine stacks and has no cap. Rustdoc the divergence.
7. **seed subs matching (M7).** Replace the seed policy prefix match
   with `naedoko-selinux`'s component-boundary and wildcard matcher via
   a new workspace-internal dependency. This makes the product's two
   labelers agree and makes the restorecon promise in
   `docs/seed-manifest.md` true. The Go anchor has the plain-prefix bug;
   rustdoc the divergence.
8. **ext4 walk budget (M8).** Mirror the xfs reader's three-leg budget
   (entries, path bytes, reads) with image-derived ceilings. Rust-only
   hardening; extend the budget cross-references.
9. **erofs walk memo (M9).** Memoize decoded file content per nid for
   the walk's duration and share it through `Arc`, so retained entries
   alias rather than copy. `ReadEntry::content` becomes `Arc<Vec<u8>>`;
   consumers deref as slices. Emitted bytes do not change; update
   `docs/erofs.md`'s coverage-gap note if it describes the old behavior.
10. **ext4 journal i_blocks (M10).** Count the extent tree's index
    blocks, matching the file, symlink, and directory call sites fixed
    in `762e83c`. Check the Go anchor: if Go shares the omission, the
    fix diverges and is recorded; if Go is correct, this restores
    parity. Unreachable at the pipeline's block size (4096), so the
    golden digest holds.
11. **pipeline year parsing (Low).** Mirror the Go anchor exactly:
    years outside the 4-digit range fall back to the fallback timestamp
    instead of looping.
12. **library disk_gib (Low).** `run_offline_bootable_fs` validates
    `2..=4096` like the CLI.
13. **seed policy type charset (Low).** Fail with a named error when the
    image's file_contexts carries a type that does not match
    `SELINUX_TYPE_RE`.
14. **seed regex drop (Low).** Record the divergence in the module
    rustdoc. Library crates have no logging channel; adding one is out
    of scope for this wave.
15. **ext4 writer limits (Low).** The indexed-directory hash-collision
    limit and the ~9.5 TiB backup-group cap are documented as input
    contracts in the writer rustdocs; multi-level htrees and
    `group_nr` wrapping are out of scope for this wave.
16. **oci-image digest (Low).** Reject any `.` in a digest's hex part,
    restoring the Go anchor's `strings.ContainsAny` semantics.
17. **oci-image read caps (Low).** Cap manifest, config, and index blob
    reads at 64 MiB with a named error.
18. **erofs allows and test (Low).** Remove the blanket module allows
    and delete anything they were hiding; rewrite the source-text-pinned
    error-contract test to drive the error paths directly.

Findings with no ruling here follow the fix stated in the report
verbatim.

## Tasks

- **T1** (worktree `fb-ostree-oci`): ostree M1, M2, M3 including the
  `materialize.rs` consumer; ostree Lows (write_repo hex validation,
  synth checksum u32 check); oci-image Lows (single-dot digest, NUL in
  entry names, read caps).
- **T2** (worktree `fb-ext4-erofs`): ext4 M8, M10; ext4 writer Lows
  (first-fit hint, chunked-allocation retry, content buffering, journal
  comment, limit docs); erofs M9; erofs Lows.
- **T3** (worktree `fb-small-crates`): seed M7 and Lows; xfs Lows
  (quota-inode nlink exemption, duplicate shortform xattr rejection);
  fat Lows (chain-entry error, doc fix); qcow2 Low (host-offset check);
  gvariant Low (pin comments).
- **T4** (wave worktree, after T1-T3 land): pipeline M4, M5, M6; the
  remaining pipeline Lows (origin newline rejection, year rule,
  disk_gib clamp, unknown-filesystem error, copy_at EOF error, signal
  cleanup file handling, label upsert propagation).
- **T5** (controller): wave record in the phase-5 roadmap, fix-wave
  report, full gate set on the tip, ff-merge to main.

T1, T2, and T3 run in parallel in isolated worktrees over disjoint
crates; the controller rebases them into the wave branch sequentially
and reviews each. T4 starts from the wave branch so it sees T1's
`WalkEntry` change.

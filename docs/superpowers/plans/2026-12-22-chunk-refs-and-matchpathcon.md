# Chunk-Layer Refs + matchpathcon Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cut the first-upgrade bandwidth to near-zero by pre-staging chunk-layer refs, and make seed label resolution follow the image's SELinux policy (matchpathcon) instead of parent-directory inheritance.

**Architecture:** A chunk layer's ostree-rs-ext commit is a flat tree of files named by their own 64-hex `.file` checksum (content = the object), a default dirmeta (root:root 0755, no xattrs), and a bare commit (no parent/subject/metadata, timestamp 0) — verified against `Importer::finish_import_object_set` in ostree-rs-ext. The merge only resolves the ref; the tree is never read (`unencapsulate_base`: cached → ensure-ref → continue), and every chunk object is inside the deployed commit's closure, so the tool's staged repo holds them all. matchpathcon parses the image's `file_contexts` (anchored ERE, stem-length priority, last-match-wins) between exact-node inheritance and the parent chain.

**Tech Stack:** Go 1.x, QEMU/OVMF for the live gates.

**Spec:** The verification record `docs/superpowers/plans/2026-12-21-files-only-seed-verification.md` names both as follow-ups; the seed spec defers matchpathcon explicitly.

## Global Constraints

- Unprivileged, offline, pure Go; `hack/check-exec-command.sh` stays green.
- ASD-STE100 for comments, errors, docs.
- Per task: gofmt/vet clean, suites green, one commit.
- The chunk-commit shape must match `finish_import_object_set` exactly (sorted BTreeSet order, default dirmeta, timestamp 0, no metadata).

## Stop condition

If the live upgrade round shows bootc rejecting the synthesized chunk commits (fetch errors, prune errors), stop and record; do not guess at format variants.

---

### Task 1: chunk-layer refs (repo-backed)

**Files:** Modify `internal/pipeline/offline_build.go` (stageRepositoryFromLayers collects per-layer object sets; new stageChunkLayerRefs), test in `offline_build_test.go`.

- [ ] RED: a fixture with two layers — layer 0 the commit layer, layer 1 an object-set chunk (reuse the existing fixture's objects split out). Assert: blob refs exist for BOTH layers; the chunk ref resolves to a commit whose dirtree is flat files named by checksum; the commit has no parent and timestamp 0.
- [ ] GREEN: collect per-layer `.file` checksums in stageRepositoryFromLayers; synthesize+stage the chunk commits (SynthDirMeta/SynthDirTree/SynthCommit); write `ostree/container/blob/sha256_3A_<digest>` refs for every ostree layer past the first.
- [ ] Suites green; commit.

### Task 2: matchpathcon label resolution

**Files:** Create `internal/seed/policy.go` (+ test), modify `internal/seed/label.go`, `inject.go`, pipeline wiring, `seed_pipeline_test.go`.

- [ ] RED: policy parse+match tests with real file_contexts snippets (`/etc/hostname` → hostname_etc_t, anchored regexes, stem priority, last-wins, comments, continuation lines, filetype constraints skipped).
- [ ] GREEN: `ParseFileContexts` + `matchPathContext`; resolveLabel gains the policy pass (explicit > exact node > policy > parent chain > defaults); the warning fires only past the policy; Seed locates the image's file_contexts once.
- [ ] e2e: the synthetic image ships a file_contexts with `/etc/hostname`; the seeded label-less /etc/hostname stanza resolves to hostname_etc_t with no warning.
- [ ] Suites green; commit.

### Task 3: live gates

- [ ] fedora-bootc: build → `bootc upgrade` shows `layers already present: >0; layers needed: <few` (bandwidth cut), reboots, identity + labels survive; `ls -Z /etc/hostname` shows the policy type live.
- [ ] ucore quick regression: build → boot → k3s + identity green.
- [ ] Verification doc + commit.

### Task 4: CHANGELOG + README

- [ ] CHANGELOG sections for both features; README note on the bandwidth behavior. Commit.

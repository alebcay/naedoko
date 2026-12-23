# CI PR Gates and Dependabot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enforce the AGENTS.md commit rule on pull request titles, audit the workflow files with zizmor on pull requests, and batch dependency updates per ecosystem through dependabot.

**Architecture:** Two new PR-gated workflows, commitlint on the title and zizmor on `.github/workflows/**`, plus a pinning and permissions pass over the four existing workflows so zizmor runs with its default config and no allowlists. A dependabot config opens one batched PR per ecosystem per week and keeps the SHA pins fresh. Every new job uses first-party actions only, plus pipx and npm installs, so the gates add no third-party action to the audit surface they create.

**Tech Stack:** GitHub Actions, commitlint with `@commitlint/config-conventional`, zizmor, dependabot.

**Spec:** None on disk. The design was settled in review on 2026-12-23 and is recorded in the Design decisions section; this plan is the specification of record.

## Design decisions

- Pin every action use to a full commit SHA with a `# vX.Y.Z` comment. Chosen over allowlisting `actions/*` tags: dependabot maintains SHA pins, and zizmor then runs unconfigured.
- Dependabot runs weekly on Monday for both ecosystems, one batched PR per ecosystem through a group with `patterns: ["*"]`.
- commitlint uses `@commitlint/config-conventional`. Its type enum is a superset of the AGENTS.md type list, so every subject the guide permits passes the gate.
- zizmor installs through pipx at a pinned version, not through a third-party action. Scanner bumps are deliberate: bump the pin, triage the new findings, restore green.
- The title gate checks format, not mood. A subject like `ci: the gate enforces stage 1` passes commitlint; the AGENTS.md prose rule and review cover the mood. The plan records this limit rather than hiding it.

## Global Constraints

- Every commit subject follows the AGENTS.md commit section: conventional format, imperative mood, one change per subject.
- Every `uses:` line, new or existing, is a full 40-hex commit SHA plus a `# vX.Y.Z` comment whose version matches the tag the SHA resolves to. This comment format is what dependabot rewrites.
- `gofmt -l .`, `go vet ./...`, `go test -short ./...`, and `sh hack/check-exec-command.sh` stay green at every commit. The tasks change YAML and Markdown only, so these pass trivially, but they still run.
- Workflow comments and documentation follow ASD-STE100.
- The scheduled workflows keep their triggers. No task adds `pull_request` to boot, oracle, or canary.

## Review Focus

- Dependabot's grouped PR titles (`chore(deps): bump the go-modules group across 1 package with 2 updates`) must pass the title gate. Pinned by the local commitlint check in Task 5.
- A title edited after the check ran must re-run it. The commitlint trigger carries `types: [edited]`. Pinned by the trigger list in Task 3.
- A valid-type report-style subject (`ci: the gate enforces stage 1`) passes commitlint. The local matrix in Task 3 records this limit; it is not a silent gap.
- A pull request that changes only the zizmor config must still run the audit. The zizmor paths filter lists the config file. Pinned in Task 4.
- A SHA pin whose comment drifts from its tag breaks dependabot updates without any error. Task 1 verifies each comment against the tag the SHA resolves to.

---

### Task 1: SHA-pin every action use

**Files:**
- Modify: `.github/workflows/ci.yml` (6 uses), `.github/workflows/boot.yml` (7), `.github/workflows/oracle.yml` (2), `.github/workflows/canary.yml` (5)

**Interfaces:**
- Produces: the pin format `actions/<name>@<40-hex-sha> # vX.Y.Z` and the four resolved pins (checkout, setup-go, upload-artifact, download-artifact). Tasks 3 and 4 reuse the format and the checkout pin.

- [ ] **Step 1: Resolve the pins**

For each of `actions/checkout`, `actions/setup-go`, `actions/upload-artifact`, `actions/download-artifact`, find the latest patch release of the current major tag and its commit SHA:

```bash
git ls-remote https://github.com/actions/checkout 'refs/tags/v4*'
```

If a tag is annotated, `git ls-remote` shows the tag object, not the commit. Dereference with `gh api repos/actions/checkout/git/ref/tags/<tag>` and follow the object to its commit. Record four `(action, tag, sha)` triples; the tag decides the comment version.

- [ ] **Step 2: Rewrite all 20 uses sites**

Replace every `uses: actions/<name>@vN` with `uses: actions/<name>@<sha> # <tag>`, for example:

```yaml
uses: actions/checkout@<40-hex-sha> # v4.2.2
```

- [ ] **Step 3: Verify the rewrite**

Run: `grep -ch '@[0-9a-f]\{40\} # v[0-9]' .github/workflows/*.yml | paste -sd+ - | bc`
Expected: `20`.

- [ ] **Step 4: Verify each comment matches its tag**

For each of the four pins, confirm the SHA in the file is the commit that the comment's tag resolves to. Use the same commands as Step 1.

- [ ] **Step 5: Run the repo gates and commit**

Run `gofmt -l .`, `go vet ./...`, `go test -short ./...`, `sh hack/check-exec-command.sh`. All green.

```bash
git add .github/workflows/
git commit -m "ci: pin every action use to a full commit SHA"
```

### Task 2: Make the existing workflows zizmor-clean

**Files:**
- Modify: `.github/workflows/ci.yml`, `.github/workflows/boot.yml`, `.github/workflows/oracle.yml`, `.github/workflows/canary.yml`
- Create: `.github/zizmor.yml` only if a finding has no clean fix

**Interfaces:**
- Consumes: Task 1's pins.
- Produces: a clean local `zizmor` run, the exact strict invocation that Task 4's workflow runs, and optionally `.github/zizmor.yml`, which Task 4's paths filter must then list.

- [ ] **Step 1: Install zizmor locally**

Run: `pipx install zizmor && zizmor --version`. Record the version; Task 4 pins it in the workflow.

- [ ] **Step 2: Enumerate the findings**

Run: `zizmor .` from the repository root. Expected classes: `excessive-permissions` (ci, boot, and oracle declare no permissions block), `artipacked` (every default checkout persists the token credential), `template-injection` (three sites in canary's file-issue job, around lines 564, 576, and 602). Anything else the run reports joins this list and gets the same treatment in Steps 3 to 5: fix, or document in the config.

- [ ] **Step 3: Add the permissions blocks**

Add a top-level block to ci.yml, boot.yml, and oracle.yml (canary has one):

```yaml
permissions:
  contents: read
```

Artifact upload and download use the job's runtime token, so `contents: read` suffices everywhere. Canary's `file-issue` job keeps its job-level override.

- [ ] **Step 4: Stop persisting checkout credentials**

Add `persist-credentials: false` to every checkout use. No step in any workflow runs a git command that needs the token.

- [ ] **Step 5: Move the canary interpolations into env**

In the file-issue job, add to the step's `env:` block:

```yaml
RUN_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
EVENT_NAME: ${{ github.event_name }}
RUN_NUMBER: ${{ github.run_number }}
```

Replace the three interpolations in the script body with `"$RUN_URL"`, `"$EVENT_NAME"`, and `"run #$RUN_NUMBER"`. Env indirection is the zizmor-blessed pattern: the values are assigned before the shell starts, so no template expansion lands inside the script.

- [ ] **Step 6: Restore a clean run**

Run `zizmor .` again. Expected: zero findings. If one has no clean fix, create `.github/zizmor.yml`, lower that finding to `note` with a comment stating the reason, and keep the count of such entries at zero unless the reason is airtight.

- [ ] **Step 7: Record the strict invocation**

Run `zizmor --help` and find the flag that fails on warnings as well as errors (`--strict` in current zizmor). Run `zizmor --strict .` (adjusted to the real flag name) and confirm it is clean. Record the exact invocation for Task 4.

- [ ] **Step 8: Run the repo gates and commit**

```bash
git add .github/
git commit -m "ci: make the workflows pass a strict zizmor run"
```

### Task 3: Gate pull request titles with commitlint

**Files:**
- Create: `commitlint.config.js`, `.github/workflows/commitlint.yml`

**Interfaces:**
- Consumes: Task 1's pin format and checkout pin.
- Produces: the title gate that Task 5's title-shape check runs against.

- [ ] **Step 1: Write the config**

`commitlint.config.js` at the repository root:

```js
module.exports = { extends: ['@commitlint/config-conventional'] };
```

- [ ] **Step 2: Verify the pass and fail matrix locally**

Run `npm view @commitlint/cli version` and pin the current major in every install command below. Then:

```bash
npm install --no-save @commitlint/cli@<major> @commitlint/config-conventional@<major>
echo 'feat(xfs): write the kernel-initializer AGFL state' | npx commitlint
echo 'chore(deps): bump the github-actions group across 1 package with 3 updates' | npx commitlint
```

Expected: both exit zero.

```bash
echo 'xfs: write the kernel-initializer AGFL state' | npx commitlint
echo 'feat: add a feature.' | npx commitlint
printf 'feat: %0100d\n' 1 | npx commitlint
```

Expected: all three exit non-zero (type-enum, subject-full-stop, header-max-length). Also run `echo 'ci: the gate enforces stage 1' | npx commitlint` and confirm it exits zero: the gate does not check mood, and this matrix records that limit.

- [ ] **Step 3: Write the workflow**

`.github/workflows/commitlint.yml`:

```yaml
name: Commitlint

on:
  pull_request:
    # `edited` re-runs the gate when the title changes; without it a
    # renamed title keeps its stale green check.
    types: [opened, edited, reopened, synchronize]

permissions:
  contents: read

jobs:
  commitlint:
    name: Lint the pull request title
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # <tag>
        with:
          persist-credentials: false
      - uses: actions/setup-node@<sha> # <tag>
        with:
          # Pin the active LTS major; verify at implementation time.
          node-version: '24'
      - name: Install commitlint
        # Pin the major so a commitlint release cannot change the
        # rules under an open pull request. Bumps are deliberate.
        run: npm install --no-save @commitlint/cli@<major> @commitlint/config-conventional@<major>
      - name: Lint the title
        env:
          # Env indirection, never template expansion in run:.
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE" | npx commitlint
```

Resolve the setup-node pin the same way as Task 1, Step 1.

- [ ] **Step 4: Audit the new workflow**

Run `zizmor --strict .` (Task 2's recorded invocation). Expected: clean; the title flows through `env:`, not through template expansion.

- [ ] **Step 5: Run the repo gates and commit**

```bash
git add commitlint.config.js .github/workflows/commitlint.yml
git commit -m "ci: gate pull request titles with commitlint"
```

### Task 4: Gate workflow changes on zizmor

**Files:**
- Create: `.github/workflows/zizmor.yml`

**Interfaces:**
- Consumes: Task 1's checkout pin, Task 2's recorded version and strict invocation, and whether `.github/zizmor.yml` exists.

- [ ] **Step 1: Write the workflow**

`.github/workflows/zizmor.yml`:

```yaml
name: Zizmor

on:
  pull_request:
    paths:
      - .github/workflows/**
      - .github/zizmor.yml
  push:
    branches: [ main, develop ]
    paths:
      - .github/workflows/**
      - .github/zizmor.yml

permissions:
  contents: read

jobs:
  zizmor:
    name: Audit the workflow files
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # <tag>
        with:
          persist-credentials: false
      - name: Install zizmor
        # Pinned so a zizmor release cannot add an audit and redden
        # old branches. Bump deliberately: update the pin, triage the
        # new findings, adjust .github/zizmor.yml, restore green.
        run: pipx install zizmor==<version>
      - name: Audit
        env:
          # Lets the GitHub-API audits run without rate limits.
          GH_TOKEN: ${{ github.token }}
        run: zizmor --strict .
```

List `.github/zizmor.yml` in both paths filters only if Task 2 created it; a listed path that never exists is dead config. The strict flag name is Task 2's recorded invocation.

- [ ] **Step 2: Verify locally**

Run `zizmor --strict .`. Expected: clean, with the new file included in the scan.

- [ ] **Step 3: Run the repo gates and commit**

```bash
git add .github/workflows/zizmor.yml
git commit -m "ci: gate workflow changes on zizmor"
```

### Task 5: Batch dependency updates per ecosystem with dependabot

**Files:**
- Create: `.github/dependabot.yml`

**Interfaces:**
- Consumes: Task 3's locally installed commitlint, for the title-shape check.

- [ ] **Step 1: Write the config**

`.github/dependabot.yml`:

```yaml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      day: monday
    # One PR per week holding every action update: the per-ecosystem
    # batch. Dependabot rewrites the SHA pins and keeps the # vX.Y.Z
    # comments current.
    groups:
      github-actions:
        patterns: ["*"]
    commit-message:
      prefix: "chore(deps)"
  - package-ecosystem: gomod
    directory: /
    schedule:
      interval: weekly
      day: monday
    groups:
      go-modules:
        patterns: ["*"]
    commit-message:
      prefix: "chore(deps)"
```

- [ ] **Step 2: Verify the titles pass the gate**

With Task 3's node_modules still installed:

```bash
echo 'chore(deps): bump the github-actions group across 1 package with 3 updates' | npx commitlint
echo 'chore(deps): bump the go-modules group across 1 package with 2 updates' | npx commitlint
```

Expected: both exit zero.

- [ ] **Step 3: Verify the file parses**

Run: `python3 -c 'import yaml; yaml.safe_load(open(".github/dependabot.yml"))'`. Expected: no output. GitHub validates the config only once it lands on the default branch; after the merge, confirm both ecosystems appear under Insights, Dependabot, and that the first PRs open on the next Monday.

- [ ] **Step 4: Run the repo gates and commit**

Accepted limit, recorded at design time: boot, oracle, and canary never run on pull requests, so an action bump proves out in the nightly gates after it merges, not on the dependabot PR. The CI leg does run on the PR.

```bash
git add .github/dependabot.yml
git commit -m "ci: batch dependency updates per ecosystem with dependabot"
```

### Task 6: Describe the gates in the guides

**Files:**
- Modify: `CONTRIBUTING.md`, `AGENTS.md`
- Modify: any `docs/` page that states the CI surface

**Interfaces:**
- Consumes: the gates from Tasks 3 and 4.

- [ ] **Step 1: Update CONTRIBUTING.md**

Step 5 of Submitting changes, "Commit with a clear message", now points to the AGENTS.md commit section. The pull request process, "Title: clear and descriptive", now says the title must satisfy the commitlint gate. The project-structure line for `.github/workflows/` mentions the two PR gates.

- [ ] **Step 2: Update AGENTS.md**

The Commit messages section gains one line: CI enforces the conventional format on pull request titles.

- [ ] **Step 3: Check the docs directory**

Run `grep -rn 'workflows\|CI ' docs/*.md`. Update any statement the new gates contradict or that describes the CI surface without them.

- [ ] **Step 4: Run the repo gates and commit**

```bash
git add CONTRIBUTING.md AGENTS.md docs/
git commit -m "docs: describe the pull request gates in the guides"
```

# AGENTS.md

Guidelines for AI coding agents that work in this repository.

## What this is

naedoko converts bootc container images into QCOW2 disk images.
The tool is pure Go. It does not use root, loop devices, or mounts.
Read `README.md` for an overview. Read `docs/architecture.md` for the
full design.

You need Go 1.25 or newer. The tools `qemu-img`, `podman`, and
`docker` are optional. Tests that need them skip when they are absent.

## Commands

```bash
go build -o naedoko ./cmd/naedoko   # build
go test ./...                       # test all packages
```

CI runs `go test -short ./...`. The `-short` flag skips the
multi-GB ext4 regression tests.

## Before you push

All of these must pass. During the migration the Go gates govern the
Go tool and the Rust gates govern the workspace under `crates/`. CI
enforces them on every push:

```bash
gofmt -l .                       # must print nothing
go vet ./...
go test ./...
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
sh hack/check-exec-command.sh    # exec-purity gate, Go and Rust call sites
sh hack/check-ordered-collections.sh
sh hack/check-pure-rust.sh
sh hack/check-fuzz-builds.sh       # fuzz-workspace compile gate
```

## Hard rules

- Do not add new `os/exec` call sites. The only permitted subprocesses
  are the `podman`/`docker` pull in `internal/image/extract.go` and
  feature-gated, skip-if-absent tool checks in tests.
- Keep tests memory-backed. Unit tests must not touch the host
  filesystem: no `os.Symlink`, no `os.Link`, no host xattrs, no
  case-sensitive paths.
- Do not add scripts to `bin/` or `tests/`. These directories are
  deprecated shell-era leftovers.
- The ext4 writer in `internal/ext4` is first-party code. Read
  `docs/ext4-writer.md` before you change it. Apply upstream go-diskfs
  fixes by hand, under the provenance rules in that document.
- Update `docs/` when behavior changes.

## Code comments

Use a code comment to record a choice or a decision. Do not use a
code comment for narrative:

- no history or long context,
- no reasoning traces,
- no work logs (for example, notes about spikes or dead ends),
- no material that belongs in the specification or the issue tracker.

Specifications and plans live in `docs/specs/` and `docs/plans/`.

## Prose

Write plain, specific prose for everything that is not code.

- Do not overuse em-dashes and colons.
- Do not write a rule of three: three evenly weighted items where
  one or two are enough.
- Do not use Title Case headings, emoji as structure, or heavy
  formatting (italics, bold, and similar).

Do not use filler templates. These are examples, not a full list.
Each bullet says what to write instead:

- "It's worth noting that ..." / "It's important to note that ...":
  say what should be noted.
- "plays a vital/crucial/key/pivotal role": say what it does.
- "stands as a testament to" / "serves as a reminder": drop the phrase.
- "Not just X, but also Y" / "It's not X, it's Y": state it directly.
- "Despite its X, Y faces several challenges ...": state the challenges.
- "In today's fast-paced world" / "In conclusion" / "In this document":
  cut the phrase.

## Commit messages

Use the conventional commit format: `type(scope): subject`. CI lints
the pull request title against this format with commitlint.

- Use a conventional type, such as `feat`, `fix`, `docs`, `ci`,
  `refactor`, `test`, or `chore`. A package or topic name is not a
  type. Name the package in the scope: `feat(xfs):`, not `xfs:`.
- Write the subject in imperative mood, as an order: "add", not
  "added" or "adds". Do not write a statement about the code.
  `ci: the boot gate enforces stage 1` states a fact. Write
  `ci: enforce stage 1 in the boot gate`.
- State one change in the subject. Put the details in the body.

## Layout

- `cmd/naedoko/`: thin main; the CLI wiring is in `internal/cli`
- `internal/cli/`: flags, dispatch, usage
- `internal/image/`: image resolution (docker-save, OCI layout, registry pull)
- `internal/ostree/`: OSTree loader, parser, GVariant decoder, tree walker
- `internal/pipeline/`: offline bootable orchestration
- `internal/esp/`: FAT32 writer and ESP assembly
- `internal/disk/`: ext4/qcow2/GPT/XFS writers
- `internal/ext4/`: first-party ext4 writer
- `internal/testutil/`: golden fixtures and test helpers
- `docs/`: architecture, format references, troubleshooting
- `docs/specs/`: design specifications
- `docs/plans/`: implementation plans
- `hack/`: development tooling
- `examples/`: the seed-manifest example

## Conventions

- Keep changes small. Add a test for each new behavior.
- CI runs on Linux, macOS, and Windows. The Linux job is the
  authority for changes that affect emitted images.
- Releases: update `Version` in `internal/cli/cli.go`, tag `vX.Y.Z`,
  then push the tag.

See `CONTRIBUTING.md` for the full contribution guide.

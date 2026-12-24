# Contributing to naedoko

Thank you for your interest in contributing! This guide describes how to work
on the project.

## Code of conduct

This project follows the [CNCF Code of Conduct](https://github.com/cncf/foundation/blob/main/code-of-conduct.md).
By participating, you are expected to uphold this code.

## Reporting issues

Use the GitHub issue tracker. Include:

- A clear, descriptive title
- Steps to reproduce the issue
- Expected behavior
- Actual behavior
- Environment details (OS, Go version, qemu-img version)
- Full error output

## Submitting changes

1. Create your copy of the repository on GitHub
2. Create a feature branch
3. Make your changes
4. Run tests:
   ```bash
   go test ./...
   ```
5. Commit with a conventional commit subject; see "Commit messages"
   in `AGENTS.md`
6. Push your branch and submit a pull request

## Development setup

### Prerequisites

- Go 1.25+
- `qemu-img` (optional — used by round-trip integration tests; tests skip if absent)
- `podman` or `docker` (optional — used for pulling images from registries)

### The ext4 writer (internal/ext4)

The ext4 writer is first-party: it lives in
[`internal/ext4/`](internal/ext4), ported from the `filesystem/ext4`
subtree of upstream go-diskfs with six local changes inlined.
[`docs/ext4-writer.md`](docs/ext4-writer.md) records the origin, the
license notice for the copied subtree, the inlined patch semantics,
and the determinism guarantee. The module requires plain upstream
`github.com/diskfs/go-diskfs` — a fresh clone builds in plain module
mode, with no workspace setup.

Upstream tracking is by manual cherry-pick: when upstream go-diskfs
lands an ext4 fix worth having, apply it to `internal/ext4` by hand
and run `go test ./...`. The format target is stable, so this is
expected to stay rare. The plan to offer the four upstreamable
semantics to upstream as PRs (and drop the port if they land) is
recorded in the provenance doc.

### Build

```bash
go build -o naedoko ./cmd/naedoko
```

### Test

```bash
go test ./...
```

Run the tests with `-v` to see per-test output. The qemu-img round-trip tests
skip gracefully if `qemu-img` is not available.

## Development guidelines

### Before you push

All of these must pass. During the migration the Go gates govern the Go
tool and the Rust gates govern the workspace under `crates/`; CI enforces
both sets on every push:

```bash
gofmt -l .                  # no output
go vet ./...
go test ./...               # everything
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
sh hack/check-exec-command.sh   # no unexpected subprocess call sites, Go or Rust
sh hack/check-ordered-collections.sh
sh hack/check-pure-rust.sh
```

### Go style

- Keep changes small and focused
- Add tests for new behavior
- Follow the existing package layout (`internal/ostree/`, `internal/disk/`)
- Keep tests memory-backed: unit tests must not touch the host filesystem
  (no `os.Symlink`, `os.Link`, host xattrs, or case-sensitive paths);
  the Windows CI job (`windows-latest`) runs `go build ./...` and
  `go test ./...` and will fail otherwise
- No new `os/exec` call sites. The only permitted subprocesses are the
  documented `podman`/`docker save` registry pull
  (`internal/image/extract.go`) and feature-gated, skip-if-absent host
  tool checks in tests. `hack/check-exec-command.sh` fails CI on
  anything else
- Update documentation in `docs/` when behavior changes

### Project structure

```
naedoko/
├── cmd/naedoko/   # thin main; CLI wiring lives in internal/cli
├── internal/
│   ├── cli/         # flags, dispatch, usage
│   ├── image/       # image resolution (docker-save, OCI layout, podman/docker)
│   ├── ostree/      # OSTree object store loader, parser, GVariant decoder, walker
│   ├── pipeline/    # offline bootable orchestration
│   ├── esp/         # FAT32 writer + ESP assembly
│   ├── disk/        # ext4/qcow2/GPT/XFS writers (+ Btrfs placeholder)
│   ├── ext4/        # first-party ext4 writer (see docs/ext4-writer.md)
│   └── testutil/    # golden fixtures, test helpers
├── docs/                # architecture, format reference, seed manifest, troubleshooting
├── bin/                 # deprecated shell-era (do not re-add scripts)
├── tests/               # deprecated shell-era scripts
├── hack/                # development tooling (the exec-command purity gate)
├── examples/            # the seed-manifest example
├── .github/workflows/   # CI: build/test matrix, lint, commitlint and zizmor pull request gates
├── Makefile             # convenience targets — use `go build`/`go test` at the repo root
├── README.md
└── CONTRIBUTING.md
```

See `docs/architecture.md` for the full diagram.

## Pull request process

1. Title: the conventional commit format; CI lints the title with
   commitlint
2. Description: what changes and why
3. Tests: add/update tests
4. Documentation: update `README.md` / `docs/` as needed
5. Review: address feedback

## Release process

Releases are tagged from `main`. To prepare a release:

1. Update `Version` in `internal/cli/cli.go`
2. Tag with `vX.Y.Z`
3. Push: `git push origin vX.Y.Z`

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

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests:
   ```bash
   go test ./...
   ```
5. Commit with a clear message
6. Push your fork and submit a pull request

## Development setup

### Prerequisites

- Go 1.25+
- `qemu-img` (optional — used by round-trip integration tests; tests skip if absent)
- `podman` or `docker` (optional — used for pulling images from registries)

### Fork development (go-diskfs)

The go-diskfs fork that provides the ext4 backend lives in
`third_party/go-diskfs/` (upstream v1.9.6 plus the patchset in
`third_party/patches/go-diskfs/`).
[`third_party/go-diskfs/FORK.md`](third_party/go-diskfs/FORK.md)
documents the delta and the maintenance procedure. The fork's version
is not published yet, so local builds run in workspace mode through a
gitignored `go.work` — the recipe from FORK.md:

```bash
go work init . ./third_party/go-diskfs
go work edit -replace=github.com/alebcay/go-diskfs@v1.9.6-patched.1=./third_party/go-diskfs
```

The `replace` carries the version on purpose: `use` alone cannot
resolve the unpublished versioned require. Build and test naedoko with
the scoped patterns (`go build ./cmd/... ./internal/...`,
`go test ./cmd/... ./internal/...`) so the fork's own suite is not run
with ours. Run `hack/verify-go-diskfs.sh` after any fork edit; it fails
when the vendored tree drifts from upstream plus patchset.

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

All of these must pass; CI enforces them:

```bash
gofmt -l .                  # no output
go vet ./...
go test ./...               # everything
sh hack/check-exec-command.sh   # no unexpected subprocess call sites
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
│   └── testutil/    # golden fixtures, test helpers
├── docs/                # architecture, format reference, seed manifest, troubleshooting
├── bin/                 # deprecated shell-era (do not re-add scripts)
├── tests/               # deprecated shell-era scripts
├── hack/                # development tooling (fork verify/test, gates)
├── third_party/         # vendored go-diskfs fork + its patchset (see FORK.md)
├── examples/            # the seed-manifest example
├── .github/workflows/   # CI: Linux + macOS + Windows build/test, lint
├── Makefile             # convenience targets — use `go build`/`go test` at the repo root
├── README.md
└── CONTRIBUTING.md
```

See `docs/architecture.md` for the full diagram.

## Pull request process

1. Title: clear and descriptive
2. Description: what changes and why
3. Tests: add/update tests
4. Documentation: update `README.md` / `docs/` as needed
5. Review: address feedback

## Release process

Releases are tagged from `main`. To prepare a release:

1. Update `Version` in `internal/cli/cli.go`
2. Tag with `vX.Y.Z`
3. Push: `git push origin vX.Y.Z`

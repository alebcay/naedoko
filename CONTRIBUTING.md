# Contributing to bootc-qcow2-builder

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
   cd cmd/ostree && go test ./...
   ```
5. Commit with a clear message
6. Push your fork and submit a pull request

## Development setup

### Prerequisites

- Go 1.25+
- `qemu-img` (optional — used by round-trip integration tests; tests skip if absent)
- `podman` or `docker` (optional — used for pulling images from registries)

### Build

```bash
cd cmd/ostree
go build -o bootc-qcow2-builder .
```

### Test

```bash
cd cmd/ostree
go test ./...
```

Run the tests with `-v` to see per-test output. The qemu-img round-trip tests
skip gracefully if `qemu-img` is not available.

## Development guidelines

### Go style

- Keep changes small and focused
- Add tests for new behavior
- Follow the existing package layout (`parser/`, `filesystem/`)
- Update documentation in `docs/` when behavior changes

### Project structure

```
bootc-qcow2-builder/
├── cmd/ostree/          # the Go tool
│   ├── main.go          # CLI entrypoint (not fully wired)
│   ├── loader.go        # manifest + layer loading (skeleton)
│   ├── parser/          # OSTree parser, GVariant decoder
│   └── filesystem/      # EXT4 creation, QCOW2 writer, builder
├── docs/                # architecture, format ref, troubleshooting, composefs
├── bin/                 # deprecated shell-era (do not re-add scripts)
├── tests/               # deprecated shell-era scripts
├── Makefile             # convenience targets — use `go build`/`go test` in cmd/ostree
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

1. Update `VERSION` in `cmd/ostree/main.go`
2. Tag with `vX.Y.Z`
3. Push: `git push origin vX.Y.Z`

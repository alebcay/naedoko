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
- Environment details (OS, Rust version, qemu-img version)
- Full error output

## Submitting changes

1. Create your copy of the repository on GitHub
2. Create a feature branch
3. Make your changes
4. Run tests:
   ```bash
   cargo test --workspace
   ```
5. Commit with a conventional commit subject; see "Commit messages"
   in `AGENTS.md`
6. Push your branch and submit a pull request

## Development setup

### Prerequisites

- Rust 1.100.1+ (pinned in `rust-toolchain.toml`)
- `qemu-img` (optional — used by round-trip integration tests; tests skip if absent)
- `podman` or `docker` (optional — used for pulling images from registries)

### The ext4 writer (crates/naedoko-ext4)

The ext4 writer is first-party: it lives in
[`crates/naedoko-ext4/`](crates/naedoko-ext4).
[`docs/ext4-writer.md`](docs/ext4-writer.md) records the origin, the
format references, the inlined semantics, and the determinism guarantee.
Upstream tracking is by manual cherry-pick as described there.

### Build

```bash
cargo build --release
```

### Test

```bash
cargo test --workspace
```

Run the tests with `-v` to see per-test output. The qemu-img round-trip tests
skip gracefully if `qemu-img` is not available.

## Development guidelines

### Before you push

All of these must pass. CI enforces them on every push:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.100.1 cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo test --workspace
cargo deny check
sh hack/check-exec-command.sh   # no unexpected subprocess call sites
sh hack/check-ordered-collections.sh
sh hack/check-pure-rust.sh
sh hack/check-fuzz-builds.sh    # fuzz-workspace compile gate
```

The zizmor workflow lints `.github/workflows/*.yml` on pull requests.

### Rust style

- Keep changes small and focused
- Add tests for new behavior
- Keep tests memory-backed: unit tests must not touch the host filesystem
  (no symlinks, no hard links, host xattrs, or case-sensitive paths);
  the Windows CI job (`windows-latest`) runs `cargo test --workspace`
  and will fail otherwise
- No new `std::process::Command` call sites. The only permitted
  production subprocess is the documented `podman`/`docker save`
  registry pull (`crates/naedoko-oci-image/src/resolve.rs`) and
  feature-gated, skip-if-absent host tool checks in tests.
  `hack/check-exec-command.sh` fails CI on anything else. The
  native pipeline's `fsck.erofs` oracle at
  `crates/naedoko/tests/pipeline_native.rs` joined the allowlist in
  the composefs-native wave.
- Update documentation in `docs/` when behavior changes

### Project structure

```
naedoko/
├── crates/
│   ├── naedoko/             # binary crate; CLI, pipeline, version
│   ├── naedoko-oci-image/   # image resolution (docker-save, OCI layout, podman/docker)
│   ├── naedoko-ostree/      # OSTree reader, GVariant, flattening, synthesis
│   ├── naedoko-gvariant/    # GVariant type-string parser and decoder
│   ├── naedoko-stage/       # in-memory filesystem tree
│   ├── naedoko-selinux/     # file_contexts labeler
│   ├── naedoko-seed/        # seed manifest loader
│   ├── naedoko-ext4/        # first-party ext4 writer and reader
│   ├── naedoko-xfs/         # first-party XFS writer and verifier
│   ├── naedoko-erofs/       # EROFS/composefs reader and emitter
│   ├── naedoko-fat/         # FAT32 writer (ESP)
│   ├── naedoko-gpt/         # GPT partition writer
│   ├── naedoko-qcow2/       # qcow2 writer and reader
│   ├── naedoko-block/       # block-device abstraction (host file)
│   ├── naedoko-block-core/  # BlockDevice trait
│   ├── naedoko-util/        # shared helpers
│   ├── naedoko-testutil/    # memory-backed block device and test fixtures
│   └── naedoko-compose-tests/ # disk composition tests
├── docs/                # architecture, format references, seed manifest, troubleshooting
├── docs/specs/          # design specifications
├── docs/plans/          # implementation plans
├── hack/                # development tooling
├── examples/            # the seed-manifest example
├── .github/workflows/   # CI: build/test matrix, lint, commitlint, zizmor, oracle, boot, canary, release
└── rust-toolchain.toml  # pinned toolchain (1.100.1)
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

1. Update `VERSION` in `crates/naedoko/src/lib.rs`
2. Tag with `vX.Y.Z`
3. Push: `git push origin vX.Y.Z`

The `release` workflow builds prebuilt binaries for Linux, macOS, and
Windows on the tag push. The version in the binary must match the tag
(the workflow verifies this before packaging). The tag and the release
are the owner's decision.

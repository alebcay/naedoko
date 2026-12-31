# AGENTS.md

Guidelines for AI coding agents that work in this repository.

## What this is

naedoko converts bootc container images into QCOW2 disk images.
The tool is pure Rust. It does not use root, loop devices, or mounts.
Read `README.md` for an overview. Read `docs/architecture.md` for the
full design.

You need Rust 1.100.1 or newer as pinned in `rust-toolchain.toml`.
The tools `qemu-img`, `podman`, and `docker` are optional. Tests that
need them skip when they are absent.

## Commands

```bash
cargo build --release              # build
cargo test --workspace             # test all crates
```

## Before you push

All of these must pass. CI enforces them on every push:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.100.1 cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo test --workspace
cargo deny check
sh hack/check-exec-command.sh       # exec-purity gate
sh hack/check-ordered-collections.sh
sh hack/check-pure-rust.sh
sh hack/check-fuzz-builds.sh        # fuzz-workspace compile gate
actionlint -ignore SC2251             # workflow linter, when workflows change
```

The zizmor workflow lints `.github/workflows/*.yml` on pull requests;
run `actionlint` locally before pushing a workflow change: it catches
context-availability and input-mismatch errors that zizmor does not.
The `-ignore SC2251` skips the info-level shellcheck notice tripped by
the byte-pinned skip-grep forms, which assert with a bare `! grep` at
the end of a script where the exit status propagates.

## Hard rules

- Do not add new `std::process::Command` call sites. The only
  permitted production subprocess is the `podman`/`docker save` in
  `crates/naedoko-oci-image/src/resolve.rs` and feature-gated,
  skip-if-absent tool checks in tests (allowlisted in
  `hack/check-exec-command.sh`; the native pipeline's `fsck.erofs`
  oracle at `crates/naedoko/tests/pipeline_native.rs` joined the list
  in the composefs-native wave).
- Keep tests memory-backed. Unit tests must not touch the host
  filesystem: no symlinks, no hard links, no host xattrs, no
  case-sensitive paths.
- The ext4 writer in `crates/naedoko-ext4` is first-party code. Read
  `docs/ext4-writer.md` before you change it. See that document for
  upstream tracking.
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

- `crates/naedoko/`: binary crate; CLI wiring in `src/cli.rs`, pipeline orchestration in `src/pipeline/`, version in `src/lib.rs`
- `crates/naedoko-oci-image/`: image resolution (docker-save, OCI layout, registry pull)
- `crates/naedoko-ostree/`: OSTree reader, GVariant handling, container filesystem flattening, object synthesis, repo detection
- `crates/naedoko-gvariant/`: GVariant type-string parser and value decoder
- `crates/naedoko-stage/`: in-memory filesystem tree
- `crates/naedoko-selinux/`: SELinux `selabel_file` port
- `crates/naedoko-seed/`: seed manifest loader
- `crates/naedoko-ext4/`: first-party ext4 writer and reader
- `crates/naedoko-xfs/`: first-party XFS writer and verifier
- `crates/naedoko-erofs/`: EROFS/composefs reader and emitter
- `crates/naedoko-fat/`: FAT32 writer for the ESP with LFN long-name support
- `crates/naedoko-gpt/`: GPT partition writer
- `crates/naedoko-uki/`: PE section reader for UKI images
- `crates/naedoko-qcow2/`: qcow2 writer and reader
- `crates/naedoko-block/`: block-device abstraction over a host file
- `crates/naedoko-block-core/`: `BlockDevice` trait shared by `naedoko-block` and `naedoko-testutil`
- `crates/naedoko-util/`: shared helpers (hex policies, path checks)
- `crates/naedoko-compose-tests/`: disk composition integration tests
- `crates/naedoko-testutil/`: memory-backed block device and test fixtures
- `docs/`: architecture, format references, troubleshooting
- `docs/specs/`: design specifications
- `docs/plans/`: implementation plans
- `hack/`: development tooling
- `examples/`: the seed-manifest example

## Conventions

- Keep changes small. Add a test for each new behavior.
- CI runs on Linux, macOS, and Windows. The Linux job is the
  authority for changes that affect emitted images.
- Releases: update `VERSION` in `crates/naedoko/src/lib.rs`, tag
  `vX.Y.Z`, then push the tag. The tag is the owner's decision.

See `CONTRIBUTING.md` for the full contribution guide.

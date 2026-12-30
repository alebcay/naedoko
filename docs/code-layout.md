# Code layout

This document maps the workspace source tree. For the pipeline stages and
the overall design, see `docs/architecture.md`.

```
crates/
├── naedoko/                 # binary crate
│   ├── src/main.rs          # thin entry — delegates to lib::run
│   ├── src/lib.rs           # VERSION constant and run() dispatch
│   ├── src/cli.rs           # flag parsing, image-reference dispatch
│   ├── src/cleanup.rs       # staging-directory cleanup on exit/signal
│   └── src/pipeline/        # offline bootable orchestration
│       ├── mod.rs           # RunOfflineBootable entry, backend branching
│       ├── sysroot.rs       # image staging, composefs artifacts, kver
│       ├── materialize.rs   # commit → stage tree
│       ├── store.rs         # repo-less labeling and store assembly
│       ├── boot.rs          # boot loader entries, composefs spec build
│       ├── emit.rs          # ext4/XFS image emission
│       ├── label.rs         # SELinux label application
│       └── disk.rs          # GPT assembly + qcow2 conversion
├── naedoko-oci-image/       # image resolution
│   └── src/
│       ├── resolve.rs       # ResolveImage: docker-save / OCI / registry
│       └── manifest.rs      # docker-save manifest.json parsing
├── naedoko-ostree/          # OSTree object-store reader
│   └── src/
│       ├── decompress.rs    # LZMA/zlib/raw decompression
│       ├── gvariant.rs      # GVariant decoder re-export
│       ├── objects.rs       # ParseCommit, ParseDirMeta, ParseDirTree, ParseXattrsLink
│       ├── tree_walk.rs     # callback tree-walk engine
│       ├── closure.rs       # transitive closure from all commits
│       ├── loader.rs        # LoadObjectStore: layer loading + objects/ confinement
│       ├── select.rs        # commit selection (newest by timestamp)
│       ├── flatten.rs       # docker/OCI layer flattener → stage tree
│       ├── synth.rs         # deterministic object encoders + SynthesizeRepo
│       └── detect.rs        # backend detection (OSTree vs composefs vs repo-less)
├── naedoko-gvariant/        # GVariant type-string parser and value decoder
├── naedoko-stage/           # in-memory filesystem tree
├── naedoko-selinux/         # SELinux selabel_file port
├── naedoko-seed/            # seed manifest loader
├── naedoko-ext4/            # first-party ext4 writer and reader
├── naedoko-xfs/             # first-party XFS writer and verifier
├── naedoko-erofs/           # EROFS/composefs reader and emitter
├── naedoko-fat/             # FAT32 writer (ESP)
├── naedoko-gpt/             # GPT partition writer
├── naedoko-qcow2/           # qcow2 writer and reader
├── naedoko-block/           # block-device over a sparse host file
├── naedoko-block-core/      # BlockDevice trait
├── naedoko-util/            # shared helpers (hex policies, path checks)
├── naedoko-testutil/        # memory-backed block device + test fixtures
└── naedoko-compose-tests/   # disk composition integration tests

docs/                        # architecture, format references, troubleshooting
docs/specs/                  # design specifications (historical)
docs/plans/                  # implementation plans (historical)
hack/                        # development tooling
examples/seed/               # seed-manifest example (basic.toml)
```

Each crate's `src/lib.rs` opens with a doc comment that states its role.
Those comments are the authoritative one-line descriptions; the crate map
in `docs/architecture.md` mirrors them.

The binary crate at `crates/naedoko` is the only crate that links the
format crates together. Every other crate depends only on crates below it
in the graph — no cycles.

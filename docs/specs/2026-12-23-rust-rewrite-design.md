# Rust rewrite: language port of naedoko

Date: 2026-12-23
Status: approved approach, design pending review
Affects: the whole repository

## Intent

Rewrite naedoko in Rust so that classes of bugs move from the gates into
the type system. Today the correctness burden sits almost entirely on the
test architecture: golden hashes, the oracle workflow, the boot gate. The
Go code is disciplined, but the language cannot express the invariants
the format code depends on. Silent integer wrap, hand-computed struct
offsets, raw flag constants and unordered map iteration are all allowed
by the compiler, and each is only caught late, if at all.

The Rust port moves those invariants into types so the compiler enforces
them. The gates stay. They change role: from primary defense to proof of
correctness. Behavior does not change. Same CLI, same flags, same exit
codes, same seed manifest, same interoperation with bootc, ostree,
GRUB2, e2fsck, xfs_repair, fsck.vfat, sgdisk, debugfs and qemu-img.

The tool exists because the bootc ecosystem's builders run on a live
Linux host: bootc-image-builder drives privileged build steps, and
bcvk boots an ephemeral VM of the image so the image installs itself.
naedoko synthesizes the same artifacts from format code alone, so it
stays portable to macOS and Windows, builds offline and cross-arch (an
amd64 image assembles on an arm64 host, because nothing from the
image is ever executed), and stays unprivileged: no root, no mounts,
no FUSE, no user namespaces, no virtualization stack.

## Goals

- Every on-disk struct is expressed so a wrong offset, width or
  endianness fails to compile or fails a pinned test. Never a silent
  write.
- Each format reader and writer lives in its own crate, private but
  publish-ready.
- Every existing gate keeps running or has an equivalent replacement.
  The oracle, boot and canary workflows keep their scope and their
  subject image, and run against the Rust binary before cutover.
- The ext4 and XFS writers reach readiness through external corpora,
  not through byte comparison with Go output. The ext4 writer is
  written spec-driven from the format references and carries no
  go-diskfs code. The XFS writer is naedoko's own code and ports
  directly.

## Non-goals

- No new features. The port freezes behavior.
- No cross-language byte-identity for the ext4 and XFS output.
  Determinism is preserved where it exists today: the golden writer
  build and the per-crate golden vectors are byte-stable across
  builds. The full disk keeps its per-build random UUIDs (root
  filesystem UUID, partition GUIDs, GPT disk GUID), exactly as the Go
  tool does today. Deriving those from the input, for whole-disk
  reproducibility, is a possible later change and outside this port.
- No crates.io publication during the rewrite.

## Anti-goals

- C bindings anywhere. A binding to liblzma or liblz4 is a design
  failure even where it would simplify one decoder.
- Losing the canary interop contracts. `bootc upgrade` and `bootc
  switch` must keep working on built disks, and seeded identity must
  survive them.

## Constraints

- Pure Rust, no C bindings. xz decode uses a pure-Rust decoder. The
  requirement is decode-only, which the pure-Rust options satisfy.
- Unprivileged and offline build, as today: no root, no loop devices,
  no mounts. Test-time oracles may use containers through podman or
  docker, following the existing `buildimg-nodocker.sh` pattern.
- CI on Linux, macOS and Windows. The Linux jobs stay the authority for
  emitted images. The Windows runner keeps skipping the pipeline
  package.
- Registry pulls still go through `podman` or `docker`. This stays the
  only permitted subprocess, enforced by the exec-purity gate.
- The stdout lines the workflows parse are not part of the frozen CLI
  surface. The frozen surface is the flags, parameters, exit codes and
  behavior. The oracle, boot and canary workflows extract the root
  filesystem UUID, the commit hash and the kernel version from the
  build log today; their extraction steps are updated once in phase 5
  to match the Rust CLI's output, and the gates themselves do not
  change. The CLI may expose those three values in a machine-readable
  form if that simplifies the extraction.
- Tests stay memory-backed. The rule is language-neutral: tests must
  not touch the host filesystem in ways that break portability.
- Go freezes during the migration window. Critical fixes only.

## Approaches considered

1. **Equivalence proof for ext4 and XFS.** Byte-identity against the
   pinned Go binary versus oracle-only equivalence. Byte-identity gives
   the strongest migration signal, but it forces the Rust writer to
   mirror go-diskfs allocation algorithms exactly, which blocks a typed
   redesign of those algorithms. Oracle-only equivalence rests on
   e2fsck, xfs_repair, debugfs and xfs_db, plus the boot gate, plus
   re-pinned determinism hashes. Chosen: oracle-only, with the coverage
   gap closed by the external corpora below. The maintainer prioritizes
   corner-case coverage over algorithm mirroring.
2. **Go during the window.** Dual maintenance keeps fixes flowing to
   users but doubles every change and lets the two implementations
   drift apart. Freeze accepts slower fixes and keeps the window short.
   Chosen: freeze. Critical fixes go to Go first, then port forward
   when the covering crate lands.
3. **Crate publication.** Publishing during the rewrite adds a support
   burden while the APIs are still moving. Private crates with
   publishable hygiene (rustdoc, semver discipline, decided licenses)
   cost little and keep the option open. Chosen: private, publish-ready.
4. **Purity.** Pure Rust keeps the self-contained cross-platform build
   story and a small supply chain. Allowing C bindings buys a
   battle-tested xz decoder at the cost of build complexity on Windows
   and a larger audit surface. Chosen: pure Rust.
5. **Foreign composefs inputs.** Keep the backend with matched
   coverage, keep it for uncompressed artifacts only, or drop it.
   Dropping is a behavior regression for a supported input class.
   Uncompressed-only would stop converting artifacts that convert
   today. Chosen: keep, matching the go-diskfs reader's LZ4 and
   deflate decode through pure-Rust crates, with LZO failing loudly as
   the one recorded gap.
6. **Canary contract tests.** Automated static checks plus the manual
   live gate, or a live CI cell. The live cell needs emulated
   networking and a second boot, new CI infrastructure during the
   rewrite. Chosen: static checks automated and added to the cutover
   criteria; the live `bootc upgrade` and `bootc switch` check stays a
   manual gate, as today.
7. **ext4 provenance.** Translate the existing Go port, which is
   itself a port of go-diskfs's MIT-licensed subtree, or write the
   Rust writer spec-driven from the format documentation. Translating
   keeps a ready-made test suite but makes the crate a go-diskfs
   derivative that must carry the upstream MIT notice; dual licensing
   still works, since the notice is the only obligation. Spec-driven
   needs no notice and cuts the upstream lineage, but replaces the
   ported test suite with the corpus program as the only foundation.
   Chosen: spec-driven, original code and original tests.
8. **CLI surface and parser.** Freeze the workflow-parsed stdout
   lines, or free the output and adapt the workflows once. Freezing
   keeps the workflows untouched but pins logging wording. Free
   output lets the Rust CLI choose its own words, and the three
   workflows' log-extraction steps are updated once in phase 5 while
   the gates stay as they are. Chosen: free output, workflows adapt
   once. The parser is built on a library, clap by default, with
   lexopt as the lightweight alternative if the dependency weight
   matters.
9. **Ecosystem reuse.** The maintainer asked whether bootc-ecosystem
   crates and tools can replace first-party code. The three goals
   (portable to macOS and Windows, offline and cross-arch,
   unprivileged) filter out the ecosystem's builders: bootc and
   bootupd assume a running Linux host, ostree-rs and ostree-ext bind
   libostree (C, Linux-only), bootc-image-builder drives privileged
   builds, and bcvk boots an ephemeral VM of the image, which needs a
   Linux host virt stack and the image's own architecture. The
   survivors are generic format crates. Chosen: adopt gptman for GPT
   and the protective MBR, with the first-party crate reduced to a
   thin layout module, and adopt oci-spec for the OCI-layout
   manifest, index and config types. Rejected with reasons: fatfs
   for the ESP, crosvm's qcow2, and the gvariant crate (see the
   audit below). ostree-ext and containers/image stay reference
   implementations for the chunked-layer digest interop, never
   dependencies.

## Crate architecture

| Crate | Origin | Contents |
|---|---|---|
| `naedoko-block` | fresh design replacing go-diskfs `backend` | block-device trait, sparse file writer, in-memory backend |
| `naedoko-gvariant` | `internal/ostree/gvariant.go` | type-string parser, decoder, golden fixtures |
| `naedoko-ext4` | spec-driven from the format references and the recorded semantics in `docs/ext4-writer.md` | writer and reader, original code, corpus-tested |
| `naedoko-xfs` | `internal/disk` (xfs files) | writer and verification reader |
| `naedoko-qcow2` | `internal/disk/qcow2.go` | v2 writer and reader |
| `naedoko-gpt` | gptman wrapped in a thin first-party layout module | the fixed partition layout: ESP and root placement, labels, type GUIDs, disk GUID |
| `naedoko-fat` | `internal/esp` | FAT32 writer |
| `naedoko-erofs` | `internal/composefs` | composefs emitter and verification reader |
| `naedoko-oci-image` | `internal/image`, `internal/backend` | docker-save, OCI layout (types from oci-spec), tar extraction, format detection |
| `naedoko-ostree` | `internal/ostree`, `internal/containerfs` | object store, tree walk, closure, repo synthesis |
| `naedoko-selinux` | `internal/selinux` | `selabel_file` port |
| `naedoko-seed` | `internal/seed` | manifest, label resolution, injection |
| `naedoko-stage` | `internal/stage` | in-memory sysroot tree |
| `naedoko` (bin) | `internal/cli`, `internal/pipeline`, `internal/cleanup` | CLI and pipeline wiring |

Dependency rules: a format crate depends on `naedoko-block` and its own
codec needs, nothing else from the workspace. No format crate depends on
another format crate. Only the binary crate composes them.

The EROFS reader covers two input classes: naedoko's own chunk-based,
uncompressed output, and foreign composefs artifacts (`.ostree.cfs`,
`rootfs.composefs`) that input images ship, which may use compressed
inodes. The reader decodes LZ4 and deflate through pure-Rust crates,
matching the coverage of the go-diskfs reader it replaces. LZO has no
mature pure-Rust decoder: an LZO-compressed artifact fails loudly, and
that corner is recorded as the one coverage gap. Binding minilzo later
would be an explicit purity exception. The reader is written from the
EROFS format documentation; no go-diskfs reader code is translated.

Conventions shared by every crate:

- Errors are `thiserror` types. No panics on data-dependent paths.
  Clippy denies `unwrap` and `expect` outside tests.
- Ordered collections only. `HashMap` and `HashSet` are banned in any
  crate that affects emitted bytes, enforced by a grep gate in the style
  of the exec-purity gate. Targeted exceptions need a recorded reason.
- Overflow checks stay on in release builds. An image build takes
  minutes; a wrapped integer is worse than a slower build.
- On-disk structs use zerocopy with explicit padding fields, const size
  assertions, and offset-pinning tests derived from the format
  references in `docs/`.
- Newtypes with checked arithmetic for block, inode, cluster, AG and
  nid numbers.
- Typestate builders. A filesystem cannot be populated before it is
  formatted. An inode cannot exist without its creation-time xattrs, so
  an xattr post-pass cannot exist. `finish()` consumes the builder.
- rustdoc on all public items, since the crates are publish-ready.

External dependencies, all pure Rust: zerocopy, bitflags, a crc32c
implementation from a dual-licensed crate (the Go tree's crc package is
go-diskfs code and is not carried over), sha2, flate2
(rust backend, also the EROFS deflate decoder), lz4_flex (EROFS LZ4
decode), tar, toml, serde, serde_json, uuid, regex, hex, a pure-Rust
xz decoder (lzma-rs or lzma-rust, decode-only, gated by the fuzz
targets), gptman (GPT and the protective MBR, default features off so
the Linux-only nix feature stays out), and oci-spec (the OCI manifest,
index and config types, image feature). Development: cargo-fuzz,
cargo-deny, tempfile.

### Ecosystem reuse audit

How the bootc ecosystem answers each need, and what the port adopts.
The binding filters are the tool's three goals: portable to macOS and
Windows, offline and cross-arch, unprivileged.

| Component | Ecosystem's answer | Decision |
|---|---|---|
| GVariant | bootc reads OSTree objects two ways: `glib::Variant` through the libostree bindings where it holds a repo, and the pure-Rust `gvariant` crate (zero-copy macro-typed views) for raw-byte reads of dirtrees and xattrs; the zbus project also split GVariant support into `zgvariant` (2026, serde-based) | keep the first-party decoder; reasons below |
| GPT, protective MBR | `gptman`: pure Rust, MIT OR Apache-2.0, CI on Linux, macOS and Windows, writes the protective MBR | adopt; `naedoko-gpt` becomes a thin layout module wrapping it |
| OCI manifest, index, config | `oci-spec` from the youki ecosystem: pure Rust, feature-gated image module | adopt for the OCI-layout side; docker-save's manifest.json is not OCI and stays hand-rolled |
| qcow2 | crosvm's `disk` crate (a runtime block device coupled to crosvm's base crate) and `qcow2-rs` (async, io_uring-oriented) | first-party writer stays: one-shot serial emission with our own sparseness rules |
| FAT32 | `fatfs`: pure Rust, read and write, LFN, volume formatting | first-party writer stays: minimal 8.3 output, byte control, zero timestamps |
| ext4, XFS, composefs/EROFS | nothing pure-Rust exists; libext2fs, xfsprogs and libcomposefs are C | first-party, as already decided; the C tools stay oracles |
| OSTree object access | `ostree-rs` and `ostree-ext` bind libostree (C, Linux-only); bootc vendors `ostree-ext` in-tree | reference implementations, never dependencies |
| chunked-layer digest interop | containers/image (Go) and `ostree-ext` (Rust, bindings-coupled) | first-party port of the existing Go logic; the static interop checks pin it |
| disk image production | `bootc-image-builder` drives privileged builds; `bcvk to-disk` boots an ephemeral VM of the image and runs `bootc install` inside it | no reuse: bcvk achieves host-unprivileged but needs a Linux virt stack (qemu, virtiofsd), boots the image's own architecture, and runs the image's installer |

The GVariant row is the closest call in the audit, because the
`gvariant` crate is bootc-validated for exactly naedoko's objects.
Three properties keep the first-party decoder ahead:

1. The OSTree big-endian quirk. Dirmeta uid/gid/mode and the commit
   timestamp are stored big-endian inside the little-endian GVariant
   container. A spec-conforming decoder, the crate included, returns
   byte-swapped values there, so the caller re-swaps regardless. The
   first-party decoder keeps raw integer bytes and exposes `u32_be`
   and `u64_be`, which makes the quirk explicit at the API instead of
   a caller-side swap.
2. Dynamic metadata. The commit's `a{sv}` holds runtime-typed values
   the tree walk consumes generically. The crate's compile-time macro
   views fit fixed shapes like dirtrees, not open dicts.
3. Alignment. The crate requires aligned buffers, and OSTree objects
   arrive packed at arbitrary offsets inside tar layers, so every
   object would pay an alignment copy. The first-party decoder reads
   bytewise from any offset.

A further argument settled after the decoder shipped: phase 5's repo
synthesis needs a GVariant *encoder*, because repository-less bootc
images get their commit, dirtree and dirmeta objects written by
naedoko, byte-deterministically, with the big-endian quirk applied on
the encode side. Neither crate provides one: the gvariant crate is
read-only, and zgvariant is serde-round-trip-shaped, not byte-exact.
Encoder and decoder share the framing rules, so they live in one crate
and cross-check through round-trip and golden tests. Dropping the
reader while keeping the writer would pay the framing cost twice.

The crate stays useful as a dev-time differential oracle for the
quirk-free object types (dirtrees, xattrs). A later plan may add it
as a dev-dependency behind a comparison test.

## Type-level guarantee program

| Bug class today | Mechanism in the port |
|---|---|
| silent integer wrap in extent, block-group and refcount math | overflow checks in release plus checked arithmetic on newtypes |
| wrong offset or field width in serialization | packed structs with explicit padding, const size assertions, offset-pinning tests |
| wrong endianness (qcow2 big-endian, ext4 little-endian, GVariant little-endian with big-endian payloads) | typed LE and BE fields on every on-disk struct |
| invalid or unhandled flag combinations | bitflags plus exhaustive match; unknown flags fail at parse |
| invalid state sequences | typestate builders; see conventions above |
| nondeterministic output | ordered collections plus the grep gate |
| stack exhaustion on hostile input | recursion depth limits encoded in the parser types, like `maxGVDepth` today |
| unsafe path handling in the tar extractor | a `SafeEntry` type that downstream code consumes; rejected path shapes fail before any downstream type sees them |
| temp directory leaks | RAII drop guards |

Concrete instances:

- The qcow2 refcount fixpoint runs on checked `Cluster` arithmetic.
- The ext4 superblock's four time fields are epoch-zero typed values;
  the HTREE seed derivation takes a typed UUID; the VERITY bit is a
  bitflags member that format sets by default.
- GVariant decoding returns borrowed views tied to the input buffer;
  depth limits are part of the decoder's type, not a runtime check
  callers may forget.
- The OSTree commit payload's big-endian integers are read through
  explicit BE accessors; the little-endian container cannot be confused
  with them.

## Test and gate program

### Gates that carry over

| Gate today | Rust equivalent |
|---|---|
| `gofmt -l .`, `go vet` | `rustfmt`, `clippy -D warnings` |
| `go test -short` / full | `cargo test --workspace`; the multi-GiB regression tests run only when `NAEDOKO_FULL_REGRESSION=1` |
| `hack/check-exec-command.sh` | same script, greps for `std::process::Command` with the podman/docker allowlist |
| golden SHA-256 pin | re-pinned to the Rust output after cutover |
| oracle workflow | unchanged; in-process oracles become crate tests |
| boot workflow | unchanged |
| canary workflow | unchanged |
| Windows pipeline skip | same skip |

One workflow detail changes: the log-parsing steps that extract the
root filesystem UUID, the commit hash and the kernel version adapt to
the Rust CLI's output in phase 5. The gates, matrix cells and the
run-scoped digest resolution do not change: each workflow resolves
the subject tag to a digest once per run and pulls by that digest, so
a run tests one set of bytes and records which.

The canary interop contracts get their own tests so they are pinned
independently of either implementation. Three are static checks on the
emitted disk: chunk-layer caching refs are pre-staged, the diff-id
fallback is present, and the BLS entry carries
`systemd.machine_id=`. They are automated and join the cutover
criteria. The fourth, seeded identity surviving `bootc upgrade` and
`bootc switch`, stays a manual live gate, exactly as today; automating
it would need emulated networking and a second boot, a new class of CI
infrastructure that the rewrite does not add.

### External corpora

- **ext4.** The crate is written spec-driven, and this corpus is its
  test foundation, because the ported go-diskfs suite is upstream code
  and is not carried over. The corpus has two layers. Reference
  images: `mke2fs` builds each scenario from a description tree in a
  container, and the reader must extract that tree back. Writer
  scenarios: the Rust writer builds the same description trees, and
  `e2fsck -fn` plus a debugfs read-back comparison must validate the
  result. The synthesis approach follows the e2fsprogs regression
  method; their GPL-licensed test images are not copied. Fixtures are
  generated by the container harness, not carried over from upstream
  testdata. The matrix covers block sizes 1k, 2k and 4k, inode sizes
  256 and 512, 64bit, flex_bg geometry, metadata_csum, extent trees
  deeper than one level, htree directories with hash collisions,
  xattrs in the inode body versus external blocks, hardlink groups,
  255-byte names, deep directories, sparse files, and fast and slow
  symlinks. fuse2fs is an optional Linux CI validator for mount-level
  checks without root; it never gates macOS or Windows.
- **XFS.** No upstream offline suite exists; xfstests requires root,
  block devices and mounts. Its scenario list informs the matrix
  instead. The matrix builds reference images with real `mkfs.xfs`
  across AG counts, block sizes, CRC features and inode sizes, and
  validates the Rust output with `xfs_repair -n`, xfs_db checks and the
  in-tree verification reader, which ports into the same crate.
- **GVariant.** GLib's own suite (`glib/tests/gvariant.c`) is the
  richest corpus: serialization vectors, byteswap cases, the string,
  object-path and signature validation tables, normalization of corrupt
  offset tables, and a randomized tree generator. The vectors are
  ported as fixture data and the random-tree generator joins
  `tests/fixtures/gen_golden.c`. GLib is LGPL; only test data and test
  ideas are taken, no code.
- **composefs and EROFS.** libcomposefs ships test assets under
  Apache-2.0, including honggfuzz crash dumps and a should-fail set.
  They are usable directly as fixtures with their recorded SHA-256
  expectations. The erofs-utils scenario list (xattr layouts, xattrs
  crossing block boundaries, chunk-based inodes, long names) is
  replayed. `fsck.erofs` stays in the oracle workflow.
- **qcow2.** qemu-iotests is the reference suite. Its cases test QEMU,
  not this writer, so they do not run here; the structural invariants
  they check inform the crate's unit tests. `qemu-img check` and convert
  round-trips stay as oracles, as today.
- **OCI and docker-save.** image-spec conformance fixtures plus real
  `podman save` output.
- **OSTree.** Upstream test repository fixtures replayed as golden
  objects, plus the real-image gates that exist today.

### Fuzzing

cargo-fuzz targets for the GVariant decoder, the OSTree object parser,
the tar extractor, the EROFS reader and the XFS verification reader.
The corpus is seeded from the golden fixtures and the honggfuzz assets.
A nightly CI job with a time budget. Any crash is a release blocker.
Fuzzing replaces nothing above; it hunts what fixed corpora miss.

### Cutover criteria

The Rust binary becomes the released tool when all of the following
hold:

- `cargo test --workspace` green on Linux and macOS, and green on
  Windows with the existing pipeline skip
- the oracle workflow green against the Fedora subject, resolved from
  its tag and pinned to a digest at run start
- the boot workflow green on every matrix cell, including the Sunday
  variety cells
- one canary run green against the moving `latest` tag
- all fuzz targets clean over their corpus and budget
- two runs of the golden writer build and of each per-crate golden
  vector produce identical SHA-256, and those hashes are re-pinned to
  the Rust output. The full-disk comparison is excluded, because the
  pipeline draws fresh UUIDs per build today and keeps doing so
- the static canary contract checks green: caching refs pre-staged,
  diff-id fallback present, `systemd.machine_id=` in the BLS entry

## Migration mechanics

- Same repository. The Cargo workspace grows under `crates/` beside the
  Go module. The Go module keeps building and releasing until cutover.
  At cutover the Go code, its CI steps and the Go toolchain are deleted.
- CI: a Rust workflow grows phase by phase. From phase 5, when the
  Rust CLI can build the pinned subject, the oracle, boot and canary
  workflows run a Rust-binary matrix cell alongside the Go cell. At
  cutover the Go cells are removed.
- Install paths: today users install with `go install`. The cutover
  phase adds a release workflow, which does not exist today: prebuilt
  binaries for all three operating systems from native runners, and
  `cargo install --git` from the release tag, which works without
  crates.io publication.
- Go freeze: critical fixes only, each ported forward when the covering
  crate lands.
- Versioning: the CLI continues its version numbering. The cutover
  ships as a minor release whose notes name the implementation change.
  Workspace crates stay 0.x until a publish decision.
- Licensing: every crate is dual-licensed Apache-2.0 OR MIT. The
  crates contain no go-diskfs-derived code: `naedoko-block` and
  `naedoko-gpt` are fresh designs, and `naedoko-ext4` is written
  spec-driven from the format references, so no upstream MIT notice is
  owed. The Go module keeps its own licenses until deletion.
  `docs/ext4-writer.md` is rewritten to record the sources the Rust
  crate was written from; the provenance chain of the Go port stays in
  the git history.
- Toolchain: pinned stable through `rust-toolchain.toml`, MSRV policy
  N-2, `rustfmt` and `clippy -D warnings`, cargo-deny auditing licenses
  and the pure-Rust rule.

## Phasing

1. **Scaffold.** Workspace, `naedoko-block`, CI on all three operating
   systems, and the four Rust gates: rustfmt, clippy, exec purity,
   ordered collections. Exit: green CI.
2. **Pilot.** `naedoko-gvariant` with the GLib vectors and its fuzz
   target. Exit: golden tests and fuzz clean. This phase proves the
   toolchain, the fixture porting and the gate wiring on the cheapest
   crate.
3. **Worst first.** `naedoko-ext4`, written spec-driven from the
   format references with the six recorded semantics and the
   determinism rules. Build the e2fsprogs-style corpus first, then the
   writer against it. Exit: reference-image round-trips green, writer
   scenarios green under e2fsck and debugfs, determinism self-pin
   green.
4. **Remaining formats.** qcow2, fat, gpt, erofs, then xfs. Exit: each
   crate's corpus green; `qemu-img check` clean on composed disks.
5. **Domain and pipeline.** oci-image, ostree, selinux, seed, stage,
   pipeline, cli. Exit: the Rust binary builds the pinned subject, and
   the oracle, boot and canary workflows are green against it.
6. **Cutover.** Re-pin the goldens, add the release workflow with
   prebuilt artifacts for the three operating systems, delete Go,
   update the docs (AGENTS.md commands and rules, architecture, ext4
   provenance, README install instructions).

A no-go decision, if it comes, is expected in phase 3. That is why the
riskiest crate is early.

## Risks

- Packed structs with padding fields are where zerocopy gets awkward.
  Offset-pinning tests and const assertions keep it honest.
- The spec-driven ext4 crate loses the ported go-diskfs suite as a
  safety net. The corpus is built before the writer, and the mke2fs
  reference images anchor the reader, but phase 3 carries more
  unknowns than a translation would.
- The pure-Rust xz decoder is younger than liblzma. Golden OSTree
  objects and the fuzz target bound the risk. If a decode bug bites,
  switching to xz2 is a one-crate change, accepted then as an explicit
  purity exception.
- XFS coverage has no upstream offline suite to lean on. The mkfs.xfs
  matrix, the verification reader and the boot cells carry it. XFS is
  not the default root.
- The frozen Go window leaves non-critical bugs waiting. The phase
  order front-loads risk so the window can close or abort early.
- Windows release builds need the MSVC toolchain on a native runner. No
  cross-compilation is required anywhere.

## Left to the builder

- Per-crate public APIs: exact typestate shapes, newtype operation
  sets, error taxonomies.
- The xz decoder choice between lzma-rs and lzma-rust, under the
  decode-only and fuzzed requirement.
- CLI argument parsing, built on a library (clap by default, lexopt if
  the dependency weight matters), bound by flag-for-flag compatibility
  including the `--` terminator and the exit codes. Output wording is
  free; the workflows must be able to extract the root filesystem
  UUID, the commit hash and the kernel version from one build run,
  through the log or a machine-readable summary.
- The exact contents of the e2fsprogs-style and mkfs.xfs matrices,
  seeded from the scenario lists above.
- CI workflow file layout.
- The implementation plan under `docs/plans/`, written once this design
  is approved.

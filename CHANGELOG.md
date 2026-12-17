# Changelog

## Unreleased

### Added — pure-Go OSTree parser (2026)

- `parser/gvariant.go` — generic GVariant decoder (tuples, dict entries,
  arrays, variants, maybe, basic scalars), with big-endian OSTree payload
  handling and GVariant framing rules. Fully tested.
- `parser/real_objects.go` — `ParseCommitReal`, `ParseDirMeta`,
  `ParseDirTree`, `ParseXattrsLink` (big-endian uints, xattrs, subject/body,
  timestamps, tree/dirmeta hashes). Validated against the real Fedora bootc
  image (65 layers, ~38k `.file` objects, 5,330 dirtrees, 60 dirmeta).
- `parser/tree_walk.go` — recursive tree-walk engine with a callback-based
  interface.
- `cmd/ostree/loader.go` — manifest parsing + layer-object extraction
  (skeleton; not yet wired to the CLI).

### Added — pure-Go QCOW2 writer (2026)

- `filesystem/qcow2.go` — v2 qcow2 writer (header, refcount table, L1, L2,
  data region, big-endian). Produces images that round-trip byte-for-byte
  through `qemu-img convert -f qcow2 -O raw`.
- `filesystem/diskfs_qcow2.go` — `Execute`/`BuildImage` now wraps the raw
  GPT+ext4 image in a qcow2 container and returns valid bytes.
- `filesystem/memory_backend.go` — `Bytes()` copy accessor.

### Added — test coverage

- `filesystem/qcow2_fuzz_test.go` — randomized round-trips at boundary sizes.
- `filesystem/qcow2_integration_test.go` — `qemu-img` round-trip (skips
  gracefully if `qemu-img` is absent).

### Known limitations

- CLI is not wired end-to-end yet
- SELinux/xattrs writes not implemented (no public `SetXattr` in diskfs ext4)
- Symlink target resolution not yet wired into the CLI
- Composefs backend not implemented

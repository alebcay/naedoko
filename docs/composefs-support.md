# Composefs Support

> **Status: superseded by `docs/plan-portable-offline.md` (Phase 5).** This
> file is kept for historical context; the implementation plan there is
> authoritative.

## Overview

**composefs** is a newer content-addressable filesystem format used by
Fedora/Red Hat for container images, adopted as an alternative to OSTree.

| Aspect | OSTree | composefs |
|--------|--------|-----------|
| Storage | Objects in `objects/` | Single `composefs` image file |
| Verification | SHA256 hashes | fsverity (kernel-verified) |
| Mount | FUSE or kernel module | Loop mount + composefs kernel module |
| Tooling | `ostree` CLI | `composefs` CLI + `mkcomposefs` |
| Adoption | Mature, broadly used | Newer, Fedora 39+ default |

bootc can produce images with either backend:

```bash
bootc build --format oci                # OSTree (current default)
bootc build --format oci --composefs    # composefs
```

## Current state

No composefs support exists yet. The tool writes a GPT+ext4 filesystem and
wraps it in a qcow2 container — this is usable with either backend as long
as the OSTree/commit-like metadata is available.

## Detection strategy

```go
func DetectBackend(path string) (string, error) {
    // OSTree: presence of an OSTree object store
    if _, err := os.Stat(filepath.Join(path, "sysroot/ostree/repo/config")); err == nil {
        return "ostree", nil
    }
    if _, err := os.Stat(filepath.Join(path, "ostree/repo/config")); err == nil {
        return "ostree", nil
    }
    // composefs: .composefs image file
    files, _ := filepath.Glob(filepath.Join(path, "*.composefs"))
    if len(files) > 0 {
        return "composefs", nil
    }
    for _, p := range []string{"/boot/ostree/*/rootfs.composefs", "/usr/lib/ostree/boot/*/rootfs.composefs", "/run/ostree-booted/rootfs.composefs"} {
        matches, _ := filepath.Glob(filepath.Join(path, p))
        if len(matches) > 0 {
            return "composefs", nil
        }
    }
    return "", fmt.Errorf("unknown backend")
}
```

## Proposed composefs parsing plan

1. Parse the composefs superblock (magic `0x434F4D50` per docs; verify against
   a real file with `composefs`/`fsck.composefs`).
2. Parse the inode table.
3. Walk directories, extract files and symlinks.
4. Write to the same EXT4/qcow2 path as today.

A pure-Go composefs parser is a separate effort; no reference library
exists yet. Keep the OSTree path intact and gated on detection.

## Interface (planned)

```go
type Backend interface {
    Detect(path string) bool
    Checkout(path, destPath string) error
}

var Backends = []Backend{
    &OSTreeBackend{},
    &ComposeFSBackend{},
}
```

## Timeline estimate

| Task | Effort |
|------|--------|
| Format research + superblock parsing | 8-16 hrs |
| Inode table parsing | 16-24 hrs |
| File extraction + metadata | 16-24 hrs |
| fsverity verification | 8-16 hrs (optional) |
| Integration + testing | 16-24 hrs |
| **Total** | **64-104 hrs** |

## Recommendation

1. **Phase 1 (current)**: OSTree support, complete and working
2. **Phase 2**: composefs detection + pure-Go parser, wired into the same
   checkout interface
3. **Phase 3**: full replacement of the OSTree-only pipeline with a
   backend-agnostic interface

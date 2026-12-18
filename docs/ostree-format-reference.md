# OSTree Format Reference

This document describes the OSTree repository format for implementing a pure-Go
checkout, as observed in the real Fedora bootc image (`quay.io/fedora/fedora-bootc:45`).

> Updated 2026-12 to reflect the real GVariant-based format that this tool
> parses. The previous document described a legacy text-based format and
> has been replaced.

## Object Identification

All objects are addressed by SHA256 hash:

- Object ID = SHA256(contents)
- Stored at `objects/<first-2-chars>/<remaining-62-chars>`
- Extensions: `.commit`, `.dirtree`, `.dirmeta`, `.file`, `.file-xattrs-link`

## Compression

Objects are stored raw or compressed with:

- **LZMA** — magic byte `0x5d`
- **zlib** — magic bytes `0x78`
- Raw — anything else (most `.file` objects are raw)

The loader uses `parser.DecompressObject` to detect and decompress.

## Repository mode

The Fedora bootc image uses `mode=bare-split-xattrs`:

```
config:
[core]
repo_version=1
mode=bare-split-xattrs
```

In this mode, file metadata (uid/gid/mode) and symlink targets are stored
**outside** the OSTree objects — in the outer docker-save layer tar's entry
headers (`.file` tar entry's mode/uid/gid/linkname). The OSTree object only
carries the content and one xattrs-link object per file.

## Commit object

Type: `(a{sv}aya(say)sstayay)` — GVariant.

```
[0] a{sv}    metadata dict (string -> variant)
     - version: "45.20261216.0"
     - ostree.linux: "7.3.9-300.fc45.aarch64"
     - ostree.bootable: true
     - ostree.container-cmd: ["/sbin/init"]
     - rpmostree.inputhash: "f775fd..."
     - ostree.composefs.digest.v0: <32 bytes>
     - (other keys present in the image are parsed by the decoder even if
       their types are not documented here)
[1] ay       parent commit hash (32 bytes; empty for initial commits)
[2] a(say)   related objects: (name, hash)
[3] s        subject (empty string)
[4] s        body (empty string)
[5] t (BE)   timestamp, big-endian int64
[6] ay       root tree hash (32 bytes)
[7] ay       root dirmeta hash (32 bytes)
```

**Integer payloads are big-endian.** The commit's `t` field is a big-endian
int64, even though standard GVariant serializes integers as little-endian.

## Dirmeta object

Type: `(uuua(ayay))` — GVariant.

```
[0] u (BE)   uid
[1] u (BE)   gid
[2] u (BE)   mode (e.g., 0o40755)
[3] a(ayay)  xattrs: per entry (name, value)
```

Integer payloads are big-endian (e.g. `00 00 41 ed` → `0o40755`).

Note the outer layer tar also carries `.dirmeta` entries with raw mode/uid/gid,
but the authoritative metadata is inside the object.

## Dirtree object

Type: `(a(say)a(sayay))` — GVariant.

```
[0] a(say)    files: (filename, sha256-32-bytes)
[1] a(sayay)  directories: (dirname, tree_hash, dirmeta_hash)
```

- File entries: `(name, ay)` — name is a NUL-terminated string; `ay` is
  32 bytes (the file's content hash).
- Directory entries: `(name, tree_hash, meta_hash)` — all 32-byte hashes.

## .file object

Raw binary content for the file. In bare-split-xattrs mode the content is
always raw (never compressed in the modern image).

The `.file` object name (its hash) is computed over the content **plus**
the entry's metadata (mode/uid/gid): changing only the mode changes the
object name. The file's metadata itself lives on disk: the object file in
the repository carries the tar entry's mode/uid/gid, and `ostree checkout`
hardlinks checkout files to those object files, so the deployment inherits
them exactly.

File mode is therefore **not** in the dirtree, the commit, or the xattrs
link — it comes from the object file's own mode on disk.

For symlinks (e.g. the repo's `.file` entries with typeflag `2`), the
object file is a symlink whose target is the represented symlink's target
(a checkout then hardlinks against it and recreates the link).

## .file-xattrs-link object

Type: `a{say}` — GVariant. One object per `.file` (zero or one).

```
per entry: (name ay, value ay)
```

The name is a NUL-terminated UTF-8 string (as in all GVariant `s`
instances). The value is a verbatim byte array: SELinux contexts include
their trailing NUL, capability xattrs are exactly 20 or 24 bytes with no
NULs at all. Never trim or reinterpret the value bytes. Examples seen in
the image:

- name: `"security.selinux"`, value: `"system_u:object_r:modules_object_t:s0\x00"`
- name: `"security.capability"`, value: 20 bytes (`00 00 00 02 c0 ...`)

The loader uses `parser.ParseXattrsLink` to decode the xattrs set; the
values are applied to the ext4 image byte-exactly via debugfs (see
`docs/bootable-offline.md`).

## Metadata sources used by the builder

| Field | Source |
|-------|--------|
| File content | `.file` object (raw bytes) |
| Symlink target | `.file` object content (the target path bytes) |
| File mode | tar entry mode of the `.file` entry (mode bits) — carried on disk by the object itself |
| File uid/gid | tar entry `uid`/`gid` of the `.file` entry — carried on disk by the object itself |
| Dir mode/uid/gid/xattrs | `.dirmeta` object |
| File xattrs | `.file-xattrs-link` object |

## Object decompression

```go
func DecompressObject(data []byte) ([]byte, error) {
    switch {
    case len(data) == 0:
        return data, nil
    case data[0] == 0x5d: // LZMA
        return decompressLZMA(data)
    case data[0] == 0x78: // zlib
        return decompressZlib(data)
    default:
        return data, nil
    }
}
```

## Object path

Objects are stored at:

```
objects/<first-2-chars>/<remaining-62-chars>
```

Example: `e233c4a45242...8d505f5d` → `objects/e2/33c4a45242...8d505f5d`.

## Tags and metadata keys

Known metadata keys in the commit's metadata dict:

| Key | Type | Meaning |
|-----|------|---------|
| `version` | string | OSTree commit version (e.g., `"45.20261216.0"`) |
| `ostree.linux` | string | Kernel version (e.g., `"7.3.9-300.fc45.aarch64"`) |
| `ostree.bootable` | bool | True if the image is bootable |
| `ostree.container-cmd` | array | Container command (e.g., `["/sbin/init"]`) |
| `rpmostree.inputhash` | string | Input hash |
| `ostree.composefs.digest.v0` | ay (32 bytes) | Composefs digest |

Keys not listed here are still parsed by the generic decoder — their
values are reported as typed variants without a documented schema.

## Summary

This tool's implementation reads the format exactly as it appears in the
real Fedora bootc image. The parser handles:

- Big-endian integer payloads inside the objects.
- The outer layer tar's metadata (mode/uid/gid/linkname) as the authoritative
  file metadata, since bare-split-xattrs stores it outside the objects.
- The recursive tree-walk (`parser/tree_walk.go`).

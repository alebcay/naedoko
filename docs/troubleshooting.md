# Troubleshooting Guide

This guide covers common problems when using bootc-qcow2-builder.

## Error: "the image is a bootc container image but ships no OSTree repository"

### Symptoms

```
resolving image localhost/ucore:latest
root filesystem UUID ...
Error: the image is a bootc container image but ships no OSTree repository
(no sysroot/ostree/repo/config in any layer). This tool builds the disk
from the OSTree repository carried inside the image; images that do not
ship one (for example ucore and other layered CoreOS derivatives) are
not supported yet. Use an image that keeps its repository (for example
quay.io/fedora/fedora-bootc)
```

### Causes

1. **The image does not carry an OSTree repository.** This tool builds
   the disk from the OSTree object store that bootc images normally
   carry at `/sysroot/ostree/repo` (tar entry
   `sysroot/ostree/repo/config`). Some images never ship it or strip
   it to shrink the image: ucore (`ghcr.io/ublue-os/ucore*`), other
   layered Fedora CoreOS derivatives, and images built as plain
   layered containers. In such images `sysroot` is an empty directory
   and `ostree` is a dangling symlink; `bootc install` works because
   it builds the deployment from the container filesystem at install
   time, but this tool has no repository to read.

### How to check

List the saved archive layers and look for the repository config:

```bash
podman save -o image.tar <ref>
for l in $(tar tf image.tar | grep '\.tar$'); do
  tar xOf image.tar "$l" 2>/dev/null | tar t 2>/dev/null | grep -m1 'sysroot/ostree/repo/config$' && found=1
done; [ -n "$found" ] || echo "no repository in image"
```

### Solutions

1. Use an image that keeps its repository (for example
   `quay.io/fedora/fedora-bootc`) as the input, or
2. Wait for Phase 8 (repository-less image support): the tool will
   synthesize the OSTree repository from the flattened container
   filesystem and label it with the image's own SELinux policy. See
   `docs/plan-portable-offline.md`, "Phase 8 — Repository-less bootc
   images".

---

## Error: "composefs artifact present but no OSTree repository config found in layers"

### Symptoms

The build stops right after the root filesystem UUID line.

### Causes

1. **A real composefs artifact without a repository.** The composefs
   backend needs the repository as the backing store; an artifact
   alone is unusable.
2. **(Fixed) composefs tools were mistaken for artifacts.** Versions
   before 2026-12-19 matched any `*.composefs`/`*.cfs` file anywhere,
   so `usr/bin/mount.composefs` (shipped by ucore and other
   CoreOS-derived images) triggered this error even when the image was
   a plain OSTree image. Artifact detection is now restricted to the
   artifact locations (image root, `ostree/`, `sysroot/`, and the
   `.ostree.cfs` name).

### Solutions

1. If the image really carries a composefs artifact but no repository,
   it cannot be converted with this tool.
2. If you hit this with a recent build of the tool on an image that
   does ship `sysroot/ostree/repo/config`, file a bug with the layer
   listing.

---

## Error: "manifest.json not found in archive"

### Symptoms

```
manifest.json not found in archive
```

### Causes

1. **Wrong image reference**: The `image-reference` points to something other
   than a docker-save archive (or an already-extracted docker-save
   directory). The tool currently expects a directory layout with
   `manifest.json` at the root.
2. **Wrong input**: A raw `.qcow2`/`.ext4`/`.img` file was passed instead of
   a docker-save archive.

### Solutions

1. Ensure the input is a docker/podman save archive or its extracted
   directory:
   ```bash
   podman save -o image.tar <ref>
   mkdir extracted && tar -xf image.tar -C extracted
   ```
2. Point the tool at the extracted directory or the archive itself.

---

## Error: "manifest has no layers"

### Causes

1. **Wrong manifest**: The manifest is from a different image format (OCI
   layout, OCI image index) not yet supported.
2. **Malformed JSON**: Corrupted or wrong manifest.

### Solutions

1. Verify the manifest with a quick inspection:
   ```bash
   cat extracted/manifest.json | jq '.[0].Layers | length'
   ```
2. For now, restrict to docker/podman save format.

---

## Error: "missing dirtree for <hash>"

### Causes

1. The commit's root tree hash points to a `.dirtree` object that is not in
   the store.
2. The layer loading skipped the layer that contains the missing object.
3. **Corrupted/mismatched image**: A tree hash doesn't match any object.

### Solutions

1. Check that the whole image was loaded (use `--verbose` once CLI is wired).
2. Confirm the tree and dirmeta hashes match a layer's objects:
   ```bash
   grep -r "<tree-hash>" extracted/ | head
   ```
3. If the hash is in a layer that wasn't loaded, point the loader at the
   full image.

---

## Error: "missing file object for <path>"

### Causes

1. File hash doesn't match any `.file` object in the loaded layers.
2. The layer that contains the object is missing.

### Solutions

1. Check the manifest's Layers list against the actual layer tars.
2. Confirm file counts: `jq '.[0].Layers | length' extracted/manifest.json`.

---

## Error: "OOM" or high memory usage

### Causes

1. **Large image**: Fedora bootc images are ~2 GB. Loading all objects in
   memory consumes roughly 2 GB of RAM, plus image build memory
   (uncompressed ~2 GB), plus qcow2 buffers.
2. **`/private/tmp` full**: building on the root filesystem (1.2 GiB free) —
   only the qcow2 *container* is written; raw images stay in memory.

### Solutions

1. Use the Storage volume (`/Volumes/Storage` ~25 GiB free) for extracts
   and outputs, never `/tmp`.
2. Lower image size (or extract only the needed layer) for testing.

---

## Error: "invalid tuple member ... bounds" / "invalid tuple layout"

### Causes

1. The GVariant decoder rejected a malformed `(uuua(ayay))` or
   `(a{sv}aya(say)sstayay)` object. The image is corrupt or the format is
   different than expected.
2. LZMA decompression failed silently (returning the raw bytes).

### Solutions

1. Validate the commit against GLib: load it with GLib's GVariant parser
   (used as a ground-truth reference during development).
2. Confirm the loader path.

---

## Error: "error while reading block status" (qemu-img)

### Causes

1. The qcow2 container is corrupt.
2. The raw image was truncated or mis-aligned.

### Solutions

1. Check the writer layout matches the qemu-img expectations
   (header at offset 0, refcount table, L1, L2, data region).
2. Run `qemu-img check` on the output.

---

## Error: "qemu-img not found" / tests skip

The test suite uses `qemu-img` to round-trip qcow2 images. If it is not
available, the tests skip gracefully.

---

## Disk space / `/private/tmp` full

On the Mac, `/private/tmp` (the root filesystem) is at ~100% (1.2 GiB free).
The full image (~2 GB) cannot be extracted there. Outputs must go to a
different volume, e.g.:

```bash
mkdir -p /Volumes/Storage/bootc-build
```

---

## Symlinks not writing

- The tree-walk resolves symlink targets from the tar entry's `linkname`.
- If the mode on the tar `.file` entry is `0o777` and it's a symlink, the
  `Symlink` writer is used; if the content is non-empty, the file is written
  as a regular file with mode 0644.
- The tree-walk resolves symlink targets from the tar entry's `linkname`; the
  CLI wires this into the image build.
- The mode on symlink entries is forced to `0o777` at build time.

---

## Getting help

1. Run `go test ./...` to confirm the test suite passes.
2. Quote the full error + the file/line.
3. Include: Go version, OS, qemu-img version, manifest digest.
4. Open an issue at the repository URL.

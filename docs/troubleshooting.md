# Troubleshooting Guide

This guide covers common problems when using bootc-qcow2-builder.

> Note: The CLI is not wired end-to-end yet. Errors most users will see
> are from the Go tool's internal stages and from `qemu-img`/disk-space
> errors.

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

# Troubleshooting Guide

This guide covers common problems when using naedoko.

## Error: "not an OSTree/bootc image: no repository config found in layers"

### Symptoms

With `-v`:

```
resolving image quay.io/example/plain:latest
root filesystem UUID ...
Error: not an OSTree/bootc image: no repository config found in layers
```

### Causes

1. **The image is a plain container image.** naedoko builds the disk
   from the OSTree repository inside the image, or synthesizes the
   repository from the flattened container filesystem when the image
   ships none. Both paths need a bootc image. Detection accepts a
   repository config (`sysroot/ostree/repo/config`) or the bootc
   binary (`usr/bin/bootc`, `usr/libexec/bootc`,
   `usr/lib/bootc/install/`). An application or base image without
   bootc carries neither.

### How to check

List the layer entries and look for the markers:

```bash
podman save -o image.tar <ref>
mkdir saved && tar -xf image.tar -C saved
find saved -type f | while read -r l; do
  tar tzf "$l" 2>/dev/null || tar tf "$l" 2>/dev/null
done | sort -u | grep '^\(\./\)\?\(sysroot/ostree/repo/config\|usr/bin/bootc\)$'
```

No output means the image carries neither marker.

### Solutions

1. Use a bootc image as the input (for example
   `quay.io/fedora/fedora-bootc`). An image that ships no repository
   also works: ucore and other layered CoreOS derivatives build
   through the repo-less path, which synthesizes the repository from
   the flattened container filesystem.
2. If the image should be a bootc image, confirm where its bootc
   binary lives. Detection looks only at `usr/bin/bootc`,
   `usr/libexec/bootc` and `usr/lib/bootc/install/`.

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

## Error: "not a docker-save directory"

### Symptoms

The build fails during image resolution, before the root filesystem
UUID line:

```
Error: not a docker-save directory /path/to/dir: read manifest: open
/path/to/dir/manifest.json: no such file or directory
```

A directory passed as `oci://` fails instead with `<dir> is not an OCI
layout directory (missing oci-layout)`. A file that is not an archive
fails with `extract <file>: ...`.

### Causes

1. **Wrong input.** The directory is neither a docker-save extraction
   (`manifest.json` at its root) nor an OCI layout (`index.json` and
   `blobs/`). The file is not a docker-save archive. A `.qcow2`,
   `.ext4` or `.img` file is an output of this tool, not an input.

### Solutions

1. Pass a supported image reference:
   - `oci://<path>` — an OCI layout directory
   - `docker-archive:<file>` or `<file>.tar` — a docker-save archive
   - `<dir>` — an extracted docker-save or OCI layout directory
   - `docker://<ref>` or a bare `<ref>` — a registry reference, pulled
     with podman or docker
2. To move a registry image into a local archive:
   ```bash
   podman save -o image.tar <ref>
   ```

---

## Error: "manifest has no layers"

### Causes

1. **Malformed manifest.** The docker-save `manifest.json` is
   truncated, corrupt, or written by another tool; its first entry
   lists no layers. The sibling error `manifest is empty` fires when
   the manifest array holds no entries at all.

### Solutions

1. Inspect the manifest:
   ```bash
   jq '.[0].Layers | length' extracted/manifest.json
   ```
2. Re-create the archive with `podman save` or `docker save`.

---

## Error: "missing .file object <hash>" / "missing .dirtree object <hash>"

### Causes

1. **Incomplete image.** The commit tree references an object that the
   loaded layers do not carry. An archive re-packed from a subset of
   the layers loses objects. The sibling error `no commits in the
   object store` means the layers carried no commit objects at all.
2. **Corrupted image.** A tree hash matches no object in any layer.

### Solutions

1. Build from the complete original image. The loader reads every
   layer the manifest lists.
2. Check the manifest's Layers list against the layer files:
   ```bash
   jq '.[0].Layers | length' extracted/manifest.json
   ```
3. Search the extracted image for the hash:
   ```bash
   grep -r "<hash>" extracted/ | head
   ```

---

## Error: "OOM" or high memory usage

### Causes

1. **The build holds the image in memory.** The object store and the
   staged deployment tree are held in RAM; expect use on the order of
   the image size, plus build buffers. A Fedora bootc image is about
   2 GB. The root filesystem image, the ESP and the raw disk are
   written to files; they do not add to the memory use.

### Solutions

1. Convert a smaller image for tests. The input image drives memory
   use; `--disk-size` does not.

---

## Disk space

The build uses two scratch locations:

1. The system temp directory (`$TMPDIR`, `/tmp` on Linux). Archive
   inputs and registry pulls are extracted there: about twice the
   image size at peak, the archive and its extraction together.
2. The directory of the output path. The work directory created there
   holds the root filesystem image and the raw disk side by side:
   about twice `--disk-size` (default 10 GiB) at peak. The final qcow2
   is sparse and usually much smaller than the raw disk.

The work directory is removed when the build finishes. Set
`BCB_KEEP_WORK=1` to keep it for inspection.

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

1. The qcow2 file was truncated or damaged after the build.
2. The writer emitted a corrupt image. The conversion is atomic: the
   qcow2 is streamed into a temporary file and moved into place as the
   last step, so an interrupted build leaves no partial file at the
   destination.

### Solutions

1. Run `qemu-img check` on the output.
2. Rebuild the disk.
3. If a fresh build still fails, file a bug with the image reference
   and digest, and the naedoko version.

---

## Error: "qemu-img not found" / tests skip

The test suite uses `qemu-img` to round-trip qcow2 images. If it is not
available, the tests skip gracefully.

---

## Symlinks

- The tree walk takes a symlink's target from the tar entry's
  `linkname`. The entry's content is dropped; a symlink is never
  written as a regular file.
- Symlink mode is forced to `0o777` when the tree is staged, matching
  the OSTree object format.
- If a symlink in the image appears as a regular file in the built
  disk, or the reverse, file a bug with the image reference and the
  path.

---

## Getting help

1. Run `cargo test --workspace` to confirm the test suite passes.
2. Quote the full error output.
3. Include the image reference and digest, the Rust version, the OS and
   the qemu-img version.
4. Open an issue at https://github.com/alebcay/naedoko/issues.

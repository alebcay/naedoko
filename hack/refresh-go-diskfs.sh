#!/bin/sh
# refresh-go-diskfs.sh — rebuild third_party/go-diskfs from upstream
# plus the patchset in third_party/patches/go-diskfs/.
#
# Usage: hack/refresh-go-diskfs.sh [TAG]   (default v1.9.6)
#
# This RESETS the vendored tree to upstream+patches. Local edits are
# preserved only if they are expressed as patch files in
# third_party/patches/go-diskfs/. After a refresh, run hack/test-go-diskfs.sh.
set -eu

TAG="${1:-v1.9.6}"
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PATCH_DIR="$REPO/third_party/patches/go-diskfs"
VENDORED="$REPO/third_party/go-diskfs"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "downloading go-diskfs $TAG from the Go module proxy..."
curl -fsSL "https://proxy.golang.org/github.com/diskfs/go-diskfs/@v/$TAG.zip" -o "$TMP/dep.zip"
unzip -q "$TMP/dep.zip" -d "$TMP"
TREE="$TMP/github.com/diskfs/go-diskfs@$TAG"
cd "$TREE"
for p in "$PATCH_DIR"/*.patch; do
  echo "applying $(basename "$p")"
  git apply --whitespace=nowarn "$p"
done

# Preserve generated fixtures if present; they are gitignored and reproducible.
if [ -d "$VENDORED/filesystem/ext4/testdata/dist" ]; then
  mkdir -p "$TREE/filesystem/ext4/testdata"
  cp -a "$VENDORED/filesystem/ext4/testdata/dist" "$TREE/filesystem/ext4/testdata/dist"
fi

rm -rf "$VENDORED"
mv "$TREE" "$VENDORED"
echo "vendored tree reset to upstream $TAG + patchset"
echo "next steps:"
echo "  sh third_party/go-diskfs/filesystem/ext4/testdata/buildimg-nodocker.sh   # if fixtures missing"
echo "  hack/test-go-diskfs.sh"

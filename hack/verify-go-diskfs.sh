#!/bin/sh
# verify-go-diskfs.sh — check that third_party/go-diskfs is exactly
# pristine upstream v1.9.6 plus the patchset in third_party/patches/go-diskfs/.
#
# Requires: curl, unzip, git, a network connection to proxy.golang.org.
# Exits non-zero (and prints the diff) if the vendored tree drifts from
# upstream+patches.
set -eu

TAG="v1.9.6"
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PATCH_DIR="$REPO/third_party/patches/go-diskfs"
VENDORED="$REPO/third_party/go-diskfs"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "downloading go-diskfs $TAG from the Go module proxy..."
curl -fsSL "https://proxy.golang.org/github.com/diskfs/go-diskfs/@v/$TAG.zip" -o "$TMP/dep.zip"
unzip -q "$TMP/dep.zip" -d "$TMP"
TREE="$TMP/github.com/diskfs/go-diskfs@$TAG"
mv "$TREE" "$TMP/tree"
cd "$TMP/tree"

for p in "$PATCH_DIR"/*.patch; do
  echo "applying $(basename "$p")"
  git apply --whitespace=nowarn "$p"
done

# Compare, ignoring generated fixture data (gitignored upstream),
# FORK.md (fork-level documentation, not part of the patchset), and
# filesystem/squashfs/testdata/tools/ (upstream's nested .gitignore
# excludes it, but the proxy zip ships it anyway, so a checkout of the
# vendored tree can never match the zip there).
if diff -r --exclude=dist --exclude=.git --exclude=FORK.md --exclude=tools "$TMP/tree" "$VENDORED" > "$TMP/diff.out" 2>&1; then
  echo "OK: third_party/go-diskfs == upstream $TAG + patchset"
  exit 0
fi
cat "$TMP/diff.out"
echo "FAIL: vendored tree drifts from upstream $TAG + patchset (see diff above)" >&2
exit 1

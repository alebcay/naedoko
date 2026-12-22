#!/bin/sh
# test-go-diskfs.sh — run the vendored go-diskfs test suites.
#
# Tests that shell out to e2fsck/debugfs are skipped automatically when
# those tools are not on PATH (they are not needed to validate the fork
# delta; CI installs e2fsprogs so everything runs there).
set -eu

REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$REPO"

EXT4DIR=third_party/go-diskfs/filesystem/ext4
if ! command -v e2fsck >/dev/null 2>&1 || ! command -v debugfs >/dev/null 2>&1; then
  SKIP=$(grep -hoE 'func Test[A-Za-z0-9_]+' $(grep -rln 'exec.Command("e2fsck"\|exec.Command("debugfs"' --include='*_test.go' "$EXT4DIR") | awk '{print $2}' | sort -u | paste -sd'|' -)
  echo "note: e2fsck/debugfs not on PATH; skipping host-tool-dependent tests:"
  echo "$SKIP" | tr '|' '\n' | sed 's/^/  /'
  go test github.com/alebcay/go-diskfs/filesystem/ext4 -skip "$SKIP"
else
  go test github.com/alebcay/go-diskfs/filesystem/ext4
fi
go test github.com/alebcay/go-diskfs/filesystem/erofs

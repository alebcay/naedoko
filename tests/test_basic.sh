#!/usr/bin/env bash
#
# Smoke tests for bootc-qcow2-builder.
#
# The tool is pure Go; these tests verify the binary builds and reports
# help/version. The full pipeline is covered by the Go end-to-end tests
# (internal/pipeline/e2e_test.go), which run as part of "go test ./...".
#
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$PROJECT_DIR/bootc-qcow2-builder"

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

pass() { printf "%b✓ PASS%b %s\n" "$GREEN" "$NC" "$1"; }
fail() { printf "%b✗ FAIL%b %s\n" "$RED" "$NC" "$1"; }

# Build the binary if missing
if [[ ! -x "$BIN" ]]; then
    (cd "$PROJECT_DIR" && go build -o bootc-qcow2-builder ./cmd/bootc-qcow2-builder)
fi

fail=0

# Test: help
if "$BIN" --help 2>&1 | grep -q "Usage"; then
    pass "help output"
else
    fail "help output"
    fail=$((fail + 1))
fi

# Test: version
if "$BIN" --version 2>&1 | grep -q "bootc-qcow2-builder"; then
    pass "version output"
else
    fail "version output"
    fail=$((fail + 1))
fi

# Test: go test suite passes
if (cd "$PROJECT_DIR" && go test ./...) >/dev/null 2>&1; then
    pass "go test ./..."
else
    fail "go test ./..."
    fail=$((fail + 1))
fi

echo
if [[ $fail -gt 0 ]]; then
    echo "$fail test(s) failed"
    exit 1
fi
echo "All smoke tests passed"

#!/usr/bin/env bash
#
# CI-oriented smoke tests for naedoko.
# Mirrors test_basic.sh; kept separate to preserve the shell-era convention.
#
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$PROJECT_DIR/naedoko"

if [[ ! -x "$BIN" ]]; then
    (cd "$PROJECT_DIR" && go build -o naedoko ./cmd/naedoko)
fi

if "$BIN" --help >/dev/null 2>&1; then
    echo "PASS help"
else
    echo "FAIL help"; exit 1
fi

if (cd "$PROJECT_DIR" && go test ./...) >/dev/null 2>&1; then
    echo "PASS go test"
else
    echo "FAIL go test"; exit 1
fi

echo "All CI smoke tests passed"

#!/bin/sh
# check-pure-rust.sh — fail if the normal dependency graph links C.
#
# Pure-Rust gate. The tool must stay free of C-library bindings, so
# no normal dependency may be a -sys crate or libc, the C-library
# binding that carries no -sys suffix. Development-only dependencies
# are out of scope: cargo tree -e normal does not list them, and the
# dev tools keep their own trees.
#
# cargo tree --prefix none prints one package per line as
# "name vX.Y.Z", so the names anchor at column 0 and the version
# marker keeps checkout paths out of the match.
#
# Exits non-zero and prints every offending dependency line.
set -eu

tree=$(cargo tree --workspace -e normal --prefix none)

bad=$(printf '%s\n' "$tree" | grep -E '^([^ ]+-sys|libc) v' \
	|| true)

if [ -n "$bad" ]; then
	echo "check-pure-rust: C-linked crate(s) in the normal dependency graph:" >&2
	printf '%s\n' "$bad" | sed 's/^/  /' >&2
	echo "the workspace must depend on pure Rust only. If a crate is intentional, record the reason and add it to the allowlist in hack/check-pure-rust.sh." >&2
	exit 1
fi
echo "check-pure-rust: OK"

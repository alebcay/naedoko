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
# sha2 is approved for the HTREE hash seed per the design spec. It
# depends on cpufeatures to detect CPU capabilities at runtime. That
# crate links libc for feature probing, but it brings no C code
# beyond what std already links. The gate allows libc only when
# every path to it goes through cpufeatures and sha2 into workspace
# members. Any other path to libc still fails, and -sys crates are
# never allowed.
#
# Exits non-zero and prints every offending dependency line.
set -eu

tree=$(cargo tree --workspace -e normal --prefix none)

sys_bad=$(printf '%s\n' "$tree" | grep -E '^[^ ]+-sys v' || true)

libc_line=$(printf '%s\n' "$tree" | grep -E '^libc v' || true)
libc_bad=""

if [ -n "$libc_line" ]; then
	# Verify the only path to libc is libc -> cpufeatures -> sha2 -> workspace.
	libc_parents=$(cargo tree -i libc -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
	libc_parent_count=$(printf '%s\n' "$libc_parents" | grep -c . || true)
	if [ "$libc_parent_count" -ne 1 ] || ! printf '%s\n' "$libc_parents" | grep -qE '^cpufeatures v'; then
		libc_bad="$libc_line"
	else
		cpu_parents=$(cargo tree -i cpufeatures -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
		cpu_parent_count=$(printf '%s\n' "$cpu_parents" | grep -c . || true)
		if [ "$cpu_parent_count" -ne 1 ] || ! printf '%s\n' "$cpu_parents" | grep -qE '^sha2 v'; then
			libc_bad="$libc_line"
		else
			sha2_parents=$(cargo tree -i sha2 -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
			sha2_parent_count=$(printf '%s\n' "$sha2_parents" | grep -c . || true)
			if [ "$sha2_parent_count" -eq 0 ]; then
				libc_bad="$libc_line"
			else
				workspace_pkgs=$(cargo tree --workspace -e normal --depth 0 --prefix none 2>/dev/null | cut -d' ' -f1 | grep -v '^$' || true)
				workspace_pat=$(printf '%s\n' "$workspace_pkgs" | paste -sd'|' - 2>/dev/null || printf '%s' "$workspace_pkgs" | tr '\n' '|' | sed 's/|$//')
				if [ -z "$workspace_pat" ]; then
					libc_bad="$libc_line"
				elif printf '%s\n' "$sha2_parents" | grep -v -E "^($workspace_pat) v" | grep -q .; then
					libc_bad="$libc_line"
				fi
			fi
		fi
	fi
fi

bad=""
if [ -n "$sys_bad" ]; then
	bad="$sys_bad"
fi
if [ -n "$libc_bad" ]; then
	if [ -n "$bad" ]; then
		bad=$(printf '%s\n%s\n' "$bad" "$libc_bad")
	else
		bad="$libc_bad"
	fi
fi

if [ -n "$bad" ]; then
	echo "check-pure-rust: C-linked crate(s) in the normal dependency graph:" >&2
	printf '%s\n' "$bad" | sed 's/^/  /' >&2
	echo "the workspace must depend on pure Rust only. If a crate is intentional, record the reason and add it to the allowlist in hack/check-pure-rust.sh." >&2
	exit 1
fi
echo "check-pure-rust: OK"

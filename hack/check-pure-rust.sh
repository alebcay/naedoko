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
# uuid v4 (seed machine-id) pulls in getrandom, which links libc for
# OS RNG. That path is approved: libc -> getrandom -> uuid -> workspace.
#
# The tar crate (docker-save archive extraction) links libc three
# ways: directly for its Unix platform code, through filetime (mtime
# stamping), and through rustix via its default xattr feature, with
# errno under rustix. tar brings no C code beyond what std already
# links. Every path to libc through tar is approved only when it goes
# through the tar chain into workspace members. Any other path to
# libc still fails, and -sys crates are never allowed.
#
# Exits non-zero and prints every offending dependency line.
set -eu

tree=$(cargo tree --workspace -e normal --prefix none)

sys_bad=$(printf '%s\n' "$tree" | grep -E '^[^ ]+-sys v' || true)

libc_line=$(printf '%s\n' "$tree" | grep -E '^libc v' || true)
libc_bad=""

# Helper: check that every parent of $1 matches the workspace pattern.
workspace_parents_only() {
	pkgs="$1"
	workspace_pkgs=$(cargo tree --workspace -e normal --depth 0 --prefix none 2>/dev/null | cut -d' ' -f1 | grep -v '^$' || true)
	workspace_pat=$(printf '%s\n' "$workspace_pkgs" | paste -sd'|' - 2>/dev/null || printf '%s' "$workspace_pkgs" | tr '\n' '|' | sed 's/|$//')
	if [ -z "$workspace_pat" ]; then
		return 1
	fi
	if printf '%s\n' "$pkgs" | grep -v -E "^($workspace_pat) v" | grep -q .; then
		return 1
	fi
	return 0
}

# Helper: tar must be reached from workspace members only.
tar_reaches_workspace() {
	tar_parents=$(cargo tree -i tar -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
	tar_parent_count=$(printf '%s\n' "$tar_parents" | grep -c . || true)
	if [ "$tar_parent_count" -eq 0 ]; then
		return 1
	fi
	workspace_parents_only "$tar_parents"
}

if [ -n "$libc_line" ]; then
	libc_parents=$(cargo tree -i libc -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
	# Check each parent of libc is an approved path.
	libc_ok=true
	for parent in $(printf '%s\n' "$libc_parents" | cut -d' ' -f1); do
		case "$parent" in
			cpufeatures)
				# Approved: libc -> cpufeatures -> sha2 -> workspace.
				cpu_parents=$(cargo tree -i cpufeatures -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				cpu_parent_count=$(printf '%s\n' "$cpu_parents" | grep -c . || true)
				if [ "$cpu_parent_count" -ne 1 ] || ! printf '%s\n' "$cpu_parents" | grep -qE '^sha2 v'; then
					libc_ok=false
					break
				fi
				sha2_parents=$(cargo tree -i sha2 -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				sha2_parent_count=$(printf '%s\n' "$sha2_parents" | grep -c . || true)
				if [ "$sha2_parent_count" -eq 0 ]; then
					libc_ok=false
					break
				fi
				if ! workspace_parents_only "$sha2_parents"; then
					libc_ok=false
					break
				fi
				;;
			getrandom)
				# Approved: libc -> getrandom -> uuid -> workspace.
				getrandom_parents=$(cargo tree -i getrandom -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				getrandom_parent_count=$(printf '%s\n' "$getrandom_parents" | grep -c . || true)
				if [ "$getrandom_parent_count" -ne 1 ] || ! printf '%s\n' "$getrandom_parents" | grep -qE '^uuid v'; then
					libc_ok=false
					break
				fi
				uuid_parents=$(cargo tree -i uuid -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				uuid_parent_count=$(printf '%s\n' "$uuid_parents" | grep -c . || true)
				if [ "$uuid_parent_count" -eq 0 ]; then
					libc_ok=false
					break
				fi
				if ! workspace_parents_only "$uuid_parents"; then
					libc_ok=false
					break
				fi
				;;
			tar)
				# Approved: libc -> tar -> workspace.
				if ! tar_reaches_workspace; then
					libc_ok=false
					break
				fi
				;;
			filetime)
				# Approved: libc -> filetime -> tar -> workspace.
				filetime_parents=$(cargo tree -i filetime -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				filetime_parent_count=$(printf '%s\n' "$filetime_parents" | grep -c . || true)
				if [ "$filetime_parent_count" -ne 1 ] || ! printf '%s\n' "$filetime_parents" | grep -qE '^tar v'; then
					libc_ok=false
					break
				fi
				if ! tar_reaches_workspace; then
					libc_ok=false
					break
				fi
				;;
			rustix)
				# Approved: libc -> rustix -> xattr -> tar -> workspace.
				rustix_parents=$(cargo tree -i rustix -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				rustix_parent_count=$(printf '%s\n' "$rustix_parents" | grep -c . || true)
				if [ "$rustix_parent_count" -ne 1 ] || ! printf '%s\n' "$rustix_parents" | grep -qE '^xattr v'; then
					libc_ok=false
					break
				fi
				xattr_parents=$(cargo tree -i xattr -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				xattr_parent_count=$(printf '%s\n' "$xattr_parents" | grep -c . || true)
				if [ "$xattr_parent_count" -ne 1 ] || ! printf '%s\n' "$xattr_parents" | grep -qE '^tar v'; then
					libc_ok=false
					break
				fi
				if ! tar_reaches_workspace; then
					libc_ok=false
					break
				fi
				;;
			errno)
				# Approved: libc -> errno -> rustix -> xattr -> tar -> workspace.
				errno_parents=$(cargo tree -i errno -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				errno_parent_count=$(printf '%s\n' "$errno_parents" | grep -c . || true)
				if [ "$errno_parent_count" -ne 1 ] || ! printf '%s\n' "$errno_parents" | grep -qE '^rustix v'; then
					libc_ok=false
					break
				fi
				rustix_parents=$(cargo tree -i rustix -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				rustix_parent_count=$(printf '%s\n' "$rustix_parents" | grep -c . || true)
				if [ "$rustix_parent_count" -ne 1 ] || ! printf '%s\n' "$rustix_parents" | grep -qE '^xattr v'; then
					libc_ok=false
					break
				fi
				xattr_parents=$(cargo tree -i xattr -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				xattr_parent_count=$(printf '%s\n' "$xattr_parents" | grep -c . || true)
				if [ "$xattr_parent_count" -ne 1 ] || ! printf '%s\n' "$xattr_parents" | grep -qE '^tar v'; then
					libc_ok=false
					break
				fi
				if ! tar_reaches_workspace; then
					libc_ok=false
					break
				fi
				;;
			*)
				libc_ok=false
				break
				;;
		esac
	done
	if [ "$libc_ok" != "true" ]; then
		libc_bad="$libc_line"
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

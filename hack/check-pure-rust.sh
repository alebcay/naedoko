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
# The tar crate (docker-save archive extraction) is built with its
# default features off: extraction never calls Entry::unpack, so the
# xattr feature is dead weight. tar then links libc two ways:
# directly for its Unix platform code and through filetime (mtime
# stamping). tar brings no C code beyond what std already links.
# Every path to libc through tar is approved only when it goes
# through the tar chain into workspace members. Any other path to
# libc still fails, and -sys crates are never allowed.
#
# naedoko-ostree uses libc for the umask guard (symlink 0777 on
# BSD/macOS). The crate links libc for umask on Unix only and brings
# no C code beyond what std already links. The gate allows libc only
# when it is reached through naedoko-ostree into workspace members.
# Any other path to libc still fails, and -sys crates are never
# allowed.
#
# signal-hook (5d-only per the roadmap ruling) links libc through
# signal-hook-registry, which the gate rejects. The tool uses
# signal-hook for the staging cleanup and the signal-time child-kill;
# it brings no C code beyond what std already links. The gate allows
# libc only when every path to it goes through signal-hook-registry
# and signal-hook into workspace members, following the naedoko-ostree
# precedent.
#
# clap (the approved CLI library) detects Windows console colors
# through anstream, whose anstyle-query and anstyle-wincon backends
# bind the console APIs via windows-sys. The bindings carry no C code
# beyond what std already links. The gate allows windows-sys, the only
# -sys crate it ever allows, when every path to it goes through the
# anstyle crates, anstream, and clap into workspace members. Other
# -sys crates are never allowed.
#
# Exits non-zero and prints every offending dependency line.
set -eu

tree=$(cargo tree --workspace -e normal --prefix none)

sys_bad=$(printf '%s\n' "$tree" | grep -E '^[^ ]+-sys v' | grep -v '^windows-sys v' || true)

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
			naedoko-ostree)
				# Approved: libc -> naedoko-ostree -> workspace (umask).
				# naedoko-ostree links libc for umask on Unix only and
				# brings no C code beyond what std already links.
				workspace_pkgs=$(cargo tree --workspace -e normal --depth 0 --prefix none 2>/dev/null | cut -d' ' -f1 | grep -v '^$' || true)
				if ! printf '%s\n' "$workspace_pkgs" | grep -qx "naedoko-ostree"; then
					libc_ok=false
					break
				fi
				;;
			signal-hook-registry)
				# Approved: libc -> signal-hook-registry -> signal-hook -> workspace (5d signal handling).
				shr_parents=$(cargo tree -i signal-hook-registry -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				shr_parent_count=$(printf '%s\n' "$shr_parents" | grep -c . || true)
				if [ "$shr_parent_count" -ne 1 ] || ! printf '%s\n' "$shr_parents" | grep -qE '^signal-hook v'; then
					libc_ok=false
					break
				fi
				sh_parents=$(cargo tree -i signal-hook -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				sh_parent_count=$(printf '%s\n' "$sh_parents" | grep -c . || true)
				if [ "$sh_parent_count" -eq 0 ]; then
					libc_ok=false
					break
				fi
				if ! workspace_parents_only "$sh_parents"; then
					libc_ok=false
					break
				fi
				;;
			errno)
				# Approved: libc -> errno -> signal-hook-registry -> signal-hook -> workspace.
				errno_parents=$(cargo tree -i errno -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				errno_parent_count=$(printf '%s\n' "$errno_parents" | grep -c . || true)
				if [ "$errno_parent_count" -ne 1 ] || ! printf '%s\n' "$errno_parents" | grep -qE '^signal-hook-registry v'; then
					libc_ok=false
					break
				fi
				shr_parents=$(cargo tree -i signal-hook-registry -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				shr_parent_count=$(printf '%s\n' "$shr_parents" | grep -c . || true)
				if [ "$shr_parent_count" -ne 1 ] || ! printf '%s\n' "$shr_parents" | grep -qE '^signal-hook v'; then
					libc_ok=false
					break
				fi
				sh_parents=$(cargo tree -i signal-hook -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				sh_parent_count=$(printf '%s\n' "$sh_parents" | grep -c . || true)
				if [ "$sh_parent_count" -eq 0 ]; then
					libc_ok=false
					break
				fi
				if ! workspace_parents_only "$sh_parents"; then
					libc_ok=false
					break
				fi
				;;
			signal-hook)
				# Approved: libc -> signal-hook -> workspace (direct link on some platforms).
				sh_parents=$(cargo tree -i signal-hook -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				sh_parent_count=$(printf '%s\n' "$sh_parents" | grep -c . || true)
				if [ "$sh_parent_count" -eq 0 ]; then
					libc_ok=false
					break
				fi
				if ! workspace_parents_only "$sh_parents"; then
					libc_ok=false
					break
				fi
				;;
			naedoko)
				# Approved: libc -> naedoko -> workspace (child-kill via kill(2)).
				# naedoko links libc for the D1 child-kill seam and brings no
				# C code beyond what std already links.
				workspace_pkgs=$(cargo tree --workspace -e normal --depth 0 --prefix none 2>/dev/null | cut -d' ' -f1 | grep -v '^$' || true)
				if ! printf '%s\n' "$workspace_pkgs" | grep -qx "naedoko"; then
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

# windows-sys is allowed only inside clap's color chain, checked level
# by level: every parent of windows-sys is anstyle-query or
# anstyle-wincon, every parent of those is anstream, every parent of
# anstream is clap_builder, every parent of clap_builder is clap, and
# clap reaches workspace members only. The version comes from the tree
# so the spec stays unambiguous across lockfile updates.
windows_line=$(printf '%s\n' "$tree" | grep -E '^windows-sys v' || true)
if [ -n "$windows_line" ]; then
	ws_ver=$(printf '%s\n' "$windows_line" | head -n 1 | sed 's/^windows-sys v//')
	ws_ok=true
	ws_parents=$(cargo tree -i "windows-sys@$ws_ver" -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
	if [ -z "$(printf '%s\n' "$ws_parents" | grep .)" ]; then
		ws_ok=false
	fi
	for parent in $(printf '%s\n' "$ws_parents" | cut -d' ' -f1 | sort -u); do
		case "$parent" in
			anstyle-query|anstyle-wincon)
				as_parents=$(cargo tree -i "$parent" -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
				if printf '%s\n' "$as_parents" | grep -v '^anstream v' | grep -q .; then
					ws_ok=false
					break
				fi
				;;
			*)
				ws_ok=false
				break
				;;
		esac
	done
	if [ "$ws_ok" = "true" ]; then
		anstream_parents=$(cargo tree -i anstream -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
		if printf '%s\n' "$anstream_parents" | grep -v '^clap_builder v' | grep -q .; then
			ws_ok=false
		fi
	fi
	if [ "$ws_ok" = "true" ]; then
		clap_builder_parents=$(cargo tree -i clap_builder -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
		if printf '%s\n' "$clap_builder_parents" | grep -v '^clap v' | grep -q .; then
			ws_ok=false
		fi
	fi
	if [ "$ws_ok" = "true" ]; then
		clap_parents=$(cargo tree -i clap -e normal --depth 1 --prefix none 2>/dev/null | tail -n +2 || true)
		if ! workspace_parents_only "$clap_parents"; then
			ws_ok=false
		fi
	fi
	if [ "$ws_ok" != "true" ]; then
		if [ -n "$bad" ]; then
			bad=$(printf '%s\n%s\n' "$bad" "$windows_line")
		else
			bad="$windows_line"
		fi
	fi
fi


if [ -n "$bad" ]; then
	echo "check-pure-rust: C-linked crate(s) in the normal dependency graph:" >&2
	printf '%s\n' "$bad" | sed 's/^/  /' >&2
	echo "the workspace must depend on pure Rust only. If a crate is intentional, record the reason and add it to the allowlist in hack/check-pure-rust.sh." >&2
	exit 1
fi
echo "check-pure-rust: OK"

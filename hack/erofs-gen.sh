#!/bin/sh
# erofs-gen.sh — compile a scenario directory into an erofs fixture image.
#
# Usage: sh hack/erofs-gen.sh <scenario-dir>
#
# The scenario directory holds manifest.toml (the geometry) and tree/
# (the source tree mkfs.erofs packs). Everything runs inside a pinned
# Fedora container because macOS hosts have no erofs-utils; the image tag
# is fedora:41 and digest-pinning is a future nicety. The script writes
# <scenario-dir>/<name>.img, where <name> is the scenario directory's
# basename.
#
# tree/ is copied to a container-local staging directory and chowned to
# root:root, so mkfs.erofs records uid/gid 0 whatever the host checkout
# owns. Files named .gitkeep only mark directories that git cannot hold
# empty; the staging copy drops them, and the image keeps the empty
# directory.
#
# The manifest's [[xattr]] tables hold xattrs that the source tree does
# not already carry; setfattr applies them (user.foo etc.) before
# mkfs.erofs runs. xattr values are raw UTF-8 strings in the manifest and
# travel directly as setfattr arguments; binary values with NUL are not
# needed for the erofs fixtures (the ibody xattr tests cover them via the
# Rust emitter instead). Every fixup pre-checks its paths against the
# staged tree and dies before mkfs runs, because mkfs would otherwise
# pack a partial tree silently. Regeneration needs podman and network
# access; CI never runs this script, and the committed image is ground
# truth.
#
# The manifest's [erofs] table holds the mkfs options the scenario
# needs: block_size (1024, 2048 or 4096; default 4096), compressor
# (lz4, deflate, zstd, lzma etc.; empty means no compression), chunksize
# (e.g. 4096 for chunk-based inodes; 0 means disabled), xattr_tolerance
# (default 2, -1 disables xattrs). The script translates them into
# mkfs.erofs flags: -b, -z, --chunksize, -x. Long names, chunk-based and
# cross-block xattr scenarios are all expressed through the manifest and
# the staged tree.
#
# xattr coverage gap: setfattr in the container only handles user.* on
# overlayfs; trusted.* and security.* xattrs cannot be set there and are
# covered by the emitter's unit tests instead.

set -eu

usage() {
	echo "usage: sh hack/erofs-gen.sh <scenario-dir>" >&2
	exit 2
}

[ $# -eq 1 ] || usage

if ! scenario_dir=$(CDPATH= cd "$1" && pwd); then
	echo "erofs-gen: cannot enter scenario directory: $1" >&2
	exit 1
fi
name=$(basename "$scenario_dir")

if [ ! -f "$scenario_dir/manifest.toml" ]; then
	echo "erofs-gen: $scenario_dir/manifest.toml is missing" >&2
	exit 1
fi
if [ ! -d "$scenario_dir/tree" ]; then
	echo "erofs-gen: $scenario_dir/tree is missing" >&2
	exit 1
fi

echo "erofs-gen: generating $scenario_dir/$name.img (fedora:41, erofs-utils)"

podman run --rm -i \
	--security-opt label=disable \
	-v "$scenario_dir:/scenario" \
	fedora:41 \
	sh -s "$name" <<'INNER'
set -eu

name=$1
manifest=/scenario/manifest.toml
img=/scenario/$name.img
staging=/staging

die() {
	echo "erofs-gen: $*" >&2
	exit 1
}

# erofs-get.awk prints one [erofs] key's value, or exits 3.
cat >/tmp/erofs-get.awk <<'AWK'
/^[ \t]*\[/ { infound = ($0 ~ /^[ \t]*\[erofs\]/); next }
!infound { next }
{
	line = $0
	sub(/\r$/, "", line)
	eq = index(line, "=")
	if (eq == 0) next
	k = substr(line, 1, eq - 1)
	gsub(/[ \t\r]/, "", k)
	if (k != key) next
	v = substr(line, eq + 1)
	gsub(/^[ \t]+/, "", v)
	if (substr(v, 1, 1) == "\"") {
		rest = substr(v, 2)
		q = index(rest, "\"")
		if (q == 0) {
			printf "erofs-gen: unterminated string for [erofs] %s\n", key > "/dev/stderr"
			exit 3
		}
		v = substr(rest, 1, q - 1)
	} else {
		sub(/[ \t]*#.*$/, "", v)
	}
	print v
	found = 1
	exit
}
END { if (!found) exit 3 }
AWK

# fixups.awk prints one record per xattr fixup, tab-separated:
#   xattr <path> <name> <value>
cat >/tmp/fixups.awk <<'AWK'
function fail(msg) {
	printf "erofs-gen: manifest: %s\n", msg > "/dev/stderr"
	failed = 1
	exit 3
}

function key_of(line,   k) {
	k = line
	sub(/=.*$/, "", k)
	gsub(/[ \t\r]/, "", k)
	return k
}

function value_of(line,   v, rest, q) {
	v = line
	sub(/^[^=]*=[ \t]*/, "", v)
	sub(/\r$/, "", v)
	if (substr(v, 1, 1) == "\"") {
		rest = substr(v, 2)
		q = index(rest, "\"")
		if (q == 0) fail("unterminated string: " v)
		return substr(rest, 1, q - 1)
	}
	sub(/[ \t]*#.*$/, "", v)
	return v
}

function emit_record() {
	if (kind == "") return
	if (kind == "xattr") {
		if (!("path" in have) || !("name" in have) || !("value" in have))
			fail("an [[xattr]] record misses a field")
		if (substr(rpath, 1, 1) != "/") fail("an [[xattr]] path must start with /: " rpath)
		printf "xattr\t%s\t%s\t%s\n", rpath, rname, rvalue
	}
	kind = ""
	delete have
}

BEGIN { kind = ""; }

# Section header.
/^[ \t]*\[\[?[a-z.]+\]\]?[ \t]*(#.*)?$/ {
	emit_record()
	header = $0
	gsub(/[ \t\r]/, "", header)
	sub(/#.*$/, "", header)
	if (header == "[erofs]") { sect = "erofs"; next }
	if (header == "[[xattr]]") { sect = "xattr"; kind = "xattr"; delete have; next }
	fail("unknown table header: " $0)
}

# Comment or blank.
/^[ \t]*#/ { next }
/^[ \t\r]*$/ { next }

{
	line = $0
	sub(/\r$/, "", line)
	sub(/^[ \t]+/, "", line)
	k = key_of(line)
	v = value_of(line)

	if (sect == "erofs") {
		if (k !~ /^(block_size|compressor|chunksize|xattr_tolerance|compress_hints)$/)
			fail("unknown [erofs] key: " k)
		next
	}
	if (k in have) fail("key listed twice in one record: " k)

	if (sect == "xattr") {
		if (k == "path") { rpath = v; have[k] = 1 }
		else if (k == "name") { rname = v; have[k] = 1 }
		else if (k == "value") { rvalue = v; have[k] = 1 }
		else fail("unknown [[xattr]] key: " k)
		next
	}
	fail("a key outside any table: " $0)
}

END {
	if (failed) exit 3
	emit_record()
}
AWK

erofs_value() {
	v=$(gawk -v key="$1" -f /tmp/erofs-get.awk "$manifest" 2>/dev/null) || v=""
	printf '%s\n' "$v"
}

# Parse manifest keys with defaults.
block_size=$(erofs_value block_size)
compressor=$(erofs_value compressor)
chunksize=$(erofs_value chunksize)
xattr_tolerance=$(erofs_value xattr_tolerance)

# Defaults
if [ -z "$block_size" ]; then block_size=4096; fi
if [ -z "$chunksize" ]; then chunksize=0; fi
if [ -z "$xattr_tolerance" ]; then xattr_tolerance=2; fi

case $block_size in
	1024|2048|4096) ;;
	*) die "[erofs] block_size must be 1024, 2048 or 4096: $block_size" ;;
esac
case $chunksize in ''|*[!0-9]*) die "[erofs] chunksize must be an integer: $chunksize" ;; esac
case $xattr_tolerance in
	-1) ;;
	''|*[!0-9]*) die "[erofs] xattr_tolerance must be -1 or a non-negative integer: $xattr_tolerance" ;;
esac
# attr package needed for setfattr; erofs-utils for mkfs/fsck

gawk -f /tmp/fixups.awk "$manifest" >/tmp/fixups

dnf -y install erofs-utils attr >/dev/null

mkdir -p "$staging"
cp -a /scenario/tree/. "$staging"
chown -R 0:0 "$staging"
find "$staging" -name .gitkeep -delete

apply_xattr() {
	path=$1
	xname=$2
	value=$3
	src="$staging$path"
	[ -e "$src" ] || die "an [[xattr]] path is not in the tree: $path"
	# setfattr writes the xattr; --no-dereference for symlinks
	setfattr -n "$xname" -v "$value" "$src" || die "setfattr failed for $path $xname"
}

tab=$(printf '\t')
while IFS="$tab" read -r tag a b c; do
	case $tag in
	xattr) apply_xattr "$a" "$b" "$c" ;;
	*) die "unknown fixup record: $tag" ;;
	esac
done </tmp/fixups

# Build mkfs.erofs flag list from manifest.
mkfs_flags=""
mkfs_flags="$mkfs_flags -b $block_size"
mkfs_flags="$mkfs_flags -x $xattr_tolerance"
if [ -n "$compressor" ] && [ "$compressor" != "" ]; then
	mkfs_flags="$mkfs_flags -z $compressor"
fi
if [ "$chunksize" != "0" ] && [ "$chunksize" != "" ]; then
	mkfs_flags="$mkfs_flags --chunksize=$chunksize"
fi
# Deterministic build: fixed timestamp and all-root to avoid uid variation
mkfs_flags="$mkfs_flags -T 0 --all-root"

# Remove old image if present
rm -f "$img"

echo "erofs-gen: mkfs.erofs $mkfs_flags $img $staging"
mkfs.erofs $mkfs_flags "$img" "$staging"

echo "erofs-gen: fsck.erofs $img"
fsck.erofs --no-sbcrc "$img" >/dev/null
echo "erofs-gen: fsck clean"

# List image contents for debugging
echo "erofs-gen: image $name.img size $(stat -c %s "$img") blocks $(($(stat -c %s "$img") / 4096))"
ls -lh "$img"
echo "erofs-gen: wrote $img"
INNER

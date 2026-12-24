#!/bin/sh
# ext4-gen.sh — compile a scenario directory into an ext4 fixture image.
#
# Usage: sh hack/ext4-gen.sh <scenario-dir>
#
# The scenario directory holds manifest.toml (the geometry) and tree/
# (the source tree mke2fs -d packs). Everything runs inside a pinned
# Fedora container because macOS hosts have no e2fsprogs; the image tag
# is fedora:41 and digest-pinning is a future nicety. The script writes
# <scenario-dir>/<name>.img, where <name> is the scenario directory's
# basename.
#
# tree/ is copied to a container-local staging directory and chowned to
# root:root, so mke2fs -d records uid/gid 0 whatever the host checkout
# owns. Files named .gitkeep only mark directories that git cannot hold
# empty; the staging copy drops them, and the image keeps the empty
# directory.
#
# The manifest's [[override]], [[xattr]] and [[hardlink]] tables hold
# what mke2fs cannot express; debugfs applies them (sif, ea_set, ln)
# after mke2fs runs. reindex = true runs `e2fsck -fD` to force htree
# indexes. Regeneration needs podman and network access; CI never runs
# this script, and the committed image is ground truth.

set -eu

usage() {
	echo "usage: sh hack/ext4-gen.sh <scenario-dir>" >&2
	exit 2
}

[ $# -eq 1 ] || usage

if ! scenario_dir=$(CDPATH= cd "$1" && pwd); then
	echo "ext4-gen: cannot enter scenario directory: $1" >&2
	exit 1
fi
name=$(basename "$scenario_dir")

if [ ! -f "$scenario_dir/manifest.toml" ]; then
	echo "ext4-gen: $scenario_dir/manifest.toml is missing" >&2
	exit 1
fi
if [ ! -d "$scenario_dir/tree" ]; then
	echo "ext4-gen: $scenario_dir/tree is missing" >&2
	exit 1
fi

echo "ext4-gen: generating $scenario_dir/$name.img (fedora:41, e2fsprogs)"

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
	echo "ext4-gen: $*" >&2
	exit 1
}

# fs-get.awk prints one [fs] key's value, or exits 3.
cat >/tmp/fs-get.awk <<'AWK'
/^[ \t]*\[/ { infound = ($0 ~ /^[ \t]*\[fs\]/); next }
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
			printf "ext4-gen: unterminated string for [fs] %s\n", key > "/dev/stderr"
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

# fixups.awk prints one record per fixup, tab-separated:
#   override <path> <mode> <uid> <gid>   mode is decimal, permission bits only
#   xattr <path> <name> <value_hex>
#   link <src> <dst>                    one per extra hardlink member
#   linkcount <src> <count>             the group size, after its links
cat >/tmp/fixups.awk <<'AWK'
function fail(msg) {
	printf "ext4-gen: manifest: %s\n", msg > "/dev/stderr"
	exit 3
}

function oct2dec(s,   i, c, d, n) {
	n = 0
	for (i = 1; i <= length(s); i++) {
		c = substr(s, i, 1)
		d = index("01234567", c) - 1
		if (d < 0) fail("mode is not octal: " s)
		n = n * 8 + d
	}
	return n
}

function mode_dec(v) {
	if (v ~ /^0o[0-7]+$/) return oct2dec(substr(v, 3))
	if (v ~ /^[0-9]+$/) return v + 0
	fail("mode must be octal (0o) or decimal: " v)
}

function int_dec(v, what) {
	if (v !~ /^[0-9]+$/) fail(what " must be an integer: " v)
	return v + 0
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
	if (kind == "override") {
		if (!("path" in have) || !("mode" in have) || !("uid" in have) || !("gid" in have))
			fail("an [[override]] record misses a field")
		printf "override\t%s\t%d\t%d\t%d\n", rpath, mode_dec(rmode), int_dec(ruid, "uid"), int_dec(rgid, "gid")
	} else if (kind == "xattr") {
		if (!("path" in have) || !("name" in have) || !("value_hex" in have))
			fail("an [[xattr]] record misses a field")
		printf "xattr\t%s\t%s\t%s\n", rpath, rname, rvalue
	} else if (kind == "hardlink") {
		if (!("paths" in have)) fail("a [[hardlink]] record has no paths")
	}
	kind = ""
	delete have
}

BEGIN { kind = "" }

/^[ \t]*\[\[?[a-z]+\]\]?[ \t]*(#.*)?$/ {
	emit_record()
	header = $0
	gsub(/[ \t\r]/, "", header)
	sub(/#.*$/, "", header)
	if (header == "[fs]") { sect = "fs"; next }
	if (header == "[[override]]") { sect = "override"; kind = "override"; delete have; next }
	if (header == "[[xattr]]") { sect = "xattr"; kind = "xattr"; delete have; next }
	if (header == "[[hardlink]]") { sect = "hardlink"; kind = "hardlink"; delete have; next }
	fail("unknown table header: " $0)
}

/^[ \t]*#/ { next }
/^[ \t\r]*$/ { next }

{
	line = $0
	sub(/\r$/, "", line)
	sub(/^[ \t]+/, "", line)
	k = key_of(line)
	v = value_of(line)

	if (sect == "fs") {
		if (k !~ /^(blocks|block_size|inode_size|features|uuid|hash_seed|reindex)$/)
			fail("unknown [fs] key: " k)
		next
	}
	if (k in have) fail("key listed twice in one record: " k)

	if (sect == "override") {
		if (k == "path") { rpath = v; have[k] = 1 }
		else if (k == "mode") { rmode = v; have[k] = 1 }
		else if (k == "uid") { ruid = v; have[k] = 1 }
		else if (k == "gid") { rgid = v; have[k] = 1 }
		else fail("unknown [[override]] key: " k)
		next
	}
	if (sect == "xattr") {
		if (k == "path") { rpath = v; have[k] = 1 }
		else if (k == "name") { rname = v; have[k] = 1 }
		else if (k == "value_hex") { rvalue = v; have[k] = 1 }
		else fail("unknown [[xattr]] key: " k)
		next
	}
	if (sect == "hardlink") {
		if (k != "paths") fail("unknown [[hardlink]] key: " k)
		s = v
		gsub(/[ \t\r]/, "", s)
		if (substr(s, 1, 1) != "[" || substr(s, length(s), 1) != "]")
			fail("hardlink paths must be an array: " v)
		s = substr(s, 2, length(s) - 2)
		npaths = split(s, plist, ",")
		if (npaths < 2) fail("a [[hardlink]] group needs at least two paths")
		for (i = 1; i <= npaths; i++) {
			p = plist[i]
			if (substr(p, 1, 1) != "\"" || substr(p, length(p), 1) != "\"")
				fail("hardlink paths must be quoted strings: " v)
			plist[i] = substr(p, 2, length(p) - 2)
			if (plist[i] !~ /^\//) fail("hardlink path must start with /: " plist[i])
		}
		for (i = 2; i <= npaths; i++) printf "link\t%s\t%s\n", plist[1], plist[i]
		printf "linkcount\t%s\t%d\n", plist[1], npaths
		have[k] = 1
		next
	}
	fail("a key outside any table: " $0)
}

END { emit_record() }
AWK

fs_value() {
	v=$(gawk -v key="$1" -f /tmp/fs-get.awk "$manifest") ||
		die "the manifest has no [fs] key: $1"
	[ -n "$v" ] || die "the manifest [fs] key $1 is empty"
	printf '%s\n' "$v"
}

# Parse the manifest before anything slow: gawk ships in the base image.
blocks=$(fs_value blocks)
block_size=$(fs_value block_size)
inode_size=$(fs_value inode_size)
features=$(fs_value features)
uuid=$(fs_value uuid)
hash_seed=$(fs_value hash_seed)
reindex=$(fs_value reindex)

case $blocks in ''|*[!0-9]*) die "[fs] blocks must be an integer: $blocks" ;; esac
case $block_size in
	1024|2048|4096) ;;
	*) die "[fs] block_size must be 1024, 2048 or 4096: $block_size" ;;
esac
case $inode_size in
	256|512) ;;
	*) die "[fs] inode_size must be 256 or 512: $inode_size" ;;
esac
case $reindex in
	true|false) ;;
	*) die "[fs] reindex must be true or false: $reindex" ;;
esac
[ -n "$features" ] || die "[fs] features must not be empty"
case $hash_seed in
	*[!0-9a-fA-F]*|'') die "[fs] hash_seed must be 32 hex characters: $hash_seed" ;;
esac
[ ${#hash_seed} -eq 32 ] || die "[fs] hash_seed must be 32 hex characters: $hash_seed"

# mke2fs wants the hash seed in the dashed UUID form.
seed=$(printf '%s' "$hash_seed" | gawk '{
	printf "%s-%s-%s-%s-%s\n", substr($0, 1, 8), substr($0, 9, 4), substr($0, 13, 4), substr($0, 17, 4), substr($0, 21, 12)
}')

gawk -f /tmp/fixups.awk "$manifest" >/tmp/fixups

dnf -y install e2fsprogs >/dev/null

mkdir -p "$staging"
cp -a /scenario/tree/. "$staging"
chown -R 0:0 "$staging"
find "$staging" -name .gitkeep -delete

mke2fs -q -t ext4 -b "$block_size" -I "$inode_size" -O "$features" -U "$uuid" \
	-E hash_seed="$seed" -d "$staging" -F "$img" "$blocks"

apply_override() {
	path=$1
	mode=$2
	uid=$3
	gid=$4
	src="$staging$path"
	# The manifest holds permission bits; the file type bits come from
	# the staged tree: 40960 symlink, 16384 directory, 32768 regular.
	if [ -L "$src" ]; then type=40960
	elif [ -d "$src" ]; then type=16384
	elif [ -f "$src" ]; then type=32768
	else die "an [[override]] path is not in the tree: $path"
	fi
	debugfs -w -R "sif $path mode $((type + mode))" "$img" </dev/null >/dev/null
	debugfs -w -R "sif $path uid $uid" "$img" </dev/null >/dev/null
	debugfs -w -R "sif $path gid $gid" "$img" </dev/null >/dev/null
}

apply_xattr() {
	path=$1
	xname=$2
	hex=$3
	val=$(printf '%s' "$hex" | gawk '{
		s = tolower($0)
		if (length(s) == 0 || length(s) % 2 != 0) { print "bad value_hex length" >"/dev/stderr"; exit 3 }
		out = ""
		for (i = 1; i <= length(s); i += 2) {
			hi = index("0123456789abcdef", substr(s, i, 1)) - 1
			lo = index("0123456789abcdef", substr(s, i + 1, 1)) - 1
			if (hi < 0 || lo < 0) { print "bad value_hex digit" >"/dev/stderr"; exit 3 }
			out = out sprintf("\\%03o", hi * 16 + lo)
		}
		print out
	}') || die "an [[xattr]] value_hex is not hex: $hex"
	debugfs -w -R "ea_set $path $xname $(printf '%b' "$val")" "$img" </dev/null >/dev/null
}

apply_link() {
	debugfs -w -R "ln $1 $2" "$img" </dev/null >/dev/null
}

apply_linkcount() {
	debugfs -w -R "sif $1 links_count $2" "$img" </dev/null >/dev/null
}

tab=$(printf '\t')
while IFS="$tab" read -r tag a b c d; do
	case $tag in
	override) apply_override "$a" "$b" "$c" "$d" ;;
	xattr) apply_xattr "$a" "$b" "$c" ;;
	link) apply_link "$a" "$b" ;;
	linkcount) apply_linkcount "$a" "$b" ;;
	*) die "unknown fixup record: $tag" ;;
	esac
done </tmp/fixups

if [ "$reindex" = true ]; then
	st=0
	e2fsck -fD "$img" >/dev/null || st=$?
	# 0 is clean, 1 is errors corrected; anything else is fatal.
	[ "$st" -le 1 ] || die "e2fsck -fD failed with status $st"
fi

echo "ext4-gen: root listing of $name.img:"
debugfs -R "ls -l /" "$img" </dev/null
echo "ext4-gen: wrote $img"
INNER

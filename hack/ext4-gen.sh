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
# The manifest's [fs] features string names the features mke2fs -O
# receives verbatim. mke2fs merges the -O list into its default
# feature set, so a feature the string leaves out stays on; a feature
# named with a leading caret (^64bit) is removed from the defaults
# instead. The manifest decides what the image carries, and the strict
# loader in the tests rejects a name it does not know, set or removed.
#
# tree/ is copied to a container-local staging directory and chowned to
# root:root, so mke2fs -d records uid/gid 0 whatever the host checkout
# owns. Files named .gitkeep only mark directories that git cannot hold
# empty; the staging copy drops them, and the image keeps the empty
# directory.
#
# The manifest's [[override]], [[xattr]] and [[hardlink]] tables hold
# what mke2fs cannot express; debugfs applies them (sif, ea_set, ln)
# after mke2fs runs. xattr values travel through a materialized value
# file (ea_set -f), never through an argument: NUL and newline bytes
# cannot ride an argv string. Every fixup pre-checks its paths against
# the staged tree and dies before debugfs runs, because debugfs -R
# exits 0 even when its request fails; stderr stays unredirected so a
# debugfs error still prints. reindex = true runs `e2fsck -fyD` to
# force htree indexes. Regeneration needs podman and network access;
# CI never runs this script, and the committed image is ground truth.
#
# The manifest's [[sparse]] tables materialize what git cannot hold:
# a sparse file, named by its path and total size, with one
# [[sparse.run]] sub-record per data run. A run names its offset and
# length in bytes plus exactly one content source: pattern = "text"
# repeats the text up to the length, source = "relative/path" copies a
# file from tree/ whose size must equal the length. Runs must be
# ordered, must not overlap and must end at or before the size. The
# staging pass below creates each file empty at its size and writes
# the runs into it, so the untouched ranges stay holes; mke2fs -d then
# packs the runs as the file's only extents and leaves the holes
# absent from the extent tree.
#
# The manifest's [[symlink]] tables materialize the other shape git
# cannot hold: a slow symlink whose target passes what a host
# filesystem can stage (macOS caps a target at 1023 bytes) or what
# mke2fs -d can pack (e2fsprogs' ext2fs_symlink refuses a target of a
# whole block or more, and e2fsck's pass 1 requires a slow symlink to
# span exactly one data block). A record names its image path, the
# target's length in bytes, and a pattern the generator repeats up to
# the length; the fixup pass below writes the link into the image with
# `debugfs symlink` after mke2fs packs the tree. The length must be at
# least 60 bytes, the smallest slow target, and under the block size;
# the pattern must be text without whitespace, because it travels as
# one debugfs argument.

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
#   sparse <path> <size>                staging: create the empty file at size
#   sparse-run <path> <off> <len> <kind> <arg>
#                                       staging: write one data run; kind is
#                                       pattern (arg is text) or file (arg is
#                                       a relative path under tree/)
#   symlink <path> <len> <pattern>      fixup: debugfs writes the slow symlink
#                                       after mke2fs packs the tree; pattern is
#                                       the text the target repeats to len
cat >/tmp/fixups.awk <<'AWK'
function fail(msg) {
	printf "ext4-gen: manifest: %s\n", msg > "/dev/stderr"
	failed = 1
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

function mode_dec(v,   n) {
	if (v ~ /^0o[0-7]+$/) n = oct2dec(substr(v, 3))
	else if (v ~ /^[0-9]+$/) n = v + 0
	else fail("mode must be octal (0o) or decimal: " v)
	# The strict loader rejects anything past the permission bits; a
	# mode with type bits belongs to no manifest record.
	if (n > 511) fail("mode must hold permission bits only (up to 0o777): " v)
	return n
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

# flush_run buffers one [[sparse.run]] record into the open [[sparse]]
# record's run list; flush_sparse emits the sparse record with its
# runs once its size is known and the bounds hold.
function flush_run() {
	if (!run_open) return
	if (!sparse_open) fail("a [[sparse.run]] record has no open [[sparse]] record")
	if (!("offset" in rh) || !("length" in rh) || (("pattern" in rh) == ("source" in rh)))
		fail("a [[sparse.run]] record misses a field, or names both pattern and source")
	if (rkind == "pattern" && (rarg == "" || rarg ~ /[\t\n\r]/))
		fail("a pattern must be non-empty text without tab or newline: " rarg)
	if (rkind == "file" && (rarg == "" || substr(rarg, 1, 1) == "/" || rarg ~ /\.\./ || rarg ~ /[\t\n\r]/))
		fail("a source must be a non-empty relative path without .. or whitespace: " rarg)
	sruns[++nsruns] = int_dec(roffset, "offset") "\t" int_dec(rlen, "length") "\t" rkind "\t" rarg
	run_open = 0
	delete rh
}

function flush_sparse(   i, size, off, len, parts, prevend) {
	if (!sparse_open) return
	if (!("path" in sh) || !("size" in sh)) fail("a [[sparse]] record misses a field")
	if (substr(spath, 1, 1) != "/") fail("a [[sparse]] path must start with /: " spath)
	size = int_dec(ssize, "size")
	if (size < 1) fail("a [[sparse]] size must be at least one byte")
	printf "sparse\t%s\t%d\n", spath, size
	prevend = 0
	for (i = 1; i <= nsruns; i++) {
		split(sruns[i], parts, "\t")
		off = parts[1] + 0
		len = parts[2] + 0
		if (off + len > size) fail("a [[sparse.run]] reaches past the [[sparse]] size: " spath)
		if (off < prevend) fail("[[sparse.run]] offsets must be ordered and must not overlap: " spath)
		prevend = off + len
		printf "sparse-run\t%s\t%s\n", spath, sruns[i]
	}
	sparse_open = 0
	nsruns = 0
	delete sh
}

# flush_symlink emits one [[symlink]] record once its fields are known
# and the bounds hold. The length bounds are the format's own: 60 is
# the smallest slow target (a shorter one fits in i_block and belongs
# in tree/ as a git-native symlink), and the block size is the largest
# slow target e2fsprogs writes (ext2fs_symlink refuses a target of a
# whole block or more, and e2fsck's pass 1 requires a slow symlink to
# span exactly one data block). The pattern carries no whitespace,
# because the fixup pass hands it to debugfs as one argument.
function flush_symlink(   len) {
	if (!symlink_open) return
	if (!("path" in syh) || !("length" in syh) || !("pattern" in syh))
		fail("a [[symlink]] record misses a field")
	if (substr(sypath, 1, 1) != "/") fail("a [[symlink]] path must start with /: " sypath)
	len = int_dec(sylength, "length")
	if (len < 60) fail("a [[symlink]] length must be at least 60 bytes, the smallest slow target: " sylength)
	if (len >= block_size) fail("a [[symlink]] length must stay under the block size, the most e2fsprogs writes: " sylength)
	if (sypattern == "" || sypattern ~ /[ \t\r\n]/)
		fail("a [[symlink]] pattern must be non-empty text without whitespace: " sypattern)
	printf "symlink\t%s\t%d\t%s\n", sypath, len, sypattern
	symlink_open = 0
	delete syh
}

BEGIN { kind = ""; sparse_open = 0; run_open = 0; nsruns = 0; symlink_open = 0 }

/^[ \t]*\[\[?[a-z.]+\]\]?[ \t]*(#.*)?$/ {
	emit_record()
	flush_run()
	header = $0
	gsub(/[ \t\r]/, "", header)
	sub(/#.*$/, "", header)
	if (header == "[[sparse.run]]") {
		# A run belongs to the sparse record still open; every other
		# header closes it below.
		sect = "sparse_run"
		run_open = 1
		delete rh
		next
	}
	flush_sparse()
	flush_symlink()
	if (header == "[fs]") { sect = "fs"; next }
	if (header == "[[override]]") { sect = "override"; kind = "override"; delete have; next }
	if (header == "[[xattr]]") { sect = "xattr"; kind = "xattr"; delete have; next }
	if (header == "[[hardlink]]") { sect = "hardlink"; kind = "hardlink"; delete have; next }
	if (header == "[[sparse]]") {
		sect = "sparse"
		sparse_open = 1
		delete sh
		next
	}
	if (header == "[[symlink]]") {
		sect = "symlink"
		symlink_open = 1
		delete syh
		next
	}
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
			# linked spans every group, so a path twice in one group or
			# once in two groups both fail: one inode cannot carry two
			# conflicting links_count fixups.
			if (plist[i] in linked) fail("a [[hardlink]] path is listed twice: " plist[i])
			linked[plist[i]] = 1
		}
		for (i = 2; i <= npaths; i++) printf "link\t%s\t%s\n", plist[1], plist[i]
		printf "linkcount\t%s\t%d\n", plist[1], npaths
		have[k] = 1
		next
	}
	if (sect == "sparse") {
		if (k in sh) fail("key listed twice in one record: " k)
		if (k == "path") { spath = v; sh[k] = 1 }
		else if (k == "size") { ssize = v; sh[k] = 1 }
		else fail("unknown [[sparse]] key: " k)
		next
	}
	if (sect == "symlink") {
		if (k in syh) fail("key listed twice in one record: " k)
		if (k == "path") { sypath = v; syh[k] = 1 }
		else if (k == "length") { sylength = v; syh[k] = 1 }
		else if (k == "pattern") { sypattern = v; syh[k] = 1 }
		else fail("unknown [[symlink]] key: " k)
		next
	}
	if (sect == "sparse_run") {
		if (k in rh) fail("key listed twice in one record: " k)
		if (k == "offset") { roffset = v; rh[k] = 1 }
		else if (k == "length") { rlen = v; rh[k] = 1 }
		else if (k == "pattern") { rkind = "pattern"; rarg = v; rh[k] = 1 }
		else if (k == "source") { rkind = "file"; rarg = v; rh[k] = 1 }
		else fail("unknown [[sparse.run]] key: " k)
		next
	}
	fail("a key outside any table: " $0)
}

END {
	# A fail in the main body exits through here; a failed parse must
	# not add a second message from the flushes below.
	if (failed) exit 3
	emit_record()
	flush_run()
	flush_sparse()
	flush_symlink()
}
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

gawk -v block_size="$block_size" -f /tmp/fixups.awk "$manifest" >/tmp/fixups

dnf -y install e2fsprogs >/dev/null

mkdir -p "$staging"
cp -a /scenario/tree/. "$staging"
chown -R 0:0 "$staging"
find "$staging" -name .gitkeep -delete

apply_sparse() {
	path=$1
	size=$2
	src="$staging$path"
	[ -e "$src" ] && die "an [[sparse]] path already exists in the tree: $path"
	[ -d "$(dirname "$src")" ] || die "an [[sparse]] path has no parent directory in the tree: $path"
	# The file starts empty at its declared size; the runs below write
	# into it and the untouched ranges stay holes.
	: > "$src"
	truncate -s "$size" "$src"
	printf '%s\t%s\n' "$path" "$size" >>/tmp/sparse-list
}

apply_sparse_run() {
	path=$1
	off=$2
	len=$3
	kind=$4
	arg=$5
	src="$staging$path"
	[ -f "$src" ] || die "an [[sparse.run]] names no [[sparse]] file: $path"
	case $off in ''|*[!0-9]*) die "an [[sparse.run]] offset must be an integer: $off" ;; esac
	case $len in ''|*[!0-9]*) die "an [[sparse.run]] length must be an integer: $len" ;; esac
	if [ "$kind" = pattern ]; then
		awk -v pat="$arg" -v len="$len" 'BEGIN {
			if (pat == "" || pat ~ /[\t\n\r]/) { print "bad pattern" >"/dev/stderr"; exit 3 }
			s = ""
			while (length(s) < len) s = s pat
			printf "%s", substr(s, 1, len)
		}' >/tmp/sparse-run.bin || die "a [[sparse.run]] pattern failed: $arg"
	elif [ "$kind" = file ]; then
		case $arg in ''|/*|*..*) die "an [[sparse.run]] source must be a relative path without ..: $arg" ;; esac
		[ -f "$staging/$arg" ] || die "an [[sparse.run]] source is not in the tree: $arg"
		sz=$(stat -c %s "$staging/$arg")
		[ "$sz" -eq "$len" ] ||
			die "an [[sparse.run]] source must be exactly the run length: $arg is $sz bytes, the run is $len"
		cp "$staging/$arg" /tmp/sparse-run.bin
	else
		die "unknown [[sparse.run]] kind: $kind"
	fi
	if [ "$off" -eq 0 ]; then
		cat /tmp/sparse-run.bin > "$src"
	else
		# seek=1 at bs=$off writes at byte offset $off; writing past
		# the end extends the file through a hole.
		dd if=/tmp/sparse-run.bin of="$src" bs="$off" seek=1 conv=notrunc status=none
	fi
}

# Staging pass: materialize the sparse files before mke2fs packs the
# tree. The image fixups below run after mke2fs instead.
: >/tmp/sparse-list
tab=$(printf '\t')
while IFS="$tab" read -r tag a b c d e; do
	case $tag in
	sparse) apply_sparse "$a" "$b" ;;
	sparse-run) apply_sparse_run "$a" "$b" "$c" "$d" "$e" ;;
	override|xattr|link|linkcount|symlink) ;;
	*) die "unknown fixup record: $tag" ;;
	esac
done </tmp/fixups

# A trailing hole past the last run must survive: the runs end where
# they end, and the declared size is the file's size.
while IFS="$tab" read -r path size; do
	truncate -s "$size" "$staging$path"
done </tmp/sparse-list

mke2fs -q -t ext4 -b "$block_size" -I "$inode_size" -O "$features" -U "$uuid" \
	-E hash_seed="$seed" -d "$staging" -F "$img" "$blocks"

# The fixups below call debugfs -R once per request, with stdout
# discarded and stderr left visible. Verified on the container's
# debugfs 1.47.1: -R exits 0 even when the request itself fails —
# `ln /nope /x` prints "/nope: File not found by ext2_lookup" on
# stderr and exits 0, and failing sif and ea_set requests do the
# same; only an unknown request exits 1. The exit status therefore
# proves nothing, so each fixup pre-checks its paths against the
# staged tree and dies before debugfs runs; a debugfs error still
# prints on stderr, the only trace a failed fixup would leave.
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

# apply_xattr writes one attribute. The value travels through a file,
# never through an argument: "ea_set -f <value_file> [-r] <file> <attr>"
# reads the value from the file byte by byte, while the argv form cannot
# carry a NUL (execve ends every argument at the first one) or a newline
# (debugfs reads one request per line). The value file is materialized
# from the manifest's value_hex, so the committed bytes are exactly the
# bytes the strict loader decodes from the manifest.
apply_xattr() {
	path=$1
	xname=$2
	hex=$3
	[ -e "$staging$path" ] || die "an [[xattr]] path is not in the tree: $path"
	esc=$(printf '%s' "$hex" | gawk '{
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
	printf '%b' "$esc" >/tmp/xattr-value.bin
	debugfs -w -R "ea_set -f /tmp/xattr-value.bin $path $xname" "$img" </dev/null >/dev/null
}

# apply_link adds one hardlink member: `ln <src> <dst>` creates the
# name dst in the image, in dst's parent directory, pointing at src's
# inode. debugfs's `ln` does not adjust i_links_count (verified in
# the container: stat shows Links: 1 after the ln), so apply_linkcount
# sets the count the group's size implies. The source must be packed
# and the destination absent: debugfs's `ln` refuses a destination
# that already names a file, and a tree file at the destination would
# make two inodes where the manifest declares one.
apply_link() {
	src=$1
	dst=$2
	[ -e "$staging$src" ] || die "a [[hardlink]] source is not in the tree: $src"
	[ ! -e "$staging$dst" ] || die "a [[hardlink]] member is already in the tree: $dst"
	[ -d "$(dirname "$staging$dst")" ] || die "a [[hardlink]] member has no parent directory in the tree: $dst"
	debugfs -w -R "ln $src $dst" "$img" </dev/null >/dev/null
}

apply_linkcount() {
	src=$1
	count=$2
	[ -e "$staging$src" ] || die "a [[hardlink]] source is not in the tree: $src"
	debugfs -w -R "sif $src links_count $count" "$img" </dev/null >/dev/null
}

# apply_symlink writes one slow symlink into the image after mke2fs
# packs the tree. The target text is the pattern repeated up to the
# length; debugfs's `symlink` builds the inode through e2fsprogs'
# ext2fs_symlink, the same code mke2fs -d uses, so the link lands in
# the shape every conformant creator writes: one data block, one
# extent, the extents flag set.
apply_symlink() {
	path=$1
	length=$2
	pattern=$3
	[ -e "$staging$path" ] && die "a [[symlink]] path already exists in the tree: $path"
	[ -d "$(dirname "$staging$path")" ] || die "a [[symlink]] path has no parent directory in the tree: $path"
	target=$(gawk -v pat="$pattern" -v len="$length" 'BEGIN {
		if (pat == "" || pat ~ /[ \t\n\r]/) { print "bad pattern" >"/dev/stderr"; exit 3 }
		s = ""
		while (length(s) < len) s = s pat
		printf "%s", substr(s, 1, len)
	}') || die "a [[symlink]] pattern failed: $pattern"
	debugfs -w -R "symlink $path $target" "$img" </dev/null >/dev/null
}

tab=$(printf '\t')
while IFS="$tab" read -r tag a b c d; do
	case $tag in
	override) apply_override "$a" "$b" "$c" "$d" ;;
	xattr) apply_xattr "$a" "$b" "$c" ;;
	link) apply_link "$a" "$b" ;;
	linkcount) apply_linkcount "$a" "$b" ;;
	symlink) apply_symlink "$a" "$b" "$c" ;;
	sparse|sparse-run) ;;
	*) die "unknown fixup record: $tag" ;;
	esac
done </tmp/fixups

if [ "$reindex" = true ]; then
	st=0
	# -y: e2fsck answers every question yes, because the container runs
	# it without a terminal and e2fsck refuses to start on a non-tty
	# stdin without one of -p, -n or -y ("need terminal for interactive
	# repairs", e2fsck unix.c). A fresh mke2fs image is clean, so -y
	# answers nothing but the terminal check.
	e2fsck -fyD "$img" >/dev/null || st=$?
	# 0 is clean, 1 is errors corrected; anything else is fatal.
	[ "$st" -le 1 ] || die "e2fsck -fyD failed with status $st"
fi

echo "ext4-gen: root listing of $name.img:"
debugfs -R "ls -l /" "$img" </dev/null
echo "ext4-gen: wrote $img"
INNER

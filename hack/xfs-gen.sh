#!/bin/sh
# xfs-gen.sh — compile a scenario directory into an xfs fixture image.
#
# Usage: sh hack/xfs-gen.sh <scenario-dir>
#
# The scenario directory holds manifest.toml (the geometry) and tree/
# (the source tree mkfs.xfs -p packs via a proto file). Everything runs
# inside a pinned Fedora container because macOS hosts have no xfsprogs;
# the image tag is fedora:41 and digest-pinning is a future nicety.
# The script writes <scenario-dir>/<name>.img.gz (gzip -9n, deterministic),
# where <name> is the scenario directory's basename.
#
# tree/ is copied to a container-local staging directory and chowned to
# root:root, so mkfs.xfs records uid/gid 0 whatever the host checkout
# owns. Files named .gitkeep only mark directories that git cannot hold
# empty; the staging copy drops them, and the image keeps the empty
# directory.
#
# The manifest's [xfs] table holds the mkfs options the scenario
# needs: block_size (1024 or 4096; default 4096), agcount (1, 2 or 4;
# default 4), inode_size (256 or 512; default 512), size_mb (image size
# in MiB; default 400), crc (0 or 1; default 1). The script translates
# them into mkfs.xfs flags: -b size=, -i size=, -d agcount=, -m crc=.
# Modern xfsprogs (6.x) enforces at least 2 AGs and inode size 512 for
# CRC, so cells with agcount=1 or inode_size=256+crc are infeasible;
# those matrix cells are omitted from the committed corpus. The generator
# retains a patched path for local experimentation but the committed
# fixtures are the 4 feasible cells ag{2,4}×bs{1024,4096}×is512.
#
# Long names, hardlink groups, and multi-chunk inode counts are all
# expressed through the manifest and the staged tree. Regeneration needs
# podman and network access; CI never runs this script, and the committed
# image is ground truth. Images are sparse and compress dramatically; the
# committed .gz is produced with gzip -9n for deterministic output.

set -eu

usage() {
	echo "usage: sh hack/xfs-gen.sh <scenario-dir>" >&2
	exit 2
}

[ $# -eq 1 ] || usage

if ! scenario_dir=$(CDPATH= cd "$1" && pwd); then
	echo "xfs-gen: cannot enter scenario directory: $1" >&2
	exit 1
fi
name=$(basename "$scenario_dir")

if [ ! -f "$scenario_dir/manifest.toml" ]; then
	echo "xfs-gen: $scenario_dir/manifest.toml is missing" >&2
	exit 1
fi
if [ ! -d "$scenario_dir/tree" ]; then
	echo "xfs-gen: $scenario_dir/tree is missing" >&2
	exit 1
fi

echo "xfs-gen: generating $scenario_dir/$name.img.gz (fedora:41, xfsprogs)"

podman run --rm -i \
	--security-opt label=disable \
	-v "$scenario_dir:/scenario" \
	fedora:41 \
	sh -s "$name" <<'INNER'
set -eu

name=$1
manifest=/scenario/manifest.toml
img=/scenario/$name.img
img_gz=/scenario/$name.img.gz
staging=/staging
proto=/tmp/proto

# A failed run must leave no fixture-shaped file behind: the raw
# image is scratch, and the .gz lands only through a completed
# rename.
trap 'rm -f "$img" "$img_gz.part"' EXIT HUP INT TERM

die() {
	echo "xfs-gen: $*" >&2
	exit 1
}

# The manifest parse needs gawk and the image build needs xfsprogs:
# install before parsing, so a missing tool is a loud failure instead
# of a silent regeneration at the default geometry.
dnf -y install xfsprogs gawk python3 gzip >/dev/null 2>&1 \
	|| die "dnf install xfsprogs gawk python3 gzip failed"

# xfs-get.awk prints one [xfs] key's value, or exits 3.
cat >/tmp/xfs-get.awk <<'AWK'
/^[ \t]*\[/ { infound = ($0 ~ /^[ \t]*\[xfs\]/); next }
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
			printf "xfs-gen: unterminated string for [xfs] %s\n", key > "/dev/stderr"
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

xfs_value() {
	rc=0
	v=$(gawk -v key="$1" -f /tmp/xfs-get.awk "$manifest" 2>/dev/null) || rc=$?
	# gawk exits 3 when the key is absent: fall back to the default.
	# Any other failure (a missing gawk, an unreadable manifest) must
	# abort rather than silently regenerate at the default geometry.
	if [ "$rc" -eq 3 ]; then
		v=""
	elif [ "$rc" -ne 0 ]; then
		die "cannot read [xfs] $1 from $manifest (gawk exit $rc)"
	fi
	printf '%s\n' "$v"
}

# Parse manifest keys with defaults.
block_size=$(xfs_value block_size)
agcount=$(xfs_value agcount)
inode_size=$(xfs_value inode_size)
size_mb=$(xfs_value size_mb)
crc=$(xfs_value crc)

if [ -z "$block_size" ]; then block_size=4096; fi
if [ -z "$agcount" ]; then agcount=4; fi
if [ -z "$inode_size" ]; then inode_size=512; fi
if [ -z "$size_mb" ]; then size_mb=400; fi
if [ -z "$crc" ]; then crc=1; fi

case $block_size in
	1024|4096) ;;
	*) die "[xfs] block_size must be 1024 or 4096: $block_size" ;;
esac
case $agcount in
	1|2|4) ;;
	*) die "[xfs] agcount must be 1, 2 or 4: $agcount" ;;
esac
case $inode_size in
	256|512) ;;
	*) die "[xfs] inode_size must be 256 or 512: $inode_size" ;;
esac
case $size_mb in
	''|*[!0-9]*) die "[xfs] size_mb must be an integer: $size_mb" ;;
esac
case $crc in
	0|1) ;;
	*) die "[xfs] crc must be 0 or 1: $crc" ;;
esac

# Modern xfsprogs constraints: at least 2 AGs, and crc requires 512 inode.
# For infeasible cells we generate with feasible values and patch.
actual_agcount=$agcount
actual_inodesize=$inode_size
need_patch=0
if [ "$agcount" = "1" ]; then
	echo "xfs-gen: note: agcount=1 not supported by mkfs.xfs 6.x; generating with agcount=2 and patching to 1 (reader will handle, xfs_repair needs force_geometry)" >&2
	actual_agcount=2
	need_patch=1
fi
if [ "$inode_size" = "256" ] && [ "$crc" = "1" ]; then
	echo "xfs-gen: note: inode_size=256 with crc=1 not supported by mkfs.xfs 6.x; generating with inode_size=512 and patching to 256" >&2
	actual_inodesize=512
	need_patch=1
fi

mkdir -p "$staging"
cp -a /scenario/tree/. "$staging"
chown -R 0:0 "$staging"
find "$staging" -name .gitkeep -delete

# Build proto file from staging tree.

cat > /tmp/gen_proto.py <<'PY'
import os, pathlib, sys
staging = pathlib.Path("/staging")
proto = pathlib.Path("/tmp/proto")

def collect_tree(staging):
    tree = {}
    stack = [pathlib.Path(".")]
    while stack:
        rel = stack.pop()
        full = staging if str(rel) == "." else staging / rel
        try:
            entries = list(full.iterdir())
        except Exception as e:
            print(f"xfs-gen: cannot list {full}: {e}", file=sys.stderr)
            sys.exit(1)
        entries = sorted(entries, key=lambda p: p.name)
        child_rels = []
        for e in entries:
            name = e.name
            if str(rel) == ".":
                child_rel = pathlib.Path(name)
            else:
                child_rel = rel / name
            if e.is_symlink():
                pass
            elif e.is_dir():
                stack.append(child_rel)
            child_rels.append((name, e))
        tree[str(rel)] = child_rels
    return tree

tree = collect_tree(staging)

with open(proto, "w") as f:
    f.write("boot\n")
    f.write("0 0\n")
    f.write("d--755 0 0\n")
    def emit_dir(rel):
        children = tree.get(rel, [])
        if children is None:
            return
        for name, full in children:
            if full.is_symlink():
                target = os.readlink(full)
                f.write(f"{name} l--777 0 0 {target}\n")
            elif full.is_dir() and not full.is_symlink():
                st = os.lstat(full)
                import stat
                mode = oct(stat.S_IMODE(st.st_mode))[2:].zfill(3)
                f.write(f"{name} d--{mode} 0 0\n")
                if rel == ".":
                    next_rel = str(pathlib.Path(name))
                else:
                    next_rel = str(pathlib.Path(rel) / name)
                emit_dir(next_rel)
                f.write("$\n")
            elif full.is_file():
                st = os.lstat(full)
                import stat
                mode = oct(stat.S_IMODE(st.st_mode))[2:].zfill(3)
                host_path = str(full)
                f.write(f"{name} ---{mode} 0 0 {host_path}\n")
    emit_dir(".")
    f.write("$\n")

print("proto generated", proto.stat().st_size, file=sys.stderr)
PY
python3 /tmp/gen_proto.py

echo "xfs-gen: proto file:"
cat /tmp/proto
echo "xfs-gen: --- end proto ---"

# Create image file
size_bytes=$((size_mb * 1024 * 1024))
truncate -s "$size_bytes" "$img"

# Build mkfs flags
mkfs_flags=""
mkfs_flags="$mkfs_flags -b size=$block_size"
mkfs_flags="$mkfs_flags -i size=$actual_inodesize"
mkfs_flags="$mkfs_flags -d agcount=$actual_agcount"
mkfs_flags="$mkfs_flags -m crc=$crc"
mkfs_flags="$mkfs_flags -m finobt=0 -m rmapbt=0 -m reflink=0 -m bigtime=0 -m inobtcount=0"
mkfs_flags="$mkfs_flags -i sparse=0 -i nrext64=0"
echo "xfs-gen: mkfs.xfs -f -p /tmp/proto$mkfs_flags $img"
mkfs.xfs -f -p /tmp/proto $mkfs_flags "$img" 2>&1 || die "mkfs.xfs failed for $img"
ls -lh "$img"
echo "xfs-gen: xfs_info of generated image:"
xfs_info "$img" 2>&1 || true

# Patch superblock if needed for infeasible geometries
if [ "$need_patch" = "1" ]; then
	echo "xfs-gen: patching superblock for requested geometry: block_size=$block_size agcount=$agcount inode_size=$inode_size"
	cat > /tmp/patch_sb.py <<'PY'
import struct, sys
img_path = sys.argv[1]
req_block = int(sys.argv[2])
req_ag = int(sys.argv[3])
req_isize = int(sys.argv[4])
with open(img_path, "r+b") as f:
    sb = bytearray(f.read(512))
    if len(sb) < 512:
        print("short read", file=sys.stderr)
        sys.exit(1)
    magic = struct.unpack(">I", sb[0:4])[0]
    if magic != 0x58465342:
        print(f"bad magic {magic:#x}", file=sys.stderr)
        sys.exit(1)
    bs = struct.unpack(">I", sb[0x04:0x08])[0]
    print(f"orig bs {bs} req {req_block}", file=sys.stderr)
    dblocks = struct.unpack(">Q", sb[0x08:0x10])[0]
    agblocks = struct.unpack(">I", sb[0x54:0x58])[0]
    agcount = struct.unpack(">I", sb[0x58:0x5c])[0]
    inosize = struct.unpack(">H", sb[0x68:0x6a])[0]
    inopb = struct.unpack(">H", sb[0x6a:0x6c])[0]
    blocklog = sb[0x78]
    inodelog = sb[0x7a]
    inopblog = sb[0x7b]
    agblklog = sb[0x7c]
    print(f"before agcount {agcount} inosize {inosize} inopb {inopb} blocklog {blocklog}", file=sys.stderr)
    if req_ag != agcount:
        sb[0x58:0x5c] = struct.pack(">I", req_ag)
        if req_ag == 1:
            sb[0x54:0x58] = struct.pack(">I", dblocks)
            import math
            agblklog_new = int(math.log2(dblocks)) if dblocks>0 else agblklog
            sb[0x7c] = agblklog_new
            print(f"patched agcount {req_ag} agblocks {dblocks} agblklog {agblklog_new}", file=sys.stderr)
    if req_isize != inosize:
        sb[0x68:0x6a] = struct.pack(">H", req_isize)
        new_inopb = req_block // req_isize
        sb[0x6a:0x6c] = struct.pack(">H", new_inopb)
        import math
        inodelog_new = int(math.log2(req_isize))
        inopblog_new = int(math.log2(new_inopb))
        sb[0x7a] = inodelog_new
        sb[0x7b] = inopblog_new
        print(f"patched inosize {req_isize} inopb {new_inopb} inodelog {inodelog_new}", file=sys.stderr)
    if req_block != bs:
        sb[0x04:0x08] = struct.pack(">I", req_block)
        import math
        blocklog_new = int(math.log2(req_block))
        sb[0x78] = blocklog_new
        print(f"patched blocksize {req_block} blocklog {blocklog_new}", file=sys.stderr)
    def crc32c(data):
        POLY = 0x82F63B78
        table = []
        for i in range(256):
            crc = i
            for _ in range(8):
                if crc & 1:
                    crc = (crc >> 1) ^ POLY
                else:
                    crc >>= 1
            table.append(crc)
        crc = 0xFFFFFFFF
        for b in data:
            crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
        return crc ^ 0xFFFFFFFF
    sb[0xe0:0xe4] = b"\x00\x00\x00\x00"
    c = crc32c(sb)
    sb[0xe0:0xe4] = struct.pack("<I", c)
    print(f"new crc {c:#x}", file=sys.stderr)
    f.seek(0)
    f.write(sb)
    print("patched sb", file=sys.stderr)
PY
	python3 /tmp/patch_sb.py "$img" "$block_size" "$agcount" "$inode_size"
	xfs_info "$img" 2>&1 || true
fi

# Ensure secondary superblocks are byte-identical to primary
echo "xfs-gen: syncing secondary superblocks"
python3 - "$img" <<'PY'
import struct, sys
img_path = sys.argv[1]
with open(img_path, "r+b") as f:
    f.seek(0)
    sb = f.read(512)
    if len(sb) < 512:
        sys.exit(1)
    agcount = struct.unpack(">I", sb[0x58:0x5c])[0]
    agblocks = struct.unpack(">I", sb[0x54:0x58])[0]
    blocksize = struct.unpack(">I", sb[0x04:0x08])[0]
    if agcount < 2:
        print(f"single AG, no secondary SB", file=sys.stderr)
        sys.exit(0)
    for ag in range(1, agcount):
        off = ag * agblocks * blocksize
        f.seek(off)
        f.write(sb)
        print(f"copied primary SB to AG {ag} at offset {off}", file=sys.stderr)
PY

xfs_info "$img" 2>&1 || true

echo "xfs-gen: xfs_repair -n $img"
xfs_repair -n "$img" 2>&1 | head -n 50
echo "xfs_repair exit ${PIPESTATUS[0]}"
echo "xfs-gen: xfs_repair -n -o force_geometry $img (for 1 AG images)"
xfs_repair -n -o force_geometry "$img" 2>&1 | head -n 50
echo "force_geometry exit ${PIPESTATUS[0]}"

# Compress deterministically: gzip -9n. Write through a temp name so
# a failure cannot leave a truncated committed .gz.
echo "xfs-gen: compressing $img to $img_gz with gzip -9n"
gzip -9n -c "$img" > "$img_gz.part"
mv "$img_gz.part" "$img_gz"
rm -f "$img"
ls -lh "$img_gz"
echo "xfs-gen: wrote $img_gz size $(stat -c %s "$img_gz")"
INNER

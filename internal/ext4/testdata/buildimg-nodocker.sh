#!/bin/sh
# buildimg-nodocker.sh — generate the ext4 test fixtures without docker
# and without mounting anything.
#
# Upstream's buildimg.sh uses a privileged docker container (mount(2)).
# This variant uses mke2fs -d (populate from a directory) plus debugfs
# write commands, so no privileges or mounts are required. It runs the
# same alpine e2fsprogs toolchain as upstream via podman or docker.
# The staging tree lives in the container's tmpfs because virtiofs does
# not support the xattr queries mke2fs -d issues for symlinks.
#
# Usage: sh buildimg-nodocker.sh
set -e
cd "$(dirname "$0")"
mkdir -p dist

RUNNER=""
if command -v podman >/dev/null 2>&1; then
  RUNNER="podman"
elif command -v docker >/dev/null 2>&1; then
  RUNNER="docker"
else
  echo "need podman or docker in PATH" >&2
  exit 1
fi

echo "using $RUNNER to build fixtures (no mount required)"

$RUNNER run --rm -v "$PWD/dist:/dist" alpine:3.22 sh -euc '
  apk --update add e2fsprogs e2fsprogs-extra
  rm -rf /tmp/staging /dist/*
  mkdir -p /tmp/staging/foo/bar /tmp/staging/lost+found /dist
  cd /tmp/staging
  echo "This is a short file" > shortfile.txt
  dd if=/dev/zero of=two-k-file.dat bs=1024 count=2 status=none
  dd if=/dev/zero of=six-k-file.dat bs=1024 count=6 status=none
  dd if=/dev/zero of=seven-k-file.dat bs=1024 count=7 status=none
  dd if=/dev/zero of=ten-meg-file.dat bs=1M count=10 status=none
  echo "This is a subdir file" > foo/subdirfile.txt
  i=0; until [ $i -gt 10000 ]; do mkdir foo/dir${i}; i=$(( $i+1 )); done
  dd if=/dev/urandom of=random.dat bs=1024 count=20 status=none
  ln -s random.dat symlink.dat
  ln -s /random.dat absolutesymlink
  ln -s nonexistent deadlink
  ln -s /some/really/long/path/that/does/not/exist/and/does/not/fit/in/symlink deadlonglink
  ln random.dat hardlink.dat
  mke2fs -q -d /tmp/staging -t ext4 -F /dist/ext4.img 100M
  debugfs -w -R "mknod chardev c 1 3" /dist/ext4.img
  # A fresh image has never been mounted; upstream fixtures are mounted
  # once inside the build container. Emulate the post-mount state so
  # dumpe2fs shows parseable timestamps.
  debugfs -w -R "set_super_value mtime $(date +%s)" /dist/ext4.img
  debugfs -w -R "set_super_value lastcheck $(date +%s)" /dist/ext4.img
  debugfs -w -R "set_super_value mnt_count 1" /dist/ext4.img
  debugfs -w -R "set_super_value last_mounted /" /dist/ext4.img
  debugfs -R "ls -l /" /dist/ext4.img > /dist/root_dir.txt
  debugfs -R "ls -l /foo" /dist/ext4.img > /dist/foo_dir.txt
  debugfs -R "cat /" /dist/ext4.img > /dist/root_directory.bin
  # Publish the staged random.dat next to the image: the tests compare it
  # byte-for-byte against the /random.dat inside the image. The upstream
  # buildimg.sh writes /data/random.dat for the same purpose.
  cp /tmp/staging/random.dat /dist/random.dat
  dumpe2fs /dist/ext4.img > /dist/stats.txt
  dd if=/dist/ext4.img of=/dist/gdt.bin bs=1024 count=1 skip=2 status=none
  dd if=/dist/ext4.img of=/dist/superblock.bin bs=1024 count=1 skip=1 status=none
  dd if=/dist/superblock.bin bs=1 skip=208 count=16 2>/dev/null | hexdump -e '\''16/1 "%02x" "\n"'\'' > /dist/journaluuid.txt
  dd if=/dist/superblock.bin bs=1 skip=268 count=60 2>/dev/null | hexdump -e '\''15/4 "0x%08x, " "\n"'\'' > /dist/journalinodex.txt
  dd if=/dist/superblock.bin count=2 skip=376 bs=1 2>/dev/null | hexdump -e '\''1/2 "%u"'\'' > /dist/lifetime_kb.txt
  dd if=/dev/zero of=/dist/ext4-offset.img bs=1024 count=1 status=none
  dd if=/dist/ext4.img of=/dist/ext4-offset.img bs=1024 seek=1 conv=notrunc status=none
'
echo "fixtures generated in dist/"

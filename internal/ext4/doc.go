// Package ext4 reads and writes ext4 filesystems.
//
// Provenance: this subtree is ported from github.com/diskfs/go-diskfs
// v1.9.6, package filesystem/ext4 (MIT). It carries eight local
// deltas that upstream does not have. Six are the patch semantics,
// inlined from the former fork patchset:
//
//   - inode geometry: 512-byte inodes with i_extra_isize 32
//   - in-inode (ibody) extended attributes, with SetXattrs
//   - lost+found is created at format time
//   - Link() creates hardlinks
//   - zero inode mtimes for reproducible output
//   - the VERITY read-only-compatible feature bit, which ostree
//     requires to enable fs-verity at boot
//
// The remaining two are the port's determinism deltas: the four
// superblock times are epoch zero, and the HTREE hash seed is
// derived from the filesystem UUID.
//
// See docs/ext4-writer.md for the full record.
package ext4

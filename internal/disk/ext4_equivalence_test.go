package disk

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// This file is the acceptance gate for the ext4 writer. It pins the bytes
// of one deterministic image build. The port of the writer must produce
// the same bytes as the fork-backed writer does today.

const (
	// equivalenceImageSize is the smallest image size that the entry set
	// below builds cleanly. Probed sizes: 8, then 16, then 32 MiB. The
	// 8 MiB build fails because ext4 has no backup groups for the resize
	// inode. 16 MiB is sufficient.
	equivalenceImageSize = 16 * 1024 * 1024

	// equivalenceUUID is the filesystem UUID. The xattr tests use the
	// same UUID.
	equivalenceUUID = "2072a727-9a3f-4cd8-a7ba-50837b076245"

	// equivalenceSHA256 pins the SHA-256 of the normalized image. The
	// normalization zeroes the fields that the fork-backed writer fills
	// with unpredictable values. See equivalenceNormalize.
	equivalenceSHA256 = "a814144b053223c69bba29c99089ff37f0479231675e153a03b35134a36c60e7"
)

// TestEXT4OutputEquivalence builds a fixed entry set and compares the
// normalized image hash against the pinned value. The entry set covers
// every node type the writer supports: a directory, a regular file with a
// SELinux xattr, a symlink, and a hardlink group of two paths.
func TestEXT4OutputEquivalence(t *testing.T) {
	content := []byte("naedoko ext4 equivalence\n")
	// The kernel stores security.selinux values NUL-terminated. The
	// production pipeline writes the same form.
	selinux := []byte("system_u:object_r:var_lib_t:s0\x00")

	files := map[string]*FileEntry{
		"/dir":  {IsDir: true, Mode: 0o755, UID: 0, GID: 0},
		"/data": {Data: content, Mode: 0o600, UID: 1000, GID: 1000, Xattrs: map[string][]byte{"security.selinux": selinux}},
		// The second path of the hardlink group. Both paths share the
		// first file's content and inode.
		"/data-link": {Data: content, Mode: 0o600, UID: 1000, GID: 1000, Xattrs: map[string][]byte{"security.selinux": selinux}},
		"/link":      {SymlinkTarget: "/data", Mode: 0o777},
	}
	hardlinks := [][]string{{"/data", "/data-link"}}

	// The image stays in the temp dir when the test fails, so the diff
	// can be inspected. t.TempDir removes its dir at the end of the test,
	// also on failure. This temp dir is removed only on success.
	dir, err := os.MkdirTemp("", "naedoko-ext4-equivalence-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			os.RemoveAll(dir)
		}
	})
	out := filepath.Join(dir, "equivalence.img")

	if _, err := FileEXT4Image(out, files, equivalenceImageSize, equivalenceUUID, hardlinks); err != nil {
		t.Fatalf("FileEXT4Image: %v", err)
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := equivalenceNormalize(raw)
	if err != nil {
		t.Fatalf("equivalenceNormalize: %v", err)
	}
	sum := sha256.Sum256(normalized)
	got := hex.EncodeToString(sum[:])
	if got != equivalenceSHA256 {
		t.Fatalf("normalized image SHA-256 = %s, want %s; built image kept at %s", got, equivalenceSHA256, out)
	}
}

// equivalenceNormalize returns a copy of the image with the unpredictable
// superblock bytes zeroed:
//
//   - s_mtime, s_wtime, s_lastcheck and s_mkfs_time. The writer takes
//     these four times from the wall clock. See ext4.go line 627 and
//     following in third_party/go-diskfs.
//   - s_hash_seed. The writer takes this 16-byte HTREE seed from a random
//     UUID. See ext4.go line 518 in third_party/go-diskfs.
//
// Every other byte is deterministic. The writer zeroes all inode times,
// and the metadata checksums use the fixed filesystem UUID.
//
// The normalization is temporary. The fork is not deterministic in these
// bytes, so the raw image hash varies per build and cannot be pinned.
// Task 2b of this plan makes the writer deterministic: it zeroes the
// superblock times and derives the HTREE seed from the filesystem UUID.
// Task 2b then removes this normalization and pins the full image hash.
//
// The function parses the superblock geometry instead of using fixed
// offsets. It finds the primary superblock and every backup copy, and
// zeroes the same fields in each copy. A magic check at every copy guards
// against a geometry error.
func equivalenceNormalize(raw []byte) ([]byte, error) {
	// The superblock sits at byte 1024 for 1024-byte blocks, and at byte
	// 0 for larger blocks. Probe both positions for the ext4 magic.
	var sb int
	switch {
	case len(raw) >= 1024+0x3a && binary.LittleEndian.Uint16(raw[1024+0x38:1024+0x3a]) == 0xef53:
		sb = 1024
	case len(raw) >= 0x3a && binary.LittleEndian.Uint16(raw[0x38:0x3a]) == 0xef53:
		sb = 0
	default:
		return nil, fmt.Errorf("no ext4 superblock found")
	}

	blockSize := uint64(1024) << binary.LittleEndian.Uint32(raw[sb+0x18:sb+0x1c])
	firstDataBlock := uint64(binary.LittleEndian.Uint32(raw[sb+0x14 : sb+0x18]))
	blocksPerGroup := uint64(binary.LittleEndian.Uint32(raw[sb+0x20 : sb+0x24]))
	blockCount := uint64(binary.LittleEndian.Uint32(raw[sb+0x04 : sb+0x08]))

	// The writer places a backup superblock in every block group whose
	// number is a power of 3, 5 or 7. Mirror that rule here.
	blockGroups := (blockCount + blocksPerGroup - 1) / blocksPerGroup
	offsets := []uint64{uint64(sb)}
	for g := uint64(1); g < blockGroups; g++ {
		if equivalenceIsPowerOf(g, 3) || equivalenceIsPowerOf(g, 5) || equivalenceIsPowerOf(g, 7) {
			offsets = append(offsets, (g*blocksPerGroup+firstDataBlock)*blockSize)
		}
	}

	// The unpredictable fields, as byte ranges inside one superblock.
	fields := [][2]uint64{
		{0x2c, 0x34},   // s_mtime and s_wtime, low 32 bits each
		{0x40, 0x44},   // s_lastcheck
		{0x108, 0x10c}, // s_mkfs_time
		{0x274, 0x278}, // high bytes of the four times
		{0xec, 0xfc},   // s_hash_seed, 16 bytes
	}

	normalized := append([]byte(nil), raw...)
	for _, base := range offsets {
		if base+0x3a > uint64(len(normalized)) ||
			binary.LittleEndian.Uint16(normalized[base+0x38:base+0x3a]) != 0xef53 {
			return nil, fmt.Errorf("no ext4 superblock magic at offset %d", base)
		}
		for _, f := range fields {
			lo, hi := base+f[0], base+f[1]
			if hi > uint64(len(normalized)) {
				return nil, fmt.Errorf("field range %d..%d is outside the image", lo, hi)
			}
			for i := lo; i < hi; i++ {
				normalized[i] = 0
			}
		}
	}
	return normalized, nil
}

// equivalenceIsPowerOf reports whether n is a power of base. The number 1
// counts as the zeroth power.
func equivalenceIsPowerOf(n, base uint64) bool {
	if n == 0 {
		return false
	}
	for n%base == 0 {
		n /= base
	}
	return n == 1
}

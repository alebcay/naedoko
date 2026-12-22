package disk

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// This file is the acceptance gate for the ext4 writer. It pins the
// bytes of one image build. The writer is deterministic: identical
// inputs produce identical bytes. The superblock times are epoch zero
// and the HTREE hash seed is derived from the filesystem UUID. See
// internal/ext4/ext4.go.

const (
	// equivalenceImageSize is the smallest image size that the entry set
	// below builds cleanly. Probed sizes: 8, then 16, then 32 MiB. The
	// 8 MiB build fails because ext4 has no backup groups for the resize
	// inode. 16 MiB is sufficient.
	equivalenceImageSize = 16 * 1024 * 1024

	// equivalenceUUID is the filesystem UUID. The xattr tests use the
	// same UUID.
	equivalenceUUID = "2072a727-9a3f-4cd8-a7ba-50837b076245"

	// equivalenceSHA256 pins the SHA-256 of the full image. No bytes
	// are normalized away: the writer zeroes the superblock times and
	// derives the HTREE hash seed from the filesystem UUID, so
	// identical inputs produce identical bytes.
	equivalenceSHA256 = "c580e0bf844baef9f42709ddf9d2a9346fecb557d00a0c350415ea7336b51ed4"
)

// TestEXT4OutputEquivalence builds a fixed entry set and compares the
// image hash against the pinned value. The entry set covers every node
// type the writer supports: a directory, a regular file with a SELinux
// xattr, a symlink, and a hardlink group of two paths.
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
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if got != equivalenceSHA256 {
		t.Fatalf("image SHA-256 = %s, want %s; built image kept at %s", got, equivalenceSHA256, out)
	}
}

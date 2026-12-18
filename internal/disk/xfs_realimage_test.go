package disk

import (
	"os"
	"testing"
)

// TestXFSRealImage verifies a bare XFS image built from a real bootc
// container image. Set XFS_REAL_IMAGE to a bare XFS image (e.g., the
// root partition of a built disk). Skipped otherwise; too big for
// routine runs.
func TestXFSRealImage(t *testing.T) {
	path := os.Getenv("XFS_REAL_IMAGE")
	if path == "" {
		t.Skip("set XFS_REAL_IMAGE=/path/to/root-partition.img to run")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyXFSImage(data); err != nil {
		t.Fatalf("VerifyXFSImage: %v", err)
	}
	// count nodes
	n := 0
	if err := walkXFSImage(data, func(node *xfsNodeInfo) error {
		n++
		return nil
	}); err != nil {
		t.Fatalf("walkXFSImage: %v", err)
	}
	t.Logf("verified %d nodes", n)
}

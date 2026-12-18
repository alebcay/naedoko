package disk

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestXFSRealImageVarSkeleton(t *testing.T) {
	path := os.Getenv("XFS_REAL_IMAGE")
	if path == "" {
		t.Skip("set XFS_REAL_IMAGE to run")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	if err := walkXFSImage(data, func(n *xfsNodeInfo) error {
		if strings.HasPrefix(n.Path, "/ostree") || n.Path == "/boot" {
			// two levels deep is enough to see the layout
			rest := strings.TrimPrefix(n.Path, "/")
			depth := strings.Count(rest, "/")
			if depth <= 2 && rest != "" {
				found[n.Path] = true
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	fmt.Printf("top-level ostree entries in our image:\n")
	for _, k := range keys {
		fmt.Println(k)
	}
}

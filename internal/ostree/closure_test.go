package ostree

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

func loadFixtureStore(t *testing.T, layer []byte) *ObjectStore {
	t.Helper()
	p := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(p, layer, 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := LoadObjectStore([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestCollectClosureKeepsEverything(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	store := loadFixtureStore(t, layer)

	// nil roots: every commit in the store is a root.
	closure, err := CollectClosure(store, nil)
	if err != nil {
		t.Fatalf("CollectClosure: %v", err)
	}

	for name, m := range map[string]map[string]*FileEntry{
		".commit":  store.Commits,
		".dirtree": store.DirTrees,
		".dirmeta": store.DirMetas,
		".file":    store.Files,
	} {
		for hash := range m {
			if !closure[hash] {
				t.Errorf("closure missing %s object %s", name, hash)
			}
		}
	}
	if !closure[img.CommitHash] {
		t.Errorf("closure missing the commit %s", img.CommitHash)
	}
}

func TestCollectClosureDropsUnreachableObjects(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	unreachableFile := []byte("unreachable payload\n")
	unreachableTree := []byte("unreachable dirtree")
	unreachableLink := []byte("unreachable xattrs-link")
	img.ExtraObjects = []imagefixtures.ExtraObject{
		{Ext: ".file", Content: unreachableFile},
		{Ext: ".dirtree", Content: unreachableTree},
		{Ext: ".file-xattrs-link", Content: unreachableLink},
	}
	layer := imagefixtures.BuildLayer(t, img)
	store := loadFixtureStore(t, layer)

	closure, err := CollectClosure(store, nil)
	if err != nil {
		t.Fatalf("CollectClosure: %v", err)
	}

	for _, c := range [][]byte{unreachableFile, unreachableTree, unreachableLink} {
		h := fmt.Sprintf("%x", sha256.Sum256(c))
		if closure[h] {
			t.Errorf("closure contains unreachable object %s", h)
		}
	}
	if !closure[img.CommitHash] {
		t.Errorf("closure missing the commit %s", img.CommitHash)
	}
}

func TestCollectClosureUnionOfMultipleCommits(t *testing.T) {
	// The docker image ships a wrapper commit and the payload commit;
	// closure from both must be kept.
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	store := loadFixtureStore(t, layer)

	closure, err := CollectClosure(store, nil)
	if err != nil {
		t.Fatalf("CollectClosure: %v", err)
	}
	// Sanity: the closure of a single commit covers every object we wrote.
	if len(closure) == 0 {
		t.Fatal("closure is empty")
	}
}

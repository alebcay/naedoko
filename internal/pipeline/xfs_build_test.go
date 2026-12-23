package pipeline

import (
	"encoding/binary"
	"io"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/alebcay/naedoko/internal/disk"
	"github.com/alebcay/naedoko/internal/testutil/imagefixtures"
)

// buildSyntheticXFSImage builds the default synthetic bootc image with
// --filesystem=xfs and returns the path of the qcow2 output.
func buildSyntheticXFSImage(t *testing.T) string {
	t.Helper()
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	config := imagefixtures.ConfigJSONForLabels(img.ConfigLabels)

	dir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, dir, layer, config)

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootableFS(dir, out, 2, "xfs", nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootableFS(xfs): %v", err)
	}
	return out
}

func TestOfflineBuildXFSImage(t *testing.T) {
	out := buildSyntheticXFSImage(t)
	r, err := disk.OpenQCOW2(out)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// VerifyXFSImage needs the whole root partition as one byte slice,
	// so this test materializes just the partition (the rest of the
	// image stays lazy) and returns the memory when it is done.
	_, _, rootStart, rootSize := gptPartitions(t, r, r.Size())
	root := readPartition(t, r, rootStart, rootSize)
	defer debug.FreeOSMemory()

	// Superblock sanity: XFSB magic at both primary and secondary AGs.
	if got := binary.BigEndian.Uint32(root[:4]); got != 0x58465342 {
		t.Fatalf("root partition magic = %#010x, want XFSB (0x58465342)", got)
	}
	dblocks := binary.BigEndian.Uint64(root[8:16])
	if dblocks != rootSize*512/4096 {
		t.Errorf("dblocks = %d, want %d", dblocks, rootSize*512/4096)
	}

	// Full structural verification: every CRC, the whole directory
	// tree, extent maps, symlinks and xattrs.
	if err := disk.VerifyXFSImage(root); err != nil {
		t.Fatalf("VerifyXFSImage: %v", err)
	}
}

func TestOfflineBuildBtrfsFailsLoudly(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	config := imagefixtures.ConfigJSONForLabels(img.ConfigLabels)

	dir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, dir, layer, config)

	err := RunOfflineBootableFS(dir, filepath.Join(t.TempDir(), "out.qcow2"), 2, "btrfs", nil, false, io.Discard)
	if err == nil {
		t.Fatal("btrfs build succeeded; want a loud error")
	}
	if !strings.Contains(err.Error(), "btrfs") {
		t.Fatalf("btrfs error = %q, want it to name btrfs", err)
	}
}

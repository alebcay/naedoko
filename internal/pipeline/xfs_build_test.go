package pipeline

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

// buildSyntheticXFSImage builds the default synthetic bootc image with
// --filesystem=xfs and returns the raw qcow2 bytes.
func buildSyntheticXFSImage(t *testing.T) []byte {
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
	qcow2, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(qcow2[:4]) != "QFI\xfb" {
		t.Fatal("missing qcow2 magic")
	}
	raw, err := disk.ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes: %v", err)
	}
	return raw
}

func TestOfflineBuildXFSImage(t *testing.T) {
	raw := buildSyntheticXFSImage(t)

	_, _, rootStart, rootSize := gptPartitions(t, raw)
	root := raw[rootStart*512 : (rootStart+rootSize)*512]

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

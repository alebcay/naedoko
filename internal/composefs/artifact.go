package composefs

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxCfsArtifactBytes caps the composefs artifact read. Layer tars are
// attacker-controlled input: without a cap, a gzip-bombed or oversized
// entry is read fully into memory and kills the build with OOM. 1 GiB
// is far above any real .ostree.cfs payload. A variable so tests can
// exercise the capped path without building a >1 GiB fixture.
var maxCfsArtifactBytes int64 = 1 << 30

// readCapped reads r fully but never more than max bytes. Data larger
// than max is an error, not a silently truncated read.
func readCapped(r io.Reader, max int64) ([]byte, error) {
	if max < 0 {
		return nil, fmt.Errorf("readCapped: negative cap %d", max)
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("composefs artifact exceeds %d bytes", max)
	}
	return data, nil
}

// FindArtifact scans the given layer tar paths for a composefs artifact
// (a ".ostree.cfs"-style EROFS image) and returns its contents. The
// detection rule mirrors backend.Detect: any regular-file entry whose
// base name ends in ".cfs" or ".composefs" qualifies. Plain and
// gzip-compressed tars are supported.
func FindArtifact(layerPaths []string) ([]byte, error) {
	for _, path := range layerPaths {
		data, ok, err := findInLayer(path)
		if err != nil {
			return nil, err
		}
		if ok {
			return data, nil
		}
	}
	return nil, fmt.Errorf("no composefs artifact found in %d layers", len(layerPaths))
}

func findInLayer(path string) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("open layer %s: %w", path, err)
	}
	defer f.Close()
	magic := make([]byte, 2)
	if _, err := io.ReadFull(f, magic); err != nil {
		return nil, false, fmt.Errorf("read layer %s: %w", path, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, false, fmt.Errorf("seek layer %s: %w", path, err)
	}
	var r io.Reader = f
	var gzr *gzip.Reader
	if magic[0] == 0x1f && magic[1] == 0x8b {
		var err error
		gzr, err = gzip.NewReader(f)
		if err != nil {
			return nil, false, fmt.Errorf("gzip layer %s: %w", path, err)
		}
		defer gzr.Close()
		r = gzr
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("read layer %s: %w", path, err)
		}
		if hdr == nil {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if !isComposefsArtifact(hdr.Name) {
			continue
		}
		data, err := readCapped(tr, maxCfsArtifactBytes)
		if err != nil {
			return nil, false, fmt.Errorf("read composefs artifact %s in %s: %w", hdr.Name, path, err)
		}
		return data, true, nil
	}
}

// isComposefsArtifact mirrors the rule in backend.Detect: any regular
// file whose base name ends in ".cfs" or ".composefs" qualifies.
// Keep in sync with internal/backend/detect.go.
func isComposefsArtifact(name string) bool {
	base := name[strings.LastIndex(name, "/")+1:]
	return strings.HasSuffix(base, ".cfs") || strings.HasSuffix(base, ".composefs")
}

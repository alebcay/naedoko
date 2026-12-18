package composefs

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strings"
)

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
		data, err := io.ReadAll(tr)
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

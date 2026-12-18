// Package backend decides which on-disk format a bootc image uses for
// the OSTree payload and is therefore the starting point for the offline
// build pipeline.
package backend

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strings"
)

// Backend identifies how the image ships its OSTree payload.
type Backend int

const (
	// OSTree is a classic OSTree repository image (the ostree object
	// store directly carries the deployment).
	OSTree Backend = iota
	// Composefs is a composefs-backed image: metadata (an EROFS
	// filesystem image) ships in the image and the backing files live
	// in the OSTree repository.
	Composefs
)

func (b Backend) String() string {
	switch b {
	case OSTree:
		return "ostree"
	case Composefs:
		return "composefs"
	default:
		return fmt.Sprintf("backend(%d)", int(b))
	}
}

// isComposefsArtifact reports whether a tar entry name looks like an
// EROFS composefs artifact. ostree emits `.ostree.cfs`; some tooling
// emits `rootfs.composefs` or `*.composefs`. All are accepted.
func isComposefsArtifact(name string) bool {
	base := name[strings.LastIndex(name, "/")+1:]
	return strings.HasSuffix(base, ".cfs") || strings.HasSuffix(base, ".composefs")
}

func isRepoConfig(name string) bool {
	return name == "sysroot/ostree/repo/config" || strings.HasSuffix(name, "/sysroot/ostree/repo/config")
}

// Detect inspects the given layer tar paths and reports which backend
// the image uses. It does not extract file contents; it only scans tar
// headers.
//
// Rules:
//   - any composefs artifact entry → composefs (requires a repo config
//     to also be present; the repository is the backing store)
//   - an ostree repo config entry → OSTree
//   - otherwise → error (not a bootc/ostree image)
func Detect(layerPaths []string) (Backend, error) {
	foundConfig := false
	foundComposefs := false
	for _, path := range layerPaths {
		f, err := os.Open(path)
		if err != nil {
			return 0, fmt.Errorf("open layer %s: %w", path, err)
		}
		magic := make([]byte, 2)
		if _, err := io.ReadFull(f, magic); err != nil {
			f.Close()
			return 0, fmt.Errorf("read layer %s: %w", path, err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			f.Close()
			return 0, fmt.Errorf("seek layer %s: %w", path, err)
		}
		var r io.Reader = f
		var gzr *gzip.Reader
		if magic[0] == 0x1f && magic[1] == 0x8b {
			var err error
			gzr, err = gzip.NewReader(f)
			if err != nil {
				f.Close()
				return 0, fmt.Errorf("gzip layer %s: %w", path, err)
			}
			r = gzr
		}
		tr := tar.NewReader(r)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				f.Close()
				if gzr != nil {
					gzr.Close()
				}
				return 0, fmt.Errorf("read layer %s: %w", path, err)
			}
			if hdr == nil {
				continue
			}
			if isRepoConfig(hdr.Name) {
				foundConfig = true
			}
			if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
				if isComposefsArtifact(hdr.Name) {
					foundComposefs = true
				}
			}
		}
		f.Close()
		if gzr != nil {
			gzr.Close()
		}
	}
	switch {
	case foundComposefs && foundConfig:
		return Composefs, nil
	case foundComposefs:
		return 0, fmt.Errorf("composefs artifact present but no OSTree repository config found in layers")
	case foundConfig:
		return OSTree, nil
	default:
		return 0, fmt.Errorf("not an OSTree/bootc image: no repository config found in layers")
	}
}

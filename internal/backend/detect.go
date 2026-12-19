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
	// Repoless is a bootc container image that ships no OSTree
	// repository (ucore and other layered CoreOS derivatives). The
	// pipeline synthesizes the repository from the flattened container
	// filesystem (Phase 8): 8a flatten, 8b SELinux labeling from the
	// image's own policy, 8c object synthesis, then the unchanged
	// repo-backed pipeline.
	Repoless
)

func (b Backend) String() string {
	switch b {
	case OSTree:
		return "ostree"
	case Composefs:
		return "composefs"
	case Repoless:
		return "repoless"
	default:
		return fmt.Sprintf("backend(%d)", int(b))
	}
}

// isComposefsArtifact reports whether a tar entry name looks like an
// EROFS composefs artifact: a filesystem image that carries the
// deployment metadata. ostree emits `.ostree.cfs` inside the
// deployment directory; some tooling emits `rootfs.composefs` or
// `*.composefs` in the sysroot area or at the image root.
//
// The composefs TOOLS (mkcomposefs, mount.composefs, composefs-info,
// libcomposefs) that many bootc images ship under usr/ are NOT
// artifacts. Only the artifact locations count: the image root, the
// ostree/ and sysroot/ areas, and the unambiguous `.ostree.cfs` name.
func isComposefsArtifact(name string) bool {
	base := name[strings.LastIndex(name, "/")+1:]
	if base == ".ostree.cfs" {
		return true
	}
	if !strings.HasSuffix(base, ".cfs") && !strings.HasSuffix(base, ".composefs") {
		return false
	}
	dir := name[:len(name)-len(base)]
	return dir == "" ||
		strings.HasPrefix(dir, "ostree/") ||
		strings.HasPrefix(dir, "sysroot/")
}

func isRepoConfig(name string) bool {
	return name == "sysroot/ostree/repo/config" || strings.HasSuffix(name, "/sysroot/ostree/repo/config")
}

// isBootcMarker reports whether a tar entry proves the image is a
// bootc container image even when it ships no OSTree repository.
func isBootcMarker(name string) bool {
	return name == "usr/bin/bootc" || name == "usr/libexec/bootc" ||
		strings.HasPrefix(name, "usr/lib/bootc/install/")
}

// Detect inspects the given layer tar paths and reports which backend
// the image uses. It does not extract file contents; it only scans tar
// headers.
//
// Rules:
//   - any composefs artifact entry → composefs (requires a repo config
//     to also be present; the repository is the backing store)
//   - an ostree repo config entry → OSTree
//   - a bootc marker without a repository → Repoless (Phase 8: the
//     repository is synthesized from the flattened container
//     filesystem)
//   - otherwise → error (not a bootc/ostree image)
func Detect(layerPaths []string) (Backend, error) {
	foundConfig := false
	foundComposefs := false
	foundBootc := false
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
			// docker-save layers sometimes carry a "./" prefix.
			name := strings.TrimPrefix(hdr.Name, "./")
			if isRepoConfig(name) {
				foundConfig = true
			}
			if isBootcMarker(name) {
				foundBootc = true
			}
			if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
				if isComposefsArtifact(name) {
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
		return 0, fmt.Errorf("composefs artifact present but no OSTree repository config found in layers (the repository is the backing store for a composefs deployment)")
	case foundConfig:
		return OSTree, nil
	case foundBootc:
		return Repoless, nil
	default:
		return 0, fmt.Errorf("not an OSTree/bootc image: no repository config found in layers")
	}
}

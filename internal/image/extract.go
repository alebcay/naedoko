package image

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/alebcay/naedoko/internal/cleanup"
)

// Extraction holds the temporary state for an extracted image. Always call
// Close() to remove the temporary directory.
type Extraction struct {
	dir            string
	LayerPaths     []string
	ConfigJSON     []byte // image config (labels, created, ostree commit, ...)
	ManifestSHA256 string // sha256 of the manifest json/blob
	CanonicalRef   string // registry-style ref the deployment origin tracks (RepoTags or the input ref)
	ManifestJSON   []byte // the OCI manifest bytes (real for OCI layouts; reconstructed for docker-save inputs)
	ManifestDigest string // "sha256:<hex>" of ManifestJSON; the synthesized commit carries it as ostree.manifest-digest
}

// stashImageConfig records the image config JSON and the manifest sha256
// for later use (labels, .bootc-aleph.json). Failures are non-fatal: the
// build can proceed without this metadata.
func stashImageConfig(e *Extraction, manifestPath, configPath string) {
	if mdata, err := os.ReadFile(manifestPath); err == nil {
		sum := sha256.Sum256(mdata)
		e.ManifestSHA256 = hex.EncodeToString(sum[:])
	}
	if cdata, err := os.ReadFile(configPath); err == nil {
		e.ConfigJSON = cdata
	}
}

// stashManifest records the OCI manifest bytes the synthesized commit
// carries as ostree.manifest, with their digest
// (ostree.manifest-digest). bootc status requires both keys (ostree-rs-ext
// container/store.rs manifest_data_from_commitmeta).
func stashManifest(e *Extraction, manifestBytes []byte) {
	e.ManifestJSON = manifestBytes
	sum := sha256.Sum256(manifestBytes)
	e.ManifestDigest = "sha256:" + hex.EncodeToString(sum[:])
}

// dockerSaveManifestJSON reconstructs an OCI manifest for a docker-save
// image. A docker-save archive stores the config blob and the
// (uncompressed) layer tars but NOT the OCI manifest blob, so one is
// built from the digests and sizes of what is there — deterministic and
// internally consistent, though not byte-identical to the original
// registry manifest. OCI layout inputs keep their real manifest instead.
func dockerSaveManifestJSON(configPath string, layers []string) ([]byte, error) {
	cdata, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("read image config: %w", err)
	}
	type descriptor struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	}
	csum := sha256.Sum256(cdata)
	m := struct {
		SchemaVersion int          `json:"schemaVersion"`
		MediaType     string       `json:"mediaType"`
		Config        descriptor   `json:"config"`
		Layers        []descriptor `json:"layers"`
	}{
		SchemaVersion: 2,
		MediaType:     "application/vnd.docker.distribution.manifest.v2+json",
		Config: descriptor{
			MediaType: "application/vnd.docker.container.image.v1+json",
			Digest:    "sha256:" + hex.EncodeToString(csum[:]),
			Size:      int64(len(cdata)),
		},
	}
	for _, l := range layers {
		h, size, err := hashFile(l)
		if err != nil {
			return nil, fmt.Errorf("hash layer %s: %w", l, err)
		}
		m.Layers = append(m.Layers, descriptor{
			MediaType: "application/vnd.docker.image.rootfs.diff.tar",
			Digest:    "sha256:" + h,
			Size:      size,
		})
	}
	return json.Marshal(m)
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// canonicalRefFromRepoTags picks the registry-style reference the
// deployment origin should track. podman/docker save write every name the
// image has as RepoTags; the first is the natural one. A missing tag is a
// hard error: the origin must hold a serialized OstreeImageReference
// (ostree-unverified-registry:<ref>), and bootc status/upgrade fail with
// "Missing ':'" on anything else — failing the build loudly beats
// shipping an unmanageable disk.
func canonicalRefFromRepoTags(tags []string, source string) (string, error) {
	if len(tags) == 0 || tags[0] == "" || tags[0] == "<none>:<none>" {
		return "", fmt.Errorf("image %s carries no repository tag; pass the image by reference (e.g. localhost/ucore:latest) or tag it before saving", source)
	}
	return tags[0], nil
}

func (e *Extraction) Close() {
	if e.dir != "" {
		os.RemoveAll(e.dir)
		cleanup.Unregister(e.dir)
	}
}

// ResolveImage turns an image reference into a list of layer tar paths.
//
// Supported references:
//   - a path to an extracted docker-save directory (contains manifest.json)
//   - a path to an OCI layout directory (contains index.json and blobs/)
//   - a path to a docker-save archive (.tar, optionally gzip compressed)
//   - "oci://<path>" — an OCI layout directory
//   - "docker://<ref>" — pulled with podman or docker save
//   - a bare registry reference (e.g. ghcr.io/org/image:tag) — pulled with podman or docker
func ResolveImage(imageRef string) (*Extraction, error) {
	switch {
	case strings.HasPrefix(imageRef, "oci://"):
		return resolveOCILayout(strings.TrimPrefix(imageRef, "oci://"))
	case strings.HasPrefix(imageRef, "docker://"):
		return resolveViaContainerTool(strings.TrimPrefix(imageRef, "docker://"))
	case strings.HasPrefix(imageRef, "docker-archive:"):
		return resolveArchive(strings.TrimPrefix(imageRef, "docker-archive:"))
	default:
		// A local path takes precedence over a registry reference.
		if info, err := os.Stat(imageRef); err == nil {
			if info.IsDir() {
				// Detect docker-save vs OCI layout by marker files.
				if _, err := os.Stat(filepath.Join(imageRef, "index.json")); err == nil {
					return resolveOCILayout(imageRef)
				}
				return resolveDockerSaveDir(imageRef)
			}
			return resolveArchive(imageRef)
		}
		// Not a local path: try the container tools.
		return resolveViaContainerTool(imageRef)
	}
}

// buildDockerSaveExtraction assembles the Extraction of a parsed
// docker-save manifest: the OCI manifest JSON stashed beside the
// config, both under their standard paths inside e.
func buildDockerSaveExtraction(dir, manifestPath, ref string, m *Manifest) (*Extraction, error) {
	manifestBytes, err := dockerSaveManifestJSON(m.Config, m.Layers)
	if err != nil {
		return nil, err
	}
	e := &Extraction{dir: dir, LayerPaths: m.Layers, CanonicalRef: ref}
	stashImageConfig(e, manifestPath, m.Config)
	stashManifest(e, manifestBytes)
	return e, nil
}

// resolveDockerSaveDir resolves an already-extracted docker-save directory.
// No copying is needed; the directory is used in place.
func resolveDockerSaveDir(dir string) (*Extraction, error) {
	manifestPath := filepath.Join(dir, "manifest.json")
	m, err := ParseManifest(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("not a docker-save directory (%s): %w", dir, err)
	}
	ref, err := canonicalRefFromRepoTags(m.RepoTags, dir)
	if err != nil {
		return nil, err
	}
	return buildDockerSaveExtraction("", manifestPath, ref, m)
}

// resolveArchive extracts a docker-save archive to a temporary directory.
func resolveArchive(archivePath string) (*Extraction, error) {
	tmpDir, err := os.MkdirTemp("", "naedoko-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	// Register the moment the directory exists: a SIGINT/SIGTERM skips
	// every defer, so internal/cleanup (not a defer) covers the signal
	// window during the extraction. The defer covers every failure path;
	// on success Extraction.Close stays the single owner (RemoveAll +
	// Unregister), so exactly one registration is ever alive.
	cleanup.Register(tmpDir)
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(tmpDir)
			cleanup.Unregister(tmpDir)
		}
	}()

	f, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	r, err := maybeGzip(f)
	if err != nil {
		return nil, fmt.Errorf("read archive: %w", err)
	}
	if rc, ok := r.(io.Closer); ok {
		defer rc.Close()
	}

	if err := extractTar(tmpDir, r); err != nil {
		return nil, fmt.Errorf("extract %s: %w", archivePath, err)
	}

	manifestPath := filepath.Join(tmpDir, "manifest.json")
	m, err := ParseManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	ref, err := canonicalRefFromRepoTags(m.RepoTags, archivePath)
	if err != nil {
		return nil, err
	}
	e, err := buildDockerSaveExtraction(tmpDir, manifestPath, ref, m)
	if err != nil {
		return nil, err
	}
	keep = true
	return e, nil
}

// resolveViaContainerTool saves an image with podman or docker and extracts it.
func resolveViaContainerTool(imageRef string) (*Extraction, error) {
	tool := ""
	for _, candidate := range []string{"podman", "docker"} {
		if p, err := exec.LookPath(candidate); err == nil {
			tool = p
			break
		}
	}
	if tool == "" {
		return nil, fmt.Errorf("image %q not found locally and neither podman nor docker is available to fetch it", imageRef)
	}

	tmpDir, err := os.MkdirTemp("", "naedoko-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	// Same lifecycle as resolveArchive: registered for signal-time removal
	// at creation, the defer owns failure paths, Close owns success.
	cleanup.Register(tmpDir)
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(tmpDir)
			cleanup.Unregister(tmpDir)
		}
	}()
	target := filepath.Join(tmpDir, "image.tar")

	// Kill the child when a termination signal arrives: cli.Run's own
	// handler drains the cleanup registry and exits the process;
	// NotifyContext adds a second listener so podman/docker save dies
	// before that exit instead of continuing as an orphan writing into
	// the temp dir.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, tool, "save", "-o", target, imageRef)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%s save %s failed: %w\n%s", filepath.Base(tool), imageRef, err, out)
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, fmt.Errorf("open saved image: %w", err)
	}
	defer f.Close()
	r, err := maybeGzip(f)
	if err != nil {
		return nil, fmt.Errorf("read saved image: %w", err)
	}
	if rc, ok := r.(io.Closer); ok {
		defer rc.Close()
	}
	imageDir := filepath.Join(tmpDir, "extracted")
	if err := extractTar(imageDir, r); err != nil {
		return nil, fmt.Errorf("extract saved image: %w", err)
	}
	os.Remove(target) // not needed anymore; layers are extracted on disk
	manifestPath := filepath.Join(imageDir, "manifest.json")
	m, err := ParseManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	e, err := buildDockerSaveExtraction(tmpDir, manifestPath, imageRef, m)
	if err != nil {
		return nil, err
	}
	keep = true
	return e, nil
}

// resolveOCILayout materializes the layers of an OCI layout directory as tar files.
// Only regular blobs are supported; zstd-compressed manifests are not.
func resolveOCILayout(layoutDir string) (*Extraction, error) {
	if _, err := os.Stat(filepath.Join(layoutDir, "oci-layout")); err != nil {
		return nil, fmt.Errorf("%s is not an OCI layout directory (missing oci-layout)", layoutDir)
	}

	indexData, err := os.ReadFile(filepath.Join(layoutDir, "index.json"))
	if err != nil {
		return nil, fmt.Errorf("read index.json: %w", err)
	}
	var index struct {
		Manifests []struct {
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(indexData, &index); err != nil {
		return nil, fmt.Errorf("parse index.json: %w", err)
	}
	if len(index.Manifests) == 0 {
		return nil, fmt.Errorf("index.json has no manifests")
	}
	ref := ""
	if a := index.Manifests[0].Annotations; a != nil {
		ref = a["org.opencontainers.image.ref.name"]
	}
	if ref == "" {
		return nil, fmt.Errorf("OCI layout %s carries no org.opencontainers.image.ref.name annotation; the deployment origin needs a registry reference (pass the image by reference instead)", layoutDir)
	}

	blobPath := func(digest string) (string, error) {
		digest = strings.TrimPrefix(digest, "sha256:")
		if digest == "" || strings.ContainsAny(digest, "/\\..") {
			return "", fmt.Errorf("invalid digest %q", digest)
		}
		return filepath.Join(layoutDir, "blobs", "sha256", digest), nil
	}

	manifestBlob, err := blobPath(index.Manifests[0].Digest)
	if err != nil {
		return nil, err
	}
	manifestData, err := os.ReadFile(manifestBlob)
	if err != nil {
		return nil, fmt.Errorf("read manifest blob: %w", err)
	}
	var manifest struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest blob: %w", err)
	}
	if len(manifest.Layers) == 0 {
		return nil, fmt.Errorf("manifest blob has no layers")
	}

	tmpDir, err := os.MkdirTemp("", "naedoko-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	// Same lifecycle as resolveArchive: registered for signal-time removal
	// at creation, the defer owns failure paths, Close owns success.
	cleanup.Register(tmpDir)
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(tmpDir)
			cleanup.Unregister(tmpDir)
		}
	}()

	layers := make([]string, 0, len(manifest.Layers))
	for i, l := range manifest.Layers {
		src, err := blobPath(l.Digest)
		if err != nil {
			return nil, err
		}
		dst := filepath.Join(tmpDir, fmt.Sprintf("layer-%d.tar", i))
		if err := linkOrCopy(src, dst); err != nil {
			return nil, fmt.Errorf("materialize layer %d (%s): %w", i, l.Digest, err)
		}
		layers = append(layers, dst)
	}
	e := &Extraction{dir: tmpDir, LayerPaths: layers, CanonicalRef: ref}
	sum := sha256.Sum256(manifestData)
	e.ManifestSHA256 = hex.EncodeToString(sum[:])
	stashManifest(e, manifestData)
	if cfgBlob, err := blobPath(manifest.Config.Digest); err == nil {
		if cdata, err := os.ReadFile(cfgBlob); err == nil {
			e.ConfigJSON = cdata
		}
	}
	keep = true
	return e, nil
}

func linkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// maybeGzip wraps a file in a gzip reader if it starts with the gzip magic.
// The returned reader must be closed by the caller; for plain files it wraps
// the file directly.
func maybeGzip(f *os.File) (io.Reader, error) {
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		return gzip.NewReader(f)
	}
	_, err := f.Seek(0, io.SeekStart)
	return f, err
}

// extractTar extracts a tar (already decompressed by maybeGzip) into dst.
// Paths are sanitized: absolute paths and ".." components are rejected, and
// only regular files and directories are extracted.
func extractTar(dst string, r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		name := filepath.Clean(filepath.FromSlash(hdr.Name))
		// Reject the raw slash-absolute form too: on Windows,
		// filepath.IsAbs("/x") is false and the entry would slip past
		// the check (still confined by the join below, but malformed).
		if name == "." || filepath.IsAbs(name) || strings.HasPrefix(name, "..") || strings.HasPrefix(hdr.Name, "/") {
			return fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		target := filepath.Join(dst, name)
		// Belt and braces: the joined path must stay inside dst.
		if !strings.HasPrefix(target, filepath.Clean(dst)+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		default:
			// Symlinks and other special files are not needed for image
			// metadata and are skipped.
			continue
		}
	}
}

package image

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

func tarOf(t *testing.T, entries map[string][]byte) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	tw := tar.NewWriter(buf)
	for name, content := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf
}

func TestExtractTarRejectsUnsafePaths(t *testing.T) {
	for _, name := range []string{"../evil", "foo/../../evil", "/absolute/evil", "/etc/passwd"} {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			r := bytes.NewReader(tarOf(t, map[string][]byte{name: []byte("x")}).Bytes())
			if err := extractTar(dst, r); err == nil {
				t.Fatalf("extractTar(%q) succeeded, want error", name)
			}
		})
	}
}

func TestExtractTarExtractsRegularFiles(t *testing.T) {
	dst := t.TempDir()
	content := []byte("manifest contents")
	r := bytes.NewReader(tarOf(t, map[string][]byte{"manifest.json": content, "sub/dir/file.txt": []byte("nested")}).Bytes())
	if err := extractTar(dst, r); err != nil {
		t.Fatalf("extractTar() error = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "manifest.json"))
	if err != nil || string(got) != string(content) {
		t.Errorf("manifest.json = %q, err = %v", got, err)
	}
	got, err = os.ReadFile(filepath.Join(dst, "sub", "dir", "file.txt"))
	if err != nil || string(got) != "nested" {
		t.Errorf("nested = %q, err = %v", got, err)
	}
}

func TestResolveImageExtractedDir(t *testing.T) {
	dir := t.TempDir()
	layer := []byte("not really a tar, but ParseManifest does not check")
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"),
		[]byte(`[{"Config":"config.json","RepoTags":["dir-image:tag"],"Layers":["layer1.tar"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "layer1.tar"), layer, 0o644); err != nil {
		t.Fatal(err)
	}

	ext, err := ResolveImage(dir)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if len(ext.LayerPaths) != 1 {
		t.Fatalf("got %d layers, want 1", len(ext.LayerPaths))
	}
	if !filepath.IsAbs(ext.LayerPaths[0]) {
		t.Errorf("layer path %q is not absolute", ext.LayerPaths[0])
	}
	if ext.CanonicalRef != "dir-image:tag" {
		t.Errorf("CanonicalRef = %q, want dir-image:tag", ext.CanonicalRef)
	}
}

// TestResolveImageArchiveCanonicalRef: a docker-save archive (the most
// common input form) yields the canonical registry reference from its
// RepoTags and stashes the image config JSON, which the pipeline needs
// for the commit timestamp and version metadata.
func TestResolveImageArchiveCanonicalRef(t *testing.T) {
	dir := t.TempDir()
	entries := map[string][]byte{
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["archive-image:tag"],"Layers":["layer1.tar"]}]`),
		"config.json":   []byte(`{"created":"2026-12-19T05:18:17.6078647Z"}`),
		"layer1.tar":    []byte("not really a tar, but ParseManifest does not check"),
	}
	archive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(archive, tarOf(t, entries).Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	ext, err := ResolveImage(archive)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if ext.CanonicalRef != "archive-image:tag" {
		t.Errorf("CanonicalRef = %q, want archive-image:tag", ext.CanonicalRef)
	}
	if len(ext.ConfigJSON) == 0 {
		t.Error("ConfigJSON is empty; the archive's config must be stashed")
	}
}

// TestResolveImageNoRepoTag: an image without a repository tag fails the
// build loudly. The deployment origin must hold a parseable
// OstreeImageReference (bootc status/upgrade fail with "Missing ':'"
// otherwise), so shipping an unmanageable disk silently is worse.
func TestResolveImageNoRepoTag(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"),
		[]byte(`[{"Config":"config.json","RepoTags":null,"Layers":["layer1.tar"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "layer1.tar"), []byte("layer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveImage(dir); err == nil {
		t.Fatal("ResolveImage() succeeded for an image without RepoTags, want error")
	} else if !strings.Contains(err.Error(), "no repository tag") {
		t.Errorf("error = %v, want it to mention the missing repository tag", err)
	}
}

// TestResolveImageArchiveCloseRemovesTempDir: the extraction temp dir
// is removed on Close (it is registered with internal/cleanup for the
// signal path; Close unregisters it again).
func TestResolveImageArchiveCloseRemovesTempDir(t *testing.T) {
	dir := t.TempDir()
	entries := map[string][]byte{
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["a:b"],"Layers":["layer1.tar"]}]`),
		"config.json":   []byte(`{}`),
		"layer1.tar":    []byte("layer"),
	}
	archive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(archive, tarOf(t, entries).Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	ext, err := ResolveImage(archive)
	if err != nil {
		t.Fatal(err)
	}
	tmp := ext.dir
	if tmp == "" {
		t.Fatal("archive extraction has no temp dir")
	}
	ext.Close()
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("temp dir not removed on Close: %v", err)
	}
}

func TestResolveImageMissingManifest(t *testing.T) {
	if _, err := ResolveImage(t.TempDir()); err == nil {
		t.Fatal("expected error for directory without manifest.json/index.json")
	}
}

// TestResolveImageArchiveRejectsEscapingLayerPath: the extraction temp dir
// sits directly inside os.TempDir(), so "../<name>" in a crafted manifest
// reaches a host file outside the extraction. The file is planted here so
// the pre-fix code would happily resolve and hash it; the resolver must
// reject the manifest instead of reading host paths.
func TestResolveImageArchiveRejectsEscapingLayerPath(t *testing.T) {
	outside, err := os.CreateTemp("", "bootc-outside-*.tar")
	if err != nil {
		t.Fatal(err)
	}
	outsidePath := outside.Name()
	defer os.Remove(outsidePath)
	if _, err := outside.WriteString("host file content that must not become a layer"); err != nil {
		t.Fatal(err)
	}
	if err := outside.Close(); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	entries := map[string][]byte{
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["evil:tag"],"Layers":["../` + filepath.Base(outsidePath) + `"]}]`),
		"config.json":   []byte(`{}`),
	}
	archive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(archive, tarOf(t, entries).Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	ext, err := ResolveImage(archive)
	if err == nil {
		leaked := ""
		if len(ext.LayerPaths) > 0 {
			leaked = ext.LayerPaths[0]
		}
		ext.Close()
		t.Fatalf("ResolveImage() resolved an escaping layer path %q; the manifest must be confined to the archive", leaked)
	}
}

// TestResolveImageDockerSaveDirRejectsEscapingConfig: the attack from the
// security review — a manifest whose Config points at a host file outside
// the image directory ("../../etc/passwd"). The target file is planted so
// the pre-fix code would read it as the image config; the resolver must
// reject the manifest instead.
func TestResolveImageDockerSaveDirRejectsEscapingConfig(t *testing.T) {
	root := t.TempDir()
	imgDir := filepath.Join(root, "nested", "deep") // ../../etc/passwd from here = root/etc/passwd
	if err := os.MkdirAll(imgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte("victim-host-file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "manifest.json"),
		[]byte(`[{"Config":"../../etc/passwd","RepoTags":["evil:tag"],"Layers":["layer1.tar"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "layer1.tar"), []byte("layer"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveImage(imgDir); err == nil {
		t.Fatal("ResolveImage() accepted an escaping Config path; the manifest must be confined to the image directory")
	}
}

// TestResolveImageArchiveRejectsAbsoluteLayerPath: absolute Layers entries
// pass through unchanged today and point anywhere on the host; they must be
// rejected. The target exists so the pre-fix resolve would succeed.
func TestResolveImageArchiveRejectsAbsoluteLayerPath(t *testing.T) {
	dir := t.TempDir()
	absLayer := filepath.Join(dir, "absolute-layer.tar")
	if err := os.WriteFile(absLayer, []byte("host file"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries := map[string][]byte{
		"manifest.json": []byte(fmt.Sprintf(`[{"Config":"config.json","RepoTags":["evil:tag"],"Layers":[%q]}]`, absLayer)),
		"config.json":   []byte(`{}`),
	}
	archive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(archive, tarOf(t, entries).Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveImage(archive); err == nil {
		t.Fatal("ResolveImage() accepted an absolute layer path; the manifest must be confined to the archive")
	}
}

// TestFailingResolveLeavesNoTempDir: the lifecycle contract observable
// without real signals — a resolve that fails after creating its temp dir
// must remove it again. Snapshots os.TempDir() before and after and asserts
// no new bootc-qcow2-builder-* directory survives.
func TestFailingResolveLeavesNoTempDir(t *testing.T) {
	before := workDirsInTempDir(t)

	dir := t.TempDir()
	badArchive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(badArchive, []byte("this is not a tar archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveImage(badArchive); err == nil {
		t.Fatal("ResolveImage() succeeded on a corrupt archive, want error")
	}

	for name := range workDirsInTempDir(t) {
		if !before[name] {
			t.Errorf("failed resolve left a temp dir behind: %s", filepath.Join(os.TempDir(), name))
		}
	}
}

func workDirsInTempDir(t *testing.T) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "bootc-qcow2-builder-") {
			found[e.Name()] = true
		}
	}
	return found
}

func TestResolveImageOCILayoutDetection(t *testing.T) {
	layer := imagefixtures.BuildLayerTar(t)
	dir := t.TempDir()
	imagefixtures.WriteOCILayout(t, dir, layer)

	// No oci:// prefix: detection by index.json marker.
	ext, err := ResolveImage(dir)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if len(ext.LayerPaths) != 1 {
		t.Fatalf("got %d layers, want 1", len(ext.LayerPaths))
	}
}

func TestResolveArchiveViaPrefix(t *testing.T) {
	layer := imagefixtures.BuildLayerTar(t)
	srcDir := t.TempDir()
	imagefixtures.WriteDockerSaveDir(t, srcDir, layer)
	archivePath := filepath.Join(t.TempDir(), "image.tar")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.Name(), Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	ext, err := ResolveImage("docker-archive:" + archivePath)
	if err != nil {
		t.Fatalf("ResolveImage() error = %v", err)
	}
	defer ext.Close()
	if len(ext.LayerPaths) != 1 {
		t.Fatalf("got %d layers, want 1", len(ext.LayerPaths))
	}
}

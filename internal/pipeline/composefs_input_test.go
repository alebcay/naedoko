package pipeline

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/ext4"

	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/testutil/composefsfx"
	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

// renderComposefsDockerSaveImage renders a docker-save image directory
// like RenderDockerSaveImage but with a second layer carrying the
// .ostree.cfs composefs artifact (an EROFS mirror of the same synthetic
// image).
func renderComposefsDockerSaveImage(t *testing.T, dir string, img *imagefixtures.SyntheticBootcImage, layer, config []byte) {
	t.Helper()
	imagefixtures.RenderDockerSaveImage(t, dir, layer, config)
	cfs := composefsfx.BuildMirrorEROFS(t, img)
	cfsPath := filepath.Join(dir, "layer2.tar")
	entryName := "sysroot/ostree/deploy/default/deploy/" + img.CommitHash + ".0/.ostree.cfs"
	writeTarEntry(t, cfsPath, entryName, cfs)

	// Rewrite manifest.json to include the second layer.
	manifestPath := filepath.Join(dir, "manifest.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]interface{}
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one manifest entry, got %d", len(entries))
	}
	entries[0]["Layers"] = []string{"layer1.tar", "layer2.tar"}
	out, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeTarEntry(t *testing.T, path, name string, content []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

func sha256Sum(b []byte) [32]byte {
	return sha256.Sum256(b)
}

// readDeploymentTree walks the ext4 filesystem in the built image starting
// at relPrefix ("ostree/deploy/default/deploy/<commit>.0") and returns a
// map of relative paths to per-node signatures.
func readDeploymentTree(t *testing.T, raw []byte, relPrefix string) map[string]string {
	t.Helper()

	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatal(err)
	}

	type node struct {
		mode    uint32
		uid     uint32
		gid     uint32
		sha     [32]byte
		xattrs  map[string][]byte
		symlink string
	}
	nodes := map[string]node{}
	var walk func(rel string) error
	walk = func(rel string) error {
		entries, err := fsys.ReadDir(rel)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := e.Name()
			if rel != "." {
				p = rel + "/" + p
			}
			st, err := fsys.Stat(p)
			if err != nil {
				return fmt.Errorf("stat %s: %w", p, err)
			}
			sys, ok := st.Sys().(*ext4.StatT)
			if !ok {
				return fmt.Errorf("stat %s: no StatT", p)
			}
			n := node{
				mode: uint32(st.Mode().Perm()),
				uid:  sys.UID,
				gid:  sys.GID,
			}
			if st.Mode()&os.ModeSetuid != 0 {
				n.mode |= 0o4000
			}
			if st.Mode()&os.ModeSetgid != 0 {
				n.mode |= 0o2000
			}
			if st.Mode()&os.ModeSticky != 0 {
				n.mode |= 0o1000
			}
			if st.IsDir() {
				xa, err := fsys.GetXattr(p)
				if err == nil {
					n.xattrs = xa
				}
				nodes[p] = n
				if err := walk(p); err != nil {
					return err
				}
				continue
			}
			if st.Mode()&os.ModeSymlink != 0 {
				target, err := fsys.ReadLink(p)
				if err != nil {
					return fmt.Errorf("readlink %s: %w", p, err)
				}
				n.symlink = target
				xa, err := fsys.GetXattr(p)
				if err == nil {
					n.xattrs = xa
				}
				nodes[p] = n
				continue
			}
			content, err := fsys.ReadFile(p)
			if err != nil {
				return fmt.Errorf("read %s: %w", p, err)
			}
			n.sha = sha256Sum(content)
			xa, err := fsys.GetXattr(p)
			if err == nil {
				n.xattrs = xa
			}
			nodes[p] = n
		}
		return nil
	}
	if err := walk(relPrefix); err != nil {
		t.Fatal(err)
	}

	out := map[string]string{}
	for p, n := range nodes {
		// The key is relative to the deployment prefix: the two
		// backends name their deployment commits differently, and the
		// comparison is about the content.
		rel := strings.TrimPrefix(p, relPrefix)
		xaStr := ""
		if n.xattrs != nil {
			names := make([]string, 0, len(n.xattrs))
			for k := range n.xattrs {
				names = append(names, k)
			}
			sort.Strings(names)
			var sb strings.Builder
			for _, k := range names {
				fmt.Fprintf(&sb, "%s=%x,", k, n.xattrs[k])
			}
			xaStr = sb.String()
		}
		out[rel] = fmt.Sprintf("mode=%o uid=%d gid=%d sha=%x symlink=%q xattrs={%s}", n.mode, n.uid, n.gid, n.sha, n.symlink, xaStr)
	}
	return out
}

func buildAndLog(t *testing.T, dir, out string) *bytes.Buffer {
	t.Helper()
	var log bytes.Buffer
	if err := RunOfflineBootable(dir, out, 2, nil, true, &log); err != nil {
		t.Fatalf("RunOfflineBootable: %v\n%s", err, log.String())
	}
	return &log
}

func readDeploymentFromImage(t *testing.T, out, relPrefix string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:4]) != "QFI\xfb" {
		t.Fatal("missing qcow2 magic")
	}
	raw, err := disk.ReadQCOW2ImageBytes(data)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes: %v", err)
	}
	return readDeploymentTree(t, raw, relPrefix)
}

// deploymentPrefixOf returns the deployment prefix of a built image:
// the commit that refs/heads/default names. The repo-backed build
// names a merge commit; the deployment content is the same.
func deploymentPrefixOf(t *testing.T, out string) string {
	t.Helper()
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := disk.ReadQCOW2ImageBytes(data)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes: %v", err)
	}
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatalf("ext4 read: %v", err)
	}
	refs, err := fsys.ReadFile("ostree/repo/refs/heads/default")
	if err != nil {
		t.Fatalf("read refs/heads/default: %v", err)
	}
	return "ostree/deploy/default/deploy/" + strings.TrimSpace(string(refs)) + ".0"
}

func TestOfflineBuildComposefsInput(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	config := imagefixtures.ConfigJSONForLabels(img.ConfigLabels)

	classicDir := filepath.Join(t.TempDir(), "classic")
	imagefixtures.RenderDockerSaveImage(t, classicDir, layer, config)

	cfsDir := filepath.Join(t.TempDir(), "composefs")
	if err := os.MkdirAll(cfsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	renderComposefsDockerSaveImage(t, cfsDir, img, layer, config)

	outDir := t.TempDir()
	classicOut := filepath.Join(outDir, "classic.qcow2")
	cfsOut := filepath.Join(outDir, "composefs.qcow2")

	classicLog := buildAndLog(t, classicDir, classicOut)
	if !bytes.Contains(classicLog.Bytes(), []byte("image backend: ostree")) {
		t.Errorf("classic build did not take the ostree backend path; log:\n%s", classicLog.String())
	}

	cfsLog := buildAndLog(t, cfsDir, cfsOut)
	if !bytes.Contains(cfsLog.Bytes(), []byte("image backend: composefs")) {
		t.Errorf("composefs build did not take the composefs backend path; log:\n%s", cfsLog.String())
	}

	classicTree := readDeploymentFromImage(t, classicOut, deploymentPrefixOf(t, classicOut))
	cfsTree := readDeploymentFromImage(t, cfsOut, deploymentPrefixOf(t, cfsOut))

	if len(classicTree) == 0 {
		t.Fatal("classic deployment tree is empty")
	}
	if len(cfsTree) == 0 {
		t.Fatal("composefs deployment tree is empty")
	}

	paths := map[string]bool{}
	for p := range classicTree {
		paths[p] = true
	}
	for p := range cfsTree {
		paths[p] = true
	}
	for p := range paths {
		classicSig, cok := classicTree[p]
		cfsSig, dok := cfsTree[p]
		if !cok {
			t.Errorf("only in composefs tree: %s (%s)", p, cfsSig)
			continue
		}
		if !dok {
			t.Errorf("only in classic tree: %s (%s)", p, classicSig)
			continue
		}
		if classicSig != cfsSig {
			t.Errorf("deployment differs at %s:\n  classic: %s\n  composefs: %s", p, classicSig, cfsSig)
		}
	}
	if t.Failed() {
		t.Logf("classic: %d entries, composefs: %d entries", len(classicTree), len(cfsTree))
	}
}

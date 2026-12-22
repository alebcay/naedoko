package pipeline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/ext4"

	"github.com/bootc-qcow2-builder/internal/composefs"
	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
)

// deployNode is a structured record of one node in the built image's
// deployment (classic checkout).
type deployNode struct {
	mode      uint32
	uid       uint32
	gid       uint32
	xattrs    map[string][]byte
	symlink   string
	content   []byte
	isDir     bool
	isSymlink bool
}

func buildSyntheticQCOW2(t *testing.T) (raw []byte, commit string) {
	t.Helper()
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	config := imagefixtures.ConfigJSONForLabels(img.ConfigLabels)

	dir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, dir, layer, config)

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable(dir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:4]) != "QFI\xfb" {
		t.Fatal("missing qcow2 magic")
	}
	// The deployment is named by the merge commit that refs/heads/default
	// names, not by the container commit.
	imgRaw, err := disk.ReadQCOW2ImageBytes(data)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes: %v", err)
	}
	fsys := readExt4(t, imgRaw)
	refs, err := fsys.ReadFile("ostree/repo/refs/heads/default")
	if err != nil {
		t.Fatalf("read refs/heads/default: %v", err)
	}
	commit = strings.TrimSpace(string(refs))
	return data, commit
}

func readExt4(t *testing.T, raw []byte) *ext4.FileSystem {
	t.Helper()
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

func walkDeployment(t *testing.T, fsys *ext4.FileSystem, deployPrefix string) map[string]*deployNode {
	t.Helper()
	rel := strings.TrimPrefix(deployPrefix, "/")
	nodes := map[string]*deployNode{}
	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := fsys.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := e.Name()
			if dir != "." {
				p = dir + "/" + p
			}
			st, err := fsys.Stat(p)
			if err != nil {
				return fmt.Errorf("stat %s: %w", p, err)
			}
			node := &deployNode{}
			sys, _ := st.Sys().(*ext4.StatT)
			node.mode = uint32(st.Mode().Perm())
			if st.Mode()&os.ModeSetuid != 0 {
				node.mode |= 0o4000
			}
			if st.Mode()&os.ModeSetgid != 0 {
				node.mode |= 0o2000
			}
			if st.Mode()&os.ModeSticky != 0 {
				node.mode |= 0o1000
			}
			if sys != nil {
				node.uid, node.gid = sys.UID, sys.GID
			}
			key := "/" + strings.TrimPrefix(strings.TrimPrefix(p, rel), "/")
			switch {
			case st.IsDir():
				node.isDir = true
				node.xattrs, _ = fsys.GetXattr(p)
				nodes[key] = node
				if err := walk(p); err != nil {
					return err
				}
			case st.Mode()&os.ModeSymlink != 0:
				node.isSymlink = true
				target, err := fsys.ReadLink(p)
				if err != nil {
					return fmt.Errorf("readlink %s: %w", p, err)
				}
				node.symlink = target
				node.xattrs, _ = fsys.GetXattr(p)
				nodes[key] = node
			default:
				content, err := fsys.ReadFile(p)
				if err != nil {
					return fmt.Errorf("read %s: %w", p, err)
				}
				node.content = content
				node.xattrs, _ = fsys.GetXattr(p)
				nodes[key] = node
			}
		}
		return nil
	}
	if err := walk(rel); err != nil {
		t.Fatal(err)
	}
	return nodes
}

// TestOfflineBuildEmitsComposefsArtifact checks that a classic input
// build now emits a composefs deployment image (.ostree.cfs) alongside
// the classic checkout, that the image mirrors the deployment, and that
// the boot configuration engages (does not disable) composefs.
func TestOfflineBuildEmitsComposefsArtifact(t *testing.T) {
	data, commit := buildSyntheticQCOW2(t)
	raw, err := disk.ReadQCOW2ImageBytes(data)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes: %v", err)
	}

	deployPrefix := "ostree/deploy/default/deploy/" + commit + ".0"
	fsys := readExt4(t, raw)

	// The artifact exists in the deployment, mode 0644.
	st, err := fsys.Stat(deployPrefix + "/.ostree.cfs")
	if err != nil {
		t.Fatalf("stat .ostree.cfs: %v; the composefs image was not emitted", err)
	}
	if got := st.Mode().Perm(); got != 0o644 {
		t.Errorf(".ostree.cfs mode = %#o, want 0644", got)
	}
	cfs, err := fsys.ReadFile(deployPrefix + "/.ostree.cfs")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfs) == 0 {
		t.Fatal(".ostree.cfs is empty")
	}

	// The emitted image must be structurally sound.
	nodes, err := composefs.Parse(cfs)
	if err != nil {
		t.Fatalf("Parse(.ostree.cfs): %v", err)
	}

	// The image mirrors the deployment subtree:
	//   same set of paths (deployment paths + the 256 root whiteouts),
	//   same modes, ownership, SELinux contexts and symlink targets.
	dep := walkDeployment(t, fsys, deployPrefix)
	for p, d := range dep {
		n, ok := nodes[p]
		if !ok {
			// the classic deployment contains .ostree.cfs itself; the
			// image must not contain it (self-reference)
			if p == "/.ostree.cfs" {
				continue
			}
			t.Errorf("deployment node %s missing from .ostree.cfs", p)
			continue
		}
		if n.Mode&0o7777 != uint16(d.mode)&0o7777 {
			t.Errorf("%s: mode = %#06o, deployment mode = %#06o", p, n.Mode&0o7777, d.mode&0o7777)
		}
		if n.UID != uint16(d.uid) || n.GID != uint16(d.gid) {
			t.Errorf("%s: uid/gid = %d/%d, deployment uid/gid = %d/%d", p, n.UID, n.GID, d.uid, d.gid)
		}
		if d.isDir != (n.Mode&0xf000 == 0x4000) {
			t.Errorf("%s: directory flag mismatch", p)
		}
		if d.isSymlink {
			if n.LinkTarget != d.symlink {
				t.Errorf("%s: symlink = %q, deployment symlink = %q", p, n.LinkTarget, d.symlink)
			}
		} else if !d.isDir {
			if n.Size != uint64(len(d.content)) {
				t.Errorf("%s: size = %d, deployment content length = %d", p, n.Size, len(d.content))
			}
		}
		// SELinux passes through untouched.
		if dXa, ok := d.xattrs["security.selinux"]; ok {
			if string(n.Xattrs["security.selinux"]) != string(dXa) {
				t.Errorf("%s: selinux = %q, deployment selinux = %q", p, n.Xattrs["security.selinux"], dXa)
			}
		}
	}
	// The image carries root-level whiteouts that do not exist in the
	// deployment.
	whiteouts := 0
	for p := range nodes {
		if strings.HasPrefix(p, "/") && len(p) == 3 && isHex2Byte(p[1:]) {
			whiteouts++
		}
	}
	if whiteouts != 256 {
		t.Errorf("image carries %d root whiteouts, want 256", whiteouts)
	}
	if _, ok := dep["/00"]; ok {
		t.Error("deployment unexpectedly contains /00")
	}

	// Every redirect references a repository object that exists in the
	// built image, and the redirect path matches the content hash.
	redirects := 0
	for p, n := range nodes {
		v, ok := n.Xattrs["trusted.overlay.redirect"]
		if !ok {
			continue
		}
		redirects++
		depNode := dep[p]
		if depNode == nil || depNode.isSymlink || depNode.isDir {
			t.Fatalf("%s: redirect on non-file", p)
		}
		h := sha256.Sum256(depNode.content)
		hx := hex.EncodeToString(h[:])
		want := "/" + hx[:2] + "/" + hx[2:] + ".file"
		if string(v) != want {
			t.Errorf("%s: redirect = %q, want %q (content sha256)", p, v, want)
		}
		objPath := "/ostree/repo/objects" + string(v)
		if _, err := fsys.Stat(strings.TrimPrefix(objPath, "/")); err != nil {
			t.Errorf("%s: redirect target %s missing from the image: %v", p, objPath, err)
		}
	}
	if redirects == 0 {
		t.Error("image carries no redirects")
	}

	// BLS entry: composefs is not disabled, and the ostree= argument
	// matches the reference image's boot path.
	bls, err := fsys.ReadFile("boot/loader.0/entries/ostree-0.conf")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bls, []byte("ostree.prepare-root.composefs=0")) {
		t.Errorf("BLS entry disables composefs:\n%s", bls)
	}
	if !bytes.Contains(bls, []byte("ostree=/ostree/boot.0/default/"+commit+"/0")) {
		t.Errorf("BLS entry missing ostree= argument:\n%s", bls)
	}
	if !bytes.Contains(bls, []byte("root=UUID=")) {
		t.Errorf("BLS entry missing root=UUID=:\n%s", bls)
	}
}

func isHex2Byte(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// TestExt4VerityFeature checks the ext4 superblock carries the
// read-only-compatible VERITY feature (0x8000), required by ostree to
// enable fs-verity on the emitted composefs image at boot.
func TestExt4VerityFeature(t *testing.T) {
	data, _ := buildSyntheticQCOW2(t)
	raw, err := disk.ReadQCOW2ImageBytes(data)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes: %v", err)
	}
	_, _, rootStart, _ := gptPartitions(t, raw)
	super := raw[rootStart*512+1024:]
	roCompat := uint32(super[0x64]) | uint32(super[0x65])<<8 | uint32(super[0x66])<<16 | uint32(super[0x67])<<24
	if roCompat&0x8000 == 0 {
		t.Errorf("ext4 ro_compat features = %#010x, want VERITY (0x8000) set", roCompat)
	}
}

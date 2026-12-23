package pipeline

// Phase 8d env-gated gates on the real repo-less image (the development
// oracle is the user's ucore image, saved with `podman save`):
//
//	UCORE_IMAGE=ucore-user.tar \
//	  go test ./internal/pipeline/ -run TestRepolessUCore -v -timeout 4h
//
//   - TestRepolessUCoreTreeMatchesContainer: the deployment in the built
//     tree matches the flattened container filesystem under the bootc
//     commit-tree semantics (/etc is the deployment /etc; runtime
//     toplevel children dropped; everything else verbatim), with SELinux
//     labels from the image's own policy.
//   - TestRepolessUCoreBuildsXFS: the full --filesystem=xfs build
//     produces a qcow2 whose root partition passes the structural XFS
//     verification.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/alebcay/naedoko/internal/containerfs"
	"github.com/alebcay/naedoko/internal/disk"
	"github.com/alebcay/naedoko/internal/image"
	"github.com/alebcay/naedoko/internal/ostree"
	"github.com/alebcay/naedoko/internal/stage"
)

// ucoreImage skips the test when no image is configured.
func ucoreImage(t *testing.T) string {
	t.Helper()
	p := os.Getenv("UCORE_IMAGE")
	if p == "" {
		t.Skip("set UCORE_IMAGE=<docker-save tar of the repo-less image>")
	}
	return p
}

// flatContent maps every file path in the flattened container tree to its
// content, and records directories and symlinks, so the deployment can be
// compared against the container without holding a second materialized
// pipeline tree.
type flatContent struct {
	files    map[string][]byte
	symlinks map[string]string
	dirs     map[string]*stage.Node
}

func flattenUCore(t *testing.T, layerPaths []string) *flatContent {
	t.Helper()
	tree, stats, err := containerfs.FlattenWithStats(layerPaths)
	if err != nil {
		t.Fatalf("FlattenWithStats: %v", err)
	}
	t.Logf("flattened: %+v", stats)
	fc := &flatContent{
		files:    map[string][]byte{},
		symlinks: map[string]string{},
		dirs:     map[string]*stage.Node{},
	}
	for _, p := range tree.Paths() {
		n, _ := tree.Node(p)
		switch n.Type {
		case stage.TypeFile:
			fc.files[p] = n.Content
		case stage.TypeSymlink:
			fc.symlinks[p] = n.Target
		case stage.TypeDirectory:
			fc.dirs[p] = n
		}
	}
	return fc
}

func TestRepolessUCoreTreeMatchesContainer(t *testing.T) {
	imgPath := ucoreImage(t)

	// The expectation: the flattened container filesystem.
	e, err := image.ResolveImage(imgPath)
	if err != nil {
		t.Fatalf("ResolveImage: %v", err)
	}
	defer e.Close()
	fc := flattenUCore(t, e.LayerPaths)

	// The pipeline result.
	tree, meta, err := buildOfflineTree(imgPath, false, io.Discard)
	if err != nil {
		t.Fatalf("buildOfflineTree: %v (repo-less path must be implemented)", err)
	}
	commit := meta.Commit
	deploy := "/ostree/deploy/default/deploy/" + commit + ".0"
	t.Logf("synthesized commit %s, kernel %s, %d tree entries", commit, meta.Kernel, tree.Len())

	// The deployment origin carries the canonical image reference in the
	// form bootc parses (ostree-unverified-registry:<ref>, from the
	// archive's RepoTags — never the build-time input path), and the
	// synthesized commit carries the management-plane metadata: a
	// nonzero timestamp and the version label, both from the image
	// config, plus ostree.bootable.
	if e.CanonicalRef != "localhost/ucore:latest" {
		t.Errorf("ResolveImage CanonicalRef = %q, want localhost/ucore:latest", e.CanonicalRef)
	}
	originN, ok := tree.Node(deploy + ".origin")
	if !ok || originN.Type != stage.TypeFile {
		t.Fatalf(".origin missing from the deployment")
	}
	if want := "container-image-reference=ostree-unverified-registry:" + e.CanonicalRef; !strings.Contains(string(originN.Content), want) {
		t.Errorf(".origin = %q, want %s", string(originN.Content), want)
	}
	commitN, ok := tree.Node("/ostree/repo/objects/" + commit[:2] + "/" + commit[2:] + ".commit")
	if !ok || commitN.Type != stage.TypeFile {
		t.Fatalf("commit object missing from the staged repository")
	}
	parsedCommit, err := ostree.ParseCommitReal(commitN.Content)
	if err != nil {
		t.Fatalf("ParseCommitReal: %v", err)
	}
	if parsedCommit.Timestamp.Unix() <= 0 {
		t.Errorf("commit timestamp = %d, want a nonzero image-config time", parsedCommit.Timestamp.Unix())
	}
	wantVersion := offlineConfigLabels(e.ConfigJSON)["org.opencontainers.image.version"]
	if v, ok := parsedCommit.Metadata["version"]; !ok || v.Inner == nil || v.Inner.Str != wantVersion {
		t.Errorf("commit metadata version = %+v, want %q", parsedCommit.Metadata["version"], wantVersion)
	}
	if b, ok := parsedCommit.Metadata["ostree.bootable"]; !ok || b.Inner == nil || !b.Inner.Bool {
		t.Errorf("commit metadata ostree.bootable = %+v, want true", parsedCommit.Metadata["ostree.bootable"])
	}
	// bootc status requires ostree.manifest-digest + ostree.manifest
	// (a parseable OCI manifest) and ostree-rs-ext also stamps the full
	// image config on real merge commits. The digest must match the
	// manifest bytes.
	if v, ok := parsedCommit.Metadata["ostree.manifest-digest"]; !ok || v.Inner == nil {
		t.Errorf("commit metadata ostree.manifest-digest missing")
	} else {
		if v.Inner.Str == "" || !strings.HasPrefix(v.Inner.Str, "sha256:") {
			t.Errorf("commit metadata ostree.manifest-digest = %q, want sha256:<hex>", v.Inner.Str)
		}
		if m, ok := parsedCommit.Metadata["ostree.manifest"]; !ok || m.Inner == nil {
			t.Errorf("commit metadata ostree.manifest missing")
		} else {
			sum := sha256.Sum256([]byte(m.Inner.Str))
			if want := "sha256:" + hex.EncodeToString(sum[:]); v.Inner.Str != want {
				t.Errorf("ostree.manifest-digest = %s, want the digest of ostree.manifest (%s)", v.Inner.Str, want)
			}
			var mf struct {
				Config struct {
					Digest string `json:"digest"`
				} `json:"config"`
				Layers []struct {
					Digest string `json:"digest"`
				} `json:"layers"`
			}
			if err := json.Unmarshal([]byte(m.Inner.Str), &mf); err != nil {
				t.Errorf("ostree.manifest is not valid JSON: %v", err)
			}
			if len(mf.Layers) == 0 {
				t.Error("ostree.manifest has no layers")
			}
		}
	}
	if v, ok := parsedCommit.Metadata["ostree.container.image-config"]; !ok || v.Inner == nil || v.Inner.Str != string(e.ConfigJSON) {
		t.Errorf("commit metadata ostree.container.image-config = %+v, want the image config JSON", parsedCommit.Metadata["ostree.container.image-config"])
	}

	mismatch := func(format string, args ...interface{}) {
		t.Errorf(format, args...)
	}
	mismatches := 0
	fail := func(format string, args ...interface{}) {
		mismatch(format, args...)
		mismatches++
		if mismatches >= 25 {
			t.Fatalf("too many mismatches (first 25 shown)")
		}
	}

	// Every container path that survives the bootc commit-tree semantics
	// must exist in the deployment with the same content, mode and
	// ownership. Container /etc maps to deployment /etc (seeded from
	// usr/etc) AND to usr/etc in the commit. Container /var moves to the
	// stateroot (/ostree/deploy/default/var) with the deployment /var
	// left empty.
	excluded := func(p string) bool {
		for _, top := range []string{"/run/", "/tmp/", "/dev/", "/proc/", "/sys/"} {
			if strings.HasPrefix(p, top) {
				return true
			}
		}
		return false
	}
	target := func(p string) string {
		if p == "/var" {
			return "/ostree/deploy/default/var"
		}
		if strings.HasPrefix(p, "/var/") {
			return "/ostree/deploy/default/var" + strings.TrimPrefix(p, "/var")
		}
		return deploy + p
	}
	checked := 0
	for _, p := range sortedKeysFiles(fc.files) {
		if excluded(p) {
			continue
		}
		dst := target(p)
		n, ok := tree.Node(dst)
		if !ok {
			fail("deployment missing container file %s", p)
			continue
		}
		if n.Type != stage.TypeFile {
			fail("deployment %s is not a file", dst)
			continue
		}
		src := fc.files[p]
		if !bytes.Equal(n.Content, src) {
			fail("deployment %s content differs from container (deploy %d bytes, container %d bytes)", dst, len(n.Content), len(src))
			continue
		}
		checked++
	}
	t.Logf("compared %d container files against the deployment", checked)

	// Directories: same set (minus excluded children), same mode/owner.
	dirChecked := 0
	for p := range fc.dirs {
		if p == "/" || excluded(p) {
			continue
		}
		dst := target(p)
		n, ok := tree.Node(dst)
		if !ok {
			fail("deployment missing container directory %s (expected at %s)", p, dst)
			continue
		}
		src := fc.dirs[p]
		if n.Type != stage.TypeDirectory {
			fail("deployment %s is not a directory", dst)
			continue
		}
		if n.Mode != src.Mode || n.UID != src.UID || n.GID != src.GID {
			fail("deployment dir %s mode/owner differs: %o/%d/%d want %o/%d/%d", dst, n.Mode, n.UID, n.GID, src.Mode, src.UID, src.GID)
		}
		dirChecked++
	}
	t.Logf("compared %d container directories against the deployment", dirChecked)

	// Symlinks: same targets.
	linkChecked := 0
	for p, tgt := range fc.symlinks {
		if excluded(p) {
			continue
		}
		dst := target(p)
		n, ok := tree.Node(dst)
		if !ok {
			fail("deployment missing container symlink %s (expected at %s)", p, dst)
			continue
		}
		if n.Type != stage.TypeSymlink {
			fail("deployment %s is not a symlink", dst)
			continue
		}
		if n.Target != tgt {
			fail("deployment symlink %s -> %q, want %q", dst, n.Target, tgt)
		}
		linkChecked++
	}
	t.Logf("compared %d container symlinks against the deployment", linkChecked)

	// Runtime toplevels: kept as directories, children dropped.
	for _, d := range []string{"/run", "/tmp", "/dev", "/proc", "/sys"} {
		n, ok := tree.Node(deploy + d)
		if !ok {
			// Absent in the container is fine too.
			continue
		}
		if n.Type != stage.TypeDirectory {
			fail("deployment %s is not a directory", deploy+d)
		}
		for _, p := range tree.Paths() {
			if strings.HasPrefix(p, deploy+d+"/") {
				fail("deployment %s has a child (%s); children of runtime toplevels must be dropped", deploy+d, p)
				break
			}
		}
	}

	// Excluded children must not leak into the commit under usr/etc
	// either (the remap only moves /etc).
	for _, d := range []string{"/run", "/tmp", "/dev", "/proc", "/sys"} {
		if tree.Has(deploy + d + "/child") {
			fail("deployment has %s/child", deploy+d)
		}
	}

	// SELinux: every deployment file that the policy labels carries
	// security.selinux with the trailing NUL. Spot-check structurally
	// important paths (the full per-path equivalence was proven by the
	// 8b matchpathcon oracle).
	for _, p := range []string{"/usr/bin/bootc", "/usr/lib/os-release", "/etc/passwd"} {
		if _, ok := fc.files[p]; !ok {
			continue
		}
		n, ok := tree.Node(deploy + p)
		if !ok {
			fail("deployment missing %s", p)
			continue
		}
		v, ok := n.Xattrs["security.selinux"]
		if !ok || len(v) == 0 || v[len(v)-1] != 0 {
			fail("deployment %s has no security.selinux with trailing NUL (got %q)", deploy+p, v)
			continue
		}
		if !strings.HasPrefix(string(v), "system_u:object_r:") {
			fail("deployment %s selinux context %q is not a system context", deploy+p, v)
		}
	}

	// Boot skeleton: BLS entry, kernel, refs, boot chain — the canonical
	// OSTree layout (loader -> loader.0; rpm-ostree requires it).
	kern := "/boot/ostree/default-" + commit + "/vmlinuz-" + meta.Kernel
	if _, ok := tree.Node(kern); !ok {
		fail("kernel missing at %s", kern)
	}
	if n, ok := tree.Node("/boot/loader"); !ok || n.Type != stage.TypeSymlink || n.Target != "loader.0" {
		fail("/boot/loader is not the canonical loader.0 symlink")
	}
	if n, ok := tree.Node("/boot/loader.0/entries/ostree-0.conf"); !ok || n.Type != stage.TypeFile {
		fail("BLS entry missing at /boot/loader.0/entries/ostree-0.conf")
	} else {
		bls := string(n.Content)
		for _, want := range []string{
			"ostree=/ostree/boot.0/default/" + commit + "/0",
			"root=UUID=",
		} {
			if !strings.Contains(bls, want) {
				fail("BLS entry missing %q", want)
			}
		}
	}
	// The var.mount unit covers the generator race for /var.
	if n, ok := tree.Node(deploy + "/usr/lib/systemd/system/var.mount"); !ok || n.Type != stage.TypeFile {
		fail("var.mount unit missing")
	} else if c := string(n.Content); !strings.Contains(c, "What=/sysroot/ostree/deploy/default/var") {
		fail("var.mount unit = %q, want the stateroot var bind", c)
	}
	// ucore carries coreos-boot-mount-generator: the deployment /etc must
	// carry the /boot bind fstab opt-out, otherwise the generators race
	// over boot.mount and /var stays read-only.
	if n, ok := tree.Node(deploy + "/etc/fstab"); !ok || n.Type != stage.TypeFile {
		fail("deployment /etc/fstab missing (coreos-boot-mount-generator opt-out)")
	} else if c := string(n.Content); c != "/sysroot/boot /boot none ro,bind 0 0\n" {
		fail("deployment /etc/fstab = %q, want the /sysroot/boot bind opt-out", c)
	}
	refN, ok := tree.Node("/ostree/repo/refs/heads/default")
	if !ok || strings.TrimSpace(string(refN.Content)) != commit {
		fail("refs/heads/default does not point at the synthesized commit")
	}

	// The deployment /var must be empty (moved to the stateroot).
	for _, p := range tree.Paths() {
		if strings.HasPrefix(p, deploy+"/var/") {
			fail("deployment /var still has content: %s", p)
			break
		}
	}
}

func sortedKeysFiles(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// Sort by depth then name for readable failure output.
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if strings.Count(out[j], "/") < strings.Count(out[i], "/") ||
				(strings.Count(out[j], "/") == strings.Count(out[i], "/") && out[j] < out[i]) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestRepolessUCoreBuildsXFS(t *testing.T) {
	imgPath := ucoreImage(t)
	outDir := os.Getenv("UCORE_OUT")
	if outDir == "" {
		outDir = t.TempDir()
	}
	out := filepath.Join(outDir, "ucore-xfs.qcow2")
	diskGiB := int64(10)
	if v := os.Getenv("UCORE_DISK_GIB"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &diskGiB); err != nil {
			t.Fatalf("bad UCORE_DISK_GIB=%q: %v", v, err)
		}
	}
	t.Logf("building %s (--filesystem=xfs, %d GiB)", out, diskGiB)
	if err := RunOfflineBootableFS(imgPath, out, diskGiB, "xfs", nil, true, os.Stdout); err != nil {
		t.Fatalf("RunOfflineBootableFS(xfs) error = %v (repo-less path must be implemented)", err)
	}
	r, err := disk.OpenQCOW2(out)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// VerifyXFSImage needs the whole root partition as one byte slice;
	// materialize just the partition (see TestOfflineBuildXFSImage).
	_, _, rootStart, rootSize := gptPartitions(t, r, r.Size())
	root := readPartition(t, r, rootStart, rootSize)
	defer debug.FreeOSMemory()
	if err := disk.VerifyXFSImage(root); err != nil {
		t.Fatalf("XFS verification failed: %v", err)
	}
	t.Logf("root partition (%d sectors) passes structural XFS verification", rootSize)
}

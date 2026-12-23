package pipeline

// Phase 8d tests: repo-less bootc images (no OSTree repository shipped)
// build through the whole pipeline — flatten (8a), SELinux labeling from
// the image's own policy (8b), OSTree object synthesis with the bootc
// commit-tree semantics (8c + 8d), then the unchanged repo-backed
// pipeline (deployment checkout, /etc seeding, stateroot var, kernel
// sync, BLS entries, composefs, ESP, root filesystem, qcow2).
//
// The bootc commit-tree semantics (verified against ostree-rs-ext
// lib/src/tar/write.rs and the reference fedora-bootc commit):
//
//   - the container /etc becomes the commit's usr/etc; the deployment
//     /etc is seeded from it (so the container /etc IS the deployment
//     /etc),
//   - children of the runtime toplevels (run, tmp, proc, sys, dev) are
//     dropped; the toplevel directories stay,
//   - everything else (usr, var, boot, the dangling ostree ->
//     sysroot/ostree symlink, ...) is committed unchanged.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/alebcay/naedoko/internal/ext4"
	"github.com/diskfs/go-diskfs/backend"

	"github.com/alebcay/naedoko/internal/disk"
	"github.com/alebcay/naedoko/internal/ostree"
	"github.com/alebcay/naedoko/internal/stage"
	"github.com/alebcay/naedoko/internal/testutil/imagefixtures"
)

// renderRepolessImage builds the default repo-less fixture as a
// docker-save image directory and returns its path.
func renderRepolessImage(t *testing.T) string {
	t.Helper()
	img := imagefixtures.DefaultRepolessImage()
	layer := imagefixtures.BuildRepolessLayer(t, img)
	dir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, dir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))
	return dir
}

// openRootExt4 opens the root partition of a built qcow2 as an ext4
// filesystem. The image is read lazily: the GPT comes from a few
// random-access reads and the ext4 reader consumes the qcow2 through
// the read-only backend, so the raw disk is never expanded in memory.
func openRootExt4(t *testing.T, out string) *ext4.FileSystem {
	t.Helper()
	r, err := disk.OpenQCOW2(out)
	if err != nil {
		t.Fatalf("OpenQCOW2(%s): %v", out, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	_, _, rootStart, rootSize := gptPartitions(t, r, r.Size())
	sub := backend.Sub(disk.NewReaderAtBackend(r, r.Size(), out), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatalf("ext4 read: %v", err)
	}
	return fsys
}

// checkRepolessDeploymentImage verifies the repo-less build output at the
// disk level: the deployment layout, the bootc /etc semantics, the
// dropped runtime toplevels, SELinux labels and the hardlink checkout.
func checkRepolessDeploymentImage(t *testing.T, out string) {
	t.Helper()
	fsys := openRootExt4(t, out)
	rel := func(p string) string { return strings.TrimPrefix(p, "/") }

	// The commit comes from the staged repository ref.
	commitB, err := fsys.ReadFile("ostree/repo/refs/heads/default")
	if err != nil {
		t.Fatalf("read refs/heads/default: %v", err)
	}
	commit := strings.TrimSpace(string(commitB))
	if len(commit) != 64 {
		t.Fatalf("refs/heads/default = %q, want a 64-hex commit", commit)
	}
	deploy := "ostree/deploy/default/deploy/" + commit + ".0"

	readFile := func(p string) []byte {
		t.Helper()
		b, err := fsys.ReadFile(rel(p))
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		return b
	}
	xattr := func(p, name string) []byte {
		t.Helper()
		xa, err := fsys.GetXattr(rel(p))
		if err != nil {
			t.Fatalf("GetXattr %s: %v", p, err)
		}
		return xa[name]
	}

	// Bootc /etc semantics: the container /etc IS the deployment /etc,
	// seeded from the commit's usr/etc.
	for _, c := range []struct {
		path string
		want []byte
	}{
		{deploy + "/etc/hostname", []byte("repoless\n")},
		{deploy + "/etc/motd", []byte("container /etc is the deployment /etc\n")},
		{deploy + "/usr/etc/hostname", []byte("repoless\n")},
		{deploy + "/usr/etc/selinux/targeted/contexts/files/file_contexts", []byte(imagefixtures.RepolessFileContexts)},
		{deploy + "/usr/bin/bootc", []byte("synthetic-bootc\x7fELF")},
		{deploy + "/usr/bin/bash", []byte("synthetic-bash")},
		{"ostree/deploy/default/var/lib/dummy", []byte("stateroot-marker\n")},
	} {
		if got := readFile(c.path); !bytes.Equal(got, c.want) {
			t.Errorf("%s = %q, want %q", c.path, got, c.want)
		}
	}

	// SELinux labels from the image's own policy, with the trailing NUL.
	for _, c := range []struct {
		path string
		want string
	}{
		{deploy + "/etc/hostname", "system_u:object_r:etc_t:s0"},
		{deploy + "/usr/bin/bash", "system_u:object_r:bin_t:s0"},
		{deploy + "/usr/lib/os-release", "system_u:object_r:lib_t:s0"},
	} {
		if got := xattr(c.path, "security.selinux"); string(got) != c.want+"\x00" {
			t.Errorf("%s selinux = %q, want %q", c.path, got, c.want+"\x00")
		}
	}

	// bash keeps setuid and shares its inode with the repository object
	// (hardlink checkout).
	st, err := fsys.Stat(deploy + "/usr/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSetuid == 0 {
		t.Error("bash setuid bit missing")
	}
	bashCsum := ostree.SynthFileChecksum(0, 0, 0o104755, "", map[string][]byte{
		"security.selinux": []byte("system_u:object_r:bin_t:s0\x00"),
	}, []byte("synthetic-bash"))
	repoObj := "ostree/repo/objects/" + bashCsum[:2] + "/" + bashCsum[2:] + ".file"
	deployStat, ok := st.Sys().(*ext4.StatT)
	if !ok {
		t.Fatalf("bash stat is %T", st.Sys())
	}
	repoFi, err := fsys.Stat(repoObj)
	if err != nil {
		t.Fatalf("stat %s: %v", repoObj, err)
	}
	repoStat, ok := repoFi.Sys().(*ext4.StatT)
	if !ok {
		t.Fatalf("repo object stat is %T", repoFi.Sys())
	}
	if deployStat.Ino != repoStat.Ino {
		t.Errorf("deploy bash ino = %d, repo object ino = %d, want equal (hardlink)", deployStat.Ino, repoStat.Ino)
	}
	if deployStat.Nlink < 2 || repoStat.Nlink < 2 {
		t.Errorf("nlink: deploy bash = %d, repo object = %d; want >= 2", deployStat.Nlink, repoStat.Nlink)
	}

	// The dangling /ostree symlink survives the whole chain.
	link, err := fsys.ReadLink(deploy + "/ostree")
	if err != nil {
		t.Fatal(err)
	}
	if link != "sysroot/ostree" {
		t.Errorf("%s/ostree -> %q, want sysroot/ostree", deploy, link)
	}

	// Runtime toplevels: directories kept, children dropped.
	for _, d := range []string{"run", "tmp", "dev", "proc", "sys"} {
		entries, err := fsys.ReadDir(deploy + "/" + d)
		if err != nil {
			t.Fatalf("ReadDir %s/%s: %v", deploy, d, err)
		}
		if len(entries) != 0 {
			t.Errorf("%s/%s has %d entries, want 0 (children dropped in the commit)", deploy, d, len(entries))
		}
	}

	// The deployment /var is empty (content moved to the stateroot).
	entries, err := fsys.ReadDir(deploy + "/var")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("%s/var has %d entries, want 0 (moved to the stateroot)", deploy, len(entries))
	}

	// Kernel synced into the outer /boot; BLS entry points at the
	// deployment through the ostree boot chain.
	kern := "boot/ostree/default-" + commit + "/vmlinuz-" + imagefixtures.RepolessKernelVersion
	if got := readFile(kern); !bytes.Equal(got, []byte("synthetic-vmlinuz-\x7fELF")) {
		t.Errorf("%s = %q", kern, got)
	}
	bls := string(readFile("boot/loader.0/entries/ostree-0.conf"))
	for _, want := range []string{
		"ostree=/ostree/boot.0/default/" + commit + "/0",
		"root=UUID=",
		"linux /boot/ostree/default-" + commit + "/vmlinuz-" + imagefixtures.RepolessKernelVersion,
	} {
		if !strings.Contains(bls, want) {
			t.Errorf("BLS entry missing %q:\n%s", want, bls)
		}
	}

	// The synthesized commit object is staged in the repository.
	_ = readFile("ostree/repo/objects/" + commit[:2] + "/" + commit[2:] + ".commit")

	// The composefs image of the deployment is emitted.
	if fi, err := fsys.Stat(deploy + "/.ostree.cfs"); err != nil || fi.Size() == 0 {
		t.Errorf("deploy /.ostree.cfs missing or empty (err=%v)", err)
	}
}

// TestRepolessEndToEndDockerSave builds the repo-less fixture end to end
// (ext4) and verifies the deployment in the resulting qcow2.
func TestRepolessEndToEndDockerSave(t *testing.T) {
	imgDir := renderRepolessImage(t)
	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootable(imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootable() error = %v", err)
	}
	checkRepolessDeploymentImage(t, out)
}

// TestRepolessEndToEndXFS builds the repo-less fixture with
// --filesystem=xfs; the root filesystem must pass the full structural
// XFS verification.
func TestRepolessEndToEndXFS(t *testing.T) {
	imgDir := renderRepolessImage(t)
	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootableFS(imgDir, out, 2, "xfs", nil, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootableFS(xfs) error = %v", err)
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
		t.Fatalf("VerifyXFSImage: %v", err)
	}
}

// TestRepolessNoFstabWithoutCoreOSGenerator: images without the CoreOS
// boot-mount generator (plain bootc images, like fedora-bootc) get the
// faithful bootc install to-disk layout: no /etc/fstab at all.
func TestRepolessNoFstabWithoutCoreOSGenerator(t *testing.T) {
	imgDir := renderRepolessImage(t)
	tree, meta, err := buildOfflineTree(imgDir, false, io.Discard)
	if err != nil {
		t.Fatalf("buildOfflineTree: %v", err)
	}
	deploy := "/ostree/deploy/default/deploy/" + meta.Commit + ".0"
	if tree.Has(deploy + "/etc/fstab") {
		n, _ := tree.Node(deploy + "/etc/fstab")
		t.Errorf("deployment has an /etc/fstab (%q) although the image carries no coreos-boot-mount-generator", n.Content)
	}
	// The canonical OSTree boot layout: /boot/loader -> loader.0.
	if n, ok := tree.Node("/boot/loader"); !ok || n.Type != stage.TypeSymlink || n.Target != "loader.0" {
		t.Errorf("/boot/loader = %v, want the canonical loader.0 symlink", n)
	}
	if !tree.Has("/boot/loader.0/entries/ostree-0.conf") {
		t.Error("/boot/loader.0/entries/ostree-0.conf missing (canonical layout)")
	}
}

// TestRepolessFstabOptsOutOfCoreOSBootMountGenerator: images that carry
// coreos-boot-mount-generator (the Fedora CoreOS family) expect a boot
// partition labeled "boot". With /boot on the root filesystem (this
// tool's layout, like bootc install to-disk) that generator would race
// ostree-system-generator over boot.mount; the EEXIST aborts the ostree
// generator, var.mount is never generated and /var stays read-only. The
// documented opt-out is an /etc/fstab entry for /boot, which makes both
// generators stand down — see the comment in ostree's
// ostree-impl-system-generator.c.
func TestRepolessFstabOptsOutOfCoreOSBootMountGenerator(t *testing.T) {
	img := imagefixtures.DefaultRepolessImage()
	img.CoreOSBootMountGenerator = true
	layer := imagefixtures.BuildRepolessLayer(t, img)
	dir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, dir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	tree, meta, err := buildOfflineTree(dir, false, io.Discard)
	if err != nil {
		t.Fatalf("buildOfflineTree: %v", err)
	}
	deploy := "/ostree/deploy/default/deploy/" + meta.Commit + ".0"

	fstab := func(p string) (string, *stage.Node) {
		t.Helper()
		n, ok := tree.Node(p)
		if !ok || n.Type != stage.TypeFile {
			t.Fatalf("tree has no file %s", p)
		}
		return string(n.Content), n
	}
	// The entry is seeded into the deployment /etc from usr/etc.
	content, node := fstab(deploy + "/etc/fstab")
	if content != "/sysroot/boot /boot none ro,bind 0 0\n" {
		t.Errorf("deployment /etc/fstab = %q, want the /sysroot/boot bind opt-out", content)
	}
	// The commit's usr/etc carries it too (the /etc seed source).
	if usrContent, _ := fstab(deploy + "/usr/etc/fstab"); usrContent != content {
		t.Errorf("usr/etc/fstab = %q, deployment /etc/fstab = %q; want identical", usrContent, content)
	}
	// The file carries the policy label for /etc (etc_t) with the
	// trailing NUL, like every other /etc file.
	if got := node.Xattrs["security.selinux"]; string(got) != "system_u:object_r:etc_t:s0\x00" {
		t.Errorf("fstab selinux = %q, want etc_t with NUL", got)
	}

	// The canonical OSTree boot layout stays: /boot/loader -> loader.0
	// (rpm-ostree requires the symlink), and the var.mount unit covers
	// the generator race.
	if n, ok := tree.Node("/boot/loader"); !ok || n.Type != stage.TypeSymlink || n.Target != "loader.0" {
		t.Errorf("/boot/loader = %v, want the canonical loader.0 symlink", n)
	}
	if blsN, ok := tree.Node("/boot/loader.0/entries/ostree-0.conf"); !ok || blsN.Type != stage.TypeFile {
		t.Fatal("BLS entry missing at /boot/loader.0/entries/ostree-0.conf")
	} else if !strings.Contains(string(blsN.Content), "ostree=/ostree/boot.0/default/"+meta.Commit+"/0") {
		t.Error("BLS entry does not reference the ostree boot chain")
	}
	// The var.mount unit mirrors the ostree generator's own output and
	// is pulled in by local-fs.target.
	unitN, ok := tree.Node(deploy + "/usr/lib/systemd/system/var.mount")
	if !ok || unitN.Type != stage.TypeFile {
		t.Fatal("var.mount unit missing")
	}
	for _, want := range []string{"What=/sysroot/ostree/deploy/default/var", "Where=/var", "Options=bind,slave,shared", "Before=local-fs.target"} {
		if !strings.Contains(string(unitN.Content), want) {
			t.Errorf("var.mount unit missing %q", want)
		}
	}
	req, ok := tree.Node(deploy + "/usr/lib/systemd/system/local-fs.target.requires/var.mount")
	if !ok || req.Type != stage.TypeSymlink || req.Target != "../var.mount" {
		t.Errorf("local-fs.target.requires/var.mount = %v, want ../var.mount", req)
	}
	// The boot chain at /ostree is unchanged (prepare-root resolves it).
	chain, ok := tree.Node("/ostree/boot.0.1/default/" + meta.Commit + "/0")
	if !ok || chain.Type != stage.TypeSymlink || chain.Target != "../../../deploy/default/deploy/"+meta.Commit+".0" {
		t.Errorf("/ostree boot chain entry wrong: type=%v target=%q", chain.Type, chain.Target)
	}
}

// bootc commit-tree semantics, the synthesized commit determinism and
// the deployment contents.
func TestRepolessTreeShapeAndSemantics(t *testing.T) {
	imgDir := renderRepolessImage(t)

	tree, meta, err := buildOfflineTree(imgDir, false, io.Discard)
	if err != nil {
		t.Fatalf("buildOfflineTree: %v", err)
	}
	commit := meta.Commit
	if len(commit) != 64 {
		t.Fatalf("commit = %q", commit)
	}
	if meta.Kernel != imagefixtures.RepolessKernelVersion {
		t.Errorf("kernel = %q, want %q (derived from the tree; the fixture has no ostree.linux label)", meta.Kernel, imagefixtures.RepolessKernelVersion)
	}
	deploy := "/ostree/deploy/default/deploy/" + commit + ".0"

	node := func(p string) *stage.Node {
		t.Helper()
		n, ok := tree.Node(p)
		if !ok {
			t.Fatalf("tree has no %s", p)
		}
		return n
	}
	content := func(p string) []byte {
		t.Helper()
		n := node(p)
		if n.Type != stage.TypeFile {
			t.Fatalf("%s is not a file", p)
		}
		return n.Content
	}

	// Commit-tree semantics.
	if tree.Has(deploy + "/run/child") {
		t.Error("deployment has /run/child (children must be dropped from the commit)")
	}
	for _, d := range []string{"run", "tmp", "dev", "proc", "sys"} {
		if !tree.Has(deploy + "/" + d) {
			t.Errorf("deployment has no /%s (the toplevel must stay)", d)
		}
	}
	// Bootc /etc semantics.
	if string(content(deploy+"/etc/hostname")) != "repoless\n" {
		t.Error("deployment /etc/hostname is not the container /etc/hostname")
	}
	if string(content(deploy+"/usr/etc/hostname")) != "repoless\n" {
		t.Error("commit /usr/etc/hostname (remapped container /etc) missing")
	}
	// Stateroot var.
	if string(content("/ostree/deploy/default/var/lib/dummy")) != "stateroot-marker\n" {
		t.Error("stateroot var payload missing")
	}
	if tree.Has(deploy + "/var/lib/dummy") {
		t.Error("deployment /var still carries content (must be moved to the stateroot)")
	}
	// SELinux labels in the tree carry the trailing NUL.
	bash := node(deploy + "/usr/bin/bash")
	if got := bash.Xattrs["security.selinux"]; string(got) != "system_u:object_r:bin_t:s0\x00" {
		t.Errorf("bash selinux = %q", got)
	}
	// Deployment root label (root_t on the commit root dirmeta).
	root := node(deploy)
	if got := root.Xattrs["security.selinux"]; string(got) != "system_u:object_r:root_t:s0\x00" {
		t.Errorf("deployment root selinux = %q", got)
	}
	// The deployment payload is hardlinked into the repository: the
	// bash node shares its object hash with a staged repository object.
	bashHash := bash.ObjectHash
	if bashHash == "" {
		t.Fatal("deployment bash has no ObjectHash")
	}
	obj := node("/ostree/repo/objects/" + bashHash[:2] + "/" + bashHash[2:] + ".file")
	if obj.Type != stage.TypeFile {
		t.Fatalf("repository object for bash is not a file")
	}
	// refs/heads/default points at the synthesized commit.
	if string(content("/ostree/repo/refs/heads/default")) != commit+"\n" {
		t.Error("refs/heads/default does not point at the synthesized commit")
	}
	// .origin records the container image reference in the ostree-container
	// form bootc parses (ostree-rs-ext container/deploy.rs
	// ORIGIN_CONTAINER): ostree-unverified-registry:<registry ref>. The ref
	// comes from the archive's RepoTags, never the build-time input path —
	// bootc fails with "Missing ':'" on a bare path.
	if got := string(content(deploy + ".origin")); !strings.Contains(got, "container-image-reference=ostree-unverified-registry:synthetic:latest") {
		t.Errorf("deployment .origin = %q, want the ostree-unverified-registry ref", got)
	}
	// The synthesized commit carries the metadata the management plane
	// needs: a nonzero timestamp (rpmostreed-deployment-utils.cxx only
	// exposes the timestamp key when ostree_commit_get_timestamp() > 0,
	// and rpm-ostree status asserts when it is missing), the version
	// label and ostree.bootable (both verified against the reference
	// fedora-bootc commit in the golden object tests).
	commitObj := content("/ostree/repo/objects/" + commit[:2] + "/" + commit[2:] + ".commit")
	parsed, err := ostree.ParseCommitReal(commitObj)
	if err != nil {
		t.Fatalf("ParseCommitReal: %v", err)
	}
	wantTS := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC).Unix()
	if got := parsed.Timestamp.Unix(); got != wantTS {
		t.Errorf("commit timestamp = %d, want %d (the image config's created time)", got, wantTS)
	}
	if v, ok := parsed.Metadata["version"]; !ok || v.Inner == nil || v.Inner.Str != "45.test.1" {
		t.Errorf("commit metadata version = %+v, want 45.test.1", parsed.Metadata["version"])
	}
	if b, ok := parsed.Metadata["ostree.bootable"]; !ok || b.Inner == nil || !b.Inner.Bool {
		t.Errorf("commit metadata ostree.bootable = %+v, want true", parsed.Metadata["ostree.bootable"])
	}
	// ostree.manifest-digest and ostree.container.image-config: bootc
	// status refuses to run without the digest ("Reading manifest data
	// from commit: Missing ostree.manifest-digest metadata on merge
	// commit"); ostree-rs-ext stamps both on every real merge commit.
	manifestStr, ok := parsed.Metadata["ostree.manifest"]
	if !ok || manifestStr.Inner == nil {
		t.Fatalf("commit metadata ostree.manifest missing")
	}
	var m struct {
		SchemaVersion int `json:"schemaVersion"`
		Config        struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
			Size      int64  `json:"size"`
		} `json:"config"`
		Layers []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
			Size      int64  `json:"size"`
		} `json:"layers"`
	}
	if err := json.Unmarshal([]byte(manifestStr.Inner.Str), &m); err != nil {
		t.Fatalf("ostree.manifest is not valid JSON: %v", err)
	}
	if m.SchemaVersion != 2 || len(m.Layers) != 1 {
		t.Errorf("ostree.manifest schemaVersion=%d layers=%d, want 2/1", m.SchemaVersion, len(m.Layers))
	}
	configBytes, err := os.ReadFile(filepath.Join(imgDir, "config.json"))
	if err != nil {
		t.Fatalf("read fixture config.json: %v", err)
	}
	csum := sha256.Sum256(configBytes)
	if want := "sha256:" + hex.EncodeToString(csum[:]); m.Config.Digest != want {
		t.Errorf("ostree.manifest config digest = %s, want %s", m.Config.Digest, want)
	}
	layerBytes, err := os.ReadFile(filepath.Join(imgDir, "layer1.tar"))
	if err != nil {
		t.Fatalf("read fixture layer1.tar: %v", err)
	}
	lsum := sha256.Sum256(layerBytes)
	if want := "sha256:" + hex.EncodeToString(lsum[:]); m.Layers[0].Digest != want {
		t.Errorf("ostree.manifest layer digest = %s, want %s", m.Layers[0].Digest, want)
	}
	if v, ok := parsed.Metadata["ostree.manifest-digest"]; !ok || v.Inner == nil {
		t.Errorf("commit metadata ostree.manifest-digest missing")
	} else {
		sum := sha256.Sum256([]byte(manifestStr.Inner.Str))
		if want := "sha256:" + hex.EncodeToString(sum[:]); v.Inner.Str != want {
			t.Errorf("commit metadata ostree.manifest-digest = %s, want the digest of ostree.manifest (%s)", v.Inner.Str, want)
		}
	}
	if v, ok := parsed.Metadata["ostree.container.image-config"]; !ok || v.Inner == nil || v.Inner.Str != string(configBytes) {
		t.Errorf("commit metadata ostree.container.image-config = %+v, want the image config JSON", parsed.Metadata["ostree.container.image-config"])
	}
	// The container-store refs bootc resolves (ostree-rs-ext
	// query_image_commit requires the first manifest layer to resolve
	// under ostree/container/blob/; query_image looks under
	// ostree/container/image/). Both point at the synthesized commit.
	blobEsc, err := escapeForRef("sha256:" + hex.EncodeToString(lsum[:]))
	if err != nil {
		t.Fatal(err)
	}
	blobRef := "/ostree/repo/refs/heads/ostree/container/blob/" + blobEsc
	if got := string(content(blobRef)); got != commit+"\n" {
		t.Errorf("%s = %q, want the synthesized commit", blobRef, got)
	}
	imgEsc, err := escapeForRef("docker://synthetic:latest")
	if err != nil {
		t.Fatal(err)
	}
	imageRef := "/ostree/repo/refs/heads/ostree/container/image/" + imgEsc
	if got := string(content(imageRef)); got != commit+"\n" {
		t.Errorf("%s = %q, want the synthesized commit", imageRef, got)
	}

	// Determinism: a second build produces the same commit.
	tree2, meta2, err := buildOfflineTree(imgDir, false, io.Discard)
	if err != nil {
		t.Fatalf("buildOfflineTree (2nd): %v", err)
	}
	if meta2.Commit != commit {
		t.Errorf("synthesized commit is not deterministic: %s vs %s", commit, meta2.Commit)
	}
	if tree2.Len() != tree.Len() {
		t.Errorf("tree sizes differ between builds: %d vs %d", tree.Len(), tree2.Len())
	}
}

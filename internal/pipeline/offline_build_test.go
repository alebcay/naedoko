package pipeline

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/alebcay/naedoko/internal/ext4"
	"github.com/diskfs/go-diskfs/backend"

	"github.com/alebcay/naedoko/internal/cleanup"
	"github.com/alebcay/naedoko/internal/disk"
	"github.com/alebcay/naedoko/internal/ostree"
	"github.com/alebcay/naedoko/internal/stage"
	"github.com/alebcay/naedoko/internal/testutil/imagefixtures"
)

// gptPartitions parses the protective-MBR + GPT of a raw disk image and
// returns the ESP and root partition (start, size) in sectors.
func gptPartitions(t *testing.T, raw []byte) (espStart, espSize, rootStart, rootSize uint64) {
	t.Helper()
	if len(raw) < 1024*1024 {
		t.Fatalf("raw image too small: %d", len(raw))
	}
	hdr := raw[512:1024]
	if string(hdr[:8]) != "EFI PART" {
		t.Fatalf("no GPT header at sector 1: %q", hdr[:8])
	}
	entryLBA := binary.LittleEndian.Uint64(hdr[72:80])
	numEntries := binary.LittleEndian.Uint32(hdr[80:84])
	entrySize := binary.LittleEndian.Uint32(hdr[84:88])
	if numEntries > 1024 || entrySize < 128 {
		t.Fatalf("implausible GPT: %d entries of %d bytes", numEntries, entrySize)
	}
	for i := uint32(0); i < numEntries; i++ {
		off := int64(entryLBA)*512 + int64(i)*int64(entrySize)
		e := raw[off : off+int64(entrySize)]
		if binary.LittleEndian.Uint32(e[0:4]) == 0 {
			continue
		}
		first := binary.LittleEndian.Uint64(e[32:40])
		last := binary.LittleEndian.Uint64(e[40:48])
		switch binary.LittleEndian.Uint32(e[0:4]) {
		case 0xc12a7328: // EFI System Partition
			espStart, espSize = first, last-first+1
		case 0x0fc63daf, 0xb921b045: // Linux filesystem data / Linux root (arm64)
			rootStart, rootSize = first, last-first+1
		}
	}
	return
}

// TestKeepWorkOptOut: BCB_KEEP_WORK=1 keeps the staging directory (the
// documented debug opt-out), and it is not registered with
// internal/cleanup — a signal-time drain must not remove it either.
func TestKeepWorkOptOut(t *testing.T) {
	t.Setenv("BCB_KEEP_WORK", "1")
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	outDir := t.TempDir()
	imgDir := filepath.Join(outDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer, imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	out := filepath.Join(outDir, "out.qcow2")
	var buildLog strings.Builder
	if err := buildOfflineBootableImage(imgDir, out, 2, nil, false, &buildLog); err != nil {
		t.Fatalf("buildOfflineBootableImage: %v\n%s", err, buildLog.String())
	}
	leftovers, err := filepath.Glob(filepath.Join(outDir, ".bootc-offline-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 1 {
		t.Fatalf("staging directories = %v, want exactly one (BCB_KEEP_WORK keeps it)", leftovers)
	}
	// What a signal does: drain the registry. The kept directory must
	// survive it.
	cleanup.Run()
	if _, err := os.Stat(leftovers[0]); err != nil {
		t.Fatalf("BCB_KEEP_WORK staging directory removed by cleanup.Run(): %v", err)
	}
}

func TestOfflineBuildSyntheticImage(t *testing.T) {
	// Build the synthetic image fixture.
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)

	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	commit := img.CommitHash
	kver := "7.3.9-300.fc45.aarch64"

	out := filepath.Join(t.TempDir(), "out.qcow2")
	var buildLog strings.Builder
	if err := buildOfflineBootableImage(imgDir, out, 2, nil, false, &buildLog); err != nil {
		t.Fatalf("buildOfflineBootableImage: %v\n%s", err, buildLog.String())
	}
	qcow2, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	// Unwrap to raw and parse the GPT.
	raw, err := disk.ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatalf("ReadQCOW2ImageBytes: %v", err)
	}
	espStart, espSize, rootStart, rootSize := gptPartitions(t, raw)
	if espStart == 0 || rootStart == 0 {
		t.Fatalf("GPT partitions not found (espStart=%d rootStart=%d)", espStart, rootStart)
	}
	const espOffsetSectors = uint64(2048)
	if espStart != espOffsetSectors {
		t.Errorf("ESP start = %d sectors, want %d", espStart, espOffsetSectors)
	}
	if want := uint64(512 * 1024 * 1024 / 512); espSize != want {
		t.Errorf("ESP size = %d sectors, want %d", espSize, want)
	}
	if rootStart != espOffsetSectors+espSize {
		t.Errorf("root start = %d, want %d", rootStart, espOffsetSectors+espSize)
	}
	totalSectors := uint64(len(raw) / 512)
	if want := totalSectors - rootStart - 33; rootSize != want {
		t.Errorf("root size = %d sectors, want %d", rootSize, want)
	}

	// The root partition holds a bare ext4 filesystem.
	rootOffset := int64(rootStart) * 512
	rootSizeBytes := int64(rootSize) * 512
	sub := backend.Sub(
		disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)),
		rootOffset, rootSizeBytes,
	)
	fsys, err := ext4.Read(sub, rootSizeBytes, 0, 512)
	if err != nil {
		t.Fatalf("open bare ext4 root: %v (offset %d size %d)", err, rootOffset, rootSizeBytes)
	}

	readFile := func(path string) []byte {
		t.Helper()
		data, err := fsys.ReadFile(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return data
	}

	mustXattr := func(path, name string) []byte {
		t.Helper()
		xattrs, err := fsys.GetXattr(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("GetXattr %s: %v", path, err)
		}
		v, ok := xattrs[name]
		if !ok {
			t.Fatalf("%s: xattr %q not set (have %v)", path, name, xattrs)
		}
		return v
	}

	// The deployment is named by the merge commit that refs/heads/default
	// names, not by the container commit.
	commit = strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/default")))

	// Kernel payload synced into /boot by the build.
	vmlinuz := readFile("/boot/ostree/default-" + commit + "/vmlinuz-" + kver)
	if !bytes.Equal(vmlinuz, []byte("synthetic-vmlinuz-\x7fELF")) {
		t.Errorf("vmlinuz content = %q", vmlinuz)
	}
	// initramfs existence is what the BLS entry checks.
	_ = readFile("/boot/ostree/default-" + commit + "/initramfs-" + kver + ".img")

	// Deployment tree: regular file with ownership.
	deployPrefix := "/ostree/deploy/default/deploy/" + commit + ".0"
	_ = readFile(deployPrefix + "/usr/lib/modules/" + kver + "/vmlinuz")
	_ = readFile(deployPrefix + "/usr/bin/bash")

	// /etc seeded from /usr/etc.
	hostname := readFile(deployPrefix + "/etc/hostname")
	if string(hostname) != "synthetic\n" {
		t.Errorf("/etc/hostname = %q", hostname)
	}

	// Deployment /var is empty (ostree stateroot semantics).
	dvar, err := fsys.ReadDir(strings.TrimPrefix(deployPrefix+"/var", "/"))
	if err != nil {
		t.Fatalf("read deploy var: %v", err)
	}
	if len(dvar) != 0 {
		t.Errorf("deployment /var not empty: %v", dvar)
	}

	// Stateroot /var carries the commit's /var content.
	stateroot := readFile("/ostree/deploy/default/var/lib/dummy")
	if string(stateroot) != "stateroot-marker\n" {
		t.Errorf("stateroot var = %q", stateroot)
	}

	// BLS entry: references the deploy commit and a UUID.
	bls := readFile("/boot/loader.0/entries/ostree-0.conf")
	for _, want := range []string{
		"ostree=/ostree/boot.0/default/" + commit + "/0",
		"root=UUID=",
	} {
		if !bytes.Contains(bls, []byte(want)) {
			t.Errorf("BLS entry missing %q\n%s", want, bls)
		}
	}
	if bytes.Contains(bls, []byte("ostree.prepare-root.composefs=0")) {
		t.Errorf("BLS entry disables composefs:\n%s", bls)
	}

	// .bootc-aleph.json: digest, kernel and labels.
	alephJSON := readFile("/.bootc-aleph.json")
	var meta map[string]interface{}
	if err := json.Unmarshal(alephJSON, &meta); err != nil {
		t.Fatalf("parse .bootc-aleph.json: %v", err)
	}
	if meta["kernel"] != kver {
		t.Errorf("aleph kernel = %v, want %s", meta["kernel"], kver)
	}
	if meta["image"] != "synthetic:latest" || meta["target-image"] != "synthetic:latest" {
		t.Errorf("aleph image fields = %v/%v, want synthetic:latest (the canonical ref)",
			meta["image"], meta["target-image"])
	}

	// OSTree boot symlinks.
	link := func(path string) string {
		t.Helper()
		target, err := fsys.ReadLink(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("readlink %s: %v", path, err)
		}
		return target
	}
	if got := link("/ostree/boot.0"); got != "boot.0.1" {
		t.Errorf("/ostree/boot.0 -> %q, want boot.0.1", got)
	}
	if got := link("/ostree/boot.0.1/default/" + commit + "/0"); got != "../../../deploy/default/deploy/"+commit+".0" {
		t.Errorf("deploy symlink -> %q", got)
	}
	if got := link("/boot/loader"); got != "loader.0" {
		t.Errorf("/boot/loader -> %q, want loader.0", got)
	}

	// Repository refs and config from the image are preserved.
	ref := strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/default")))
	if ref != commit {
		t.Errorf("repo ref = %q, want %q", ref, commit)
	}
	config := readFile("/ostree/repo/config")
	// The system repository must be mode=bare: libostree only permits
	// content-object writes for bare repos without an experimental
	// environment variable, so bootc switch/upgrade fails on
	// bare-split-xattrs system repositories (the container-embedded
	// format). The sysroot section must set bootloader=none, so a raw
	// ostree admin deploy does not run grub2-mkconfig on a composefs
	// root, which it cannot probe and which aborts the deploy.
	if !bytes.Contains(config, []byte("mode=bare")) || bytes.Contains(config, []byte("bare-split-xattrs")) {
		t.Errorf("repo config = %q, want mode=bare", config)
	}
	if !bytes.Contains(config, []byte("[sysroot]\nbootloader=none\nbootprefix=true")) {
		t.Errorf("repo config = %q, want the [sysroot] bootloader=none bootprefix=true section", config)
	}

	// The origin file records the source image reference, in the
	// ostree-container form bootc parses (ostree-rs-ext
	// container/deploy.rs ORIGIN_CONTAINER:
	// ostree-unverified-registry:<registry ref>). The ref comes from the
	// archive's RepoTags, never the build-time input path.
	originPath := deployPrefix + ".origin"
	origin := readFile(originPath)
	if want := "container-image-reference=ostree-unverified-registry:synthetic:latest"; !bytes.Contains(origin, []byte(want)) {
		t.Errorf("origin = %q, want %s", origin, want)
	}

	// Deployment file ownership: bash is 4755 root:root in the fixture.
	fi, err := fsys.Stat(strings.TrimPrefix(deployPrefix+"/usr/bin/bash", "/"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("bash mode = %#o, want 0755", fi.Mode().Perm())
	}
	// The build must round-trip the setuid bit from the image layers
	// through to the ext4 image.
	if fi.Mode()&os.ModeSetuid == 0 {
		t.Error("bash lost the setuid bit through the build")
	}

	// No staging directory may remain next to the output: the defer
	// removes it on return (internal/cleanup covers signals, which skip
	// defers).
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(out), ".bootc-offline-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Errorf("leftover staging directories: %v", leftovers)
	}

	// Phase 5b: every inode carries the Unix epoch (mtime, atime, ctime,
	// btime), ostree-style.
	{
		var walkFn func(prefix string) error
		walkFn = func(prefix string) error {
			entries, err := fsys.ReadDir(prefix)
			if err != nil {
				return err
			}
			for _, e := range entries {
				p := e.Name()
				if prefix != "." {
					p = prefix + "/" + e.Name()
				}
				fi, err := fsys.Stat(p)
				if err != nil {
					return err
				}
				if got := fi.ModTime().Unix(); got != 0 {
					t.Errorf("%s: mtime = %d, want 0 (epoch)", p, got)
				}
				if st, ok := fi.Sys().(*ext4.StatT); ok {
					if got := st.AccessTime.Unix(); got != 0 {
						t.Errorf("%s: atime = %d, want 0 (epoch)", p, got)
					}
					if got := st.ChangeTime.Unix(); got != 0 {
						t.Errorf("%s: ctime = %d, want 0 (epoch)", p, got)
					}
					if got := st.CreateTime.Unix(); got != 0 {
						t.Errorf("%s: btime = %d, want 0 (epoch)", p, got)
					}
				}
				if e.IsDir() {
					if err := walkFn(p); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := walkFn("."); err != nil {
			t.Fatal(err)
		}
	}

	// The deployment payload must be a hardlink into the repository:
	// same inode as the repository object, nlink >= 2.
	deployStat, ok := fi.Sys().(*ext4.StatT)
	if !ok {
		t.Fatalf("deploy bash stat is %T, want *ext4.StatT", fi.Sys())
	}
	bashObjHash := sha256.Sum256([]byte("synthetic-bash"))
	repoObjPath := fmt.Sprintf("ostree/repo/objects/%x/%s.file", bashObjHash[:1], fmt.Sprintf("%x", bashObjHash)[2:])
	repoFi, err := fsys.Stat(repoObjPath)
	if err != nil {
		t.Fatalf("stat repo object %s: %v", repoObjPath, err)
	}
	repoStat, ok := repoFi.Sys().(*ext4.StatT)
	if !ok {
		t.Fatalf("repo object stat is %T, want *ext4.StatT", repoFi.Sys())
	}
	if deployStat.Ino != repoStat.Ino {
		t.Errorf("deploy bash ino = %d, repo object ino = %d, want equal (hardlink)", deployStat.Ino, repoStat.Ino)
	}
	if deployStat.Nlink < 2 {
		t.Errorf("deploy bash nlink = %d, want >= 2", deployStat.Nlink)
	}
	if repoStat.Nlink < 2 {
		t.Errorf("repo object nlink = %d, want >= 2", repoStat.Nlink)
	}

	// Phase 3: xattrs written into the ext4 image. The fixture carries
	// security.selinux on several paths and security.capability on bash;
	// verify all of them byte-exactly.
	if got := mustXattr(deployPrefix+"/usr/bin/bash", "security.selinux"); string(got) != "system_u:object_r:bin_t:s0\x00" {
		t.Errorf("bash selinux = %q", got)
	}
	wantCap := []byte{0x04, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if got := mustXattr(deployPrefix+"/usr/bin/bash", "security.capability"); !bytes.Equal(got, wantCap) {
		t.Errorf("bash capability = % x, want % x", got, wantCap)
	}
	if got := mustXattr(deployPrefix+"/etc/hostname", "security.selinux"); string(got) != "system_u:object_r:etc_t:s0\x00" {
		t.Errorf("/etc/hostname selinux = %q, want etc_t", got)
	}
	if got := mustXattr("/ostree/deploy/default/var/lib/dummy", "security.selinux"); string(got) != "system_u:object_r:var_t:s0\x00" {
		t.Errorf("stateroot var selinux = %q, want var_t", got)
	}
	if got := mustXattr("/boot", "security.selinux"); string(got) != "system_u:object_r:boot_t:s0\x00" {
		t.Errorf("/boot selinux = %q, want boot_t", got)
	}
	if got := mustXattr("/", "security.selinux"); string(got) != "system_u:object_r:root_t:s0\x00" {
		t.Errorf("/ selinux = %q, want root_t", got)
	}
	// Repository refs carry system_conf_t.
	if got := mustXattr("/ostree/repo/refs/heads/default", "security.selinux"); string(got) != "system_u:object_r:system_conf_t:s0\x00" {
		t.Errorf("repo ref selinux = %q, want system_conf_t", got)
	}
}

func TestOfflineBuildXattrsInTree(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)

	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	commit := img.CommitHash

	// The build exposes the staged tree for verification; Phase 3 writes
	// these xattrs into the ext4 image.
	tree, meta, err := buildOfflineTree(imgDir, false, io.Discard)
	if err != nil {
		t.Fatalf("buildOfflineTree: %v", err)
	}
	// The deployment is named by the synthesized merge commit.
	refsNode, ok := tree.Node("/ostree/repo/refs/heads/default")
	if !ok {
		t.Fatal("refs/heads/default missing from the tree")
	}
	commit = strings.TrimSpace(string(refsNode.Content))
	if meta.Commit != commit {
		t.Errorf("commit = %q, want %q", meta.Commit, commit)
	}

	deployPrefix := "/ostree/deploy/default/deploy/" + commit + ".0"
	bash, ok := tree.Node(deployPrefix + "/usr/bin/bash")
	if !ok {
		t.Fatal("bash missing from tree")
	}
	if len(bash.Xattrs) == 0 {
		t.Error("bash has no xattrs in the staged tree")
	}
	if got := string(bash.Xattrs["security.selinux"]); got != "system_u:object_r:bin_t:s0\x00" {
		t.Errorf("bash xattr security.selinux = %q", got)
	}
	if bash.Xattrs["security.capability"] == nil {
		t.Error("bash security.capability missing from tree")
	}

	// /etc seed carries the source xattrs.
	hn, ok := tree.Node(deployPrefix + "/etc/hostname")
	if !ok {
		t.Fatal("/etc/hostname missing from tree")
	}
	if got := string(hn.Xattrs["security.selinux"]); got != "system_u:object_r:etc_t:s0\x00" {
		t.Errorf("/etc/hostname xattr = %q", got)
	}

	// Stateroot var carries its xattrs; the deploy /var stays empty.
	dummy, ok := tree.Node("/ostree/deploy/default/var/lib/dummy")
	if !ok {
		t.Fatal("stateroot var missing from tree")
	}
	if got := string(dummy.Xattrs["security.selinux"]); got != "system_u:object_r:var_t:s0\x00" {
		t.Errorf("stateroot var xattr = %q", got)
	}

	// Repository objects carry the link xattrs (same hash): bash's object
	// must hold bin_t.
	bashObjHash := sha256.Sum256([]byte("synthetic-bash"))
	bashObj := fmt.Sprintf("/ostree/repo/objects/%x/%s.file", bashObjHash[:1], fmt.Sprintf("%x", bashObjHash)[2:])
	objNode, ok := tree.Node(bashObj)
	if !ok {
		t.Fatalf("bash repository object %s missing from tree", bashObj)
	}
	if got := string(objNode.Xattrs["security.selinux"]); got != "system_u:object_r:bin_t:s0\x00" {
		t.Errorf("repo object xattr security.selinux = %q", got)
	}

	// The symlink's repository object is a symlink and carries its xattrs.
	linkObjHash := sha256.Sum256([]byte("/usr/bin/bash"))
	linkObj := fmt.Sprintf("/ostree/repo/objects/%x/%s.file", linkObjHash[:1], fmt.Sprintf("%x", linkObjHash)[2:])
	linkNode, ok := tree.Node(linkObj)
	if !ok {
		t.Fatalf("symlink repository object %s missing from tree", linkObj)
	}
	if linkNode.Type != stage.TypeSymlink {
		t.Fatalf("symlink repository object has type %v, want symlink", linkNode.Type)
	}
	if got := string(linkNode.Xattrs["security.selinux"]); got != "system_u:object_r:bin_t:s0\x00" {
		t.Errorf("symlink repo object xattr security.selinux = %q", got)
	}

	// Sysroot skeleton labels are applied by the build.
	bootDir, ok := tree.Node("/boot")
	if !ok {
		t.Fatal("/boot missing from tree")
	}
	if got := string(bootDir.Xattrs["security.selinux"]); got != "system_u:object_r:boot_t:s0\x00" {
		t.Errorf("/boot xattr = %q, want boot_t", got)
	}
}

// TestOfflineBuildPrunesUnreachableObjects verifies phase 5a: the image
// must contain exactly the closure of the repository's commits — no
// unreachable payload objects. The repository is mode=bare, so no
// .file-xattrs-link object ships at all.
func TestOfflineBuildPrunesUnreachableObjects(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	unreachableFile := []byte("unreachable payload\n")
	unreachableTree := []byte("unreachable dirtree")
	unreachableLink := []byte("unreachable xattrs-link")
	img.ExtraObjects = []imagefixtures.ExtraObject{
		{Ext: ".file", Content: unreachableFile},
		{Ext: ".dirtree", Content: unreachableTree},
		{Ext: ".file-xattrs-link", Content: unreachableLink},
	}
	layer := imagefixtures.BuildLayer(t, img)

	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := buildOfflineBootableImage(imgDir, out, 2, nil, false, io.Discard); err != nil {
		t.Fatal(err)
	}

	qcow2, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := disk.ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatal(err)
	}

	// Walk the repository: the mode=bare repository ships no
	// .file-xattrs-link objects; the planted unreachable objects are
	// gone; the reachable payload objects are still there.
	links := 0
	files := 0
	var walk func(prefix string) error
	walk = func(prefix string) error {
		entries, err := fsys.ReadDir(prefix)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := prefix + "/" + e.Name()
			if e.IsDir() {
				if err := walk(p); err != nil {
					return err
				}
				continue
			}
			switch {
			case strings.HasSuffix(p, ".file-xattrs-link"):
				links++
				t.Errorf("bare repository must not ship .file-xattrs-link: %s", p)
			case strings.HasSuffix(p, ".file"):
				files++
			}
		}
		return nil
	}
	if err := walk("ostree/repo/objects"); err != nil {
		t.Fatal(err)
	}
	if links != 0 {
		t.Errorf("shipped %d .file-xattrs-link objects; a bare repository ships none", links)
	}
	if files == 0 {
		t.Error("no .file objects shipped")
	}

	for _, tc := range []struct {
		content []byte
		ext     string
	}{
		{unreachableFile, ".file"},
		{unreachableTree, ".dirtree"},
		{unreachableLink, ".file-xattrs-link"},
	} {
		h := fmt.Sprintf("%x", sha256.Sum256(tc.content))
		p := fmt.Sprintf("ostree/repo/objects/%s/%s%s", h[:2], h[2:], tc.ext)
		if _, err := fsys.Stat(p); err == nil {
			t.Errorf("unreachable object present in image: %s", p)
		}
	}

	// The reachable bash payload object must still exist. Its
	// .file-xattrs-link must NOT: the repository is mode=bare.
	bashObjHash := sha256.Sum256([]byte("synthetic-bash"))
	repoObjPath := fmt.Sprintf("ostree/repo/objects/%x/%s.file", bashObjHash[:1], fmt.Sprintf("%x", bashObjHash)[2:])
	if _, err := fsys.Stat(repoObjPath); err != nil {
		t.Errorf("reachable object missing: %s", repoObjPath)
	}
	repoLinkPath := fmt.Sprintf("ostree/repo/objects/%x/%s.file-xattrs-link", bashObjHash[:1], fmt.Sprintf("%x", bashObjHash)[2:])
	if _, err := fsys.Stat(repoLinkPath); err == nil {
		t.Errorf("bare repository must not ship .file-xattrs-link: %s", repoLinkPath)
	}
}

// TestWriteLoaderEntriesTreeRequiresKernel: the BLS entry references
// /boot/ostree/default-<commit>/vmlinuz-<kver>, so a missing kernel must
// fail the build. Pre-fix only the initramfs was checked, and an image
// with an initramfs but no kernel built "successfully" into an
// unbootable disk.
func TestWriteLoaderEntriesTreeRequiresKernel(t *testing.T) {
	const commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const kver = "6.12.0-1.fc45.x86_64"
	deploy := "/ostree/deploy/default/deploy/" + commit + ".0"

	build := func(withKernel bool) *stage.Tree {
		tree := stage.New()
		if err := tree.AddFile(deploy+"/usr/lib/os-release", []byte("PRETTY_NAME=\"Test\"\n"), 0o644, 0, 0, nil, ""); err != nil {
			t.Fatal(err)
		}
		if err := tree.AddFile("/boot/ostree/default-"+commit+"/initramfs-"+kver+".img", []byte("initrd"), 0o644, 0, 0, nil, ""); err != nil {
			t.Fatal(err)
		}
		if withKernel {
			if err := tree.AddFile("/boot/ostree/default-"+commit+"/vmlinuz-"+kver, []byte("kernel"), 0o644, 0, 0, nil, ""); err != nil {
				t.Fatal(err)
			}
		}
		return tree
	}

	err := writeLoaderEntriesTree(build(false), deploy, commit, kver, "abcd-1234", "amd64")
	if err == nil {
		t.Fatal("expected a missing-kernel error, got nil")
	}
	if !strings.Contains(err.Error(), "vmlinuz") {
		t.Fatalf("missing-kernel error %q does not name the kernel", err)
	}
	if err := writeLoaderEntriesTree(build(true), deploy, commit, kver, "abcd-1234", "amd64"); err != nil {
		t.Fatalf("a complete boot set must pass: %v", err)
	}
}

// TestRepoBackedMergeCommitMetadata: the deployment commit of a
// repo-backed image carries the bootc management keys. bootc upgrade
// and bootc switch fail with "Missing ostree.manifest-digest
// metadata on merge commit" without them, because the tool deploys
// the container commit directly and no installer ever stamped them.
func TestRepoBackedMergeCommitMetadata(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	imgDir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer, imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	out := filepath.Join(t.TempDir(), "out.qcow2")
	var buildLog strings.Builder
	if err := buildOfflineBootableImage(imgDir, out, 2, nil, false, &buildLog); err != nil {
		t.Fatalf("buildOfflineBootableImage: %v\n%s", err, buildLog.String())
	}
	qcow2, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := disk.ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(
		disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)),
		int64(rootStart)*512, int64(rootSize)*512,
	)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatalf("open bare ext4 root: %v", err)
	}
	readFile := func(path string) []byte {
		t.Helper()
		data, err := fsys.ReadFile(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return data
	}
	metaString := func(ci *ostree.CommitInfo, key string) (string, bool) {
		v := ci.Metadata[key]
		if v == nil || v.Inner == nil || v.Inner.Kind != "basic" || v.Inner.Str == "" {
			return "", false
		}
		return v.Inner.Str, true
	}

	mergeHash := strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/default")))
	commitData := readFile("/ostree/repo/objects/" + mergeHash[:2] + "/" + mergeHash[2:] + ".commit")
	ci, err := ostree.ParseCommitReal(commitData)
	if err != nil {
		t.Fatalf("parse the deployment commit %s: %v", mergeHash, err)
	}
	// The object name is the SHA-256 of the object bytes.
	if sum := sha256.Sum256(commitData); hex.EncodeToString(sum[:]) != mergeHash {
		t.Errorf("object name %s does not match the SHA-256 of its bytes", mergeHash)
	}

	// The merge commit mirrors the container commit: same tree, same
	// dirmeta, same subject and timestamp.
	containerData := readFile("/ostree/repo/objects/" + img.CommitHash[:2] + "/" + img.CommitHash[2:] + ".commit")
	cc, err := ostree.ParseCommitReal(containerData)
	if err != nil {
		t.Fatalf("parse the container commit %s: %v", img.CommitHash, err)
	}
	if ci.TreeHash != cc.TreeHash || ci.DirMetaHash != cc.DirMetaHash {
		t.Errorf("merge tree/dirmeta = %s/%s, want the container's %s/%s", ci.TreeHash, ci.DirMetaHash, cc.TreeHash, cc.DirMetaHash)
	}
	if !ci.Timestamp.Equal(cc.Timestamp) {
		t.Errorf("merge timestamp = %v, want the container's %v", ci.Timestamp, cc.Timestamp)
	}
	if ci.Subject != cc.Subject {
		t.Errorf("merge subject = %q, want the container's %q", ci.Subject, cc.Subject)
	}
	// The writer encodes an empty body as its NUL terminator, which the
	// parser keeps; no consumer reads the body. Compare the trimmed
	// forms.
	if strings.TrimRight(ci.Body, "\x00") != strings.TrimRight(cc.Body, "\x00") {
		t.Errorf("merge body = %q, want the container's %q", ci.Body, cc.Body)
	}
	if len(ci.Related) != len(cc.Related) {
		t.Errorf("merge related = %d entries, want the container's %d", len(ci.Related), len(cc.Related))
	}

	digest, ok := metaString(ci, "ostree.manifest-digest")
	if !ok || !strings.HasPrefix(digest, "sha256:") {
		t.Errorf("ostree.manifest-digest = %q (present: %v), want a sha256: digest", digest, ok)
	}
	for _, key := range []string{"ostree.manifest", "ostree.container.image-config"} {
		if _, ok := metaString(ci, key); !ok {
			t.Errorf("commit metadata is missing %s", key)
		}
	}
	if _, ok := metaString(ci, "version"); !ok {
		t.Error("commit metadata is missing version")
	}
	if b := ci.Metadata["ostree.bootable"]; b == nil || b.Inner == nil || !b.Inner.Bool {
		t.Error("ostree.bootable must be true")
	}
	if ci.Parent != img.CommitHash {
		t.Errorf("commit parent = %s, want the container commit %s", ci.Parent, img.CommitHash)
	}
	if ci.TreeHash == "" {
		t.Error("commit carries no root tree hash")
	}
	// The deployment is named by the merge commit.
	if _, err := fsys.ReadFile(strings.TrimPrefix("/ostree/deploy/default/deploy/"+mergeHash+".0/etc/hostname", "/")); err != nil {
		t.Errorf("the deployment is not named by the merge commit %s: %v", mergeHash, err)
	}

	// The container-store refs bootc resolves: the base layer blob ref
	// points at the container commit, the image ref at the merge
	// commit.
	var mf struct {
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	manifestStr, ok := metaString(ci, "ostree.manifest")
	if !ok {
		t.Fatal("commit carries no manifest to derive the layer digest from")
	}
	if err := json.Unmarshal([]byte(manifestStr), &mf); err != nil {
		t.Fatalf("parse the embedded manifest: %v", err)
	}
	if len(mf.Layers) == 0 {
		t.Fatal("the embedded manifest holds no layers")
	}
	blobRef, err := escapeForRef(mf.Layers[0].Digest)
	if err != nil {
		t.Fatal(err)
	}
	blobTarget := strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/ostree/container/blob/" + blobRef)))
	if blobTarget != img.CommitHash {
		t.Errorf("base layer blob ref points at %s, want the container commit %s", blobTarget, img.CommitHash)
	}
	// The image ref is the one the origin names; derive it from the
	// stamped origin instead of assuming.
	origin := string(readFile("/ostree/deploy/default/deploy/" + mergeHash + ".0.origin"))
	rest, ok2 := strings.CutPrefix(origin, "[origin]\ncontainer-image-reference="+ostreeImageRefPrefix)
	if !ok2 {
		t.Fatalf("unexpected origin file: %q", origin)
	}
	imageName := strings.TrimSpace(rest)
	imageRef, err2 := escapeForRef("docker://" + imageName)
	if err2 != nil {
		t.Fatal(err2)
	}
	imageTarget := strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/ostree/container/image/" + imageRef)))
	if imageTarget != mergeHash {
		t.Errorf("image ref points at %s, want the merge commit %s", imageTarget, mergeHash)
	}
}

// TestWarnDerivedLayers: an image with container layers beyond the
// ostree commit layer deploys the commit tree only; the build must
// warn, because the stamped manifest would otherwise make bootc treat
// the base-only tree as the full image.
func TestWarnDerivedLayers(t *testing.T) {
	config := func(final string, diffIDs []string) []byte {
		ids := ""
		for _, d := range diffIDs {
			ids += `"` + d + `",`
		}
		ids = strings.TrimSuffix(ids, ",")
		return []byte(`{"config":{"labels":{"ostree.final-diffid":"` + final + `"},"rootfs":{"diff_ids":[` + ids + `]}}}`)
	}
	cases := []struct {
		name   string
		config []byte
		want   string
	}{
		{"derived layers", config("sha256:aaa", []string{"sha256:aaa", "sha256:bbb", "sha256:ccc"}), "2 layer(s)"},
		{"only the commit layer", config("sha256:aaa", []string{"sha256:aaa"}), ""},
		{"no label", config("", []string{"sha256:aaa", "sha256:bbb"}), ""},
		{"label not in diff ids", config("sha256:zzz", []string{"sha256:aaa"}), ""},
		{"unparsable config", []byte("not json"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf strings.Builder
			warnDerivedLayers(tc.config, &buf)
			if tc.want == "" {
				if buf.Len() != 0 {
					t.Errorf("warning = %q, want silence", buf.String())
				}
				return
			}
			if !strings.Contains(buf.String(), tc.want) {
				t.Errorf("warning = %q, want it to mention %q", buf.String(), tc.want)
			}
		})
	}
}

// splitLayerTar splits a layer tar into two: entries whose object name
// ends .file go to the second (chunk) layer, everything else to the
// first (commit) layer. One .file object stays in the commit layer,
// like a real image's first layer, so the commit layer carries both
// the .commit object and chunk content. It returns the chunk layer's
// .file checksums.
func splitLayerTar(t *testing.T, layer []byte) (commitLayer, chunkLayer []byte, chunkObjects []string) {
	t.Helper()
	in := tar.NewReader(bytes.NewReader(layer))
	type entry struct {
		hdr  *tar.Header
		data []byte
	}
	var commit, chunk []entry
	fileKeptInCommit := false
	for {
		hdr, err := in.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		e := entry{hdr: hdr}
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
			e.data, err = io.ReadAll(in)
			if err != nil {
				t.Fatal(err)
			}
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		isFileObject := strings.HasSuffix(clean, ".file")
		if isFileObject && fileKeptInCommit {
			chunk = append(chunk, e)
			rest := strings.TrimPrefix(clean, "sysroot/ostree/repo/objects/")
			parts := strings.Split(rest, "/")
			if len(parts) == 2 {
				chunkObjects = append(chunkObjects, parts[0]+strings.TrimSuffix(parts[1], ".file"))
			}
		} else {
			commit = append(commit, e)
			fileKeptInCommit = fileKeptInCommit || isFileObject
		}
	}
	write := func(entries []entry) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, e := range entries {
			if err := tw.WriteHeader(e.hdr); err != nil {
				t.Fatal(err)
			}
			if len(e.data) > 0 {
				if _, err := tw.Write(e.data); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	// Write the chunk layer's entries in reverse: the dirtree order the
	// build emits must come from its own sort, not from the tar order.
	slices.Reverse(chunk)
	return write(commit), write(chunk), chunkObjects
}

// TestChunkLayerRefs: the tool synthesizes an ostree-rs-ext
// object-set commit for each chunk layer and writes its blob ref, so a
// bootc upgrade skips downloading the cached chunks. The commit shape
// matches Importer::finish_import_object_set: a flat tree of files
// named by their own checksum, the default dirmeta, no parent, no
// metadata, timestamp zero.
func TestChunkLayerRefs(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	commitLayer, chunkLayer, chunkObjects := splitLayerTar(t, layer)
	if len(chunkObjects) == 0 {
		t.Fatal("the fixture layer holds no .file objects to split into a chunk layer")
	}

	imgDir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, commitLayer, imagefixtures.ConfigJSONForLabels(img.ConfigLabels))
	if err := os.WriteFile(filepath.Join(imgDir, "layer2.tar"), chunkLayer, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := `[{"Config":"config.json","RepoTags":["synthetic:latest"],"Layers":["layer1.tar","layer2.tar"]}]`
	if err := os.WriteFile(filepath.Join(imgDir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "out.qcow2")
	var buildLog strings.Builder
	if err := buildOfflineBootableImage(imgDir, out, 2, nil, false, &buildLog); err != nil {
		t.Fatalf("buildOfflineBootableImage: %v\n%s", err, buildLog.String())
	}
	raw, err := disk.ReadQCOW2ImageBytes(mustFile(t, out))
	if err != nil {
		t.Fatal(err)
	}
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatal(err)
	}
	readFile := func(path string) []byte {
		t.Helper()
		data, err := fsys.ReadFile(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return data
	}

	// The chunk blob ref exists and names the chunk layer's digest.
	sum := sha256.Sum256(chunkLayer)
	chunkRef := "sha256_3A_" + hex.EncodeToString(sum[:])
	chunkCommit := strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/ostree/container/blob/" + chunkRef)))

	// The commit matches the object-set shape.
	commitData := readFile("/ostree/repo/objects/" + chunkCommit[:2] + "/" + chunkCommit[2:] + ".commit")
	ci, err := ostree.ParseCommitReal(commitData)
	if err != nil {
		t.Fatalf("parse the chunk commit: %v", err)
	}
	if ci.Parent != "" || ci.Timestamp.Unix() != 0 {
		t.Errorf("chunk commit parent/time = %q/%v, want a bare commit at timestamp zero", ci.Parent, ci.Timestamp)
	}
	if len(ci.Metadata) != 0 {
		t.Errorf("chunk commit carries %d metadata keys, want none", len(ci.Metadata))
	}

	// The root dirmeta is the importer default: root:root, 0755, no
	// xattrs.
	metaData := readFile("/ostree/repo/objects/" + ci.DirMetaHash[:2] + "/" + ci.DirMetaHash[2:] + ".dirmeta")
	meta, err := ostree.ParseDirMeta(metaData)
	if err != nil {
		t.Fatalf("parse the chunk commit dirmeta: %v", err)
	}
	if meta.UID != 0 || meta.GID != 0 || meta.Mode != 0o40755 || len(meta.Xattrs) != 0 {
		t.Errorf("chunk dirmeta = uid %d, gid %d, mode %#o, %d xattrs; want uid 0, gid 0, mode %#o, none", meta.UID, meta.GID, meta.Mode, len(meta.Xattrs), 0o40755)
	}

	// The tree is flat: one file per chunk object, named by its own
	// checksum, in the bytewise sorted order libostree writes.
	treeData := readFile("/ostree/repo/objects/" + ci.TreeHash[:2] + "/" + ci.TreeHash[2:] + ".dirtree")
	tv, err := ostree.ParseGVariant("(a(say)a(say))", treeData)
	if err != nil {
		t.Fatalf("parse the chunk dirtree: %v", err)
	}
	names := make([]string, 0, len(tv.Children[0].Children))
	for _, f := range tv.Children[0].Children {
		if len(f.Children) != 2 {
			t.Fatalf("dirtree file entry has %d members", len(f.Children))
		}
		name := f.Children[0].Str
		checksum := VariantBytesToString(t, f.Children[1])
		if name != checksum {
			t.Errorf("tree file %q does not name its own checksum %q", name, checksum)
		}
		names = append(names, name)
	}
	if !slices.IsSorted(names) {
		t.Errorf("dirtree file names are not bytewise sorted: %v", names)
	}
	want := slices.Clone(chunkObjects)
	sort.Strings(want)
	if !slices.Equal(names, want) {
		t.Errorf("dirtree file names = %v, want the sorted chunk objects %v", names, want)
	}
	for _, h := range chunkObjects {
		// The referenced object is staged in the repository. Some
		// objects are symlinks (their read would follow the link), so
		// assert presence through the shard directory listing.
		entries, err := fsys.ReadDir("ostree/repo/objects/" + h[:2])
		if err != nil {
			t.Fatalf("read the shard of %s: %v", h, err)
		}
		found := false
		for _, e := range entries {
			if e.Name() == h[2:]+".file" {
				found = true
			}
		}
		if !found {
			t.Errorf("the chunk object %s is not staged in the repository", h)
		}
	}

	// The blob ref directory holds exactly the commit layer's ref and
	// the chunk layer's. The commit layer carries the .commit object
	// (layerHasCommit[0]), so it gets no synthesized chunk ref; its
	// blob ref is the container-store one and must point at the
	// container commit.
	blobEntries, err := fsys.ReadDir("ostree/repo/refs/heads/ostree/container/blob")
	if err != nil {
		t.Fatalf("read the blob ref directory: %v", err)
	}
	gotRefs := make([]string, 0, len(blobEntries))
	for _, e := range blobEntries {
		gotRefs = append(gotRefs, e.Name())
	}
	sort.Strings(gotRefs)
	commitLayerSum := sha256.Sum256(commitLayer)
	commitLayerRef := "sha256_3A_" + hex.EncodeToString(commitLayerSum[:])
	wantRefs := []string{chunkRef, commitLayerRef}
	sort.Strings(wantRefs)
	if !slices.Equal(gotRefs, wantRefs) {
		t.Fatalf("blob refs = %v, want exactly the commit layer's %s and the chunk layer's %s", gotRefs, commitLayerRef, chunkRef)
	}
	commitLayerTarget := strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/ostree/container/blob/" + commitLayerRef)))
	if commitLayerTarget != img.CommitHash {
		t.Errorf("commit layer blob ref points at %s, want the container commit %s", commitLayerTarget, img.CommitHash)
	}
}

// mustFile reads a file that must exist.
func mustFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// VariantBytesToString renders an "ay" GVariant value as a hex string.
func VariantBytesToString(t *testing.T, v *ostree.Variant) string {
	t.Helper()
	if v.Kind != "array" {
		t.Fatalf("variant kind = %s, want array", v.Kind)
	}
	var sb strings.Builder
	for _, c := range v.Children {
		fmt.Fprintf(&sb, "%02x", byte(c.U))
	}
	return sb.String()
}

// TestDeploymentEtcNotHardlinkedToRepoObjects: the deployment /etc
// clone must not share content slices with the repository objects.
// PID 1 writes /etc/machine-id at boot; a hardlink would carry the
// write into the repo object and corrupt it (found by ostree fsck
// live: "Corrupted file object" on the machine-id object).
func TestDeploymentEtcNotHardlinkedToRepoObjects(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	// The fixture ships /usr/etc/machine-id with a backing object.
	layer := imagefixtures.BuildLayer(t, img)
	imgDir := filepath.Join(t.TempDir(), "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer, imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	tree, meta, err := buildOfflineTree(imgDir, false, io.Discard)
	if err != nil {
		t.Fatalf("buildOfflineTree: %v", err)
	}
	deployEtc := "/ostree/deploy/default/deploy/" + meta.Commit + ".0/etc"
	found := false
	for _, p := range tree.Paths() {
		if n, ok := tree.Node(p); ok && n.Type == stage.TypeFile && strings.HasPrefix(p, deployEtc+"/") {
			if n.ObjectHash != "" {
				t.Errorf("%s still carries ObjectHash %s: the deployment /etc must not share inodes with the repo", p, n.ObjectHash)
				found = true
			}
		}
	}
	if !found {
		t.Log("no /etc files carried an ObjectHash (fixture may lack a usable one)")
	}
}

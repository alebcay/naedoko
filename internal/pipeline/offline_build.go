package pipeline

// Offline bootable builds are fully self-contained: no ostree checkout,
// no unshare/user namespace, no mke2fs, no debugfs and no host staging
// tree. The OSTree repository is read straight from the image layers into
// an in-memory tree, the deployment is assembled there, and the ext4
// filesystem is written directly by the Go ext4 writer (see internal/disk
// and internal/stage). Extended attributes are staged into the tree and
// wired into the ext4 image in phase 3.
//
// The pipeline:
//
//  1. (parent) resolve the image to layer tar paths
//  2. build the sysroot tree entirely in memory
//     (repository objects, deployment checkout, /etc seed, stateroot /var,
//     kernel sync, BLS entries, OSTree boot symlinks, .bootc-aleph.json —
//     all into the staged tree)
//  3. build a FAT32 ESP from the image's shim/GRUB2 EFI payloads
//  4. write a bare ext4 filesystem into a sparse file at the exact
//     partition size (with the filesystem UUID recorded in the BLS entry)
//  5. assemble the GPT disk and convert to qcow2

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bootc-qcow2-builder/internal/backend"
	"github.com/bootc-qcow2-builder/internal/cleanup"
	"github.com/bootc-qcow2-builder/internal/composefs"
	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/esp"
	"github.com/bootc-qcow2-builder/internal/image"
	"github.com/bootc-qcow2-builder/internal/ostree"
	"github.com/bootc-qcow2-builder/internal/seed"
	"github.com/bootc-qcow2-builder/internal/stage"
)

// SeedSpec selects the machine to seed into the image. A nil SeedSpec
// builds an unseeded, generic image.
type SeedSpec struct {
	Machine *seed.Machine
}

// RunOfflineBootable is the entry point of the tool (the only mode). The whole
// build is unprivileged and needs no external tools.
func RunOfflineBootable(imageRef, outputPath string, diskGiB int64, seedSpec *SeedSpec, verbose bool, w io.Writer) error {
	return RunOfflineBootableFS(imageRef, outputPath, diskGiB, "ext4", seedSpec, verbose, w)
}

// RunOfflineBootableFS is like RunOfflineBootable but selects the root
// filesystem: "ext4" (default), "xfs" or "btrfs" (btrfs is not yet
// implemented and fails with a clear error).
func RunOfflineBootableFS(imageRef, outputPath string, diskGiB int64, filesystem string, seedSpec *SeedSpec, verbose bool, w io.Writer) error {
	if diskGiB < 2 {
		return fmt.Errorf("disk size must be at least 2 GiB")
	}
	switch filesystem {
	case "ext4", "xfs":
	case "btrfs":
		return fmt.Errorf("btrfs is not implemented in this build (see docs/plan-portable-offline.md, Phase 6c); use --filesystem=ext4 or --filesystem=xfs")
	default:
		return fmt.Errorf("unknown filesystem %q (want ext4, xfs or btrfs)", filesystem)
	}

	logf := func(format string, args ...interface{}) {
		if verbose {
			fmt.Fprintf(w, format+"\n", args...)
		}
	}

	// 1. Resolve the image.
	logf("resolving image %s", imageRef)
	ext, err := image.ResolveImage(imageRef)
	if err != nil {
		return err
	}
	defer ext.Close()

	// 2. Create the work directory next to the output.
	outDir := filepath.Dir(outputPath)
	workDir, err := os.MkdirTemp(outDir, ".bootc-offline-*")
	if err != nil {
		return fmt.Errorf("create work directory next to %s: %w (pick an output path in a writable directory)", outputPath, err)
	}
	if os.Getenv("BCB_KEEP_WORK") == "" {
		// The defer covers return, error and panic; internal/cleanup
		// covers signals, which skip every defer.
		cleanup.Register(workDir)
		defer func() {
			_ = os.RemoveAll(workDir)
			cleanup.Unregister(workDir)
		}()
	} else {
		fmt.Fprintf(w, "keeping work dir %s\n", workDir)
	}

	// Generate the root filesystem UUID up front: it goes into the ext4
	// superblock, the BLS entry and the shim fallback config.
	rootfsUUID, err := randomUUID()
	if err != nil {
		return err
	}
	logf("root filesystem UUID %s", rootfsUUID)

	// 3. Build the sysroot tree entirely in memory.
	tree, meta, err := buildOfflineTreeFromLayers(ext.LayerPaths, ext.ConfigJSON, ext.ManifestJSON, ext.ManifestSHA256, ext.CanonicalRef, rootfsUUID, verbose, w)
	if err != nil {
		return err
	}
	commit := meta.Commit
	logf("staged deployment for commit %s (kernel %s)", commit, meta.Kernel)

	// 3a. Seed the machine identity. A stanza path under /var lands in
	// the stateroot var; a path under /etc replaces the deployment copy
	// that the tree build cloned from /usr/etc. Seed's logf is the
	// warning channel; warnings print unconditionally, because a wrong
	// label is a boot-time fault the operator must see.
	deployPrefix := "/ostree/deploy/default/deploy/" + commit + ".0"
	if seedSpec != nil {
		seedWarn := func(format string, args ...interface{}) {
			fmt.Fprintf(w, "warning: "+format+"\n", args...)
		}
		machineID, err := seed.Seed(tree, seedSpec.Machine, deployPrefix, seedWarn)
		if err != nil {
			return err
		}
		// The machine ID also rides the BLS entry as a kernel argument:
		// with composefs, /var is not mounted when PID 1 establishes the
		// machine ID, so the boot partition must carry the value too.
		if err := seed.InjectMachineIDKarg(tree, machineID, "/boot/loader.0/entries/ostree-0.conf"); err != nil {
			return err
		}
		logf("seeded machine %s (%d files)", seedSpec.Machine.Name, len(seedSpec.Machine.Files))
	}

	// 4. Build the ESP from the image's EFI payloads.
	espFiles := espFilesFromTree(tree, deployPrefix)
	espPath := filepath.Join(workDir, "esp.img")
	logf("building EFI system partition")
	if err := esp.BuildESP(espPath, espFiles, uint32(espOffsetSectors), rootfsUUID, verbose, w); err != nil {
		return fmt.Errorf("build ESP: %w", err)
	}

	// 5. Write the bare root filesystem at the exact partition size.
	rootSectors := rootPartitionSectors(diskGiB)
	rootImage := filepath.Join(workDir, "root.img")
	logf("writing %s root filesystem (this may take a moment)", filesystem)
	files := treeToFileEntries(tree)
	switch filesystem {
	case "xfs":
		_, err = disk.WriteXFSImage(rootImage, files, int64(rootSectors)*512, rootfsUUID, tree.HardlinkGroups())
	default:
		_, err = disk.FileEXT4Image(rootImage, files, int64(rootSectors)*512, rootfsUUID, tree.HardlinkGroups())
	}
	if err != nil {
		return fmt.Errorf("write root filesystem: %w", err)
	}

	// 6. Assemble the GPT disk and convert to qcow2.
	rawPath := filepath.Join(workDir, "disk.raw")
	logf("assembling GPT disk")
	rootType := rootPartitionType(offlineConfigArchitecture(ext.ConfigJSON), meta.Kernel)
	if err := assembleDisk(rawPath, espPath, rootImage, diskGiB, rootType, verbose, w); err != nil {
		return fmt.Errorf("assemble disk: %w", err)
	}

	logf("converting to qcow2")
	if err := convertToQCOW2(rawPath, outputPath, diskGiB*1024*1024*1024, verbose, w); err != nil {
		return fmt.Errorf("convert to qcow2: %w", err)
	}
	fmt.Fprintf(w, "created %s (%d GiB; bootable; offline; filesystem %s)\n", outputPath, diskGiB, filesystem)
	return nil
}

// buildOfflineTree builds the sysroot tree for the image at imageRef
// without writing anything to disk. Verbose progress goes to w. Exposed
// for verification tests.
func buildOfflineTree(imageRef string, verbose bool, w io.Writer) (*stage.Tree, *offlineImageMeta, error) {
	ext, err := image.ResolveImage(imageRef)
	if err != nil {
		return nil, nil, err
	}
	defer ext.Close()
	rootfsUUID, err := randomUUID()
	if err != nil {
		return nil, nil, err
	}
	return buildOfflineTreeFromLayers(ext.LayerPaths, ext.ConfigJSON, ext.ManifestJSON, ext.ManifestSHA256, ext.CanonicalRef, rootfsUUID, verbose, w)
}

// buildOfflineBootableImage is the worker-style entry point used by the
// top-level RunOfflineBootable and the end-to-end tests.
func buildOfflineBootableImage(imageRef, outputPath string, diskGiB int64, seedSpec *SeedSpec, verbose bool, w io.Writer) error {
	logf := func(format string, args ...interface{}) {
		if verbose {
			fmt.Fprintf(w, format+"\n", args...)
		}
	}
	logf("building bootable image %s", imageRef)
	return RunOfflineBootable(imageRef, outputPath, diskGiB, seedSpec, verbose, w)
}

// offlineImageMeta carries the values the build resolves (the deployment
// commit, kernel version, root filesystem UUID and manifest digest).
type offlineImageMeta struct {
	Commit         string
	Kernel         string
	RootfsUUID     string
	ManifestSHA256 string
}

func offlineConfigLabels(configJSON []byte) map[string]string {
	cfg := struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}{}
	if len(configJSON) > 0 {
		_ = json.Unmarshal(configJSON, &cfg)
	}
	return cfg.Config.Labels
}

// offlineConfigArchitecture extracts the OCI architecture ("amd64",
// "arm64", ...) from the image config, mirroring offlineConfigLabels. An
// empty string means the config does not say; the kernel version suffix is
// then the only architecture signal.
func offlineConfigArchitecture(configJSON []byte) string {
	cfg := struct {
		Config struct {
			Architecture string `json:"architecture"`
		} `json:"config"`
	}{}
	if len(configJSON) > 0 {
		_ = json.Unmarshal(configJSON, &cfg)
	}
	return cfg.Config.Architecture
}

// ostreeImageRefPrefix is the signature-verification prefix of the
// serialized OstreeImageReference written to the deployment origin.
// ostree-rs-ext container/deploy.rs writes exactly one origin key
// (container-image-reference) holding that value; bootc parses it as
// transport:ref and fails with "Missing ':'" on a bare path. The
// unverified-registry form is what bootc install and
// bootc-image-builder stamp when no signature verification is
// configured.
const ostreeImageRefPrefix = "ostree-unverified-registry:"

// repolessCommitMeta carries the deterministic commit metadata derived
// from the image config and manifest. Real bootc commits have all of it,
// and the management plane needs it: rpmostreed-deployment-utils.cxx only
// exposes the "timestamp" key when ostree_commit_get_timestamp() > 0
// (rpm-ostree status aborts on its absence) and copies the "version"
// key into every deployment it prints. ostree.manifest-digest,
// ostree.manifest and ostree.container.image-config are what
// ostree-rs-ext stamps on every merge commit; bootc status fails
// without them ("Reading manifest data from commit").
type repolessCommitMeta struct {
	Timestamp      uint64
	Version        string
	ManifestDigest string // "sha256:<hex>" of ManifestJSON
	ManifestJSON   string // the OCI manifest as JSON text
	ImageConfig    string // the image config as JSON text
}

// repolessCommitFallbackTimestamp is the commit timestamp when the image
// config carries no created time: 2000-01-01T00:00:00Z. Deterministic
// and clearly not wall-clock.
const repolessCommitFallbackTimestamp = 946684800

// repolessCommitInfo derives the synthesized commit's metadata from the
// image config and manifest: the created timestamp, the version label,
// the manifest digest and manifest/config JSON. For docker-save
// archives the manifest is the tool's deterministic reconstruction
// (the OCI manifest blob is not stored in a docker-archive); OCI layout
// inputs carry their real manifest.
func repolessCommitInfo(configJSON, manifestJSON []byte, labels map[string]string) repolessCommitMeta {
	meta := repolessCommitMeta{
		Timestamp:    repolessCommitFallbackTimestamp,
		ImageConfig:  string(configJSON),
		ManifestJSON: string(manifestJSON),
	}
	var cfg struct {
		Created string `json:"created"`
	}
	if len(configJSON) > 0 {
		_ = json.Unmarshal(configJSON, &cfg)
	}
	if created, err := time.Parse(time.RFC3339, cfg.Created); err == nil {
		meta.Timestamp = uint64(created.Unix())
	}
	meta.Version = labels["org.opencontainers.image.version"]
	if len(manifestJSON) > 0 {
		sum := sha256.Sum256(manifestJSON)
		meta.ManifestDigest = "sha256:" + hex.EncodeToString(sum[:])
	}
	return meta
}

// repoBackedMergeCommit synthesizes the deployment commit for a
// repo-backed image: the container commit's tree and timestamp, the
// selected metadata keys (version, ostree.bootable, ostree.linux and
// the composefs digest), plus the bootc management keys. A real
// installer stamps those keys when it imports the container; the tool
// deploys the container commit directly, so it stamps them itself. The
// container commit stays the parent, and the timestamp stays nonzero
// for rpm-ostree status.
// warnDerivedLayers prints an unconditional warning when the image
// carries container layers beyond the ostree commit layer. This tool
// deploys the commit tree only, so derived content would silently
// disappear, while the stamped manifest makes bootc treat the
// base-only tree as the full image (an upgrade then sees no change).
func warnDerivedLayers(configJSON []byte, w io.Writer) {
	var cfg struct {
		Config struct {
			Labels map[string]string `json:"labels"`
			Rootfs struct {
				DiffIDs []string `json:"diff_ids"`
			} `json:"rootfs"`
		} `json:"config"`
	}
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return
	}
	final := cfg.Config.Labels["ostree.final-diffid"]
	ids := cfg.Config.Rootfs.DiffIDs
	if final == "" || len(ids) == 0 {
		return
	}
	idx := -1
	for i, id := range ids {
		if id == final {
			idx = i
			break
		}
	}
	if idx < 0 || idx == len(ids)-1 {
		return
	}
	fmt.Fprintf(w, "warning: the image carries %d layer(s) after the ostree commit layer; this tool deploys the commit tree only, so that content will not reach the disk, and bootc will consider the image complete\n", len(ids)-1-idx)
}

func repoBackedMergeCommit(store *ostree.ObjectStore, containerCommit string, cm repolessCommitMeta) (string, []byte, error) {
	entry := store.Commits[containerCommit]
	if entry == nil {
		return "", nil, fmt.Errorf("container commit %s is not in the store", containerCommit)
	}
	ci, err := ostree.ParseCommitReal(entry.Content)
	if err != nil {
		return "", nil, fmt.Errorf("parse container commit %s: %w", containerCommit, err)
	}
	str := func(key string) (string, bool) {
		v := ci.Metadata[key]
		if v == nil || v.Inner == nil || v.Inner.Kind != "basic" || v.Inner.Str == "" {
			return "", false
		}
		return v.Inner.Str, true
	}
	meta := []ostree.SynthMetaEntry{}
	if v, ok := str("version"); ok {
		meta = append(meta, ostree.SynthMetaEntry{Key: "version", Value: ostree.SynthMetaValue{Type: "s", Str: v}})
	} else if cm.Version != "" {
		meta = append(meta, ostree.SynthMetaEntry{Key: "version", Value: ostree.SynthMetaValue{Type: "s", Str: cm.Version}})
	}
	bootable := true
	if b := ci.Metadata["ostree.bootable"]; b != nil && b.Inner != nil && b.Inner.Kind == "basic" {
		bootable = b.Inner.Bool
	}
	meta = append(meta, ostree.SynthMetaEntry{Key: "ostree.bootable", Value: ostree.SynthMetaValue{Type: "b", Bool: bootable}})
	// The composefs digest lets ostree-prepare-root verify the
	// composefs image at boot; carry it through when present.
	if d := ci.Metadata["ostree.composefs.digest.v0"]; d != nil && d.Inner != nil && d.Inner.Kind == "array" {
		digest := make([]byte, 0, len(d.Inner.Children))
		for _, c := range d.Inner.Children {
			digest = append(digest, byte(c.U))
		}
		if len(digest) > 0 {
			meta = append(meta, ostree.SynthMetaEntry{Key: "ostree.composefs.digest.v0", Value: ostree.SynthMetaValue{Type: "ay", Bytes: digest}})
		}
	}
	if v, ok := str("ostree.linux"); ok {
		meta = append(meta, ostree.SynthMetaEntry{Key: "ostree.linux", Value: ostree.SynthMetaValue{Type: "s", Str: v}})
	}
	// The bootc management keys. bootc status fails with "Missing
	// ostree.manifest-digest metadata on merge commit" without the
	// digest.
	if cm.ManifestDigest != "" {
		meta = append(meta, ostree.SynthMetaEntry{Key: "ostree.manifest-digest", Value: ostree.SynthMetaValue{Type: "s", Str: cm.ManifestDigest}})
	}
	if cm.ManifestJSON != "" {
		meta = append(meta, ostree.SynthMetaEntry{Key: "ostree.manifest", Value: ostree.SynthMetaValue{Type: "s", Str: cm.ManifestJSON}})
	}
	if cm.ImageConfig != "" {
		meta = append(meta, ostree.SynthMetaEntry{Key: "ostree.container.image-config", Value: ostree.SynthMetaValue{Type: "s", Str: cm.ImageConfig}})
	}
	var related []ostree.SynthRelatedEntry
	for _, r := range ci.Related {
		related = append(related, ostree.SynthRelatedEntry{Key: r.Key, Checksum: r.Hash})
	}
	timestamp := uint64(ci.Timestamp.Unix())
	if timestamp == 0 {
		timestamp = cm.Timestamp
	}
	data, err := ostree.SynthCommit(ostree.SynthCommitInput{
		Metadata:     meta,
		Parent:       containerCommit,
		Related:      related,
		Subject:      ci.Subject,
		Body:         ci.Body,
		Timestamp:    timestamp,
		TreeChecksum: ci.TreeHash,
		MetaChecksum: ci.DirMetaHash,
	})
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), data, nil
}

func buildOfflineTreeFromLayers(layers []string, configJSON, manifestJSON []byte, manifestSHA256, canonicalRef, rootfsUUID string, verbose bool, w io.Writer) (*stage.Tree, *offlineImageMeta, error) {
	logf := func(format string, args ...interface{}) {
		if verbose {
			fmt.Fprintf(w, format+"\n", args...)
		}
	}

	labels := offlineConfigLabels(configJSON)

	// 0. Detect the image backend.
	be, err := backend.Detect(layers)
	if err != nil {
		return nil, nil, err
	}
	logf("image backend: %s", be)
	if be != backend.Composefs {
		// The OSTree backend deploys the commit tree only; layers
		// after the commit layer would silently disappear.
		warnDerivedLayers(configJSON, w)
	}

	// 1. Load the object store (with file contents — the tree needs
	// them). Repo-backed images carry the repository in their layers;
	// repo-less bootc images (Phase 8) get one synthesized from the
	// flattened container filesystem: 8a flatten, 8b SELinux labels from
	// the image's own policy, 8d bootc commit-tree semantics, 8c object
	// synthesis.
	var store *ostree.ObjectStore
	var synth *ostree.SynthRepo
	if be == backend.Repoless {
		synth, store, err = buildRepolessStore(layers, repolessCommitInfo(configJSON, manifestJSON, labels), logf)
		if err != nil {
			return nil, nil, err
		}
	} else {
		store, err = ostree.LoadObjectStore(layers)
		if err != nil {
			return nil, nil, err
		}
	}

	// Reachability: keep only objects reachable from the commits in the
	// repository (the payload commit, plus any wrapper commit in
	// multi-commit images). Everything else is dropped from the image.
	roots := make([]string, 0, len(store.Commits))
	for h := range store.Commits {
		roots = append(roots, h)
	}
	closure, err := ostree.CollectClosure(store, roots)
	if err != nil {
		return nil, nil, fmt.Errorf("compute repository closure: %w", err)
	}
	total := len(store.Files) + len(store.DirTrees) + len(store.DirMetas) + len(store.Commits) + len(store.XattrsMap)
	logf("repository closure: %d of %d objects kept", len(closure), total)
	logf("objects: %d files, %d dirmetas, %d dirtrees, %d commits, %d xattrs-links",
		len(store.Files), len(store.DirMetas), len(store.DirTrees), len(store.Commits), len(store.XattrsMap))

	// 2. Select the commit: the image label wins, else the newest
	// commit. A repo-less image always uses its single synthesized
	// commit — any ostree.commit label it carries would be a stale
	// leftover from a base image whose repository it does not ship.
	var commit string
	var mergeCommitHash string
	var mergeCommitData []byte
	var containerCommit string
	if synth != nil {
		commit = synth.Commit
		logf("using synthesized commit %s", commit)
	} else {
		commit = labels["ostree.commit"]
		if commit == "" {
			sel, err := ostree.SelectCommit(store)
			if err != nil {
				return nil, nil, fmt.Errorf("no ostree.commit label and no commit in image: %w", err)
			}
			commit = sel
			logf("no ostree.commit label; using newest commit %s", commit)
		} else if store.Commits[commit] == nil {
			return nil, nil, fmt.Errorf("image label ostree.commit=%s not found in repository objects", commit)
		} else {
			logf("using commit %s (from image label)", commit)
		}
		// The deployment commit needs the bootc management keys; the
		// container commit alone does not carry them (bootc upgrade
		// fails with "Missing ostree.manifest-digest metadata on merge
		// commit"). Wrap it in a merge commit with the keys stamped.
		containerCommit = commit
		mergeHash, mergeData, err := repoBackedMergeCommit(store, containerCommit, repolessCommitInfo(configJSON, manifestJSON, labels))
		if err != nil {
			return nil, nil, fmt.Errorf("synthesize the deployment merge commit: %w", err)
		}
		commit = mergeHash
		mergeCommitHash, mergeCommitData = mergeHash, mergeData
		store.Commits[mergeHash] = &ostree.FileEntry{Content: mergeData, Mode: 0o644}
		logf("synthesized merge commit %s (container commit %s)", mergeHash, containerCommit)
	}

	commitPrefix := "/ostree/deploy/default/deploy/" + commit + ".0"
	tree := stage.New()

	// Deployment support directories (created here; the commit's deploy
	// root is created during checkout).
	for _, d := range []string{"deploy", "backing", "var"} {
		if err := tree.AddDirectory("/ostree/deploy/default/"+d, 0o755, 0, 0, nil); err != nil {
			return nil, nil, err
		}
	}

	// 3. Extract the OSTree repository into the tree. The synthesized
	// repository is staged from memory: writing its objects to the host
	// and re-reading them would fail on mode-0000 objects (/etc/shadow)
	// under the unprivileged build user.
	if synth != nil {
		logf("staging synthesized OSTree repository")
		if err := stageSynthRepo(tree, synth, closure); err != nil {
			return nil, nil, fmt.Errorf("stage repository: %w", err)
		}
	} else {
		logf("staging OSTree repository")
		layerObjects, layerHasCommit, err := stageRepositoryFromLayers(tree, layers, closure)
		if err != nil {
			return nil, nil, fmt.Errorf("stage repository: %w", err)
		}
		// Pre-stage the chunk-layer blob refs, so a bootc upgrade skips
		// the cached chunks instead of re-downloading them. The refs land
		// before the sysroot labeling pass, so the new objects carry the
		// repository label.
		if err := stageChunkLayerRefs(tree, manifestJSON, layerObjects, layerHasCommit); err != nil {
			return nil, nil, fmt.Errorf("stage chunk refs: %w", err)
		}
	}
	// The merge commit is synthesized, not read from a layer; stage it
	// after the repository so the pruning pass never sees it.
	if mergeCommitHash != "" {
		objPath := "/ostree/repo/objects/" + mergeCommitHash[:2] + "/" + mergeCommitHash[2:] + ".commit"
		if err := tree.UpsertFile(objPath, mergeCommitData, 0o644, 0, 0, nil, mergeCommitHash); err != nil {
			return nil, nil, fmt.Errorf("stage the merge commit: %w", err)
		}
	}
	if err := attachRepoObjectXattrs(tree, store); err != nil {
		return nil, nil, fmt.Errorf("attach repository object xattrs: %w", err)
	}

	// 4. Build the deployment. Classic OSTree images check the commit
	// out from the object store; composefs-backed images read the
	// deployment from the embedded EROFS image, resolving file contents
	// against the staged repository objects.
	var dep *stage.Tree
	if be == backend.Composefs {
		logf("reading composefs deployment")
		cfsImage, err := composefs.FindArtifact(layers)
		if err != nil {
			return nil, nil, err
		}
		resolver := func(path string) ([]byte, error) {
			nodePath := "/ostree/repo/objects" + path
			n, ok := tree.Node(nodePath)
			if !ok {
				return nil, fmt.Errorf("repository object %s not staged", path)
			}
			return n.Content, nil
		}
		dep, err = composefs.BuildTree(cfsImage, resolver, commitPrefix)
		if err != nil {
			return nil, nil, fmt.Errorf("composefs deployment: %w", err)
		}
	} else {
		logf("checking out commit")
		dep, err = buildFromCommit(store, commit, commitPrefix)
		if err != nil {
			return nil, nil, fmt.Errorf("checkout commit: %w", err)
		}
	}
	if err := tree.Merge(dep); err != nil {
		return nil, nil, fmt.Errorf("merge deployment into sysroot: %w", err)
	}

	// 5. Seed /etc as a copy of /usr/etc (OSTree's first-deploy merge).
	logf("seeding /etc from /usr/etc")
	if !tree.Has(commitPrefix + "/usr/etc") {
		return nil, nil, fmt.Errorf("image has no /usr/etc to seed /etc from")
	}
	if err := tree.CloneSubtree(commitPrefix+"/usr/etc", commitPrefix+"/etc"); err != nil {
		return nil, nil, fmt.Errorf("seed /etc: %w", err)
	}
	// The deployment /etc must not share inodes with the repository
	// objects: libostree copies /etc on checkout, because the booted
	// system writes to /etc (PID 1 fills /etc/machine-id). A hardlink
	// would carry that write into the repository object and corrupt
	// it. Clearing the ObjectHash gives every /etc file its own inode.
	tree.StripObjectHash(commitPrefix + "/etc")

	// 6. Populate the stateroot /var; the deployment's /var stays empty.
	if err := tree.MoveSubtree(commitPrefix+"/var", "/ostree/deploy/default/var"); err != nil {
		return nil, nil, fmt.Errorf("populate stateroot var: %w", err)
	}

	// 7. Kernel version.
	kver := labels["ostree.linux"]
	if kver == "" {
		kvs, err := moduleVersionsFromTree(tree, commitPrefix+"/usr/lib/modules")
		if err != nil || len(kvs) == 0 {
			return nil, nil, fmt.Errorf("cannot determine kernel version: %w", err)
		}
		kver = kvs[0]
		logf("no ostree.linux label; using kernel %s", kver)
	} else {
		logf("using kernel %s (from image label)", kver)
	}

	// 8. Sync the kernel into /boot.
	logf("syncing kernel into /boot")
	if err := syncKernelToTree(tree, commitPrefix, kver, commit); err != nil {
		return nil, nil, fmt.Errorf("sync kernel: %w", err)
	}

	// 9. Boot loader configuration.
	if err := writeLoaderEntriesTree(tree, commitPrefix, commit, kver, rootfsUUID, offlineConfigArchitecture(configJSON)); err != nil {
		return nil, nil, fmt.Errorf("write boot loader entries: %w", err)
	}

	// 10. OSTree boot symlinks and repository ref.
	if err := writeBootSymlinksTree(tree, commit); err != nil {
		return nil, nil, fmt.Errorf("write boot symlinks: %w", err)
	}
	if err := tree.AddFile("/ostree/repo/refs/heads/default", []byte(commit+"\n"), 0o644, 0, 0, nil, ""); err != nil {
		return nil, nil, err
	}

	// 10b. Container-store refs. bootc resolves the booted deployment's
	// image state through ostree-rs-ext query_image_commit, which
	// requires the manifest's first layer to resolve to a commit under
	// ostree/container/blob/ ("Missing base image ref" without it);
	// query_image looks the image up under ostree/container/image/ (the
	// ImageReference display form). A real install writes both during
	// the container import; the tool stages the repository directly, so
	// it writes them itself. The blob ref points at the commit the
	// layer import produced; the image ref at the deployment commit.
	{
		var mf struct {
			Layers []struct {
				Digest string `json:"digest"`
			} `json:"layers"`
		}
		if err := json.Unmarshal(manifestJSON, &mf); err != nil {
			return nil, nil, fmt.Errorf("parse reconstructed manifest: %w", err)
		}
		if len(mf.Layers) > 0 {
			ref, err := escapeForRef(mf.Layers[0].Digest)
			if err != nil {
				return nil, nil, err
			}
			layerCommit := commit
			if containerCommit != "" {
				// Repo-backed: the base layer imports as the container
				// commit. Repo-less: the synthesized commit is the full
				// merged tree, which is what a deployment needs.
				layerCommit = containerCommit
			}
			if err := tree.AddFile("/ostree/repo/refs/heads/ostree/container/blob/"+ref, []byte(layerCommit+"\n"), 0o644, 0, 0, nil, ""); err != nil {
				return nil, nil, err
			}
		}
		// The image ref must match what bootc derives from the
		// deployment origin: an ostree-unverified-registry origin with
		// a bare name parses with the docker transport as the default,
		// so the ImageReference display — and the ref bootc resolves —
		// is docker://<ref>. Verified live: bootc switch resolves
		// exactly this ref when it prunes the deposed image's layers.
		ref, err := escapeForRef("docker://" + canonicalRef)
		if err != nil {
			return nil, nil, err
		}
		if err := tree.AddFile("/ostree/repo/refs/heads/ostree/container/image/"+ref, []byte(commit+"\n"), 0o644, 0, 0, nil, ""); err != nil {
			return nil, nil, err
		}
	}

	// 11. .origin file for the deployment: the serialized
	// OstreeImageReference (ostree-rs-ext container/deploy.rs
	// ORIGIN_CONTAINER — exactly that one key). bootc status/upgrade
	// parse the value as transport:ref; a bare path fails with
	// "Missing ':'" (the Phase 8d verification finding).
	origin := fmt.Sprintf("[origin]\ncontainer-image-reference=%s\n", ostreeImageRefPrefix+canonicalRef)
	if err := tree.AddFile(commitPrefix+".origin", []byte(origin), 0o644, 0, 0, nil, ""); err != nil {
		return nil, nil, err
	}

	// 12. .bootc-aleph.json.
	if err := writeAlephJSONTree(tree, manifestSHA256, canonicalRef, kver, labels); err != nil {
		return nil, nil, fmt.Errorf("write .bootc-aleph.json: %w", err)
	}

	// 13. Bootc storage skeleton.
	if err := writeBootcStorageSkeletonTree(tree); err != nil {
		return nil, nil, err
	}

	// 14. SELinux labels for the packed sysroot skeleton. The deployment
	// and repository xattrs were attached during checkout and extraction;
	// this applies the static skeleton labels.
	if err := applySysrootLabels(tree, commit, logf); err != nil {
		return nil, nil, fmt.Errorf("apply sysroot labels: %w", err)
	}

	// 15. Emit the composefs image (.ostree.cfs) of the deployment
	// subtree. The classic checkout is kept as a fallback; at boot,
	// ostree-prepare-root mounts the image over the repository's
	// objects via overlayfs.
	cfs, err := composefs.EmitImage(tree, commitPrefix)
	if err != nil {
		return nil, nil, fmt.Errorf("emit composefs image: %w", err)
	}
	logf("composefs deployment image emitted (%d bytes)", len(cfs))
	cfsXattrs := map[string][]byte{"security.selinux": []byte("system_u:object_r:system_conf_t:s0\x00")}
	if err := tree.AddFile(commitPrefix+"/.ostree.cfs", cfs, 0o644, 0, 0, cfsXattrs, ""); err != nil {
		return nil, nil, fmt.Errorf("add .ostree.cfs: %w", err)
	}

	stats := tree.Stats()
	logf("tree: %d entries (%d files, %d directories, %d symlinks, %d xattrs)",
		tree.Len(), stats.Files, stats.Directories, stats.Symlinks, stats.Xattrs)
	return tree, &offlineImageMeta{Commit: commit, Kernel: kver, RootfsUUID: rootfsUUID, ManifestSHA256: manifestSHA256}, nil
}

// rootPartitionSectors returns the size of the root partition in sectors
// for a disk of diskGiB GiB.
func rootPartitionSectors(diskGiB int64) uint64 {
	total := uint64(diskGiB) * 1024 * 1024 * 1024 / 512
	return total - rootStartSector - gptBackupSectors
}

// The repository config for a booted system. The container-embedded
// repositories use mode=bare-split-xattrs, and libostree only permits
// content-object writes for bare repositories without an experimental
// environment variable. A system repository in bare-split-xattrs mode
// therefore breaks bootc switch and bootc upgrade. The .file objects are
// identical in both modes; only this config differs. The sysroot keys
// shape what libostree writes at deployment time: bootloader=none stops
// it from running grub2-mkconfig on a composefs root (it cannot probe
// one and aborts the deploy mid-way), and bootprefix=true makes the
// BLS entries it stages carry the /boot prefix — the form GRUB needs
// when it reads from the root filesystem, which is this disk's
// layout. bootc install itself sets this key for exactly this case:
// installs to systems without a separate /boot partition.
const bareRepoConfig = "[core]\nrepo_version=1\nmode=bare\n\n[sysroot]\nbootloader=none\nbootprefix=true\n"

// stageRepositoryFromLayers streams every layer and emits the
// sysroot/ostree/repo subtree into the tree, preserving modes and
// ownership. Only the repository is staged; anything else under
// sysroot/ostree (e.g. deployments in composefs-backed inputs) is
// ignored. It also reports, per layer, the .file object checksums it
// kept (the chunk-layer content, for the blob refs) and whether the
// layer carried the commit object (the commit layer).
func stageRepositoryFromLayers(tree *stage.Tree, layers []string, keep map[string]bool) ([][]string, []bool, error) {
	shardDirs := map[string]bool{}
	layerObjects := make([][]string, len(layers))
	layerHasCommit := make([]bool, len(layers))
	for i, layerPath := range layers {
		objs, hasCommit, err := stageRepoFromLayer(tree, layerPath, keep, shardDirs)
		if err != nil {
			return nil, nil, fmt.Errorf("layer %d: %w", i, err)
		}
		layerObjects[i] = objs
		layerHasCommit[i] = hasCommit
	}
	// Drop shard directories that ended up empty after pruning.
	dirs := make([]string, 0, len(shardDirs))
	for d := range shardDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = tree.Delete(dirs[i]) // not empty or missing is fine
	}
	// The layers carry the container-embedded config, which names
	// bare-split-xattrs. Replace it with the booted-system config.
	if err := tree.UpsertFile("/ostree/repo/config", []byte(bareRepoConfig), 0o644, 0, 0, nil, ""); err != nil {
		return nil, nil, fmt.Errorf("write the repository config: %w", err)
	}
	return layerObjects, layerHasCommit, nil
}

// stageChunkLayerRefs pre-stages the ostree-rs-ext object-set commits
// for the image's chunk layers, with the blob ref for each. A real
// import writes these when it fetches a chunk layer; the tool reads
// the chunks from the image layers directly, so it writes them itself.
// With the refs in place, a bootc upgrade skips every chunk whose
// digest it already knows: "layers already present".
//
// The commit shape mirrors Importer::finish_import_object_set exactly:
// a flat tree with one file per content object, named by the object's
// own checksum; the default dirmeta (root:root, 0755, no xattrs); no
// parent, subject, body or metadata; timestamp zero. The merge never
// reads the tree of a cached chunk — it only resolves the ref — but
// the exact shape keeps any future consumer correct.
//
// The commit layer itself (the one carrying the .commit object) gets
// no chunk ref: its blob ref already points at the container commit.
func stageChunkLayerRefs(tree *stage.Tree, manifestJSON []byte, layerObjects [][]string, layerHasCommit []bool) error {
	var mf struct {
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(manifestJSON, &mf); err != nil {
		return fmt.Errorf("parse the manifest for chunk refs: %w", err)
	}
	for i, objects := range layerObjects {
		if layerHasCommit[i] || len(objects) == 0 || i >= len(mf.Layers) {
			continue
		}
		sort.Strings(objects)
		uniq := objects[:0]
		for j, h := range objects {
			if j == 0 || h != objects[j-1] {
				uniq = append(uniq, h)
			}
		}
		files := make([]ostree.SynthFileEntry, len(uniq))
		for j, h := range uniq {
			files[j] = ostree.SynthFileEntry{Name: h, Checksum: h}
		}
		dirmeta := ostree.SynthDirMeta(0, 0, 0o40755, nil)
		dirtree := ostree.SynthDirTree(files, nil)
		commit, err := ostree.SynthCommit(ostree.SynthCommitInput{
			Timestamp:    0,
			TreeChecksum: sha256Hex(dirtree),
			MetaChecksum: sha256Hex(dirmeta),
		})
		if err != nil {
			return fmt.Errorf("synthesize the chunk commit for layer %d: %w", i, err)
		}
		commitHash := sha256Hex(commit)
		for _, o := range []struct {
			ext  string
			data []byte
			hash string
		}{
			{".dirmeta", dirmeta, sha256Hex(dirmeta)},
			{".dirtree", dirtree, sha256Hex(dirtree)},
			{".commit", commit, commitHash},
		} {
			p := "/ostree/repo/objects/" + o.hash[:2] + "/" + o.hash[2:] + o.ext
			if err := tree.UpsertFile(p, o.data, 0o644, 0, 0, nil, o.hash); err != nil {
				return fmt.Errorf("stage the chunk %s object: %w", o.ext, err)
			}
		}
		ref, err := escapeForRef(mf.Layers[i].Digest)
		if err != nil {
			return err
		}
		p := "/ostree/repo/refs/heads/ostree/container/blob/" + ref
		if err := tree.UpsertFile(p, []byte(commitHash+"\n"), 0o644, 0, 0, nil, ""); err != nil {
			return fmt.Errorf("write the chunk blob ref: %w", err)
		}
	}
	return nil
}

// sha256Hex returns the hex SHA-256 of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isRepoShardDir(p string) bool {
	rest, ok := strings.CutPrefix(p, "/ostree/repo/objects/")
	return ok && rest != "" && !strings.Contains(rest, "/")
}

func stageRepoFromLayer(tree *stage.Tree, path string, keep map[string]bool, shardDirs map[string]bool) ([]string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	r := io.Reader(f)
	magic := make([]byte, 2)
	if _, err := io.ReadFull(f, magic); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, false, err
		}
		gzr, err := gzip.NewReader(f)
		if err != nil {
			return nil, false, err
		}
		defer gzr.Close()
		r = gzr
	} else {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, false, err
		}
	}

	var objects []string
	hasCommit := false
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return objects, hasCommit, nil
		}
		if err != nil {
			return nil, false, err
		}
		if hdr == nil {
			continue
		}
		// The destination path inside the repository is derived from the
		// tar entry name and must stay under the repository root. (The
		// symlink target, by contrast, is pure data — the object store
		// records the symlink's contents, not a traversal instruction.)
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		rest, ok := strings.CutPrefix(clean, "sysroot/ostree/repo/")
		if !ok {
			continue
		}
		rest = strings.TrimPrefix(rest, "/")
		if rest == "" || strings.HasPrefix(rest, "..") || strings.Contains(rest, "/../") || strings.HasPrefix(rest, "/") {
			return nil, false, fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		dst := "/ostree/repo/" + rest
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := tree.UpsertDirectory(dst, uint32(hdr.Mode)&0o7777, int(hdr.Uid), int(hdr.Gid), nil); err != nil {
				return nil, false, err
			}
			if isRepoShardDir(dst) {
				shardDirs[dst] = true
			}
		case tar.TypeReg, tar.TypeRegA:
			// The .file-xattrs-link objects are the container-embedded
			// format. The repository is mode=bare, so they never ship.
			if strings.HasSuffix(dst, ".file-xattrs-link") {
				continue
			}
			h := objectHashFromPath(dst)
			if h != "" && !keep[h] {
				continue // unreachable object; the closure keeps the payload
			}
			if strings.HasSuffix(dst, ".commit") {
				hasCommit = true
			}
			if strings.HasSuffix(dst, ".file") && h != "" && keep[h] {
				// The chunk content, for the blob refs.
				objects = append(objects, h)
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				return nil, false, fmt.Errorf("read %s: %w", hdr.Name, err)
			}
			if err := tree.UpsertFile(dst, data, uint32(hdr.Mode)&0o7777, int(hdr.Uid), int(hdr.Gid), nil, h); err != nil {
				return nil, false, err
			}
		case tar.TypeSymlink:
			if h := objectHashFromPath(dst); h != "" && !keep[h] {
				continue // unreachable object
			}
			if strings.HasSuffix(dst, ".file") && objectHashFromPath(dst) != "" && keep[objectHashFromPath(dst)] {
				objects = append(objects, objectHashFromPath(dst))
			}
			if err := tree.UpsertSymlink(dst, filepath.ToSlash(hdr.Linkname), int(hdr.Uid), int(hdr.Gid), nil, objectHashFromPath(dst)); err != nil {
				return nil, false, err
			}
		default:
			// Device nodes etc. are not expected in the repository subtree.
			continue
		}
	}
}

// objectHashFromPath returns the 64-hex object hash if path looks like a
// repository object path, else "".
func objectHashFromPath(p string) string {
	const prefix = "/ostree/repo/objects/"
	rest, ok := strings.CutPrefix(p, prefix)
	if !ok {
		return ""
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return ""
	}
	name := parts[1]
	dot := strings.LastIndex(name, ".")
	if dot < 0 {
		return ""
	}
	ext := name[dot:]
	switch ext {
	case ".file", ".file-xattrs-link", ".dirtree", ".dirmeta", ".commit":
	default:
		return ""
	}
	shard, base := parts[0], name[:dot]
	hash := shard + base
	if len(hash) != 64 {
		return ""
	}
	for _, c := range hash {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return hash
}

// attachRepoObjectXattrs attaches the .file-xattrs-link xattrs recorded
// for repository objects to the staged object files: the repository is
// mode=bare, so a file object IS the metadata store, and its xattrs must
// sit on the object as real filesystem attributes. The
// .file-xattrs-link objects themselves never enter the tree; the suffix
// check stays as a guard.
func attachRepoObjectXattrs(tree *stage.Tree, store *ostree.ObjectStore) error {
	for _, p := range tree.Paths() {
		hash := objectHashFromPath(p)
		if hash == "" {
			continue
		}
		if strings.HasSuffix(p, ".file-xattrs-link") {
			continue
		}
		link := store.XattrsMap[hash]
		if link == nil {
			continue
		}
		xa, err := xattrsOfLink(store, link)
		if err != nil {
			return err
		}
		if len(xa) == 0 {
			continue
		}
		n, ok := tree.Node(p)
		if !ok {
			continue
		}
		// Repo object files may be regular files or symlinks (symlink
		// targets are stored as symlink objects); both carry the
		// committed contexts. Directories keep the static shard labels.
		if n.Type == stage.TypeDirectory {
			continue
		}
		n.Xattrs = xa
	}
	return nil
}

// espFilesFromTree collects the EFI payload files from the deployment's
// /usr/lib/efi trees, keyed by their path relative to the FAT root
// (e.g. "EFI/BOOT/BOOTAA64.EFI").
func espFilesFromTree(tree *stage.Tree, deployPrefix string) map[string][]byte {
	efiRoot := deployPrefix + "/usr/lib/efi"
	files := map[string][]byte{}
	for _, p := range tree.Paths() {
		if !strings.HasPrefix(p, efiRoot+"/") {
			continue
		}
		n, ok := tree.Node(p)
		if !ok || n.Type != stage.TypeFile {
			continue
		}
		rel := strings.TrimPrefix(p, efiRoot+"/")
		parts := strings.Split(rel, "/")
		efiIdx := -1
		for i, part := range parts {
			if part == "EFI" {
				efiIdx = i
				break
			}
		}
		if efiIdx < 0 {
			continue
		}
		base := parts[len(parts)-1]
		if strings.HasPrefix(base, ".") {
			continue
		}
		dest := strings.Join(parts[efiIdx:], "/")
		files[dest] = n.Content
	}
	return files
}

// moduleVersionsFromTree lists the module directories under path, sorted.
func moduleVersionsFromTree(tree *stage.Tree, path string) ([]string, error) {
	prefix := strings.TrimSuffix(path, "/") + "/"
	mods := map[string]bool{}
	for _, p := range tree.Paths() {
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		rest := strings.TrimPrefix(p, prefix)
		if rest == "" || strings.Contains(rest, "/") {
			continue
		}
		n, ok := tree.Node(p)
		if !ok || n.Type != stage.TypeDirectory {
			continue
		}
		mods[rest] = true
	}
	if len(mods) == 0 {
		return nil, fmt.Errorf("no kernel modules found at %s", path)
	}
	kvs := make([]string, 0, len(mods))
	for k := range mods {
		kvs = append(kvs, k)
	}
	sort.Strings(kvs)
	return kvs, nil
}

// syncKernelToTree copies the kernel, initramfs, .hmac and dtb from the
// deployment's /usr/lib/modules/<kver> to /boot/ostree/default-<commit>.
func syncKernelToTree(tree *stage.Tree, deployPrefix, kver, commit string) error {
	modDir := deployPrefix + "/usr/lib/modules/" + kver
	bootDir := "/boot/ostree/default-" + commit
	for _, item := range []struct{ src, dst string }{
		{"vmlinuz", "vmlinuz-" + kver},
		{"initramfs.img", "initramfs-" + kver + ".img"},
		{".vmlinuz.hmac", ".vmlinuz-" + kver + ".hmac"},
	} {
		n, ok := tree.Node(modDir + "/" + item.src)
		if !ok {
			continue
		}
		if err := tree.AddFile(bootDir+"/"+item.dst, n.Content, 0o644, 0, 0, n.Xattrs, n.ObjectHash); err != nil {
			return err
		}
	}
	// dtb is a directory tree.
	if tree.Has(modDir + "/dtb") {
		if err := tree.CloneSubtree(modDir+"/dtb", bootDir+"/dtb"); err != nil {
			return err
		}
	}
	return nil
}

// blsOptions renders the kernel arguments of the BLS entry. x86_64 images
// get a serial console: arm64 hands the kernel a console through the device
// tree's stdout-path, but an x86_64 kernel without console= arguments
// prints only to the VGA text console, so a headless machine (QEMU
// -nographic, a cloud instance, a serial console) shows nothing after
// GRUB. The pair mirrors the Fedora cloud-image convention: copy
// everything to tty0 and make the serial port the primary console. tty0
// exists on every x86_64 machine, so a machine without a serial port
// keeps a working console.
func blsOptions(uuid, commit, arch, kver string) string {
	options := fmt.Sprintf("root=UUID=%s rw ostree=/ostree/boot.0/default/%s/0", uuid, commit)
	if arch == "amd64" || strings.HasSuffix(kver, ".x86_64") {
		options += " console=tty0 console=ttyS0,115200n8"
	}
	return options
}

// writeLoaderEntriesTree writes the BLS entry, grub2 configuration and the
// loader symlink into the tree.
func writeLoaderEntriesTree(tree *stage.Tree, deployPrefix, commit, kver, uuid, arch string) error {
	loader := "/boot/loader.0"
	entries := loader + "/entries"
	if err := tree.AddDirectory(entries, 0o755, 0, 0, nil); err != nil {
		return err
	}
	if err := tree.AddSymlink("/boot/loader", "loader.0", 0, 0, nil, ""); err != nil {
		return err
	}
	if err := tree.AddDirectory("/boot/efi", 0o755, 0, 0, nil); err != nil {
		return err
	}

	osRelease, ok := tree.Node(deployPrefix + "/usr/lib/os-release")
	if !ok {
		return fmt.Errorf("image has no /usr/lib/os-release at %s", deployPrefix)
	}
	pretty := prettyNameFromOSRelease(string(osRelease.Content))

	kVmlinuz := "/boot/ostree/default-" + commit + "/vmlinuz-" + kver
	if !tree.Has(kVmlinuz) {
		return fmt.Errorf("expected kernel at %s", kVmlinuz)
	}
	kInitramfs := "/boot/ostree/default-" + commit + "/initramfs-" + kver + ".img"
	if !tree.Has(kInitramfs) {
		return fmt.Errorf("expected initramfs at %s", kInitramfs)
	}

	bls := fmt.Sprintf("title %s (ostree:0)\nversion 0\noptions %s\nlinux /boot/ostree/default-%s/vmlinuz-%s\ninitrd %s\n",
		pretty, blsOptions(uuid, commit, arch, kver), commit, kver, kInitramfs)
	if tree.Has("/boot/ostree/default-" + commit + "/dtb") {
		bls += "fdtdir /boot/ostree/default-" + commit + "/dtb\n"
	}
	if err := tree.AddFile(entries+"/ostree-0.conf", []byte(bls), 0o644, 0, 0, nil, ""); err != nil {
		return err
	}

	if err := tree.AddDirectory("/boot/grub2", 0o755, 0, 0, nil); err != nil {
		return err
	}
	if err := tree.AddFile("/boot/grub2/grub.cfg", []byte(grubCfg), 0o600, 0, 0, nil, ""); err != nil {
		return err
	}
	if err := tree.AddFile("/boot/grub2/bootuuid.cfg", []byte(fmt.Sprintf("set BOOT_UUID=%q\n", uuid)), 0o600, 0, 0, nil, ""); err != nil {
		return err
	}
	return tree.AddFile("/boot/grub2/grubenv", grubenvBytes(), 0o600, 0, 0, nil, "")
}

// writeBootSymlinksTree creates the OSTree boot symlinks in the tree.
func writeBootSymlinksTree(tree *stage.Tree, commit string) error {
	dir := "/ostree/boot.0.1/default/" + commit
	if err := tree.AddDirectory(dir, 0o755, 0, 0, nil); err != nil {
		return err
	}
	rel := "../../../deploy/default/deploy/" + commit + ".0"
	if err := tree.AddSymlink(dir+"/0", rel, 0, 0, nil, ""); err != nil {
		return err
	}
	return tree.AddSymlink("/ostree/boot.0", "boot.0.1", 0, 0, nil, "")
}

// writeAlephJSONTree records the deployment metadata for the bootc tooling.
func writeAlephJSONTree(tree *stage.Tree, manifestSHA256, imageRef, kver string, labels map[string]string) error {
	blob, err := json.Marshal(map[string]interface{}{
		"digest":       digestString(manifestSHA256),
		"image":        imageRef,
		"kernel":       kver,
		"labels":       labels,
		"selinux":      "enabled",
		"target-image": imageRef,
		"timestamp":    nil,
		"version":      labels["org.opencontainers.image.version"],
	})
	if err != nil {
		return err
	}
	return tree.AddFile("/.bootc-aleph.json", blob, 0o644, 0, 0, nil, "")
}

// writeBootcStorageSkeletonTree creates the bootc storage skeleton in the
// tree.
func writeBootcStorageSkeletonTree(tree *stage.Tree) error {
	base := "/ostree/bootc/storage"
	for _, d := range []string{"libpod", "volumes", "overlay", "overlay-images", "overlay-containers", "overlay-layers", "tmp"} {
		if err := tree.AddDirectory(base+"/"+d, 0o755, 0, 0, nil); err != nil {
			return err
		}
	}
	return tree.AddFile(base+"/.bootc_labeled", nil, 0o644, 0, 0, nil, "")
}

// applySysrootLabels applies the static SELinux labels for the packed
// sysroot skeleton (the deployment and repository xattrs were attached
// during checkout and extraction). Paths that do not exist are skipped
// (with a count in the log), mirroring the mke2fs/debugfs behavior which
// could not label empty shard directories either.
func applySysrootLabels(tree *stage.Tree, commit string, logf func(string, ...interface{})) error {
	apply := func(paths []string, value string) int {
		skipped := 0
		for _, p := range paths {
			n, ok := tree.Node(p)
			if !ok {
				skipped++
				continue
			}
			if n.Xattrs == nil {
				n.Xattrs = map[string][]byte{}
			}
			n.Xattrs["security.selinux"] = []byte(value + "\x00")
		}
		return skipped
	}
	skipped := 0
	skipped += apply([]string{"/", "/.bootc-aleph.json"}, "system_u:object_r:root_t:s0")
	skipped += apply([]string{
		"/boot", "/boot/efi", "/boot/loader", "/boot/loader.0",
		"/boot/loader.0/entries",
		"/boot/loader.0/entries/ostree-0.conf",
		"/boot/ostree", "/boot/ostree/default-" + commit,
		"/boot/grub2", "/boot/grub2/grub.cfg", "/boot/grub2/bootuuid.cfg", "/boot/grub2/grubenv",
	}, "system_u:object_r:boot_t:s0")
	skipped += apply([]string{
		"/ostree", "/ostree/boot.0", "/ostree/boot.0.1",
		"/ostree/boot.0.1/default", "/ostree/boot.0.1/default/" + commit,
		"/ostree/deploy", "/ostree/deploy/default", "/ostree/deploy/default/deploy",
		"/ostree/deploy/default/backing", "/ostree/bootc",
	}, "system_u:object_r:usr_t:s0")
	skipped += apply([]string{"/ostree/boot.0.1/default/" + commit + "/0"}, "system_u:object_r:root_t:s0")
	skipped += apply([]string{"/ostree/deploy/default/var"}, "system_u:object_r:var_t:s0")
	skipped += apply([]string{"/ostree/deploy/default/deploy/" + commit + ".0.origin"}, "system_u:object_r:system_conf_t:s0")

	// Repository static directories and shard directories.
	repo := "/ostree/repo"
	repoLabels := []string{
		"", "/tmp", "/extensions", "/state", "/refs", "/refs/heads", "/refs/mirrors",
		"/refs/remotes", "/objects", "/refs/heads/default", "/config",
	}
	for _, d := range repoLabels {
		skipped += apply([]string{repo + d}, "system_u:object_r:system_conf_t:s0")
	}
	for i := 0; i < 256; i++ {
		skipped += apply([]string{fmt.Sprintf("%s/objects/%02x", repo, i)}, "system_u:object_r:system_conf_t:s0")
	}

	// Repository metadata objects (.dirtree/.dirmeta/.commit) carry the
	// static repo label, matching the reference image. File payload
	// objects keep their committed contexts (set at staging time). The
	// .file-xattrs-link objects never enter the tree: the repository is
	// mode=bare, so they do not ship.
	for _, p := range tree.Paths() {
		rest, ok := strings.CutPrefix(p, repo+"/objects/")
		if !ok {
			continue
		}
		slash := strings.Index(rest, "/")
		if slash < 0 {
			continue
		}
		ext := filepath.Ext(rest[slash:])
		switch ext {
		case ".dirtree", ".dirmeta", ".commit":
			n, ok := tree.Node(p)
			if !ok {
				continue
			}
			if n.Xattrs == nil {
				n.Xattrs = map[string][]byte{}
			}
			if _, ok := n.Xattrs["security.selinux"]; ok {
				continue
			}
			n.Xattrs["security.selinux"] = []byte("system_u:object_r:system_conf_t:s0\x00")
		}
	}

	// Bootc storage skeleton.
	storage := "/ostree/bootc/storage"
	containerVarLib := "system_u:object_r:container_var_lib_t:s0"
	containerRO := "system_u:object_r:container_ro_file_t:s0"
	for _, d := range []string{"", "/libpod", "/volumes", "/overlay-containers", "/.bootc_labeled"} {
		skipped += apply([]string{storage + d}, containerVarLib)
	}
	for _, d := range []string{"/overlay", "/overlay-images", "/overlay-layers"} {
		skipped += apply([]string{storage + d}, containerRO)
	}

	if skipped > 0 {
		logf("sysroot labels: %d paths did not exist in the tree (skipped)", skipped)
	}
	return nil
}

// treeToFileEntries converts the staged tree into the writer's entry map.
func treeToFileEntries(tree *stage.Tree) map[string]*disk.FileEntry {
	files := make(map[string]*disk.FileEntry, tree.Len())
	for _, p := range tree.Paths() {
		n, _ := tree.Node(p)
		switch n.Type {
		case stage.TypeDirectory:
			files[p] = &disk.FileEntry{IsDir: true, Mode: n.Mode, UID: n.UID, GID: n.GID, Xattrs: n.Xattrs}
		case stage.TypeFile:
			files[p] = &disk.FileEntry{Data: n.Content, Mode: n.Mode, UID: n.UID, GID: n.GID, Xattrs: n.Xattrs}
		case stage.TypeSymlink:
			files[p] = &disk.FileEntry{SymlinkTarget: n.Target, Mode: n.Mode, UID: n.UID, GID: n.GID, Xattrs: n.Xattrs}
		}
	}
	return files
}

// countXattrs counts the staged extended attributes across all files.
func countXattrs(files map[string]*disk.FileEntry) int {
	n := 0
	for _, e := range files {
		n += len(e.Xattrs)
	}
	return n
}

func digestString(d string) string {
	if d == "" {
		return ""
	}
	return "sha256:" + d
}

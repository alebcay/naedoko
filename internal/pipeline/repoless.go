package pipeline

// Phase 8d: the repo-less path. A bootc container image that ships no
// OSTree repository (ucore and other layered CoreOS derivatives) becomes
// a bootable disk by synthesizing the repository from the flattened
// container filesystem and then entering the unchanged repo-backed
// pipeline.
//
// This file implements the bootc commit-tree semantics, verified against
// the ostree-rs-ext tar importer (lib/src/tar/write.rs,
// normalize_validate_path) and the reference fedora-bootc commit:
//
//   - the container /etc becomes the commit's usr/etc (remap_etc_path);
//     the deployment /etc is then seeded from it by the existing
//     pipeline step, so the container /etc IS the deployment /etc,
//   - children of the runtime toplevels run, tmp, proc, sys, dev
//     (EXCLUDED_TOPLEVEL_PATHS) are dropped; the toplevel directories
//     themselves stay,
//   - everything else is committed unchanged (usr, var, boot, the
//     dangling ostree -> sysroot/ostree symlink, ...); the reference
//     commit root has exactly this shape (no etc, usr/etc present,
//     empty run/tmp/proc/sys/dev).
//
// Determinism: the synthesized commit carries timestamp 0 and sorted
// children, so the same image always produces the same commit checksum.

import (
	"fmt"

	"github.com/bootc-qcow2-builder/internal/containerfs"
	"github.com/bootc-qcow2-builder/internal/ostree"
	"github.com/bootc-qcow2-builder/internal/selinux"
	"github.com/bootc-qcow2-builder/internal/stage"
)

// repolessExcludedToplevels are the runtime toplevels whose children the
// commit drops (ostree-rs-ext EXCLUDED_TOPLEVEL_PATHS; the toplevel
// directories themselves stay in the commit, like the reference).
var repolessExcludedToplevels = []string{"run", "tmp", "proc", "sys", "dev"}

// buildRepolessStore runs the repo-less pipeline front end: flatten the
// container filesystem (8a), label it with the image's own SELinux
// policy (8b), apply the bootc commit-tree semantics (8d), synthesize
// the OSTree objects (8c) and return the repository both as the
// synthesized form (for staging) and as an ObjectStore (for the
// unchanged checkout/reachability/xattrs code paths).
func buildRepolessStore(layers []string, cm repolessCommitMeta, logf func(string, ...interface{})) (*ostree.SynthRepo, *ostree.ObjectStore, error) {
	flat, stats, err := containerfs.FlattenWithStats(layers)
	if err != nil {
		return nil, nil, fmt.Errorf("flatten container filesystem: %w", err)
	}
	logf("flattened container filesystem: %d layers, %d directories, %d files, %d symlinks, %d hardlinks",
		stats.Layers, stats.Directories, stats.Files, stats.Symlinks, stats.Hardlinks)

	if err := injectRepolessFstab(flat, logf); err != nil {
		return nil, nil, err
	}
	if err := labelRepolessTree(flat, logf); err != nil {
		return nil, nil, err
	}
	if err := repolessCommitTree(flat, logf); err != nil {
		return nil, nil, err
	}

	// Commit metadata mirroring what real bootc commits carry. The
	// timestamp must be nonzero: rpmostreed-deployment-utils.cxx only
	// exposes the "timestamp" key when ostree_commit_get_timestamp()
	// > 0, and rpm-ostree status aborts on its absence. The
	// manifest-digest and image-config keys are what ostree-rs-ext
	// stamps on merge commits; bootc status fails with
	// "Missing ostree.manifest-digest metadata on merge commit"
	// without the digest.
	metadata := make([]ostree.SynthMetaEntry, 0, 4)
	if cm.Version != "" {
		metadata = append(metadata, ostree.SynthMetaEntry{
			Key:   "version",
			Value: ostree.SynthMetaValue{Type: "s", Str: cm.Version},
		})
	}
	metadata = append(metadata, ostree.SynthMetaEntry{
		Key:   "ostree.bootable",
		Value: ostree.SynthMetaValue{Type: "b", Bool: true},
	})
	if cm.ManifestDigest != "" {
		metadata = append(metadata, ostree.SynthMetaEntry{
			Key:   "ostree.manifest-digest",
			Value: ostree.SynthMetaValue{Type: "s", Str: cm.ManifestDigest},
		})
	}
	if cm.ManifestJSON != "" {
		metadata = append(metadata, ostree.SynthMetaEntry{
			Key:   "ostree.manifest",
			Value: ostree.SynthMetaValue{Type: "s", Str: cm.ManifestJSON},
		})
	}
	if cm.ImageConfig != "" {
		metadata = append(metadata, ostree.SynthMetaEntry{
			Key:   "ostree.container.image-config",
			Value: ostree.SynthMetaValue{Type: "s", Str: cm.ImageConfig},
		})
	}
	repo, err := ostree.SynthesizeRepo(flat, ostree.SynthOptions{
		Subject:   "bootc-qcow2-builder synthesized deployment",
		Timestamp: cm.Timestamp,
		Metadata:  metadata,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("synthesize OSTree repository: %w", err)
	}
	logf("synthesized commit %s (%d objects)", repo.Commit, len(repo.Objects))
	return repo, ostree.StoreFromSynthRepo(repo), nil
}

// repolessCoreOSBootMountGenerator is the generator the Fedora CoreOS
// family ships to mount a boot partition labeled "boot" at /boot. It is
// also used relative to a deployment root to test the checked-out tree.
const repolessCoreOSBootMountGenerator = "/usr/lib/systemd/system-generators/coreos-boot-mount-generator"

// injectRepolessFstab writes the /etc/fstab opt-out for images that
// carry coreos-boot-mount-generator. That generator expects a boot
// partition labeled "boot" (the Fedora CoreOS disk layout); this tool
// puts /boot on the root filesystem (like bootc install to-disk). On
// such a layout the CoreOS generator creates a boot.mount unit that
// collides with ostree-system-generator's own boot.mount — the EEXIST
// aborts the ostree generator, var.mount is never generated and /var
// stays read-only, breaking logind, dbus and everything under /var.
// The documented opt-out (ostree-impl-system-generator.c,
// boot_mount_generator) is an /etc/fstab entry for /boot: it makes the
// CoreOS generator exit early (no boot.mount, no 90-second device
// wait).
//
// The entry binds /sysroot/boot onto /boot — the same mount
// ostree-system-generator would create itself (What=/sysroot/boot,
// Options=bind) — so the unit the ostree units pull in via
// RequiresMountsFor=/boot mounts successfully instead of failing, and
// the content is unchanged (it is the same directory either way).
// Referencing the root device would fail: util-linux refuses to mount
// a device that is already mounted on /sysroot. The entry carries no
// UUID, keeping the synthesized commit deterministic.
//
// The generator conflict is not fully resolved by the fstab: systemd
// runs generators in parallel, so ostree-system-generator may still
// lose the boot.mount race and abort (EEXIST) before generating
// var.mount — leaving /var read-only. A var.mount unit mirroring the
// generator's own output is therefore shipped in the deployment as
// well; when the generator survives, its /run unit takes precedence
// with identical content, and when it aborts, the shipped unit mounts
// /var anyway.
func injectRepolessFstab(tree *stage.Tree, logf func(string, ...interface{})) error {
	if !tree.Has(repolessCoreOSBootMountGenerator) {
		return nil // plain bootc layout: faithful to bootc install to-disk
	}
	if tree.Has("/etc/fstab") {
		logf("image carries its own /etc/fstab; the coreos-boot-mount-generator opt-out is not injected")
		return nil
	}
	entry := "/sysroot/boot /boot none ro,bind 0 0\n"
	if err := tree.AddFile("/etc/fstab", []byte(entry), 0o644, 0, 0, nil, ""); err != nil {
		return fmt.Errorf("write /etc/fstab opt-out: %w", err)
	}
	unit := `##
# Shipped by bootc-qcow2-builder (mirrors ostree-system-generator's own
# var.mount; see ostree-impl-system-generator.c). Images that carry
# coreos-boot-mount-generator make the generator's boot.mount race
# nondeterministic; this unit keeps /var mounted even when the
# generator aborts.
##

[Unit]
Documentation=man:ostree(1)
DefaultDependencies=no
ConditionKernelCommandLine=!systemd.volatile
After=local-fs-pre.target sysroot.mount
Before=local-fs.target

[Mount]
Where=/var
What=/sysroot/ostree/deploy/default/var
Options=bind,slave,shared
`
	if err := tree.AddFile("/usr/lib/systemd/system/var.mount", []byte(unit), 0o644, 0, 0, nil, ""); err != nil {
		return fmt.Errorf("write var.mount: %w", err)
	}
	if err := tree.AddDirectory("/usr/lib/systemd/system/local-fs.target.requires", 0o755, 0, 0, nil); err != nil {
		return fmt.Errorf("write local-fs.target.requires: %w", err)
	}
	if err := tree.AddSymlink("/usr/lib/systemd/system/local-fs.target.requires/var.mount", "../var.mount", 0, 0, nil, ""); err != nil {
		return fmt.Errorf("write var.mount requires symlink: %w", err)
	}
	logf("image carries coreos-boot-mount-generator; wrote the /boot bind fstab opt-out and a var.mount unit")
	return nil
}

// labelRepolessTree assigns security.selinux xattrs from the image's own
// policy, exactly as bootc does at install time: contexts are looked up
// on the container paths (kind-aware) before the /etc -> usr/etc remap,
// so the committed labels match the reference repositories (labels are
// computed at /etc paths and move with the remap).
func labelRepolessTree(tree *stage.Tree, logf func(string, ...interface{})) error {
	policy := func(name string) []byte {
		n, ok := tree.Node("/etc/selinux/targeted/contexts/files/" + name)
		if !ok || n.Type != stage.TypeFile {
			return nil
		}
		return n.Content
	}
	fcontexts := policy("file_contexts")
	if len(fcontexts) == 0 {
		return fmt.Errorf("repo-less bootc image carries no SELinux policy (etc/selinux/targeted/contexts/files/file_contexts not found); " +
			"the deployment cannot be labeled for an enforcing system")
	}
	labeler, err := selinux.NewLabeler(
		fcontexts,
		policy("file_contexts.homedirs"),
		policy("file_contexts.local"),
		policy("file_contexts.subs"),
		policy("file_contexts.subs_dist"))
	if err != nil {
		return fmt.Errorf("load the image's SELinux policy: %w", err)
	}
	labeled, unlabeled := 0, 0
	for _, p := range tree.Paths() {
		n, _ := tree.Node(p)
		kind := selinux.KindReg
		switch n.Type {
		case stage.TypeDirectory:
			kind = selinux.KindDir
		case stage.TypeSymlink:
			kind = selinux.KindLnk
		}
		ctx, ok, err := labeler.Lookup(p, kind)
		if err != nil {
			return fmt.Errorf("SELinux lookup for %s: %w", p, err)
		}
		if !ok {
			unlabeled++
			continue
		}
		if n.Xattrs == nil {
			n.Xattrs = map[string][]byte{}
		}
		n.Xattrs["security.selinux"] = append([]byte(ctx), 0)
		labeled++
	}
	logf("labeled %d nodes with the image's own policy (%d without a match)", labeled, unlabeled)
	return nil
}

// repolessCommitTree applies the bootc commit-tree semantics to the
// flattened (and labeled) container tree, in place:
//
//   - /etc moves to /usr/etc,
//   - children of the runtime toplevels are dropped (the toplevel
//     directories stay),
//   - everything else is unchanged.
func repolessCommitTree(tree *stage.Tree, logf func(string, ...interface{})) error {
	// /etc -> /usr/etc. A container that already carries /usr/etc (an
	// rpm-ostree-style layout) needs no remap; carrying both is an
	// ambiguous layout no known image has — fail loudly instead of
	// guessing which one wins.
	switch {
	case tree.Has("/etc") && tree.Has("/usr/etc"):
		return fmt.Errorf("image carries both /etc and /usr/etc; cannot decide which is the deployment configuration")
	case tree.Has("/etc"):
		n, _ := tree.Node("/etc")
		if n.Type != stage.TypeDirectory {
			return fmt.Errorf("/etc is not a directory")
		}
		if err := tree.MoveSubtree("/etc", "/usr/etc"); err != nil {
			return fmt.Errorf("remap /etc to /usr/etc: %w", err)
		}
		// MoveSubtree re-keys the children and re-creates the root at
		// the destination, but leaves the source root behind.
		tree.Remove("/etc")
		logf("commit tree: container /etc remapped to usr/etc (bootc semantics)")
	}
	if !tree.Has("/usr/etc") {
		return fmt.Errorf("image has neither /etc nor /usr/etc; there is no deployment configuration to seed /etc from")
	}

	for _, name := range repolessExcludedToplevels {
		p := "/" + name
		if !tree.Has(p) {
			continue
		}
		if n, _ := tree.Node(p); n.Type != stage.TypeDirectory {
			return fmt.Errorf("/%s is not a directory", name)
		}
		if dropped := tree.RemoveChildren(p); dropped > 0 {
			logf("commit tree: dropped %d children of /%s (runtime toplevel)", dropped, name)
		}
	}
	return nil
}

// stageSynthRepo stages the synthesized repository into the sysroot tree
// at /ostree/repo, mirroring stageRepositoryFromLayers: the object files
// (the .file-xattrs-link objects included — bootc switch reads them when
// it imports the image layers into this repository), the repository
// config, and the refs/tmp/extensions skeleton. Everything stays in
// memory: writing the objects to the host and re-reading them would fail
// on mode-0000 objects (/etc/shadow) under an unprivileged build user.
func stageSynthRepo(tree *stage.Tree, repo *ostree.SynthRepo, keep map[string]bool) error {
	if err := tree.AddDirectory("/ostree/repo/refs/heads", 0o755, 0, 0, nil); err != nil {
		return err
	}
	if err := tree.AddDirectory("/ostree/repo/refs/remotes", 0o755, 0, 0, nil); err != nil {
		return err
	}
	if err := tree.AddDirectory("/ostree/repo/tmp", 0o755, 0, 0, nil); err != nil {
		return err
	}
	if err := tree.AddDirectory("/ostree/repo/extensions", 0o755, 0, 0, nil); err != nil {
		return err
	}
	// The synthesized repository config is mode=bare; see bareRepoConfig.
	if err := tree.AddFile("/ostree/repo/config", []byte(bareRepoConfig), 0o644, 0, 0, nil, ""); err != nil {
		return err
	}
	// refs/heads/default is written later by the shared pipeline step
	// (like the repo-backed path, where the ref comes from the layers).

	// Object shard directories are created on demand by AddFile/
	// AddSymlink's ensureParents (mode 0755, root:root), exactly like
	// the repo-backed staging's shard directories.
	for _, o := range repo.Objects {
		if !keep[o.Name] {
			continue
		}
		dst := "/ostree/repo/objects/" + o.Name[:2] + "/" + o.Name[2:] + o.Type
		if o.IsSymlink {
			if err := tree.AddSymlink(dst, o.SymlinkTarget, o.UID, o.GID, nil, o.Name); err != nil {
				return err
			}
			continue
		}
		mode := o.Mode
		if !o.HasMode && mode == 0 {
			mode = 0o644 // metadata objects (.dirtree/.dirmeta/.commit/.file-xattrs-link)
		}
		// The .file-xattrs-link object shares its .file object's hash.
		// It must not join the checkout hardlink groups: its content is
		// the GVariant xattr serialization, not the payload, so it
		// never carries the ObjectHash.
		objHash := o.Name
		if o.Type == ".file-xattrs-link" {
			objHash = ""
		}
		if err := tree.AddFile(dst, o.Data, mode, o.UID, o.GID, nil, objHash); err != nil {
			return err
		}
	}
	return nil
}

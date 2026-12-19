package imagefixtures

// Synthetic repo-less bootc image fixtures (Phase 8d): a plain container
// filesystem — no OSTree repository anywhere — shaped like the real layered
// CoreOS derivatives (ucore and friends):
//
//   - usr/bin/bootc marker, full /usr tree with kernel modules and EFI
//     payloads,
//   - a container /etc that IS the deployment /etc (bootc semantics: the
//     pipeline remaps it to usr/etc in the synthesized commit and seeds the
//     deployment /etc from it),
//   - the image's own SELinux file_contexts under
//     etc/selinux/targeted/contexts/files,
//   - runtime toplevels (run, tmp, dev, proc, sys) with children that the
//     commit must drop, and the dangling ostree -> sysroot/ostree symlink
//     that resolves at boot when ostree-prepare-root binds the physical
//     root at the deployment's /sysroot.
//
// There is no /usr/etc: the synthesized commit creates it from /etc.

import (
	"archive/tar"
	"bytes"
	"sort"
	"testing"
)

// RepolessImage describes a synthetic repo-less bootc container image.
type RepolessImage struct {
	// Files is the container filesystem content. Paths are absolute
	// container paths (e.g. "/etc/hostname"); parent directories are
	// rendered implicitly and need no explicit entries.
	Files []SyntheticFile
	// ConfigLabels are the image config's labels. Real repo-less images
	// carry no ostree.* labels (ucore carries none), so the kernel version
	// is derived from the tree and the commit is the synthesized one.
	ConfigLabels map[string]string
	// CoreOSBootMountGenerator installs
	// usr/lib/systemd/system-generators/coreos-boot-mount-generator, like
	// the Fedora CoreOS family (ucore). Such images expect a boot
	// partition labeled "boot"; when /boot lives on the root filesystem
	// (this tool's layout, like bootc install to-disk), the build adds
	// the documented /etc/fstab opt-out that keeps both the CoreOS
	// generator and ostree-system-generator from racing over boot.mount
	// (which would abort the ostree generator and leave /var read-only).
	CoreOSBootMountGenerator bool
}

// RepolessKernelVersion is the kernel version in the default fixture.
const RepolessKernelVersion = "7.3.9-300.fc45.aarch64"

// RepolessFileContexts is the fixture's SELinux policy file: lines are
// ordered generic-first so that the last matching line is the most
// specific one (libselinux last-line-wins semantics).
const RepolessFileContexts = `/.* system_u:object_r:usr_t:s0
/usr/lib(/.*)? system_u:object_r:lib_t:s0
/usr/bin(/.*)? system_u:object_r:bin_t:s0
/etc(/.*)? system_u:object_r:etc_t:s0
/ -d system_u:object_r:root_t:s0
`

// DefaultRepolessImage returns the standard repo-less fixture: a
// synthetic Fedora-45-like bootc image without an OSTree repository.
func DefaultRepolessImage() *RepolessImage {
	kver := RepolessKernelVersion
	img := &RepolessImage{
		ConfigLabels: map[string]string{
			"containers.bootc":                 "1",
			"org.opencontainers.image.version": "45.test.1",
		},
	}
	add := func(f SyntheticFile) { img.Files = append(img.Files, f) }
	vmlinuz := []byte("synthetic-vmlinuz-\x7fELF")
	initramfs := []byte("synthetic-initramfs-0123456789abcdef")
	hmac := []byte("hmac-synthetic")

	add(SyntheticFile{Path: "/usr/bin/bootc", Content: []byte("synthetic-bootc\x7fELF"), Mode: 0o755})
	add(SyntheticFile{Path: "/usr/bin/bash", Content: []byte("synthetic-bash"), Mode: 0o4755, UID: 0, GID: 0})
	add(SyntheticFile{Path: "/usr/lib/os-release", Content: []byte("PRETTY_NAME=\"Synthetic Repoless Fedora 45 (Test)\"\n"), Mode: 0o644})
	add(SyntheticFile{Path: "/usr/lib/modules/" + kver + "/vmlinuz", Content: vmlinuz, Mode: 0o644})
	add(SyntheticFile{Path: "/usr/lib/modules/" + kver + "/initramfs.img", Content: initramfs, Mode: 0o644})
	add(SyntheticFile{Path: "/usr/lib/modules/" + kver + "/.vmlinuz.hmac", Content: hmac, Mode: 0o644})
	add(SyntheticFile{Path: "/usr/lib/efi/shim/15.7/EFI/BOOT/BOOTAA64.EFI", Content: []byte("synthetic-shim-efi"), Mode: 0o644})
	add(SyntheticFile{Path: "/usr/lib/efi/grub2/2.12/EFI/fedora/grubaa64.efi", Content: []byte("synthetic-grub-efi"), Mode: 0o644})

	// The container /etc: the deployment /etc (bootc semantics).
	add(SyntheticFile{Path: "/etc/hostname", Content: []byte("repoless\n"), Mode: 0o644})
	add(SyntheticFile{Path: "/etc/motd", Content: []byte("container /etc is the deployment /etc\n"), Mode: 0o644})
	add(SyntheticFile{Path: "/etc/selinux/targeted/contexts/files/file_contexts", Content: []byte(RepolessFileContexts), Mode: 0o644})

	// Stateroot var payload.
	add(SyntheticFile{Path: "/var/lib/dummy", Content: []byte("stateroot-marker\n"), Mode: 0o644})

	// Runtime toplevels: the commit must keep the directories but drop
	// every child (ostree-rs-ext EXCLUDED_TOPLEVEL_PATHS semantics).
	add(SyntheticFile{Path: "/run/child", Content: []byte("must-be-dropped\n"), Mode: 0o644})
	add(SyntheticFile{Path: "/tmp/child", Content: []byte("must-be-dropped\n"), Mode: 0o644})
	add(SyntheticFile{Path: "/dev/child", Content: []byte("must-be-dropped\n"), Mode: 0o644})
	add(SyntheticFile{Path: "/proc/child", Content: []byte("must-be-dropped\n"), Mode: 0o644})
	add(SyntheticFile{Path: "/sys/child", Content: []byte("must-be-dropped\n"), Mode: 0o644})

	// The dangling /ostree -> sysroot/ostree symlink (real ucore shape).
	add(SyntheticFile{Path: "/ostree", Symlink: "sysroot/ostree", Mode: 0o777})
	add(SyntheticFile{Path: "/bin", Symlink: "usr/bin", Mode: 0o777})
	return img
}

// BuildRepolessLayer renders the container filesystem as a plain layer
// tar (no OSTree repository, no sysroot prefix). Directories are emitted
// explicitly, deepest first, mirroring how container storage exports
// layers.
func BuildRepolessLayer(t *testing.T, img *RepolessImage) []byte {
	t.Helper()

	if img.CoreOSBootMountGenerator {
		img.Files = append([]SyntheticFile{{
			Path:    "/usr/lib/systemd/system-generators/coreos-boot-mount-generator",
			Content: []byte("#!/bin/bash\nexit 0\n"),
			Mode:    0o755,
		}}, img.Files...)
	}

	dirs := map[string]bool{"/": true}
	for _, f := range img.Files {
		for d := parentDir(f.Path); d != ""; d = parentDir(d) {
			dirs[d] = true
		}
	}
	dirNames := make([]string, 0, len(dirs))
	for d := range dirs {
		dirNames = append(dirNames, d)
	}
	sort.Strings(dirNames)

	buf := &bytes.Buffer{}
	tw := tar.NewWriter(buf)
	for _, d := range dirNames {
		name := d[1:]
		if name == "" {
			continue // the root is implicit in container layers
		}
		writeTarEntry(t, tw, name, nil, 0o755, 0, 0, tar.TypeDir, "")
	}
	for _, f := range img.Files {
		name := f.Path[1:]
		mode := f.Mode & 0o7777
		if f.Symlink != "" {
			writeTarEntry(t, tw, name, nil, 0o777, f.UID, f.GID, tar.TypeSymlink, f.Symlink)
			continue
		}
		if mode == 0 {
			mode = 0o644
		}
		writeTarEntry(t, tw, name, f.Content, int64(mode), f.UID, f.GID, tar.TypeReg, "")
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

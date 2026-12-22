package cli

import (
	"fmt"
	"io"
)

func printUsage(w io.Writer, prog string) {
	fmt.Fprintf(w, `Usage: %s [OPTIONS] <image-reference> <output-qcow2>

Convert a bootc container image to a bootable QCOW2 disk image with no
root privileges, loop devices, mounts or network access to the image.
The OSTree repository is read straight from the image layers, the
deployment tree is assembled entirely in memory, and the ESP is
assembled from the shim and GRUB2 binaries found inside the image.

There is a single mode (offline bootable image construction). The
command line is just the image reference and the output path.

Arguments:
  image-reference    Image to convert:
                     - oci://<path>        OCI layout directory
                     - docker-archive:<f>  docker-save archive file
                     - <dir>               extracted docker-save or OCI layout directory
                     - <file.tar>          docker-save archive file
                     - docker://<ref>      registry reference (needs podman or docker)
                     - <ref>               bare registry reference (needs podman or docker)
  output-qcow2       Path for the output QCOW2 file

Options:
  -h, --help         Show this help message
  --ver, --version   Show version information
  -v, --verbose      Enable verbose output
  --disk-size=N      Size of the disk in GiB (default 10)
  --filesystem=FS    Root filesystem: ext4 (default), xfs (pure Go,
                     boots on Fedora) or btrfs (not yet implemented;
                     fails with a clear error)
  --seed=PATH        Seed the machine identity from a manifest (TOML).
                     A stanza path under /var/ lands in the stateroot
                     var; a path under /etc/ lands in the deployment
                     /etc and replaces the image copy. Images with a
                     transient /etc must use /var paths (the build
                     refuses /etc stanzas there). Write mode as an
                     octal literal (0o600): a plain number is decimal,
                     so 640 means 0o1200, not 0o640.
  --node=NAME        The machine from the manifest to seed; optional
                     when the manifest holds exactly one machine

Examples:
  %s dir/extracted-image image.qcow2
  %s docker-archive:fedora-bootc.tar image.qcow2
  %s docker://ghcr.io/fedora/fedora-bootc:45 image.qcow2
  %s oci://./oci-layout image.qcow2
  %s --seed=examples/seed/basic.toml docker://quay.io/fedora/fedora-bootc:45 node.qcow2

Requirements:
  - Fully unprivileged and offline; no external tools are required at
    runtime (pure Go).
  - podman or docker only when pulling an image from a registry

Output:
  A bootable UEFI image: GPT disk with an ESP (FAT32) and a root
  filesystem (ext4 by default, or XFS) with the OSTree deployment
  (SELinux contexts and capabilities restored verbatim), a BLS boot
  entry, and the repository trimmed to the commit's closure. Boots with
  EDK2/OVMF firmware.
`, prog, prog, prog, prog, prog, prog)
}

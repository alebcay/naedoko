// Command bootc-qcow2-builder converts bootc container images to bootable
// QCOW2 disk images, fully unprivileged and offline.
//
// It is pure Go: it parses the OSTree object store (bare-split-xattrs mode)
// directly from the image layers and writes a GPT + ESP + ext4 filesystem
// into a qcow2 container. It runs on Linux and macOS with no root, no
// loop devices and no mounts.
package main

import (
	"os"

	"github.com/bootc-qcow2-builder/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[0], os.Args[1:], os.Stdout, os.Stderr))
}

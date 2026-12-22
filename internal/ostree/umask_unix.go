//go:build !windows

package ostree

import "syscall"

// clearUmask clears the process umask and returns the previous value.
// On BSD/macOS the symlink mode inherits the umask (0755 with the
// default 022), and a symlink OSTree object must read back as 0777 —
// Linux always reports 0777, so this only matters on the development
// hosts. See WriteRepo for the full rationale.
func clearUmask() (old int) {
	return syscall.Umask(0)
}

// restoreUmask restores a value returned by clearUmask.
func restoreUmask(old int) {
	syscall.Umask(old)
}

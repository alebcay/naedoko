//go:build windows

package ostree

// clearUmask is a no-op on Windows: the platform has no umask, and
// symlink modes do not inherit one. See WriteRepo for the rationale
// behind clearing the umask on the unix platforms.
func clearUmask() (old int) { return 0 }

// restoreUmask is a no-op on Windows.
func restoreUmask(old int) {}

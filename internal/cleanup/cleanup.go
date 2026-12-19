// Package cleanup removes build staging directories when the process
// exits — including when a signal interrupts the build.
//
// The build stages multi-gigabyte intermediate images in a work
// directory next to the output (.bootc-offline-*/ with esp.img,
// root.img, disk.raw), and the image resolvers extract container
// layers into temporary directories. Defers remove both on the normal
// return, error and panic paths — but a SIGINT/SIGTERM kill skips
// every defer, so an interrupted build used to leave the staging
// directories behind.
//
// Each staging path registers at creation and unregisters when its
// defer removes it. InstallSignalHandlers drains whatever remains
// registered when SIGINT, SIGHUP or SIGTERM arrives, then exits with
// the conventional 128+signal status. Only SIGKILL cannot be
// intercepted; that one case is the documented exception.
package cleanup

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

var (
	mu    sync.Mutex
	paths []string
)

// Register remembers a staging path for signal-time removal. Call it
// once the directory exists and the normal-path cleanup is in place,
// so the registry and the defers never disagree about what exists.
func Register(path string) {
	if path == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	paths = append(paths, path)
}

// Unregister forgets a path its normal-path cleanup already removed.
// Names that were never registered are ignored.
func Unregister(path string) {
	mu.Lock()
	defer mu.Unlock()
	for i, p := range paths {
		if p == path {
			paths = append(paths[:i], paths[i+1:]...)
			return
		}
	}
}

// Run removes every registered staging path and clears the registry.
// Missing paths are ignored (a defer and a signal can race to remove
// the same directory), and so are errors — the process is on its way
// out and can do nothing about them.
func Run() {
	mu.Lock()
	dirs := paths
	paths = nil
	mu.Unlock()
	for _, d := range dirs {
		_ = os.RemoveAll(d)
	}
}

// exitCodeForSignal returns the conventional exit status for a
// termination signal (128 + signal number). os.Interrupt is
// syscall.SIGINT on every platform, so Ctrl+C yields 130 everywhere.
func exitCodeForSignal(sig os.Signal) int {
	if s, ok := sig.(syscall.Signal); ok {
		return 128 + int(s)
	}
	return 1
}

// handleSignal drains the registry and returns the exit code.
func handleSignal(sig os.Signal) int {
	Run()
	return exitCodeForSignal(sig)
}

// InstallSignalHandlers drains the registry when SIGINT, SIGHUP or
// SIGTERM arrives (os.Interrupt also covers Ctrl+C on Windows) and
// exits with the conventional 128+signal status. exit is injectable
// for tests. Call it once, at process start, before any staging
// directory exists.
//
// There is a microscopic window if a signal arrives before the first
// staging path is registered: the handler may snapshot the registry
// and exit before the build creates the directory. What leaks then is
// an empty directory at worst. The case that matters — a signal during
// the multi-minute build — is fully covered, because the registry is
// populated long before the heavy work starts.
func InstallSignalHandlers(exit func(int)) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	go func() {
		exit(handleSignal(<-ch))
	}()
}

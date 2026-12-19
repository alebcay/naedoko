//go:build !windows

package cleanup

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// TestSignalCleanupOnSIGTERM is the end-to-end gap the package closes:
// a signal terminates the process without running any defer, so the
// signal handler — not a defer — must remove the registered staging
// directory. The test delivers a real SIGTERM to its own process; the
// installed handler catches it instead of the default termination.
func TestSignalCleanupOnSIGTERM(t *testing.T) {
	dir := makeStaging(t)
	Register(dir)

	done := make(chan int, 1)
	InstallSignalHandlers(func(code int) { done <- code })

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 128+int(syscall.SIGTERM) {
			t.Errorf("exit code = %d, want %d", code, 128+int(syscall.SIGTERM))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("signal handler did not run")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("staging directory not removed on signal: %v", err)
	}
}

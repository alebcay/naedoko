package cleanup

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// makeStaging creates a fake staging directory with a payload file
// inside, like the .bootc-offline-* work directories the build creates.
func makeStaging(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".bootc-offline-test")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "root.img"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunRemovesRegisteredPaths(t *testing.T) {
	dir := makeStaging(t)
	Register(dir)
	Run()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("staging directory still exists: %v", err)
	}
	// Idempotent: an empty registry is a no-op.
	Run()
}

func TestUnregisterKeepsPath(t *testing.T) {
	dir := makeStaging(t)
	Register(dir)
	Unregister(dir)
	Run()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("unregistered path was removed anyway: %v", err)
	}
}

func TestRunIgnoresMissingPaths(t *testing.T) {
	Register(filepath.Join(t.TempDir(), "does-not-exist"))
	Run() // must not panic
}

func TestRegisterIgnoresEmptyPath(t *testing.T) {
	Register("")
	Run() // must not panic
}

func TestHandleSignalCleansUpAndReturnsConventionalCode(t *testing.T) {
	dir := makeStaging(t)
	Register(dir)
	if code := handleSignal(syscall.SIGTERM); code != 128+int(syscall.SIGTERM) {
		t.Errorf("handleSignal(SIGTERM) = %d, want %d", code, 128+int(syscall.SIGTERM))
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("staging directory not removed: %v", err)
	}
	// os.Interrupt is syscall.SIGINT on every platform (including
	// Windows), so Ctrl+C yields 130 everywhere.
	if code := handleSignal(os.Interrupt); code != 128+int(syscall.SIGINT) {
		t.Errorf("handleSignal(os.Interrupt) = %d, want %d", code, 128+int(syscall.SIGINT))
	}
}

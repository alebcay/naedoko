package disk

import (
	"fmt"
	"os"
	"testing"
)

func TestSynthImageForRepair(t *testing.T) {
	path := os.Getenv("SYNTH_IMG")
	if path == "" {
		t.Skip("set SYNTH_IMG=/path to write a synthetic xfs image")
	}
	files := map[string]*FileEntry{
		"/":    {IsDir: true, Mode: 0o755, UID: 0, GID: 0},
		"/a":   {Data: []byte("hello world"), Mode: 0o644, UID: 0, GID: 0},
		"/b":   {IsDir: true, Mode: 0o755, UID: 0, GID: 0},
		"/b/c": {Data: []byte("nested file content"), Mode: 0o644, UID: 0, GID: 0},
	}
	if _, err := WriteXFSImage(path, files, 64*1024*1024, "12345678-1234-4abc-8def-1234567890ab", nil); err != nil {
		t.Fatal(err)
	}
	fmt.Println("wrote", path)
}

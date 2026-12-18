package composefs

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/bootc-qcow2-builder/internal/stage"
)

const (
	testRedirectBash      = "/86/fcfdac2ab5dfd037f04fcca0a850ecee375df29587724552e562ed5ab7a4f6.file"
	testRedirectOsRelease = "/06/7d88978933cd96f5f98eb2be815bcce8ab7252b907c614faca42ff46992f8e.file"
	testHashBash          = "86fcfdac2ab5dfd037f04fcca0a850ecee375df29587724552e562ed5ab7a4f6"
	testHashOsRelease     = "067d88978933cd96f5f98eb2be815bcce8ab7252b907c614faca42ff46992f8e"
)

func testSpec() []testNode {
	selinux := func(t string) []xattrEntry {
		return []xattrEntry{{name: "selinux", index: 6, value: []byte(t + "\x00")}}
	}
	return []testNode{
		{path: "/", kind: kindDir, mode: 0o755, xattrs: selinux("system_u:object_r:root_t:s0")},
		{path: "/usr", kind: kindDir, mode: 0o755, xattrs: selinux("system_u:object_r:lib_t:s0")},
		{path: "/usr/bin", kind: kindDir, mode: 0o755, xattrs: selinux("system_u:object_r:bin_t:s0")},
		{path: "/usr/bin/bash", kind: kindFile, mode: 0o4755, fileSize: 1500440,
			xattrs: append(selinux("system_u:object_r:bin_t:s0"),
				xattrEntry{name: "overlay.metacopy", index: 4, value: []byte{}},
				xattrEntry{name: "overlay.redirect", index: 4, value: []byte(testRedirectBash)})},
		{path: "/usr/bin/sh", kind: kindSymlink, mode: 0o777, linkTarget: "bash",
			xattrs: selinux("system_u:object_r:bin_t:s0")},
		{path: "/usr/lib", kind: kindDir, mode: 0o755, xattrs: selinux("system_u:object_r:lib_t:s0")},
		{path: "/usr/lib/os-release", kind: kindFile, mode: 0o644, fileSize: 629,
			xattrs: append(selinux("system_u:object_r:lib_t:s0"),
				xattrEntry{name: "overlay.metacopy", index: 4, value: []byte{}},
				xattrEntry{name: "overlay.redirect", index: 4, value: []byte(testRedirectOsRelease)})},
		{path: "/etc", kind: kindDir, mode: 0o755, xattrs: selinux("system_u:object_r:etc_t:s0")},
	}
}

func testResolver(t *testing.T, backing map[string][]byte) func(path string) ([]byte, error) {
	t.Helper()
	return func(path string) ([]byte, error) {
		if b, ok := backing[path]; ok {
			return b, nil
		}
		return nil, fmt.Errorf("backing object not found: %s", path)
	}
}

func testBacking() map[string][]byte {
	return map[string][]byte{
		testRedirectBash:      bytes.Repeat([]byte("B"), 1500440),
		testRedirectOsRelease: []byte("PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n"),
	}
}

func TestBuildTreeComposefs(t *testing.T) {
	img := buildTestComposefs(t, testSpec())
	tr, err := BuildTree(img, testResolver(t, testBacking()), "/")
	if err != nil {
		t.Fatalf("BuildTree: %v", err)
	}

	// bash: content from the backing store, mode 4755, selinux bin_t.
	bash, ok := tr.Node("/usr/bin/bash")
	if !ok {
		t.Fatal("/usr/bin/bash missing")
	}
	if bash.Type != stage.TypeFile {
		t.Errorf("bash type = %v, want file", bash.Type)
	}
	if got := bytes.Count(bash.Content, []byte("B")); got != len(bash.Content) {
		t.Errorf("bash content is not the backing object bytes")
	}
	if bash.Mode != 0o4755 {
		t.Errorf("bash mode = %#o, want 4755", bash.Mode)
	}
	if string(bash.Xattrs["security.selinux"]) != "system_u:object_r:bin_t:s0\x00" {
		t.Errorf("bash selinux = %q", bash.Xattrs["security.selinux"])
	}
	if bash.ObjectHash != testHashBash {
		t.Errorf("bash ObjectHash = %q, want %q", bash.ObjectHash, testHashBash)
	}

	// sh: symlink to bash.
	sh, ok := tr.Node("/usr/bin/sh")
	if !ok {
		t.Fatal("/usr/bin/sh missing")
	}
	if sh.Type != stage.TypeSymlink {
		t.Errorf("sh type = %v, want symlink", sh.Type)
	}
	if sh.Target != "bash" {
		t.Errorf("sh target = %q, want bash", sh.Target)
	}

	// os-release.
	rel, ok := tr.Node("/usr/lib/os-release")
	if !ok {
		t.Fatal("/usr/lib/os-release missing")
	}
	if string(rel.Content) != "PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n" {
		t.Errorf("os-release content = %q", rel.Content)
	}
	if rel.ObjectHash != testHashOsRelease {
		t.Errorf("os-release ObjectHash = %q, want %q", rel.ObjectHash, testHashOsRelease)
	}

	// Directories carry their modes and selinux xattrs.
	for _, dir := range []struct {
		path string
		mode uint32
		sel  string
	}{
		{"/", 0o755, "system_u:object_r:root_t:s0\x00"},
		{"/usr", 0o755, "system_u:object_r:lib_t:s0\x00"},
		{"/usr/bin", 0o755, "system_u:object_r:bin_t:s0\x00"},
		{"/etc", 0o755, "system_u:object_r:etc_t:s0\x00"},
	} {
		n, ok := tr.Node(dir.path)
		if !ok {
			t.Errorf("%s missing", dir.path)
			continue
		}
		if n.Type != stage.TypeDirectory {
			t.Errorf("%s type = %v, want dir", dir.path, n.Type)
		}
		if n.Mode != dir.mode {
			t.Errorf("%s mode = %#o, want %#o", dir.path, n.Mode, dir.mode)
		}
		if string(n.Xattrs["security.selinux"]) != dir.sel {
			t.Errorf("%s selinux = %q, want %q", dir.path, n.Xattrs["security.selinux"], dir.sel)
		}
	}

	// bash must not carry content bytes in the EROFS image (redirect file),
	// but the tree's content equals the backing object.
	if len(bash.Content) != 1500440 {
		t.Errorf("bash content length = %d, want 1500440", len(bash.Content))
	}

	if err := tr.Validate(); err != nil {
		t.Fatalf("tree invalid: %v", err)
	}
}

func TestBuildTreeComposefsMissingBacking(t *testing.T) {
	img := buildTestComposefs(t, testSpec())
	_, err := BuildTree(img, func(path string) ([]byte, error) {
		return nil, errors.New("no backing")
	}, "/")
	if err == nil {
		t.Fatal("expected error for missing backing object, got nil")
	}
}

func TestBuildTreeComposefsRejectsGarbage(t *testing.T) {
	_, err := BuildTree([]byte("this is not an erofs image at all"), func(string) ([]byte, error) {
		return nil, errors.New("unreachable")
	}, "/")
	if err == nil {
		t.Fatal("expected error for garbage input, got nil")
	}
}

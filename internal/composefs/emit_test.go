package composefs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/stage"
)

// This file tests the composefs writer (EmitImage). The verifier is the
// production kernel-rule decoder (Parse), shared with EmitImage's
// self-check.

func verifyImage(t *testing.T, img []byte) map[string]*Node {
	t.Helper()
	nodes, err := Parse(img)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return nodes
}

func whiteoutNames() []string {
	names := make([]string, 0, 256)
	for i := 0; i < 256; i++ {
		names = append(names, fmt.Sprintf("%02x", i))
	}
	sort.Strings(names)
	return names
}

func assertWhiteouts(t *testing.T, nodes map[string]*Node) {
	t.Helper()
	for _, name := range whiteoutNames() {
		p := "/" + name
		n, ok := nodes[p]
		if !ok {
			t.Errorf("whiteout %s missing from emitted image", p)
			continue
		}
		if !n.IsWhiteout {
			t.Errorf("%s is not a char-device whiteout (mode %#06o)", p, n.Mode)
		}
		if n.Mode != 0o20644 {
			t.Errorf("whiteout %s mode = %#06o, want 020644", p, n.Mode)
		}
		if got := string(n.Xattrs["security.selinux"]); got != "system_u:object_r:root_t:s0\x00" {
			t.Errorf("whiteout %s selinux = %q, want root_t", p, got)
		}
		if _, ok := n.Xattrs["trusted.overlay.redirect"]; ok {
			t.Errorf("whiteout %s must not carry a redirect", p)
		}
	}
}

// selinuxVal returns a SELinux xattr value with the conventional trailing
// NUL, as stored by the OSTree pipeline.
func selinuxVal(context string) []byte {
	if strings.HasSuffix(context, "\x00") {
		return []byte(context)
	}
	return []byte(context + "\x00")
}

func fixtureXa(context string) map[string][]byte {
	return map[string][]byte{"security.selinux": selinuxVal(context)}
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func testFixtureTree(t *testing.T) *stage.Tree {
	t.Helper()
	tr := stage.New()
	mk := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	mk(tr.AddDirectory("/usr", 0o755, 0, 0, fixtureXa("system_u:object_r:lib_t:s0")))
	mk(tr.AddDirectory("/usr/bin", 0o755, 0, 0, fixtureXa("system_u:object_r:bin_t:s0")))
	mk(tr.AddDirectory("/usr/lib", 0o755, 0, 0, fixtureXa("system_u:object_r:lib_t:s0")))
	mk(tr.AddDirectory("/etc", 0o750, 0, 0, fixtureXa("system_u:object_r:etc_t:s0")))

	bash := bytes.Repeat([]byte("B"), 200000)
	mk(tr.AddFile("/usr/bin/bash", bash, 0o4755, 0, 0,
		map[string][]byte{
			"security.selinux":    selinuxVal("system_u:object_r:bin_t:s0"),
			"security.capability": {0x40, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		}, shaHex(bash)))
	sh := "bash"
	mk(tr.AddSymlink("/usr/bin/sh", sh, 0, 0, fixtureXa("system_u:object_r:bin_t:s0"), ""))
	osRelease := []byte("PRETTY_NAME=\"Synthetic Fedora Linux 45 (Test)\"\n")
	mk(tr.AddFile("/usr/lib/os-release", osRelease, 0o644, 0, 0, fixtureXa("system_u:object_r:lib_t:s0"), shaHex(osRelease)))
	mk(tr.AddFile("/etc/hostname", []byte("synthetic\n"), 0o644, 0, 0, fixtureXa("system_u:object_r:etc_t:s0"), ""))

	return tr
}

func TestEmitImageStructure(t *testing.T) {
	tr := testFixtureTree(t)
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	sb, err := parseSuperblock(img)
	if err != nil {
		t.Fatalf("superblock: %v", err)
	}
	if sb.magic != 0xe0f5e1e2 {
		t.Errorf("magic = %#x", sb.magic)
	}
	if sb.featureCompat != 0x2 {
		t.Errorf("feature_compat = %#x, want 0x2 (MTIME, no XATTR_FILTER)", sb.featureCompat)
	}
	if sb.blkszbits != 12 {
		t.Errorf("blkszbits = %d, want 12", sb.blkszbits)
	}
	if sb.rootNID == 0 {
		t.Errorf("rootnid_2b = 0, want a valid root nid")
	}
	if sb.xattrBlkaddr != 0 {
		t.Errorf("xattr_blkaddr = %d, want 0 (no shared xattrs)", sb.xattrBlkaddr)
	}
	if sb.metaBlkaddr != 0 {
		t.Errorf("meta_blkaddr = %d, want 0", sb.metaBlkaddr)
	}
	if sb.epoch != 0 {
		t.Errorf("epoch = %#x, want 0", sb.epoch)
	}
	if uint64(len(img))%erofsBlockSize != 0 {
		t.Errorf("image size %d not block aligned", len(img))
	}

	nodes := verifyImage(t, img)
	// Node set = input paths + 256 whiteouts (root only).
	want := map[string]bool{}
	for _, p := range tr.Paths() {
		want[p] = true
	}
	for _, name := range whiteoutNames() {
		want["/"+name] = true
	}
	if len(nodes) != len(want) {
		t.Errorf("walked %d nodes, want %d", len(nodes), len(want))
	}
	for p := range want {
		if _, ok := nodes[p]; !ok {
			t.Errorf("missing node %s", p)
		}
	}
	if v := uint64(len(nodes)); sb.inos != v {
		t.Errorf("superblock inos = %d, walked %d", sb.inos, v)
	}

	// Root: attributes from the tree plus the opaque marker.
	root := nodes["/"]
	if root == nil {
		t.Fatal("no root node")
	}
	if got := string(root.Xattrs["trusted.overlay.opaque"]); got != "y" {
		t.Errorf("root overlay.opaque = %q, want y", got)
	}
	if got := string(root.Xattrs["security.selinux"]); got != "system_u:object_r:root_t:s0\x00" {
		t.Errorf("root selinux = %q", got)
	}
	if root.Mode&0xf000 != 0x4000 {
		t.Errorf("root not a directory (%#06o)", root.Mode)
	}
	if got := root.Nlink; got != 4 { // 2 + /usr + /etc
		t.Errorf("root nlink = %d, want 4", got)
	}
	assertWhiteouts(t, nodes)

	// Per-node comparisons against the input tree.
	for _, p := range tr.Paths() {
		n := nodes[p]
		if n == nil {
			continue
		}
		in, _ := tr.Node(p)
		switch in.Type {
		case stage.TypeDirectory:
			if n.Mode&0xf000 != 0x4000 {
				t.Errorf("%s: not a dir (%#06o)", p, n.Mode)
			}
			wantMode := uint16(in.Mode) & 0o7777
			if got := n.Mode & 0o7777; got != wantMode {
				t.Errorf("%s: mode = %#06o, want %#06o", p, got, wantMode)
			}
		case stage.TypeSymlink:
			if n.LinkTarget != in.Target {
				t.Errorf("%s: link = %q, want %q", p, n.LinkTarget, in.Target)
			}
		case stage.TypeFile:
			if n.Size != uint64(len(in.Content)) {
				t.Errorf("%s: size = %d, want %d", p, n.Size, len(in.Content))
			}
			if got := n.Mode & 0o7777; got != uint16(in.Mode)&0o7777 {
				t.Errorf("%s: mode = %#06o, want %#06o", p, got, uint16(in.Mode)&0o7777)
			}
		}
		if n.Mode&0x800 != 0 && in.Type != stage.TypeFile {
			_ = n
		}
		// SELinux context passes through untouched.
		if inXa, ok := in.Xattrs["security.selinux"]; ok {
			if string(n.Xattrs["security.selinux"]) != string(inXa) {
				t.Errorf("%s: selinux = %q, want %q", p, n.Xattrs["security.selinux"], inXa)
			}
		}
		// Files carry redirect + metacopy; others do not.
		if _, ok := n.Xattrs["trusted.overlay.redirect"]; ok {
			if in.Type != stage.TypeFile {
				t.Errorf("%s: non-file carries redirect", p)
			}
		} else if in.Type == stage.TypeFile {
			t.Errorf("%s: file missing redirect", p)
		}
	}
}

func TestEmitEmptyTree(t *testing.T) {
	tr := stage.New()
	if _, err := EmitImage(tr, "/does-not-exist"); err == nil {
		t.Fatal("EmitImage with missing root: want error, got nil")
	}
}

func TestEmitRootOnly(t *testing.T) {
	tr := stage.New()
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	nodes := verifyImage(t, img)
	assertWhiteouts(t, nodes)
	if got := nodes["/"].Nlink; got != 2 {
		t.Errorf("root nlink = %d, want 2 (no subdirs)", got)
	}
	if len(nodes) != 1+256 {
		t.Errorf("nodes = %d, want 257", len(nodes))
	}
}

func TestEmitFileRedirectAndChunks(t *testing.T) {
	content := bytes.Repeat([]byte{0xAB}, 5000) // crosses one block boundary
	hash := shaHex(content)
	wantRedirect := "/" + hash[:2] + "/" + hash[2:] + ".file"

	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddDirectory("/data", 0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0")))
	must(tr.AddFile("/data/blob.bin", content, 0o644, 0, 0, fixtureXa("system_u:object_r:root_t:s0"), ""))

	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	nodes := verifyImage(t, img)
	n := nodes["/data/blob.bin"]
	if n == nil {
		t.Fatal("blob.bin missing")
	}
	if got := string(n.Xattrs["trusted.overlay.redirect"]); got != wantRedirect {
		t.Errorf("redirect = %q, want %q", got, wantRedirect)
	}
	if v, ok := n.Xattrs["trusted.overlay.metacopy"]; !ok || len(v) != 0 {
		t.Errorf("metacopy = %q (ok=%v), want empty present", v, ok)
	}
	if n.Chunks != 2 {
		t.Errorf("chunks = %d, want 2", n.Chunks)
	}
	if n.Size != uint64(len(content)) {
		t.Errorf("size = %d, want %d", n.Size, len(content))
	}

	// ObjectHash, when set, wins over content hashing.
	tr2 := stage.New()
	must = func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	fakeHash := strings.Repeat("0123456789abcdef", 4) // 64 hex chars
	tr2.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr2.AddFile("/f", content, 0o644, 0, 0, fixtureXa("system_u:object_r:root_t:s0"), fakeHash))
	img2, err := EmitImage(tr2, "/")
	if err != nil {
		t.Fatalf("EmitImage with ObjectHash: %v", err)
	}
	n2 := verifyImage(t, img2)["/f"]
	if got := string(n2.Xattrs["trusted.overlay.redirect"]); got != "/01/"+fakeHash[2:]+".file" {
		t.Errorf("redirect from ObjectHash = %q, want /01/... .file", got)
	}
}

func TestEmitZeroByteFile(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddFile("/empty", nil, 0o644, 0, 0, fixtureXa("system_u:object_r:root_t:s0"), ""))
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	n := verifyImage(t, img)["/empty"]
	if n == nil {
		t.Fatal("/empty missing")
	}
	if n.Size != 0 {
		t.Errorf("size = %d, want 0", n.Size)
	}
	if _, ok := n.Xattrs["trusted.overlay.redirect"]; !ok {
		t.Error("empty file missing redirect")
	}
	emptyHash := shaHex(nil)
	want := "/" + emptyHash[:2] + "/" + emptyHash[2:] + ".file"
	if got := string(n.Xattrs["trusted.overlay.redirect"]); got != want {
		t.Errorf("redirect = %q, want %q", got, want)
	}
}

func TestEmitChunkBoundaries(t *testing.T) {
	for _, tc := range []struct{ size, chunks int }{
		{1, 1}, {4095, 1}, {4096, 1}, {4097, 2}, {8192, 2}, {8193, 3},
	} {
		content := make([]byte, tc.size)
		tr := stage.New()
		must := func(err error) {
			if err != nil {
				t.Fatal(err)
			}
		}
		tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
		must(tr.AddFile("/f", content, 0o644, 0, 0, fixtureXa("system_u:object_r:root_t:s0"), ""))
		img, err := EmitImage(tr, "/")
		if err != nil {
			t.Fatalf("size %d: EmitImage: %v", tc.size, err)
		}
		n := verifyImage(t, img)["/f"]
		if got := n.Chunks; got != tc.chunks {
			t.Errorf("size %d: chunks = %d, want %d", tc.size, got, tc.chunks)
		}
	}
}

func TestEmitSymlink(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddSymlink("/lib", "usr/lib", 0, 0, fixtureXa("system_u:object_r:lib_t:s0"), ""))
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	n := verifyImage(t, img)["/lib"]
	if n == nil {
		t.Fatal("/lib missing")
	}
	if n.LinkTarget != "usr/lib" {
		t.Errorf("link = %q, want usr/lib", n.LinkTarget)
	}
	if n.Mode&0xf000 != 0xa000 {
		t.Errorf("mode = %#06o, want symlink", n.Mode)
	}
	if _, ok := n.Xattrs["trusted.overlay.redirect"]; ok {
		t.Error("symlink must not carry a redirect")
	}
	if string(n.Xattrs["security.selinux"]) != "system_u:object_r:lib_t:s0\x00" {
		t.Errorf("selinux = %q", n.Xattrs["security.selinux"])
	}
}

func TestEmitDirXattrsAndNlink(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddDirectory("/usr", 0o755, 0, 0, fixtureXa("system_u:object_r:lib_t:s0")))
	must(tr.AddDirectory("/etc", 0o750, 0, 0, fixtureXa("system_u:object_r:etc_t:s0")))
	must(tr.AddDirectory("/usr/bin", 0o755, 0, 0, fixtureXa("system_u:object_r:bin_t:s0")))
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	nodes := verifyImage(t, img)
	if got := nodes["/"].Nlink; got != 4 {
		t.Errorf("root nlink = %d, want 4 (2 + usr + etc)", got)
	}
	if got := nodes["/usr"].Nlink; got != 3 {
		t.Errorf("/usr nlink = %d, want 3 (2 + bin)", got)
	}
	if got := nodes["/etc"].Mode & 0o7777; got != 0o750 {
		t.Errorf("/etc mode = %#06o, want 0750", got)
	}
	if got := string(nodes["/etc"].Xattrs["security.selinux"]); got != "system_u:object_r:etc_t:s0\x00" {
		t.Errorf("/etc selinux = %q", got)
	}
}

func TestEmitSortsDirents(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	for _, name := range []string{"zeta", "Alpha", "beta", "GAMMA", "delta"} {
		must(tr.AddFile("/"+name, []byte(name), 0o644, 0, 0, fixtureXa("system_u:object_r:root_t:s0"), ""))
	}
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	verifyImage(t, img) // fails on unsorted dirents
}

func TestEmitLargeDirFlatPlain(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddDirectory("/big", 0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0")))
	for i := 0; i < 400; i++ {
		name := fmt.Sprintf("file-%04d-with-a-somewhat-long-name.bin", i)
		must(tr.AddFile("/big/"+name, []byte(name), 0o644, 0, 0, fixtureXa("system_u:object_r:root_t:s0"), ""))
	}
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	n := verifyImage(t, img)["/big"]
	if n == nil {
		t.Fatal("/big missing")
	}
	if n.Layout != 0 {
		t.Errorf("/big layout = %d, want 0 (FLAT_PLAIN)", n.Layout)
	}
	if n.Size <= erofsBlockSize {
		t.Errorf("/big size = %d, want > one block", n.Size)
	}
	if n.Nlink != 2 {
		t.Errorf("/big nlink = %d, want 2", n.Nlink)
	}
}

func TestEmitXattrsPassThrough(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	content := []byte("x")
	capVal := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14}
	must(tr.AddFile("/file", content, 0o4755, 0, 0,
		map[string][]byte{
			"security.selinux":        selinuxVal("system_u:object_r:bin_t:s0"),
			"security.capability":     capVal,
			"system.posix_acl_access": {0x02, 0x00, 0x00, 0x00},
		}, ""))
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	n := verifyImage(t, img)["/file"]
	if got := string(n.Xattrs["security.selinux"]); got != "system_u:object_r:bin_t:s0\x00" {
		t.Errorf("selinux = %q", got)
	}
	if got := n.Xattrs["security.capability"]; !bytes.Equal(got, capVal) {
		t.Errorf("capability = %x, want %x", got, capVal)
	}
	if got := n.Xattrs["system.posix_acl_access"]; len(got) == 0 {
		t.Error("system.posix_acl_access missing")
	}
	if got := n.Mode & 0o7777; got != 0o4755 {
		t.Errorf("mode = %#06o, want 4755", got)
	}
}

func TestEmitXattrUnknownScheme(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddFile("/f", []byte("x"), 0o644, 0, 0,
		map[string][]byte{"bogus.unknown": []byte("v")}, ""))
	if _, err := EmitImage(tr, "/"); err == nil {
		t.Fatal("EmitImage with unknown xattr scheme: want error, got nil")
	}
}

func TestEmitXattrOversizedIbody(t *testing.T) {
	// A file whose xattrs exceed the inode ibody budget cannot be
	// emitted (inline xattrs only in this minimal emitter).
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	big := bytes.Repeat([]byte("v"), 40000)
	must(tr.AddFile("/f", []byte("x"), 0o644, 0, 0,
		map[string][]byte{"user.big": big}, ""))
	if _, err := EmitImage(tr, "/"); err == nil {
		t.Fatal("EmitImage with 40KB xattr: want error, got nil")
	}
}

func TestEmitUidOutOfRange(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddFile("/f", []byte("x"), 0o644, 65536, 0, fixtureXa("system_u:object_r:root_t:s0"), ""))
	if _, err := EmitImage(tr, "/"); err == nil {
		t.Fatal("EmitImage with uid 65536: want error, got nil")
	}
}

func TestEmitMaliciousObjectHash(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	must(tr.AddFile("/f", []byte("x"), 0o644, 0, 0, fixtureXa("system_u:object_r:root_t:s0"), "../../etc/passwd"))
	if _, err := EmitImage(tr, "/"); err == nil {
		t.Fatal("EmitImage with malicious ObjectHash: want error, got nil")
	}
}

func TestEmitDeterministic(t *testing.T) {
	tr := testFixtureTree(t)
	a, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	b, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage (2): %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("two emissions differ; image is not deterministic")
	}
}

func TestEmitInodeBlockPadding(t *testing.T) {
	// Inodes with large ibodies force padding to block boundaries; the
	// emitter must never let an inode+ibody+payload span a block.
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	for i := 0; i < 120; i++ {
		pad := bytes.Repeat([]byte{byte(i)}, 512)
		must(tr.AddFile(fmt.Sprintf("/f-%03d", i), pad, 0o644, 0, 0,
			map[string][]byte{
				"security.selinux": selinuxVal("system_u:object_r:lib_t:s0"),
				"user.pad":         bytes.Repeat([]byte{byte(i)}, 800),
			}, ""))
	}
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	nodes := verifyImage(t, img)
	for i := 0; i < 120; i++ {
		if nodes[fmt.Sprintf("/f-%03d", i)] == nil {
			t.Errorf("missing /f-%03d", i)
		}
	}
}

func TestEmitComposefsHeader(t *testing.T) {
	tr := testFixtureTree(t)
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	if got := u32leAt(img, 0); got != 0xd078629a {
		t.Errorf("header magic = %#010x, want 0xd078629a", got)
	}
	if got := u32leAt(img, 4); got != 1 {
		t.Errorf("header version = %d, want 1", got)
	}
	if got := u32leAt(img, 8); got != 0 {
		t.Errorf("header flags = %#x, want 0 (no ACLs in fixture)", got)
	}
	if got := u32leAt(img, 0xc); got != 1 {
		t.Errorf("header composefs_version = %d, want 1 (whiteouts present)", got)
	}
	for i := uint64(16); i < 32; i++ {
		if img[i] != 0 {
			t.Errorf("header unused byte %d = %#02x, want 0", i, img[i])
		}
	}
	// Superblock must remain at offset 1024.
	if got := u32leAt(img, 1024); got != 0xe0f5e1e2 {
		t.Errorf("superblock magic at 1024 = %#010x", got)
	}
}

func u32leAt(b []byte, off uint64) uint32 {
	return uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24
}

func TestParseRejectsMissingComposefsHeader(t *testing.T) {
	tr := testFixtureTree(t)
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	// A zeroed header (e.g. written without one) must be rejected.
	corrupt := append([]byte(nil), img...)
	for i := 0; i < 32; i++ {
		corrupt[i] = 0
	}
	if _, err := Parse(corrupt); err == nil {
		t.Fatal("Parse accepted an image without the composefs header")
	}
}

func TestEmitXattrACLSetsHasACLFlag(t *testing.T) {
	tr := stage.New()
	tr.SetRootAttributes(0o755, 0, 0, fixtureXa("system_u:object_r:root_t:s0"))
	if err := tr.AddFile("/f", []byte("x"), 0o644, 0, 0,
		map[string][]byte{"system.posix_acl_access": {0x02, 0x00, 0x00, 0x00}}, ""); err != nil {
		t.Fatal(err)
	}
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	if got := u32leAt(img, 8); got != 1 {
		t.Errorf("header flags = %#x, want 1 (HAS_ACL)", got)
	}
}

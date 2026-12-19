package containerfs

// Integration of Phase 8a and 8b: flatten a synthetic layered image
// that carries its own SELinux policy, then label the flattened tree
// with that policy — the flow Phase 8d wires into the pipeline.
//
// This test fails without BOTH sub-phases: containerfs.Flatten (8a)
// and selinux.NewLabeler/Lookup (8b) must exist and behave correctly
// (whiteouts, hardlinks, PAX xattrs, kind filtering, substitutions).

import (
	"testing"

	"github.com/bootc-qcow2-builder/internal/selinux"
	"github.com/bootc-qcow2-builder/internal/stage"
)

const syntheticFileContexts = `/usr/bin/app	--	system_u:object_r:app_exec_t:s0
/usr/bin(/.*)?		system_u:object_r:bin_t:s0
/usr/lib(/.*)?		system_u:object_r:lib_t:s0
/usr/lib64(/.*)?		system_u:object_r:lib_t:s0
/usr/share(/.*)?		system_u:object_r:usr_t:s0
/srv/data	-d		system_u:object_r:srv_dir_t:s0
/srv/data(/.*)?		system_u:object_r:srv_content_t:s0
/etc(/.*)?		system_u:object_r:etc_t:s0
/var/etc(/.*)?		system_u:object_r:vetc_t:s0
/var/run/k3s(/.*)?		system_u:object_r:k3s_var_run_t:s0
`

func TestFlattenThenLabelSyntheticImage(t *testing.T) {
	capability := "\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	base := writeLayer(t, "base.tar", []entry{
		dir("etc/selinux/targeted/contexts/files/", 0o755),
		{name: "etc/selinux/config", data: []byte("SELINUXTYPE=targeted\n")},
		{name: "etc/selinux/targeted/contexts/files/file_contexts", data: []byte(syntheticFileContexts)},
		{name: "etc/selinux/targeted/contexts/files/file_contexts.subs_dist", data: []byte("/var/etc /etc\n")},
		dir("usr/bin/", 0o755),
		{name: "usr/bin/app", data: []byte("app-v1"), mode: 0o755},
		{name: "usr/lib64/libapp.so", data: []byte("libapp")},
		sym("usr/bin/app-link", "app"),
		dir("srv/data/", 0o700),
		{name: "srv/data/keep", data: []byte("keep")},
		{name: "srv/data/stale", data: []byte("stale")},
		{name: "var/etc/motd", data: []byte("motd\n")},
		dir("var/run/k3s/", 0o755),
	}, false)
	mid := writeLayer(t, "mid.tar", []entry{
		// Override the binary and its label source of truth stays the
		// policy; whiteouts remove two entries.
		{name: "usr/bin/app", data: []byte("app-v2"), mode: 0o755,
			pax: map[string]string{"SCHILY.xattr.security.capability": capability}},
		wht("srv/data/.wh.stale"),
		wht("srv/data/.wh.never"),
	}, false)
	top := writeLayer(t, "top.tar", []entry{
		dir("usr/share/docs/", 0o755),
		{name: "usr/share/docs/copying", data: []byte("license")},
		hard("usr/share/docs/pkg/COPYING", "usr/share/docs/copying"),
	}, false)

	tree, stats, err := FlattenWithStats([]string{base, mid, top})
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	if err := tree.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if stats.Whiteouts != 2 {
		t.Errorf("stats.Whiteouts = %d, want 2", stats.Whiteouts)
	}

	// The policy comes from the flattened tree, like the pipeline will
	// read it (the image's own policy is authoritative).
	readFile := func(path string) []byte {
		t.Helper()
		n, ok := tree.Node(path)
		if !ok || n.Type != stage.TypeFile {
			t.Fatalf("policy file %s missing from the flattened tree", path)
		}
		return n.Content
	}
	labeler, err := selinux.NewLabeler(
		readFile("/etc/selinux/targeted/contexts/files/file_contexts"),
		nil, nil, nil,
		readFile("/etc/selinux/targeted/contexts/files/file_contexts.subs_dist"))
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}

	// Label every node with its real kind — the exact loop 8d wires in.
	labels := map[string]string{}
	for _, p := range tree.Paths() {
		if p == "/" {
			continue
		}
		n, _ := tree.Node(p)
		kind := selinux.KindReg
		switch n.Type {
		case stage.TypeDirectory:
			kind = selinux.KindDir
		case stage.TypeSymlink:
			kind = selinux.KindLnk
		}
		ctx, ok, err := labeler.Lookup(p, kind)
		if err != nil {
			t.Fatalf("Lookup(%s): %v", p, err)
		}
		if ok {
			labels[p] = ctx
		}
	}

	for path, want := range map[string]string{
		"/usr/bin/app":                "system_u:object_r:app_exec_t:s0",
		"/usr/bin/app-link":           "system_u:object_r:bin_t:s0",
		"/usr/lib64/libapp.so":        "system_u:object_r:lib_t:s0",
		"/usr/share/docs/copying":     "system_u:object_r:usr_t:s0",
		"/usr/share/docs/pkg/COPYING": "system_u:object_r:usr_t:s0",
		"/srv/data":                   "system_u:object_r:srv_dir_t:s0",
		"/srv/data/keep":              "system_u:object_r:srv_content_t:s0",
		"/var/etc/motd":               "system_u:object_r:etc_t:s0", // via the substitution /var/etc -> /etc
		"/etc/selinux/config":         "system_u:object_r:etc_t:s0",
		"/var/run/k3s":                "system_u:object_r:k3s_var_run_t:s0",
	} {
		if got := labels[path]; got != want {
			t.Errorf("label(%s) = %q, want %q", path, got, want)
		}
	}
	// The whiteout deleted /srv/data/stale: it must not be labeled.
	if _, ok := labels["/srv/data/stale"]; ok {
		t.Error("/srv/data/stale labeled despite its whiteout")
	}
	if tree.Has("/srv/data/stale") {
		t.Error("/srv/data/stale survived its whiteout")
	}
	// The kind filter: /srv/data is a directory (srv_dir_t), the files
	// below it get srv_content_t — already asserted above.
	// The PAX capability xattr survives the override.
	n, _ := tree.Node("/usr/bin/app")
	if len(n.Content) != 6 || string(n.Content) != "app-v2" {
		t.Errorf("/usr/bin/app content = %q, want the mid-layer override", n.Content)
	}
	if string(n.Xattrs["security.capability"]) != capability {
		t.Error("security.capability xattr lost by the layer override")
	}
	// Hardlinked package docs share one backing array and both carry
	// the same label.
	a, _ := tree.Node("/usr/share/docs/copying")
	b, _ := tree.Node("/usr/share/docs/pkg/COPYING")
	if len(a.Content) == 0 || &a.Content[0] != &b.Content[0] {
		t.Error("hardlink pair does not share content")
	}
	if labels["/usr/share/docs/copying"] != labels["/usr/share/docs/pkg/COPYING"] {
		t.Error("hardlink pair labels differ")
	}
	// The opaque-free whiteout of a missing path is a no-op (counted).
	if tree.Has("/srv/data/.wh.never") {
		t.Error("whiteout marker file leaked into the tree")
	}
}

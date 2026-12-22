package seed

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/stage"
)

func TestInjectMachineIDKarg(t *testing.T) {
	tree := stage.New()
	content := []byte("title ucore\nlinux /boot/vmlinuz\noptions root=UUID=x rw ostree=/ostree/boot.0/default/c/0\n")
	xa := map[string][]byte{"security.selinux": []byte("system_u:object_r:boot_t:s0\x00")}
	if err := tree.AddFile("/boot/loader.0/entries/ostree-0.conf", content, 0o644, 0, 0, xa, ""); err != nil {
		t.Fatal(err)
	}
	if err := InjectMachineIDKarg(tree, "0123456789abcdef0123456789abcdef", "/boot/loader.0/entries/ostree-0.conf"); err != nil {
		t.Fatalf("InjectMachineIDKarg: %v", err)
	}
	n, _ := tree.Node("/boot/loader.0/entries/ostree-0.conf")
	if !strings.Contains(string(n.Content), "options root=UUID=x rw ostree=/ostree/boot.0/default/c/0 systemd.machine_id=0123456789abcdef0123456789abcdef\n") {
		t.Errorf("BLS content = %q", n.Content)
	}
	if string(n.Xattrs["security.selinux"]) != "system_u:object_r:boot_t:s0\x00" {
		t.Errorf("xattr lost: %q", n.Xattrs["security.selinux"])
	}
}

func TestInjectMachineIDKargNoOptionsLine(t *testing.T) {
	tree := stage.New()
	if err := tree.AddFile("/boot/loader.0/entries/ostree-0.conf", []byte("title ucore\n"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := InjectMachineIDKarg(tree, "x", "/boot/loader.0/entries/ostree-0.conf"); err == nil {
		t.Error("InjectMachineIDKarg must fail when the entry has no options line")
	}
}

// --- Seed (the files-only injector) ---

const seedTestDeployPrefix = "/ostree/deploy/default/deploy/abc.0"

// newDeployTree builds a tree with the deployment directories the
// pipeline always creates: the deployment root, its /etc and /usr/etc.
func newDeployTree(t *testing.T) *stage.Tree {
	t.Helper()
	tree := stage.New()
	for _, d := range []string{
		seedTestDeployPrefix,
		seedTestDeployPrefix + "/etc",
		seedTestDeployPrefix + "/usr/etc",
	} {
		if err := tree.AddDirectory(d, 0o755, 0, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	return tree
}

func nodeLabel(t *testing.T, tree *stage.Tree, path string) string {
	t.Helper()
	n, ok := tree.Node(path)
	if !ok {
		t.Fatalf("no node at %s", path)
	}
	got, ok := selinuxTypeFromXattr(n.Xattrs["security.selinux"])
	if !ok {
		t.Fatalf("no selinux label on %s", path)
	}
	return got
}

// TestSeedMapsRootAncestorsIntoSubtrees: the booted ancestors /var and
// /etc map into the stateroot var and the deployment /etc. A seeded
// build must not create /var or /etc directories at the disk root.
func TestSeedMapsRootAncestorsIntoSubtrees(t *testing.T) {
	tree := newDeployTree(t)
	m := &Machine{
		Name:      "hci-01",
		MachineID: "0123456789abcdef0123456789abcdef",
		Files: []FileStanza{
			{Path: "/var/lib/ucore/hostname", Mode: 0o600, Content: []byte("hci-01\n"), Label: "var_lib_t"},
			{Path: "/etc/hosts", Mode: 0o644, Content: []byte("127.0.0.1 localhost\n"), Label: "net_conf_t"},
		},
	}
	if _, err := Seed(tree, m, seedTestDeployPrefix, nil); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	for _, stray := range []string{"/var", "/etc"} {
		if tree.Has(stray) {
			t.Errorf("seed created a stray %s directory at the disk root", stray)
		}
	}
	if !tree.Has(StaterootVar) {
		t.Error("the stateroot var root is missing")
	}
}

func TestSeedVarStanza(t *testing.T) {
	tree := newDeployTree(t)
	m := &Machine{Name: "hci-01", Files: []FileStanza{{
		Path: "/var/lib/ucore/hostname", Mode: 0o600, Content: []byte("hci-01\n"), Label: "var_lib_t",
	}}}
	if _, err := Seed(tree, m, seedTestDeployPrefix, nil); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	n, ok := tree.Node(StaterootVar + "/lib/ucore/hostname")
	if !ok || n.Type != stage.TypeFile {
		t.Fatalf("hostname file missing in the stateroot var")
	}
	if string(n.Content) != "hci-01\n" || n.Mode != 0o600 {
		t.Errorf("hostname = %q mode %o", n.Content, n.Mode)
	}
	if got := nodeLabel(t, tree, StaterootVar+"/lib/ucore/hostname"); got != "var_lib_t" {
		t.Errorf("hostname label = %q, want var_lib_t", got)
	}
	// Missing parents are directories with mode 0755 and a resolved label.
	dir, ok := tree.Node(StaterootVar + "/lib/ucore")
	if !ok || dir.Type != stage.TypeDirectory || dir.Mode != 0o755 {
		t.Fatalf("parent directory wrong: %+v", dir)
	}
	if got := nodeLabel(t, tree, StaterootVar+"/lib/ucore"); got != "var_t" {
		t.Errorf("parent label = %q, want var_t (resolved default)", got)
	}
}

func TestSeedVarStanzaIsAddOnly(t *testing.T) {
	tree := newDeployTree(t)
	if err := tree.AddFile(StaterootVar+"/lib/ucore/hostname", []byte("image file\n"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	m := &Machine{Name: "hci-01", Files: []FileStanza{{
		Path: "/var/lib/ucore/hostname", Mode: 0o600, Content: []byte("seeded\n"),
	}}}
	if _, err := Seed(tree, m, seedTestDeployPrefix, nil); err == nil {
		t.Error("Seed must fail when a /var stanza collides with image content")
	}
}

func TestSeedEtcStanzaUpserts(t *testing.T) {
	tree := newDeployTree(t)
	if err := tree.AddFile(seedTestDeployPrefix+"/etc/hosts", []byte("image hosts\n"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	m := &Machine{Name: "hci-01", Files: []FileStanza{{
		Path: "/etc/hosts", Mode: 0o644, Content: []byte("seeded hosts\n"), Label: "net_conf_t",
	}}}
	if _, err := Seed(tree, m, seedTestDeployPrefix, nil); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	n, _ := tree.Node(seedTestDeployPrefix + "/etc/hosts")
	if string(n.Content) != "seeded hosts\n" || n.Mode != 0o644 {
		t.Errorf("hosts = %q mode %o; the stanza must replace the image copy", n.Content, n.Mode)
	}
	if got := nodeLabel(t, tree, seedTestDeployPrefix+"/etc/hosts"); got != "net_conf_t" {
		t.Errorf("hosts label = %q, want net_conf_t", got)
	}
}

func TestSeedGeneratesMachineID(t *testing.T) {
	tree := newDeployTree(t)
	m := &Machine{Name: "hci-01"}
	id, err := Seed(tree, m, seedTestDeployPrefix, nil)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if !machineIDRe.MatchString(id) {
		t.Errorf("generated machine id %q is not 32 lowercase hex characters", id)
	}
	n, ok := tree.Node(StaterootVar + "/lib/dbus/machine-id")
	if !ok || n.Type != stage.TypeFile || string(n.Content) != id+"\n" || n.Mode != 0o600 {
		t.Fatalf("machine-id file wrong: %+v", n)
	}
	if got := nodeLabel(t, tree, StaterootVar+"/lib/dbus/machine-id"); got != "system_dbusd_var_lib_t" {
		t.Errorf("machine-id label = %q, want system_dbusd_var_lib_t", got)
	}
	if got := nodeLabel(t, tree, StaterootVar+"/lib/dbus"); got != "system_dbusd_var_lib_t" {
		t.Errorf("dbus dir label = %q, want system_dbusd_var_lib_t (the primitive fallback)", got)
	}
}

func TestSeedPinnedMachineID(t *testing.T) {
	tree := newDeployTree(t)
	m := &Machine{Name: "hci-01", MachineID: "0123456789abcdef0123456789abcdef"}
	id, err := Seed(tree, m, seedTestDeployPrefix, nil)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if id != m.MachineID {
		t.Errorf("machine id = %q, want the pinned %q", id, m.MachineID)
	}
	n, _ := tree.Node(StaterootVar + "/lib/dbus/machine-id")
	if string(n.Content) != m.MachineID+"\n" {
		t.Errorf("machine-id content = %q", n.Content)
	}
}

func TestEtcIsTransient(t *testing.T) {
	cases := []struct {
		name string
		conf string
		want bool
	}{
		{"etc section", "[etc]\ntransient = true\n", true},
		{"etc section no spaces", "[etc]\ntransient=true\n", true},
		{"root section does not count", "[root]\ntransient = true\n", false},
		{"bare key without a section", "transient = true\n", false},
		{"comment only", "# transient = true\n", false},
		{"persistent", "[etc]\ntransient = false\n", false},
		{"absent", "[sysroot]\nreadonly = true\n", false},
		{"empty", "", false},
		{"the ucore file", "[composefs]\nenabled = yes\n[sysroot]\nreadonly = true\n\n[etc]\ntransient = true\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := etcIsTransient([]byte(tc.conf)); got != tc.want {
				t.Errorf("etcIsTransient(%q) = %v, want %v", tc.conf, got, tc.want)
			}
		})
	}
}

// TestSeedRejectsEtcStanzaOnTransientEtc (Review Focus 4): an /etc
// stanza on a transient-/etc deployment must fail the build and point
// at /var.
func TestSeedRejectsEtcStanzaOnTransientEtc(t *testing.T) {
	tree := newDeployTree(t)
	if err := tree.AddFile(seedTestDeployPrefix+"/usr/lib/ostree/prepare-root.conf",
		[]byte("[composefs]\nenabled = yes\n\n[etc]\ntransient = true\n"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	m := &Machine{Name: "hci-01", Files: []FileStanza{{
		Path: "/etc/hosts", Mode: 0o644, Content: []byte("x\n"),
	}}}
	_, err := Seed(tree, m, seedTestDeployPrefix, nil)
	if err == nil {
		t.Fatal("Seed accepted an /etc stanza on a transient-/etc deployment")
	}
	for _, want := range []string{"transient", "/var"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %q", err, want)
		}
	}
}

// TestSeedWarnsOnDefaultLabelFallback (Review Focus 5): a stanza whose
// label falls back past the policy on an image that ships an SELinux
// policy must log a warning naming the path and the label field. A
// stanza the policy answers resolves silently — that is the
// matchpathcon behavior this feature adds.
func TestSeedWarnsOnDefaultLabelFallback(t *testing.T) {
	newTree := func(t *testing.T, policy string) *stage.Tree {
		tree := newDeployTree(t)
		if policy == "" {
			return tree
		}
		if err := tree.AddFile(seedTestDeployPrefix+"/usr/etc/selinux/targeted/contexts/files/file_contexts",
			[]byte(policy), 0o644, 0, 0, nil, ""); err != nil {
			t.Fatal(err)
		}
		return tree
	}
	m := &Machine{Name: "hci-01", Files: []FileStanza{{
		Path: "/var/lib/ucore/hostname", Mode: 0o600, Content: []byte("hci-01\n"),
	}}}

	// A policy with no rule for the path: the fallback warns.
	var logged strings.Builder
	if _, err := Seed(newTree(t, "/etc/.*  system_u:object_r:etc_t:s0\n"), m, seedTestDeployPrefix, func(format string, args ...interface{}) {
		fmt.Fprintf(&logged, format+"\n", args...)
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	out := logged.String()
	if !strings.Contains(out, "/var/lib/ucore/hostname") || !strings.Contains(out, "label=") {
		t.Errorf("warning = %q, want it to name the path and the label field", out)
	}

	// A policy rule that answers: no warning, and the rule's type wins.
	policyLabel := "var_lib_t"
	if _, err := Seed(newTree(t, "/var/lib/ucore(/.*)?  system_u:object_r:"+policyLabel+":s0\n"), m, seedTestDeployPrefix, func(format string, args ...interface{}) {
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}

	// Without a policy in the image, the fallback stays silent.
	logged.Reset()
	if _, err := Seed(newTree(t, ""), m, seedTestDeployPrefix, func(format string, args ...interface{}) {
		fmt.Fprintf(&logged, format+"\n", args...)
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if logged.Len() != 0 {
		t.Errorf("warning fired without a policy in the image: %q", logged.String())
	}
}

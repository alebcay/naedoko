package seed

import (
	"testing"

	"github.com/bootc-qcow2-builder/internal/stage"
)

const labelTestDeployUsrEtc = "/ostree/deploy/default/deploy/abc.0/usr/etc"

// addLabeled adds a labeled node to the tree. An empty label adds the
// node without a security.selinux attribute.
func addLabeled(t *testing.T, tree *stage.Tree, path string, label string) {
	t.Helper()
	xa := map[string][]byte{}
	if label != "" {
		xa["security.selinux"] = []byte("system_u:object_r:" + label + ":s0\x00")
	}
	if err := tree.AddFile(path, []byte("x"), 0o644, 0, 0, xa, ""); err != nil {
		t.Fatal(err)
	}
}

// addLabeledDir adds a labeled directory to the tree.
func addLabeledDir(t *testing.T, tree *stage.Tree, path string, label string) {
	t.Helper()
	xa := map[string][]byte{}
	if label != "" {
		xa["security.selinux"] = []byte("system_u:object_r:" + label + ":s0\x00")
	}
	if err := tree.AddDirectory(path, 0o755, 0, 0, xa); err != nil {
		t.Fatal(err)
	}
}

func TestSelinuxTypeFromXattr(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
		ok    bool
	}{
		{"valid", "system_u:object_r:net_conf_t:s0\x00", "net_conf_t", true},
		{"with categories", "system_u:object_r:var_lib_t:s0:c0.c1023\x00", "var_lib_t", true},
		{"wrong user prefix", "unconfined_u:object_r:etc_t:s0\x00", "", false},
		{"missing NUL", "system_u:object_r:etc_t:s0", "", false},
		{"no level", "system_u:object_r:etc_t\x00", "", false},
		{"empty", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := selinuxTypeFromXattr([]byte(tc.value))
			if got != tc.want || ok != tc.ok {
				t.Errorf("selinuxTypeFromXattr(%q) = %q, %v; want %q, %v", tc.value, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestResolveLabel(t *testing.T) {
	cases := []struct {
		name     string
		build    func(t *testing.T) *stage.Tree
		target   string
		want     string
		fallback bool
	}{
		{
			"etc file inherits its own type",
			func(t *testing.T) *stage.Tree {
				tree := stage.New()
				addLabeled(t, tree, labelTestDeployUsrEtc+"/hosts", "net_conf_t")
				return tree
			},
			"/etc/hosts", "net_conf_t", false,
		},
		{
			"etc file inherits the parent type",
			func(t *testing.T) *stage.Tree {
				tree := stage.New()
				addLabeled(t, tree, labelTestDeployUsrEtc+"/NetworkManager", "NetworkManager_etc_t")
				return tree
			},
			"/etc/NetworkManager/system-connections/mgmt.nmconnection", "NetworkManager_etc_t", false,
		},
		{
			"var file inherits the skeleton type",
			func(t *testing.T) *stage.Tree {
				tree := stage.New()
				addLabeled(t, tree, StaterootVar+"/lib/k3s", "var_lib_t")
				return tree
			},
			"/var/lib/k3s/config.yaml", "var_lib_t", false,
		},
		{
			"etc default",
			func(t *testing.T) *stage.Tree { return stage.New() },
			"/etc/motd", "etc_t", true,
		},
		{
			"var default",
			func(t *testing.T) *stage.Tree { return stage.New() },
			"/var/lib/ucore/hostname", "var_t", true,
		},
		{
			"machine id fallback",
			func(t *testing.T) *stage.Tree { return stage.New() },
			"/var/lib/dbus/machine-id", "system_dbusd_var_lib_t", true,
		},
		{
			"machine id parent fallback",
			func(t *testing.T) *stage.Tree { return stage.New() },
			"/var/lib/dbus", "system_dbusd_var_lib_t", true,
		},
		{
			// The floor matches whole segments: dbus-broker is a
			// different program with its own files.
			"dbus-broker is not the machine-id subtree",
			func(t *testing.T) *stage.Tree { return stage.New() },
			"/var/lib/dbus-broker/machine-id", "var_t", true,
		},
		{
			// The primitive owns the /var/lib/dbus subtree: a label on
			// the var root, outside the subtree, never applies to it.
			"machine id ignores labels outside the subtree",
			func(t *testing.T) *stage.Tree {
				tree := stage.New()
				addLabeledDir(t, tree, StaterootVar, "var_t")
				addLabeledDir(t, tree, StaterootVar+"/lib", "var_lib_t")
				return tree
			},
			"/var/lib/dbus/machine-id", "system_dbusd_var_lib_t", true,
		},
		{
			// A type that comes only from the subtree root (/usr/etc or
			// the stateroot var) is a blanket label, not a per-file one;
			// it counts as a fallback so Seed warns.
			"etc subtree-root inheritance counts as fallback",
			func(t *testing.T) *stage.Tree {
				tree := stage.New()
				addLabeledDir(t, tree, labelTestDeployUsrEtc, "etc_t")
				return tree
			},
			"/etc/motd", "etc_t", true,
		},
		{
			"var subtree-root inheritance counts as fallback",
			func(t *testing.T) *stage.Tree {
				tree := stage.New()
				addLabeledDir(t, tree, StaterootVar, "var_t")
				return tree
			},
			"/var/lib/ucore/hostname", "var_t", true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := tc.build(t)
			got, fellBack := resolveLabel(tree, tc.target, labelTestDeployUsrEtc, nil, false)
			if got != tc.want || fellBack != tc.fallback {
				t.Errorf("resolveLabel(%q) = %q, fallback=%v; want %q, %v", tc.target, got, fellBack, tc.want, tc.fallback)
			}
		})
	}
}

// TestResolveLabelPolicyOrder: the exact image node wins over the
// policy, a specific policy rule wins over the parent chain, and the
// parent chain wins over the policy's subtree-root catch-alls.
func TestResolveLabelPolicyOrder(t *testing.T) {
	pol := newPolicy([]byte(
		"/etc/.*                 system_u:object_r:etc_t:s0\n"+
			"/etc/hostname           system_u:object_r:hostname_policy_t:s0\n"+
			"/var/.*                 system_u:object_r:var_t:s0\n"+
			"/var/lib/data(/.*)?     system_u:object_r:data_policy_t:s0\n"), nil, nil, nil)

	// Exact node beats the policy.
	tree := stage.New()
	addLabeled(t, tree, labelTestDeployUsrEtc+"/hostname", "hostname_image_t")
	got, fellBack := resolveLabel(tree, "/etc/hostname", labelTestDeployUsrEtc, pol, false)
	if got != "hostname_image_t" || fellBack {
		t.Errorf("exact node lost: got %q, fallback=%v", got, fellBack)
	}

	// A specific rule beats the parent chain.
	tree = stage.New()
	addLabeledDir(t, tree, StaterootVar+"/lib", "var_lib_t")
	got, fellBack = resolveLabel(tree, "/var/lib/data/x", labelTestDeployUsrEtc, pol, false)
	if got != "data_policy_t" || fellBack {
		t.Errorf("specific rule lost: got %q, fallback=%v", got, fellBack)
	}

	// A specific labeled ancestor beats the catch-all.
	got, fellBack = resolveLabel(tree, "/var/lib/other", labelTestDeployUsrEtc, pol, false)
	if got != "var_lib_t" || fellBack {
		t.Errorf("parent chain lost to the catch-all: got %q, fallback=%v", got, fellBack)
	}

	// Only the catch-all answers: the label comes with the fallback
	// flag, so the build warns.
	got, fellBack = resolveLabel(tree, "/etc/unknown", labelTestDeployUsrEtc, pol, false)
	if got != "etc_t" || !fellBack {
		t.Errorf("catch-all missing: got %q, fallback=%v", got, fellBack)
	}

	// No policy at all: the defaults.
	got, fellBack = resolveLabel(tree, "/etc/unknown", labelTestDeployUsrEtc, nil, false)
	if got != "etc_t" || !fellBack {
		t.Errorf("default missing: got %q, fallback=%v", got, fellBack)
	}
}

// TestResolveLabelNone: a <<none>> rule is the policy's deliberate
// exclusion of the path. No lower-priority policy answer may label it —
// neither a shorter-stem specific rule nor a subtree-root catch-all —
// so the parent chain and the defaults decide, and the fallback
// warning keeps firing.
func TestResolveLabelNone(t *testing.T) {
	pol := newPolicy([]byte(
		"/var/lib/excluded(/.*)?  <<none>>\n"+
			"/var/lib(/.*)?          system_u:object_r:var_lib_t:s0\n"), nil, nil, nil)

	// A shorter-stem specific rule must not answer a <<none>> path.
	tree := stage.New()
	got, fellBack := resolveLabel(tree, "/var/lib/excluded/x", labelTestDeployUsrEtc, pol, false)
	if got != "var_t" || !fellBack {
		t.Errorf("specific rule answered a <<none>> path: got %q, fallback=%v; want var_t, true", got, fellBack)
	}

	// The image's parent chain still answers: the tree, not the
	// policy, owns that step.
	tree = stage.New()
	addLabeledDir(t, tree, StaterootVar+"/lib/excluded", "excl_t")
	got, fellBack = resolveLabel(tree, "/var/lib/excluded/x", labelTestDeployUsrEtc, pol, false)
	if got != "excl_t" || fellBack {
		t.Errorf("parent chain lost to <<none>>: got %q, fallback=%v; want excl_t, false", got, fellBack)
	}

	// The catch-alls are the policy's own lower-priority answers; a
	// <<none>> path must not take a blanket label from them either.
	polCatch := newPolicy([]byte(
		"/var/lib/excluded(/.*)?  <<none>>\n"+
			"/var/.*                 system_u:object_r:blank_t:s0\n"), nil, nil, nil)
	got, fellBack = resolveLabel(stage.New(), "/var/lib/excluded/x", labelTestDeployUsrEtc, polCatch, false)
	if got != "var_t" || !fellBack {
		t.Errorf("catch-all answered a <<none>> path: got %q, fallback=%v; want var_t, true", got, fellBack)
	}
}

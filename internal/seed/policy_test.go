package seed

import (
	"testing"

	"github.com/alebcay/naedoko/internal/stage"
)

// fcRealistic mirrors the shape of a real Fedora policy: subtree-root
// catch-alls answer everything, specific rules answer named paths,
// and a -d rule keys a directory.
const fcRealistic = `# comment
/.*                     system_u:object_r:default_t:s0
/etc/.*hostname.*       -- system_u:object_r:hostname_etc_t:s0
/etc/.*                 system_u:object_r:etc_t:s0
/etc/hostname           system_u:object_r:hostname_etc_t:s0
/etc/hosts              -- system_u:object_r:net_conf_t:s0
/etc/(bar|baz)          system_u:object_r:bar_etc_t:s0
/var/.*                 system_u:object_r:var_t:s0
/var/lib/ucore(/.*)?    system_u:object_r:ucore_var_lib_t:s0
/var/lib/data           -d system_u:object_r:data_dir_t:s0
/var/lib/data           system_u:object_r:data_file_t:s0
/var/lib/excluded(/.*)? <<none>>
/var/log/pipe           -p system_u:object_r:pipe_t:s0
/etc/tie                system_u:object_r:literal_t:s0
/etc/tie.*              system_u:object_r:regex_t:s0
`

func loadRealistic(t *testing.T, local, subs string) *policy {
	t.Helper()
	return newPolicy([]byte(fcRealistic), []byte(local), []byte(subs), nil)
}

func TestParseFileContexts(t *testing.T) {
	p := loadRealistic(t, "", "")
	if len(p.entries) != 14 {
		t.Fatalf("entries = %d, want 14 (comment and blank skipped)", len(p.entries))
	}
	byType := map[string]bool{}
	for _, e := range p.entries {
		byType[e.typ] = true
	}
	for _, want := range []string{"default_t", "etc_t", "hostname_etc_t", "net_conf_t", "bar_etc_t", "var_t", "ucore_var_lib_t", "data_dir_t", "data_file_t", "pipe_t"} {
		if !byType[want] {
			t.Errorf("the parsed entries miss type %s", want)
		}
	}
}

func TestMatchRealistic(t *testing.T) {
	p := loadRealistic(t, "", "")
	cases := []struct {
		path     string
		isDir    bool
		want     string
		specific bool
	}{
		// A specific regex rule whose stem is the subtree root beats
		// the /etc catch-all.
		{"/etc/hostname", false, "hostname_etc_t", true},
		// -- is a regular-file constraint.
		{"/etc/hosts", false, "net_conf_t", true},
		// The catch-all answers with specific=false.
		{"/etc/unknown", false, "etc_t", false},
		{"/var/unknown", false, "var_t", false},
		{"/srv/unknown", false, "default_t", false},
		// A mode-matching constraint beats the unconstrained rule.
		{"/var/lib/data", true, "data_dir_t", true},
		{"/var/lib/data", false, "data_file_t", true},
		// -p never matches a file or directory lookup.
		{"/var/log/pipe", false, "var_t", false},
		// Anchored: the pattern needs "hostname" inside the path.
		{"/etc/hosts2", false, "etc_t", false},
		// The .* tails match any suffix: hostname2 keys hostname_etc_t.
		{"/etc/hostname2", false, "hostname_etc_t", true},
		// A literal spec beats a later regex at the same stem.
		{"/etc/tie", false, "literal_t", true},
		{"/etc/tie2", false, "regex_t", true},
		// <<none>> wins the contest with an empty type: the policy
		// deliberately excludes the path.
		{"/var/lib/excluded", true, "", true},
		{"/var/lib/excluded/x", false, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			got, specific := p.match(tc.path, tc.isDir)
			if got != tc.want || specific != tc.specific {
				t.Errorf("match(%q, dir=%v) = %q, specific=%v; want %q, %v", tc.path, tc.isDir, got, specific, tc.want, tc.specific)
			}
		})
	}
}

func TestMatchSubsAliases(t *testing.T) {
	// Fedora maps the ostree /var aliases; a seeded path under an
	// alias resolves through the substituted path.
	p := newPolicy([]byte(fcRealistic), nil,
		[]byte("/var/roothome /root\n/var/home /home\n"), nil)
	// The policy above has no /root rule; use a dedicated one.
	p = newPolicy([]byte(
		"/root/\\.ssh(/.*)?  system_u:object_r:ssh_home_t:s0\n"+
			"/var/.*             system_u:object_r:var_t:s0\n"), nil,
		[]byte("/var/roothome /root\n"), nil)
	got, specific := p.match("/var/roothome/.ssh/authorized_keys", false)
	if got != "ssh_home_t" || !specific {
		t.Errorf("aliased lookup = %q, specific=%v; want ssh_home_t, true", got, specific)
	}
	// Without a matching alias the path answers as itself.
	if got, _ := p.match("/var/lib/other", false); got != "var_t" {
		t.Errorf("unaliased lookup = %q, want var_t", got)
	}
}

func TestMatchLocalOverrides(t *testing.T) {
	p := newPolicy([]byte("/etc/motd  system_u:object_r:etc_t:s0\n"),
		[]byte("/etc/motd  system_u:object_r:local_motd_t:s0\n"), nil, nil)
	if got, _ := p.match("/etc/motd", false); got != "local_motd_t" {
		t.Errorf("local override lost: got %q, want local_motd_t", got)
	}
}

func TestMatchMLSLevels(t *testing.T) {
	p := newPolicy([]byte("/etc/mls system_u:object_r:mls_t:s0:c0.c255\n"), nil, nil, nil)
	if got, _ := p.match("/etc/mls", false); got != "mls_t" {
		t.Errorf("MLS lookup = %q, want mls_t", got)
	}
}

// TestMatchLiteralBeatsRegexAtEqualStem: libsemanage sorts literal
// specs after regexes at equal stems, and the last match wins, so the
// literal answers the exact path whatever the file order says.
func TestMatchLiteralBeatsRegexAtEqualStem(t *testing.T) {
	orders := []string{
		"/etc/tie    system_u:object_r:literal_t:s0\n/etc/tie.*  system_u:object_r:regex_t:s0\n",
		"/etc/tie.*  system_u:object_r:regex_t:s0\n/etc/tie    system_u:object_r:literal_t:s0\n",
	}
	for _, fc := range orders {
		p := newPolicy([]byte(fc), nil, nil, nil)
		if got, _ := p.match("/etc/tie", false); got != "literal_t" {
			t.Errorf("file order %q: match(/etc/tie) = %q, want literal_t", fc, got)
		}
		if got, _ := p.match("/etc/tie2", false); got != "regex_t" {
			t.Errorf("file order %q: match(/etc/tie2) = %q, want regex_t", fc, got)
		}
	}
}

func TestMatchNoPolicy(t *testing.T) {
	var p *policy
	if got, specific := p.match("/etc/hostname", false); got != "" || specific {
		t.Errorf("nil policy answered: %q, %v", got, specific)
	}
}

// addFileContexts adds a file_contexts file under the named policy
// directory of the deployment. The file holds one rule. The rule
// carries the given type. The type tells the test which policy
// answered a lookup.
func addFileContexts(t *testing.T, tree *stage.Tree, policyName, typ string) {
	t.Helper()
	path := seedTestDeployPrefix + "/usr/etc/selinux/" + policyName + "/contexts/files/file_contexts"
	rule := "/etc/motd  system_u:object_r:" + typ + ":s0\n"
	if err := tree.AddFile(path, []byte(rule), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
}

// TestLoadPolicyFallbackPrefersTargeted: an image without a
// selinux/config can ship more than one policy. The fallback must pick
// targeted. Targeted is the Fedora-family default. The sorted scan
// alone picks mls first, and mls is the wrong policy for such an
// image.
func TestLoadPolicyFallbackPrefersTargeted(t *testing.T) {
	tree := newDeployTree(t)
	addFileContexts(t, tree, "mls", "mls_motd_t")
	addFileContexts(t, tree, "targeted", "targeted_motd_t")
	p := loadPolicy(tree, seedTestDeployPrefix+"/usr/etc")
	if p == nil {
		t.Fatal("loadPolicy found no policy")
	}
	got, specific := p.match("/etc/motd", false)
	if got != "targeted_motd_t" || !specific {
		t.Errorf("the config-less fallback resolved %q, specific=%v; want targeted_motd_t", got, specific)
	}
}

// TestLoadPolicyConfigSelectsPolicy: the SELINUXTYPE line in
// selinux/config selects the policy. The targeted preference applies
// only without a config. With a config the named policy wins, even
// when targeted is also present.
func TestLoadPolicyConfigSelectsPolicy(t *testing.T) {
	tree := newDeployTree(t)
	addFileContexts(t, tree, "mls", "mls_motd_t")
	addFileContexts(t, tree, "targeted", "targeted_motd_t")
	cfg := seedTestDeployPrefix + "/usr/etc/selinux/config"
	if err := tree.AddFile(cfg, []byte("SELINUXTYPE=mls\n"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	p := loadPolicy(tree, seedTestDeployPrefix+"/usr/etc")
	if p == nil {
		t.Fatal("loadPolicy found no policy")
	}
	if got, _ := p.match("/etc/motd", false); got != "mls_motd_t" {
		t.Errorf("the config-selected policy lost: got %q, want mls_motd_t", got)
	}
}

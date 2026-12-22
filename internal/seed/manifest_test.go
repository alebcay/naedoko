package seed

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validManifest is the base for the rejection cases; each case replaces
// one line of it.
const validManifest = `
[[machines]]
name = "hci-01"
machine_id = "0123456789abcdef0123456789abcdef"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  mode = 0o600
  content = "hci-01\n"
  label = "var_lib_t"
`

// writeManifest writes content to a manifest file and returns its path.
func writeManifest(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "seed.toml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hosts"), []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "seed.toml")
	content := `
[[machines]]
name = "hci-01"
machine_id = "0123456789abcdef0123456789abcdef"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  mode = 0o600
  content = "hci-01\n"
  label = "var_lib_t"

  [[machines.files]]
  path = "/var/etc/hosts"
  mode = 0o644
  source = "hosts"

  [[machines.files]]
  path = "/var/lib/k3s/config.yaml"
  content = "selinux: true\n"
`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(m.Machines) != 1 {
		t.Fatalf("machines = %d, want 1", len(m.Machines))
	}
	mc := m.Machines[0]
	if mc.Name != "hci-01" || mc.MachineID != "0123456789abcdef0123456789abcdef" {
		t.Errorf("machine = %+v", mc)
	}
	if len(mc.Files) != 3 {
		t.Fatalf("files = %d, want 3", len(mc.Files))
	}
	f0 := mc.Files[0]
	if f0.Path != "/var/lib/ucore/hostname" || f0.Mode != 0o600 || string(f0.Content) != "hci-01\n" || f0.Label != "var_lib_t" {
		t.Errorf("stanza 0 = %+v", f0)
	}
	f1 := mc.Files[1]
	if f1.Mode != 0o644 || string(f1.Content) != "127.0.0.1 localhost\n" {
		t.Errorf("source stanza = %+v", f1)
	}
	f2 := mc.Files[2]
	if f2.Mode != 0o600 {
		t.Errorf("stanza without mode: mode = %o, want 0o600 (the default)", f2.Mode)
	}
}

func TestLoadRejects(t *testing.T) {
	twoMachines := `
[[machines]]
name = "hci-01"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "hci-01\n"

[[machines]]
name = "hci-02"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "hci-02\n"
`
	cases := []struct {
		name     string
		manifest string
		wantErr  string
	}{
		{
			"no machines",
			``,
			"no machines",
		},
		{
			"duplicate machine name",
			strings.Replace(twoMachines, `name = "hci-02"`, `name = "hci-01"`, 1),
			"appears twice",
		},
		{
			"bad machine name",
			strings.Replace(validManifest, `name = "hci-01"`, `name = "hci_01"`, 1),
			"host name",
		},
		{
			"bad machine id",
			strings.Replace(validManifest, `machine_id = "0123456789abcdef0123456789abcdef"`, `machine_id = "NotHex"`, 1),
			"machine_id",
		},
		{
			"reserved path",
			strings.Replace(validManifest, `path = "/var/lib/ucore/hostname"`, `path = "/var/lib/dbus/machine-id"`, 1),
			"reserved",
		},
		{
			"path outside var and etc",
			strings.Replace(validManifest, `path = "/var/lib/ucore/hostname"`, `path = "/usr/bin/x"`, 1),
			"must start with /var/ or /etc/",
		},
		{
			"unsafe path",
			strings.Replace(validManifest, `path = "/var/lib/ucore/hostname"`, `path = "/var/../etc/hosts"`, 1),
			"invalid path",
		},
		{
			"name segment too long",
			strings.Replace(validManifest, `path = "/var/lib/ucore/hostname"`, `path = "/var/`+strings.Repeat("a", 256)+`"`, 1),
			"255 bytes",
		},
		{
			"mode above the range",
			strings.Replace(validManifest, `mode = 0o600`, `mode = 0o10000`, 1),
			"mode",
		},
		{
			"content and source together",
			strings.Replace(validManifest, `content = "hci-01\n"`, `content = "x"
  source = "hosts"`, 1),
			"exactly one of content and source",
		},
		{
			"neither content nor source",
			strings.Replace(validManifest, `  content = "hci-01\n"
  label = "var_lib_t"`, `  label = "var_lib_t"`, 1),
			"exactly one of content and source",
		},
		{
			"missing source file",
			strings.Replace(validManifest, `content = "hci-01\n"`, `source = "absent.txt"`, 1),
			"source",
		},
		{
			"bad label charset",
			strings.Replace(validManifest, `label = "var_lib_t"`, `label = "var-lib_t!"`, 1),
			"label",
		},
		{
			"unknown stanza key",
			strings.Replace(validManifest, `mode = 0o600`, `mode = 0o600
  lable = "var_lib_t"`, 1),
			"lable",
		},
		{
			"unknown machine key",
			strings.Replace(validManifest, `machine_id = "0123456789abcdef0123456789abcdef"`, `machine_id = "0123456789abcdef0123456789abcdef"
machine-id = "x"`, 1),
			"machine-id",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeManifest(t, tc.manifest))
			if err == nil {
				t.Fatalf("Load accepted an invalid manifest (%s)", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

// TestLoadRejectsDuplicateStanzaPath: two stanzas with one path in a
// machine are an error, not a silent overwrite.
func TestLoadRejectsDuplicateStanzaPath(t *testing.T) {
	manifest := strings.Replace(validManifest, `content = "hci-01\n"
  label = "var_lib_t"`, `content = "hci-01\n"
  label = "var_lib_t"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "again\n"`, 1)
	_, err := Load(writeManifest(t, manifest))
	if err == nil {
		t.Fatal("Load accepted two stanzas with the same path")
	}
	if !strings.Contains(err.Error(), "appears twice") {
		t.Errorf("error = %q, want it to name the duplicate path", err)
	}
}

// TestLoadRejectsBadPathPrefix: the /var/ and /etc/ rule matches whole
// segments; a path that merely starts with the prefix text is rejected
// (Review Focus 1).
func TestLoadRejectsBadPathPrefix(t *testing.T) {
	for _, p := range []string{"/etcy/hosts", "/varfoo/x", "/etc", "/var"} {
		manifest := strings.Replace(validManifest, `path = "/var/lib/ucore/hostname"`, `path = "`+p+`"`, 1)
		_, err := Load(writeManifest(t, manifest))
		if err == nil {
			t.Errorf("path %q was accepted; the prefix rule must match /var/ or /etc/ exactly", p)
		} else if !strings.Contains(err.Error(), "must start with /var/ or /etc/") {
			t.Errorf("path %q: error = %q, want the prefix rule", p, err)
		}
	}
}

func TestSelect(t *testing.T) {
	one := LoadOrFatal(t, validManifest)
	if mc, err := one.Select(""); err != nil || mc.Name != "hci-01" {
		t.Errorf("Select(\"\") on one machine = %v, %v; want hci-01", mc, err)
	}
	if mc, err := one.Select("hci-01"); err != nil || mc.Name != "hci-01" {
		t.Errorf("Select(hci-01) = %v, %v", mc, err)
	}
	if _, err := one.Select("zzz"); err == nil || !strings.Contains(err.Error(), "has no machine") {
		t.Errorf("Select(zzz) error = %v, want it to name the missing machine", err)
	}

	two := `
[[machines]]
name = "hci-01"
  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "a\n"

[[machines]]
name = "hci-02"
  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "b\n"
`
	m2 := LoadOrFatal(t, two)
	if _, err := m2.Select(""); err == nil || !strings.Contains(err.Error(), "--node") {
		t.Errorf("Select(\"\") on two machines error = %v, want it to name --node", err)
	}
	if mc, err := m2.Select("hci-02"); err != nil || mc.Name != "hci-02" {
		t.Errorf("Select(hci-02) = %v, %v", mc, err)
	}
}

// TestLoadExampleSeedManifest locks the shipped example to the parser:
// a manifest the docs tell people to copy must load as-is.
func TestLoadExampleSeedManifest(t *testing.T) {
	m, err := Load(filepath.Join("..", "..", "..", "examples", "seed", "hci-01.toml"))
	if err != nil {
		t.Fatalf("Load(examples/seed/hci-01.toml): %v", err)
	}
	if len(m.Machines) != 1 {
		t.Fatalf("machines = %d, want 1", len(m.Machines))
	}
	mc, err := m.Select("")
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if mc.Name != "hci-01" || mc.MachineID != "" {
		t.Errorf("machine = %+v, want hci-01 with an empty (generated) machine id", mc)
	}
	if len(mc.Files) == 0 {
		t.Error("the example machine holds no file stanzas")
	}
}

// TestLoadGeneratorGoldenManifest: the generator's golden output is
// the tool's input contract; this test loads both machines with the
// tool's own parser, so a schema change on either side fails a suite.
func TestLoadGeneratorGoldenManifest(t *testing.T) {
	for _, name := range []string{"hci-01", "hci-02"} {
		m, err := Load(filepath.Join("..", "..", "..", "seedgen", "testdata", "golden", name+".toml"))
		if err != nil {
			t.Fatalf("Load the generator golden manifest %s: %v", name, err)
		}
		mc, err := m.Select("")
		if err != nil {
			t.Fatalf("Select(%s): %v", name, err)
		}
		if mc.Name != name || mc.MachineID != "" {
			t.Errorf("machine = %+v, want %s with an empty (generated) machine id", mc, name)
		}
		for _, want := range []string{"/var/lib/ucore/hostname", "/var/lib/k3s/env", "/var/lib/k3s/config.yaml"} {
			found := false
			for _, f := range mc.Files {
				if f.Path == want {
					found = true
				}
			}
			if !found {
				t.Errorf("the golden manifest %s is missing the stanza %s", name, want)
			}
		}
	}
}

// LoadOrFatal loads a manifest that must be valid.
func LoadOrFatal(t *testing.T, content string) *Manifest {
	t.Helper()
	m, err := Load(writeManifest(t, content))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

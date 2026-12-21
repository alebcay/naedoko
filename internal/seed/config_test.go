package seed

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validTable = `
[cluster]
name = "hci"
token = "tok"
dns = false

[nodes.hci-01]
role = "init"
ip = "192.168.1.11/24"
gateway = "192.168.1.1"
dns_servers = ["192.168.1.1"]
interface = "enp1s0"

[nodes.hci-02]
role = "server"
ip = "192.168.1.12/24"
interface = "enp1s0"
`

// writeTable writes content to a temporary node table and returns its path.
func writeTable(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nodes.toml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	c, err := Load(writeTable(t, validTable))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Cluster.Name != "hci" || c.Cluster.Token != "tok" || c.Cluster.DNS {
		t.Errorf("cluster = %+v", c.Cluster)
	}
	if len(c.Nodes) != 2 {
		t.Fatalf("nodes = %d, want 2", len(c.Nodes))
	}
	n1 := c.Nodes["hci-01"]
	if n1.Name != "hci-01" || n1.Role != "init" || n1.IP != "192.168.1.11/24" ||
		n1.Gateway != "192.168.1.1" || n1.Interface != "enp1s0" {
		t.Errorf("hci-01 = %+v", n1)
	}
	if len(n1.DNSServers) != 1 || n1.DNSServers[0] != "192.168.1.1" {
		t.Errorf("dns_servers = %v", n1.DNSServers)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent.toml")); err == nil {
		t.Error("Load of a missing file must fail")
	}
}

func TestLoadErrors(t *testing.T) {
	cases := []struct {
		name    string
		table   string
		wantErr string
	}{
		{
			"unknown role",
			strings.Replace(validTable, `role = "server"`, `role = "agent"`, 1),
			"role",
		},
		{
			"two init nodes",
			strings.Replace(validTable, `role = "server"`, `role = "init"`, 1),
			"exactly one",
		},
		{
			"no init node",
			strings.Replace(validTable, `role = "init"`, `role = "server"`, 1),
			"exactly one",
		},
		{
			"init without ip and no dns",
			strings.Replace(validTable, `ip = "192.168.1.11/24"`, `ip = ""`, 1),
			"init",
		},
		{
			"node without interface",
			strings.Replace(validTable, `interface = "enp1s0"`, `interface = ""`, 1),
			"interface",
		},
		{
			"ip without cidr prefix",
			strings.Replace(validTable, `ip = "192.168.1.11/24"`, `ip = "192.168.1.11"`, 1),
			"CIDR",
		},
		{
			"bad node name",
			strings.Replace(validTable, "[nodes.hci-01]", "[nodes.hci_01]", 1),
			"name",
		},
		{
			"bad machine id",
			strings.Replace(validTable, `dns_servers = ["192.168.1.1"]`, `dns_servers = ["192.168.1.1"]
machine_id = "NotHex"`, 1),
			"machine",
		},
		{
			"empty cluster name",
			strings.Replace(validTable, `name = "hci"`, `name = ""`, 1),
			"cluster name",
		},
		{
			"token with a control character",
			strings.Replace(validTable, `token = "tok"`, `token = "to\x01k"`, 1),
			"token",
		},
		{
			"extra_env with a newline",
			strings.Replace(validTable, `dns_servers = ["192.168.1.1"]`, `dns_servers = ["192.168.1.1"]
extra_env = ["K3S_TOKEN=evil\nK3S_URL=x"]`, 1),
			"extra_env",
		},
		{
			"interface with a newline",
			strings.Replace(validTable, `interface = "enp1s0"`, `interface = "enp1s0\n[ipv4]\nmethod=disabled"`, 1),
			"interface",
		},
		{
			"interface with a colon",
			strings.Replace(validTable, `interface = "enp1s0"`, `interface = "en:p1s0"`, 1),
			"interface",
		},
		{
			"interface too long",
			strings.Replace(validTable, `interface = "enp1s0"`, `interface = "0123456789abcdef"`, 1),
			"interface",
		},
		{
			"gateway not an address",
			strings.Replace(validTable, `gateway = "192.168.1.1"`, `gateway = "gateway.example"`, 1),
			"gateway",
		},
		{
			"gateway with a newline",
			strings.Replace(validTable, `gateway = "192.168.1.1"`, `gateway = "192.168.1.1\n[ipv4]\nmethod=disabled"`, 1),
			"gateway",
		},
		{
			"bad dns server",
			strings.Replace(validTable, `dns_servers = ["192.168.1.1"]`, `dns_servers = ["192.168.1.1", "not-a-server"]`, 1),
			"dns_servers",
		},
		{
			"dns server with a newline",
			strings.Replace(validTable, `dns_servers = ["192.168.1.1"]`, `dns_servers = ["192.168.1.1\n[ipv4]\nmethod=disabled"]`, 1),
			"dns_servers",
		},
		{
			"tls_san with a control character",
			strings.Replace(validTable, `dns_servers = ["192.168.1.1"]`, `dns_servers = ["192.168.1.1"]
tls_san = ["hci-01\nmethod=disabled"]`, 1),
			"tls_san",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeTable(t, tc.table))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Load() error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestInitWithoutIPWithDNS(t *testing.T) {
	table := strings.Replace(validTable, "dns = false", "dns = true", 1)
	table = strings.Replace(table, `ip = "192.168.1.11/24"
gateway = "192.168.1.1"
`, "", 1)
	if _, err := Load(writeTable(t, table)); err != nil {
		t.Errorf("init on DHCP with dns=true must load: %v", err)
	}
}

func TestLoadExampleNodesToml(t *testing.T) {
	// The example file in the main repository is the input contract of
	// the seeder; it must load with the parser as-is.
	path := filepath.Join("..", "..", "..", "examples", "nodes.toml")
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load(examples/nodes.toml): %v", err)
	}
	if c.Cluster.Name != "hci" {
		t.Errorf("cluster name = %q, want hci", c.Cluster.Name)
	}
	if len(c.Nodes) != 2 {
		t.Errorf("nodes = %d, want 2", len(c.Nodes))
	}
	if n := c.Nodes["hci-01"]; n == nil || n.Role != "init" || n.Interface != "enp1s0" {
		t.Errorf("hci-01 = %+v", n)
	}
}

func TestCredentialFiles(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(keys, []byte("ssh-ed25519 AAAA test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shadow := filepath.Join(dir, "shadow-core")
	if err := os.WriteFile(shadow, []byte("$y$hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	table := strings.Replace(validTable, `token = "tok"`,
		`token = "tok"
authorized_keys = "`+keys+`"
shadow_core = "`+shadow+`"`, 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	k := fileByPath(t, files, "/var/lib/ucore/authorized_keys")
	if string(k.Content) != "ssh-ed25519 AAAA test\n" || k.Mode != 0o600 {
		t.Errorf("authorized_keys = %q mode %o", k.Content, k.Mode)
	}
	s := fileByPath(t, files, "/var/lib/ucore/shadow-core")
	if string(s.Content) != "$y$hash\n" || s.Mode != 0o600 {
		t.Errorf("shadow-core = %q mode %o", s.Content, s.Mode)
	}
}

func TestCredentialFileMissing(t *testing.T) {
	table := strings.Replace(validTable, `token = "tok"`,
		`token = "tok"
authorized_keys = "/nonexistent/keys"`, 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := c.FilesFor("hci-01", []byte(imageK3sConfig)); err == nil {
		t.Error("FilesFor must fail when the authorized_keys file is missing")
	}
}

func TestGenerateToken(t *testing.T) {
	// A single-node table generates a token and prints it exactly once.
	single := strings.Replace(validTable, `token = "tok"`, `token = ""`, 1)
	single = strings.Replace(single, `[nodes.hci-02]
role = "server"
ip = "192.168.1.12/24"
interface = "enp1s0"
`, "", 1)
	c, err := Load(writeTable(t, single))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var buf bytes.Buffer
	tok1, err := c.GenerateToken(&buf)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	tok2, err := c.GenerateToken(&buf)
	if err != nil {
		t.Fatalf("GenerateToken again: %v", err)
	}
	if tok1 == "" || tok1 != tok2 {
		t.Errorf("tokens differ or empty: %q vs %q", tok1, tok2)
	}
	if n := strings.Count(buf.String(), tok1); n != 1 {
		t.Errorf("token printed %d times, want exactly 1", n)
	}
}

func TestGenerateTokenMultiNodeRefused(t *testing.T) {
	// A multi-node table must not generate a token: every node of the
	// cluster needs the same value, so the operator pins it in the table.
	table := strings.Replace(validTable, `token = "tok"`, `token = ""`, 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, err = c.GenerateToken(nil)
	if err == nil {
		t.Fatal("GenerateToken must refuse a multi-node table with no token")
	}
	if !strings.Contains(err.Error(), "same token") {
		t.Errorf("error = %q, want it to mention the same token", err)
	}
}

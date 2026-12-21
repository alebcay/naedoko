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

func TestGenerateToken(t *testing.T) {
	table := strings.Replace(validTable, `token = "tok"`, `token = ""`, 1)
	c, err := Load(writeTable(t, table))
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

package seed

import (
	"strings"
	"testing"
)

const imageK3sConfig = `write-kubeconfig-mode: "0600"
selinux: true
`

func loadValid(t *testing.T) *Config {
	t.Helper()
	c, err := Load(writeTable(t, validTable))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := c.GenerateToken(nil); err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	return c
}

func fileByPath(t *testing.T, files []File, path string) File {
	t.Helper()
	for _, f := range files {
		if f.VarPath == path {
			return f
		}
	}
	t.Fatalf("no seed file at %s; got %v", path, paths(files))
	return File{}
}

func paths(files []File) []string {
	var out []string
	for _, f := range files {
		out = append(out, f.VarPath)
	}
	return out
}

func TestMachineIDPinned(t *testing.T) {
	table := strings.Replace(validTable, `dns_servers = ["192.168.1.1"]`,
		`dns_servers = ["192.168.1.1"]
machine_id = "0123456789abcdef0123456789abcdef"`, 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	f := fileByPath(t, files, "/var/lib/dbus/machine-id")
	if string(f.Content) != "0123456789abcdef0123456789abcdef\n" {
		t.Errorf("machine-id content = %q", f.Content)
	}
	if f.Mode != 0o600 {
		t.Errorf("machine-id mode = %o, want 0600", f.Mode)
	}
	if f.Label == "" {
		t.Error("machine-id needs a label")
	}
}

func TestMachineIDRandom(t *testing.T) {
	c := loadValid(t)
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	f := fileByPath(t, files, "/var/lib/dbus/machine-id")
	if !machineIDRe.MatchString(strings.TrimSpace(string(f.Content))) {
		t.Errorf("machine-id content = %q, want 32 lowercase hex", f.Content)
	}
}

func TestHostnameFile(t *testing.T) {
	c := loadValid(t)
	files, err := c.FilesFor("hci-02", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	f := fileByPath(t, files, "/var/lib/ucore/hostname")
	if string(f.Content) != "hci-02\n" {
		t.Errorf("hostname content = %q", f.Content)
	}
	if f.Mode != 0o600 {
		t.Errorf("hostname mode = %o, want 0600", f.Mode)
	}
}

func TestNMKeyfile(t *testing.T) {
	c := loadValid(t)
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	f := fileByPath(t, files, "/var/etc/NetworkManager/system-connections/hci-01.nmconnection")
	got := string(f.Content)
	for _, want := range []string{
		"[connection]", "id=hci-01", "type=ethernet", "interface-name=enp1s0",
		"[ipv4]", "method=manual", "address1=192.168.1.11/24", "gateway=192.168.1.1",
		"dns=192.168.1.1;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("keyfile missing %q:\n%s", want, got)
		}
	}
	if f.Mode != 0o600 {
		t.Errorf("keyfile mode = %o, want 0600", f.Mode)
	}
}

func TestNMKeyfileAbsentOnDHCP(t *testing.T) {
	table := strings.Replace(validTable, "dns = false", "dns = true", 1)
	table = strings.Replace(table, `ip = "192.168.1.12/24"
`, "", 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	files, err := c.FilesFor("hci-02", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	for _, f := range files {
		if strings.Contains(f.VarPath, "system-connections") {
			t.Errorf("DHCP node must not get a keyfile: %v", f.VarPath)
		}
	}
}

func TestHostsFile(t *testing.T) {
	c := loadValid(t)
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	f := fileByPath(t, files, "/var/etc/hosts")
	got := string(f.Content)
	for _, want := range []string{
		"127.0.0.1 localhost localhost.localdomain",
		"::1 localhost",
		"192.168.1.11 hci-01",
		"192.168.1.12 hci-02",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("hosts missing %q:\n%s", want, got)
		}
	}
	if f.Mode != 0o644 {
		t.Errorf("hosts mode = %o, want 0644", f.Mode)
	}
}

func TestHostsFileAbsentWithDNS(t *testing.T) {
	table := strings.Replace(validTable, "dns = false", "dns = true", 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	for _, f := range files {
		if f.VarPath == "/var/etc/hosts" {
			t.Error("hosts file must be absent when dns = true")
		}
	}
}

func TestEnvFileInit(t *testing.T) {
	c := loadValid(t)
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	f := fileByPath(t, files, "/var/lib/k3s/env")
	got := string(f.Content)
	for _, want := range []string{
		"K3S_TOKEN=", "\nK3S_CLUSTER_INIT=true\n", "\nK3S_NODE_NAME=hci-01\n",
		"\nK3S_CONFIG_FILE=/var/lib/k3s/config.yaml\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("env missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "K3S_URL") {
		t.Errorf("init node must not have K3S_URL:\n%s", got)
	}
	if f.Mode != 0o600 {
		t.Errorf("env mode = %o, want 0600", f.Mode)
	}
}

func TestEnvFileServer(t *testing.T) {
	c := loadValid(t)
	files, err := c.FilesFor("hci-02", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	got := string(fileByPath(t, files, "/var/lib/k3s/env").Content)
	for _, want := range []string{"\nK3S_URL=https://hci-01:6443\n", "\nK3S_NODE_NAME=hci-02\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("env missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "K3S_CLUSTER_INIT") {
		t.Errorf("server node must not have K3S_CLUSTER_INIT:\n%s", got)
	}
}

func TestEnvExtraEnv(t *testing.T) {
	table := strings.Replace(validTable, `interface = "enp1s0"

[nodes.hci-02]`, `interface = "enp1s0"
extra_env = ["K3S_DEBUG=true"]

[nodes.hci-02]`, 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	got := string(fileByPath(t, files, "/var/lib/k3s/env").Content)
	if !strings.Contains(got, "\nK3S_DEBUG=true\n") {
		t.Errorf("extra_env missing:\n%s", got)
	}
}

func TestEnvNoToken(t *testing.T) {
	table := strings.Replace(validTable, `token = "tok"`, `token = ""`, 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := c.FilesFor("hci-01", []byte(imageK3sConfig)); err == nil {
		t.Error("FilesFor must fail when the cluster token is not generated")
	}
}

func TestConfigMerge(t *testing.T) {
	c := loadValid(t)
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	f := fileByPath(t, files, "/var/lib/k3s/config.yaml")
	got := string(f.Content)
	for _, want := range []string{
		"selinux: true", `write-kubeconfig-mode: "0600"`, "flannel-iface: enp1s0",
		"node-ip: 192.168.1.11",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("config missing %q:\n%s", want, got)
		}
	}
	if f.Mode != 0o600 {
		t.Errorf("config mode = %o, want 0600", f.Mode)
	}
}

func TestConfigMergeTLSSan(t *testing.T) {
	table := strings.Replace(validTable, `dns_servers = ["192.168.1.1"]`,
		`dns_servers = ["192.168.1.1"]
tls_san = ["hci-01.example.com"]`, 1)
	c, err := Load(writeTable(t, table))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := c.GenerateToken(nil); err != nil {
		t.Fatal(err)
	}
	files, err := c.FilesFor("hci-01", []byte(imageK3sConfig))
	if err != nil {
		t.Fatalf("FilesFor: %v", err)
	}
	got := string(fileByPath(t, files, "/var/lib/k3s/config.yaml").Content)
	if !strings.Contains(got, "hci-01.example.com") {
		t.Errorf("tls-san missing:\n%s", got)
	}
}

func TestConfigMergeImageErrors(t *testing.T) {
	c := loadValid(t)
	if _, err := c.FilesFor("hci-01", nil); err == nil {
		t.Error("empty image config must fail the merge")
	}
	if _, err := c.FilesFor("hci-01", []byte(": not: valid: yaml: [")); err == nil {
		t.Error("invalid image config must fail the merge")
	}
}

func TestFilesForUnknownNode(t *testing.T) {
	c := loadValid(t)
	if _, err := c.FilesFor("hci-99", []byte(imageK3sConfig)); err == nil {
		t.Error("unknown node must fail")
	}
}

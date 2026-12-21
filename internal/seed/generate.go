package seed

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// File is one generated identity file. VarPath is /var-rooted; the
// injector writes it under the stateroot var of the image. Label is the
// SELinux type without the system_u:object_r: prefix and the s0 suffix.
type File struct {
	VarPath string
	Content []byte
	Mode    uint32
	Label   string
}

// labelFor maps a /var-rooted path to its SELinux type. The types come
// from the policy of the target image, read with matchpathcon on the
// built ucore image (2026-12-21); a restorecon on a booted machine sets
// the same types. The k3s config takes the type the policy gives
// /etc/rancher/k3s/config.yaml, so the confined k3s domain reads its own
// config type. See the design document.
func labelFor(varPath string) string {
	switch {
	case varPath == "/var/lib/dbus" || strings.HasPrefix(varPath, "/var/lib/dbus/"):
		return "system_dbusd_var_lib_t"
	case varPath == "/var/lib/k3s/config.yaml":
		return "etc_t"
	case varPath == "/var/etc/hosts":
		return "net_conf_t"
	case varPath == "/var/etc/NetworkManager":
		return "NetworkManager_etc_t"
	case strings.HasPrefix(varPath, "/var/etc/NetworkManager/"):
		return "NetworkManager_etc_rw_t"
	case varPath == "/var/etc" || strings.HasPrefix(varPath, "/var/etc/"):
		return "etc_t"
	case varPath == "/var/lib" || strings.HasPrefix(varPath, "/var/lib/"):
		return "var_lib_t"
	default:
		return "var_t"
	}
}

// hostOnly strips the CIDR prefix from an address.
func hostOnly(cidr string) string {
	if i := strings.IndexByte(cidr, '/'); i >= 0 {
		return cidr[:i]
	}
	return cidr
}

// initNode returns the name of the single init node.
func (c *Config) initNode() string {
	for name, n := range c.Nodes {
		if n.Role == "init" {
			return name
		}
	}
	return ""
}

// nodeNames returns the node names in a stable order.
func (c *Config) nodeNames() []string {
	names := make([]string, 0, len(c.Nodes))
	for name := range c.Nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// generateMachineID returns the pinned machine ID or a fresh one. The
// value is 32 lowercase hex characters.
func (n *Node) generateMachineID() (string, error) {
	if n.MachineID != "" {
		return n.MachineID, nil
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate machine-id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// nmKeyfile builds the NetworkManager keyfile for a static address.
func (n *Node) nmKeyfile() string {
	var b strings.Builder
	b.WriteString("[connection]\n")
	fmt.Fprintf(&b, "id=%s\n", n.Name)
	b.WriteString("type=ethernet\n")
	fmt.Fprintf(&b, "interface-name=%s\n", n.Interface)
	b.WriteString("[ipv4]\n")
	b.WriteString("method=manual\n")
	fmt.Fprintf(&b, "address1=%s\n", n.IP)
	if n.Gateway != "" {
		fmt.Fprintf(&b, "gateway=%s\n", n.Gateway)
	}
	if len(n.DNSServers) > 0 {
		fmt.Fprintf(&b, "dns=%s;\n", strings.Join(n.DNSServers, ";"))
	}
	return b.String()
}

// hostsFile builds the hosts file for a cluster without DNS. Only nodes
// with a static address are resolvable through it.
func (c *Config) hostsFile() string {
	var b strings.Builder
	b.WriteString("127.0.0.1 localhost localhost.localdomain\n")
	b.WriteString("::1 localhost\n")
	for _, name := range c.nodeNames() {
		n := c.Nodes[name]
		if n.IP == "" {
			continue
		}
		fmt.Fprintf(&b, "%s %s\n", hostOnly(n.IP), name)
	}
	return b.String()
}

// envFile builds the environment file that k3s.service reads. It holds
// only the variables that the k3s CLI documents.
func (c *Config) envFile(n *Node) string {
	var lines []string
	lines = append(lines, "K3S_TOKEN="+c.Cluster.Token)
	if n.Role == "init" {
		lines = append(lines, "K3S_CLUSTER_INIT=true")
	} else {
		lines = append(lines, "K3S_URL=https://"+c.initNode()+":6443")
	}
	lines = append(lines, "K3S_NODE_NAME="+n.Name)
	lines = append(lines, "K3S_CONFIG_FILE=/var/lib/k3s/config.yaml")
	lines = append(lines, n.ExtraEnv...)
	return strings.Join(lines, "\n") + "\n"
}

// k3sConfig merges the image k3s config with the per-node settings. k3s
// reads one config file, so the merged file must carry the image
// defaults. node-ip and flannel-iface have no environment variable.
func k3sConfig(n *Node, imageK3sConfig []byte) ([]byte, error) {
	if len(imageK3sConfig) == 0 {
		return nil, fmt.Errorf("the image carries no k3s config to merge")
	}
	var base map[string]any
	if err := yaml.Unmarshal(imageK3sConfig, &base); err != nil {
		return nil, fmt.Errorf("parse the image k3s config: %w", err)
	}
	base["flannel-iface"] = n.Interface
	if n.IP != "" {
		base["node-ip"] = hostOnly(n.IP)
	}
	if len(n.TLSSan) > 0 {
		base["tls-san"] = n.TLSSan
	}
	out, err := yaml.Marshal(base)
	if err != nil {
		return nil, fmt.Errorf("write the merged k3s config: %w", err)
	}
	return out, nil
}

// FilesFor generates the identity files of one node. imageK3sConfig is
// the content of /etc/rancher/k3s/config.yaml from the image; the k3s
// config file of the node merges it.
func (c *Config) FilesFor(nodeName string, imageK3sConfig []byte) ([]File, error) {
	n, ok := c.Nodes[nodeName]
	if !ok {
		return nil, fmt.Errorf("node table has no node %q", nodeName)
	}
	if c.Cluster.Token == "" {
		return nil, fmt.Errorf("the cluster token is not set; call GenerateToken first")
	}

	machineID, err := n.generateMachineID()
	if err != nil {
		return nil, err
	}
	k3sConf, err := k3sConfig(n, imageK3sConfig)
	if err != nil {
		return nil, fmt.Errorf("node %s: %w", nodeName, err)
	}

	files := []File{
		{VarPath: "/var/lib/dbus/machine-id", Content: []byte(machineID + "\n"), Mode: 0o600},
		{VarPath: "/var/lib/ucore/hostname", Content: []byte(n.Name + "\n"), Mode: 0o600},
		{VarPath: "/var/lib/k3s/env", Content: []byte(c.envFile(n)), Mode: 0o600},
		{VarPath: "/var/lib/k3s/config.yaml", Content: k3sConf, Mode: 0o600},
	}
	if n.IP != "" {
		files = append(files, File{
			VarPath: "/var/etc/NetworkManager/system-connections/" + n.Name + ".nmconnection",
			Content: []byte(n.nmKeyfile()),
			Mode:    0o600,
		})
	}
	if !c.Cluster.DNS {
		files = append(files, File{
			VarPath: "/var/etc/hosts",
			Content: []byte(c.hostsFile()),
			Mode:    0o644,
		})
	}
	// The credential files of the existing provisioning channel. The
	// table names files on the build host; the image stays free of
	// credentials. An empty path seeds nothing.
	if c.Cluster.AuthorizedKeys != "" {
		content, err := os.ReadFile(c.Cluster.AuthorizedKeys)
		if err != nil {
			return nil, fmt.Errorf("node %s: read authorized_keys: %w", nodeName, err)
		}
		files = append(files, File{
			VarPath: "/var/lib/ucore/authorized_keys",
			Content: content,
			Mode:    0o600,
		})
	}
	if c.Cluster.ShadowCore != "" {
		content, err := os.ReadFile(c.Cluster.ShadowCore)
		if err != nil {
			return nil, fmt.Errorf("node %s: read shadow_core: %w", nodeName, err)
		}
		files = append(files, File{
			VarPath: "/var/lib/ucore/shadow-core",
			Content: content,
			Mode:    0o600,
		})
	}
	for i := range files {
		files[i].Label = labelFor(files[i].VarPath)
	}
	return files, nil
}

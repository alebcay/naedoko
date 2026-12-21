// Package seed writes the machine identity of one node into the disk
// image that the builder produces.
//
// The input is a node table in TOML format. The table describes one
// cluster: shared values in the [cluster] block and one block per node.
// The seeder validates the table, generates the identity files, and
// injects them into the stateroot var of the image. See examples/nodes.toml
// in the main repository.

package seed

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// Cluster holds the shared values of the node table.
type Cluster struct {
	Name           string `toml:"name"`
	Token          string `toml:"token"`
	AuthorizedKeys string `toml:"authorized_keys"`
	ShadowCore     string `toml:"shadow_core"`
	DNS            bool   `toml:"dns"`
}

// Node holds the per-machine values of the node table.
type Node struct {
	// Name is the node key of the table block. The seeder fills it.
	Name       string   `toml:"-"`
	Role       string   `toml:"role"`
	MAC        string   `toml:"mac"`
	IP         string   `toml:"ip"`
	Gateway    string   `toml:"gateway"`
	Interface  string   `toml:"interface"`
	MachineID  string   `toml:"machine_id"`
	DNSServers []string `toml:"dns_servers"`
	TLSSan     []string `toml:"tls_san"`
	ExtraEnv   []string `toml:"extra_env"`
}

// Config is the parsed node table.
type Config struct {
	Cluster Cluster          `toml:"cluster"`
	Nodes   map[string]*Node `toml:"nodes"`
}

var (
	nameRe      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	machineIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// hasControlChar reports whether s holds a character that systemd cannot
// parse in an environment file: bytes below space, or DEL. A newline in a
// value would inject a second variable line, so the build fails on such
// values instead of writing a broken environment file.
func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// validInterfaceName applies the kernel's own rules for a network device
// name (dev_valid_name): one to fifteen bytes, with no '/', ':', space or
// control character, and not "." or "..". The value lands in the
// NetworkManager keyfile and in flannel-iface, and both need a real
// device name. A longer value cannot name a device that Linux creates.
func validInterfaceName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) >= 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '/' || c == ':' || c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// Load reads and validates a node table.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read node table: %w", err)
	}
	var c Config
	if err := toml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse node table %s: %w", path, err)
	}
	for name, n := range c.Nodes {
		n.Name = name
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("node table %s: %w", path, err)
	}
	return &c, nil
}

// validate checks the rules of the node table. Each rule has its own
// message, so the build fails with the cause, not with a guess.
func (c *Config) validate() error {
	if strings.TrimSpace(c.Cluster.Name) == "" {
		return fmt.Errorf("cluster name is empty")
	}
	if hasControlChar(c.Cluster.Token) {
		return fmt.Errorf("the cluster token holds a control character")
	}
	if len(c.Nodes) == 0 {
		return fmt.Errorf("node table has no nodes")
	}
	initCount := 0
	for name, n := range c.Nodes {
		if !nameRe.MatchString(name) {
			return fmt.Errorf("node name %q is not a valid host name", name)
		}
		switch n.Role {
		case "init":
			initCount++
		case "server":
		default:
			return fmt.Errorf("node %s: role %q is not init or server", name, n.Role)
		}
		if strings.TrimSpace(n.Interface) == "" {
			return fmt.Errorf("node %s: interface is required", name)
		}
		if !validInterfaceName(n.Interface) {
			return fmt.Errorf("node %s: interface %q is not a valid device name (one to fifteen bytes, without '/', ':', space or control characters)", name, n.Interface)
		}
		if n.Gateway != "" && net.ParseIP(n.Gateway) == nil {
			return fmt.Errorf("node %s: gateway %q is not an IP address", name, n.Gateway)
		}
		for _, d := range n.DNSServers {
			if net.ParseIP(d) == nil {
				return fmt.Errorf("node %s: dns_servers entry %q is not an IP address", name, d)
			}
		}
		for _, s := range n.TLSSan {
			if hasControlChar(s) {
				return fmt.Errorf("node %s: tls_san %q holds a control character", name, s)
			}
		}
		if n.IP != "" {
			if _, _, err := net.ParseCIDR(n.IP); err != nil {
				return fmt.Errorf("node %s: ip %q is not in CIDR notation", name, n.IP)
			}
		}
		if n.MachineID != "" && !machineIDRe.MatchString(n.MachineID) {
			return fmt.Errorf("node %s: machine_id %q must be 32 lowercase hex characters", name, n.MachineID)
		}
		for _, e := range n.ExtraEnv {
			if hasControlChar(e) {
				return fmt.Errorf("node %s: extra_env %q holds a control character", name, e)
			}
		}
	}
	if initCount != 1 {
		return fmt.Errorf("the cluster needs exactly one init node, got %d", initCount)
	}
	if !c.Cluster.DNS {
		for name, n := range c.Nodes {
			if n.Role == "init" && n.IP == "" {
				return fmt.Errorf("node %s is the init node and needs a static ip, because dns is false and the other nodes resolve its name", name)
			}
		}
	}
	return nil
}

// GenerateToken returns the cluster token. When the table has none, a
// single-node table gets a generated token that is printed exactly once,
// because no file keeps it. A multi-node table must not generate one:
// every node of the cluster needs the same value, so the operator pins
// the token in the table.
func (c *Config) GenerateToken(w io.Writer) (string, error) {
	if c.Cluster.Token != "" {
		return c.Cluster.Token, nil
	}
	if len(c.Nodes) > 1 {
		return "", fmt.Errorf("the table has %d nodes and no token; put the same token in the [cluster] block before you build the other nodes (make one with: openssl rand -hex 16)", len(c.Nodes))
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	c.Cluster.Token = hex.EncodeToString(b)
	if w != nil {
		fmt.Fprintf(w, "generated cluster token: %s (store it; the build does not keep it)\n", c.Cluster.Token)
	}
	return c.Cluster.Token, nil
}

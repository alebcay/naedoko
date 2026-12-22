// Manifest parsing for the files-only seed. A manifest holds one or
// more machines; each machine holds an optional machine ID and file
// stanzas. The booted-machine path of a stanza picks the tree
// destination: /var/... lands in the stateroot var, /etc/... lands in
// the deployment /etc. See the design document.

package seed

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/alebcay/naedoko/internal/stage"
)

// FileStanza is one file of a machine.
type FileStanza struct {
	// Path is the booted-machine path. It must start with /var/ or /etc/.
	Path string
	// Mode is the file mode. The default is 0600.
	Mode uint32
	// Content holds the file bytes, resolved from content= or source=.
	Content []byte
	// Label is an SELinux type without the system_u:object_r: prefix
	// and the :s0 suffix. An empty label resolves against the image.
	Label string
}

// Machine is one machine of a manifest.
type Machine struct {
	Name string
	// MachineID is 32 lowercase hex characters. An empty value means
	// the build generates one.
	MachineID string
	Files     []FileStanza
}

// Manifest is a parsed seed manifest.
type Manifest struct {
	// SchemaVersion is the manifest's schema version. An absent
	// schema_version key reads as 1.
	SchemaVersion int
	Machines      []*Machine
}

// reservedMachineIDPath is the file that the machine_id field owns. A
// stanza may not name it.
const reservedMachineIDPath = "/var/lib/dbus/machine-id"

var (
	nameRe      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	machineIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	labelRe     = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// rawManifest mirrors the TOML layout. Content, Source and
// SchemaVersion are pointers, so an absent field differs from a set
// one.
type rawManifest struct {
	SchemaVersion *int         `toml:"schema_version"`
	Machines      []rawMachine `toml:"machines"`
}

type rawMachine struct {
	Name      string          `toml:"name"`
	MachineID string          `toml:"machine_id"`
	Files     []rawFileStanza `toml:"files"`
}

type rawFileStanza struct {
	Path    string  `toml:"path"`
	Mode    *int64  `toml:"mode"`
	Content *string `toml:"content"`
	Source  *string `toml:"source"`
	Label   string  `toml:"label"`
}

// Load reads and validates a seed manifest. It resolves every
// source= reference, so a missing file fails here, not at seed time.
// A key the manifest schema does not know is an error: identity
// configuration must not fail silently on a typo. A schema_version
// other than 1 is an error too: the tool never guesses at a format
// it does not know.
func Load(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read seed manifest: %w", err)
	}
	var raw rawManifest
	md, err := toml.Decode(string(data), &raw)
	if err != nil {
		return nil, fmt.Errorf("parse seed manifest %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		names := make([]string, 0, len(undecoded))
		for _, key := range undecoded {
			names = append(names, strings.Join(key, "."))
		}
		return nil, fmt.Errorf("seed manifest %s holds unknown keys: %s", path, strings.Join(names, ", "))
	}
	schemaVersion := 1
	if raw.SchemaVersion != nil {
		if *raw.SchemaVersion != 1 {
			return nil, fmt.Errorf("seed manifest %s: schema_version %d is not supported (supported: 1)", path, *raw.SchemaVersion)
		}
		schemaVersion = *raw.SchemaVersion
	}
	if len(raw.Machines) == 0 {
		return nil, fmt.Errorf("seed manifest %s holds no machines", path)
	}
	manifestDir := filepath.Dir(path)
	names := map[string]bool{}
	m := &Manifest{SchemaVersion: schemaVersion, Machines: make([]*Machine, 0, len(raw.Machines))}
	for _, rm := range raw.Machines {
		if names[rm.Name] {
			return nil, fmt.Errorf("machine name %q appears twice in the manifest", rm.Name)
		}
		names[rm.Name] = true
		mc, err := buildMachine(manifestDir, rm)
		if err != nil {
			return nil, fmt.Errorf("machine %s: %w", rm.Name, err)
		}
		m.Machines = append(m.Machines, mc)
	}
	return m, nil
}

// buildMachine validates one machine and resolves its stanzas.
// manifestDir resolves relative source= paths.
func buildMachine(manifestDir string, rm rawMachine) (*Machine, error) {
	if !nameRe.MatchString(rm.Name) {
		return nil, fmt.Errorf("name %q is not a valid host name", rm.Name)
	}
	if rm.MachineID != "" && !machineIDRe.MatchString(rm.MachineID) {
		return nil, fmt.Errorf("machine_id %q must be 32 lowercase hex characters", rm.MachineID)
	}
	mc := &Machine{Name: rm.Name, MachineID: rm.MachineID}
	paths := map[string]bool{}
	for _, rf := range rm.Files {
		f, err := buildFileStanza(manifestDir, rf)
		if err != nil {
			return nil, err
		}
		if paths[f.Path] {
			return nil, fmt.Errorf("file path %q appears twice in machine %s", f.Path, rm.Name)
		}
		paths[f.Path] = true
		mc.Files = append(mc.Files, *f)
	}
	return mc, nil
}

// buildFileStanza validates one stanza and resolves its content.
func buildFileStanza(manifestDir string, rf rawFileStanza) (*FileStanza, error) {
	if rf.Path == "" {
		return nil, fmt.Errorf("a file stanza needs a path")
	}
	p, err := stage.Normalize(rf.Path)
	if err != nil {
		return nil, fmt.Errorf("file stanza: %w", err)
	}
	if !strings.HasPrefix(p, "/var/") && !strings.HasPrefix(p, "/etc/") {
		return nil, fmt.Errorf("file path %q must start with /var/ or /etc/ (the path names the booted machine, and the prefix picks the destination)", p)
	}
	if p == reservedMachineIDPath {
		return nil, fmt.Errorf("file path %q is reserved for the machine_id field", p)
	}
	mode := int64(0o600)
	if rf.Mode != nil {
		mode = *rf.Mode
		if mode < 0 || mode > 0o7777 {
			return nil, fmt.Errorf("mode %o of %q is outside 0..0o7777", mode, p)
		}
	}
	if (rf.Content == nil) == (rf.Source == nil) {
		return nil, fmt.Errorf("stanza %q needs exactly one of content and source", p)
	}
	var content []byte
	if rf.Content != nil {
		content = []byte(*rf.Content)
	} else {
		src := *rf.Source
		if src == "" {
			return nil, fmt.Errorf("stanza %q has an empty source", p)
		}
		if !filepath.IsAbs(src) {
			src = filepath.Join(manifestDir, src)
		}
		content, err = os.ReadFile(src)
		if err != nil {
			return nil, fmt.Errorf("read source file of stanza %q: %w", p, err)
		}
	}
	if rf.Label != "" && !labelRe.MatchString(rf.Label) {
		return nil, fmt.Errorf("label %q of %q is not an SELinux type (letters, digits and underscores only)", rf.Label, p)
	}
	return &FileStanza{Path: p, Mode: uint32(mode), Content: content, Label: rf.Label}, nil
}

// Select returns the machine named node. An empty node returns the only
// machine of the manifest; a manifest with several machines needs a
// name.
func (m *Manifest) Select(node string) (*Machine, error) {
	if node == "" {
		if len(m.Machines) == 1 {
			return m.Machines[0], nil
		}
		return nil, fmt.Errorf("the manifest holds %d machines; name one with --node", len(m.Machines))
	}
	for _, mc := range m.Machines {
		if mc.Name == node {
			return mc, nil
		}
	}
	return nil, fmt.Errorf("the manifest has no machine %q", node)
}

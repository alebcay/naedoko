// Package seed: Inject and Seed write identity files into the staged
// tree. See the design document for the files-only contract.

package seed

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/bootc-qcow2-builder/internal/stage"
)

// StaterootVar is the stateroot var directory inside the image. ostree
// mounts it at /var at boot, so a seed file at VarPath lands at /var plus
// VarPath on the booted machine.
const StaterootVar = "/ostree/deploy/default/var"

// selinuxXattr builds the security.selinux attribute value for a type.
// The value ends with a NUL, as libselinux writes it.
func selinuxXattr(label string) map[string][]byte {
	return map[string][]byte{"security.selinux": []byte("system_u:object_r:" + label + ":s0\x00")}
}

// ancestorsOf returns the /var-rooted ancestor directories of p, outermost
// first, excluding p itself. Example for /var/lib/dbus/machine-id: /var,
// /var/lib, /var/lib/dbus.
func ancestorsOf(p string) []string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	var out []string
	acc := ""
	for i := 0; i < len(parts)-1; i++ {
		acc += "/" + parts[i]
		out = append(out, acc)
	}
	return out
}

// InjectMachineIDKarg appends the machine ID to the options line of the
// BLS entry. The /var fallback does not work on this layout: /var is not
// visible when PID 1 establishes the machine ID, so the boot partition of
// the machine carries the value as a kernel argument. /var keeps the
// seeded file as the readable record. systemd gives the kernel argument
// the highest priority, so both sources agree.
func InjectMachineIDKarg(tree *stage.Tree, machineID, blsPath string) error {
	bls, ok := tree.Node(blsPath)
	if !ok || bls.Type != stage.TypeFile {
		return fmt.Errorf("seed: %s is missing, cannot add the machine-id kernel argument", blsPath)
	}
	lines := strings.Split(string(bls.Content), "\n")
	found := false
	for i, line := range lines {
		if strings.HasPrefix(line, "options ") {
			lines[i] = line + " systemd.machine_id=" + machineID
			found = true
		}
	}
	if !found {
		return fmt.Errorf("seed: %s has no options line", blsPath)
	}
	content := []byte(strings.Join(lines, "\n"))
	if err := tree.UpsertFile(blsPath, content, bls.Mode, bls.UID, bls.GID, bls.Xattrs, bls.ObjectHash); err != nil {
		return fmt.Errorf("seed: write %s: %w", blsPath, err)
	}
	return nil
}

// Inject writes the seed files into the stateroot var of the tree. Every
// parent directory that the image does not carry is created with a label,
// because an unlabeled directory blocks the readers of the files below it.
// A VarPath of /var/lib/x lands at StaterootVar plus /lib/x, because
// StaterootVar already ends in /var.
func Inject(tree *stage.Tree, files []File) error {
	for _, f := range files {
		for _, dir := range ancestorsOf(f.VarPath) {
			treePath := StaterootVar + strings.TrimPrefix(dir, "/var")
			if tree.Has(treePath) {
				continue
			}
			if err := tree.AddDirectory(treePath, 0o755, 0, 0, selinuxXattr(labelFor(dir))); err != nil {
				return fmt.Errorf("seed: create directory %s: %w", dir, err)
			}
		}
		treePath := StaterootVar + strings.TrimPrefix(f.VarPath, "/var")
		if err := tree.AddFile(treePath, f.Content, f.Mode, 0, 0, selinuxXattr(f.Label), ""); err != nil {
			return fmt.Errorf("seed: write %s: %w", f.VarPath, err)
		}
	}
	return nil
}

// --- the files-only injector ---

// etcIsTransient reports whether a prepare-root.conf content declares a
// transient /etc. The bare key and the etc.-prefixed key both count;
// sections and comment lines do not matter.
func etcIsTransient(conf []byte) bool {
	for _, line := range strings.Split(string(conf), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key != "transient" && key != "etc.transient" {
			continue
		}
		if strings.EqualFold(val, "true") || val == "1" {
			return true
		}
	}
	return false
}

// treeHasFileContexts reports whether the deployment ships an SELinux
// policy: a file_contexts file under /usr/etc/selinux.
func treeHasFileContexts(tree *stage.Tree, deployPrefix string) bool {
	for _, p := range tree.Paths() {
		if strings.Contains(p, "/selinux/") && strings.HasSuffix(p, "/contexts/files/file_contexts") {
			return true
		}
	}
	return false
}

// bootedToTree maps a booted-machine path to its tree location.
func bootedToTree(target, deployEtc string) string {
	switch {
	case strings.HasPrefix(target, "/var/"):
		return StaterootVar + strings.TrimPrefix(target, "/var")
	case strings.HasPrefix(target, "/etc/"):
		return deployEtc + strings.TrimPrefix(target, "/etc")
	}
	return target
}

// generateMachineID returns a fresh machine ID: 32 lowercase hex
// characters from 16 random bytes.
func generateMachineID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate machine-id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// Seed writes the machine identity of one machine into the tree. The
// booted-machine path of every stanza picks the destination: /var lands
// in the stateroot var and fails on a collision with image content;
// /etc lands in the deployment /etc and replaces the copy the image
// ships. Seed writes the machine-id file for the machine_id field —
// pinned or generated — and returns the value.
//
// deployPrefix is the deployment directory, for example
// /ostree/deploy/default/deploy/<commit>.0. logf receives warnings and
// may be nil.
func Seed(tree *stage.Tree, m *Machine, deployPrefix string, logf func(string, ...interface{})) (string, error) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	deployEtc := deployPrefix + "/etc"
	deployUsrEtc := deployPrefix + "/usr/etc"

	// A transient /etc never reads the deployment copy; an /etc stanza
	// would silently do nothing. Fail the build instead.
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "/etc/") {
			if n, ok := tree.Node(deployPrefix + "/usr/lib/ostree/prepare-root.conf"); ok && n.Type == stage.TypeFile {
				if etcIsTransient(n.Content) {
					return "", fmt.Errorf("seed: the image declares a transient /etc (prepare-root.conf), and the booted system never reads the deployment /etc; put the files under /var/ instead: %s", f.Path)
				}
			}
			break
		}
	}

	// The machine-id primitive: the file in the stateroot var.
	id := m.MachineID
	if id == "" {
		var err error
		if id, err = generateMachineID(); err != nil {
			return "", err
		}
	}
	entries := []seedEntry{{
		stanza: FileStanza{Path: "/var/lib/dbus/machine-id", Mode: 0o600, Content: []byte(id + "\n")},
	}}
	for _, f := range m.Files {
		entries = append(entries, seedEntry{stanza: f, warnOnFallback: true})
	}

	// Resolve every label before the first write, so a directory the
	// seed creates cannot supply a label to the next lookup: the image,
	// not the seed, is the source of labels.
	selinuxEnabled := treeHasFileContexts(tree, deployPrefix)
	dirLabel := map[string]string{}
	for i := range entries {
		e := &entries[i]
		if e.stanza.Label != "" {
			e.label = e.stanza.Label
		} else {
			var fellBack bool
			e.label, fellBack = resolveLabel(tree, e.stanza.Path, deployUsrEtc)
			if fellBack && e.warnOnFallback && selinuxEnabled {
				logf("seed: label for %s fell back to %s; set label= in the manifest when the booted label is wrong", e.stanza.Path, e.label)
			}
		}
		for _, dir := range ancestorsOf(e.stanza.Path) {
			if _, ok := dirLabel[dir]; !ok {
				dirLabel[dir], _ = resolveLabel(tree, dir, deployUsrEtc)
			}
		}
	}

	// Directories first, outermost first.
	dirs := make([]string, 0, len(dirLabel))
	for d := range dirLabel {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool { return strings.Count(dirs[i], "/") < strings.Count(dirs[j], "/") })
	for _, d := range dirs {
		treePath := bootedToTree(d, deployEtc)
		if tree.Has(treePath) {
			continue
		}
		if err := tree.AddDirectory(treePath, 0o755, 0, 0, selinuxXattr(dirLabel[d])); err != nil {
			return "", fmt.Errorf("seed: create directory %s: %w", d, err)
		}
	}

	// Files: /var adds (a collision with image content is a mistake),
	// /etc upserts (the stanza replaces the copy the image ships).
	for _, e := range entries {
		treePath := bootedToTree(e.stanza.Path, deployEtc)
		if strings.HasPrefix(e.stanza.Path, "/var/") {
			if err := tree.AddFile(treePath, e.stanza.Content, e.stanza.Mode, 0, 0, selinuxXattr(e.label), ""); err != nil {
				return "", fmt.Errorf("seed: write %s: %w", e.stanza.Path, err)
			}
			continue
		}
		if err := tree.UpsertFile(treePath, e.stanza.Content, e.stanza.Mode, 0, 0, selinuxXattr(e.label), ""); err != nil {
			return "", fmt.Errorf("seed: write %s: %w", e.stanza.Path, err)
		}
	}
	return id, nil
}

// seedEntry is one planned write of Seed.
type seedEntry struct {
	stanza         FileStanza
	label          string
	warnOnFallback bool
}

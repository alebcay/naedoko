package seed

import (
	"fmt"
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

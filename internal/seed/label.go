// Label resolution for the seed. An explicit label on a stanza always
// wins; this file resolves the label when the stanza has none. The
// image is the source of truth: a node that already exists there, or a
// parent of it, supplies the type. Only when the image holds nothing
// does the build fall back to a default.

package seed

import (
	"strings"

	"github.com/bootc-qcow2-builder/internal/stage"
)

// machineIDLabel is the SELinux type of /var/lib/dbus and everything
// below it. It is part of the machine-id primitive, not a per-image
// label map: the tool owns that one file, so it owns its type.
const machineIDLabel = "system_dbusd_var_lib_t"

// selinuxTypeFromXattr extracts the SELinux type from a
// security.selinux value of the form system_u:object_r:<type>:<level>
// with a trailing NUL, as libselinux writes it.
func selinuxTypeFromXattr(v []byte) (string, bool) {
	s := string(v)
	const prefix = "system_u:object_r:"
	if !strings.HasPrefix(s, prefix) {
		return "", false
	}
	if !strings.HasSuffix(s, "\x00") {
		return "", false
	}
	s = strings.TrimSuffix(s, "\x00")
	rest := s[len(prefix):]
	i := strings.IndexByte(rest, ':')
	if i < 0 {
		return "", false
	}
	typ := rest[:i]
	if !labelRe.MatchString(typ) {
		return "", false
	}
	return typ, true
}

// resolveLabel returns the SELinux type for a booted-machine path.
// deployUsrEtc is the tree path of the deployment's /usr/etc. The
// lookup order is the file itself, then its parents, mapped into the
// image: an /etc target maps to the /usr/etc subtree, a /var target
// maps to the stateroot var. The second return value reports whether
// the type is a fallback: nothing in the image supplied one, or the
// only supply was the blanket label on the subtree root itself.
//
// The machine-id primitive owns the /var/lib/dbus subtree: the walk
// stops at the subtree root, so a label on a directory outside the
// subtree never decides the type of the files inside it.
func resolveLabel(tree *stage.Tree, target string, deployUsrEtc string) (string, bool) {
	var root string
	var suffix string
	floor := ""
	switch {
	case target == "/etc" || strings.HasPrefix(target, "/etc/"):
		root, suffix = deployUsrEtc, strings.TrimPrefix(target, "/etc")
	case target == "/var" || strings.HasPrefix(target, "/var/"):
		root, suffix = StaterootVar, strings.TrimPrefix(target, "/var")
		if target == "/var/lib/dbus" || strings.HasPrefix(target, "/var/lib/dbus/") {
			floor = "/lib/dbus"
		}
	default:
		// Load rejects every other prefix.
		return "var_t", true
	}
	for {
		if n, ok := tree.Node(root + suffix); ok {
			if typ, ok2 := selinuxTypeFromXattr(n.Xattrs["security.selinux"]); ok2 {
				return typ, suffix == ""
			}
		}
		if suffix == "" || suffix == floor {
			break
		}
		i := strings.LastIndexByte(suffix, '/')
		if i <= 0 {
			suffix = ""
		} else {
			suffix = suffix[:i]
		}
	}
	// Nothing in the image supplied a type.
	if target == "/var/lib/dbus" || strings.HasPrefix(target, "/var/lib/dbus/") {
		return machineIDLabel, true
	}
	if target == "/etc" || strings.HasPrefix(target, "/etc/") {
		return "etc_t", true
	}
	return "var_t", true
}

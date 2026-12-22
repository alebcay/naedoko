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
// lookup order is: the file itself in the image tree, then a specific
// rule of the image's SELinux policy (matchpathcon), then the parent
// chain mapped into the image, then the policy's subtree-root
// catch-all rules, then the defaults. A <<none>> rule that wins the
// policy contest skips the catch-alls (the policy's own lower-priority
// answers) and the lookup continues at the parent chain. The second
// return value reports whether the type is a fallback: nothing
// specific answered, or only the blanket label of the subtree root.
//
// The machine-id primitive owns the /var/lib/dbus subtree: the parent
// walk stops at the subtree root, so a label on a directory outside
// the subtree never decides the type of the files inside it.
func resolveLabel(tree *stage.Tree, target string, deployUsrEtc string, pol *policy, isDir bool) (string, bool) {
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
	// 1. The exact node in the image tree carries the label the image
	// build already chose for this path.
	if n, ok := tree.Node(root + suffix); ok {
		if typ, ok2 := selinuxTypeFromXattr(n.Xattrs["security.selinux"]); ok2 {
			return typ, false
		}
	}
	// 2. A specific policy rule answers the way restorecon would.
	// <<none>> is the policy's deliberate exclusion of the path: no
	// lower-priority policy answer may label it, so the catch-alls in
	// step 4 are skipped; the image's parent chain below still can
	// answer, because the tree, not the policy, owns that step.
	typ, specific := pol.match(target, isDir)
	if specific && typ != "" {
		return typ, false
	}
	policyNone := specific
	// 3. The parent chain: the nearest labeled ancestor in the image.
	// The exact node was step 1, so the walk starts at the parent.
	for s := suffix; s != "" && s != floor; {
		i := strings.LastIndexByte(s, '/')
		if i <= 0 {
			s = ""
		} else {
			s = s[:i]
		}
		if n, ok := tree.Node(root + s); ok {
			if typ, ok2 := selinuxTypeFromXattr(n.Xattrs["security.selinux"]); ok2 {
				// A type that comes only from the subtree root is the
				// blanket label; it counts as a fallback.
				return typ, s == ""
			}
		}
	}
	// The machine-id primitive never consults the catch-alls: the tool
	// owns that one file, so it owns its type.
	if floor != "" {
		return machineIDLabel, true
	}
	// 4. The policy's catch-all rules: a blanket label beats only the
	// defaults, and still counts as a fallback. A <<none>> path skips
	// them: they are the policy's own lower-priority answers.
	if !policyNone {
		if typ, _ := pol.match(target, isDir); typ != "" {
			return typ, true
		}
	}
	// Nothing answered.
	if target == "/etc" || strings.HasPrefix(target, "/etc/") {
		return "etc_t", true
	}
	return "var_t", true
}

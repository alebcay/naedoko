// Policy-driven label resolution (matchpathcon). The image ships its
// own SELinux policy as file_contexts files; parsing them lets the
// seeder resolve a label the way restorecon would, for paths the
// image tree does not carry. The substitution files
// (file_contexts.subs_dist) map the ostree /var aliases
// (/var/roothome → /root, ...) to the paths the policy rules name,
// and file_contexts.local carries semanage overrides; both are part
// of what restorecon reads, so both are loaded.

package seed

import (
	"regexp"
	"sort"
	"strings"

	"github.com/alebcay/naedoko/internal/stage"
)

// fcEntry is one file_contexts rule.
type fcEntry struct {
	re       *regexp.Regexp // the anchored pattern
	stem     string         // the literal prefix before the first metacharacter
	typ      string         // the SELinux type; "" marks a <<none>> rule
	dirOnly  bool           // -d: directories only
	fileOnly bool           // --: regular files only
	never    bool           // -b -c -p -l -s: this tool looks up files and directories only
	catchAll bool           // the stem is only a subtree root: /, /etc, /var
	literal  bool           // the pattern carries no metacharacter at all
	order    int            // the line order; the last match wins ties
}

// ruleIsCatchAll reports whether a rule can only blanket a subtree:
// its pattern is the stem alone (the subtree root) or the stem plus a
// trailing .* — like Fedora's /.*, /etc/.* and /var/.* — so it
// answers every path below the stem. A rule with anything else after
// the stem (like /etc/.*hostname.*) is a specific rule.
func ruleIsCatchAll(pattern, stem string) bool {
	return pattern == stem || pattern == stem+".*"
}

// stemIsSubtreeRoot reports whether a rule stem names the root of a
// seeded subtree: "/", "/etc", "/var" (with or without a trailing
// slash). Only blanket rules with such a stem are catch-alls; they
// answer every path, so they do not count as a specific answer and
// never silence the fallback warning.
func stemIsSubtreeRoot(stem string) bool {
	switch stem {
	case "/", "/etc", "/etc/", "/var", "/var/":
		return true
	}
	return false
}

// subRule is one substitution: a path prefix the policy aliases to
// another prefix (file_contexts.subs_dist, e.g. /var/roothome /root).
type subRule struct {
	alias  string
	actual string
}

// policy is the parsed SELinux labeling policy of the image.
type policy struct {
	entries []fcEntry // the main file plus file_contexts.local
	subs    []subRule // longest alias first
}

// stemEnd returns the length of the literal prefix of a file_contexts
// pattern: everything before the first regular-expression
// metacharacter.
func stemEnd(pattern string) int {
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '.', '*', '+', '?', '[', ']', '(', ')', '{', '}', '|', '^', '$', '\\':
			return i
		}
	}
	return len(pattern)
}

// parseFcFlags parses the optional filetype constraint of a
// file_contexts line and returns how it restricts the rule. libselinux
// knows -b (block), -c (char), -d (directory), -p (pipe), -l
// (symlink), -s (socket) and -- (regular files). This tool looks up
// files and directories only, so every other kind never matches.
func parseFcFlags(flag string) (dirOnly, fileOnly, never bool) {
	switch flag {
	case "-d":
		return true, false, false
	case "--":
		return false, true, false
	default: // -b -c -p -l -s and anything unknown
		return false, false, true
	}
}

// parseFileContextsLines parses file_contexts lines into entries.
// Comment lines and blank lines are skipped; unparsable lines are
// skipped without error: a policy file may hold constructs this
// parser does not model, and an unknown rule must not fail the build.
func parseFileContextsLines(data []byte, entries *[]fcEntry, startOrder int) int {
	order := startOrder
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pattern := fields[0]
		dirOnly, fileOnly, never := false, false, false
		rest := strings.TrimSpace(strings.TrimPrefix(line, pattern))
		if strings.HasPrefix(rest, "-") {
			flag := strings.Fields(rest)[0]
			dirOnly, fileOnly, never = parseFcFlags(flag)
			rest = strings.TrimSpace(strings.TrimPrefix(rest, flag))
		}
		contextFields := strings.Fields(rest)
		if len(contextFields) == 0 {
			continue
		}
		// A <<none>> context is the rule's deliberate exclusion of the
		// path: the entry stays (a shorter-stem rule must not answer
		// what it covers) with an empty type.
		typ := ""
		if last := contextFields[len(contextFields)-1]; last != "<<none>>" {
			ctxFields := strings.Split(last, ":")
			if len(ctxFields) < 3 || ctxFields[2] == "" {
				continue
			}
			typ = ctxFields[2]
		}
		re, err := regexp.Compile("^(?:" + pattern + ")$")
		if err != nil {
			continue
		}
		stem := pattern[:stemEnd(pattern)]
		*entries = append(*entries, fcEntry{
			re:       re,
			stem:     stem,
			typ:      typ,
			dirOnly:  dirOnly,
			fileOnly: fileOnly,
			never:    never,
			catchAll: ruleIsCatchAll(pattern, stem) && stemIsSubtreeRoot(stem),
			literal:  pattern == stem,
			order:    order,
		})
		order++
	}
	return order
}

// parseSubs parses a substitution file: one "alias actual" pair per
// line.
func parseSubs(data []byte, subs *[]subRule) {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		*subs = append(*subs, subRule{alias: fields[0], actual: fields[1]})
	}
}

// newPolicy builds the policy from the main file_contexts content and
// the optional file_contexts.local and substitution files. A nil
// return means the image carries no policy.
func newPolicy(main []byte, local []byte, subsDist []byte, subs []byte) *policy {
	if len(main) == 0 {
		return nil
	}
	p := &policy{}
	order := parseFileContextsLines(main, &p.entries, 0)
	if len(local) > 0 {
		parseFileContextsLines(local, &p.entries, order)
	}
	if len(subsDist) > 0 {
		parseSubs(subsDist, &p.subs)
	}
	if len(subs) > 0 {
		parseSubs(subs, &p.subs)
	}
	// Longest alias first, like libselinux.
	sort.SliceStable(p.subs, func(i, j int) bool {
		return len(p.subs[i].alias) > len(p.subs[j].alias)
	})
	return p
}

// substitute applies the longest matching alias, the way libselinux
// resolves the ostree /var aliases before matching a rule.
func (p *policy) substitute(path string) string {
	for _, s := range p.subs {
		if strings.HasPrefix(path, s.alias) {
			return s.actual + path[len(s.alias):]
		}
	}
	return path
}

// match returns the SELinux type for path, or "" when no rule matches
// — or when the winning rule is <<none>>, the policy's deliberate
// exclusion of the path; the second value is still true then, and no
// lower-priority rule has answered. The selabel_file rules: among
// matching entries the longest stem wins; a filetype constraint that
// matches the known mode beats an unconstrained rule at the same
// stem; a literal spec beats a regex spec at the same stem (libsemanage
// sorts literals to the end and the last match wins); other ties go to
// the last entry in file order. The second value reports whether a
// rule other than a subtree-root catch-all answered (a specific
// answer).
func (p *policy) match(path string, isDir bool) (string, bool) {
	if p == nil {
		return "", false
	}
	path = p.substitute(path)
	var matches []fcEntry
	for _, e := range p.entries {
		if e.never {
			continue
		}
		if e.dirOnly && !isDir {
			continue
		}
		if e.fileOnly && isDir {
			continue
		}
		if e.re.MatchString(path) {
			matches = append(matches, e)
		}
	}
	if len(matches) == 0 {
		return "", false
	}
	// A constraint that matches the known mode (directory or not)
	// outranks an unconstrained rule at the same stem; libselinux does
	// the same when the lookup mode is known.
	rank := func(e fcEntry) int {
		if e.dirOnly || e.fileOnly {
			return 2
		}
		return 1
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if len(matches[i].stem) != len(matches[j].stem) {
			return len(matches[i].stem) > len(matches[j].stem)
		}
		if rank(matches[i]) != rank(matches[j]) {
			return rank(matches[i]) > rank(matches[j])
		}
		if matches[i].literal != matches[j].literal {
			return matches[i].literal
		}
		return matches[i].order > matches[j].order
	})
	best := matches[0]
	return best.typ, !best.catchAll
}

// loadPolicy locates the image's SELinux policy in the tree and
// parses it with its companions: the semanage overrides
// (file_contexts.local) and the /var alias substitutions
// (file_contexts.subs_dist and .subs). The SELINUXTYPE from
// /usr/etc/selinux/config selects the policy directory; without a
// config the fallback prefers targeted, else the first policy in
// sorted path order is used.
func loadPolicy(tree *stage.Tree, deployUsrEtc string) *policy {
	read := func(p string) []byte {
		if n, ok := tree.Node(p); ok && n.Type == stage.TypeFile {
			return n.Content
		}
		return nil
	}
	policyDir := ""
	if cfg := read(deployUsrEtc + "/selinux/config"); len(cfg) > 0 {
		for _, line := range strings.Split(string(cfg), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "SELINUXTYPE="); ok {
				policyDir = deployUsrEtc + "/selinux/" + strings.TrimSpace(v)
				break
			}
		}
	}
	if policyDir == "" {
		// No config: fall back to a policy directory in the tree.
		// Prefer the base name targeted. Targeted is the default
		// policy on Fedora-family systems. The plain sorted scan
		// picks mls first on a multi-policy image, and that is the
		// wrong policy for such an image. The config above stays
		// authoritative; this fallback runs only without it.
		const marker = "/contexts/files/file_contexts"
		fallback := ""
		for _, p := range tree.Paths() {
			i := strings.LastIndex(p, marker)
			if i <= 0 || !strings.Contains(p[:i], "/selinux/") {
				continue
			}
			dir := p[:i]
			if strings.HasSuffix(dir, "/targeted") {
				fallback = dir
				break
			}
			if fallback == "" {
				fallback = dir
			}
		}
		policyDir = fallback
	}
	if policyDir == "" {
		return nil
	}
	files := policyDir + "/contexts/files/"
	return newPolicy(
		read(files+"file_contexts"),
		read(files+"file_contexts.local"),
		read(files+"file_contexts.subs_dist"),
		read(files+"file_contexts.subs"),
	)
}

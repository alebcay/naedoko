// Policy-driven label resolution (matchpathcon). The image ships its
// own SELinux policy as a file_contexts file; parsing it lets the
// seeder resolve a label the way restorecon would, for paths the image
// tree does not carry.

package seed

import (
	"regexp"
	"sort"
	"strings"

	"github.com/bootc-qcow2-builder/internal/stage"
)

// fcEntry is one file_contexts rule.
type fcEntry struct {
	re         *regexp.Regexp // the anchored pattern
	stem       string         // the literal prefix before the first metacharacter
	typ        string         // the SELinux type
	dirOnly    bool           // -d: matches directories only
	fileOnly   bool           // -f: matches non-directories only
	constraint bool           // any filetype constraint is present
	order      int            // the line order; the last match wins ties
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

// ParseFileContexts parses a compiled file_contexts file. Comment
// lines and blank lines are skipped; a trailing backslash joins
// continuation lines. Entries with an unparsable pattern or context
// are skipped with no error: a policy file may hold constructs this
// parser does not model, and an unknown rule must not fail the build.
func ParseFileContexts(data []byte) ([]fcEntry, error) {
	var entries []fcEntry
	order := 0
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Continuation lines: a trailing backslash joins them.
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			line = strings.TrimSuffix(line, "\\") + " " + strings.TrimSpace(lines[i+1])
			i++
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, strings.Fields(line)[0]))
		// An optional filetype constraint: -d, -f, or -- with letters.
		dirOnly, fileOnly, constraint := false, false, false
		if strings.HasPrefix(rest, "--") {
			constraint = true
			f := strings.Fields(rest)[0]
			if len(f) > 2 {
				rest = strings.TrimSpace(strings.TrimPrefix(rest, f))
			}
		} else if strings.HasPrefix(rest, "-") {
			f := strings.Fields(rest)[0]
			if len(f) == 2 {
				constraint = true
				switch f[1] {
				case 'd':
					dirOnly = true
				case 'f':
					fileOnly = true
				}
				rest = strings.TrimSpace(strings.TrimPrefix(rest, f))
			}
		}
		pattern := strings.Fields(line)[0]
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		ctxFields := strings.Split(fields[len(fields)-1], ":")
		if len(ctxFields) < 3 {
			continue
		}
		typ := ctxFields[2]
		if typ == "" {
			continue
		}
		re, err := regexp.Compile("^(?:" + pattern + ")$")
		if err != nil {
			continue
		}
		entries = append(entries, fcEntry{
			re:         re,
			stem:       pattern[:stemEnd(pattern)],
			typ:        typ,
			dirOnly:    dirOnly,
			fileOnly:   fileOnly,
			constraint: constraint,
			order:      order,
		})
		order++
	}
	return entries, nil
}

// matchPathContext returns the SELinux type for path, or "" when no
// rule matches. The selabel_file rules: among matching entries the
// longest stem wins; ties go to the last entry in file order; an entry
// without a filetype constraint beats a constrained one at the same
// stem length.
func matchPathContext(entries []fcEntry, path string, isDir bool) string {
	var matches []fcEntry
	for _, e := range entries {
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
		return ""
	}
	// A constraint that matches the known mode (directory or not)
	// outranks an unconstrained rule at the same stem; libselinux does
	// the same when the lookup mode is known.
	rank := func(e fcEntry) int {
		if e.constraint {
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
		return matches[i].order > matches[j].order
	})
	// matches[0] is the best: longest stem, mode-matching constraint,
	// last in file order among full ties.
	return matches[0].typ
}

// findFileContexts locates the image's file_contexts policy in the
// tree and returns its content. The policy lives under the
// deployment's /usr/etc/selinux tree.
func findFileContexts(tree *stage.Tree) ([]byte, bool) {
	for _, p := range tree.Paths() {
		if strings.Contains(p, "/selinux/") && strings.HasSuffix(p, "/contexts/files/file_contexts") {
			if n, ok := tree.Node(p); ok && n.Type == stage.TypeFile {
				return n.Content, true
			}
		}
	}
	return nil, false
}

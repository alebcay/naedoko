// Package selinux assigns SELinux contexts from the file_contexts
// policy files carried inside a bootc image (Phase 8b).
//
// Container image layers carry no SELinux xattrs; bootc assigns labels
// at install time from the image's own policy. This package ports the
// libselinux selabel_file backend (libselinux/src/label_file.{c,h},
// regex.c) faithfully enough to reproduce `matchpathcon` output:
//
//   - entries come from file_contexts (input 0), file_contexts.homedirs
//     (input 1) and file_contexts.local (input 2); later inputs and
//     later lines override earlier ones,
//   - a lookup normalizes the path (duplicate and trailing slashes),
//     applies the substitution files (.subs first, then .subs_dist
//     applied to the substituted result),
//   - exact-literal entries win before any regex entry (libselinux
//     checks the deepest node's literals first),
//   - among regex entries the winner is the first full, anchored match
//     in descending (input, line) order — i.e. the last matching line,
//   - the optional type column filters by file kind; a kind-0 lookup
//     (matchpathcon without -m) considers kind-qualified entries too,
//   - the context <<none>> means "no label".
//
// Regexes are anchored as ^(?:pattern)$ with dotall semantics, exactly
// like libselinux's PCRE2 backend.
package selinux

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Kind is the file kind an entry applies to (and the kind a caller
// asks about). KindAny means "no kind restriction" — both for entries
// without a type column and for callers passing no file kind.
type Kind uint8

const (
	KindAny Kind = iota
	KindReg
	KindDir
	KindLnk
	KindChr
	KindBlk
	KindSoc
	KindFifo
)

// stringToKind maps the file_contexts type column to a Kind.
// It returns ok=false for anything that is not exactly two characters
// "-X" with X in {b,c,d,p,l,s,-}, mirroring libselinux's
// string_to_file_kind.
func stringToKind(s string) (Kind, bool) {
	if len(s) != 2 || s[0] != '-' {
		return 0, false
	}
	switch s[1] {
	case '-':
		return KindReg, true
	case 'd':
		return KindDir, true
	case 'l':
		return KindLnk, true
	case 'c':
		return KindChr, true
	case 'b':
		return KindBlk, true
	case 's':
		return KindSoc, true
	case 'p':
		return KindFifo, true
	}
	return 0, false
}

// entry is one file_contexts line.
type entry struct {
	regex   *regexp.Regexp // nil for literal entries
	literal string         // simplified literal (exact match); "" for regex entries
	kind    Kind
	context string
	input   int // input file ordinal (file_contexts=0, homedirs=1, local=2)
	line    int
}

// substitution is one line of file_contexts.subs / .subs_dist.
type substitution struct {
	src     string // aliased path (what lookups present)
	dst     string // path as configured in file_contexts
	hasWild bool   // src contains a whole-component '*'
	prefix  string // literal prefix before the '*'
}

// Labeler looks up SELinux contexts for paths.
type Labeler struct {
	entries  []*entry            // all entries, sorted by (input, line) descending
	literals map[string][]*entry // literal string -> entries, (input,line) descending
	subs     []substitution      // file_contexts.subs
	distSubs []substitution      // file_contexts.subs_dist
}

// NewLabeler parses the policy files. fileContexts is required; the
// other slices (homedirs, local, subs, subsDist) may be nil, matching
// the optional files on disk.
func NewLabeler(fileContexts, homedirs, local, subs, subsDist []byte) (*Labeler, error) {
	l := &Labeler{literals: map[string][]*entry{}}
	inputs := []struct {
		name   string
		data   []byte
		inputs int
	}{
		{"file_contexts", fileContexts, 0},
		{"file_contexts.homedirs", homedirs, 1},
		{"file_contexts.local", local, 2},
	}
	for _, in := range inputs {
		if len(in.data) == 0 {
			continue
		}
		if err := l.parseFile(in.name, in.data, in.inputs); err != nil {
			return nil, err
		}
	}
	var err error
	if l.subs, err = parseSubs(subs); err != nil {
		return nil, err
	}
	if l.distSubs, err = parseSubs(subsDist); err != nil {
		return nil, err
	}
	// Sort all entries by (input, line) descending: the first match in
	// this order is the winner, reproducing libselinux's literal-first
	// plus reverse-regex scan.
	sort.SliceStable(l.entries, func(i, j int) bool {
		a, b := l.entries[i], l.entries[j]
		if a.input != b.input {
			return a.input > b.input
		}
		return a.line > b.line
	})
	for key, es := range l.entriesByLiteral() {
		l.literals[key] = es
	}
	return l, nil
}

func (l *Labeler) entriesByLiteral() map[string][]*entry {
	grouped := map[string][]*entry{}
	for _, e := range l.entries {
		if e.regex != nil {
			continue
		}
		grouped[e.literal] = append(grouped[e.literal], e)
	}
	return grouped
}

// parseFile parses one input file's bytes into entries.
func (l *Labeler) parseFile(name string, data []byte, input int) error {
	for i, raw := range strings.Split(string(data), "\n") {
		line := i + 1
		s := strings.TrimLeft(raw, " \t\r")
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) < 2 {
			return fmt.Errorf("%s: line %d is missing fields", name, line)
		}
		if len(fields) > 3 {
			return fmt.Errorf("%s: line %d has too many fields", name, line)
		}
		pattern := fields[0]
		kind := KindAny
		context := fields[1]
		if len(fields) == 3 {
			k, ok := stringToKind(fields[1])
			if !ok {
				return fmt.Errorf("%s: line %d has invalid file type %q", name, line, fields[1])
			}
			kind = k
			context = fields[2]
		}
		e, err := newEntry(pattern, kind, context, input, line)
		if err != nil {
			return fmt.Errorf("%s: line %d: %w", name, line, err)
		}
		l.entries = append(l.entries, e)
	}
	return nil
}

// metaChars are the regex metacharacters libselinux recognizes; a
// curated set of escapes is unescaped and counts as literal.
var curatedEscapes = map[byte]bool{
	'.': true, '^': true, '$': true, '?': true, '*': true, '+': true,
	'|': true, '[': true, '(': true, '{': true, ']': true, ')': true,
	'}': true, '-': true, '_': true, ',': true,
}

// simplifyRegex unescapes curated escapes and reports whether the
// pattern is a pure literal. It mirrors libselinux's regex_simplify:
// any metacharacter (or non-curated escape) makes the pattern a regex.
func simplifyRegex(pattern string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '.', '^', '$', '?', '*', '+', '|', '[', '(', '{', ']', ')', '}':
			return "", false
		case '\\':
			i++
			if i >= len(pattern) {
				return "", false
			}
			if !curatedEscapes[pattern[i]] {
				return "", false
			}
			b.WriteByte(pattern[i])
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

func newEntry(pattern string, kind Kind, context string, input, line int) (*entry, error) {
	if lit, ok := simplifyRegex(pattern); ok {
		return &entry{literal: lit, kind: kind, context: context, input: input, line: line}, nil
	}
	// libselinux anchors as ^(?:pattern)$ with PCRE2_DOTALL.
	re, err := regexp.Compile(`(?s)^(?:` + pattern + `)$`)
	if err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", pattern, err)
	}
	return &entry{regex: re, kind: kind, context: context, input: input, line: line}, nil
}

// Lookup returns the context for path. kind is the file kind of the
// node being labeled; KindAny mirrors a mode-0 libselinux lookup (the
// matchpathcon default), where kind-qualified entries also participate.
// ok is false when no entry matches (including an explicit <<none>>
// winner).
func (l *Labeler) Lookup(path string, kind Kind) (context string, ok bool, err error) {
	if path == "" {
		return "", false, fmt.Errorf("empty path")
	}
	key := normalizeKey(path)
	key = l.substitute(key)

	// Exact literals first: the first kind-compatible entry wins
	// (entries are pre-sorted by (input, line) descending).
	for _, e := range l.literals[key] {
		if kind == KindAny || e.kind == KindAny || e.kind == kind {
			if e.context == "<<none>>" {
				return "", false, nil
			}
			return e.context, true, nil
		}
	}
	// Regex entries in (input, line) descending order: the first full,
	// anchored, kind-compatible match wins.
	for _, e := range l.entries {
		if e.regex == nil {
			continue
		}
		if kind != KindAny && e.kind != KindAny && e.kind != kind {
			continue
		}
		if !e.regex.MatchString(key) {
			continue
		}
		if e.context == "<<none>>" {
			return "", false, nil
		}
		return e.context, true, nil
	}
	return "", false, nil
}

// normalizeKey collapses duplicate slashes and drops a trailing slash,
// mirroring lookup_all().
func normalizeKey(path string) string {
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

// substitute applies the substitution files the way selabel_sub_key
// does: the user subs (.subs) first; if one matched, the dist subs
// (.subs_dist) are applied to the substituted result, otherwise to the
// original key. Each pass applies at most the first matching rule.
func (l *Labeler) substitute(key string) string {
	if s, ok := applySubs(l.subs, key); ok {
		if s2, ok2 := applySubs(l.distSubs, s); ok2 {
			return s2
		}
		return s
	}
	if s, ok := applySubs(l.distSubs, key); ok {
		return s
	}
	return key
}

// applySubs applies the first matching substitution rule, mirroring
// selabel_apply_subs (including the wildcard-component form and the
// slash-consumption rule for a "/" destination).
func applySubs(subs []substitution, key string) (string, bool) {
	for i := range subs {
		s := &subs[i]
		var consumed int
		if !s.hasWild {
			if !strings.HasPrefix(key, s.src) {
				continue
			}
			rest := key[len(s.src):]
			if rest != "" && rest[0] != '/' {
				continue // boundary check
			}
			consumed = len(s.src)
		} else {
			n, ok := matchWild(s, key)
			if !ok {
				continue
			}
			consumed = n
		}
		rest := key[consumed:]
		// A "/" destination consumes the following slash.
		if len(rest) > 0 && rest[0] == '/' && s.dst == "/" {
			rest = rest[1:]
		}
		return s.dst + rest, true
	}
	return "", false
}

// matchWild matches a wildcard substitution source: a literal prefix
// plus a '*' that consumes exactly one non-empty path component. It
// returns the number of bytes of the key consumed by src (the wildcard
// stops before the following slash).
func matchWild(s *substitution, key string) (int, bool) {
	if !strings.HasPrefix(key, s.prefix) {
		return 0, false
	}
	in := key[len(s.prefix):]
	if in == "" || in[0] == '/' {
		return 0, false // the wildcard must consume a non-empty component
	}
	i := strings.IndexByte(in, '/')
	if i < 0 {
		return len(key), true
	}
	return len(s.prefix) + i, true
}

// parseSubs parses a substitution file: lines of "src dst", '#' starts
// a comment. A '*' in src must be a whole path component.
func parseSubs(data []byte) ([]substitution, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var out []substitution
	for i, raw := range strings.Split(string(data), "\n") {
		line := i + 1
		s := strings.TrimLeft(raw, " \t\r")
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) != 2 {
			return nil, fmt.Errorf("subs: line %d: want exactly two fields", line)
		}
		src, dst := fields[0], fields[1]
		sub := substitution{src: src, dst: dst}
		if star := strings.IndexByte(src, '*'); star >= 0 {
			// Whole-component check, mirroring selabel_subs_init.
			if (star > 0 && src[star-1] != '/') || (star+1 < len(src) && src[star+1] != '/') {
				return nil, fmt.Errorf("subs: line %d: '*' in %q is not a whole path component", line, src)
			}
			sub.hasWild = true
			sub.prefix = src[:star]
			sub.src = src[:star]
		}
		out = append(out, sub)
	}
	return out, nil
}

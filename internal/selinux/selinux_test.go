package selinux

import (
	"testing"
)

func mustLabeler(t *testing.T, fc string) *Labeler {
	t.Helper()
	l, err := NewLabeler([]byte(fc), nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}
	return l
}

func lookup(t *testing.T, l *Labeler, path string, kind Kind) (string, bool) {
	t.Helper()
	ctx, ok, err := l.Lookup(path, kind)
	if err != nil {
		t.Fatalf("Lookup(%s): %v", path, err)
	}
	return ctx, ok
}

func TestParseBasicEntries(t *testing.T) {
	l := mustLabeler(t, `
# comment line
/etc(-i)?	system_u:object_r:etc_t:s0
/etc/passwd	--	system_u:object_r:passwd_file_t:s0
/var/lib(/.*)?		system_u:object_r:var_lib_t:s0
`)
	if n := len(l.entries); n != 3 {
		t.Fatalf("parsed %d entries, want 3", n)
	}
}

func TestLiteralBeatsRegex(t *testing.T) {
	l := mustLabeler(t, `
/etc(/.*)?		system_u:object_r:etc_content_t:s0
/etc			system_u:object_r:etc_exact_t:s0
`)
	got, ok := lookup(t, l, "/etc", KindAny)
	if !ok || got != "system_u:object_r:etc_exact_t:s0" {
		t.Errorf("Lookup(/etc) = %q,%v; want etc_exact_t (literal beats regex)", got, ok)
	}
}

func TestRegexLastLineWins(t *testing.T) {
	l := mustLabeler(t, `
/var/log(/.*)?	system_u:object_r:var_log_t:s0
/var/log(/.*)?	system_u:object_r:logfile_t:s0
`)
	got, ok := lookup(t, l, "/var/log/messages", KindAny)
	if !ok || got != "system_u:object_r:logfile_t:s0" {
		t.Errorf("Lookup = %q,%v; want logfile_t (last matching line wins)", got, ok)
	}
}

func TestKindFilter(t *testing.T) {
	l := mustLabeler(t, `
/srv/data	-d	system_u:object_r:srv_dir_t:s0
/srv/data	--	system_u:object_r:srv_file_t:s0
`)
	if got, _ := lookup(t, l, "/srv/data", KindDir); got != "system_u:object_r:srv_dir_t:s0" {
		t.Errorf("dir lookup = %q, want srv_dir_t", got)
	}
	if got, _ := lookup(t, l, "/srv/data", KindReg); got != "system_u:object_r:srv_file_t:s0" {
		t.Errorf("file lookup = %q, want srv_file_t", got)
	}
	// Mode-0 lookup (KindAny): kind-qualified entries still participate.
	if got, ok := lookup(t, l, "/srv/data", KindAny); !ok || got == "" {
		t.Errorf("any-kind lookup found nothing: %q,%v", got, ok)
	}
}

func TestKindAnyEntryMatchesAllKinds(t *testing.T) {
	l := mustLabeler(t, `/opt/app(/.*)?	system_u:object_r:opt_t:s0`)
	for _, k := range []Kind{KindDir, KindReg, KindLnk, KindAny} {
		if got, ok := lookup(t, l, "/opt/app/x", k); !ok || got != "system_u:object_r:opt_t:s0" {
			t.Errorf("kind %v: %q,%v", k, got, ok)
		}
	}
}

func TestKindQualifiedEntryIgnoredWhenCallerKindDiffers(t *testing.T) {
	l := mustLabeler(t, `
/usr/bin/tool	-d	system_u:object_r:bin_dir_t:s0
/usr/bin/tool(/.*)?	system_u:object_r:bin_t:s0
`)
	if got, _ := lookup(t, l, "/usr/bin/tool", KindReg); got != "system_u:object_r:bin_t:s0" {
		t.Errorf("file lookup = %q; the -d entry must be skipped for a regular file", got)
	}
}

func TestNoneMeansNoMatch(t *testing.T) {
	l := mustLabeler(t, `
/var/tmp(/.*)?	system_u:object_r:tmp_t:s0
/var/tmp/secret	--	<<none>>
`)
	if _, ok := lookup(t, l, "/var/tmp/secret", KindReg); ok {
		t.Error("<<none>> entry must report no match")
	}
	if got, ok := lookup(t, l, "/var/tmp/other", KindReg); !ok || got != "system_u:object_r:tmp_t:s0" {
		t.Errorf("sibling under a <<none>> entry: %q,%v", got, ok)
	}
}

func TestLiteralNoneBlocksRegex(t *testing.T) {
	l := mustLabeler(t, `
/x/y	<<none>>
/x(/.*)?	system_u:object_r:x_t:s0
`)
	if _, ok := lookup(t, l, "/x/y", KindAny); ok {
		t.Error("literal <<none>> must beat the regex fallback")
	}
}

func TestAnchoredFullMatch(t *testing.T) {
	l := mustLabeler(t, `/etc		system_u:object_r:etc_t:s0`)
	// The pattern is anchored: /etc must not match /var/lib/etcfoo.
	if _, ok := lookup(t, l, "/var/lib/etcfoo", KindAny); ok {
		t.Error("unanchored match leaked")
	}
}

func TestNormalization(t *testing.T) {
	l := mustLabeler(t, `/var/log	-d	system_u:object_r:var_log_t:s0`)
	if got, ok := lookup(t, l, "//var///log/", KindDir); !ok || got != "system_u:object_r:var_log_t:s0" {
		t.Errorf("duplicate/trailing slashes: %q,%v", got, ok)
	}
}

func TestSubstitutionsApplied(t *testing.T) {
	l, err := NewLabeler([]byte(`
/var/etc(/.*)?	system_u:object_r:etc_t:s0
/etc(/.*)?	system_u:object_r:main_etc_t:s0
`), nil, nil, []byte("/etc /var/etc\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// .subs rule "/etc -> /var/etc": a lookup of /etc is matched against
	// the /var/etc rules (and nothing else).
	if got, ok := lookup(t, l, "/etc/passwd", KindAny); !ok || got != "system_u:object_r:etc_t:s0" {
		t.Errorf("subs not applied: %q,%v", got, ok)
	}
}

func TestSubsChainedThroughDistSubs(t *testing.T) {
	l, err := NewLabeler([]byte(`
/usr/lib(/.*)?	system_u:object_r:lib_t:s0
`), nil, nil,
		[]byte("/lib64 /usr/lib64\n"),   // user subs
		[]byte("/usr/lib64 /usr/lib\n")) // dist subs
	if err != nil {
		t.Fatal(err)
	}
	// user subs first (/lib64 -> /usr/lib64), then dist subs applied to
	// the result (/usr/lib64 -> /usr/lib).
	if got, ok := lookup(t, l, "/lib64/libfoo.so", KindAny); !ok || got != "system_u:object_r:lib_t:s0" {
		t.Errorf("chained subs: %q,%v", got, ok)
	}
}

func TestSubsWildcardComponent(t *testing.T) {
	// The ucore/ostree extension rules: "/etc/extensions/* /" maps a
	// single component under the directory onto the root.
	l, err := NewLabeler([]byte(`
/	-d	system_u:object_r:root_t:s0
`), nil, nil, nil, []byte("/etc/extensions/* /\n"))
	if err != nil {
		t.Fatal(err)
	}
	// "/etc/extensions/foo" substitutes to "/" (dst "/", slash consumed).
	if got, ok := lookup(t, l, "/etc/extensions/foo", KindDir); !ok || got != "system_u:object_r:root_t:s0" {
		t.Errorf("wildcard subs single component: %q,%v", got, ok)
	}
	// The '*' consumes exactly one component: "foo/bar" substitutes to
	// "/bar", which matches neither "/" nor anything else here.
	if _, ok := lookup(t, l, "/etc/extensions/foo/bar", KindDir); ok {
		t.Error("wildcard consumed more than one component")
	}
}

func TestSubsBoundary(t *testing.T) {
	l, err := NewLabeler([]byte(`
/var/home(/.*)?	system_u:object_r:user_home_t:s0
`), nil, nil, []byte("/home /var/home\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := lookup(t, l, "/home/core", KindAny); !ok || got != "system_u:object_r:user_home_t:s0" {
		t.Errorf("/home/core: %q,%v", got, ok)
	}
	// /homework must NOT match the /home substitution (boundary check).
	if _, ok := lookup(t, l, "/homework", KindAny); ok {
		t.Error("substitution matched a path prefix without a boundary")
	}
}

func TestInputsOverrideInOrder(t *testing.T) {
	// file_contexts, homedirs, local are inputs 0, 1, 2; later inputs win.
	l, err := NewLabeler(
		[]byte("/opt(/.*)?	system_u:object_r:opt_base_t:s0\n"),
		[]byte("/opt/x		system_u:object_r:opt_home_t:s0\n"),
		[]byte("/opt/x		system_u:object_r:opt_local_t:s0\n"),
		nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := lookup(t, l, "/opt/x", KindAny); got != "system_u:object_r:opt_local_t:s0" {
		t.Errorf("local input must win: %q", got)
	}
	if got, _ := lookup(t, l, "/opt/y", KindAny); got != "system_u:object_r:opt_base_t:s0" {
		t.Errorf("base entry: %q", got)
	}
}

func TestEscapedCharactersAreLiteral(t *testing.T) {
	l := mustLabeler(t, `/etc/my\.conf	system_u:object_r:etc_t:s0`)
	// \. is a curated escape: the entry is a literal "my.conf" match.
	if got, ok := lookup(t, l, "/etc/my.conf", KindAny); !ok || got != "system_u:object_r:etc_t:s0" {
		t.Errorf("escaped literal: %q,%v", got, ok)
	}
	if got, ok := lookup(t, l, "/etc/myxconf", KindAny); ok {
		t.Errorf("escaped dot matched as wildcard: %q,%v", got, ok)
	}
}

func TestOptionalCharacterRegex(t *testing.T) {
	// The k3s policy entry uses an optional character: /usr/s?bin/k3s.
	l := mustLabeler(t, `/usr/s?bin/k3s	--	system_u:object_r:container_runtime_exec_t:s0`)
	for _, p := range []string{"/usr/bin/k3s", "/usr/sbin/k3s"} {
		if got, ok := lookup(t, l, p, KindReg); !ok || got != "system_u:object_r:container_runtime_exec_t:s0" {
			t.Errorf("%s: %q,%v", p, got, ok)
		}
	}
	if _, ok := lookup(t, l, "/usr/local/bin/k3s", KindReg); ok {
		t.Error("pattern must not match /usr/local/bin/k3s")
	}
}

func TestInvalidRegexFailsLoudly(t *testing.T) {
	if _, err := NewLabeler([]byte("/etc/[unclosed	--	system_u:object_r:etc_t:s0\n"), nil, nil, nil, nil); err == nil {
		t.Error("invalid regex accepted")
	}
}

func TestBadLineFormatFails(t *testing.T) {
	if _, err := NewLabeler([]byte("/only-regex\n"), nil, nil, nil, nil); err == nil {
		t.Error("line without context accepted")
	}
}

func TestDuplicateKindQualifiedEntriesAllowed(t *testing.T) {
	// Same literal, different kinds: both entries coexist.
	l := mustLabeler(t, `
/srv/s	-d	system_u:object_r:dir_t:s0
/srv/s	--	system_u:object_r:file_t:s0
`)
	if got, _ := lookup(t, l, "/srv/s", KindDir); got != "system_u:object_r:dir_t:s0" {
		t.Errorf("dir: %q", got)
	}
	if got, _ := lookup(t, l, "/srv/s", KindReg); got != "system_u:object_r:file_t:s0" {
		t.Errorf("file: %q", got)
	}
}

func TestStringToKind(t *testing.T) {
	for s, want := range map[string]Kind{
		"--": KindReg, "-d": KindDir, "-l": KindLnk, "-c": KindChr,
		"-b": KindBlk, "-s": KindSoc, "-p": KindFifo,
	} {
		got, ok := stringToKind(s)
		if !ok || got != want {
			t.Errorf("stringToKind(%q) = %v,%v; want %v,true", s, got, ok, want)
		}
	}
	for _, s := range []string{"", "-", "-x", "---", "d", "all", "--x", " -", "-D"} {
		if _, ok := stringToKind(s); ok {
			t.Errorf("stringToKind(%q) accepted an invalid type", s)
		}
	}
}

func TestLookupEmptyPathIsError(t *testing.T) {
	l := mustLabeler(t, "/.*\tsystem_u:object_r:default_t:s0\n")
	if _, _, err := l.Lookup("", KindAny); err == nil {
		t.Error("Lookup(\"\") must fail")
	}
}

func TestSubsFirstMatchingRuleWins(t *testing.T) {
	l, err := NewLabeler([]byte(`
/alpha(/.*)?	system_u:object_r:alpha_t:s0
/beta(/.*)?	system_u:object_r:beta_t:s0
`), nil, nil, []byte("/data /alpha\n/data /beta\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := lookup(t, l, "/data/x", KindAny); !ok || got != "system_u:object_r:alpha_t:s0" {
		t.Errorf("first subs rule must win: %q,%v", got, ok)
	}
}

func TestLiteralKindMismatchFallsThrough(t *testing.T) {
	l := mustLabeler(t, `
/srv/s	-d	system_u:object_r:dir_t:s0
/srv/s	-l	system_u:object_r:lnk_t:s0
`)
	if got, _ := lookup(t, l, "/srv/s", KindLnk); got != "system_u:object_r:lnk_t:s0" {
		t.Errorf("symlink literal: %q", got)
	}
	if got, _ := lookup(t, l, "/srv/s", KindDir); got != "system_u:object_r:dir_t:s0" {
		t.Errorf("dir literal: %q", got)
	}
	// No regular-file literal and no regex: no match, not a fallthrough
	// to a kind-mismatched literal.
	if _, ok := lookup(t, l, "/srv/s", KindReg); ok {
		t.Error("regular-file lookup matched a symlink/dir literal")
	}
	// KindAny: the highest-priority equal literal wins (the later line).
	if got, _ := lookup(t, l, "/srv/s", KindAny); got != "system_u:object_r:lnk_t:s0" {
		t.Errorf("any-kind literal: %q", got)
	}
}

func TestHomedirsOverrideFileContexts(t *testing.T) {
	l, err := NewLabeler(
		[]byte("/home(/.*)?	system_u:object_r:base_t:s0\n"),
		[]byte("/home(/.*)?	system_u:object_r:home_t:s0\n"),
		nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := lookup(t, l, "/home/x", KindAny); got != "system_u:object_r:home_t:s0" {
		t.Errorf("homedirs input must override file_contexts: %q", got)
	}
}

func TestLocalOverridesHomedirs(t *testing.T) {
	l, err := NewLabeler(
		[]byte("/home(/.*)?	system_u:object_r:base_t:s0\n"),
		[]byte("/home(/.*)?	system_u:object_r:home_t:s0\n"),
		[]byte("/home(/.*)?	system_u:object_r:local_t:s0\n"),
		nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := lookup(t, l, "/home/x", KindAny); got != "system_u:object_r:local_t:s0" {
		t.Errorf("local input must override homedirs: %q", got)
	}
}

func TestPerlDigitClassInRegex(t *testing.T) {
	// \d is not a curated escape: the entry stays a regex (PCRE2 and
	// RE2 both treat it as [0-9]).
	l := mustLabeler(t, "/dev/pts/\\d+	-c	system_u:object_r:devpts_t:s0\n")
	if got, ok := lookup(t, l, "/dev/pts/7", KindChr); !ok || got != "system_u:object_r:devpts_t:s0" {
		t.Errorf("digit class: %q,%v", got, ok)
	}
	if _, ok := lookup(t, l, "/dev/pts/abc", KindChr); ok {
		t.Error("digit class matched a non-digit")
	}
}

func TestCuratedEscapesAreLiteral(t *testing.T) {
	// \- and \_ and \, are curated escapes: entries using only them
	// are exact literals.
	l := mustLabeler(t, `/etc/my\-file	system_u:object_r:etc_t:s0`)
	if got, ok := lookup(t, l, "/etc/my-file", KindAny); !ok || got != "system_u:object_r:etc_t:s0" {
		t.Errorf("curated dash escape: %q,%v", got, ok)
	}
	if _, ok := lookup(t, l, "/etc/myxfile", KindAny); ok {
		t.Error("curated escape matched as a wildcard")
	}
}

func TestRootPathLookup(t *testing.T) {
	l := mustLabeler(t, "/	-d	system_u:object_r:root_t:s0\n")
	if got, ok := lookup(t, l, "/", KindDir); !ok || got != "system_u:object_r:root_t:s0" {
		t.Errorf("root lookup: %q,%v", got, ok)
	}
}

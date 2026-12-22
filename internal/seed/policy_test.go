package seed

import (
	"testing"
)

const fcSample = `# A comment line
/etc/hostname       system_u:object_r:hostname_etc_t:s0
/etc/hosts          -f system_u:object_r:net_conf_t:s0
/etc/foo.*          system_u:object_r:foo_etc_t:s0
/etc/(bar|baz)      -- system_u:object_r:bar_etc_t:s0
/var/lib/ucore(/.*)?  system_u:object_r:ucore_var_lib_t:s0
/e.*                system_u:object_r:catchall_t:s0
/opt/short          system_u:object_r:first_t:s0
/opt/short          system_u:object_r:last_t:s0
# a trailing comment
`

func TestParseFileContexts(t *testing.T) {
	entries, err := ParseFileContexts([]byte(fcSample))
	if err != nil {
		t.Fatalf("ParseFileContexts: %v", err)
	}
	if len(entries) != 8 {
		t.Fatalf("entries = %d, want 8 (comments skipped)", len(entries))
	}
	byType := map[string]bool{}
	for _, e := range entries {
		byType[e.typ] = true
	}
	for _, want := range []string{"hostname_etc_t", "net_conf_t", "foo_etc_t", "bar_etc_t", "ucore_var_lib_t", "catchall_t", "first_t", "last_t"} {
		if !byType[want] {
			t.Errorf("the parsed entries miss type %s", want)
		}
	}
}

func TestParseFileContextsContinuation(t *testing.T) {
	data := "/etc/long/path \\\n  system_u:object_r:cont_t:s0\n"
	entries, err := ParseFileContexts([]byte(data))
	if err != nil {
		t.Fatalf("ParseFileContexts: %v", err)
	}
	if len(entries) != 1 || entries[0].typ != "cont_t" {
		t.Fatalf("entries = %+v, want one cont_t entry", entries)
	}
}

func TestParseFileContextsMLS(t *testing.T) {
	entries, err := ParseFileContexts([]byte("/etc/mls system_u:object_r:mls_t:s0:c0.c255\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].typ != "mls_t" {
		t.Fatalf("entries = %+v, want one mls_t entry", entries)
	}
}

func TestMatchPathContext(t *testing.T) {
	entries, err := ParseFileContexts([]byte(fcSample))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path  string
		isDir bool
		want  string
	}{
		{"/etc/hostname", false, "hostname_etc_t"},
		{"/etc/hosts", false, "net_conf_t"},
		{"/etc/foobar", false, "foo_etc_t"},
		{"/etc/bar", false, "bar_etc_t"},
		{"/etc/baz", false, "bar_etc_t"},
		{"/var/lib/ucore", true, "ucore_var_lib_t"},
		{"/var/lib/ucore/motd", false, "ucore_var_lib_t"},
		// The stem of /etc/foo.* and /etc/(bar|baz) and /e.* is /etc/fo,
		// /etc/ ( and /e; the longest stem wins: /etc/foo.* beats /e.*.
		{"/etc/foo", false, "foo_etc_t"},
		{"/etc/quux", false, "catchall_t"},
		// Identical patterns: the last one wins.
		{"/opt/short", false, "last_t"},
		// A -d constraint never answers a file lookup.
		// (Covered below with a constrained-only fixture.)
		{"/unknown/path", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			got := matchPathContext(entries, tc.path, tc.isDir)
			if got != tc.want {
				t.Errorf("matchPathContext(%q, dir=%v) = %q, want %q", tc.path, tc.isDir, got, tc.want)
			}
		})
	}
}

func TestMatchPathContextFileTypeConstraints(t *testing.T) {
	entries, err := ParseFileContexts([]byte("/data -d system_u:object_r:data_dir_t:s0\n/data system_u:object_r:data_file_t:s0\n/data/inner -f system_u:object_r:inner_file_t:s0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := matchPathContext(entries, "/data", true); got != "data_dir_t" {
		t.Errorf("dir lookup = %q, want data_dir_t", got)
	}
	if got := matchPathContext(entries, "/data", false); got != "data_file_t" {
		t.Errorf("file lookup = %q, want data_file_t", got)
	}
	if got := matchPathContext(entries, "/data/inner", true); got != "" {
		t.Errorf("dir lookup on an -f-only entry = %q, want no match", got)
	}
}

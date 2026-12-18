package ostree

import "testing"

func TestParseGVariantTypes(t *testing.T) {
	for _, ts := range []string{
		"(uuua(ayay))",
		"(a{sv}aya(say)sstayay)",
		"(a(say)a(sayay))",
		"a(ayay)",
		"a{sv}",
		"(say)",
		"(sayay)",
		"v",
		"ay",
	} {
		typ, err := parseGVariantType(ts)
		if err != nil {
			t.Errorf("type %s: %v", ts, err)
			continue
		}
		if typ == nil {
			t.Errorf("type %s: got nil", ts)
		}
	}
}

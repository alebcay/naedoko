package ostree

import (
	"strings"
	"testing"
)

// nestedVariantData builds the wire form of a variant nested depth
// levels deep around the unit tuple "()": the innermost payload is
// <NUL>"()" and every "v" wrapper appends <NUL>'v'. Two bytes buy one
// nesting level, so hostile objects reach millions of levels.
func nestedVariantData(depth int) []byte {
	data := make([]byte, 0, 2*depth+2)
	data = append(data, 0, '(', ')')
	for i := 0; i < depth-1; i++ {
		data = append(data, 0, 'v')
	}
	return data
}

func TestParseGVariantDepthCap(t *testing.T) {
	// A legal, modestly nested variant still decodes.
	const okDepth = 20
	if _, err := ParseGVariant("v", nestedVariantData(okDepth)); err != nil {
		t.Fatalf("depth %d (under the cap): unexpected error: %v", okDepth, err)
	}

	// 5000 nested "v" values: decodable in principle, but hostile by
	// any real-world measure (real OSTree metadata nests a few dozen
	// levels at most). Must fail with the depth error, not consume
	// unbounded stack.
	_, err := ParseGVariant("v", nestedVariantData(5000))
	if err == nil {
		t.Fatal("ParseGVariant decoded a 5000-deep nested variant; want a nesting-depth error")
	}
	if !strings.Contains(err.Error(), "too deep") {
		t.Errorf("error = %q, want it to mention the depth cap", err)
	}

	// The type parser recurses on the type string itself; a deeply
	// nested type string must hit the same cap before any decoding.
	deepType := strings.Repeat("a", 5000) + "ay"
	if _, err := ParseGVariant(deepType, nil); err == nil {
		t.Fatal("parseGVariantType accepted a 5000-deep type string; want a nesting-depth error")
	} else if !strings.Contains(err.Error(), "too deep") {
		t.Errorf("error = %q, want it to mention the depth cap", err)
	}
}

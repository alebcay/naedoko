package pipeline

import (
	"fmt"
	"strings"
)

// escapeForRef mirrors ostree-rs-ext refescape::escape_for_ref, which
// ostree uses for the refs under ostree/container/{blob,image}/:
// alphanumeric characters and '-' pass through, '/' passes through
// between alphanumeric characters (when a next character exists), '_'
// quotes itself as '__', and everything else becomes '_<UPPERHEX>_'.
// Examples (upstream): "sha256:abc" -> "sha256_3A_abc";
// "docker://quay.io/org/image:tag" -> "docker_3A__2F__2F_quay_2E_io/org/image_3A_tag".
func escapeForRef(s string) (string, error) {
	var b strings.Builder
	runes := []rune(s)
	prevAlnum := false
	for i, c := range runes {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
			b.WriteRune(c)
			prevAlnum = true
			continue
		case c == '/' && prevAlnum && i+1 < len(runes):
			b.WriteRune(c)
		case c == '-':
			b.WriteRune(c)
		case c == '_':
			b.WriteString("__")
		case c == 0:
			return "", fmt.Errorf("invalid NUL in string for ostree ref")
		default:
			fmt.Fprintf(&b, "_%02X_", c)
		}
		prevAlnum = false
	}
	return b.String(), nil
}

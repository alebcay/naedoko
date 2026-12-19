package pipeline

import (
	"strings"
	"testing"
)

// TestGrubCfgDefinesLoadVideoBeforeBlscfg: the blscfg module renders a
// load_video call into every menuentry it creates on x86, and GRUB aborts
// a script at a command it cannot resolve. The config must define the
// function, and the definition must precede blscfg, or the entry dies
// with "can't find command `load_video'" before the kernel line runs.
func TestGrubCfgDefinesLoadVideoBeforeBlscfg(t *testing.T) {
	def := strings.Index(grubCfg, "function load_video")
	bls := strings.Index(grubCfg, "blscfg")
	if def < 0 {
		t.Fatal("grub.cfg does not define load_video")
	}
	if bls < 0 || def > bls {
		t.Fatalf("load_video definition at offset %d must precede blscfg at %d", def, bls)
	}
	if !strings.Contains(grubCfg, "insmod all_video") {
		t.Fatal("load_video does not insmod all_video")
	}
}

// TestBlsOptionsSerialConsole: only x86_64 gets console= arguments. arm64
// finds its console through the device tree's stdout-path and its options
// line must stay unchanged.
func TestBlsOptionsSerialConsole(t *testing.T) {
	const base = "root=UUID=uu rw ostree=/ostree/boot.0/default/cc/0"
	cases := []struct {
		name string
		arch string
		kver string
		want bool
	}{
		{"amd64 config", "amd64", "7.3.9-300.fc45.x86_64", true},
		{"amd64 kernel only", "", "7.3.9-300.fc45.x86_64", true},
		{"arm64 config", "arm64", "7.3.9-300.fc45.aarch64", false},
		{"arm64 kernel only", "", "7.3.9-300.fc45.aarch64", false},
		{"unknown arch", "", "6.1.0", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := blsOptions("uu", "cc", c.arch, c.kver)
			if strings.Contains(got, "console=ttyS0,115200n8") != c.want {
				t.Fatalf("blsOptions(arch=%q, kver=%q) = %q; serial console wanted: %v", c.arch, c.kver, got, c.want)
			}
			if !strings.HasPrefix(got, base) {
				t.Fatalf("blsOptions base changed: %q", got)
			}
		})
	}
}

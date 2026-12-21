package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantErr    bool
		positional []string
		verbose    bool
		help       bool
		version    bool
		diskGiB    int64
		filesystem string
	}{
		{name: "no args", args: nil, positional: nil},
		{name: "positional only", args: []string{"img", "out.qcow2"}, positional: []string{"img", "out.qcow2"}},
		{name: "verbose first", args: []string{"-v", "img", "out"}, verbose: true, positional: []string{"img", "out"}},
		{name: "verbose last", args: []string{"img", "out", "-v"}, verbose: true, positional: []string{"img", "out"}},
		{name: "verbose in middle", args: []string{"img", "--verbose", "out"}, verbose: true, positional: []string{"img", "out"}},
		{name: "help", args: []string{"--help"}, help: true},
		{name: "short help", args: []string{"-h"}, help: true},
		{name: "version long", args: []string{"--version"}, version: true},
		{name: "version legacy", args: []string{"--ver"}, version: true},
		{name: "disk-size equals form", args: []string{"--disk-size=12", "img", "out"}, diskGiB: 12, positional: []string{"img", "out"}},
		{name: "disk-size GiB suffix", args: []string{"--disk-size=20GiB", "img", "out"}, diskGiB: 20, positional: []string{"img", "out"}},
		{name: "disk-size G suffix", args: []string{"--disk-size=20g", "img", "out"}, diskGiB: 20, positional: []string{"img", "out"}},
		{name: "disk-size bad value", args: []string{"--disk-size=big", "img"}, wantErr: true},
		{name: "disk-size zero rejected", args: []string{"--disk-size=0", "img"}, wantErr: true},
		{name: "disk-size one rejected", args: []string{"--disk-size=1", "img"}, wantErr: true},
		{name: "disk-size negative rejected", args: []string{"--disk-size=-1", "img"}, wantErr: true},
		{name: "bootable-offline rejected (no mode flags)", args: []string{"--bootable-offline", "img", "out"}, wantErr: true},
		{name: "bootable-offline after positional rejected", args: []string{"img", "out", "--bootable-offline"}, wantErr: true},
		{name: "bootable rejected (mode removed)", args: []string{"--bootable", "img", "out"}, wantErr: true},
		{name: "filesystem ext4 accepted", args: []string{"--filesystem=ext4", "img", "out"}, positional: []string{"img", "out"}, filesystem: "ext4"},
		{name: "filesystem xfs accepted", args: []string{"--filesystem=xfs", "img", "out"}, positional: []string{"img", "out"}, filesystem: "xfs"},
		{name: "filesystem btrfs accepted at parse time", args: []string{"--filesystem=btrfs", "img", "out"}, positional: []string{"img", "out"}, filesystem: "btrfs"},
		{name: "filesystem bogus rejected", args: []string{"--filesystem=ntfs", "img", "out"}, wantErr: true},
		{name: "filesystem empty rejected", args: []string{"--filesystem=", "img", "out"}, wantErr: true},
		{name: "unknown flag rejected", args: []string{"--bogus", "img"}, wantErr: true},
		{name: "unknown short flag rejected", args: []string{"-x"}, wantErr: true},
		{name: "double dash is fine", args: []string{"--", "img", "out"}, positional: []string{"img", "out"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, err := parseArgs(tt.args)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseArgs() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if o.verbose != tt.verbose {
				t.Errorf("verbose = %v, want %v", o.verbose, tt.verbose)
			}
			if o.help != tt.help {
				t.Errorf("help = %v, want %v", o.help, tt.help)
			}
			if o.version != tt.version {
				t.Errorf("version = %v, want %v", o.version, tt.version)
			}
			if o.diskSizeGiB != tt.diskGiB {
				t.Errorf("diskSizeGiB = %d, want %d", o.diskSizeGiB, tt.diskGiB)
			}
			if o.filesystem != tt.filesystem {
				t.Errorf("filesystem = %q, want %q", o.filesystem, tt.filesystem)
			}
			if strings.Join(o.positional, ",") != strings.Join(tt.positional, ",") {
				t.Errorf("positional = %v, want %v", o.positional, tt.positional)
			}
		})
	}
}

func TestParseDiskSize(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    int64
		wantErr bool
	}{
		{name: "plain number", in: "10", want: 10},
		{name: "GiB suffix", in: "10GiB", want: 10},
		{name: "G suffix", in: "20G", want: 20},
		{name: "lowercase", in: "8g", want: 8},
		{name: "spaces", in: " 16 ", want: 16},
		{name: "one GiB rejected", in: "1", wantErr: true},
		{name: "two GiB accepted", in: "2", want: 2},
		{name: "empty rejected", in: "", wantErr: true},
		{name: "text rejected", in: "big", wantErr: true},
		{name: "decimal rejected", in: "1.5", wantErr: true},
		{name: "zero rejected", in: "0", wantErr: true},
		{name: "negative rejected", in: "-3", wantErr: true},
		{name: "overflow range rejected", in: "99999", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseDiskSize(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseDiskSize(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("parseDiskSize(%q) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

// TestRunVersionGoesToStdout: --version is a query, its output belongs on
// stdout like --help (scripts pipe stdout; tests/test_basic.sh and CI use
// "2>&1" so both streams work for them).
func TestRunVersionGoesToStdout(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run("bootc-qcow2-builder", []string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("Run(--version) exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "bootc-qcow2-builder") {
		t.Errorf("stdout = %q, want it to contain the version banner", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

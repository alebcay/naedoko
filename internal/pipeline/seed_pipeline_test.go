package pipeline

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/seed"
	"github.com/bootc-qcow2-builder/internal/testutil/imagefixtures"
	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/ext4"
)

// TestRunOfflineBootableSeeded builds a synthetic image that carries no
// k3s config at all, seeds one machine from a files-only manifest, and
// reads the seeded files back from the ext4 root filesystem. This test
// fails on the previous seeder, which required a k3s config in every
// seeded image.
func TestRunOfflineBootableSeeded(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	asselinux := func(s string) [][2][]byte {
		return [][2][]byte{{[]byte("security.selinux"), []byte(s + "\x00")}}
	}
	// The /usr/etc copy gives the /etc stanza something to replace and
	// a label to inherit.
	img.Files = append(img.Files, imagefixtures.SyntheticFile{
		Path:    "/usr/etc/hosts",
		Content: []byte("image hosts\n"),
		Mode:    0o644,
		Xattrs:  asselinux("system_u:object_r:net_conf_t:s0"),
	})
	// The policy file drives matchpathcon: it carries a realistic
	// subtree-root catch-all plus a specific rule for the motd stanza.
	// The specific rule resolves motd; the stanza with no rule falls
	// back past the catch-all with a warning; the <<none>> rule
	// excludes its subtree, so the shorter-stem rule must not label it.
	img.Files = append(img.Files, imagefixtures.SyntheticFile{
		Path: "/usr/etc/selinux/targeted/contexts/files/file_contexts",
		Content: []byte("/.*  system_u:object_r:default_t:s0\n" +
			"/var/lib/ucore/motd  system_u:object_r:usr_t:s0\n" +
			"/var/lib/ucore/n.*  system_u:object_r:ucore_t:s0\n" +
			"/var/lib/ucore/none(/.*)?  <<none>>\n"),
		Mode:   0o644,
		Xattrs: asselinux("system_u:object_r:etc_t:s0"),
	})
	layer := imagefixtures.BuildLayer(t, img)

	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	const machineID = "0123456789abcdef0123456789abcdef"
	manifest := `
[[machines]]
name = "hci-01"
machine_id = "` + machineID + `"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  mode = 0o600
  content = "hci-01\n"
  label = "var_lib_t"

  [[machines.files]]
  path = "/etc/hosts"
  mode = 0o644
  content = "127.0.0.1 localhost\n"

  # No label: the image policy carries a rule for this path.
  [[machines.files]]
  path = "/var/lib/ucore/motd"
  mode = 0o644
  content = "seeded\n"

  # No label and no policy rule: the build warns about the fallback.
  [[machines.files]]
  path = "/var/lib/ucore/other"
  mode = 0o644
  content = "other\n"

  # No label under a <<none>> rule: the policy excludes the path, so
  # the shorter-stem rule must not label it and the build warns.
  [[machines.files]]
  path = "/var/lib/ucore/none/x"
  mode = 0o644
  content = "none\n"
`
	manifestPath := filepath.Join(t.TempDir(), "seed.toml")
	if err := os.WriteFile(manifestPath, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := seed.Load(manifestPath)
	if err != nil {
		t.Fatalf("seed.Load: %v", err)
	}
	machine, err := m.Select("")
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	spec := &SeedSpec{Machine: machine}

	var warnings bytes.Buffer
	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootableFS(imgDir, out, 2, "ext4", spec, false, &warnings); err != nil {
		t.Fatalf("RunOfflineBootableFS: %v", err)
	}
	for _, warned := range []string{"/var/lib/ucore/other", "/var/lib/ucore/none/x"} {
		if out := warnings.String(); !strings.Contains(out, warned) || !strings.Contains(out, "label=") {
			t.Errorf("label warning for %s missing from the build output (got %q): the warning must print without --verbose", warned, out)
		}
	}
	if strings.Contains(warnings.String(), "/var/lib/ucore/motd") {
		t.Errorf("the policy-answered stanza must not warn: %q", warnings.String())
	}

	qcow2, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := disk.ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	rootOffset := int64(rootStart) * 512
	rootSizeBytes := int64(rootSize) * 512
	sub := backend.Sub(
		disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)),
		rootOffset, rootSizeBytes,
	)
	fsys, err := ext4.Read(sub, rootSizeBytes, 0, 512)
	if err != nil {
		t.Fatalf("open bare ext4 root: %v", err)
	}

	readFile := func(path string) []byte {
		t.Helper()
		data, err := fsys.ReadFile(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return data
	}
	mustXattr := func(path, name string) []byte {
		t.Helper()
		xattrs, err := fsys.GetXattr(strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatalf("GetXattr %s: %v", path, err)
		}
		v, ok := xattrs[name]
		if !ok {
			t.Fatalf("%s: xattr %q not set (have %v)", path, name, xattrs)
		}
		return v
	}
	wantLabel := func(path, label string) {
		t.Helper()
		if got := mustXattr(path, "security.selinux"); string(got) != "system_u:object_r:"+label+":s0\x00" {
			t.Errorf("%s: selinux = %q, want type %s", path, got, label)
		}
	}
	expectMissing := func(path string) {
		t.Helper()
		if _, err := fsys.ReadFile(strings.TrimPrefix(path, "/")); err == nil {
			t.Errorf("%s exists at the disk root; a seeded build must not create it", path)
		}
	}

	const varRoot = "/ostree/deploy/default/var"
	deployEtc := "/ostree/deploy/default/deploy/" + strings.TrimSpace(string(readFile("/ostree/repo/refs/heads/default"))) + ".0/etc"

	// The /var stanza lands in the stateroot var with its explicit label.
	if got := readFile(varRoot + "/lib/ucore/hostname"); string(got) != "hci-01\n" {
		t.Errorf("hostname = %q", got)
	}
	wantLabel(varRoot+"/lib/ucore/hostname", "var_lib_t")

	// The /etc stanza replaces the copy cloned from /usr/etc and
	// inherits its label.
	if got := readFile(deployEtc + "/hosts"); string(got) != "127.0.0.1 localhost\n" {
		t.Errorf("hosts = %q, want the seeded content", got)
	}
	wantLabel(deployEtc+"/hosts", "net_conf_t")

	// The machine-id primitive: the file and its kernel argument.
	if got := readFile(varRoot + "/lib/dbus/machine-id"); string(got) != machineID+"\n" {
		t.Errorf("machine-id = %q", got)
	}
	wantLabel(varRoot+"/lib/dbus/machine-id", "system_dbusd_var_lib_t")
	bls := string(readFile("/boot/loader.0/entries/ostree-0.conf"))
	if !strings.Contains(bls, "systemd.machine_id="+machineID) {
		t.Errorf("BLS entry lacks the machine-id kernel argument:\n%s", bls)
	}

	// The seed maps the booted /var into the stateroot var; the disk
	// root holds neither /var nor /etc.
	expectMissing("/var")
	expectMissing("/etc")

	// The label-less stanzas: the policy answers motd, the other falls
	// back to the default.
	if got := readFile(varRoot + "/lib/ucore/motd"); string(got) != "seeded\n" {
		t.Errorf("motd = %q", got)
	}
	wantLabel(varRoot+"/lib/ucore/motd", "usr_t")
	if got := readFile(varRoot + "/lib/ucore/other"); string(got) != "other\n" {
		t.Errorf("other = %q", got)
	}
	wantLabel(varRoot+"/lib/ucore/other", "var_t")

	// The <<none>> path: the shorter-stem ucore_t rule must not label
	// it; the parent chain's subtree-root label answers with a warning.
	if got := readFile(varRoot + "/lib/ucore/none/x"); string(got) != "none\n" {
		t.Errorf("none/x = %q", got)
	}
	wantLabel(varRoot+"/lib/ucore/none/x", "var_t")
}

package pipeline

import (
	"bytes"
	"io"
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

// TestRunOfflineBootableSeeded builds a synthetic image that carries a
// k3s config, seeds one node, and reads the seeded files back from the
// ext4 root filesystem.
func TestRunOfflineBootableSeeded(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	asselinux := func(s string) [][2][]byte {
		return [][2][]byte{{[]byte("security.selinux"), []byte(s + "\x00")}}
	}
	img.Files = append(img.Files, imagefixtures.SyntheticFile{
		Path:     "/usr/etc/rancher/k3s/config.yaml",
		Content:  []byte("write-kubeconfig-mode: \"0600\"\nselinux: true\n"),
		Mode:     0o644,
		Xattrs:   asselinux("system_u:object_r:etc_t:s0"),
	})
	layer := imagefixtures.BuildLayer(t, img)

	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	cfg := &seed.Config{
		Cluster: seed.Cluster{Name: "hci", Token: "tok", DNS: false},
		Nodes: map[string]*seed.Node{
			"hci-01": {
				Name:      "hci-01",
				Role:      "init",
				IP:        "192.168.1.11/24",
				Gateway:   "192.168.1.1",
				Interface: "ens3",
			},
		},
	}
	spec := &SeedSpec{Config: cfg, Node: "hci-01"}

	out := filepath.Join(t.TempDir(), "out.qcow2")
	if err := RunOfflineBootableFS(imgDir, out, 2, "ext4", spec, false, io.Discard); err != nil {
		t.Fatalf("RunOfflineBootableFS: %v", err)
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

	const varRoot = "/ostree/deploy/default/var"

	// Machine ID: 32 lowercase hex characters, mode 0600, labeled var_lib_t.
	mid := readFile(varRoot + "/lib/dbus/machine-id")
	if !strings.HasSuffix(string(mid), "\n") || len(mid) != 33 {
		t.Errorf("machine-id = %q, want 32 hex chars and a newline", mid)
	}
	if got := mustXattr(varRoot+"/lib/dbus/machine-id", "security.selinux"); string(got) != "system_u:object_r:system_dbusd_var_lib_t:s0\x00" {
		t.Errorf("machine-id selinux = %q", got)
	}

	// Hostname.
	if got := readFile(varRoot + "/lib/ucore/hostname"); string(got) != "hci-01\n" {
		t.Errorf("hostname = %q", got)
	}

	// k3s env: init role.
	env := string(readFile(varRoot + "/lib/k3s/env"))
	for _, want := range []string{"K3S_TOKEN=tok\n", "K3S_CLUSTER_INIT=true\n", "K3S_NODE_NAME=hci-01\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("env missing %q:\n%s", want, env)
		}
	}

	// k3s config merge: image defaults plus node keys.
	conf := string(readFile(varRoot + "/lib/k3s/config.yaml"))
	for _, want := range []string{"selinux: true", "flannel-iface: ens3", "node-ip: 192.168.1.11"} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q:\n%s", want, conf)
		}
	}

	// NM keyfile and hosts file.
	nm := string(readFile(varRoot + "/etc/NetworkManager/system-connections/hci-01.nmconnection"))
	if !strings.Contains(nm, "address1=192.168.1.11/24") || !strings.Contains(nm, "interface-name=ens3") {
		t.Errorf("nm keyfile = %s", nm)
	}
	hosts := string(readFile(varRoot + "/etc/hosts"))
	if !strings.Contains(hosts, "192.168.1.11 hci-01") {
		t.Errorf("hosts = %s", hosts)
	}

	// The machine ID also rides the BLS entry as a kernel argument:
	// /var is not visible when PID 1 establishes the machine ID on this
	// layout, so the boot partition carries the value too.
	bls := string(readFile("/boot/loader.0/entries/ostree-0.conf"))
	if !strings.Contains(bls, "systemd.machine_id="+strings.TrimSpace(string(mid))) {
		t.Errorf("BLS entry lacks the machine-id kernel argument:\n%s", bls)
	}

	// The deployment /etc is untouched by the seeder: the image k3s config
	// still has its original content and label.
	deployPrefix := "/ostree/deploy/default/deploy/" + img.CommitHash + ".0"
	if got := readFile(deployPrefix + "/etc/rancher/k3s/config.yaml"); string(got) != "write-kubeconfig-mode: \"0600\"\nselinux: true\n" {
		t.Errorf("deployment k3s config changed: %q", got)
	}
}

// TestRunOfflineBootableSeedFailsWithoutK3sConfig seeds an image that
// carries no k3s config; the build must fail loudly.
func TestRunOfflineBootableSeedFailsWithoutK3sConfig(t *testing.T) {
	img := imagefixtures.DefaultSyntheticBootcImage()
	layer := imagefixtures.BuildLayer(t, img)
	srcDir := t.TempDir()
	imgDir := filepath.Join(srcDir, "image")
	imagefixtures.RenderDockerSaveImage(t, imgDir, layer,
		imagefixtures.ConfigJSONForLabels(img.ConfigLabels))

	cfg := &seed.Config{
		Cluster: seed.Cluster{Name: "hci", Token: "tok"},
		Nodes: map[string]*seed.Node{
			"hci-01": {Name: "hci-01", Role: "init", IP: "192.168.1.11/24", Interface: "ens3"},
		},
	}
	spec := &SeedSpec{Config: cfg, Node: "hci-01"}
	out := filepath.Join(t.TempDir(), "out.qcow2")
	err := RunOfflineBootableFS(imgDir, out, 2, "ext4", spec, false, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "k3s config") {
		t.Errorf("error = %v, want a k3s config failure", err)
	}
}

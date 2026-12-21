package seed

import (
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/stage"
)

func TestInjectCreatesLabeledFilesAndDirs(t *testing.T) {
	tree := stage.New()
	if err := tree.AddDirectory("/ostree/deploy/default/var", 0o755, 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	files := []File{
		{VarPath: "/var/lib/dbus/machine-id", Content: []byte("0123456789abcdef0123456789abcdef\n"), Mode: 0o600, Label: "system_dbusd_var_lib_t"},
		{VarPath: "/var/etc/hosts", Content: []byte("127.0.0.1 localhost\n"), Mode: 0o644, Label: "net_conf_t"},
		{VarPath: "/var/etc/NetworkManager/system-connections/hci-01.nmconnection", Content: []byte("[connection]\n"), Mode: 0o600, Label: "NetworkManager_etc_rw_t"},
	}
	if err := Inject(tree, files); err != nil {
		t.Fatalf("Inject: %v", err)
	}

	fileCases := []struct {
		path  string
		mode  uint32
		label string
	}{
		{"/ostree/deploy/default/var/lib/dbus/machine-id", 0o600, "system_dbusd_var_lib_t"},
		{"/ostree/deploy/default/var/etc/hosts", 0o644, "net_conf_t"},
		{"/ostree/deploy/default/var/etc/NetworkManager/system-connections/hci-01.nmconnection", 0o600, "NetworkManager_etc_rw_t"},
	}
	for _, tc := range fileCases {
		n, ok := tree.Node(tc.path)
		if !ok {
			t.Fatalf("no node at %s", tc.path)
		}
		if n.Type != stage.TypeFile {
			t.Errorf("%s: type = %v, want file", tc.path, n.Type)
		}
		if n.Mode != tc.mode {
			t.Errorf("%s: mode = %o, want %o", tc.path, n.Mode, tc.mode)
		}
		if n.UID != 0 || n.GID != 0 {
			t.Errorf("%s: uid/gid = %d/%d, want 0/0", tc.path, n.UID, n.GID)
		}
		want := "system_u:object_r:" + tc.label + ":s0\x00"
		if got := string(n.Xattrs["security.selinux"]); got != want {
			t.Errorf("%s: selinux = %q, want %q", tc.path, got, want)
		}
	}

	dirCases := []struct {
		path  string
		label string
	}{
		{"/ostree/deploy/default/var/lib", "var_lib_t"},
		{"/ostree/deploy/default/var/lib/dbus", "system_dbusd_var_lib_t"},
		{"/ostree/deploy/default/var/etc", "etc_t"},
		{"/ostree/deploy/default/var/etc/NetworkManager", "NetworkManager_etc_t"},
		{"/ostree/deploy/default/var/etc/NetworkManager/system-connections", "NetworkManager_etc_rw_t"},
	}
	for _, tc := range dirCases {
		n, ok := tree.Node(tc.path)
		if !ok {
			t.Fatalf("no parent dir at %s", tc.path)
		}
		if n.Type != stage.TypeDirectory {
			t.Errorf("%s: type = %v, want directory", tc.path, n.Type)
		}
		want := "system_u:object_r:" + tc.label + ":s0\x00"
		if got := string(n.Xattrs["security.selinux"]); got != want {
			t.Errorf("%s: selinux = %q, want %q", tc.path, got, want)
		}
	}
}

func TestInjectMachineIDKarg(t *testing.T) {
	tree := stage.New()
	content := []byte("title ucore\nlinux /boot/vmlinuz\noptions root=UUID=x rw ostree=/ostree/boot.0/default/c/0\n")
	xa := map[string][]byte{"security.selinux": []byte("system_u:object_r:boot_t:s0\x00")}
	if err := tree.AddFile("/boot/loader.0/entries/ostree-0.conf", content, 0o644, 0, 0, xa, ""); err != nil {
		t.Fatal(err)
	}
	if err := InjectMachineIDKarg(tree, "0123456789abcdef0123456789abcdef", "/boot/loader.0/entries/ostree-0.conf"); err != nil {
		t.Fatalf("InjectMachineIDKarg: %v", err)
	}
	n, _ := tree.Node("/boot/loader.0/entries/ostree-0.conf")
	if !strings.Contains(string(n.Content), "options root=UUID=x rw ostree=/ostree/boot.0/default/c/0 systemd.machine_id=0123456789abcdef0123456789abcdef\n") {
		t.Errorf("BLS content = %q", n.Content)
	}
	if string(n.Xattrs["security.selinux"]) != "system_u:object_r:boot_t:s0\x00" {
		t.Errorf("xattr lost: %q", n.Xattrs["security.selinux"])
	}
}

func TestInjectMachineIDKargNoOptionsLine(t *testing.T) {
	tree := stage.New()
	if err := tree.AddFile("/boot/loader.0/entries/ostree-0.conf", []byte("title ucore\n"), 0o644, 0, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := InjectMachineIDKarg(tree, "x", "/boot/loader.0/entries/ostree-0.conf"); err == nil {
		t.Error("InjectMachineIDKarg must fail when the entry has no options line")
	}
}

func TestInjectFailsOnExistingFile(t *testing.T) {
	tree := stage.New()
	files := []File{
		{VarPath: "/var/lib/dbus/machine-id", Content: []byte("x\n"), Mode: 0o600, Label: "var_lib_t"},
	}
	if err := Inject(tree, files); err != nil {
		t.Fatalf("first Inject: %v", err)
	}
	if err := Inject(tree, files); err == nil {
		t.Error("Inject must fail when a seed file already exists in the tree")
	}
}

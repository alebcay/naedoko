package pipeline

// Phase 8d regression gate (manual, not CI): the repo-backed output must
// be unchanged by the repo-less code path. Build the same repo-backed
// image (the oracle is fedora-bootc:45) with the pre-8d code and with the
// 8d code, convert both qcow2 files to raw, and compare every path:
// content, xattrs, mode, ownership and symlink targets must be identical.
// The only expected difference is the random root filesystem UUID, which
// appears in the BLS entry and grub's bootuuid.cfg; the comparison
// normalizes both UUIDs away.
//
//	FEDORA_REG_OLD_RAW=old.raw FEDORA_REG_NEW_RAW=new.raw \
//	  go test ./internal/pipeline/ -run TestRepoBackedRegressionFedoraBootc -v -timeout 2h

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/alebcay/naedoko/internal/ext4"
	"github.com/diskfs/go-diskfs/backend"

	"github.com/alebcay/naedoko/internal/disk"
)

func TestRepoBackedRegressionFedoraBootc(t *testing.T) {
	oldPath := os.Getenv("FEDORA_REG_OLD_RAW")
	newPath := os.Getenv("FEDORA_REG_NEW_RAW")
	if oldPath == "" || newPath == "" {
		t.Skip("set FEDORA_REG_OLD_RAW and FEDORA_REG_NEW_RAW (raw disks of the same repo-backed image, built pre-8d and with 8d)")
	}

	openRoot := func(path string) (*ext4.FileSystem, string) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _, rootStart, rootSize := gptPartitions(t, bytes.NewReader(raw), int64(len(raw)))
		b := disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw))
		sub := backend.Sub(b, int64(rootStart)*512, int64(rootSize)*512)
		fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
		if err != nil {
			t.Fatalf("open root fs in %s: %v", path, err)
		}
		// The root UUID is recorded in grub's bootuuid.cfg.
		uuid := ""
		if b, err := fsys.ReadFile("boot/grub2/bootuuid.cfg"); err == nil {
			s := string(b)
			if i := strings.Index(s, `BOOT_UUID="`); i >= 0 {
				rest := s[i+len(`BOOT_UUID="`):]
				if j := strings.Index(rest, `"`); j >= 0 {
					uuid = rest[:j]
				}
			}
		}
		return fsys, uuid
	}
	oldFS, oldUUID := openRoot(oldPath)
	newFS, newUUID := openRoot(newPath)
	if oldUUID == "" || newUUID == "" {
		t.Fatal("could not read BOOT_UUID from one of the images")
	}

	normalize := func(b []byte, uuid string) []byte {
		return bytes.ReplaceAll(b, []byte(uuid), []byte("<ROOTFS-UUID>"))
	}

	var walk func(fsys *ext4.FileSystem, prefix string, fn func(string)) error
	walk = func(fsys *ext4.FileSystem, prefix string, fn func(string)) error {
		entries, err := fsys.ReadDir(prefix)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := e.Name()
			if prefix != "." {
				p = prefix + "/" + e.Name()
			}
			fn(p)
			if e.IsDir() {
				if err := walk(fsys, p, fn); err != nil {
					return err
				}
			}
		}
		return nil
	}

	oldPaths := map[string]bool{}
	if err := walk(oldFS, ".", func(p string) { oldPaths[p] = true }); err != nil {
		t.Fatal(err)
	}
	newPaths := map[string]bool{}
	if err := walk(newFS, ".", func(p string) { newPaths[p] = true }); err != nil {
		t.Fatal(err)
	}

	missing := 0
	for p := range oldPaths {
		if !newPaths[p] {
			t.Errorf("path %s missing from the new build", p)
			missing++
			if missing > 20 {
				t.Fatal("too many missing paths")
			}
		}
	}
	extra := 0
	for p := range newPaths {
		if !oldPaths[p] {
			t.Errorf("path %s extra in the new build", p)
			extra++
			if extra > 20 {
				t.Fatal("too many extra paths")
			}
		}
	}

	compared := 0
	for p := range oldPaths {
		if !newPaths[p] {
			continue
		}
		oldFi, err := oldFS.Stat(p)
		if err != nil {
			t.Fatalf("stat old %s: %v", p, err)
		}
		newFi, err := newFS.Stat(p)
		if err != nil {
			t.Fatalf("stat new %s: %v", p, err)
		}
		if oldFi.IsDir() != newFi.IsDir() {
			t.Errorf("%s: dir-ness differs", p)
			continue
		}
		if oldFi.Mode() != newFi.Mode() {
			t.Errorf("%s: mode %v vs %v", p, oldFi.Mode(), newFi.Mode())
		}
		sysOld, ok1 := oldFi.Sys().(*ext4.StatT)
		sysNew, ok2 := newFi.Sys().(*ext4.StatT)
		if ok1 && ok2 {
			if sysOld.UID != sysNew.UID || sysOld.GID != sysNew.GID {
				t.Errorf("%s: uid/gid %d/%d vs %d/%d", p, sysOld.UID, sysOld.GID, sysNew.UID, sysNew.GID)
			}
		}
		if oldFi.Mode()&os.ModeSymlink != 0 {
			l1, err1 := oldFS.ReadLink(p)
			l2, err2 := newFS.ReadLink(p)
			if err1 != nil || err2 != nil || l1 != l2 {
				t.Errorf("%s: symlink %q(%v) vs %q(%v)", p, l1, err1, l2, err2)
			}
			compared++
			continue
		}
		if !oldFi.IsDir() {
			c1, err1 := oldFS.ReadFile(p)
			c2, err2 := newFS.ReadFile(p)
			if err1 != nil || err2 != nil {
				t.Errorf("%s: read %v / %v", p, err1, err2)
				continue
			}
			if !bytes.Equal(normalize(c1, oldUUID), normalize(c2, newUUID)) {
				t.Errorf("%s: content differs (%d vs %d bytes)", p, len(c1), len(c2))
			}
			compared++
		}
		x1, err1 := oldFS.GetXattr(p)
		x2, err2 := newFS.GetXattr(p)
		if err1 != nil || err2 != nil {
			t.Errorf("%s: xattrs %v / %v", p, err1, err2)
			continue
		}
		if len(x1) != len(x2) {
			t.Errorf("%s: xattr count %d vs %d", p, len(x1), len(x2))
			continue
		}
		for k, v1 := range x1 {
			v2, ok := x2[k]
			if !ok || !bytes.Equal(v1, v2) {
				t.Errorf("%s: xattr %s differs", p, k)
			}
		}
	}
	t.Logf("compared %d paths (UUID %s -> %s normalized)", compared, oldUUID, newUUID)
}

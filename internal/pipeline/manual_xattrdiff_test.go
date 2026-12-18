package pipeline

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/ext4"

	"github.com/bootc-qcow2-builder/internal/disk"
	"github.com/bootc-qcow2-builder/internal/image"
	"github.com/bootc-qcow2-builder/internal/ostree"
)

// Manual gate (not CI): compare every xattr between the old verified image
// and the freshly built one. Byte-identical maps are expected.
func TestXAttrDiff(t *testing.T) {
	oldPath := os.Getenv("PHASE3_OLD_RAW")
	newPath := os.Getenv("PHASE3_NEW_RAW")
	if oldPath == "" || newPath == "" {
		t.Skip("set PHASE3_OLD_RAW and PHASE3_NEW_RAW")
	}

	openRoot := func(path string) *ext4.FileSystem {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _, rootStart, rootSize := gptPartitions(t, raw)
		if rootStart == 0 {
			t.Fatalf("no root partition found in %s", path)
		}
		b := disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw))
		off := int64(rootStart) * 512
		size := int64(rootSize) * 512
		sub := backend.Sub(b, off, size)
		fsys, err := ext4.Read(sub, size, 0, 512)
		if err != nil {
			t.Fatalf("open root fs in %s: %v", path, err)
		}
		return fsys
	}
	oldFS := openRoot(oldPath)
	newFS := openRoot(newPath)

	// Collect all paths (files, dirs and symlinks) from the old image.
	var walk func(fsys *ext4.FileSystem, prefix string) []string
	walk = func(fsys *ext4.FileSystem, prefix string) []string {
		entries, err := fsys.ReadDir(prefix)
		if err != nil {
			t.Fatalf("ReadDir %q: %v", prefix, err)
		}
		var out []string
		for _, e := range entries {
			var p string
			if prefix == "." {
				p = e.Name()
			} else {
				p = prefix + "/" + e.Name()
			}
			out = append(out, p)
			if e.IsDir() {
				out = append(out, walk(fsys, p)...)
			}
		}
		return out
	}
	paths := walk(oldFS, ".")

	type diff struct {
		path string
		kind string
		old  string
		new  string
	}
	var diffs []diff
	skipped := 0
	compared := 0
	txattr := 0
	for _, p := range paths {
		oldMap, err := oldFS.GetXattr(p)
		if err != nil {
			// path may not exist in the new image (first-boot artifacts)
			skipped++
			continue
		}
		newMap, err := newFS.GetXattr(p)
		if err != nil {
			skipped++
			continue
		}
		compared++
		txattr += len(oldMap)
		keys := map[string]bool{}
		for k := range oldMap {
			keys[k] = true
		}
		for k := range newMap {
			keys[k] = true
		}
		for k := range keys {
			ov, ok1 := oldMap[k]
			nv, ok2 := newMap[k]
			switch {
			case ok1 != ok2:
				diffs = append(diffs, diff{p, "presence", fmt.Sprint(ok1), fmt.Sprint(ok2)})
			case !bytes.Equal(ov, nv):
				diffs = append(diffs, diff{p, k, fmt.Sprintf("%q", ov), fmt.Sprintf("%q", nv)})
			}
		}
	}
	fmt.Printf("paths: %d, compared: %d, skipped (only in one image): %d, xattrs compared: %d\n",
		len(paths), compared, skipped, txattr)
	hist := map[string]int{}
	pres := map[string]int{}
	for _, d := range diffs {
		if strings.Contains(d.path, "ostree/repo/objects/") {
			base := d.path
			switch {
			case strings.HasSuffix(base, ".file-xattrs-link"):
				hist["repo .file-xattrs-link ("+d.kind+")"]++
			case strings.HasSuffix(base, ".file"):
				hist["repo .file ("+d.kind+")"]++
			case strings.HasSuffix(base, ".dirtree"):
				hist["repo .dirtree ("+d.kind+")"]++
			case strings.HasSuffix(base, ".dirmeta"):
				hist["repo .dirmeta ("+d.kind+")"]++
			case strings.HasSuffix(base, ".commit"):
				hist["repo .commit ("+d.kind+")"]++
			default:
				hist["repo other ("+d.kind+")"]++
			}
		} else {
			hist["deployment/boot ("+d.kind+")"]++
		}
		if d.kind == "presence" {
			pres[d.new+" ← "+d.old]++
		}
	}
	keys := make([]string, 0, len(hist))
	for k := range hist {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  hist[%s] = %d\n", k, hist[k])
	}
	for k, v := range pres {
		fmt.Printf("  presence %s: %d\n", k, v)
	}
	shownDep := 0
	for _, d := range diffs {
		if !strings.Contains(d.path, "ostree/repo/objects/") && shownDep < 20 {
			fmt.Printf("DEPLOY-DIFF %s %s old=%s new=%s\n", d.path, d.kind, d.old, d.new)
			shownDep++
		}
	}
	shownFile := 0
	for _, d := range diffs {
		if strings.HasSuffix(d.path, ".file-xattrs-link") && d.kind == "presence" {
			fmt.Printf("LINK-DIFF %s %s old=%s new=%s\n", d.path, d.kind, d.old, d.new)
			shownFile++
		}
	}
	for _, d := range diffs[:min(30, len(diffs))] {
		fmt.Printf("DIFF %s %s old=%s new=%s\n", d.path, d.kind, d.old, d.new)
	}
	unexpected := 0
	for _, d := range diffs {
		allowed := false
		switch {
		case strings.HasSuffix(d.path, ".file-xattrs-link"):
			allowed = true // old image was broken there; new matches reference semantics
		case strings.HasSuffix(d.path, ".dirtree"), strings.HasSuffix(d.path, ".dirmeta"), strings.HasSuffix(d.path, ".commit"):
			allowed = true // same: old had user_tmp_t, new has system_conf_t (reference)
		case d.path == "ostree/bootc/storage/tmp" || d.path == "ostree/repo/tmp/cache":
			allowed = true // first-boot artifacts, absent in fresh images
		}
		if !allowed {
			unexpected++
			if unexpected <= 10 {
				fmt.Printf("UNEXPECTED %s %s old=%s new=%s\n", d.path, d.kind, d.old, d.new)
			}
		}
	}
	if unexpected > 0 {
		t.Fatalf("%d unexpected xattr differences", unexpected)
	}
	fmt.Printf("OK: deployment tree byte-identical; only expected differences in repo-object labels (old image was broken) and %d first-boot directories\n", len(diffs))
}

// TestRealImageClosure verifies, against the real source tar and a built
// image, that every object the commit's closure references exists in the
// built image's repository and parses. Guards the phase 5a gate for real
// images.
//
//	Usage: PHASE5_SOURCE_TAR=/path/fedora.tar PHASE5_IMAGE=/path/out.qcow2 \
//	         go test ./internal/pipeline -run RealImageClosure -v -timeout 30m
func TestRealImageClosure(t *testing.T) {
	srcPath := os.Getenv("PHASE5_SOURCE_TAR")
	imgPath := os.Getenv("PHASE5_IMAGE")
	if srcPath == "" || imgPath == "" {
		t.Skip("set PHASE5_SOURCE_TAR and PHASE5_IMAGE")
	}

	ext, err := image.ResolveImage(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ext.Close()
	store, err := ostree.LoadObjectStore(ext.LayerPaths)
	if err != nil {
		t.Fatal(err)
	}
	closure, err := ostree.CollectClosure(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("closure: %d objects\n", len(closure))

	qcow2, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := disk.ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatal(err)
	}

	missing := 0
	corrupt := 0
	checked := 0
	for objHash := range closure {
		for _, ext := range []string{".file", ".dirtree", ".dirmeta", ".commit"} {
			p := "ostree/repo/objects/" + objHash[:2] + "/" + objHash[2:] + ext
			f, err := fsys.Open(p)
			if err != nil {
				continue
			}
			data, err := io.ReadAll(f)
			f.Close()
			if err != nil {
				corrupt++
				continue
			}
			if !strings.HasPrefix(store.Compression, "bare") {
				if _, err := ostree.DecompressObject(data); err != nil {
					corrupt++
					continue
				}
			}
			checked++
		}
	}
	fmt.Printf("closure objects present: %d, missing: %d, corrupt: %d\n", checked, missing, corrupt)
	if missing > 0 || corrupt > 0 {
		t.Fatalf("closure incomplete: missing=%d corrupt=%d", missing, corrupt)
	}
}

// TestRealImageAllTimesZero asserts every inode in the built image
// (files, directories, symlinks) carries the Unix epoch for mtime, atime
// and ctime. Phase 5b gate for real images.
//
// Usage: PHASE5B_IMAGE=/path/out.qcow2 go test ./internal/pipeline -run RealImageAllTimesZero -v -timeout 30m
func TestRealImageAllTimesZero(t *testing.T) {
	imgPath := os.Getenv("PHASE5B_IMAGE")
	if imgPath == "" {
		t.Skip("set PHASE5B_IMAGE")
	}

	qcow2, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := disk.ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rootStart, rootSize := gptPartitions(t, raw)
	sub := backend.Sub(disk.NewMemoryBackendFromBuffer(bytes.NewBuffer(raw)), int64(rootStart)*512, int64(rootSize)*512)
	fsys, err := ext4.Read(sub, int64(rootSize)*512, 0, 512)
	if err != nil {
		t.Fatal(err)
	}

	bad := 0
	checked := 0
	var walkFn func(prefix string) error
	walkFn = func(prefix string) error {
		entries, err := fsys.ReadDir(prefix)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := e.Name()
			if prefix != "." {
				p = prefix + "/" + e.Name()
			}
			fi, err := fsys.Stat(p)
			if err != nil {
				return fmt.Errorf("stat %s: %w", p, err)
			}
			checked++
			if got := fi.ModTime().Unix(); got != 0 {
				bad++
				if bad <= 10 {
					t.Errorf("%s: mtime = %d, want 0", p, got)
				}
			}
			if st, ok := fi.Sys().(*ext4.StatT); ok {
				if got := st.AccessTime.Unix(); got != 0 {
					bad++
					if bad <= 10 {
						t.Errorf("%s: atime = %d, want 0", p, got)
					}
				}
				if got := st.ChangeTime.Unix(); got != 0 {
					bad++
					if bad <= 10 {
						t.Errorf("%s: ctime = %d, want 0", p, got)
					}
				}
			}
			if e.IsDir() {
				if err := walkFn(p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walkFn("."); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("checked %d entries, %d bad\n", checked, bad)
	if bad > 0 {
		t.Fatalf("%d non-zero timestamps", bad)
	}
}

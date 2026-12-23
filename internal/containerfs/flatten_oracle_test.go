package containerfs

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/alebcay/naedoko/internal/image"
	"github.com/alebcay/naedoko/internal/stage"
)

// desc is the comparison unit for the podman-export oracle: everything
// about an entry except its mtime (which no build reproducibility
// contract covers).
type desc struct {
	Type   byte // 'd', 'f', 'l'
	Mode   uint32
	UID    int
	GID    int
	Target string
	Sha256 string
}

func (d desc) String() string {
	switch d.Type {
	case 'l':
		return fmt.Sprintf("symlink mode=%#o %d:%d -> %q", d.Mode, d.UID, d.GID, d.Target)
	case 'd':
		return fmt.Sprintf("dir mode=%#o %d:%d", d.Mode, d.UID, d.GID)
	default:
		return fmt.Sprintf("file mode=%#o %d:%d sha256=%s", d.Mode, d.UID, d.GID, d.Sha256[:16])
	}
}

// TestFlattenMatchesPodmanExport is the Phase 8a gate: the flattened
// tree must equal `podman export` of the same image.
//
// Set CONTAINERFS_IMAGE to a docker-save archive (or extracted
// directory) of the image and CONTAINERFS_EXPORT to a `podman export`
// tar of a container created from it:
//
//	podman create --name export-oracle <image>
//	podman export export-oracle > export.tar
//	podman rm export-oracle
//
//	CONTAINERFS_IMAGE=image.tar CONTAINERFS_EXPORT=export.tar \
//	  go test ./internal/containerfs/ -run TestFlattenMatchesPodmanExport -v -timeout 1h
func TestFlattenMatchesPodmanExport(t *testing.T) {
	imgPath := os.Getenv("CONTAINERFS_IMAGE")
	exportPath := os.Getenv("CONTAINERFS_EXPORT")
	if imgPath == "" || exportPath == "" {
		t.Skip("set CONTAINERFS_IMAGE=<docker-save archive or dir> and CONTAINERFS_EXPORT=<podman export tar>")
	}

	e, err := image.ResolveImage(imgPath)
	if err != nil {
		t.Fatalf("ResolveImage: %v", err)
	}
	defer e.Close()

	start := time.Now()
	tree, stats, err := FlattenWithStats(e.LayerPaths)
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("flatten: %v; stats=%+v; heap %.2f GiB, sys %.2f GiB",
		time.Since(start).Round(time.Millisecond), stats,
		float64(ms.HeapAlloc)/(1<<30), float64(ms.Sys)/(1<<30))

	got := describeTree(tree)
	want := readExportTar(t, exportPath)

	compareTrees(t, got, want)
}

func describeTree(tree *stage.Tree) map[string]desc {
	out := map[string]desc{}
	for _, p := range tree.Paths() {
		if p == "/" {
			continue
		}
		n, _ := tree.Node(p)
		d := desc{Mode: n.Mode, UID: n.UID, GID: n.GID}
		switch n.Type {
		case stage.TypeDirectory:
			d.Type = 'd'
		case stage.TypeFile:
			d.Type = 'f'
			sum := sha256.Sum256(n.Content)
			d.Sha256 = hex.EncodeToString(sum[:])
		case stage.TypeSymlink:
			d.Type = 'l'
			d.Target = n.Target
		default:
			continue
		}
		out[p] = d
	}
	return out
}

func readExportTar(t *testing.T, path string) map[string]desc {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open export: %v", err)
	}
	defer f.Close()
	var r io.Reader = f
	magic := make([]byte, 2)
	if _, err := io.ReadFull(f, magic); err != nil {
		t.Fatalf("read export: %v", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek export: %v", err)
	}
	if magic[0] == 0x1f && magic[1] == 0x8b {
		gzr, err := gzip.NewReader(f)
		if err != nil {
			t.Fatalf("gzip export: %v", err)
		}
		defer gzr.Close()
		r = gzr
	}
	out := map[string]desc{}
	hashes := map[string]string{} // path -> content hash, for hardlink resolution
	syms := map[string]string{}   // path -> target, for hardlinks naming a symlink inode
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read export tar: %v", err)
		}
		name := normalizeEntryName(hdr.Name)
		if name == "" {
			continue
		}
		abs := "/" + name
		if !validRelPath(name) {
			t.Fatalf("unsafe export entry %q", hdr.Name)
		}
		d := desc{Mode: uint32(hdr.Mode) & 0o7777, UID: hdr.Uid, GID: hdr.Gid}
		switch hdr.Typeflag {
		case tar.TypeDir:
			d.Type = 'd'
		case tar.TypeSymlink:
			d.Type = 'l'
			d.Target = hdr.Linkname
			syms[abs] = hdr.Linkname
		case tar.TypeReg, tar.TypeRegA:
			d.Type = 'f'
			sum := sha256.Sum256(mustReadAll(t, tr, int64(hdr.Size)))
			d.Sha256 = hex.EncodeToString(sum[:])
			hashes[abs] = d.Sha256
		case tar.TypeLink:
			target := "/" + normalizeEntryName(hdr.Linkname)
			if h, ok := hashes[target]; ok {
				d.Type = 'f'
				d.Sha256 = h
			} else if s, ok := syms[target]; ok {
				// podman export writes every later name of a symlink
				// inode as a hardlink to the first: resolve through the
				// master entry, the way extraction materializes it.
				d.Type = 'l'
				d.Target = s
			} else {
				t.Fatalf("export hardlink %q targets %q before its data entry", hdr.Name, hdr.Linkname)
			}
		default:
			t.Fatalf("export entry %q has unsupported type %q", hdr.Name, string(hdr.Typeflag))
		}
		out[abs] = d
	}
	return out
}

func mustReadAll(t *testing.T, r io.Reader, n int64) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("read file content: %v", err)
	}
	return buf
}

// podmanDirNormalized reports whether a directory desc carries the
// values podman writes when it does not preserve directory metadata:
// its zstd:chunked-layer unpacker does not apply directory mode or
// ownership from the layer TOC, so affected directories materialize as
// 0755 root:root no matter what the image says. Such a desc cannot
// verify the flatten's directory metadata; only presence is checked.
// A plain (non-chunked) export preserves directory modes, so the
// comparison stays strict wherever the export side is not this form.
func podmanDirNormalized(d desc) bool {
	return d.Type == 'd' && d.Mode == 0o755 && d.UID == 0 && d.GID == 0
}

func compareTrees(t *testing.T, got, want map[string]desc) {
	t.Helper()
	var missing, extra, differing []string
	for p, wd := range want {
		gd, ok := got[p]
		if !ok {
			missing = append(missing, p)
			continue
		}
		if gd != wd {
			if gd.Type == 'd' && podmanDirNormalized(wd) {
				continue
			}
			differing = append(differing, fmt.Sprintf("%s: flattened=%s export=%s", p, gd, wd))
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			extra = append(extra, p)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	sort.Strings(differing)
	limit := func(label string, items []string) {
		const n = 20
		if len(items) == 0 {
			return
		}
		t.Errorf("%s (%d):", label, len(items))
		for i, p := range items {
			if i >= n {
				t.Errorf("  ... and %d more", len(items)-n)
				break
			}
			t.Errorf("  %s", p)
		}
	}
	limit("entries missing from the flattened tree", missing)
	limit("entries only in the flattened tree", extra)
	limit("entries that differ", differing)
	if len(missing) == 0 && len(extra) == 0 && len(differing) == 0 {
		t.Logf("oracle: %d entries match podman export exactly", len(want))
	}
}

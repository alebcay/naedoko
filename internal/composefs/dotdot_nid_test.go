package composefs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/bootc-qcow2-builder/internal/stage"
)

// findDotDot locates the ".." dirent of the directory inode dirNID,
// parsing the inode the way parseWalk does. It returns the stored nid
// together with the block slice and the entry index, so tests can also
// tamper with it.
func findDotDot(t *testing.T, img []byte, dirNID uint64) (nid uint64, blk []byte, entryIdx int) {
	t.Helper()
	ino := img[dirNID*32 : dirNID*32+32]
	format := binary.LittleEndian.Uint16(ino[0:])
	layout := uint8((format >> 1) & 7)
	size := uint64(binary.LittleEndian.Uint32(ino[8:]))
	var blocks [][]byte
	switch layout {
	case 2: // FLAT_INLINE: data follows the inode + ibody
		icount := binary.LittleEndian.Uint16(ino[2:])
		ibody := 0
		if icount != 0 {
			ibody = 12 + 4*(int(icount)-1)
		}
		start := dirNID*32 + 32 + uint64(ibody)
		blocks = [][]byte{img[start : start+size]}
	case 0: // FLAT_PLAIN: i_u names the first block
		base := uint64(binary.LittleEndian.Uint32(ino[0x10:]))
		nblocks := (size + erofsBlockSize - 1) / erofsBlockSize
		for b := uint64(0); b < nblocks; b++ {
			off := (base + b) * erofsBlockSize
			end := off + erofsBlockSize
			if b+1 == nblocks {
				if rem := size - b*erofsBlockSize; rem < erofsBlockSize {
					end = off + rem
				}
			}
			blocks = append(blocks, img[off:end])
		}
	default:
		t.Fatalf("inode %d: unexpected layout %d", dirNID, layout)
	}
	for bi, blk := range blocks {
		entries, err := parseDirentBlock(blk, fmt.Sprintf("nid%d[%d]", dirNID, bi))
		if err != nil {
			t.Fatalf("parse dirent block of inode %d: %v", dirNID, err)
		}
		for i, e := range entries {
			if e.name == ".." {
				return e.nid, blk, i
			}
		}
	}
	t.Fatalf("inode %d: no '..' dirent", dirNID)
	return 0, nil, 0
}

func findDotDotNID(t *testing.T, img []byte, dirNID uint64) uint64 {
	t.Helper()
	nid, _, _ := findDotDot(t, img, dirNID)
	return nid
}

// TestEmitPaddedRootDotDotNID: a deployment root whose inode+ibody does
// not fit the rest of block 0 (here: one ~2.8 KB user.* xattr; the 256
// whiteouts already force FLAT_PLAIN) is padded to the next block and
// gets a nid other than the historical first-slot nid 36. Its ".." —
// and every top-level directory's ".." — must follow the real root nid.
func TestEmitPaddedRootDotDotNID(t *testing.T) {
	tr := stage.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	big := bytes.Repeat([]byte("v"), 2840)
	tr.SetRootAttributes(0o755, 0, 0, map[string][]byte{
		"security.selinux": selinuxVal("system_u:object_r:root_t:s0"),
		"user.big":         big,
	})
	must(tr.AddDirectory("/usr", 0o755, 0, 0, fixtureXa("system_u:object_r:usr_t:s0")))
	must(tr.AddDirectory("/big", 0o755, 0, 0, fixtureXa("system_u:object_r:usr_t:s0")))
	for i := 0; i < 400; i++ {
		must(tr.AddFile(fmt.Sprintf("/big/f-%03d", i), []byte("x"), 0o644, 0, 0,
			fixtureXa("system_u:object_r:usr_t:s0"), ""))
	}

	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	sb, err := parseSuperblock(img)
	if err != nil {
		t.Fatalf("parseSuperblock: %v", err)
	}
	if sb.rootNID == 36 {
		t.Fatalf("precondition failed: root nid is still 36; enlarge the root xattr so the inode gets block-padded")
	}

	// The emitted image must pass the self-check.
	if err := Validate(img); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	nodes, err := Parse(img)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	// Root ".." is the root itself.
	if got := findDotDotNID(t, img, uint64(sb.rootNID)); got != uint64(sb.rootNID) {
		t.Errorf("root '..' nid = %d, want the root's own nid %d", got, sb.rootNID)
	}
	// Top-level directories point back at the real root nid — one
	// FLAT_PLAIN (padded, multi-block dirents) and one FLAT_INLINE.
	for _, path := range []string{"/big", "/usr"} {
		n := nodes[path]
		if n == nil {
			t.Fatalf("%s missing from parsed image", path)
		}
		if got := findDotDotNID(t, img, n.NID); got != uint64(sb.rootNID) {
			t.Errorf("%s '..' nid = %d, want the root nid %d", path, got, sb.rootNID)
		}
	}
}

// TestParseRejectsTamperedDotDot: the self-check may not skip "." and
// "..". A hand-corrupted ".." nid must make Parse fail.
func TestParseRejectsTamperedDotDot(t *testing.T) {
	tr := testFixtureTree(t)
	img, err := EmitImage(tr, "/")
	if err != nil {
		t.Fatalf("EmitImage: %v", err)
	}
	sb, err := parseSuperblock(img)
	if err != nil {
		t.Fatalf("parseSuperblock: %v", err)
	}
	root := uint64(sb.rootNID)

	_, blk, idx := findDotDot(t, img, root)
	if blk == nil {
		t.Fatal("no '..' entry found")
	}
	// Point ".." at an inode that exists nowhere in the image.
	binary.LittleEndian.PutUint64(blk[idx*12:], 99999)

	if _, err := Parse(img); err == nil {
		t.Fatal("Parse accepted an image whose '..' dirent points at a nonexistent inode")
	}
}

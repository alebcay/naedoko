package composefs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// buildDiamondChain writes a raw EROFS image whose directory graph is a
// diamond chain. Every level holds two dirents, "a" and "b", and both
// point at the single directory of the next level. The graph is a legal
// DAG: "." names each directory itself, ".." names its parent, and the
// names stay bytewise sorted. But the number of root-to-leaf paths
// doubles with every level, so levels levels yield 2^levels paths from
// an image of a few kilobytes. Without a budget, the walk visits every
// path and the build dies with an out-of-memory error.
func buildDiamondChain(t *testing.T, levels int) []byte {
	t.Helper()
	const blockSize = 4096
	// Inode slot 36 starts past the composefs header and the fields the
	// superblock readers use; the slots run to (36+levels)*32 bytes.
	const firstNID = 36
	inodeEnd := (firstNID + levels) * 32
	dirBlock0 := (inodeEnd + blockSize - 1) / blockSize
	totalBlocks := dirBlock0 + levels
	img := make([]byte, totalBlocks*blockSize)

	// composefs header: Parse requires it; BuildTree does not read it.
	binary.LittleEndian.PutUint32(img[0:], 0xd078629a)
	binary.LittleEndian.PutUint32(img[4:], 1)
	binary.LittleEndian.PutUint32(img[0xc:], 0)

	// Superblock at offset 1024.
	sb := img[1024:]
	binary.LittleEndian.PutUint32(sb[0x00:], 0xE0F5E1E2)                // magic
	sb[0x0c] = 12                                                       // blkszbits: 4096-byte blocks
	binary.LittleEndian.PutUint16(sb[0x0e:], firstNID)                  // rootnid
	binary.LittleEndian.PutUint64(sb[0x10:], uint64(1)<<uint(levels)-1) // inos: one node per path
	binary.LittleEndian.PutUint32(sb[0x24:], uint32(totalBlocks))       // blocks
	binary.LittleEndian.PutUint32(sb[0x28:], 0)                         // meta_blkaddr
	binary.LittleEndian.PutUint32(sb[0x2c:], 0)                         // xattr_blkaddr

	for k := 0; k < levels; k++ {
		nid := firstNID + k
		// Compact inode, FLAT_PLAIN directory: i_u names the dirent block.
		ino := img[nid*32:]
		binary.LittleEndian.PutUint16(ino[0x00:], 0)      // i_format: FLAT_PLAIN, compact
		binary.LittleEndian.PutUint16(ino[0x02:], 0)      // i_xattr_icount = 0
		binary.LittleEndian.PutUint16(ino[0x04:], 0x41ED) // mode: dir 0755
		binary.LittleEndian.PutUint16(ino[0x06:], 4)      // nlink
		names := []string{".", ".."}
		targets := map[string]uint64{".": uint64(nid), "..": uint64(nid)}
		if k > 0 {
			targets[".."] = uint64(nid - 1)
		}
		if k+1 < levels {
			names = append(names, "a", "b")
			targets["a"] = uint64(nid + 1)
			targets["b"] = uint64(nid + 1)
		}
		size := 0
		for _, n := range names {
			size += 12 + len(n)
		}
		binary.LittleEndian.PutUint32(ino[0x08:], uint32(size))        // i_size: dirent bytes
		binary.LittleEndian.PutUint32(ino[0x10:], uint32(dirBlock0+k)) // i_u: dirent block
		binary.LittleEndian.PutUint32(ino[0x14:], uint32(nid))         // i_ino
		binary.LittleEndian.PutUint16(ino[0x18:], 0)                   // uid
		binary.LittleEndian.PutUint16(ino[0x1a:], 0)                   // gid

		// Dirent block: bytewise-sorted entries in 12-byte slots, the
		// names packed behind the slots.
		blk := img[(dirBlock0+k)*blockSize:]
		nameoff := 12 * len(names)
		for i, n := range names {
			binary.LittleEndian.PutUint64(blk[i*12:], targets[n])
			binary.LittleEndian.PutUint16(blk[i*12+8:], uint16(nameoff))
			blk[i*12+10] = 2 // ftype dir
			copy(blk[nameoff:], n)
			nameoff += len(n)
		}
	}
	return img
}

// buildRootLoop writes a raw EROFS image whose root directory holds a
// dirent "loop" that points back at the root. Every recursion level
// passes the "." and ".." checks, because the root's ".." is the root,
// so only the depth cap can stop the walk.
func buildRootLoop() []byte {
	img := make([]byte, 8192) // 2 blocks

	// composefs header: Parse requires it.
	binary.LittleEndian.PutUint32(img[0:], 0xd078629a)
	binary.LittleEndian.PutUint32(img[4:], 1)
	binary.LittleEndian.PutUint32(img[0xc:], 0)

	// Superblock at 1024.
	sb := img[1024:]
	binary.LittleEndian.PutUint32(sb[0x00:], 0xE0F5E1E2) // magic
	sb[0x0c] = 12                                        // blkszbits
	binary.LittleEndian.PutUint16(sb[0x0e:], 36)         // rootnid
	binary.LittleEndian.PutUint64(sb[0x10:], 2)          // inos
	binary.LittleEndian.PutUint32(sb[0x24:], 2)          // blocks
	binary.LittleEndian.PutUint32(sb[0x28:], 0)          // meta_blkaddr
	binary.LittleEndian.PutUint32(sb[0x2c:], 0)          // xattr_blkaddr

	// Root inode (compact, nid 36 -> offset 1152), FLAT_PLAIN dir.
	ino := img[36*32:]
	binary.LittleEndian.PutUint16(ino[0x00:], 0)      // i_format: FLAT_PLAIN, compact
	binary.LittleEndian.PutUint16(ino[0x02:], 0)      // i_xattr_icount = 0
	binary.LittleEndian.PutUint16(ino[0x04:], 0x41ED) // mode: dir 0755
	binary.LittleEndian.PutUint16(ino[0x06:], 3)      // nlink
	binary.LittleEndian.PutUint32(ino[0x08:], 12*3+7) // i_size: dirent bytes
	binary.LittleEndian.PutUint32(ino[0x10:], 1)      // i_u: dir block = 1
	binary.LittleEndian.PutUint32(ino[0x14:], 36)     // i_ino
	binary.LittleEndian.PutUint16(ino[0x18:], 0)      // uid
	binary.LittleEndian.PutUint16(ino[0x1a:], 0)      // gid

	// Dirent block at block 1: ".", "..", "loop" — all pointing at nid
	// 36, so "loop" leads back to the root and every ".." check passes.
	blk := img[4096:]
	names := []string{".", "..", "loop"}
	nameoff := uint16(12 * len(names))
	for j, n := range names {
		binary.LittleEndian.PutUint64(blk[j*12:], 36)
		binary.LittleEndian.PutUint16(blk[j*12+8:], nameoff)
		blk[j*12+10] = 2 // ftype dir
		copy(blk[nameoff:], n)
		nameoff += uint16(len(n))
	}
	return img
}

// lowerWalkBudget sets the walk budget to 64 entries for one test and
// restores the real cap afterwards.
func lowerWalkBudget(t *testing.T) {
	t.Helper()
	old := maxWalkEntries
	maxWalkEntries = 64
	t.Cleanup(func() { maxWalkEntries = old })
}

// buildWideTree writes a raw EROFS image with one root directory that
// holds n symlink entries. Every entry is visited exactly once, so the
// walk charges about one entry per inode — the shape of a legitimate
// large image, unlike the diamond chain. withDots adds the "." and ".."
// dirents to the root, which Parse requires.
func buildWideTree(t *testing.T, n int, withDots bool) []byte {
	t.Helper()
	const blockSize = 4096
	const firstNID = 36
	// Each symlink takes four inode slots (128 bytes), so the 32-byte
	// inode plus its inline target never crosses a block boundary.
	symlinkSlots := 4
	inodeEnd := (firstNID + 1 + n*symlinkSlots) * 32
	dirBlock0 := (inodeEnd + blockSize - 1) / blockSize
	entriesPerBlock := 227 // 227 * (12 + 6) fits one 4096-byte block
	totalEntries := n
	if withDots {
		totalEntries += 2
	}
	dirBlocks := (totalEntries + entriesPerBlock - 1) / entriesPerBlock
	totalBlocks := dirBlock0 + dirBlocks
	img := make([]byte, totalBlocks*blockSize)

	binary.LittleEndian.PutUint32(img[0:], 0xd078629a)
	binary.LittleEndian.PutUint32(img[4:], 1)
	binary.LittleEndian.PutUint32(img[0xc:], 0)

	sb := img[1024:]
	binary.LittleEndian.PutUint32(sb[0x00:], 0xE0F5E1E2)
	sb[0x0c] = 12
	binary.LittleEndian.PutUint16(sb[0x0e:], firstNID)
	binary.LittleEndian.PutUint64(sb[0x10:], uint64(n+1)) // inos: root plus symlinks
	binary.LittleEndian.PutUint32(sb[0x24:], uint32(totalBlocks))
	binary.LittleEndian.PutUint32(sb[0x28:], 0)
	binary.LittleEndian.PutUint32(sb[0x2c:], 0)

	// Root inode: FLAT_PLAIN directory over dirBlocks blocks.
	ino := img[firstNID*32:]
	binary.LittleEndian.PutUint16(ino[0x00:], 0)      // FLAT_PLAIN, compact
	binary.LittleEndian.PutUint16(ino[0x02:], 0)      // no xattrs
	binary.LittleEndian.PutUint16(ino[0x04:], 0x41ED) // dir 0755
	binary.LittleEndian.PutUint16(ino[0x06:], uint16(n+2))
	binary.LittleEndian.PutUint32(ino[0x10:], uint32(dirBlock0))

	// Dirent blocks: 12-byte slots, names packed behind them. Names are
	// bytewise sorted within and across blocks.
	type entry struct {
		name string
		nid  uint64
	}
	var entries []entry
	if withDots {
		entries = append(entries, entry{".", firstNID}, entry{"..", firstNID})
	}
	for i := 0; i < n; i++ {
		entries = append(entries, entry{fmt.Sprintf("s-%04d", i), uint64(firstNID + 1 + i*symlinkSlots)})
	}
	written := 0
	for b := 0; b < dirBlocks; b++ {
		blk := img[(dirBlock0+b)*blockSize:]
		count := entriesPerBlock
		if remaining := len(entries) - written; remaining < count {
			count = remaining
		}
		off := 12 * count
		for j := 0; j < count; j++ {
			e := entries[written+j]
			binary.LittleEndian.PutUint64(blk[j*12:], e.nid)
			binary.LittleEndian.PutUint16(blk[j*12+8:], uint16(off))
			if e.name == "." || e.name == ".." {
				blk[j*12+10] = 2 // ftype dir
			} else {
				blk[j*12+10] = 7 // ftype symlink
			}
			copy(blk[off:], e.name)
			off += len(e.name)
		}
		written += count
	}
	// The dir size covers every block fully, so each read brings the
	// whole block including the trailing padding.
	binary.LittleEndian.PutUint32(ino[0x08:], uint32(dirBlocks*blockSize))

	// Symlink inodes: FLAT_INLINE, target "/x".
	for i := 0; i < n; i++ {
		sym := img[(firstNID+1+i*symlinkSlots)*32:]
		binary.LittleEndian.PutUint16(sym[0x00:], 2<<1)   // FLAT_INLINE, compact
		binary.LittleEndian.PutUint16(sym[0x02:], 0)      // no xattrs
		binary.LittleEndian.PutUint16(sym[0x04:], 0xA1FF) // symlink 0777
		binary.LittleEndian.PutUint16(sym[0x06:], 1)
		binary.LittleEndian.PutUint32(sym[0x08:], 2) // size: "/x"
		binary.LittleEndian.PutUint32(sym[0x14:], uint32(firstNID+1+i*symlinkSlots))
		copy(sym[32:], "/x")
	}
	return img
}

// TestWalkBudgetFor pins the budget arithmetic: the floor, the
// per-inode scaling, the image-size clamp and the ceiling.
func TestWalkBudgetFor(t *testing.T) {
	old := maxWalkEntries
	defer func() { maxWalkEntries = old }()
	maxWalkEntries = 64

	cases := []struct {
		name string
		inos uint64
		size int
		want int64
	}{
		{"floor when no inodes", 0, 1 << 20, 64},
		{"four entries per inode", 1000, 1 << 20, 4000},
		{"clamped by the image size", 1 << 40, 32 * 100, 400},
		{"ceiling", 1 << 40, 1 << 30, 1 << 23},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := walkBudgetFor(tc.inos, tc.size); got != tc.want {
				t.Errorf("walkBudgetFor(%d, %d) = %d, want %d", tc.inos, tc.size, got, tc.want)
			}
		})
	}
}

// TestParseBudgetScalesWithInodes: Parse charges one entry per node
// plus every dirent (the "." and ".." included), so a wide tree must
// fit the scaled budget too.
func TestParseBudgetScalesWithInodes(t *testing.T) {
	lowerWalkBudget(t)
	img := buildWideTree(t, 300, true)

	nodes, err := Parse(img)
	if err != nil {
		t.Fatalf("Parse rejected a legitimate wide tree: %v", err)
	}
	if nodes["/s-0000"] == nil || nodes["/s-0299"] == nil {
		t.Error("the parsed nodes are missing symlinks from the wide root")
	}
}

// TestBuildTreeBudgetScalesWithInodes: a legitimate wide tree walks
// past the fixed floor, because the budget scales with the inodes the
// superblock declares (and the image can hold).
func TestBuildTreeBudgetScalesWithInodes(t *testing.T) {
	lowerWalkBudget(t)
	img := buildWideTree(t, 300, false)

	resolver := func(string) ([]byte, error) { return nil, errors.New("no backing") }
	tree, err := BuildTree(img, resolver, "/")
	if err != nil {
		t.Fatalf("BuildTree rejected a legitimate wide tree: %v", err)
	}
	if !tree.Has("/s-0000") || !tree.Has("/s-0299") {
		t.Error("the tree is missing symlinks from the wide root")
	}
}

// TestBuildTreeBudgetStopsDiamondChain: a diamond chain turns a
// few-kilobyte artifact into billions of walked paths. The budget must
// fail the build long before the paths exhaust memory.
func TestBuildTreeBudgetStopsDiamondChain(t *testing.T) {
	lowerWalkBudget(t)
	img := buildDiamondChain(t, 12)

	resolver := func(string) ([]byte, error) { return nil, errors.New("no backing") }
	_, err := BuildTree(img, resolver, "/")
	if err == nil {
		t.Fatal("BuildTree accepted a diamond chain that exceeds the entry budget")
	}
	if !strings.Contains(err.Error(), "budget") {
		t.Errorf("error = %q, want it to name the budget", err)
	}
}

// TestBuildTreeSmallDiamondStillWalks: the budget must not block legal
// sharing. A three-level chain stays inside 64 entries and must walk
// completely.
func TestBuildTreeSmallDiamondStillWalks(t *testing.T) {
	lowerWalkBudget(t)
	img := buildDiamondChain(t, 3)

	resolver := func(string) ([]byte, error) { return nil, errors.New("no backing") }
	tree, err := BuildTree(img, resolver, "/")
	if err != nil {
		t.Fatalf("BuildTree: %v", err)
	}
	for _, p := range []string{"/a", "/b", "/a/a", "/a/b", "/b/a", "/b/b"} {
		if !tree.Has(p) {
			t.Errorf("tree is missing %s", p)
		}
	}
}

// TestParseBudgetStopsDiamondChain: Parse walks the same paths as
// BuildTree and needs the same budget.
func TestParseBudgetStopsDiamondChain(t *testing.T) {
	lowerWalkBudget(t)
	img := buildDiamondChain(t, 12)

	if _, err := Parse(img); err == nil {
		t.Fatal("Parse accepted a diamond chain that exceeds the entry budget")
	} else if !strings.Contains(err.Error(), "budget") {
		t.Errorf("error = %q, want it to name the budget", err)
	}
}

// TestParseSmallDiamondStillParses: a small diamond chain is a legal
// DAG; Parse must return one node per path.
func TestParseSmallDiamondStillParses(t *testing.T) {
	lowerWalkBudget(t)
	img := buildDiamondChain(t, 3)

	nodes, err := Parse(img)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(nodes) != 7 {
		t.Errorf("nodes = %d, want 7 (/, /a, /b and four second-level paths)", len(nodes))
	}
	for _, p := range []string{"/a/a", "/b/b"} {
		if nodes[p] == nil {
			t.Errorf("nodes is missing %s", p)
		}
	}
}

// TestParseDepthCapStopsRootLoop: a root whose "loop" dirent points
// back at the root passes the "." and ".." checks at every level, so
// the walk recurses without an end. The depth cap must turn that into
// an error before the goroutine stack is exhausted.
func TestParseDepthCapStopsRootLoop(t *testing.T) {
	img := buildRootLoop()

	_, err := Parse(img)
	if err == nil {
		t.Fatal("Parse accepted a root self-loop dirent (unbounded recursion)")
	}
	if !strings.Contains(err.Error(), "deeper than") {
		t.Errorf("error = %q, want it to name the depth cap", err)
	}
}

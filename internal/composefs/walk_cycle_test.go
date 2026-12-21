package composefs

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// TestBuildTreeRejectsDirentCycle: a hostile .cfs artifact whose root
// dirent references the root itself makes walkDir recurse forever when
// no cycle guard exists (each level just appends "/loop" to the path).
// BuildTree must fail fast with a clear cycle error.
func TestBuildTreeRejectsDirentCycle(t *testing.T) {
	img := make([]byte, 8192) // 2 blocks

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
	// 36, so "loop" leads back to the root.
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

	resolver := func(string) ([]byte, error) { return nil, errors.New("no backing") }
	_, err := BuildTree(img, resolver, "/")
	if err == nil {
		t.Fatal("BuildTree accepted a self-referential dirent (infinite tree)")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Errorf("error = %q, want it to name the cycle", err)
	}
}

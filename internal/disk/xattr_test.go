package disk

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/alebcay/naedoko/internal/ext4"
	"github.com/diskfs/go-diskfs/backend/file"
)

// closeBackend closes the test's backend handle so the image file is not
// left locked on Windows (t.TempDir cleanup would otherwise fail).
func closeBackend(t *testing.T, b interface{}) {
	t.Helper()
	t.Cleanup(func() {
		if c, ok := b.(io.Closer); ok {
			_ = c.Close()
		}
	})
}

// buildImage writes a bare ext4 image with the given files and returns its
// path.
func buildImage(t *testing.T, files map[string]*FileEntry) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "root.img")
	const size = 64 * 1024 * 1024
	if _, err := FileEXT4Image(out, files, size, "2072a727-9a3f-4cd8-a7ba-50837b076245", nil); err != nil {
		t.Fatalf("FileEXT4Image: %v", err)
	}
	return out
}

// openEXT4 opens the bare ext4 image for reading.
func openEXT4(t *testing.T, path string) *ext4.FileSystem {
	t.Helper()
	b, err := file.OpenFromPath(path, true)
	if err != nil {
		t.Fatal(err)
	}
	closeBackend(t, b)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	fsys, err := ext4.Read(b, fi.Size(), 0, 512)
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

func TestSetXattrsRoundTripFile(t *testing.T) {
	capability := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14}
	se := []byte("system_u:object_r:bin_t:s0\x00")
	files := map[string]*FileEntry{
		"/test.txt": {Data: []byte("hello"), Mode: 0o644, UID: 1000, GID: 1000,
			Xattrs: map[string][]byte{
				"security.selinux":    se,
				"security.capability": capability,
			}},
	}
	out := buildImage(t, files)
	fsys := openEXT4(t, out)

	got, err := fsys.GetXattr("test.txt")
	if err != nil {
		t.Fatalf("GetXattr: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("xattr count = %d, want 2 (got %v)", len(got), got)
	}
	if !bytes.Equal(got["security.selinux"], se) {
		t.Errorf("security.selinux = %q, want %q", got["security.selinux"], se)
	}
	if !bytes.Equal(got["security.capability"], capability) {
		t.Errorf("security.capability = % x, want % x", got["security.capability"], capability)
	}
}

func TestSetXattrsRoundTripDirectory(t *testing.T) {
	se := []byte("system_u:object_r:etc_t:s0\x00")
	files := map[string]*FileEntry{
		"/etc": {IsDir: true, Mode: 0o750, UID: 0, GID: 0,
			Xattrs: map[string][]byte{"security.selinux": se}},
	}
	out := buildImage(t, files)
	fsys := openEXT4(t, out)

	got, err := fsys.GetXattr("etc")
	if err != nil {
		t.Fatalf("GetXattr: %v", err)
	}
	if !bytes.Equal(got["security.selinux"], se) {
		t.Errorf("security.selinux = %q, want %q", got["security.selinux"], se)
	}
}

func TestSetXattrsRoundTripSymlink(t *testing.T) {
	se := []byte("system_u:object_r:bin_t:s0\x00")
	files := map[string]*FileEntry{
		"/link": {SymlinkTarget: "/target", UID: 0, GID: 0,
			Xattrs: map[string][]byte{"security.selinux": se}},
	}
	out := buildImage(t, files)
	fsys := openEXT4(t, out)

	got, err := fsys.GetXattr("link")
	if err != nil {
		t.Fatalf("GetXattr: %v", err)
	}
	if !bytes.Equal(got["security.selinux"], se) {
		t.Errorf("security.selinux = %q, want %q", got["security.selinux"], se)
	}
}

func TestSetXattrsPreservedAcrossChmodAndChown(t *testing.T) {
	se := []byte("system_u:object_r:bin_t:s0\x00")
	files := map[string]*FileEntry{
		"/test.txt": {Data: []byte("x"), Mode: 0o644, UID: 0, GID: 0,
			Xattrs: map[string][]byte{"security.selinux": se}},
	}
	out := buildImage(t, files)

	// Chmod and Chown are called after file creation in our pipeline;
	// xattrs must survive a full inode read-modify-write round trip.
	// Open the image through the ported ext4 package, as production
	// does: upstream diskfs.GetFilesystem would return upstream's
	// unpatched ext4, a different type.
	b, err := file.OpenFromPath(out, false)
	if err != nil {
		t.Fatal(err)
	}
	closeBackend(t, b)
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	e4, err := ext4.Read(b, fi.Size(), 0, 512)
	if err != nil {
		t.Fatal(err)
	}
	if err := e4.Chmod("test.txt", 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if err := e4.Chown("test.txt", 1000, 1000); err != nil {
		t.Fatalf("Chown: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open read-only and verify the xattrs survived.
	fsys := openEXT4(t, out)
	got, err := fsys.GetXattr("test.txt")
	if err != nil {
		t.Fatalf("GetXattr: %v", err)
	}
	if !bytes.Equal(got["security.selinux"], se) {
		t.Errorf("security.selinux = %q after chmod/chown, want %q", got["security.selinux"], se)
	}
}

func TestSetXattrsTooBig(t *testing.T) {
	big := make([]byte, 4096)
	for i := range big {
		big[i] = byte(i)
	}
	files := map[string]*FileEntry{
		"/big.txt": {Data: []byte("x"), Mode: 0o644, UID: 0, GID: 0,
			Xattrs: map[string][]byte{"security.selinux": big}},
	}
	out := filepath.Join(t.TempDir(), "root.img")
	if _, err := FileEXT4Image(out, files, 64*1024*1024, "2072a727-9a3f-4cd8-a7ba-50837b076245", nil); err == nil {
		t.Fatal("expected error for xattr value larger than the inode ibody region")
	}
}

func TestIbodyLayoutMatchesKernelFormat(t *testing.T) {
	capability := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04,
		0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
		0x0d, 0x0e, 0x0f, 0x10}
	se := []byte("system_u:object_r:bin_t:s0\x00")
	files := map[string]*FileEntry{
		"/test.txt": {Data: []byte("hello"), Mode: 0o644, UID: 0, GID: 0,
			Xattrs: map[string][]byte{
				"security.selinux":    se,
				"security.capability": capability,
			}},
	}
	out := buildImage(t, files)

	// Stat gives the inode number.
	fsys := openEXT4(t, out)
	st, err := fsys.Stat("test.txt")
	if err != nil {
		t.Fatal(err)
	}
	sys, ok := st.Sys().(*ext4.StatT)
	if !ok {
		t.Fatal("stat sys not ext4.StatT")
	}
	inum := uint64(sys.Ino)

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	const sb = 0x400
	blockSize := uint64(1024) << binary.LittleEndian.Uint32(raw[sb+0x18:sb+0x1c])
	inodeSize := uint64(binary.LittleEndian.Uint16(raw[sb+0x58 : sb+0x5a]))
	gdt := int64(2048)
	inodeTableLo := binary.LittleEndian.Uint32(raw[gdt+0x08 : gdt+0x0c])
	inodeTableHi := binary.LittleEndian.Uint32(raw[gdt+0x28 : gdt+0x2c])
	inodeTable := (uint64(inodeTableHi)<<32 | uint64(inodeTableLo)) * blockSize
	base := inodeTable + (inum-1)*inodeSize
	if base+inodeSize > uint64(len(raw)) {
		t.Fatalf("inode offset %d outside image (%d bytes)", base, len(raw))
	}

	// i_extra_isize must be 32 for ext4 (kernel minimum).
	extra := uint64(binary.LittleEndian.Uint16(raw[base+0x80 : base+0x82]))
	if extra != 32 {
		t.Fatalf("i_extra_isize = %d, want 32", extra)
	}
	mbase := base + 0x80 + extra
	if got := binary.LittleEndian.Uint32(raw[mbase : mbase+4]); got != 0xEA020000 {
		t.Fatalf("ibody magic = %#x, want 0xEA020000", got)
	}

	// Walk entries; validate structure.
	first := mbase + 4
	pos := first
	seen := map[string][]byte{}
	for pos+16 <= base+inodeSize {
		nameLen := raw[pos]
		nameIdx := raw[pos+1]
		if nameLen == 0 && nameIdx == 0 {
			break
		}
		valueOffs := binary.LittleEndian.Uint16(raw[pos+2 : pos+4])
		valueInum := binary.LittleEndian.Uint32(raw[pos+4 : pos+8])
		valueSize := binary.LittleEndian.Uint32(raw[pos+8 : pos+12])
		hash := binary.LittleEndian.Uint32(raw[pos+12 : pos+16])
		if valueInum != 0 {
			t.Errorf("entry at %d: e_value_inum = %#x, want 0", pos, valueInum)
		}
		if hash != 0 {
			t.Errorf("entry at %d: e_hash = %#x, want 0 for ibody xattrs", pos, hash)
		}
		if uint64(valueOffs)%4 != 0 {
			t.Errorf("entry at %d: e_value_offs = %d, not 4-byte aligned", pos, valueOffs)
		}
		nameEnd := pos + 16 + uint64(nameLen)
		if nameEnd > base+inodeSize {
			t.Fatalf("entry name at %d extends past inode", pos)
		}
		name := string(raw[pos+16 : nameEnd])
		vStart := first + uint64(valueOffs)
		vEnd := vStart + uint64(valueSize)
		if vEnd > base+inodeSize {
			t.Fatalf("xattr value for %q extends past inode", name)
		}
		seen[name] = append([]byte(nil), raw[vStart:vEnd]...)

		pos = (nameEnd + 3) &^ 3
	}
	if len(seen) != 2 {
		t.Fatalf("found %d xattrs in ibody, want 2 (%v)", len(seen), seen)
	}
	if !bytes.Equal(seen["selinux"], se) {
		t.Errorf("selinux value = %q, want %q", seen["selinux"], se)
	}
	if !bytes.Equal(seen["capability"], capability) {
		t.Errorf("capability value = % x, want % x", seen["capability"], capability)
	}
}

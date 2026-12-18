package esp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestFAT32ImageRoundTrip(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "esp.img")
	grub := bytes.Repeat([]byte("GRUB-CONTENT-"), 70000) // ~910 KB, multi-cluster
	files := map[string][]byte{
		"EFI/BOOT/BOOTAA64.EFI":   bytes.Repeat([]byte{0xAA}, 1048576), // 1 MiB shim
		"EFI/BOOT/fbaa64.efi":     bytes.Repeat([]byte{0xBB}, 120688),
		"EFI/fedora/grubaa64.efi": grub,
		"EFI/fedora/shimaa64.efi": bytes.Repeat([]byte{0xCC}, 912240),
		"EFI/fedora/mmaa64.efi":   bytes.Repeat([]byte{0xDD}, 1045768),
		"EFI/fedora/grub.cfg":     []byte("search --fs-uuid --set=root deadbeef\n"),
		"EFI/fedora/BOOTAA64.CSV": []byte("shimaa64.efi,Fedora,,This is the boot entry for Fedora\n"),
	}
	if err := WriteFAT32Image(img, 512*1024*1024, 2048, files); err != nil {
		t.Fatal(err)
	}

	// Parse the image back.
	r, err := newFAT32Reader(img)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range files {
		got, err := r.readFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: got %d bytes, want %d", path, len(got), len(want))
		}
	}

	// fsck_msdos validates the whole filesystem if present.
	if fsck, err := exec.LookPath("fsck_msdos"); err == nil {
		out, err := exec.Command(fsck, "-n", img).CombinedOutput()
		if err != nil {
			t.Fatalf("fsck_msdos failed: %v\n%s", err, out)
		}
		t.Logf("fsck_msdos: %s", out)
	} else {
		t.Log("fsck_msdos not present, skipping OS-level validation")
	}
}

func TestTo83(t *testing.T) {
	for _, ok := range []string{"grubaa64.efi", "BOOTAA64.EFI", "BOOTAA64.CSV", "bootuuid.cfg", "grub.cfg", "fbaa64.efi", "shim.efi", "mmaa64.efi"} {
		if _, err := to83(ok); err != nil {
			t.Errorf("to83(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "abcdefghi.txt", "name.long_ext", "white space.efi", "uniçode.txt"} {
		if _, err := to83(bad); err == nil {
			t.Errorf("to83(%q): expected error", bad)
		}
	}
}

// fat32Reader is a minimal read-only FAT32 parser used by the tests.
type fat32Reader struct {
	data []byte
	bpb  struct {
		bytesPerSector    uint16
		sectorsPerCluster uint8
		reserved          uint16
		numFATs           uint8
		hidden            uint32
		totalSectors      uint32
		fatSize           uint32
		rootCluster       uint32
	}
}

func newFAT32Reader(path string) (*fat32Reader, error) {
	d, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := &fat32Reader{data: d}
	r.bpb.bytesPerSector = binary.LittleEndian.Uint16(d[11:13])
	r.bpb.sectorsPerCluster = d[13]
	r.bpb.reserved = binary.LittleEndian.Uint16(d[14:16])
	r.bpb.numFATs = d[16]
	r.bpb.hidden = binary.LittleEndian.Uint32(d[28:32])
	r.bpb.totalSectors = binary.LittleEndian.Uint32(d[32:36])
	r.bpb.fatSize = binary.LittleEndian.Uint32(d[36:40])
	r.bpb.rootCluster = binary.LittleEndian.Uint32(d[44:48])
	return r, nil
}

func (r *fat32Reader) fatEntry(cluster uint32) uint32 {
	off := uint32(r.bpb.reserved)*uint32(r.bpb.bytesPerSector) + cluster*4
	return binary.LittleEndian.Uint32(r.data[off:]) & 0x0FFFFFFF
}

func (r *fat32Reader) clusterOffset(cluster uint32) uint32 {
	dataStart := uint32(r.bpb.reserved) + uint32(r.bpb.numFATs)*r.bpb.fatSize
	return (dataStart + (cluster-2)*uint32(r.bpb.sectorsPerCluster)) * uint32(r.bpb.bytesPerSector)
}

func (r *fat32Reader) readClusterChain(cluster uint32) []byte {
	var out []byte
	for cluster < 0x0FFFFFF8 {
		off := r.clusterOffset(cluster)
		out = append(out, r.data[off:off+uint32(r.bpb.sectorsPerCluster)*uint32(r.bpb.bytesPerSector)]...)
		cluster = r.fatEntry(cluster)
	}
	return out
}

func parseDirEntries(buf []byte) map[string]struct {
	cluster, size uint32
	isDir         bool
} {
	out := map[string]struct {
		cluster, size uint32
		isDir         bool
	}{}
	for i := 0; i+32 <= len(buf); i += 32 {
		e := buf[i : i+32]
		if e[0] == 0x00 {
			break
		}
		if e[0] == 0xE5 {
			continue
		}
		attr := e[11]
		if attr == 0x0F { // long file name
			continue
		}
		name := string(bytes.TrimRight(e[:8], " "))
		ext := string(bytes.TrimRight(e[8:11], " "))
		if ext != "" {
			name += "." + ext
		}
		cluster := uint32(binary.LittleEndian.Uint16(e[20:22]))<<16 | uint32(binary.LittleEndian.Uint16(e[26:28]))
		size := binary.LittleEndian.Uint32(e[28:32])
		isDir := attr&0x10 != 0
		out[name] = struct {
			cluster, size uint32
			isDir         bool
		}{cluster, size, isDir}
	}
	return out
}

func (r *fat32Reader) readFile(path string) ([]byte, error) {
	parts := bytes.Split([]byte(path), []byte("/"))
	for i := range parts {
		parts[i] = bytes.ToUpper(parts[i])
	}
	cluster := r.bpb.rootCluster
	for i, part := range parts {
		dir := parseDirEntries(r.readClusterChain(cluster))
		e, ok := dir[string(part)]
		if !ok {
			return nil, fmt.Errorf("%q not found in directory", part)
		}
		if i == len(parts)-1 {
			if e.isDir {
				return nil, fmt.Errorf("%q is a directory", part)
			}
			data := r.readClusterChain(e.cluster)
			return data[:e.size], nil
		}
		if !e.isDir {
			return nil, fmt.Errorf("%q is not a directory", part)
		}
		cluster = e.cluster
	}
	return nil, fmt.Errorf("unreachable")
}

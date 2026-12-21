// Minimal FAT32 filesystem writer for the EFI System Partition.
//
// This writes a bootable FAT32 image containing only 8.3 filenames (every
// path the Fedora shim/GRUB2 trees use is 8.3 compliant). It exists so the
// offline build does not need mtools or a mount loop.
//
// Directory entry layout (32 bytes):
//
//	0x00-0x0A  name (8.3, space padded)
//	0x0B       attribute (0x10 directory, 0x20 archive, 0x08 volume label)
//	0x0C       NT reserved
//	0x0D-0x0E  creation time   (0)
//	0x0F-0x10  creation date   (1980-01-01 = 0x0021)
//	0x11-0x12  last access date (0x0021)
//	0x13-0x14  first cluster, high word
//	0x15-0x16  modification time (0)
//	0x17-0x18  modification date (0x0021)
//	0x19-0x1A  first cluster, low word
//	0x1B-0x1E  file size in bytes (0 for directories)
package esp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

const (
	fat32EOC        uint32 = 0x0FFFFFFF
	fat32Media      byte   = 0xF8
	fat32Cluster0   uint32 = 2
	attrVolumeLabel        = 0x08
	attrDirectory          = 0x10
	attrArchive            = 0x20

	// fat32MaxFileSize is the largest file the 32-bit directory size
	// field can express; the FAT32 spec marks values above 0xFFFFFFF0
	// invalid.
	fat32MaxFileSize = 0xFFFFFFF0

	dirEntryAttrOffset         = 11
	dirEntryCrtTimeTenthOffset = 13 // 1 byte
	dirEntryCrtTimeOffset      = 14 // 2 bytes
	dirEntryCrtDateOffset      = 16 // 2 bytes
	dirEntryLstAccDateOffset   = 18 // 2 bytes
	dirEntryClusterHiOffset    = 20 // 2 bytes
	dirEntryWrtTimeOffset      = 22 // 2 bytes
	dirEntryWrtDateOffset      = 24 // 2 bytes
	dirEntryClusterLoOffset    = 26 // 2 bytes
	dirEntrySizeOffset         = 28 // 4 bytes
)

type fat32File struct {
	name    string // uppercase 8.3, e.g. "GRUBAA64.EFI"
	data    []byte
	cluster uint32
}

type fat32Dir struct {
	name     string // uppercase 8.3; root is ""
	files    []*fat32File
	children []*fat32Dir
	cluster  uint32
}

type fat32Image struct {
	sectorsPerCluster uint32
	reservedSectors   uint32
	fatSectors        uint32
	hiddenSectors     uint32
	totalSectors      uint32
	// maxClusters is the number of usable data clusters. Cluster numbers
	// run from fat32Cluster0 to fat32Cluster0+maxClusters-1; anything
	// allocated beyond that does not fit the partition.
	maxClusters uint32

	root        *fat32Dir
	fat         map[uint32]uint32 // cluster -> next cluster or EOC
	nextCluster uint32
}

func newFAT32Image(sizeBytes int64, hiddenSectors uint32) (*fat32Image, error) {
	if sizeBytes < 512*1024 || sizeBytes%512 != 0 {
		return nil, fmt.Errorf("fat32 image must be a multiple of 512 and at least 512 KiB, got %d", sizeBytes)
	}
	img := &fat32Image{
		sectorsPerCluster: 8,
		reservedSectors:   32,
		hiddenSectors:     hiddenSectors,
		totalSectors:      uint32(sizeBytes / 512),
		root:              &fat32Dir{},
		fat:               map[uint32]uint32{},
		nextCluster:       fat32Cluster0,
	}
	// Solve for the FAT size: dataSectors = total - reserved - 2*fat;
	// clusters = dataSectors / spc; fat >= ceil(clusters*4/512).
	// The +8 covers the two reserved FAT entries (clusters 0 and 1) plus
	// one entry of headroom, so the FAT always holds every usable cluster.
	for fat := uint32(1); ; fat++ {
		dataSectors := img.totalSectors - img.reservedSectors - 2*fat
		clusters := dataSectors / img.sectorsPerCluster
		need := (clusters*4 + 8 + 511) / 512
		if need <= fat {
			img.fatSectors = fat
			img.maxClusters = clusters
			break
		}
		if fat > 65536 {
			return nil, fmt.Errorf("fat32 image too large")
		}
	}
	return img, nil
}

// addFile inserts a file at a slash-separated path, creating directories as
// needed. Filenames on the path must be 8.3 compliant. Two entries whose
// 8.3 names collide (FAT names are case-insensitive) would corrupt the
// directory, so a collision is an error, not a second entry.
func (img *fat32Image) addFile(path string, data []byte) error {
	if len(data) > fat32MaxFileSize {
		return fmt.Errorf("file %q is %d bytes; the FAT32 size field holds at most %d bytes", path, len(data), fat32MaxFileSize)
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	dir := img.root
	for i, p := range parts {
		if p == "" {
			continue
		}
		name, err := to83(p)
		if err != nil {
			return err
		}
		if i == len(parts)-1 {
			for _, f := range dir.files {
				if f.name == name {
					return fmt.Errorf("FAT32 name %q collides with an existing file in the same directory (path %q)", name, path)
				}
			}
			for _, c := range dir.children {
				if c.name == name {
					return fmt.Errorf("FAT32 name %q collides with a subdirectory in the same directory (path %q)", name, path)
				}
			}
			dir.files = append(dir.files, &fat32File{name: name, data: data})
			return nil
		}
		for _, f := range dir.files {
			if f.name == name {
				return fmt.Errorf("FAT32 name %q collides with an existing file in the same directory (path %q)", name, path)
			}
		}
		var child *fat32Dir
		for _, c := range dir.children {
			if c.name == name {
				child = c
				break
			}
		}
		if child == nil {
			child = &fat32Dir{name: name}
			dir.children = append(dir.children, child)
		}
		dir = child
	}
	return nil
}

// to83 uppercases and validates an 8.3 filename.
func to83(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("empty filename")
	}
	upper := strings.ToUpper(name)
	dot := strings.LastIndex(upper, ".")
	var base, ext string
	if dot < 0 {
		base, ext = upper, ""
	} else {
		base, ext = upper[:dot], upper[dot+1:]
	}
	if base == "" || strings.Contains(base, " ") || len(base) > 8 || len(ext) > 3 {
		return "", fmt.Errorf("filename %q does not fit 8.3", name)
	}
	for _, r := range upper {
		ok := (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' || r == '$' || r == '~'
		if !ok {
			return "", fmt.Errorf("filename %q contains unsupported character %q", name, r)
		}
	}
	return upper, nil
}

func (img *fat32Image) walkDirs(visit func(d *fat32Dir)) {
	var walk func(d *fat32Dir)
	walk = func(d *fat32Dir) {
		visit(d)
		for _, c := range d.children {
			walk(c)
		}
	}
	walk(img.root)
}

func (img *fat32Image) allDirs() []*fat32Dir {
	var out []*fat32Dir
	img.walkDirs(func(d *fat32Dir) { out = append(out, d) })
	return out
}

func (img *fat32Image) allFiles() []*fat32File {
	var out []*fat32File
	img.walkDirs(func(d *fat32Dir) { out = append(out, d.files...) })
	return out
}

// allocate assigns clusters. Directories come first (breadth-first), then
// files in deterministic (sorted path) order. It fails with a clear error
// as soon as the payload needs more clusters than the partition holds;
// over-allocating would write past the image and leave FAT entries that
// point outside the filesystem.
func (img *fat32Image) allocate() error {
	// BFS over directories so parents get lower cluster numbers.
	queue := []*fat32Dir{img.root}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		used := img.nextCluster - fat32Cluster0
		if used >= img.maxClusters {
			return fmt.Errorf("ESP payload exceeds partition capacity: need %d clusters, have %d", used+1, img.maxClusters)
		}
		d.cluster = img.nextCluster
		img.nextCluster++
		img.fat[d.cluster] = fat32EOC // single-cluster directories
		queue = append(queue, d.children...)
	}
	// File data clusters in path order.
	type placed struct {
		path string
		f    *fat32File
	}
	var files []placed
	var collect func(d *fat32Dir, prefix string)
	collect = func(d *fat32Dir, prefix string) {
		for _, f := range d.files {
			name := prefix + "/" + f.name
			if prefix == "" {
				name = "/" + f.name
			}
			files = append(files, placed{name, f})
		}
		for _, c := range d.children {
			child := prefix + "/" + c.name
			if prefix == "" {
				child = "/" + c.name
			}
			collect(c, child)
		}
	}
	collect(img.root, "")
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	bytesPerCluster := int(img.sectorsPerCluster) * 512
	for _, p := range files {
		f := p.f
		count := (len(f.data) + bytesPerCluster - 1) / bytesPerCluster
		if count == 0 {
			count = 1
		}
		used := img.nextCluster - fat32Cluster0
		if used+uint32(count) > img.maxClusters {
			return fmt.Errorf("ESP payload exceeds partition capacity: need %d clusters, have %d", used+uint32(count), img.maxClusters)
		}
		f.cluster = img.nextCluster
		for i := 0; i < count; i++ {
			if i == count-1 {
				img.fat[img.nextCluster] = fat32EOC
			} else {
				img.fat[img.nextCluster] = img.nextCluster + 1
			}
			img.nextCluster++
		}
	}
	return nil
}

func (img *fat32Image) dataStartSector() uint32 {
	return img.reservedSectors + 2*img.fatSectors
}

func (img *fat32Image) clusterSector(cluster uint32) uint32 {
	return img.dataStartSector() + (cluster-fat32Cluster0)*img.sectorsPerCluster
}

func (img *fat32Image) clusterOffset(cluster uint32) int64 {
	return int64(img.clusterSector(cluster)) * 512
}

// write serializes the image. It does not truncate the backing file.
func (img *fat32Image) write(w io.WriterAt) error {
	if err := img.allocate(); err != nil {
		return err
	}
	if err := img.writeDirectories(w); err != nil {
		return err
	}
	if err := img.writeFileData(w); err != nil {
		return err
	}
	if err := img.writeFATs(w); err != nil {
		return err
	}
	return img.writeBootSectors(w)
}

func writeCluster(w io.WriterAt, off int64, sectorsPerCluster uint32, data []byte) error {
	size := int64(sectorsPerCluster) * 512
	zeroes := make([]byte, size)
	if _, err := w.WriteAt(zeroes, off); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	if int64(len(data)) > size {
		return fmt.Errorf("cluster overflow: %d bytes > %d", len(data), size)
	}
	_, err := w.WriteAt(data, off)
	return err
}

func (img *fat32Image) writeCluster(w io.WriterAt, cluster uint32, data []byte) error {
	return writeCluster(w, img.clusterOffset(cluster), img.sectorsPerCluster, data)
}

func pad83Dot(dots int) []byte {
	out := bytes.Repeat([]byte{' '}, 11)
	for i := 0; i < dots; i++ {
		out[i] = '.'
	}
	return out
}

func pad83(name string) []byte {
	out := bytes.Repeat([]byte{' '}, 11)
	dot := strings.LastIndex(name, ".")
	if dot < 0 {
		copy(out[0:8], name)
		return out
	}
	copy(out[0:8], name[:dot])
	copy(out[8:11], name[dot+1:])
	return out
}

func makeDirEntry(name []byte, attr byte, cluster uint32, size uint32) []byte {
	e := make([]byte, 32)
	copy(e[0:11], name)
	e[dirEntryAttrOffset] = attr
	// Date 1980-01-01 (0x0021), times 0.
	binary.LittleEndian.PutUint16(e[dirEntryCrtDateOffset:], 0x0021)
	binary.LittleEndian.PutUint16(e[dirEntryLstAccDateOffset:], 0x0021)
	binary.LittleEndian.PutUint16(e[dirEntryWrtDateOffset:], 0x0021)
	binary.LittleEndian.PutUint16(e[dirEntryClusterHiOffset:], uint16(cluster>>16))
	binary.LittleEndian.PutUint16(e[dirEntryClusterLoOffset:], uint16(cluster&0xffff))
	binary.LittleEndian.PutUint32(e[dirEntrySizeOffset:], size)
	return e
}

func (img *fat32Image) writeDirectories(w io.WriterAt) error {
	// Root directory, then children recursively.
	if err := img.writeDir(w, img.root, 0); err != nil {
		return err
	}
	var walk func(d *fat32Dir) error
	walk = func(d *fat32Dir) error {
		for _, child := range d.children {
			// The root directory is virtual in FAT32: entries whose parent is
			// the root use cluster 0 in their ".." record.
			parent := d.cluster
			if d == img.root {
				parent = 0
			}
			if err := img.writeDir(w, child, parent); err != nil {
				return err
			}
		}
		for _, child := range d.children {
			if err := walk(child); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(img.root)
}

func (img *fat32Image) writeDir(w io.WriterAt, d *fat32Dir, parentCluster uint32) error {
	var buf []byte
	if d == img.root {
		// Volume label entry.
		label := makeDirEntry(pad83("ESP"), attrVolumeLabel, 0, 0)
		buf = append(buf, label...)
	} else {
		buf = append(buf, makeDirEntry(pad83Dot(1), attrDirectory, d.cluster, 0)...)
		buf = append(buf, makeDirEntry(pad83Dot(2), attrDirectory, parentCluster, 0)...)
	}
	for _, child := range d.children {
		buf = append(buf, makeDirEntry(pad83(child.name), attrDirectory, child.cluster, 0)...)
	}
	for _, f := range d.files {
		buf = append(buf, makeDirEntry(pad83(f.name), attrArchive, f.cluster, uint32(len(f.data)))...)
	}
	return img.writeCluster(w, d.cluster, buf)
}

func (img *fat32Image) writeFileData(w io.WriterAt) error {
	bytesPerCluster := uint32(img.sectorsPerCluster * 512)
	for _, f := range img.allFiles() {
		cluster := f.cluster
		data := f.data
		for {
			chunk := data
			if uint32(len(chunk)) > bytesPerCluster {
				chunk = data[:bytesPerCluster]
			}
			if err := img.writeCluster(w, cluster, chunk); err != nil {
				return err
			}
			data = data[len(chunk):]
			next := img.fat[cluster]
			if next == fat32EOC || len(data) == 0 {
				break
			}
			cluster = next
		}
	}
	return nil
}

func (img *fat32Image) writeFATs(w io.WriterAt) error {
	fatBytes := make([]byte, img.fatSectors*512)
	binary.LittleEndian.PutUint32(fatBytes[0:], 0x0FFFFFF8) // media F8, EOC
	binary.LittleEndian.PutUint32(fatBytes[4:], fat32EOC)
	for cluster, next := range img.fat {
		binary.LittleEndian.PutUint32(fatBytes[cluster*4:], next)
	}
	for copyIdx := uint32(0); copyIdx < 2; copyIdx++ {
		off := int64(img.reservedSectors+copyIdx*img.fatSectors) * 512
		if _, err := w.WriteAt(fatBytes, off); err != nil {
			return err
		}
	}
	return nil
}

func (img *fat32Image) writeBootSectors(w io.WriterAt) error {
	boot := make([]byte, 512)
	boot[0], boot[1], boot[2] = 0xEB, 0x58, 0x90
	copy(boot[3:11], "mkfs.fat")
	binary.LittleEndian.PutUint16(boot[11:13], 512) // bytes per sector
	boot[13] = byte(img.sectorsPerCluster)          // sectors per cluster
	binary.LittleEndian.PutUint16(boot[14:16], uint16(img.reservedSectors))
	boot[16] = 2                                  // number of FATs
	binary.LittleEndian.PutUint16(boot[17:19], 0) // root entries (FAT32: 0)
	binary.LittleEndian.PutUint16(boot[19:21], 0) // total sectors 16 (FAT32: 0)
	boot[21] = fat32Media
	binary.LittleEndian.PutUint16(boot[22:24], 0)  // FAT size 16 (FAT32: 0)
	binary.LittleEndian.PutUint16(boot[24:26], 32) // sectors per track
	binary.LittleEndian.PutUint16(boot[26:28], 64) // heads
	binary.LittleEndian.PutUint32(boot[28:32], img.hiddenSectors)
	binary.LittleEndian.PutUint32(boot[32:36], img.totalSectors)
	binary.LittleEndian.PutUint32(boot[36:40], img.fatSectors)
	binary.LittleEndian.PutUint16(boot[40:42], 0) // extended flags
	binary.LittleEndian.PutUint16(boot[42:44], 0) // filesystem version
	binary.LittleEndian.PutUint32(boot[44:48], fat32Cluster0)
	binary.LittleEndian.PutUint16(boot[48:50], 1)          // FSInfo sector
	binary.LittleEndian.PutUint16(boot[50:52], 6)          // backup boot sector
	boot[64] = 0x80                                        // active/bootable drive
	boot[66] = 0x29                                        // extended boot signature
	binary.LittleEndian.PutUint32(boot[67:71], 0x4F534544) // volume ID "DESO" (arbitrary)
	copy(boot[71:82], []byte("ESP        "))
	copy(boot[82:90], "FAT32   ")
	binary.LittleEndian.PutUint16(boot[510:512], 0xAA55)

	for _, sector := range []uint32{0, 6} {
		if _, err := w.WriteAt(boot, int64(sector)*512); err != nil {
			return err
		}
	}
	fsInfo := make([]byte, 512)
	binary.LittleEndian.PutUint32(fsInfo[0:4], 0x41615252)     // "RRaA"
	binary.LittleEndian.PutUint32(fsInfo[484:488], 0x61417272) // "rrAa"
	usedClusters := img.nextCluster - fat32Cluster0
	// allocate() rejects over-capacity payloads, so used <= maxClusters
	// here; the guard keeps the subtraction from ever underflowing anyway.
	var freeClusters uint32
	if img.maxClusters > usedClusters {
		freeClusters = img.maxClusters - usedClusters
	}
	binary.LittleEndian.PutUint32(fsInfo[488:492], freeClusters)
	binary.LittleEndian.PutUint32(fsInfo[492:496], img.nextCluster) // next free cluster
	binary.LittleEndian.PutUint32(fsInfo[508:512], 0xAA550000)
	_, err := w.WriteAt(fsInfo, 512)
	return err
}

// WriteFAT32Image creates a FAT32 image at path with the given files.
// files maps slash-separated paths ("EFI/fedora/grub.cfg") to contents.
func WriteFAT32Image(path string, sizeBytes int64, hiddenSectors uint32, files map[string][]byte) error {
	img, err := newFAT32Image(sizeBytes, hiddenSectors)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := img.addFile(p, files[p]); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(sizeBytes); err != nil {
		return err
	}
	return img.write(f)
}

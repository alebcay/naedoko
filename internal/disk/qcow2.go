package disk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

// QCOW2 v2 writer.
//
// This is a small, self-contained pure-Go writer/reader for the "QEMU
// Copy-on-Write" (qcow2) image format, version 2 (compat 0.10).
//
// Layout:
//
//	[cluster 0]      72-byte header (big-endian), zero-padded
//	[cluster 1..]    refcount table — 8-byte BE offsets to refcount blocks
//	[..]             refcount blocks — 16-bit BE refcount per cluster
//	[..]             L1 table (l1_size * 8 bytes, rounded up to clusters)
//	[..]             L2 tables (one cluster per L1 entry)
//	[..]             data region (virtualSize bytes; clusters may be skipped)
//
// The writer is sparse: data clusters that contain only zeros are not
// allocated (their L2 entries and refcounts stay 0), so the file only
// carries non-zero content. The refcount block covers up to 32768 clusters
// (2 bytes per entry); for larger images additional refcount blocks and a
// bigger refcount table are allocated automatically. Integer payloads are
// big-endian per the format spec.

const (
	QCOW2Magic          = "QFI\xfb"
	QCOW2Version        = 2
	QCOW2DefaultBits    = 16
	QCOW2MinClusterBits = 9
	QCOW2MaxClusterBits = 22
	QCOW2MaxTotalSize   = 1 << 62
	// refcountsPerBlock is the number of 16-bit entries in one refcount
	// block cluster (clusterSize / 2).
	refcountsPerBlock = 32768
	// refcountTableEntryBytes is the size of one refcount table entry in
	// qcow2 v2 (an 8-byte offset).
	refcountTableEntryBytes = 8
	// refcountEntryBytes is the size of one entry in a refcount block (2 bytes).
	refcountEntryBytes = 2
	// qcow2CopiedFlag is the "cluster is independent" flag used on L1 and L2
	// entries when there is no backing file.
	qcow2CopiedFlag = uint64(1) << 63
	// qcow2OffsetMask masks an L1 or L2 entry down to the cluster offset.
	qcow2OffsetMask = uint64(0x00fffffffffffe00)
)

// QCOW2Writer emits a minimal v2 qcow2 container.
type QCOW2Writer struct {
	virtualSize int64
	clusterBits uint32
	clusterSize uint64

	headerSize            uint64
	headerPad             uint64
	clusters              uint64
	refcountOff           uint64
	refcountTableClusters uint64
	refcountBlocks        uint64
	refcountBlockOff      uint64
	l1Offset              uint64
	l1Clusters            uint64
	l1Size                uint64
	l2Offset              uint64
	dataOffset            uint64
	totalSize             uint64
	dataClusterStart      uint64
}

func newQCOW2Writer(virtualSize int64, clusterBits uint32) (*QCOW2Writer, error) {
	if clusterBits < QCOW2MinClusterBits || clusterBits > QCOW2MaxClusterBits {
		return nil, fmt.Errorf("unsupported qcow2 cluster bits %d (want %d..%d)", clusterBits, QCOW2MinClusterBits, QCOW2MaxClusterBits)
	}
	if virtualSize <= 0 {
		return nil, fmt.Errorf("virtual size must be > 0 (got %d)", virtualSize)
	}
	if virtualSize > QCOW2MaxTotalSize {
		return nil, fmt.Errorf("virtual size %d exceeds qcow2 limit", virtualSize)
	}

	w := &QCOW2Writer{
		virtualSize: virtualSize,
		clusterBits: clusterBits,
		clusterSize: 1 << clusterBits,
		headerSize:  72,
	}
	w.clusters = uint64((virtualSize + int64(w.clusterSize) - 1) / int64(w.clusterSize))
	w.headerPad = ((w.headerSize + w.clusterSize - 1) / w.clusterSize) * w.clusterSize

	// Number of L1 entries needed to hold the data clusters.
	l2EntriesPerCluster := w.clusterSize / 8
	w.l1Size = (w.clusters + l2EntriesPerCluster - 1) / l2EntriesPerCluster
	w.l1Clusters = (w.l1Size*8 + w.clusterSize - 1) / w.clusterSize
	l2Clusters := w.l1Size

	// Fixpoint: refcount blocks and table clusters depend on the total
	// cluster count, which depends on them. Two iterations are enough for
	// any image size representable here, but loop to be safe.
	blocksNeeded := uint64(1)
	tableClusters := uint64(1)
	for {
		total := w.headerPad/w.clusterSize + tableClusters + blocksNeeded + w.l1Clusters + l2Clusters + w.clusters
		needBlocks := (total + refcountsPerBlock - 1) / refcountsPerBlock
		needTable := uint64(1)
		if b := needBlocks * refcountTableEntryBytes; b > w.clusterSize {
			needTable = (b + w.clusterSize - 1) / w.clusterSize
		}
		if needBlocks == blocksNeeded && needTable == tableClusters {
			break
		}
		blocksNeeded, tableClusters = needBlocks, needTable
	}
	w.refcountBlocks = blocksNeeded
	w.refcountTableClusters = tableClusters
	w.refcountOff = w.headerPad
	w.refcountBlockOff = w.refcountOff + w.refcountTableClusters*w.clusterSize
	w.l1Offset = w.refcountBlockOff + w.refcountBlocks*w.clusterSize
	w.l2Offset = w.l1Offset + w.l1Clusters*w.clusterSize
	w.dataOffset = w.l2Offset + l2Clusters*w.clusterSize
	w.totalSize = (w.dataOffset/w.clusterSize + w.clusters) * w.clusterSize
	w.dataClusterStart = w.dataOffset / w.clusterSize

	return w, nil
}

// TotalSize returns the total file size the writer will produce for a fully
// allocated image. Sparse images may be smaller; the actual size is only
// known after scanning the backing data.
func (w *QCOW2Writer) TotalSize() int64 {
	return int64(w.totalSize)
}

// totalClusters returns how many cluster slots the image occupies
// logically (allocated or not).
func (w *QCOW2Writer) totalClusters() uint64 {
	return w.totalSize / w.clusterSize
}

// WriteQCOW2 writes a qcow2 container to w with the given backing image.
// The backing image is truncated/padded to exactly virtualSize bytes.
func WriteQCOW2(w io.WriterAt, virtualSize int64, backing []byte, clusterBits uint32) error {
	if backing == nil {
		return fmt.Errorf("backing data must not be nil")
	}
	return ConvertRawToQCOW2(w, bytes.NewReader(backing), virtualSize, clusterBits)
}

// ConvertRawToQCOW2 writes a qcow2 container to dst by copying virtualSize
// bytes from src (a random-access reader). Data clusters that contain only
// zeros are not allocated, so the output file only carries non-zero content.
func ConvertRawToQCOW2(dst io.WriterAt, src io.ReaderAt, virtualSize int64, clusterBits uint32) error {
	if src == nil {
		return fmt.Errorf("src must not be nil")
	}
	if virtualSize <= 0 {
		return fmt.Errorf("virtual size must be > 0")
	}
	wrapper, err := newQCOW2Writer(virtualSize, clusterBits)
	if err != nil {
		return err
	}

	// Pass 1: find which data clusters are non-zero.
	allocated := make([]bool, wrapper.clusters)
	buf := make([]byte, wrapper.clusterSize)
	zero := make([]byte, wrapper.clusterSize)
	for i := uint64(0); i < wrapper.clusters; i++ {
		remaining := virtualSize - int64(i*wrapper.clusterSize)
		if remaining <= 0 {
			break
		}
		want := int64(wrapper.clusterSize)
		if remaining < want {
			want = remaining
		}
		if _, err := src.ReadAt(buf[:want], int64(i)*int64(wrapper.clusterSize)); err != nil {
			return fmt.Errorf("read backing cluster %d: %w", i, err)
		}
		clear(buf[want:])
		allocated[i] = !bytes.Equal(buf, zero)
	}

	// 1. Write header (72 bytes)
	header := make([]byte, 72)
	copy(header[0:4], QCOW2Magic)
	binary.BigEndian.PutUint32(header[4:8], QCOW2Version)
	// backing_file_offset (8 bytes) = 0
	// backing_file_size (4 bytes) = 0
	binary.BigEndian.PutUint32(header[20:24], uint32(wrapper.clusterBits))
	binary.BigEndian.PutUint64(header[24:32], uint64(wrapper.virtualSize))
	// crypt_method (4 bytes) = 0
	binary.BigEndian.PutUint32(header[36:40], uint32(wrapper.l1Size))
	binary.BigEndian.PutUint64(header[40:48], wrapper.l1Offset)
	binary.BigEndian.PutUint64(header[48:56], wrapper.refcountOff)
	binary.BigEndian.PutUint32(header[56:60], uint32(wrapper.refcountTableClusters))
	// nb_snapshots (4 bytes) = 0
	// snapshots_offset (8 bytes) = 0
	if _, err := dst.WriteAt(header, 0); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	// 2. Write refcount table: 8-byte BE offsets to refcount blocks
	refcountTable := make([]byte, wrapper.refcountTableClusters*wrapper.clusterSize)
	for i := uint64(0); i < wrapper.refcountBlocks; i++ {
		binary.BigEndian.PutUint64(refcountTable[i*refcountTableEntryBytes:], wrapper.refcountBlockOff+i*wrapper.clusterSize)
	}
	if _, err := dst.WriteAt(refcountTable, int64(wrapper.refcountOff)); err != nil {
		return fmt.Errorf("write refcount table: %w", err)
	}

	// 3. Write refcount blocks. Metadata clusters and non-zero data
	// clusters get refcount 1; zero clusters stay 0 (and unallocated).
	totalClusters := wrapper.totalClusters()
	dataClusterStart := wrapper.dataClusterStart
	for b := uint64(0); b < wrapper.refcountBlocks; b++ {
		block := make([]byte, wrapper.clusterSize)
		for i := uint64(0); i < refcountsPerBlock; i++ {
			clusterIndex := b*refcountsPerBlock + i
			if clusterIndex >= totalClusters {
				break
			}
			var count uint16
			switch {
			case clusterIndex < dataClusterStart:
				count = 1 // metadata cluster
			case allocated[clusterIndex-dataClusterStart]:
				count = 1 // data cluster actually written
			default:
				count = 0 // sparse data cluster
			}
			binary.BigEndian.PutUint16(block[i*refcountEntryBytes:], count)
		}
		if _, err := dst.WriteAt(block, int64(wrapper.refcountBlockOff+b*wrapper.clusterSize)); err != nil {
			return fmt.Errorf("write refcount block %d: %w", b, err)
		}
	}

	// 4. Write L1 table: one 8-byte entry per L1 entry. Bit 63
	// (OFLAG_COPIED) marks the L2 cluster as independent (no backing file).
	l1 := make([]byte, wrapper.l1Clusters*wrapper.clusterSize)
	for i := uint64(0); i < wrapper.l1Size; i++ {
		l2Offset := wrapper.l2Offset + i*wrapper.clusterSize
		binary.BigEndian.PutUint64(l1[i*8:], l2Offset|qcow2CopiedFlag)
	}
	if _, err := dst.WriteAt(l1, int64(wrapper.l1Offset)); err != nil {
		return fmt.Errorf("write L1 table: %w", err)
	}

	// 5. Write L2 tables. Bit 63 ("copied") is set on entries that point
	// at a non-zero cluster; zero clusters keep L2 entry 0.
	l2EntriesPerCluster := wrapper.clusterSize / 8
	for i := uint64(0); i < wrapper.l1Size; i++ {
		l2 := make([]byte, wrapper.clusterSize)
		for j := uint64(0); j < l2EntriesPerCluster; j++ {
			clusterIndex := i*l2EntriesPerCluster + j
			if clusterIndex < wrapper.clusters && allocated[clusterIndex] {
				raw := wrapper.dataOffset + clusterIndex*wrapper.clusterSize
				entry := (raw & qcow2OffsetMask) | qcow2CopiedFlag
				binary.BigEndian.PutUint64(l2[j*8:], entry)
			}
		}
		if _, err := dst.WriteAt(l2, int64(wrapper.l2Offset+i*wrapper.clusterSize)); err != nil {
			return fmt.Errorf("write L2 table %d: %w", i, err)
		}
	}

	// 6. Write data region (only non-zero clusters; the file stays sparse).
	for i := uint64(0); i < wrapper.clusters; i++ {
		if !allocated[i] {
			continue
		}
		remaining := virtualSize - int64(i*wrapper.clusterSize)
		want := int64(wrapper.clusterSize)
		if remaining < want {
			want = remaining
		}
		if _, err := src.ReadAt(buf[:want], int64(i)*int64(wrapper.clusterSize)); err != nil {
			return fmt.Errorf("read backing cluster %d: %w", i, err)
		}
		if _, err := dst.WriteAt(buf[:want], int64(wrapper.dataOffset+i*wrapper.clusterSize)); err != nil {
			return fmt.Errorf("write data cluster %d: %w", i, err)
		}
	}

	return nil
}

// WriteQCOW2Bytes writes a qcow2 container wrapping rawImage (GPT + ext4)
// and returns the bytes. Sparse output: trailing zero clusters are skipped.
func WriteQCOW2Bytes(rawImage []byte) ([]byte, error) {
	if len(rawImage) == 0 {
		return nil, fmt.Errorf("empty raw image")
	}
	virtualSize := int64(len(rawImage))
	bb := &bufferBuffer{}
	if err := ConvertRawToQCOW2(bb, bytes.NewReader(rawImage), virtualSize, QCOW2DefaultBits); err != nil {
		return nil, err
	}
	return bb.Bytes(), nil
}

// WriteQCOW2File creates a qcow2 container at path wrapping rawImage
// (GPT + ext4). The file only carries non-zero content (sparse).
func WriteQCOW2File(path string, rawImage []byte) error {
	if len(rawImage) == 0 {
		return fmt.Errorf("empty raw image")
	}
	virtualSize := int64(len(rawImage))

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("open output: %w", err)
	}
	defer f.Close()

	if err := ConvertRawToQCOW2(f, bytes.NewReader(rawImage), virtualSize, QCOW2DefaultBits); err != nil {
		return err
	}

	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}

	return nil
}

// ReadQCOW2ImageBytes reads a qcow2 container and returns the raw disk
// image (the virtual disk content, without the qcow2 wrapper).
func ReadQCOW2ImageBytes(qcow2 []byte) ([]byte, error) {
	if len(qcow2) < 72 {
		return nil, fmt.Errorf("qcow2 too short")
	}
	if string(qcow2[0:4]) != QCOW2Magic {
		return nil, fmt.Errorf("not a qcow2 image (bad magic %q)", string(qcow2[0:4]))
	}
	clusterBits := binary.BigEndian.Uint32(qcow2[20:24])
	virtualSize := int64(binary.BigEndian.Uint64(qcow2[24:32]))
	wrapper, err := newQCOW2Writer(virtualSize, clusterBits)
	if err != nil {
		return nil, err
	}
	l1Clusters := wrapper.l1Clusters * wrapper.clusterSize
	if uint64(len(qcow2)) < wrapper.l1Offset+l1Clusters {
		return nil, fmt.Errorf("qcow2 too short for L1 table (%d bytes)", len(qcow2))
	}
	l2EntriesPerCluster := wrapper.clusterSize / 8
	out := make([]byte, virtualSize)
	for i := uint64(0); i < wrapper.l1Size; i++ {
		l1Entry := binary.BigEndian.Uint64(qcow2[wrapper.l1Offset+i*8:])
		l2Offset := l1Entry & qcow2OffsetMask
		if l2Offset == 0 {
			continue // entire L2 covers only sparse clusters
		}
		if l2Offset+wrapper.clusterSize > uint64(len(qcow2)) {
			return nil, fmt.Errorf("L2 table %d out of bounds", i)
		}
		l2 := qcow2[l2Offset : l2Offset+wrapper.clusterSize]
		for j := uint64(0); j < l2EntriesPerCluster; j++ {
			e := binary.BigEndian.Uint64(l2[j*8:])
			if e == 0 {
				continue // sparse data cluster
			}
			clusterOffset := e & qcow2OffsetMask
			clusterIndex := i*l2EntriesPerCluster + j
			remaining := virtualSize - int64(clusterIndex*wrapper.clusterSize)
			want := int64(wrapper.clusterSize)
			if remaining < want {
				want = remaining
			}
			if clusterOffset+uint64(want) > uint64(len(qcow2)) {
				return nil, fmt.Errorf("data cluster %d out of bounds", clusterIndex)
			}
			copy(out[clusterIndex*wrapper.clusterSize:], qcow2[clusterOffset:clusterOffset+uint64(want)])
		}
	}
	return out, nil
}

// bufferBuffer implements io.WriterAt with auto-expansion. Gaps between
// written ranges are zero-filled.
type bufferBuffer struct {
	buf []byte
}

func (b *bufferBuffer) WriteAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	if end > int64(len(b.buf)) {
		b.buf = append(b.buf, make([]byte, end-int64(len(b.buf)))...)
	}
	n := copy(b.buf[off:], p)
	return n, nil
}

func (b *bufferBuffer) Bytes() []byte { return b.buf }

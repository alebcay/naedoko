package filesystem

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

// QCOW2 v2 writer.
//
// This is a small, self-contained pure-Go writer/reader for the "QEMU
// Copy-on-Write" (qcow2) image format. It writes a v2 (version 2) qcow2
// container: 72-byte header, refcount table, L1 table, one L2 table per L1
// entry, and the data region. No snapshots, no backing file, no compression,
// no extended L2 tables — the same subset produced by
// `qemu-img create -f qcow2` defaults for small images.
//
// All multi-byte integers in the qcow2 format are big-endian.

const (
	QCOW2Magic          = "QFI\xfb"
	QCOW2Version        = 2
	QCOW2DefaultBits    = 16
	QCOW2MinClusterBits = 9
	QCOW2MaxClusterBits = 22
	QCOW2MaxTotalSize   = 1 << 62
)

// QCOW2Writer emits a minimal v2 qcow2 container.
type QCOW2Writer struct {
	virtualSize int64
	clusterBits uint32
	clusterSize uint64

	headerSize       uint64
	headerPad        uint64
	clusters         uint64
	refcountOff      uint64
	refcountClusters uint64
	l1Offset         uint64
	l1Clusters       uint64
	l1Size           uint64
	l2Offset         uint64
	dataOffset       uint64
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

	// Refcount table: one 4-byte entry per data cluster (clusters * 4 bytes)
	refcountBytes := w.clusters * 4
	w.refcountClusters = (refcountBytes + w.clusterSize - 1) / w.clusterSize
	w.refcountOff = w.headerPad

	// L1 table: one L1 entry covers (clusterSize / 8) clusters (8192 for 64KiB)
	// One L1 entry covers 8192 clusters (64KB cluster / 8 = 8192 entries).
	l2EntriesPerCluster := w.clusterSize / 8
	w.l1Size = (w.clusters + l2EntriesPerCluster - 1) / l2EntriesPerCluster
	w.l1Clusters = (w.l1Size*8 + w.clusterSize - 1) / w.clusterSize
	w.l1Offset = w.refcountOff + w.refcountClusters*w.clusterSize

	w.l2Offset = w.l1Offset + w.l1Clusters*w.clusterSize

	w.dataOffset = w.l2Offset + w.l1Size*w.clusterSize

	return w, nil
}

// TotalSize returns the total file size the writer will produce.
func (w *QCOW2Writer) TotalSize() int64 {
	total := w.dataOffset + w.clusters*w.clusterSize
	if rem := total % w.clusterSize; rem != 0 {
		total += w.clusterSize - rem
	}
	return int64(total)
}

// WriteQCOW2 writes a qcow2 container to w with the given backing image.
// The backing image is truncated/padded to exactly virtualSize bytes.
func WriteQCOW2(w io.WriterAt, virtualSize int64, backing []byte, clusterBits uint32) error {
	if backing == nil {
		return fmt.Errorf("backing data must not be nil")
	}
	if virtualSize <= 0 {
		return fmt.Errorf("virtual size must be > 0")
	}
	wrapper, err := newQCOW2Writer(virtualSize, clusterBits)
	if err != nil {
		return err
	}

	// Pad or truncate backing to exactly virtualSize
	if int64(len(backing)) < virtualSize {
		padded := make([]byte, virtualSize)
		copy(padded, backing)
		backing = padded
	}
	if int64(len(backing)) > virtualSize {
		backing = backing[:virtualSize]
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
	// l1_size (4 bytes)
	binary.BigEndian.PutUint32(header[36:40], uint32(wrapper.l1Size))
	// l1_table_offset (8 bytes)
	binary.BigEndian.PutUint64(header[40:48], wrapper.l1Offset)
	// refcount_table_offset (8 bytes)
	binary.BigEndian.PutUint64(header[48:56], wrapper.refcountOff)
	// refcount_table_clusters (4 bytes)
	binary.BigEndian.PutUint32(header[56:60], uint32(wrapper.refcountClusters))
	// nb_snapshots (4 bytes) = 0
	// snapshots_offset (8 bytes) = 0
	if _, err := w.WriteAt(header, 0); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	// 2. Write refcount table: one 4-byte entry per data cluster (value 1)
	refcount := make([]byte, wrapper.refcountClusters*wrapper.clusterSize)
	for i := uint64(0); i < wrapper.clusters; i++ {
		binary.BigEndian.PutUint32(refcount[i*4:], 1)
	}
	if _, err := w.WriteAt(refcount, int64(wrapper.refcountOff)); err != nil {
		return fmt.Errorf("write refcount table: %w", err)
	}

	// 3. Write L1 table: one 8-byte entry per L1 entry
	l1 := make([]byte, wrapper.l1Size*8)
	for i := uint64(0); i < wrapper.l1Size; i++ {
		l2Offset := wrapper.l2Offset + i*wrapper.clusterSize
		binary.BigEndian.PutUint64(l1[i*8:], l2Offset)
	}
	if _, err := w.WriteAt(l1, int64(wrapper.l1Offset)); err != nil {
		return fmt.Errorf("write L1 table: %w", err)
	}

	// 4. Write L2 tables
	l2EntriesPerCluster := wrapper.clusterSize / 8
	for i := uint64(0); i < wrapper.l1Size; i++ {
		l2 := make([]byte, wrapper.clusterSize)
		for j := uint64(0); j < l2EntriesPerCluster; j++ {
			clusterIndex := i*l2EntriesPerCluster + j
			if clusterIndex < wrapper.clusters {
				raw := wrapper.dataOffset + clusterIndex*wrapper.clusterSize
				entry := raw & 0x00fffffffffffe00
				binary.BigEndian.PutUint64(l2[j*8:], entry)
			}
		}
		if _, err := w.WriteAt(l2, int64(wrapper.l2Offset+i*wrapper.clusterSize)); err != nil {
			return fmt.Errorf("write L2 table %d: %w", i, err)
		}
	}

	// 5. Write data region (exactly virtualSize bytes; tail of the last cluster stays zero)
	if _, err := w.WriteAt(backing, int64(wrapper.dataOffset)); err != nil {
		return fmt.Errorf("write data region: %w", err)
	}

	return nil
}

// WriteQCOW2Bytes writes a qcow2 container wrapping rawImage (GPT + ext4)
// and returns the bytes.
func WriteQCOW2Bytes(rawImage []byte) ([]byte, error) {
	if len(rawImage) == 0 {
		return nil, fmt.Errorf("empty raw image")
	}
	virtualSize := int64(len(rawImage))
	wrapper, err := newQCOW2Writer(virtualSize, QCOW2DefaultBits)
	if err != nil {
		return nil, err
	}
	bb := &bufferBuffer{buf: make([]byte, wrapper.TotalSize())}
	if err := WriteQCOW2(bb, virtualSize, rawImage, QCOW2DefaultBits); err != nil {
		return nil, err
	}
	return bb.Bytes(), nil
}

// WriteQCOW2File creates a qcow2 container at path wrapping rawImage
// (GPT + ext4).
func WriteQCOW2File(path string, rawImage []byte) error {
	if len(rawImage) == 0 {
		return fmt.Errorf("empty raw image")
	}
	virtualSize := int64(len(rawImage))
	wrapper, err := newQCOW2Writer(virtualSize, QCOW2DefaultBits)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("open output: %w", err)
	}
	defer f.Close()

	if err := os.Truncate(path, wrapper.TotalSize()); err != nil {
		return fmt.Errorf("truncate output: %w", err)
	}

	if err := WriteQCOW2(f, virtualSize, rawImage, QCOW2DefaultBits); err != nil {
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
	if int64(len(qcow2)) < wrapper.TotalSize() {
		return nil, fmt.Errorf("qcow2 too short (%d < %d)", len(qcow2), wrapper.TotalSize())
	}
	out := make([]byte, virtualSize)
	copy(out, qcow2[wrapper.dataOffset:])
	return out, nil
}

// bufferBuffer implements io.WriterAt with auto-expansion.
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

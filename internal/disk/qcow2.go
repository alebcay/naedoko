package disk

import (
	"bytes"
	"compress/flate"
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
	// qcow2CompressedFlag marks an L2 entry as a compressed-cluster
	// descriptor (QEMU's "zlib" compression type: a raw deflate stream,
	// no zlib header).
	qcow2CompressedFlag = uint64(1) << 62
	// qcow2SectorSize is the sector granularity of the compressed-data
	// span in a compressed-cluster descriptor.
	qcow2SectorSize = 512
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
	// readCluster reads backing cluster i into buf, clamped to the end
	// of the virtual size, and returns how many bytes it holds.
	readCluster := func(i uint64) (int64, error) {
		remaining := virtualSize - int64(i*wrapper.clusterSize)
		want := int64(wrapper.clusterSize)
		if remaining < want {
			want = remaining
		}
		if _, err := src.ReadAt(buf[:want], int64(i)*int64(wrapper.clusterSize)); err != nil {
			return 0, fmt.Errorf("read backing cluster %d: %w", i, err)
		}
		return want, nil
	}
	for i := uint64(0); i < wrapper.clusters; i++ {
		if virtualSize-int64(i*wrapper.clusterSize) <= 0 {
			break
		}
		want, err := readCluster(i)
		if err != nil {
			return err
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
		want, err := readCluster(i)
		if err != nil {
			return err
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

// QCOW2Reader reads the raw guest disk out of a qcow2 container
// lazily. OpenQCOW2 parses the header and the L1/L2 cluster mappings up
// front (they are small); data clusters are read — and decompressed
// when the image compresses them — on demand, and unallocated clusters
// read as zeros. The reader is safe for concurrent use.
type QCOW2Reader struct {
	src       io.ReaderAt // the qcow2 container
	closer    io.Closer   // non-nil when the reader owns an open file
	fileSize  int64       // container size in bytes
	wrapper   *QCOW2Writer
	l2Entries uint64   // L2 entries per table
	clusters  []uint64 // raw L2 entries, indexed by guest cluster
}

var _ io.ReaderAt = (*QCOW2Reader)(nil)

// OpenQCOW2 opens the qcow2 container at path and returns a lazy
// random-access reader over its guest disk. Close releases the file
// handle.
func OpenQCOW2(path string) (*QCOW2Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open qcow2 %s: %w", path, err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("stat qcow2 %s: %w", path, err)
	}
	r, err := openQCOW2(f, st.Size())
	if err != nil {
		f.Close()
		return nil, err
	}
	r.closer = f
	return r, nil
}

// openQCOW2 parses the header, the L1 table and every reachable L2
// table of a fileSize-byte qcow2 container reachable through src,
// validating every cluster mapping up front.
func openQCOW2(src io.ReaderAt, fileSize int64) (*QCOW2Reader, error) {
	if fileSize < 72 {
		return nil, fmt.Errorf("qcow2 too short")
	}
	header := make([]byte, 72)
	if _, err := src.ReadAt(header, 0); err != nil {
		return nil, fmt.Errorf("read qcow2 header: %w", err)
	}
	if string(header[0:4]) != QCOW2Magic {
		return nil, fmt.Errorf("not a qcow2 image (bad magic %q)", string(header[0:4]))
	}
	clusterBits := binary.BigEndian.Uint32(header[20:24])
	virtualSize := int64(binary.BigEndian.Uint64(header[24:32]))
	wrapper, err := newQCOW2Writer(virtualSize, clusterBits)
	if err != nil {
		return nil, err
	}
	l1Size := int64(binary.BigEndian.Uint32(header[36:40]))
	l1Offset := int64(binary.BigEndian.Uint64(header[40:48]))
	if l1Offset < 0 || l1Size < 0 || l1Size > (fileSize-l1Offset)/8 {
		return nil, fmt.Errorf("qcow2 too short for L1 table (%d bytes)", fileSize)
	}
	l1 := make([]byte, l1Size*8)
	if _, err := src.ReadAt(l1, l1Offset); err != nil {
		return nil, fmt.Errorf("read L1 table: %w", err)
	}

	r := &QCOW2Reader{
		src:       src,
		fileSize:  fileSize,
		wrapper:   wrapper,
		l2Entries: wrapper.clusterSize / 8,
		clusters:  make([]uint64, wrapper.clusters),
	}
	l2 := make([]byte, wrapper.clusterSize)
	for i := int64(0); i < l1Size; i++ {
		l2Offset := binary.BigEndian.Uint64(l1[i*8:]) & qcow2OffsetMask
		if l2Offset == 0 {
			continue // entire L2 covers only sparse clusters
		}
		if l2Offset+wrapper.clusterSize > uint64(fileSize) {
			return nil, fmt.Errorf("L2 table %d out of bounds", i)
		}
		if _, err := src.ReadAt(l2, int64(l2Offset)); err != nil {
			return nil, fmt.Errorf("read L2 table %d: %w", i, err)
		}
		for j := uint64(0); j < r.l2Entries; j++ {
			clusterIndex := uint64(i)*r.l2Entries + j
			if clusterIndex >= wrapper.clusters {
				break // beyond the virtual size
			}
			e := binary.BigEndian.Uint64(l2[j*8:])
			if e == 0 {
				continue // sparse data cluster
			}
			if e&qcow2CompressedFlag != 0 {
				if _, end := compressedSpan(e, clusterBits); end > uint64(fileSize) {
					return nil, fmt.Errorf("compressed cluster %d out of bounds", clusterIndex)
				}
			} else {
				want := int64(wrapper.clusterSize)
				if remaining := virtualSize - int64(clusterIndex)*int64(wrapper.clusterSize); remaining < want {
					want = remaining
				}
				if e&qcow2OffsetMask+uint64(want) > uint64(fileSize) {
					return nil, fmt.Errorf("data cluster %d out of bounds", clusterIndex)
				}
			}
			r.clusters[clusterIndex] = e
		}
	}
	return r, nil
}

// compressedSpan decodes a compressed-cluster descriptor: the byte
// offset of the deflate stream and the end of the sector-granular span
// it may occupy (decompression stops once a cluster is produced).
func compressedSpan(e uint64, clusterBits uint32) (offset, end uint64) {
	x := uint64(62 - (clusterBits - 8))
	offset = e & ((1 << x) - 1)
	sectors := (e >> x) & ((1 << (62 - x)) - 1)
	base := offset &^ (qcow2SectorSize - 1)
	return offset, base + (sectors+1)*qcow2SectorSize
}

// Size returns the guest virtual size in bytes.
func (r *QCOW2Reader) Size() int64 { return r.wrapper.virtualSize }

// Close releases the container file. It is a no-op when the reader
// wraps an in-memory source.
func (r *QCOW2Reader) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

// ReadAt implements io.ReaderAt over the guest disk. Unallocated
// clusters read as zeros, compressed clusters decompress on demand,
// and reads that would pass the virtual size come back short with
// io.EOF.
func (r *QCOW2Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset %d", off)
	}
	n := int64(len(p))
	if n == 0 {
		return 0, nil
	}
	size := r.wrapper.virtualSize
	if off >= size {
		return 0, io.EOF
	}
	var err error
	if n > size-off {
		n = size - off
		err = io.EOF
	}
	clusterSize := int64(r.wrapper.clusterSize)
	cur, end := off, off+n
	for cur < end {
		clusterIndex := uint64(cur / clusterSize)
		inCluster := cur - int64(clusterIndex)*clusterSize
		segEnd := (int64(clusterIndex) + 1) * clusterSize
		if segEnd > end {
			segEnd = end
		}
		if rerr := r.readSegment(p[cur-off:segEnd-off], clusterIndex, inCluster); rerr != nil {
			return int(cur - off), rerr
		}
		cur = segEnd
	}
	return int(n), err
}

// readSegment fills seg, which lies within one guest cluster, from the
// cluster's mapping.
func (r *QCOW2Reader) readSegment(seg []byte, clusterIndex uint64, inCluster int64) error {
	e := r.clusters[clusterIndex]
	switch {
	case e == 0:
		clear(seg) // unallocated cluster: reads as zeros
	case e&qcow2CompressedFlag != 0:
		buf := make([]byte, r.wrapper.clusterSize)
		if err := r.decompressCluster(buf, e, clusterIndex); err != nil {
			return err
		}
		copy(seg, buf[inCluster:])
	default:
		if _, err := r.src.ReadAt(seg, int64(e&qcow2OffsetMask)+inCluster); err != nil {
			return fmt.Errorf("read data cluster %d: %w", clusterIndex, err)
		}
	}
	return nil
}

// decompressCluster inflates one compressed cluster into dst, which
// must be one cluster in size. openQCOW2 has already validated the
// descriptor's span against the container size.
func (r *QCOW2Reader) decompressCluster(dst []byte, e uint64, clusterIndex uint64) error {
	offset, spanEnd := compressedSpan(e, r.wrapper.clusterBits)
	compressed := make([]byte, spanEnd-offset)
	if _, err := r.src.ReadAt(compressed, int64(offset)); err != nil {
		return fmt.Errorf("read compressed cluster %d: %w", clusterIndex, err)
	}
	zr := flate.NewReader(bytes.NewReader(compressed))
	defer zr.Close()
	if _, err := io.ReadFull(zr, dst); err != nil {
		return fmt.Errorf("decompress cluster %d: %w", clusterIndex, err)
	}
	return nil
}

// ReadQCOW2ImageBytes reads a qcow2 container and returns the raw disk
// image (the virtual disk content, without the qcow2 wrapper). It
// expands the whole virtual disk in memory; OpenQCOW2 serves the same
// content lazily.
func ReadQCOW2ImageBytes(qcow2 []byte) ([]byte, error) {
	r, err := openQCOW2(bytes.NewReader(qcow2), int64(len(qcow2)))
	if err != nil {
		return nil, err
	}
	out := make([]byte, r.Size())
	if _, err := r.ReadAt(out, 0); err != nil {
		return nil, err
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

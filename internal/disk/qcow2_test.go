package disk

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestQCOW2Writer_TotalSize(t *testing.T) {
	wrapper, err := newQCOW2Writer(65536, QCOW2DefaultBits)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.TotalSize() <= 65536 {
		t.Errorf("TotalSize() = %d, want > 65536", wrapper.TotalSize())
	}
	if wrapper.TotalSize()%int64(wrapper.clusterSize) != 0 {
		t.Errorf("TotalSize() = %d not cluster-aligned", wrapper.TotalSize())
	}
}

func TestReadQCOW2ImageBytes_RoundTrip(t *testing.T) {
	raw := bytes.Repeat([]byte{0xAB}, 65536)
	raw = append(raw, 0x01)

	qcow2, err := WriteQCOW2Bytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(qcow2[0:4]) != QCOW2Magic {
		t.Errorf("magic = %q, want %q", qcow2[0:4], QCOW2Magic)
	}

	got, err := ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("roundtrip mismatch: got %d bytes, want %d", len(got), len(raw))
	}
}

func TestWriteQCOW2File_RoundTrip(t *testing.T) {
	raw := bytes.Repeat([]byte{0x22}, 3*65536)

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "image.qcow2")

	if err := WriteQCOW2File(path, raw); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Error("empty qcow2 file")
	}
	got, err := ReadQCOW2ImageBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("roundtrip mismatch: got %d bytes, want %d", len(got), len(raw))
	}
}

func TestReadQCOW2ImageBytes_RejectsBadMagic(t *testing.T) {
	_, err := ReadQCOW2ImageBytes([]byte("not a qcow2 image at all"))
	if err == nil {
		t.Error("expected error for bad magic")
	}
}

func TestReadQCOW2ImageBytes_RejectsTooShort(t *testing.T) {
	_, err := ReadQCOW2ImageBytes([]byte{'Q', 'F', 'I', '\xfb', 0, 0, 0, 0})
	if err == nil {
		t.Error("expected error for short image")
	}
}

func TestQCOW2Image_EmptyImage(t *testing.T) {
	raw := bytes.Repeat([]byte{0x00}, 64*1024)
	qcow2, err := WriteQCOW2Bytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if qcow2 == nil || len(qcow2) == 0 {
		t.Fatal("empty qcow2 image")
	}
	got, err := ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("empty-image roundtrip mismatch: got %d bytes", len(got))
	}
}

func TestQCOW2Bytes_ThinRoundTrip(t *testing.T) {
	// All-zero raw image round trips byte-for-byte
	raw := bytes.Repeat([]byte{0x00}, 20*1024*1024)
	qcow2, err := WriteQCOW2Bytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("thin roundtrip mismatch: got %d bytes", len(got))
	}
}

// TestQCOW2Reader_ReadAt checks that random-access reads through
// QCOW2Reader are byte-identical to the full expansion
// ReadQCOW2ImageBytes produces: allocated clusters, unallocated holes
// (which must read as zeros), ranges that span cluster boundaries, and
// short reads at the virtual-size edge.
func TestQCOW2Reader_ReadAt(t *testing.T) {
	const clusterSize = uint64(1) << QCOW2DefaultBits
	// 5 full clusters plus one byte, so the last cluster is partial.
	// Clusters 1 and 3 stay zero: the writer skips them, and reads
	// inside them must come back as zeros.
	raw := make([]byte, 5*clusterSize+1)
	for i := range raw[:clusterSize] {
		raw[i] = 0xA1
	}
	for i := range raw[2*clusterSize : 3*clusterSize] {
		raw[2*clusterSize:][i] = 0xB2
	}
	for i := range raw[4*clusterSize : 5*clusterSize] {
		raw[4*clusterSize:][i] = 0xC3
	}
	raw[len(raw)-1] = 0x5A

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "image.qcow2")
	if err := WriteQCOW2File(path, raw); err != nil {
		t.Fatal(err)
	}
	qcow2, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, raw) {
		t.Fatalf("slurp reader mismatch: got %d bytes, want %d", len(want), len(raw))
	}

	r, err := OpenQCOW2(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got := r.Size(); got != int64(len(raw)) {
		t.Errorf("Size() = %d, want %d", got, len(raw))
	}

	// Each read is pre-filled with a pattern so a missed zero-fill
	// (an unallocated cluster that leaves the buffer untouched) fails.
	reads := []struct {
		name string
		off  int64
		n    int
	}{
		{"start", 0, 512},
		{"middle of a hole", int64(clusterSize) + 17, 1000},
		{"last 512 bytes", int64(len(raw)) - 512, 512},
		{"spanning a cluster boundary", int64(2*clusterSize) - 100, 200},
		{"spanning into the partial last cluster", int64(5*clusterSize) - 5, 6},
		{"inside an unallocated hole", int64(3*clusterSize) + 111, 512},
		{"whole image", 0, len(raw)},
	}
	for _, tc := range reads {
		buf := bytes.Repeat([]byte{0xA5}, tc.n)
		n, err := r.ReadAt(buf, tc.off)
		if err != nil {
			t.Errorf("%s: ReadAt(%d): %v", tc.name, tc.off, err)
			continue
		}
		if n != tc.n {
			t.Errorf("%s: ReadAt(%d) = %d bytes, want %d", tc.name, tc.off, n, tc.n)
			continue
		}
		if want := raw[tc.off : int64(tc.off)+int64(tc.n)]; !bytes.Equal(buf, want) {
			t.Errorf("%s: ReadAt(%d) bytes do not match the slurp expansion", tc.name, tc.off)
		}
	}

	// Reads that run past the virtual size come back short with io.EOF.
	buf := bytes.Repeat([]byte{0xA5}, 512)
	n, err := r.ReadAt(buf, int64(len(raw))-10)
	if n != 10 || err != io.EOF {
		t.Errorf("ReadAt at the edge = (%d, %v), want (10, io.EOF)", n, err)
	}
	if !bytes.Equal(buf[:10], raw[len(raw)-10:]) {
		t.Error("short read at the edge does not match the tail bytes")
	}
	n, err = r.ReadAt(buf, r.Size())
	if n != 0 || err != io.EOF {
		t.Errorf("ReadAt at Size() = (%d, %v), want (0, io.EOF)", n, err)
	}
}

// TestQCOW2Reader_CompressedCluster checks that clusters stored with
// the qcow2 compressed-cluster descriptor (QEMU's "zlib" type: a raw
// deflate stream without a zlib header) decompress on demand. The
// writer never emits them, so the image is patched in by hand.
func TestQCOW2Reader_CompressedCluster(t *testing.T) {
	const clusterSize = uint64(1) << QCOW2DefaultBits
	// Cluster 0 is compressible and gets stored compressed; cluster 1
	// stays zero (a hole); cluster 2 stays uncompressed.
	raw := make([]byte, 3*clusterSize)
	copy(raw[:clusterSize], bytes.Repeat([]byte("compressed payload\n"), int(clusterSize)/19+1))
	for i := range raw[2*clusterSize:] {
		raw[2*clusterSize:][i] = 0xD4
	}

	qcow2, err := WriteQCOW2Bytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := newQCOW2Writer(int64(len(raw)), QCOW2DefaultBits)
	if err != nil {
		t.Fatal(err)
	}

	// Deflate cluster 0's stored bytes in place at the start of the
	// data region and rewrite its L2 entry as a compressed-cluster
	// descriptor.
	var stream bytes.Buffer
	fw, _ := flate.NewWriter(&stream, flate.DefaultCompression)
	if _, err := fw.Write(qcow2[wrapper.dataOffset : wrapper.dataOffset+clusterSize]); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	copy(qcow2[wrapper.dataOffset:], stream.Bytes())

	x := uint64(62 - (QCOW2DefaultBits - 8))
	sectors := (uint64(stream.Len()) + 511) / 512
	if sectors == 0 {
		sectors = 1
	}
	entry := (wrapper.dataOffset & ((1 << x) - 1)) | ((sectors - 1) << x) | (1 << 62)
	binary.BigEndian.PutUint64(qcow2[wrapper.l2Offset:wrapper.l2Offset+8], entry)

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "compressed.qcow2")
	if err := os.WriteFile(path, qcow2, 0644); err != nil {
		t.Fatal(err)
	}

	// The slurp wrapper and the lazy reader must both decompress.
	got, err := ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("wrapped reader did not decompress the compressed cluster")
	}

	r, err := OpenQCOW2(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// A read spanning compressed cluster, hole and standard cluster.
	buf := bytes.Repeat([]byte{0xA5}, int(clusterSize)+64)
	n, err := r.ReadAt(buf, int64(clusterSize)-32)
	if err != nil || n != len(buf) {
		t.Fatalf("ReadAt across the compressed cluster = (%d, %v)", n, err)
	}
	if want := raw[clusterSize-32 : 2*clusterSize+32]; !bytes.Equal(buf, want) {
		t.Error("ReadAt across the compressed cluster does not match the raw image")
	}
	// The compressed cluster itself, byte for byte.
	buf = bytes.Repeat([]byte{0xA5}, int(clusterSize))
	if _, err := r.ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, raw[:clusterSize]) {
		t.Error("ReadAt of the compressed cluster does not match the raw image")
	}
}

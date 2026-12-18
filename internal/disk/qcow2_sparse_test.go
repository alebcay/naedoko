package disk

import (
	"bytes"
	"testing"
)

// TestQCOW2Writer_SparseClustersSkipped verifies that data clusters
// containing only zeros are not allocated and that the round trip still
// produces the original image.
func TestQCOW2Writer_SparseClustersSkipped(t *testing.T) {
	clusterSize := uint64(1 << QCOW2DefaultBits)
	raw := make([]byte, 2*1024*1024) // 32 clusters, all zero
	// Two non-zero clusters: one full, one a single byte.
	copy(raw[3*clusterSize:4*clusterSize], bytes.Repeat([]byte{0xAB}, int(clusterSize)))
	raw[20*clusterSize] = 0x01

	wrapper, err := newQCOW2Writer(int64(len(raw)), QCOW2DefaultBits)
	if err != nil {
		t.Fatal(err)
	}

	qcow2, err := WriteQCOW2Bytes(raw)
	if err != nil {
		t.Fatal(err)
	}

	// The file must end right after the last allocated cluster (cluster 20).
	wantLen := uint64(wrapper.dataOffset) + 21*clusterSize
	if uint64(len(qcow2)) != wantLen {
		t.Errorf("sparse image is %d bytes, want %d (no trailing zero clusters)", len(qcow2), wantLen)
	}

	got, err := ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("roundtrip mismatch: got %d bytes, want %d", len(got), len(raw))
	}
}

// TestQCOW2Bytes_AllZeroImageIsSmall verifies that an all-zero image does
// not allocate any data clusters.
func TestQCOW2Bytes_AllZeroImageIsSmall(t *testing.T) {
	raw := make([]byte, 4*1024*1024) // 64 zero clusters
	qcow2, err := WriteQCOW2Bytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := newQCOW2Writer(int64(len(raw)), QCOW2DefaultBits)
	if err != nil {
		t.Fatal(err)
	}
	// The file should end right after the metadata (dataOffset), with no
	// data clusters at all.
	if uint64(len(qcow2)) != wrapper.dataOffset {
		t.Errorf("all-zero image is %d bytes, want %d (dataOffset, no data clusters)", len(qcow2), wrapper.dataOffset)
	}
	got, err := ReadQCOW2ImageBytes(qcow2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("roundtrip mismatch: got %d bytes, want %d", len(got), len(raw))
	}
}

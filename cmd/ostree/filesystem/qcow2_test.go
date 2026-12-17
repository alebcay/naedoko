package filesystem

import (
	"bytes"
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

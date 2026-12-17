package filesystem

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

// TestQCOW2RoundTripFuzz generates a pseudo-random image and verifies roundtrip
// for a variety of sizes + cluster boundaries.
func TestQCOW2RoundTripFuzz(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for _, size := range []int64{65536, 65536 + 1, 2 * 65536, 3 * 65536, 20 * 1024 * 1024, 20*1024*1024 + 1} {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			raw := make([]byte, size)
			for i := range raw {
				raw[i] = byte(rng.Int())
			}
			qcow2, err := WriteQCOW2Bytes(raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReadQCOW2ImageBytes(qcow2)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, raw) {
				t.Fatalf("roundtrip mismatch: got %d bytes, want %d", len(got), len(raw))
			}
		})
	}
}

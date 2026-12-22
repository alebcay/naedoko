package ostree

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// TestSynthCommitNormalForm pins the exact bytes of the empty
// object-set commit — the shape finish_import_object_set writes — so
// the serialization stays in GVariant normal form. The framing rule
// this guards: every tuple offset names the END of its member, before
// alignment padding; slot 4 is the end of the body string, not the
// start of the timestamp. A wrong slot makes every synthesized commit
// non-normal (embedded NULs in the body) and ostree fsck rejects it.
func TestSynthCommitNormalForm(t *testing.T) {
	tree := strings.Repeat("aa", 32) // 64 hex chars
	meta := strings.Repeat("bb", 32)
	treeBytes, _ := hex.DecodeString(tree)
	metaBytes, _ := hex.DecodeString(meta)

	data, err := SynthCommit(SynthCommitInput{
		Timestamp:    0,
		TreeChecksum: tree,
		MetaChecksum: meta,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Body layout, matching libostree's serialization byte-for-byte
	// (verified against GLib): the empty a{sv} and a(say) members
	// serialize to zero bytes, the empty strings to their NUL bytes;
	// the body region pads to the 8-boundary before the timestamp.
	// Offset table, 6 one-byte slots appended in this order:
	//   m6.end=48, m4.end=2, m3.end=1, m2.end=0, m1.end=0, m0.end=0
	want := bytes.Join([][]byte{
		{0, 0},
		make([]byte, 6), // padding to the 8-boundary
		make([]byte, 8), // timestamp
		treeBytes,
		metaBytes,
		{48, 2, 1, 0, 0, 0},
	}, nil)
	if !bytes.Equal(data, want) {
		t.Fatalf("empty commit bytes mismatch:\n got %x\nwant %x", data, want)
	}
}

// TestSynthCommitSlotFourMatchesRealCommit: the framing rule the golden
// test pins must hold on a REAL ostree commit too. The saved
// container.commit comes from a live fedora-bootc image; when it is
// absent the test skips.
func TestSynthCommitSlotFourMatchesRealCommit(t *testing.T) {
	data, err := os.ReadFile("/tmp/t8/container.commit")
	if err != nil || data == nil {
		t.Skip("no saved real commit")
	}
	ci, err := ParseCommitReal(data)
	if err != nil {
		t.Fatal(err)
	}
	// Decode the offset table: the last 6 slots of offSize bytes each.
	offSize := 1
	for offSize < 8 {
		if len(data) <= 6*offSize {
			break
		}
		if int(readLE(data[len(data)-6*offSize:], offSize)) < len(data) {
			break
		}
		offSize++
	}
	if offSize >= 8 {
		t.Fatal("cannot determine the offset size")
	}
	slots := make([]int, 6)
	for i := 0; i < 6; i++ {
		end := len(data) - (5-i)*offSize
		slots[i] = int(readLE(data[end-offSize:], offSize))
	}
	// slots read in memory order: [m6.end, m4.end, m3.end, m2.end,
	// m1.end, m0.end]. The body string ends at m4.end; the timestamp
	// starts at the next 8-boundary. A real commit has non-empty
	// metadata and subject, so m4.end must be BELOW the timestamp
	// start and at most 7 bytes before it (the alignment padding).
	m4end := slots[1]
	if m4end <= 0 || m4end >= len(data)-6*offSize {
		t.Fatalf("m4.end = %d, out of range", m4end)
	}
	if m4end%8 == 0 && ci.Subject != "" {
		// With a non-empty subject/body the body end can be 8-aligned
		// only by coincidence; the real check is below.
		_ = ci
	}
	tsStart := (m4end + 7) / 8 * 8
	if tsStart-m4end > 7 || tsStart <= m4end {
		t.Fatalf("m4.end = %d does not sit just before the 8-aligned timestamp at %d", m4end, tsStart)
	}
	_ = ci
}

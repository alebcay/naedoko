package ostree

import (
	"bytes"
	"testing"
)

// TestSynthCommitAyRoundTrip: a commit synthesized with an "ay" byte
// array (the composefs digest form) must parse back to the same bytes.
// The live images carry such digests; nothing else in the suite
// exercises the encoder.
func TestSynthCommitAyRoundTrip(t *testing.T) {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i*7 + 1)
	}
	tree := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	data, err := SynthCommit(SynthCommitInput{
		Metadata: []SynthMetaEntry{
			{Key: "ostree.bootable", Value: SynthMetaValue{Type: "b", Bool: true}},
			{Key: "ostree.composefs.digest.v0", Value: SynthMetaValue{Type: "ay", Bytes: digest}},
			{Key: "version", Value: SynthMetaValue{Type: "s", Str: "45.1"}},
		},
		Parent:       tree,
		Timestamp:    5,
		TreeChecksum: tree,
		MetaChecksum: tree,
	})
	if err != nil {
		t.Fatal(err)
	}
	ci, err := ParseCommitReal(data)
	if err != nil {
		t.Fatalf("parse the synthesized commit: %v", err)
	}
	v := ci.Metadata["ostree.composefs.digest.v0"]
	if v == nil || v.Inner == nil || v.Inner.Kind != "array" {
		t.Fatalf("composefs digest missing or wrong kind: %+v", v)
	}
	var got []byte
	for _, c := range v.Inner.Children {
		got = append(got, byte(c.U))
	}
	if !bytes.Equal(got, digest) {
		t.Errorf("digest round trip = %x, want %x", got, digest)
	}
	if s := ci.Metadata["version"]; s == nil || s.Inner == nil || s.Inner.Str != "45.1" {
		t.Errorf("version round trip failed: %+v", ci.Metadata["version"])
	}
	if b := ci.Metadata["ostree.bootable"]; b == nil || b.Inner == nil || !b.Inner.Bool {
		t.Error("bootable round trip failed")
	}
}

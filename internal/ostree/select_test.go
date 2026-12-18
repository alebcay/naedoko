package ostree

import (
	"bytes"
	"strings"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/gvfixtures"
)

func makeCommitObject(t *testing.T, ts uint64) []byte {
	t.Helper()
	dict := gvfixtures.DictOf(
		"version", gvfixtures.Variant("s", gvfixtures.String("1.0")),
	)
	return gvfixtures.Tuple(
		gvfixtures.Member{Align: 8, Data: dict},
		gvfixtures.Member{Align: 1, Data: gvfixtures.ArrayFixed()},              // parent
		gvfixtures.Member{Align: 1, Data: gvfixtures.ArrayVariable(1, nil)},     // related
		gvfixtures.Member{Align: 1, Data: gvfixtures.String("")},                // subject
		gvfixtures.Member{Align: 1, Data: gvfixtures.String("")},                // body
		gvfixtures.Member{Align: 8, Fixed: true, Data: gvfixtures.Uint64BE(ts)}, // timestamp (BE)
		gvfixtures.Member{Align: 1, Data: bytes.Repeat([]byte{0xaa}, 32)},       // tree
		gvfixtures.Member{Align: 1, Data: bytes.Repeat([]byte{0xbb}, 32)},       // dirmeta
	)
}

func TestSelectCommitPicksNewest(t *testing.T) {
	store := &ObjectStore{
		Commits: map[string]*FileEntry{
			"oldcommit": {Content: makeCommitObject(t, 0x0101010101010101)},
			"newcommit": {Content: makeCommitObject(t, 0x2222222222222222)},
			"midcommit": {Content: makeCommitObject(t, 0x1111111111111111)},
		},
	}
	got, err := SelectCommit(store)
	if err != nil {
		t.Fatalf("SelectCommit() error = %v", err)
	}
	if got != "newcommit" {
		t.Errorf("SelectCommit() = %q, want newcommit", got)
	}
}

func TestSelectCommitEmpty(t *testing.T) {
	if _, err := SelectCommit(&ObjectStore{Commits: map[string]*FileEntry{}}); err == nil {
		t.Fatal("expected error for store without commits")
	}
}

func TestSelectCommitCorrupt(t *testing.T) {
	store := &ObjectStore{Commits: map[string]*FileEntry{"bad": {Content: []byte{0xde, 0xad}}}}
	if _, err := SelectCommit(store); err == nil {
		t.Fatal("expected error for corrupt commit")
	}
}

func TestGVariantFixtureRoundTrip(t *testing.T) {
	// Cross-check the test fixture encoder against the production decoder:
	// a gvfixtures-built commit must decode with the expected values.
	commitBytes := makeCommitObject(t, 0x0102030405060708)
	info, err := ParseCommitReal(commitBytes)
	if err != nil {
		t.Fatalf("ParseCommitReal() error = %v", err)
	}
	if got := info.Timestamp.Unix(); got != int64(0x0102030405060708) {
		t.Errorf("timestamp = %#x, want 0x0102030405060708", uint64(got))
	}
	wantTree := strings.Repeat("aa", 32)
	wantDirMeta := strings.Repeat("bb", 32)
	if info.TreeHash != wantTree {
		t.Errorf("tree hash = %s, want %s", info.TreeHash, wantTree)
	}
	if info.DirMetaHash != wantDirMeta {
		t.Errorf("dirmeta hash = %s, want %s", info.DirMetaHash, wantDirMeta)
	}
	if version := MetadataString(info.Metadata, "version"); version != "1.0" {
		t.Errorf("version = %q, want 1.0", version)
	}
}

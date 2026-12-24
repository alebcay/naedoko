// Command goldenbin writes the GLib-generated golden GVariant fixtures
// as language-neutral files for the Rust workspace.
//
// The bytes come from internal/testutil/golden, which
// tests/fixtures/gen_golden.c generates. Run it from the repository
// root:
//
//	go run ./hack/goldenbin
//
// It writes one <Name>.gv file per fixture and a manifest file under
// crates/naedoko-gvariant/testdata/golden. Each manifest line is
// either "gv\t<name>\t<type-string>" or "hash\t<name>\t<hex>", where
// <hex> is 64 lowercase hex characters. The Rust tests read the
// directory through env!("CARGO_MANIFEST_DIR") and commit the output.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/alebcay/naedoko/internal/testutil/golden"
)

// outDir is the output directory, relative to the repository root.
const outDir = "crates/naedoko-gvariant/testdata/golden"

// fixtures pairs every golden byte constant with its GVariant type
// string, in manifest order.
var fixtures = []struct {
	name string
	typ  string
	hex  string
}{
	{"XattrsLinkATxt", "a(ayay)", golden.XattrsLinkATxt},
	{"DirMetaRoot", "(uuua(ayay))", golden.DirMetaRoot},
	{"DirMetaEtc", "(uuua(ayay))", golden.DirMetaEtc},
	{"DirMetaEmpty", "(uuua(ayay))", golden.DirMetaEmpty},
	{"DirTreeEtc", "(a(say)a(sayay))", golden.DirTreeEtc},
	{"DirTreeEmpty", "(a(say)a(sayay))", golden.DirTreeEmpty},
	{"DirTreeRoot", "(a(say)a(sayay))", golden.DirTreeRoot},
	{"Commit", "(a{sv}aya(say)sstayay)", golden.Commit},
}

// hashes lists every golden hash constant, in manifest order.
var hashes = []struct {
	name string
	hex  string
}{
	{"FileHashATxt", golden.FileHashATxt},
	{"FileHashPasswd", golden.FileHashPasswd},
	{"FileHashEmpty", golden.FileHashEmpty},
	{"DirTreeEtcHash", golden.DirTreeEtcHash},
	{"DirTreeEmptyHash", golden.DirTreeEmptyHash},
	{"DirTreeRootHash", golden.DirTreeRootHash},
	{"DirMetaRootHash", golden.DirMetaRootHash},
	{"DirMetaEtcHash", golden.DirMetaEtcHash},
	{"DirMetaEmptyHash", golden.DirMetaEmptyHash},
	{"RelatedHash", golden.RelatedHash},
	{"CommitHash", golden.CommitHash},
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "goldenbin: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	var manifest []byte
	for _, f := range fixtures {
		raw, err := hex.DecodeString(f.hex)
		if err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		if err := os.WriteFile(filepath.Join(outDir, f.name+".gv"), raw, 0o644); err != nil {
			return err
		}
		manifest = append(manifest, fmt.Sprintf("gv\t%s\t%s\n", f.name, f.typ)...)
	}
	for _, h := range hashes {
		if _, err := hex.DecodeString(h.hex); err != nil {
			return fmt.Errorf("%s: %w", h.name, err)
		}
		if len(h.hex) != 64 {
			return fmt.Errorf("%s: hash is %d hex characters, want 64", h.name, len(h.hex))
		}
		manifest = append(manifest, fmt.Sprintf("hash\t%s\t%s\n", h.name, h.hex)...)
	}
	return os.WriteFile(filepath.Join(outDir, "manifest"), manifest, 0o644)
}

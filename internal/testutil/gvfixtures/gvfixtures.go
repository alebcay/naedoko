// Package gvfixtures builds GVariant-encoded values used as test fixtures.
// It serializes the same format that GLib produces (and that
// parser/gvariant.go decodes): members laid out in order and aligned,
// with a forward offset table at the tail for variable-size non-last
// members (tuples) or for arrays of variable-size elements.
//
// It exists only for tests. Production code never imports this package.
// The encoding rules were verified against GLib 2.90 output byte-for-byte.
package gvfixtures

import (
	"encoding/binary"
	"fmt"
)

// getOffsetSize mirrors the GVariant framing rule.
func getOffsetSize(size uint64) int {
	switch {
	case size > 0xffffffff:
		return 8
	case size > 0xffff:
		return 4
	case size > 0xff:
		return 2
	case size > 0:
		return 1
	}
	return 1 // unused; callers never pick a table for zero bytes
}

func offsetSizeFor(body, nTable uint64) int {
	for _, os := range []uint64{1, 2, 4, 8} {
		total := body + nTable*os
		switch {
		case os == 1 && total <= 0xff:
			return 1
		case os == 2 && total <= 0xffff && total > 0xff:
			return 2
		case os == 4 && total <= 0xffffffff && total > 0xffff:
			return 4
		case os == 8 && total > 0xffffffff:
			return 8
		}
	}
	panic("unreachable")
}

func pad(buf []byte, align uint64) []byte {
	for uint64(len(buf))%align != 0 {
		buf = append(buf, 0)
	}
	return buf
}

func putLE(buf []byte, v uint64, size int) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(buf, b[:size]...)
}

// Member is one tuple member. If Fixed is true, data is a fixed-size payload;
// otherwise it is a variable-size value. Align is the member's alignment in
// bytes (1, 2, 4, 8).
type Member struct {
	Align uint64
	Fixed bool
	Data  []byte
}

// Tuple serializes a GVariant tuple.
func Tuple(members ...Member) []byte {
	var buf []byte
	var ends []uint64
	for i, m := range members {
		buf = pad(buf, m.Align)
		buf = append(buf, m.Data...)
		if !m.Fixed && i != len(members)-1 {
			ends = append(ends, uint64(len(buf)))
		}
	}
	if len(ends) == 0 {
		return buf
	}
	// Tuple offset tables are stored with the entry for the *last*
	// variable member first at the tail (unlike array tables, which are
	// forward). GLib verified: (sss) "ab","cd","ef" -> 616200 636400 656600 0603.
	os := offsetSizeFor(uint64(len(buf)), uint64(len(ends)))
	for i := len(ends) - 1; i >= 0; i-- {
		buf = putLE(buf, ends[i], os)
	}
	return buf
}

// ArrayVariable serializes an array of variable-size, uniform-alignment
// elements (e.g. as, a(say), a(ayay), a{sv}).
func ArrayVariable(elemAlign uint64, children [][]byte) []byte {
	if len(children) == 0 {
		return nil
	}
	var buf []byte
	var ends []uint64
	for _, c := range children {
		buf = pad(buf, elemAlign)
		buf = append(buf, c...)
		ends = append(ends, uint64(len(buf)))
	}
	os := offsetSizeFor(uint64(len(buf)), uint64(len(ends)))
	for _, e := range ends {
		buf = putLE(buf, e, os)
	}
	return buf
}

// ArrayFixed serializes an array of fixed-size elements (concatenated).
func ArrayFixed(children ...[]byte) []byte {
	var buf []byte
	for _, c := range children {
		buf = append(buf, c...)
	}
	return buf
}

// String serializes a GVariant string (NUL-terminated payload).
func String(s string) []byte { return append([]byte(s), 0) }

// Variant serializes a GVariant variant wrapping child with the given type
// string (e.g. "s", "b", "t").
func Variant(typeString string, child []byte) []byte {
	b := append([]byte{}, child...)
	b = append(b, 0)
	return append(b, typeString...)
}

// DictEntry serializes one a{sv} dictionary entry.
func DictEntry(key string, value []byte) []byte {
	return Tuple(
		Member{Align: 1, Data: String(key)},
		Member{Align: 8, Data: value},
	)
}

// Dict serializes an a{sv} dictionary.
func Dict(entries ...[]byte) []byte {
	return ArrayVariable(8, entries)
}

// DictOf serializes a string->variant dictionary from key/value pairs.
func DictOf(pairs ...interface{}) []byte {
	if len(pairs)%2 != 0 {
		panic("DictOf needs key/value pairs")
	}
	var entries [][]byte
	for i := 0; i < len(pairs); i += 2 {
		key, ok := pairs[i].(string)
		if !ok {
			panic(fmt.Sprintf("DictOf: key %d is not a string", i))
		}
		value, ok := pairs[i+1].([]byte)
		if !ok {
			panic(fmt.Sprintf("DictOf: value for key %q is not a []byte", key))
		}
		entries = append(entries, DictEntry(key, value))
	}
	return Dict(entries...)
}

// Uint32BE serializes a uint32 payload big-endian (OSTree convention for
// dirmeta fields).
func Uint32BE(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

// Uint64BE serializes a uint64 payload big-endian (OSTree convention for the
// commit timestamp).
func Uint64BE(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

// DirMeta serializes a .dirmeta object: (uuua(ayay)) with big-endian
// integers. xattrs maps name->value; names and values are passed through
// as-is (OSTree uses NUL-terminated UTF-8 there).
func DirMeta(uid, gid, mode uint32, xattrs [][2][]byte) []byte {
	var xattrPairs [][]byte
	for _, xa := range xattrs {
		xattrPairs = append(xattrPairs, Tuple(
			Member{Align: 1, Data: ArrayFixed(xa[0])},
			Member{Align: 1, Data: ArrayFixed(xa[1])},
		))
	}
	return Tuple(
		Member{Align: 4, Fixed: true, Data: Uint32BE(uid)},
		Member{Align: 4, Fixed: true, Data: Uint32BE(gid)},
		Member{Align: 4, Fixed: true, Data: Uint32BE(mode)},
		Member{Align: 1, Data: ArrayVariable(1, xattrPairs)},
	)
}

// xattrTuple is one (name ay, value ay) pair.
func xattrTuple(name, value []byte) []byte {
	return Tuple(
		Member{Align: 1, Data: ArrayFixed(name)},
		Member{Align: 1, Data: ArrayFixed(value)},
	)
}

// XattrPair builds an (name, value) pair for DirMeta and XattrsLink.
func XattrPair(name, value string) [2][]byte {
	return [2][]byte{[]byte(name + "\x00"), []byte(value + "\x00")}
}

// XattrsLink serializes a .file-xattrs-link object: a(ayay).
func XattrsLink(xattrs [][2][]byte) []byte {
	var pairs [][]byte
	for _, xa := range xattrs {
		pairs = append(pairs, xattrTuple(xa[0], xa[1]))
	}
	return ArrayVariable(1, pairs)
}

// TreeFileEntry is one file in a .dirtree object.
type TreeFileEntry struct {
	Name string
	Hash []byte // 32-byte object hash
}

// TreeDirEntry is one directory in a .dirtree object.
type TreeDirEntry struct {
	Name     string
	TreeHash []byte // 32-byte hash of the subdirectory's .dirtree
	MetaHash []byte // 32-byte hash of the subdirectory's .dirmeta
}

// DirTree serializes a .dirtree object: (a(say) a(sayay)).
func DirTree(files []TreeFileEntry, dirs []TreeDirEntry) []byte {
	var fEntries, dEntries [][]byte
	for _, f := range files {
		fEntries = append(fEntries, Tuple(
			Member{Align: 1, Data: String(f.Name)},
			Member{Align: 1, Data: ArrayFixed(f.Hash)},
		))
	}
	for _, d := range dirs {
		dEntries = append(dEntries, Tuple(
			Member{Align: 1, Data: String(d.Name)},
			Member{Align: 1, Data: ArrayFixed(d.TreeHash)},
			Member{Align: 1, Data: ArrayFixed(d.MetaHash)},
		))
	}
	return Tuple(
		Member{Align: 1, Data: ArrayVariable(1, fEntries)},
		Member{Align: 1, Data: ArrayVariable(1, dEntries)},
	)
}

// Commit serializes a .commit object with the given root tree/dirmeta hashes
// and a fixed timestamp.
func Commit(treeHash, dirmetaHash []byte, ts uint64) []byte {
	dict := DictOf(
		"version", Variant("s", String("1.0")),
	)
	return Tuple(
		Member{Align: 8, Data: dict},
		Member{Align: 1, Data: ArrayFixed()},              // parent
		Member{Align: 1, Data: ArrayVariable(1, nil)},     // related
		Member{Align: 1, Data: String("")},                // subject
		Member{Align: 1, Data: String("")},                // body
		Member{Align: 8, Fixed: true, Data: Uint64BE(ts)}, // timestamp (BE)
		Member{Align: 1, Data: ArrayFixed(treeHash)},      // tree
		Member{Align: 1, Data: ArrayFixed(dirmetaHash)},   // dirmeta
	)
}

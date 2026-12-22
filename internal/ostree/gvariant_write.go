package ostree

// GVariant serialization for OSTree object synthesis (Phase 8c).
//
// The framing rules implemented here are verified byte-for-byte against
// GLib-generated golden fixtures (tests/fixtures/gen_golden.c) and
// against every object of the real Fedora bootc reference repository:
//
//   - tuple members pack back to back; no alignment padding is applied
//     inside these objects, with one exception: the commit's timestamp
//     ('t') is 8-aligned (the decoder's tuple-info constants require
//     it, and the reference repository's commits satisfy it);
//   - the tuple offset table sits at the very end with its entries in
//     REVERSE member order: the slot for framing index 0 (the start of
//     the member after the first variable-sized member) is the LAST
//     byte; slot values are member starts relative to the tuple start;
//     a variable-sized LAST member gets a start slot but no end slot;
//     fixed-size members consume no slot;
//   - arrays of variable-sized elements align each element to the
//     element type's alignment (a{sv} entries align to 8 because of
//     the 'v' member; (say), (sayay) and (ayay) elements align to 1
//     and pack), and end with an offset table holding one ASCENDING
//     entry per element: that element's end relative to the array
//     data start, including its own slot bytes;
//   - empty arrays serialize to zero bytes;
//   - all slots in one table share a width (1, 2 or 4 bytes), the
//     smallest that fits the container's total size; values are
//     little-endian;
//   - variant ('v') values serialize as the child value followed by a
//     NUL byte and the child's type string (see the decoder);
//   - OSTree stores uid/gid/mode/timestamps BIG-endian despite the
//     GVariant types being little-endian (a libostree convention).
//
// Strings are NUL-terminated on the wire; byte arrays ('ay') are raw.

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// gvOffsetSize returns the offset width for a container whose total
// serialized size will be bodyLen + nOffsets*width.
func gvOffsetSize(bodyLen, nOffsets int) int {
	for size := 1; size <= 4; size *= 2 {
		total := bodyLen + nOffsets*size
		if total < 1<<(8*size) {
			return size
		}
	}
	return 4
}

// gvAppendOffset appends a little-endian framing offset of the given
// byte width.
func gvAppendOffset(buf []byte, v int, size int) []byte {
	switch size {
	case 1:
		return append(buf, byte(v))
	case 2:
		return append(buf, byte(v), byte(v>>8))
	default:
		return append(buf, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
	}
}

// gvAppendBE32 appends a big-endian 32-bit value (the OSTree
// convention for uid/gid/mode).
func gvAppendBE32(buf []byte, v uint32) []byte {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	return append(buf, tmp[:]...)
}

// gvAppendBE64 appends a big-endian 64-bit value (timestamps).
func gvAppendBE64(buf []byte, v uint64) []byte {
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	return append(buf, tmp[:]...)
}

// gvString returns the wire form of a GVariant string: bytes + NUL.
func gvString(s string) []byte {
	return append([]byte(s), 0)
}

// gvXattr is one extended attribute in its on-wire form.
type gvXattr struct {
	name  []byte // NUL-terminated name bytes
	value []byte // verbatim value bytes
}

// gvSortedXattrs converts a map into libostree's canonical order
// (strcmp on the name).
func gvSortedXattrs(xattrs map[string][]byte) []gvXattr {
	out := make([]gvXattr, 0, len(xattrs))
	for name, value := range xattrs {
		out = append(out, gvXattr{name: gvString(name), value: value})
	}
	sort.Slice(out, func(i, j int) bool {
		return string(out[i].name) < string(out[j].name)
	})
	return out
}

// gvAppendXattrsArray appends an a(ayay) array: each element is
// (name-with-NUL, value) plus a one-slot offset table holding the
// name end; the array ends with an ascending table of element ends.
// Elements align to 1 and pack.
func gvAppendXattrsArray(buf []byte, xattrs map[string][]byte) []byte {
	elements := gvSortedXattrs(xattrs)
	if len(elements) == 0 {
		return buf // empty array: zero bytes
	}
	elemEnds := make([]int, 0, len(elements))
	var data []byte
	for _, xa := range elements {
		body := append(append([]byte{}, xa.name...), xa.value...)
		offSize := gvOffsetSize(len(body), 1)
		elem := gvAppendOffset(body, len(xa.name), offSize)
		elemEnds = append(elemEnds, len(data)+len(elem))
		data = append(data, elem...)
	}
	offSize := gvOffsetSize(len(data), len(elements))
	var table []byte
	for _, end := range elemEnds {
		table = gvAppendOffset(table, end, offSize)
	}
	return append(append(buf, data...), table...)
}

// gvFileEntries builds the a(say) member of a dirtree: elements are
// (name string, 32-byte checksum) tuples with one slot (the name end,
// relative to the element start); the array table is ascending. The
// entries are written in the order given.
func gvFileEntries(files []SynthFileEntry) []byte {
	if len(files) == 0 {
		return nil
	}
	elemEnds := make([]int, 0, len(files))
	var data []byte
	for _, f := range files {
		name := gvString(f.Name)
		hash := checksumBytes(f.Checksum)
		elem := append(append([]byte{}, name...), hash...)
		offSize := gvOffsetSize(len(elem), 1)
		elem = gvAppendOffset(elem, len(name), offSize)
		elemEnds = append(elemEnds, len(data)+len(elem))
		data = append(data, elem...)
	}
	offSize := gvOffsetSize(len(data), len(files))
	var table []byte
	for _, end := range elemEnds {
		table = gvAppendOffset(table, end, offSize)
	}
	return append(data, table...)
}

// gvDirEntries builds the a(sayay) member of a dirtree. Each element
// has two slots, written in reverse member order: the meta-hash start
// first, then the tree-hash start (both relative to the element).
func gvDirEntries(dirs []SynthDirEntry) []byte {
	if len(dirs) == 0 {
		return nil
	}
	elemEnds := make([]int, 0, len(dirs))
	var data []byte
	for _, d := range dirs {
		name := gvString(d.Name)
		tree := checksumBytes(d.TreeChecksum)
		meta := checksumBytes(d.MetaChecksum)
		strEnd := len(name)
		treeStart := strEnd
		metaStart := strEnd + len(tree)
		elem := append(append([]byte{}, name...), tree...)
		elem = append(elem, meta...)
		offSize := gvOffsetSize(len(elem), 2)
		// Reverse member order: slot for framing index 1 (meta start)
		// comes before slot 0 (tree start); slot 0 is the LAST byte.
		elem = gvAppendOffset(elem, metaStart, offSize)
		elem = gvAppendOffset(elem, treeStart, offSize)
		elemEnds = append(elemEnds, len(data)+len(elem))
		data = append(data, elem...)
	}
	offSize := gvOffsetSize(len(data), len(dirs))
	var table []byte
	for _, end := range elemEnds {
		table = gvAppendOffset(table, end, offSize)
	}
	return append(data, table...)
}

// gvRelatedEntries builds the a(say) member of a commit.
func gvRelatedEntries(related []SynthRelatedEntry) []byte {
	if len(related) == 0 {
		return nil
	}
	elemEnds := make([]int, 0, len(related))
	var data []byte
	for _, r := range related {
		name := gvString(r.Key)
		hash := checksumBytes(r.Checksum)
		elem := append(append([]byte{}, name...), hash...)
		offSize := gvOffsetSize(len(elem), 1)
		elem = gvAppendOffset(elem, len(name), offSize)
		elemEnds = append(elemEnds, len(data)+len(elem))
		data = append(data, elem...)
	}
	offSize := gvOffsetSize(len(data), len(related))
	var table []byte
	for _, end := range elemEnds {
		table = gvAppendOffset(table, end, offSize)
	}
	return append(data, table...)
}

// gvMetaValue serializes one a{sv} value variant: the child value
// followed by a NUL byte and the child's type string. Supported value
// types: "s" (string), "b" (boolean), "t" (big-endian uint64), "ay"
// (byte array).
func gvMetaValue(v SynthMetaValue) ([]byte, error) {
	switch v.Type {
	case "s":
		return append(gvString(v.Str), 0, 's'), nil
	case "b":
		if v.Bool {
			return []byte{1, 0, 'b'}, nil
		}
		return []byte{0, 0, 'b'}, nil
	case "t":
		return append(gvAppendBE64(nil, v.U64), 0, 't'), nil
	case "ay":
		out := make([]byte, 0, len(v.Bytes)+3)
		out = append(out, v.Bytes...)
		return append(out, 0, 'a', 'y'), nil
	default:
		return nil, fmt.Errorf("unsupported commit metadata value type %q", v.Type)
	}
}

// gvMetadata builds the a{sv} member. Entries are (key string, value
// variant) tuples in the order given; the variant member is padded to
// 8 (the 'v' alignment) within the entry; entries are aligned to 8
// between elements; the element slot holds the key end.
func gvMetadata(entries []SynthMetaEntry) ([]byte, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	elemEnds := make([]int, 0, len(entries))
	var data []byte
	for i, e := range entries {
		valueData, err := gvMetaValue(e.Value)
		if err != nil {
			return nil, err
		}
		key := gvString(e.Key)
		elem := append([]byte{}, key...)
		// Variant member: align to 8 within the entry.
		for len(elem)%8 != 0 {
			elem = append(elem, 0)
		}
		elem = append(elem, valueData...)
		offSize := gvOffsetSize(len(elem), 1)
		elem = gvAppendOffset(elem, len(key), offSize)
		elemEnds = append(elemEnds, len(data)+len(elem))
		data = append(data, elem...)
		// Align the next element to 8 (no padding after the last one;
		// the table follows directly).
		if i+1 < len(entries) {
			for len(data)%8 != 0 {
				data = append(data, 0)
			}
		}
	}
	// The table entries are the UNPADDED element ends.
	offSize := gvOffsetSize(len(data), len(entries))
	var table []byte
	for _, end := range elemEnds {
		table = gvAppendOffset(table, end, offSize)
	}
	return append(data, table...), nil
}

package ostree

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
)

// GVariant type representation.
// Only the subset needed by OSTree objects is supported, but the decoder is
// generic enough to handle any GVariant object of those types.
//
// Variants are decoded into Variant trees with a defined "kind" and raw
// payload bytes kept for scalars so callers can interpret integer payloads
// with the correct (big-endian for OSTree metadata) byte order.
type Variant struct {
	// Raw holds the raw encoded bytes of the variant value (excluding nothing).
	Raw []byte
	// Kind describes the semantic decoded content.
	Kind string
	// Str holds the string value for s/o/g types (and variant type string).
	Str string
	// Bytes holds the raw bytes for ay 'bytes' type.
	Bytes []byte
	// U holds uint64 values decoded as little-endian (standard GVariant).
	// OSTree metadata is stored big-endian; use Uint32BE/Uint64BE to read it.
	U    uint64
	F    float64
	Bool bool
	// Arrays/Tuples/Dicts hold children.
	Children []*Variant
	// For variants: the inner decoded child variant.
	Inner *Variant
}

// Kind discriminators.
func kindBasic(name string) string { return "basic" }
func kindArray() string            { return "array" }
func kindTuple() string            { return "tuple" }
func kindVariant() string          { return "variant" }
func kindMaybe() string            { return "maybe" }

type gvKind int

const (
	GvKindBasic gvKind = iota
	GvKindMaybe
	GvKindArray
	GvKindTuple
	GvKindVariant
)

// GVariantType describes a parsed GVariant type string.
type GVariantType struct {
	Raw     string
	Kind    gvKind
	Element *GVariantType // for maybe/array
	Members []*GVariantType
	// Alignment of the value in bytes (power of two).
	Alignment uint64
	// FixedSize is non-zero when the type has a fixed size.
	FixedSize uint64
	// elementFixedSize is the fixed size of each array element (0 if unknown).
	elementFixedSize uint64
}

func (t *GVariantType) IsFixedSize() bool { return t.FixedSize != 0 }

func (t *GVariantType) isVariableMember() bool { return t.FixedSize == 0 }

// basicScalar sizes and alignments per GVariant
type basicScalar struct {
	size      uint64
	alignment uint64
	isFloat   bool
}

var basicTypeSizes = map[uint8]basicScalar{
	'b': {1, 1, false},
	'y': {1, 1, false},
	'n': {2, 2, false},
	'q': {2, 2, false},
	'i': {4, 4, false},
	'u': {4, 4, false},
	'h': {4, 4, false},
	'x': {8, 8, false},
	't': {8, 8, false},
	'd': {8, 8, true},
	's': {0, 1, false},
	'o': {0, 1, false},
	'g': {0, 1, false},
}

// maxGVDepth caps GVariant structural recursion (type-string parsing
// and value decoding). Each nesting level costs only a few bytes on
// the wire, so a hostile object can be millions of levels deep and
// would otherwise exhaust the goroutine stack with a fatal error.
// Real OSTree metadata nests a few dozen levels at most.
const maxGVDepth = 128

func parseGVariantType(s string) (*GVariantType, error) {
	return parseGVariantTypeAt(s, 0)
}

func parseGVariantTypeAt(s string, depth int) (*GVariantType, error) {
	t, remaining, err := parseType(s, 0, depth)
	if err != nil {
		return nil, err
	}
	if remaining != len(s) {
		return nil, fmt.Errorf("trailing characters in GVariant type string %q", s)
	}
	finalizeType(t)
	return t, nil
}

func parseType(s string, pos, depth int) (*GVariantType, int, error) {
	if depth > maxGVDepth {
		return nil, pos, fmt.Errorf("gvariant type nesting too deep (more than %d levels)", maxGVDepth)
	}
	if pos >= len(s) {
		return nil, pos, fmt.Errorf("unexpected end of GVariant type string")
	}
	startPos := pos
	c := s[pos]
	// Tuple
	if c == '(' {
		pos++
		var members []*GVariantType
		for pos < len(s) && s[pos] != ')' {
			m, n, err := parseType(s, pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			members = append(members, m)
			pos = n
		}
		if pos >= len(s) || s[pos] != ')' {
			return nil, pos, fmt.Errorf("unterminated tuple in GVariant type string")
		}
		pos++ // past ')'
		return &GVariantType{Raw: s[startPos:pos], Kind: GvKindTuple, Members: members}, pos, nil
	}
	// Dict entry: '{' <single basic key char><value type string> '}'
	// The key is always exactly one basic-type character (see GLib: strchr "bynqihuxtdsog?")
	if c == '{' {
		pos++
		if pos >= len(s) {
			return nil, pos, fmt.Errorf("unexpected end of dict entry in GVariant type string")
		}
		keyByte := s[pos]
		// basic key types (see GLib: strchr "bynqihuxtdsog?")
		switch keyByte {
		case 'b', 'y', 'n', 'q', 'i', 'h', 'u', 't', 'x', 'd', 's', 'o', 'g', '?':
		default:
			return nil, pos, fmt.Errorf("invalid dictionary entry key type %q", keyByte)
		}
		pos++
		k := &GVariantType{Raw: string(keyByte), Kind: GvKindBasic}
		v, m, err := parseType(s, pos, depth+1)
		if err != nil {
			return nil, pos, err
		}
		pos = m
		if pos >= len(s) || s[pos] != '}' {
			return nil, pos, fmt.Errorf("expected '}' in GVariant type string")
		}
		pos++ // past '}'
		return &GVariantType{Raw: s[startPos:pos], Kind: GvKindTuple, Members: []*GVariantType{k, v}}, pos, nil
	}
	// Array / maybe
	if c == 'a' || c == 'm' {
		e, n, err := parseType(s, pos+1, depth+1)
		if err != nil {
			return nil, pos, err
		}
		kind := GvKindArray
		if c == 'm' {
			kind = GvKindMaybe
		}
		return &GVariantType{Raw: s[startPos:n], Kind: kind, Element: e}, n, nil
	}
	// Variant
	if c == 'v' {
		return &GVariantType{Raw: string(s[pos : pos+1]), Kind: GvKindVariant}, pos + 1, nil
	}
	// Basic
	if c == 'b' || c == 'y' || c == 'n' || c == 'q' || c == 'i' || c == 'u' ||
		c == 'h' || c == 'x' || c == 't' || c == 'd' || c == 's' || c == 'o' || c == 'g' {
		return &GVariantType{Raw: string(s[pos : pos+1]), Kind: GvKindBasic}, pos + 1, nil
	}
	return nil, pos, fmt.Errorf("unknown GVariant type character %q", c)
}

// finalizeType computes alignment and fixed size bottom-up.
func finalizeType(t *GVariantType) {
	switch t.Kind {
	case GvKindBasic:
		if scalar, ok := basicTypeSizes[t.rawByte()]; ok {
			t.Alignment = scalar.alignment
			t.FixedSize = scalar.size
		} else {
			t.Alignment = 1
			t.FixedSize = 0
		}
	case GvKindVariant:
		t.Alignment = 8
		t.FixedSize = 0
	case GvKindArray, GvKindMaybe:
		finalizeType(t.Element)
		t.Alignment = t.Element.Alignment
		if t.Kind == GvKindArray {
			// arrays of fixed-size elements are "fixed-sized" for dispatch purposes
			t.elementFixedSize = t.Element.FixedSize
			t.FixedSize = 0 // array itself is variable size in bytes
		} else {
			// maybe with fixed-size element is fixed-size 0 or elementSize
			t.elementFixedSize = t.Element.FixedSize
			t.FixedSize = 0
		}
	case GvKindTuple:
		t.Alignment = 1
		t.FixedSize = 0
		if len(t.Members) == 0 {
			t.Alignment = 1
			t.FixedSize = 1
			return
		}
		for _, m := range t.Members {
			finalizeType(m)
			if m.Alignment > t.Alignment {
				t.Alignment = m.Alignment
			}
		}
		last := t.Members[len(t.Members)-1]
		// Fixed-size tuple: all members fixed and last fixed-size
		allFixed := true
		var offset uint64
		for _, m := range t.Members {
			offset = alignUp(offset, m.Alignment)
			if m.FixedSize == 0 {
				allFixed = false
				// Only the last member may be variable-sized
				break
			}
			offset += m.FixedSize
		}
		if allFixed && last.FixedSize > 0 {
			t.FixedSize = alignUp(offset, t.Alignment)
		}
	}
}

func (t *GVariantType) rawByte() uint8 {
	if len(t.Raw) == 0 {
		return 0
	}
	return t.Raw[0]
}

func alignUp(n, a uint64) uint64 {
	if a <= 1 {
		return n
	}
	return (n + a - 1) &^ (a - 1)
}

// getOffsetSize returns the size in bytes of the stored offset for the
// given serialized size (GVariant framing rule).
func getOffsetSize(size int) int {
	switch {
	case size > math.MaxUint32:
		return 8
	case size > math.MaxUint16:
		return 4
	case size > math.MaxUint8:
		return 2
	case size > 0:
		return 1
	}
	return 0
}

// calculateTotalSize mirrors gvs_calculate_total_size.
func calculateTotalSize(body uint64, nOffsets uint64) uint64 {
	switch {
	case body+1*nOffsets <= math.MaxUint8:
		return body + 1*nOffsets
	case body+2*nOffsets <= math.MaxUint16:
		return body + 2*nOffsets
	case body+4*nOffsets <= math.MaxUint32:
		return body + 4*nOffsets
	}
	return body + 8*nOffsets
}

// readLE reads a little-endian integer of the given size from the slice.
func readLE(b []byte, size int) uint64 {
	var v uint64
	for i := 0; i < size && i < len(b); i++ {
		v |= uint64(b[i]) << (8 * uint(i))
	}
	return v
}

// decodeGVariant decodes a GVariant value of the given type from data.
func decodeGVariant(typ *GVariantType, data []byte) (*Variant, error) {
	return decodeGVariantAt(typ, data, 0)
}

func decodeGVariantAt(typ *GVariantType, data []byte, depth int) (*Variant, error) {
	if depth > maxGVDepth {
		return nil, fmt.Errorf("gvariant nesting too deep (more than %d levels)", maxGVDepth)
	}
	switch typ.Kind {
	case GvKindBasic:
		return decodeBasic(typ, data)
	case GvKindMaybe:
		return decodeMaybe(typ, data, depth)
	case GvKindArray:
		return decodeArray(typ, data, depth)
	case GvKindTuple:
		return decodeTuple(typ, data, depth)
	case GvKindVariant:
		return decodeVariant(typ, data, depth)
	}
	return nil, fmt.Errorf("unsupported GVariant kind %d", typ.Kind)
}

// decodeBasic decodes a scalar type.
func decodeBasic(typ *GVariantType, data []byte) (*Variant, error) {
	c := typ.rawByte()
	v := &Variant{Kind: "basic", Raw: data, Str: string(data)}
	switch c {
	case 'b':
		v.Bool = len(data) >= 1 && data[0] != 0
		if len(data) != 1 {
			return nil, fmt.Errorf("bool expects 1 byte")
		}
	case 'y':
		if len(data) != 1 {
			return nil, fmt.Errorf("y expects 1 byte")
		}
		v.U = uint64(data[0])
	case 'n':
		if len(data) != 2 {
			return nil, fmt.Errorf("n expects 2 bytes")
		}
		v.U = uint64(binary.LittleEndian.Uint16(data))
	case 'q':
		if len(data) != 2 {
			return nil, fmt.Errorf("q expects 2 bytes")
		}
		v.U = uint64(binary.LittleEndian.Uint16(data))
	case 'i':
		if len(data) != 4 {
			return nil, fmt.Errorf("i expects 4 bytes")
		}
		v.U = uint64(binary.LittleEndian.Uint32(data))
	case 'h':
		if len(data) != 4 {
			return nil, fmt.Errorf("h expects 4 bytes")
		}
		v.U = uint64(binary.LittleEndian.Uint32(data))
	case 'u':
		if len(data) != 4 {
			return nil, fmt.Errorf("u expects 4 bytes")
		}
		v.U = uint64(binary.LittleEndian.Uint32(data))
	case 'x', 't':
		if len(data) != 8 {
			return nil, fmt.Errorf("x/t expects 8 bytes")
		}
		v.U = uint64(binary.LittleEndian.Uint64(data))
	case 'd':
		if len(data) != 8 {
			return nil, fmt.Errorf("d expects 8 bytes")
		}
		v.F = math.Float64frombits(binary.LittleEndian.Uint64(data))
	case 's', 'o', 'g':
		// NUL-terminated string
		if i := lastByte(data); i >= 0 && data[i] == 0 {
			v.Str = string(data[:i])
		} else if len(data) > 0 {
			v.Str = string(data) // tolerate missing NUL
		}
	default:
		return nil, fmt.Errorf("unsupported scalar type %q", c)
	}
	v.Bytes = data
	return v, nil
}

func lastByte(b []byte) int {
	if len(b) == 0 {
		return -1
	}
	return len(b) - 1
}

// decodeMaybe decodes a maybe type.
func decodeMaybe(typ *GVariantType, data []byte, depth int) (*Variant, error) {
	if len(data) == 0 {
		return &Variant{Kind: "maybe"}, nil
	}
	// Fixed-element maybe: size is 0 (Nothing) or elementFixedSize (Just)
	if typ.Element.FixedSize > 0 {
		if uint64(len(data)) != typ.Element.FixedSize {
			return nil, fmt.Errorf("invalid fixed maybe value (size %d, element size %d)", len(data), typ.Element.FixedSize)
		}
		child, err := decodeGVariantAt(typ.Element, data, depth+1)
		if err != nil {
			return nil, err
		}
		return &Variant{Kind: "maybe", Inner: child}, nil
	}
	// Variable-element maybe: child data followed by a NUL byte
	if data[len(data)-1] == 0 {
		childSlice := data[:len(data)-1]
		child, err := decodeGVariantAt(typ.Element, childSlice, depth+1)
		if err != nil {
			return nil, err
		}
		return &Variant{Kind: "maybe", Inner: child}, nil
	}
	return nil, fmt.Errorf("invalid maybe value (size %d)", len(data))
}

// decodeArray decodes an array value.
func decodeArray(typ *GVariantType, data []byte, depth int) (*Variant, error) {
	elem := typ.Element
	// Fixed-size elements: simple concatenation
	if elem.FixedSize > 0 {
		elemSize := elem.FixedSize
		if uint64(len(data))%uint64(elemSize) != 0 {
			// non-integer multiple -> treat as empty (valid also)
			return &Variant{Kind: "array"}, nil
		}
		n := uint64(len(data)) / uint64(elemSize)
		children := make([]*Variant, 0, n)
		offset := uint64(0)
		for i := uint64(0); i < n; i++ {
			end := offset + elemSize
			v, err := decodeGVariantAt(elem, data[offset:end], depth+1)
			if err != nil {
				return nil, err
			}
			children = append(children, v)
			offset = end
		}
		return &Variant{Kind: "array", Children: children}, nil
	}
	// Variable-sized elements
	if len(data) == 0 {
		return &Variant{Kind: "array"}, nil
	}
	// Read the frame offsets from the tail
	size := len(data)
	offsetSize := getOffsetSize(size)
	lastEnd := readLE(data[size-offsetSize:], offsetSize)
	if lastEnd > uint64(size) {
		return &Variant{Kind: "array"}, nil
	}
	lastEndInt := int(lastEnd)
	offsetsArraySize := size - lastEndInt
	if offsetsArraySize%offsetSize != 0 {
		// not normal; treat as empty
		return &Variant{Kind: "array"}, nil
	}
	nOffsets := offsetsArraySize / offsetSize
	// Read each stored offset (LE, minimal width)
	offsets := make([]uint64, 0, nOffsets)
	for i := 0; i < nOffsets; i++ {
		offsets = append(offsets, readLE(data[lastEndInt+i*offsetSize:], offsetSize))
	}
	// nOffsets is the number of children
	children := make([]*Variant, 0, nOffsets)
	align := elem.Alignment
	start := uint64(0)
	for i, endPos := range offsets {
		if endPos <= start || endPos > uint64(size) || endPos > uint64(lastEndInt) {
			// invalid bounds; treat as empty
			children = append(children, &Variant{Kind: "array"})
			if i+1 < nOffsets {
				start = alignUp(start, align)
			}
			continue
		}
		v, err := decodeGVariantAt(elem, data[start:endPos], depth+1)
		if err != nil {
			return nil, err
		}
		children = append(children, v)
		if i+1 < nOffsets {
			start = alignUp(endPos, align)
		}
	}
	return &Variant{Kind: "array", Children: children}, nil
}

// decodeTuple decodes a tuple (including dictionary entries).
func decodeTuple(typ *GVariantType, data []byte, depth int) (*Variant, error) {
	n := len(typ.Members)
	if n == 0 {
		return &Variant{Kind: "tuple", Children: []*Variant{}}, nil
	}
	size := len(data)
	offsetSize := getOffsetSize(size)

	// Compute GLib-style member info constants
	infos, err := computeTupleInfo(typ)
	if err != nil {
		return nil, err
	}

	// Number of stored tail slots = number of variable members that are not the last member
	nSlots := 0
	for i, mt := range typ.Members {
		if i == n-1 {
			break
		}
		if mt.FixedSize == 0 {
			nSlots++
		}
	}
	if offsetSize > 0 && nSlots > size/offsetSize {
		return nil, fmt.Errorf("invalid tuple layout: nSlots=%d offsetSize=%d size=%d", nSlots, offsetSize, size)
	}
	headEnd := uint64(size) - uint64(nSlots*offsetSize)

	children := make([]*Variant, 0, n)
	for idx, mi := range infos {
		// Compute start (offsets are stored from the tail backwards)
		var start uint64
		if mi.i+1 > 0 {
			pos := size - offsetSize*(mi.i+1)
			if pos < 0 {
				return nil, fmt.Errorf("invalid tuple member %d offset position %d", idx, pos)
			}
			start = readLE(data[pos:], offsetSize)
		} else {
			start = 0
		}
		start += mi.a
		start &= mi.b
		start |= mi.c

		// Determine end
		var end uint64
		isLast := idx == n-1
		if isLast {
			end = uint64(size) - uint64(offsetSize*(mi.i+1))
		} else if typ.Members[idx].FixedSize > 0 {
			end = start + typ.Members[idx].FixedSize
		} else {
			pos := size - offsetSize*(mi.i+2)
			if pos < 0 {
				return nil, fmt.Errorf("invalid tuple member %d end position %d", idx, pos)
			}
			end = readLE(data[pos:], offsetSize)
		}
		// Empty child case: end == start is valid (e.g. empty ay for a missing parent)
		if end < start || end > headEnd || end > uint64(size) || start > uint64(size) {
			return nil, fmt.Errorf("invalid tuple member %d bounds (pos=%d end=%d headEnd=%d nSlots=%d offsetSize=%d)", idx, start, end, headEnd, nSlots, offsetSize)
		}
		childData := data[start:end]
		v, err := decodeGVariantAt(typ.Members[idx], childData, depth+1)
		if err != nil {
			return nil, fmt.Errorf("member %d (%s): %w", idx, typ.Members[idx].Raw, err)
		}
		children = append(children, v)
	}
	return &Variant{Kind: "tuple", Children: children}, nil
}

// computeTupleInfo implements gvarianttypeinfo.c tuple_generate_table +
// tuple_table_append and returns the (i, a, b, c) constants for each member.
type tupleMemberInfo struct {
	i          int
	a, b, c    uint64
	endingType int // 0=FIXED, 1=LAST, 2=OFFSET
}

func computeTupleInfo(typ *GVariantType) ([]tupleMemberInfo, error) {
	n := len(typ.Members)
	infos := make([]tupleMemberInfo, 0, n)

	endingTypes := make([]int, n)
	for i, mt := range typ.Members {
		if mt.FixedSize > 0 {
			endingTypes[i] = 0 // FIXED
		} else if i == n-1 {
			endingTypes[i] = 1 // LAST
		} else {
			endingTypes[i] = 2 // OFFSET
		}
	}

	i := -1
	var a, b, c uint64
	const mask uint64 = 0xFFFFFFFFFFFFFFFF
	for _, mt := range typ.Members {
		d := uint64(0)
		if mt.Alignment > 1 {
			d = mt.Alignment - 1
		}
		e := mt.FixedSize

		// align to 'd'
		if d <= b {
			c = c + uint64((-int(c))&int(d))
		} else {
			a += c + uint64((-int(c))&int(b))
			b = d
			c = 0
		}

		// tuple_table_append
		a += (^b) & c
		c &= b
		infos = append(infos, tupleMemberInfo{i, a + b, ^b & mask, c, endingTypes[len(infos)]})

		// move past
		if e == 0 {
			i++
			a = 0
			b = 0
			c = 0
		} else {
			c += e
		}
	}
	return infos, nil
}

// decodeVariant decodes a variant value.
func decodeVariant(typ *GVariantType, data []byte, depth int) (*Variant, error) {
	// Find NUL byte that separates child data from type string
	// The type string is at the end of the data
	for i := len(data) - 1; i >= 0; i-- {
		if data[i] == 0 {
			typeString := string(data[i+1:])
			childSlice := data[:i]
			childType, err := parseGVariantTypeAt(typeString, depth+1)
			if err != nil {
				return nil, fmt.Errorf("error parsing variant child type %q: %w", typeString, err)
			}
			v, err := decodeGVariantAt(childType, childSlice, depth+1)
			if err != nil {
				return nil, fmt.Errorf("error decoding variant child: %w", err)
			}
			return &Variant{Kind: "variant", Inner: v}, nil
		}
	}
	// No NUL: interpret as unit tuple ()
	return &Variant{Kind: "variant", Inner: &Variant{Kind: "tuple", Children: []*Variant{}}}, nil
}

// Uint32BE reads a 32-bit big-endian value from the raw payload of a scalar.
func (v *Variant) Uint32BE() (uint32, error) {
	if len(v.Raw) != 4 {
		return 0, fmt.Errorf("variant %q has %d bytes, not 4", v.Kind, len(v.Raw))
	}
	return uint32(binary.BigEndian.Uint32(v.Raw)), nil
}

// Uint64BE reads a 64-bit big-endian value from the raw payload of a scalar.
func (v *Variant) Uint64BE() (uint64, error) {
	if len(v.Raw) != 8 {
		return 0, fmt.Errorf("variant %q has %d bytes, not 8", v.Kind, len(v.Raw))
	}
	return binary.BigEndian.Uint64(v.Raw), nil
}

// Int32BE reads a 32-bit big-endian value from the raw payload of a scalar.
func (v *Variant) Int32BE() (int32, error) {
	if len(v.Raw) != 4 {
		return 0, fmt.Errorf("variant %q has %d bytes, not 4", v.Kind, len(v.Raw))
	}
	return int32(binary.BigEndian.Uint32(v.Raw)), nil
}

// Int64BE reads a 64-bit big-endian value from the raw payload of a scalar.
func (v *Variant) Int64BE() (int64, error) {
	if len(v.Raw) != 8 {
		return 0, fmt.Errorf("variant %q has %d bytes, not 8", v.Kind, len(v.Raw))
	}
	return int64(binary.BigEndian.Uint64(v.Raw)), nil
}

// String returns the string content of a string-like basic variant.
func (v *Variant) String() string { return v.Str }

// Bytes returns the raw bytes content of the variant.
func (v *Variant) BytesContent() []byte {
	if v.Bytes != nil {
		return v.Bytes
	}
	if v.Str != "" {
		return []byte(v.Str)
	}
	return nil
}

// Child returns the i-th child of a tuple/array/dict.
func (v *Variant) Child(i int) (*Variant, error) {
	if i < 0 || i >= len(v.Children) {
		return nil, fmt.Errorf("child index %d out of range (len %d)", i, len(v.Children))
	}
	return v.Children[i], nil
}

// Children returns the children array.
func (v *Variant) ChildrenSlice() []*Variant { return v.Children }

// IsEmpty returns true for an empty variant (empty array/maybe/tuple).
func (v *Variant) IsEmpty() bool {
	if v == nil {
		return true
	}
	switch v.Kind {
	case "tuple", "array", "maybe":
		return len(v.Children) == 0
	}
	return false
}

// MapEntry represents a dictionary key-value entry pair.
type MapEntry struct {
	Key   string
	Value *Variant
}

// MapEntries decodes an a{sv} dictionary value into map entries.
func MapEntries(v *Variant) ([]MapEntry, error) {
	if v == nil {
		return nil, nil
	}
	var entries []MapEntry
	for _, child := range v.Children {
		// dictionary entry is a tuple of 2 variants
		if len(child.Children) < 2 {
			return nil, fmt.Errorf("dictionary entry has %d members, expected 2", len(child.Children))
		}
		key := child.Children[0].Str
		if child.Children[0].Kind == "basic" && child.Children[0].String() != "" {
			key = child.Children[0].String()
		}
		entries = append(entries, MapEntry{Key: key, Value: child.Children[1]})
	}
	return entries, nil
}

// MapLookup resolves a specific key in a{sv} dictionary variant.
func MapLookup(v *Variant, key string) (*Variant, error) {
	entries, err := MapEntries(v)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Key == key {
			return e.Value, nil
		}
	}
	return nil, nil
}

// parseStringList deserializes a string array as a []string (best effort).
func parseStringList(v *Variant) ([]string, error) {
	var out []string
	for _, child := range v.Children {
		if child.Kind == "basic" {
			out = append(out, child.Str)
		}
	}
	return out, nil
}

// ParseGVariant parses a GVariant value with the given type string.
func ParseGVariant(typeString string, data []byte) (*Variant, error) {
	typ, err := parseGVariantType(typeString)
	if err != nil {
		return nil, err
	}
	return decodeGVariant(typ, data)
}

// MarshalString converts basic variant into a string-like value
// for convenience.
func (v *Variant) MarshalString() string {
	switch v.Kind {
	case "basic":
		if v.Bool {
			return "true"
		}
		if v.F != 0 {
			return strconv.FormatFloat(v.F, 'g', -1, 64)
		}
		if v.Str != "" {
			return v.Str
		}
		return ""
	}
	return ""
}

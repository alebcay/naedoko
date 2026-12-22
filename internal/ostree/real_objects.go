package ostree

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Real object parsers.
//
// The OSTree repo stores commit/dirtree/dirmeta/xattrs objects as
// GVariant-encoded binary structures. These helpers decode those
// objects into Go types. Integer payloads are big-endian per the OSTree
// spec (e.g. uid/gid/mode/timestamp).

// CommitInfo is the decoded metadata of a real OSTree commit.
type CommitInfo struct {
	// Metadata map keys are the metadata strings, values are typed variants.
	Metadata    map[string]*Variant
	Parent      string // parent commit hash (empty = initial)
	Subject     string
	Body        string
	Timestamp   time.Time
	TreeHash    string // root tree hash (empty string = none stored)
	DirMetaHash string // root dirmeta hash
	Related     []struct {
		Key  string
		Hash string
	}
}

// ParseCommitReal parses a real OSTree commit object (type
// (a{sv}aya(say)sstayay)).
func ParseCommitReal(data []byte) (*CommitInfo, error) {
	v, err := ParseGVariant("(a{sv}aya(say)sstayay)", data)
	if err != nil {
		return nil, fmt.Errorf("parse commit: %w", err)
	}
	if len(v.Children) < 8 {
		return nil, fmt.Errorf("commit has only %d members", len(v.Children))
	}

	out := &CommitInfo{Metadata: make(map[string]*Variant)}

	entries, err := MapEntries(v.Children[0])
	if err != nil {
		return nil, fmt.Errorf("metadata map: %w", err)
	}
	for _, e := range entries {
		out.Metadata[e.Key] = e.Value
	}

	// Parent (ay, empty for initial)
	if len(v.Children[1].Children) > 0 {
		out.Parent = bytesToSHA256Hex(flattenChildren(v.Children[1]))
	}

	// Related objects (a(say))
	for _, r := range v.Children[2].Children {
		if len(r.Children) != 2 {
			continue
		}
		out.Related = append(out.Related, struct {
			Key  string
			Hash string
		}{r.Children[0].Str, bytesToSHA256Hex(flattenChildren(r.Children[1]))})
	}

	// Subject and body
	out.Subject = v.Children[3].Str
	out.Body = v.Children[4].Str

	// Timestamp (big-endian t)
	ts, err := v.Children[5].Uint64BE()
	if err != nil {
		return nil, fmt.Errorf("timestamp: %w", err)
	}
	out.Timestamp = time.Unix(int64(ts), 0).UTC()

	// Root tree hash (ay, 32 bytes)
	if tree := flattenChildren(v.Children[6]); len(tree) == 32 {
		out.TreeHash = bytesToSHA256Hex(tree)
	}

	// Root dirmeta hash (ay, 32 bytes)
	if dirmeta := flattenChildren(v.Children[7]); len(dirmeta) == 32 {
		out.DirMetaHash = bytesToSHA256Hex(dirmeta)
	}

	return out, nil
}

func flattenChildren(v *Variant) []byte {
	if v == nil {
		return nil
	}
	if v.Kind == "array" {
		var out []byte
		for _, ch := range v.Children {
			if len(ch.Raw) > 0 {
				out = append(out, ch.Raw...)
			}
		}
		return out
	}
	if len(v.Raw) > 0 {
		return v.Raw
	}
	if len(v.Children) > 0 {
		return flattenChildren(v.Children[0])
	}
	return nil
}

func bytesToSHA256Hex(b []byte) string {
	if len(b) != 32 {
		return ""
	}
	return hex.EncodeToString(b)
}

// DirMetaInfo is the decoded metadata from a .dirmeta object.
type DirMetaInfo struct {
	UID    uint32
	GID    uint32
	Mode   uint32
	Xattrs map[string][]byte
}

// ParseDirMeta parses a .dirmeta object (type (uuua(ayay))).
func ParseDirMeta(data []byte) (*DirMetaInfo, error) {
	v, err := ParseGVariant("(uuua{say})", data)
	if err != nil {
		return nil, fmt.Errorf("parse dirmeta: %w", err)
	}
	if len(v.Children) < 4 {
		return nil, fmt.Errorf("dirmeta has %d members, expected 4", len(v.Children))
	}

	uid, err := v.Children[0].Uint32BE()
	if err != nil {
		return nil, fmt.Errorf("dirmeta uid: %w", err)
	}
	gid, err := v.Children[1].Uint32BE()
	if err != nil {
		return nil, fmt.Errorf("dirmeta gid: %w", err)
	}
	mode, err := v.Children[2].Uint32BE()
	if err != nil {
		return nil, fmt.Errorf("dirmeta mode: %w", err)
	}

	out := &DirMetaInfo{
		UID:    uid,
		GID:    gid,
		Mode:   mode,
		Xattrs: make(map[string][]byte),
	}

	// xattrs: a{say}; each child is (name s, value ay). The name string
	// carries a trailing NUL in the on-disk form; the value bytes are
	// verbatim xattr contents (SELinux values include their NUL, capability
	// values are exactly 20 or 24 bytes) and must not be trimmed.
	for _, child := range v.Children[3].Children {
		if len(child.Children) < 2 {
			continue
		}
		name, val, ok := xattrNameVal(child)
		if ok {
			out.Xattrs[name] = val
		}
	}
	return out, nil
}

// TreeEntry is one entry of a .dirtree object.
type TreeEntry struct {
	Name     string
	Hash     string // for files; empty for directories-with-meta
	TreeHash string // for directories: tree of the subdirectory
	MetaHash string // for directories: dirmeta of the subdirectory
	IsDir    bool
}

// ParseDirTree parses a .dirtree object (type (a(say)a(sayay))).
func ParseDirTree(data []byte) ([]TreeEntry, error) {
	v, err := ParseGVariant("(a(say)a(sayay))", data)
	if err != nil {
		return nil, fmt.Errorf("parse dirtree: %w", err)
	}
	if len(v.Children) < 2 {
		return nil, fmt.Errorf("dirtree has %d members, expected 2", len(v.Children))
	}

	var entries []TreeEntry

	// files: a(say)
	for _, child := range v.Children[0].Children {
		if len(child.Children) != 2 {
			continue
		}
		name := child.Children[0].Str
		hash := bytesToSHA256Hex(flattenChildren(child.Children[1]))
		if len(hash) != 64 {
			continue
		}
		entries = append(entries, TreeEntry{Name: name, Hash: hash})
	}

	// directories: a(sayay)
	for _, child := range v.Children[1].Children {
		if len(child.Children) != 3 {
			continue
		}
		name := child.Children[0].Str
		treeHash := bytesToSHA256Hex(flattenChildren(child.Children[1]))
		metaHash := bytesToSHA256Hex(flattenChildren(child.Children[2]))
		if len(treeHash) != 64 || len(metaHash) != 64 {
			continue
		}
		entries = append(entries, TreeEntry{Name: name, TreeHash: treeHash, MetaHash: metaHash, IsDir: true})
	}

	return entries, nil
}

// ParseXattrsLink parses a .file-xattrs-link object (type a{say}).
// Values are returned verbatim (see ParseDirMeta) — the caller writes them
// into the filesystem or image exactly as stored.
func ParseXattrsLink(data []byte) (map[string][]byte, error) {
	v, err := ParseGVariant("a{say}", data)
	if err != nil {
		return nil, fmt.Errorf("parse xattrs-link: %w", err)
	}
	xattrs := make(map[string][]byte)
	for _, child := range v.Children {
		if len(child.Children) != 2 {
			continue
		}
		name, val, ok := xattrNameVal(child)
		if !ok {
			continue
		}
		xattrs[name] = val
	}
	return xattrs, nil
}

// xattrNameVal decodes one a{say} child: the flattened name (one
// trailing NUL trimmed) and the verbatim value bytes. ok is false for
// an empty name; the child length check stays with the callers, which
// accept different shapes.
func xattrNameVal(child *Variant) (string, []byte, bool) {
	name := flattenChildren(child.Children[0])
	val := flattenChildren(child.Children[1])
	if len(name) > 0 && name[len(name)-1] == 0 {
		name = name[:len(name)-1]
	}
	if len(name) == 0 {
		return "", nil, false
	}
	return string(name), val, true
}

// MetadataString is a convenience reader for string/numeric metadata values.
func MetadataString(m map[string]*Variant, key string) string {
	if m == nil {
		return ""
	}
	entry, ok := m[key]
	if !ok || entry == nil {
		return ""
	}
	// A variant wraps a child
	if entry.Inner != nil {
		if entry.Inner.Kind == "basic" {
			return entry.Inner.Str
		}
		if entry.Inner.Kind == "array" {
			// asp or i32be etc: stringify
			var parts []string
			for _, ch := range entry.Inner.Children {
				if ch.Kind == "basic" {
					parts = append(parts, ch.Str)
				}
			}
			return strings.Join(parts, " ")
		}
		return fmt.Sprintf("<%s>", entry.Inner.Kind)
	}
	if entry.Kind == "basic" {
		return entry.Str
	}
	return ""
}

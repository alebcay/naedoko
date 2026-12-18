package ext4

import (
	"encoding/binary"
	"fmt"
)

// Extended Attributes (xattrs) implementation.
//
// References:
// - Kernel documentation: https://www.kernel.org/doc/html/latest/filesystems/ext4/dynamic.html#extended-attributes
// - Legacy wiki: https://ext4.wiki.kernel.org/index.php/Ext4_Disk_Layout#Extended_Attributes
// - Kernel source (structures): https://github.com/torvalds/linux/blob/master/fs/ext4/xattr.h
// - Kernel source (implementation): https://github.com/torvalds/linux/blob/master/fs/ext4/xattr.c
// - e2fsprogs implementation: https://git.kernel.org/pub/scm/fs/ext2/e2fsprogs.git/tree/lib/ext2fs/ext_attr.c

const (
	// xattrMagic is the magic number identifying extended attribute blocks.
	// See ext4_xattr_header in fs/ext4/xattr.h
	xattrMagic = 0xEA020000

	// xattrHeaderSize is the size of ext4_xattr_header (32 bytes).
	xattrHeaderSize = 32

	// xattrEntrySize is the fixed size of ext4_xattr_entry before the variable-length name.
	// See struct ext4_xattr_entry in fs/ext4/xattr.h
	xattrEntrySize = 16

	// Attribute name index values from fs/ext4/xattr.h
	xattrIndexUser            = 1 // EXT4_XATTR_INDEX_USER
	xattrIndexPosixACLAccess  = 2 // EXT4_XATTR_INDEX_POSIX_ACL_ACCESS
	xattrIndexPosixACLDefault = 3 // EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT
	xattrIndexTrusted         = 4 // EXT4_XATTR_INDEX_TRUSTED
	xattrIndexSecurity        = 6 // EXT4_XATTR_INDEX_SECURITY
	xattrIndexSystem          = 7 // EXT4_XATTR_INDEX_SYSTEM
)

// xattrPrefixes maps name index values to their corresponding key prefixes.
// This reduces on-disk space consumption by storing only the index instead of
// the full prefix string.
//
// POSIX ACL entries have no trailing dot because their e_name_len is always 0;
// the full attribute name is exactly the prefix (e.g. "system.posix_acl_access").
//
// See ext4_xattr_prefix_type in fs/ext4/xattr.h
var xattrPrefixes = map[uint8]string{
	0:                         "",
	xattrIndexUser:            "user.",
	xattrIndexPosixACLAccess:  "system.posix_acl_access",
	xattrIndexPosixACLDefault: "system.posix_acl_default",
	xattrIndexTrusted:         "trusted.",
	xattrIndexSecurity:        "security.",
	xattrIndexSystem:          "system.",
}

// parseXattrEntries parses extended attribute entries from a byte slice.
//
// entries contains the ext4_xattr_entry structures; values is the region from which
// e_value_offs is relative. For inline (ibody) xattrs, both point to the same region.
// For block xattrs, entries points to the region after the header, and values points
// to the entire block (including header).
//
// The on-disk format is defined in struct ext4_xattr_entry in fs/ext4/xattr.h:
//
//	struct ext4_xattr_entry {
//	    __u8 e_name_len;      /* length of name */
//	    __u8 e_name_index;    /* attribute name index */
//	    __le16 e_value_offs;  /* offset in disk block of value */
//	    __le32 e_value_inum;  /* inode in which the value is stored */
//	    __le32 e_value_size;  /* size of attribute value */
//	    __le32 e_hash;        /* hash value of name and value */
//	    char e_name[];        /* attribute name */
//	};
func parseXattrEntries(entries, values []byte) (map[string][]byte, error) {
	result := make(map[string][]byte)
	pos := 0
	for pos+xattrEntrySize <= len(entries) {
		nameLen := entries[pos]
		nameIndex := entries[pos+1]
		// The entry list is terminated by a zero-filled entry (e_name_len == 0
		// and e_name_index == 0). See EXT4_IS_LAST_ENTRY in fs/ext4/xattr.h.
		// POSIX ACL entries have e_name_len == 0 but e_name_index != 0.
		if nameLen == 0 && nameIndex == 0 {
			break
		}
		valueOffs := binary.LittleEndian.Uint16(entries[pos+2 : pos+4])
		valueInum := binary.LittleEndian.Uint32(entries[pos+4 : pos+8])
		valueSize := binary.LittleEndian.Uint32(entries[pos+8 : pos+12])

		nameStart := pos + xattrEntrySize
		nameEnd := nameStart + int(nameLen)
		if nameEnd > len(entries) {
			return nil, fmt.Errorf("xattr entry name extends past buffer")
		}

		prefix, ok := xattrPrefixes[nameIndex]
		if !ok {
			prefix = fmt.Sprintf("unknown_%d.", nameIndex)
		}
		fullName := prefix + string(entries[nameStart:nameEnd])

		if valueInum != 0 {
			return nil, fmt.Errorf("xattr %q: ea_inode values not supported", fullName)
		}
		if valueSize > 0 {
			vStart := int(valueOffs)
			vEnd := vStart + int(valueSize)
			if vEnd > len(values) {
				return nil, fmt.Errorf("xattr value for %q extends past buffer", fullName)
			}
			val := make([]byte, valueSize)
			copy(val, values[vStart:vEnd])
			result[fullName] = val
		}

		// Advance to next entry, aligned to 4 bytes.
		pos = (nameEnd + 3) &^ 3
	}
	return result, nil
}

// xattrNameIndex maps a full attribute name (e.g. "security.selinux") to
// its on-disk (name index, short name) pair. Unsupported namespaces are an
// error, never silently dropped.
func xattrNameIndex(name string) (uint8, string, error) {
	switch {
	case name == "system.posix_acl_access":
		return xattrIndexPosixACLAccess, "", nil
	case name == "system.posix_acl_default":
		return xattrIndexPosixACLDefault, "", nil
	}
	for prefix, idx := range map[string]uint8{
		"user.":     xattrIndexUser,
		"trusted.":  xattrIndexTrusted,
		"security.": xattrIndexSecurity,
		"system.":   xattrIndexSystem,
	} {
		if rest := trimPrefix(name, prefix); rest != name {
			if rest == "" {
				return 0, "", fmt.Errorf("xattr name %q has empty short name", name)
			}
			return idx, rest, nil
		}
	}
	return 0, "", fmt.Errorf("unsupported xattr namespace: %q", name)
}

func trimPrefix(s, prefix string) string {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):]
	}
	return s
}

func align4(n int) int { return (n + 3) &^ 3 }

// xattrWriteEntry is one attribute ready for serialization.
type xattrWriteEntry struct {
	nameIndex uint8
	name      []byte
	value     []byte
}

// prepareXattrEntries validates the attribute set and returns the entries
// sorted by (name index, short name) with lengths computed for
// serialization. It fails if the attributes cannot fit in an inode ibody
// region of inodeSize bytes with a 32-byte i_extra_isize.
func prepareXattrEntries(inodeSize int, xattrs map[string][]byte) ([]xattrWriteEntry, error) {
	region := inodeSize - 160 // inodeSize - (128 base + 32 extra isize)
	if len(xattrs) == 0 {
		return nil, nil
	}
	if len(xattrs) > 255 {
		return nil, fmt.Errorf("too many xattrs (%d)", len(xattrs))
	}
	kvs := make([]xattrWriteEntry, 0, len(xattrs))
	need := 4 + 16 // magic + terminator entry
	for name, value := range xattrs {
		idx, short, err := xattrNameIndex(name)
		if err != nil {
			return nil, err
		}
		if len(short) == 0 && idx != xattrIndexPosixACLAccess && idx != xattrIndexPosixACLDefault {
			return nil, fmt.Errorf("xattr name %q has empty short name", name)
		}
		if len(short) > 255 {
			return nil, fmt.Errorf("xattr name %q too long (%d)", name, len(short))
		}
		if uint64(len(value)) > 0x7fffffff {
			return nil, fmt.Errorf("xattr value for %q too large (%d bytes)", name, len(value))
		}
		need += align4(16 + len(short))
		need += align4(len(value))
		kvs = append(kvs, xattrWriteEntry{nameIndex: idx, name: []byte(short), value: value})
	}
	if need > region {
		return nil, fmt.Errorf("xattrs need %d bytes, inode has %d bytes of ibody space", need, region)
	}
	sortXattrEntries(kvs)
	return kvs, nil
}

func sortXattrEntries(kvs []xattrWriteEntry) {
	for i := 1; i < len(kvs); i++ {
		for j := i; j > 0; j-- {
			a, b := kvs[j-1], kvs[j]
			if a.nameIndex > b.nameIndex || (a.nameIndex == b.nameIndex && string(a.name) > string(b.name)) {
				kvs[j-1], kvs[j] = b, a
				continue
			}
			break
		}
	}
}

// serializeIbodyXattrs writes the ibody xattr region into b (a full inode
// byte slice of sb.inodeSize bytes). Entries are laid out after the magic,
// values at the end of the inode growing down; e_value_offs is relative to
// the first entry, and e_hash is zero as required for ibody attributes.
//
// The caller must have validated sizes with prepareXattrEntries (SetXattrs
// does); failure here is a panic, indicating a programming error.
func serializeIbodyXattrs(b []byte, xattrs map[string][]byte) error {
	extraIsize := int(binary.LittleEndian.Uint16(b[0x80:0x82]))
	start := int(ext2InodeSize) + extraIsize
	end := len(b)
	if start+4 > end {
		return fmt.Errorf("inode too small for ibody xattrs: %d bytes", len(b))
	}
	kvs, err := prepareXattrEntries(len(b), xattrs)
	if err != nil {
		return err
	}

	// Values from the end of the inode, each 4-byte aligned.
	voff := make([]int, len(kvs))
	pos := end
	for i := len(kvs) - 1; i >= 0; i-- {
		pos -= align4(len(kvs[i].value))
		voff[i] = pos
	}

	// Clear the region (it may contain garbage from a prior state).
	for i := range b[start:end] {
		b[start+i] = 0
	}

	binary.LittleEndian.PutUint32(b[start:start+4], xattrMagic)
	firstEntry := start + 4
	pos = firstEntry
	for i := range kvs {
		kv := kvs[i]
		b[pos] = byte(len(kv.name))
		b[pos+1] = kv.nameIndex
		binary.LittleEndian.PutUint16(b[pos+2:pos+4], uint16(voff[i]-firstEntry))
		binary.LittleEndian.PutUint32(b[pos+4:pos+8], 0) // e_value_inum
		binary.LittleEndian.PutUint32(b[pos+8:pos+12], uint32(len(kv.value)))
		binary.LittleEndian.PutUint32(b[pos+12:pos+16], 0) // e_hash must be zero for ibody
		copy(b[pos+16:pos+16+len(kv.name)], kv.name)
		pos = align4(pos + 16 + len(kv.name))
	}
	// Terminator entry (already zero).
	for i := range kvs {
		copy(b[voff[i]:voff[i]+len(kvs[i].value)], kvs[i].value)
	}
	return nil
}

// parseIbodyXattrs reads the ibody region of an inode buffer. It returns
// nil if the inode has no ibody xattrs.
func parseIbodyXattrs(b []byte) (map[string][]byte, error) {
	if len(b) < int(ext2InodeSize)+4 {
		return nil, nil
	}
	extraIsize := int(binary.LittleEndian.Uint16(b[0x80:0x82]))
	start := int(ext2InodeSize) + extraIsize
	if start+4 > len(b) {
		return nil, nil
	}
	if binary.LittleEndian.Uint32(b[start:start+4]) != xattrMagic {
		return nil, nil
	}
	data := b[start+4:]
	return parseXattrEntries(data, data)
}

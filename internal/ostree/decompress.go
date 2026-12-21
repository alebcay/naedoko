// Package ostree provides a pure-Go reader for OSTree object stores
// (bare and bare-split-xattrs modes): GVariant decoding, commit/dirtree/
// dirmeta/file-xattrs-link object parsing, commit-closure computation and
// commit tree walking.
package ostree

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/ulikunitz/xz/lzma"
)

// maxMetadataBytes caps the decompressed size of one OSTree metadata
// object (commit, dirtree, dirmeta, xattrs-link). Real objects are a few
// kilobytes. A small compressed object can expand far beyond that, so
// decompression stops at this size and reports an error.
const maxMetadataBytes = 64 << 20

// DecompressObject decompresses an OSTree object based on its magic bytes.
// OSTree objects can be:
// - Raw (uncompressed)
// - LZMA compressed (starts with 0x5d)
// - zlib compressed (starts with 0x78)
func DecompressObject(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return data, nil
	}

	// Check for LZMA (0x5d)
	if data[0] == 0x5d {
		return decompressLZMA(data)
	}

	// Check for zlib (0x78)
	if data[0] == 0x78 {
		return decompressZlib(data)
	}

	// Assume raw/uncompressed
	return data, nil
}

func decompressLZMA(data []byte) ([]byte, error) {
	// ulikunitz/xz expects raw LZMA stream
	// The data starts with 0x5d followed by LZMA properties and stream
	r := bytes.NewReader(data)
	lzmaReader, err := lzma.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("failed to create LZMA reader: %w", err)
	}

	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(lzmaReader, maxMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to decompress LZMA: %w", err)
	}
	if n > maxMetadataBytes {
		return nil, fmt.Errorf("LZMA object expands past %d byte limit", maxMetadataBytes)
	}

	return buf.Bytes(), nil
}

func decompressZlib(data []byte) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("failed to create zlib reader: %w", err)
	}
	defer r.Close()

	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, maxMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to decompress zlib: %w", err)
	}
	if n > maxMetadataBytes {
		return nil, fmt.Errorf("zlib object expands past %d byte limit", maxMetadataBytes)
	}

	return buf.Bytes(), nil
}

// HashBytes returns the lowercase hex SHA-256 of data. In bare-split-xattrs
// mode, .file object IDs are the SHA-256 of the file content.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

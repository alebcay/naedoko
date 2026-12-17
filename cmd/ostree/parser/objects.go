// Package parser provides OSTree repository parsing capabilities.
package parser

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ulikunitz/xz/lzma"
)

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
	_, err = io.Copy(&buf, lzmaReader)
	if err != nil {
		return nil, fmt.Errorf("failed to decompress LZMA: %w", err)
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
	_, err = io.Copy(&buf, r)
	if err != nil {
		return nil, fmt.Errorf("failed to decompress zlib: %w", err)
	}

	return buf.Bytes(), nil
}

// ParseTree parses a directory tree object.
// Format: each line is "d <mode> <inode> <xattr-hash> <filename>" or
// "f <mode> <inode> <xattr-hash> <filename>" or
// "l <mode> <inode> <xattr-hash> <filename>"
func ParseTree(content []byte) ([]DirEntry, error) {
	lines := strings.Split(string(content), "\n")
	var entries []DirEntry

	for _, line := range lines {
		if line == "" {
			continue
		}

		entry, err := parseTreeLine(line)
		if err != nil {
			return nil, fmt.Errorf("failed to parse tree line %q: %w", line, err)
		}
		entries = append(entries, entry)
	}

	return entries, nil
}

func parseTreeLine(line string) (DirEntry, error) {
	// Format: <type> <mode> <inode> <xattr-hash> <filename>
	// For symlinks: <type> <mode> <inode> <xattr-hash> <filename> -> <target>
	// type: d=dir, f=file, l=symlink, h=hardlink

	parts := splitFields(line)
	if len(parts) < 5 {
		return DirEntry{}, fmt.Errorf("tree line has insufficient fields: %q", line)
	}

	typeChar := parts[0]
	mode := parseOctal(parts[1])
	// inode := parts[2] // unused for our purposes
	hash := parts[3]
	filename := parts[4]

	var objType ObjectType
	switch typeChar {
	case "d":
		objType = ObjectTypeDir
	case "f":
		objType = ObjectTypeFile
	case "l":
		objType = ObjectTypeSymlink
		// For symlinks, the format is "filename -> target"
		// So if there's an "->" token, the target is the next field
		if len(parts) >= 6 && parts[5] == "->" && len(parts) >= 7 {
			// Reconstruct the DirEntry with target information
			return DirEntry{
				Name:  filename,
				Mode:  mode,
				Hash:  "", // For symlinks, the hash is not used
				Type:  objType,
				Link:  parts[6], // symlink target
			}, nil
		}
		// Some OSTree variants store the target directly as the last field
		// or use the hash field for the target
		return DirEntry{
			Name:  filename,
			Mode:  mode,
			Hash:  parts[len(parts)-1], // last field is target
			Type:  objType,
			Link:  parts[len(parts)-1],
		}, nil
	case "h":
		objType = ObjectTypeHardlink
	default:
		return DirEntry{}, fmt.Errorf("unknown tree entry type: %q", typeChar)
	}

	return DirEntry{
		Name: filename,
		Mode: mode,
		Hash: hash,
		Type: objType,
	}, nil
}

func splitFields(line string) []string {
	var fields []string
	var field []rune
	inSpace := true
	for _, c := range line {
		if c == ' ' || c == '\t' {
			if !inSpace && len(field) > 0 {
				fields = append(fields, string(field))
				field = nil
			}
			inSpace = true
		} else {
			field = append(field, c)
			inSpace = false
		}
	}
	if len(field) > 0 {
		fields = append(fields, string(field))
	}
	return fields
}

func parseOctal(s string) uint32 {
	var result uint32
	for _, c := range s {
		if c >= '0' && c <= '7' {
			result = result*8 + uint32(c-'0')
		}
	}
	return result
}

// LoadObjectFromRepo loads an object from the OSTree repository.
// It reads the object file and decompresses it if needed.
func LoadObjectFromRepo(repoPath, hash string) ([]byte, error) {
	objPath := GetObjectPath(hash)
	fullPath := repoPath + "/" + objPath

	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read object %s: %w", fullPath, err)
	}

	return DecompressObject(data)
}

// GetObjectContent loads and decompresses an object from the repository.
// It is a convenience wrapper around DecompressObject that handles the file reading.
func GetObjectContent(repoPath, hash string) ([]byte, error) {
	return LoadObjectFromRepo(repoPath, hash)
}

// CheckoutTree extracts a tree and all its contents to the specified output directory.
// The treeHash should be the full SHA256 hash of the tree object.
// It recursively walks the tree and writes all files, directories, and symlinks.
func CheckoutTree(repoPath, treeHash, outputDir string) error {
	// Parse the tree hash (remove "tree " prefix if present)
	treeHash = strings.TrimPrefix(treeHash, "tree ")

	// Load the tree object
	treeContent, err := LoadObjectFromRepo(repoPath, treeHash)
	if err != nil {
		return fmt.Errorf("failed to load tree object: %w", err)
	}

	// Parse the tree entries
	entries, err := ParseTree(treeContent)
	if err != nil {
		return fmt.Errorf("failed to parse tree: %w", err)
	}

	// Create output directory
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	// Process each entry
	for _, entry := range entries {
		targetPath := filepath.Join(outputDir, entry.Name)

		switch entry.Type {
		case ObjectTypeDir:
			// Create directory
			if err := os.MkdirAll(targetPath, 0755); err != nil {
				return fmt.Errorf("failed to create directory %s: %w", targetPath, err)
			}

		case ObjectTypeFile:
			// Load file content
			content, err := LoadObjectFromRepo(repoPath, entry.Hash)
			if err != nil {
				return fmt.Errorf("failed to load file content for %s: %w", entry.Name, err)
			}

			// Create parent directory if needed
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return fmt.Errorf("failed to create parent directory for %s: %w", targetPath, err)
			}

			// Write file with mode
			if err := os.WriteFile(targetPath, content, os.FileMode(entry.Mode)); err != nil {
				return fmt.Errorf("failed to write file %s: %w", targetPath, err)
			}

		case ObjectTypeSymlink:
			// For symlinks, the target is stored in the Link field (inline in tree entry)
			if entry.Link == "" {
				return fmt.Errorf("symlink %s has no link target", entry.Name)
			}

			// Create parent directory if needed
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return fmt.Errorf("failed to create parent directory for symlink %s: %w", targetPath, err)
			}

			// Create symlink
			if err := os.Symlink(entry.Link, targetPath); err != nil {
				return fmt.Errorf("failed to create symlink %s: %w", targetPath, err)
			}

		case ObjectTypeHardlink:
			// Hardlinks are tricky - we need to find the original file
			// For now, we'll skip hardlinks and warn
			// A full implementation would track inode mappings
			return fmt.Errorf("hardlinks not yet supported for %s", entry.Name)
		}
	}

	return nil
}
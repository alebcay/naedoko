// Package parser provides OSTree repository parsing capabilities.
package parser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckoutTree(t *testing.T) {
	// Create a temp directory for test output
	tmpDir, err := os.MkdirTemp("", "ostree-checkout-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Tree with a file and directory
	// Format: type mode inode xattr-hash filename
	// For symlinks: l <mode> <inode> <xattr-hash> <filename> -> <target>
	// Note: symlink target is stored inline in the tree entry
	treeContent := `d 040755 1 abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890 bin
f 100644 2 def456abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890 file.txt
l 120777 3 e0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1 link -> linktarget
`

	// Mock a repository with the tree object
	repoDir, err := os.MkdirTemp("", "ostree-repo-test")
	if err != nil {
		t.Fatalf("Failed to create repo dir: %v", err)
	}
	defer os.RemoveAll(repoDir)

	// Create the tree object file (raw uncompressed for simplicity in test)
	// Object is stored at: objects/<first-2-chars>/<remaining-chars>
	treeHash := "abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890"
	objDir := filepath.Join(repoDir, "objects", "ab", "c123def4567890abcdef1234567890abcdef1234567890abcdef1234567890")
	if err := os.MkdirAll(filepath.Dir(objDir), 0755); err != nil {
		t.Fatalf("Failed to create object dir: %v", err)
	}
	if err := os.WriteFile(objDir, []byte(treeContent), 0644); err != nil {
		t.Fatalf("Failed to write tree object: %v", err)
	}

	// Create file content objects
	fileContent := "Hello, World!"
	fileObjPath := filepath.Join(repoDir, "objects", "de", "f456abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890")
	if err := os.MkdirAll(filepath.Dir(fileObjPath), 0755); err != nil {
		t.Fatalf("Failed to create object dir: %v", err)
	}
	if err := os.WriteFile(fileObjPath, []byte(fileContent), 0644); err != nil {
		t.Fatalf("Failed to write file object: %v", err)
	}

	symlinkContent := "linktarget"
	symlinkObjPath := filepath.Join(repoDir, "objects", "e0", "e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1")
	if err := os.MkdirAll(filepath.Dir(symlinkObjPath), 0755); err != nil {
		t.Fatalf("Failed to create object dir: %v", err)
	}
	if err := os.WriteFile(symlinkObjPath, []byte(symlinkContent), 0644); err != nil {
		t.Fatalf("Failed to write symlink object: %v", err)
	}

	// Test CheckoutTree
	outputDir := filepath.Join(tmpDir, "rootfs")
	if err := CheckoutTree(repoDir, treeHash, outputDir); err != nil {
		t.Fatalf("CheckoutTree failed: %v", err)
	}

	// Verify file exists with correct content
	filePath := filepath.Join(outputDir, "file.txt")
	content, err := os.ReadFile(filePath)
	if err != nil {
		t.Errorf("Failed to read file.txt: %v", err)
	}
	if string(content) != fileContent {
		t.Errorf("file.txt content = %q, want %q", string(content), fileContent)
	}

	// Verify symlink
	symlinkPath := filepath.Join(outputDir, "link")
	linkTarget, err := os.Readlink(symlinkPath)
	if err != nil {
		t.Errorf("Failed to read symlink: %v", err)
	}
	if linkTarget != "linktarget" {
		t.Errorf("symlink target = %q, want %q", linkTarget, "linktarget")
	}

	// Verify bin directory exists
	binPath := filepath.Join(outputDir, "bin")
	info, err := os.Stat(binPath)
	if err != nil {
		t.Errorf("Failed to stat bin directory: %v", err)
	}
	if !info.IsDir() {
		t.Errorf("bin should be a directory")
	}
}

func TestCheckoutTreeWithCompressedObjects(t *testing.T) {
	// Create a temp directory for test output
	tmpDir, err := os.MkdirTemp("", "ostree-checkout-zlib-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Tree with a single file
	treeContent := `f 100644 2 def456abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890 test
`

	repoDir, err := os.MkdirTemp("", "ostree-repo-zlib-test")
	if err != nil {
		t.Fatalf("Failed to create repo dir: %v", err)
	}
	defer os.RemoveAll(repoDir)

	// Create tree object (raw)
	treeHash := "abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890"
	objDir := filepath.Join(repoDir, "objects", "ab", "c123def4567890abcdef1234567890abcdef1234567890abcdef1234567890")
	if err := os.MkdirAll(filepath.Dir(objDir), 0755); err != nil {
		t.Fatalf("Failed to create object dir: %v", err)
	}
	if err := os.WriteFile(objDir, []byte(treeContent), 0644); err != nil {
		t.Fatalf("Failed to write tree object: %v", err)
	}

	// Create test file with zlib compression
	testContent := "Compressed content"
	testObjPath := filepath.Join(repoDir, "objects", "de", "f456abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890")
	compressed := compressZlib([]byte(testContent))
	if err := os.MkdirAll(filepath.Dir(testObjPath), 0755); err != nil {
		t.Fatalf("Failed to create object dir: %v", err)
	}
	if err := os.WriteFile(testObjPath, compressed, 0644); err != nil {
		t.Fatalf("Failed to write zlib file object: %v", err)
	}

	// Test CheckoutTree
	outputDir := filepath.Join(tmpDir, "rootfs")
	if err := CheckoutTree(repoDir, treeHash, outputDir); err != nil {
		t.Fatalf("CheckoutTree failed: %v", err)
	}

	// Verify file exists with correct content
	filePath := filepath.Join(outputDir, "test")
	content, err := os.ReadFile(filePath)
	if err != nil {
		t.Errorf("Failed to read test: %v", err)
	}
	if string(content) != testContent {
		t.Errorf("test content = %q, want %q", string(content), testContent)
	}
}

func TestCheckoutTreeNonexistentObject(t *testing.T) {
	// Create a temp directory for test output
	tmpDir, err := os.MkdirTemp("", "ostree-checkout-nonexistent-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	repoDir, err := os.MkdirTemp("", "ostree-repo-nonexistent-test")
	if err != nil {
		t.Fatalf("Failed to create repo dir: %v", err)
	}
	defer os.RemoveAll(repoDir)

	outputDir := filepath.Join(tmpDir, "rootfs")

	// Test with non-existent tree hash
	err = CheckoutTree(repoDir, "nonexistent1234567890123456789012345678901234567890", outputDir)
	if err == nil {
		t.Error("CheckoutTree should fail for non-existent object")
	}
}

func TestCheckoutTreeInvalidTree(t *testing.T) {
	// Create a temp directory for test output
	tmpDir, err := os.MkdirTemp("", "ostree-checkout-invalid-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	repoDir, err := os.MkdirTemp("", "ostree-repo-invalid-test")
	if err != nil {
		t.Fatalf("Failed to create repo dir: %v", err)
	}
	defer os.RemoveAll(repoDir)

	// Tree with invalid entry type
	treeContent := `x 040755 1 abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890 badtype
`
	treeHash := "abc123def4567890abcdef1234567890abcdef1234567890abcdef1234567890"
	objDir := filepath.Join(repoDir, "objects", "ab", "c123def4567890abcdef1234567890abcdef1234567890abcdef1234567890")
	if err := os.MkdirAll(filepath.Dir(objDir), 0755); err != nil {
		t.Fatalf("Failed to create object dir: %v", err)
	}
	if err := os.WriteFile(objDir, []byte(treeContent), 0644); err != nil {
		t.Fatalf("Failed to write tree object: %v", err)
	}

	outputDir := filepath.Join(tmpDir, "rootfs")

	// Should fail due to invalid tree entry type
	err = CheckoutTree(repoDir, treeHash, outputDir)
	if err == nil {
		t.Error("CheckoutTree should fail for invalid tree entry type")
	}
}

func TestGetObjectContent(t *testing.T) {
	// Create a temp repo
	repoDir, err := os.MkdirTemp("", "ostree-repo-content-test")
	if err != nil {
		t.Fatalf("Failed to create repo dir: %v", err)
	}
	defer os.RemoveAll(repoDir)

	// Create various object types
	testCases := []struct {
		name        string
		hash        string
		content     []byte
		expectedLen int
		expected    string
	}{
		{
			name:        "raw content",
			hash:        "abc123rawcontent1234567890abcdef1234567890abcdef1234567890",
			content:     []byte("raw content"),
			expectedLen: len("raw content"),
			expected:    "raw content",
		},
		{
			name:        "zlib compressed",
			hash:        "abc123zlibcontent1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
			content:     compressZlib([]byte("compressed content")),
			expectedLen: len("compressed content"),
			expected:    "compressed content",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			objPath := GetObjectPath(tc.hash)
			fullPath := filepath.Join(repoDir, objPath)
			dir := filepath.Dir(fullPath)
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatalf("Failed to create object dir: %v", err)
			}
			if err := os.WriteFile(fullPath, tc.content, 0644); err != nil {
				t.Fatalf("Failed to write object: %v", err)
			}

			got, err := GetObjectContent(repoDir, tc.hash)
			if err != nil {
				t.Fatalf("GetObjectContent failed: %v", err)
			}
			if len(got) != tc.expectedLen {
				t.Errorf("GetObjectContent len = %d, want %d", len(got), tc.expectedLen)
			}
			if string(got) != tc.expected {
				t.Errorf("GetObjectContent = %q, want %q", string(got), tc.expected)
			}
		})
	}
}
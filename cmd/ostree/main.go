// Command bootc-qcow2-builder is a tool to convert bootc container images
// to QCOW2 disk images for CI environments.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bootc-qcow2-builder/cmd/ostree/filesystem"
	"github.com/bootc-qcow2-builder/cmd/ostree/parser"
)

const VERSION = "0.1.0-dev"

func main() {
	// Parse arguments manually to support both GNU and Go flag styles
	var verbose bool
	var showHelp bool
	var showVersion bool

	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-h", "--help":
			showHelp = true
		case "-v", "--verbose":
			verbose = true
		case "--ver", "--version":
			showVersion = true
		default:
			// Stop parsing flags, rest are positional args
			args = args[i:]
			break
		}
	}

	if showHelp {
		printUsage()
		os.Exit(0)
	}

	if showVersion {
		printVersion()
		os.Exit(0)
	}

	// Set up flag for verbose (used by flag package for help generation)
	flag.Usage = printUsage
	flag.BoolVar(&verbose, "verbose", false, "enable verbose output")
	flag.BoolVar(&verbose, "v", false, "enable verbose output")
	flag.Parse()

	// Remaining args after flag parsing
	positionalArgs := flag.Args()
	if len(positionalArgs) < 2 {
		fmt.Fprintln(os.Stderr, "Error: missing required arguments")
		printUsage()
		os.Exit(1)
	}

	imageRef := positionalArgs[0]
	outputPath := positionalArgs[1]

	if verbose {
		fmt.Fprintf(os.Stderr, "Processing image: %s\n", imageRef)
		fmt.Fprintf(os.Stderr, "Output: %s\n", outputPath)
	}

	// Extract the OSTree repository from the container image
	repoData, err := extractOSTreeRepo(imageRef)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error extracting OSTree repo: %v\n", err)
		os.Exit(1)
	}

	// Parse the OSTree commit
	commit, err := parser.ParseCommit(repoData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing OSTree commit: %v\n", err)
		os.Exit(1)
	}

	// Build the QCOW2 image
	if err := buildQCOW2(commit, outputPath); err != nil {
		fmt.Fprintf(os.Stderr, "Error building QCOW2: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Successfully created: %s\n", outputPath)
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `Usage: %s [OPTIONS] <image-reference> <output-qcow2>

Convert bootc container images to QCOW2 disk images.

Arguments:
  image-reference    OCI image reference (e.g., docker://ghcr.io/org/image:latest)
  output-qcow2       Path for output QCOW2 file

Options:
  -h, --help     Show this help message
  --ver          Show version information
  -v, --verbose  Enable verbose output

Examples:
  %s docker://ghcr.io/fedora/fedora-minimal-bootc:latest image.qcow2
  %s oci://./bootc-image image.qcow2

Requirements:
  - Pure Go (no ostree binary required)

Output:
  Creates a QCOW2 disk image with:
  - GPT partition table
  - Single ext4 partition with the booted OS
  - Auto-sized to content
`, os.Args[0], os.Args[0], os.Args[0])
}

func printVersion() {
	fmt.Fprintf(os.Stderr, "bootc-qcow2-builder %s\n", VERSION)
}

// sanitizeFilename replaces characters that are invalid in filenames
func sanitizeFilename(s string) string {
	return strings.NewReplacer("/", "-", ":", "-").Replace(s)
}

// extractOSTreeRepo extracts the OSTree repository from a container image.
func extractOSTreeRepo(imageRef string) ([]byte, error) {
	// Check for OCI directory format
	if strings.HasPrefix(imageRef, "oci://") {
		ociPath := strings.TrimPrefix(imageRef, "oci://")
		return extractFromOCIDirectory(ociPath)
	}

	// Check for docker archive
	if strings.HasPrefix(imageRef, "docker://") {
		imageRef = strings.TrimPrefix(imageRef, "docker://")
	}

	// Try to use container tool if available
	if podmanPath, err := exec.LookPath("podman"); err == nil {
		return extractViaPodman(imageRef, podmanPath)
	}
	if dockerPath, err := exec.LookPath("docker"); err == nil {
		return extractViaDocker(imageRef, dockerPath)
	}

	// Fallback: assume local OCI layout directory
	if _, err := os.Stat(imageRef); err == nil {
		return extractFromOCIDirectory(imageRef)
	}

	return nil, fmt.Errorf("no container tool available and image not found locally")
}

// extractFromOCIDirectory extracts OSTree data from an OCI image directory layout.
func extractFromOCIDirectory(path string) ([]byte, error) {
	// In a real implementation, this would:
	// 1. Parse the OCI manifest to find the layers
	// 2. Extract the OSTree repository from the layers
	return nil, fmt.Errorf("OCI directory extraction not yet implemented")
}

// extractViaPodman extracts an image using podman.
func extractViaPodman(imageRef, podmanPath string) ([]byte, error) {
	// Use podman to save the image to a tar archive
	tmpFile := filepath.Join(os.TempDir(), "bootc-extract-"+sanitizeFilename(imageRef)+".tar")
	defer os.Remove(tmpFile)

	cmd := exec.Command(podmanPath, "save", "-o", tmpFile, imageRef)
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to save image with podman: %w", err)
	}

	// Read the tarball and extract OSTree data
	return extractOSTreeFromTarball(tmpFile)
}

// extractViaDocker extracts an image using docker.
func extractViaDocker(imageRef, dockerPath string) ([]byte, error) {
	// Use docker to save the image to a tar archive
	tmpFile := filepath.Join(os.TempDir(), "bootc-extract-"+sanitizeFilename(imageRef)+".tar")
	defer os.Remove(tmpFile)

	cmd := exec.Command(dockerPath, "save", "-o", tmpFile, imageRef)
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to save image with docker: %w", err)
	}

	// Read the tarball and extract OSTree data
	return extractOSTreeFromTarball(tmpFile)
}

// extractOSTreeFromTarball extracts OSTree repository data from a tarball.
func extractOSTreeFromTarball(tarball string) ([]byte, error) {
	// This is a simplified implementation
	// A full implementation would:
	// 1. Parse the tar archive
	// 2. Find the OSTree repository layer
	// 3. Extract commit data
	return nil, fmt.Errorf("tarball extraction not fully implemented")
}

// buildQCOW2 creates a QCOW2 disk image from an OSTree commit.
func buildQCOW2(commit *parser.Commit, outputPath string) error {
	// Calculate the approximate size needed
	size := int64(50 * 1024 * 1024) // Start with 50MB

	// Create a QCOW2 builder
	builder := filesystem.NewQCOW2Builder(
		filesystem.WithFilesystem(filesystem.FilesystemTypeEXT4),
		filesystem.WithSize(size),
		filesystem.WithAutoSize(true),
	)

	// Parse the tree from the commit
	// The commit contains the root directory structure with files and metadata
	tree, err := parser.ParseTree([]byte(commit.Tree))
	if err != nil {
		return fmt.Errorf("failed to parse tree: %w", err)
	}

	// Convert tree to file entries for the QCOW2 builder
	files := treeToFiles(tree)

	// Build the image
	output, err := builder.BuildImage(files, "")
	if err != nil {
		return fmt.Errorf("failed to build image: %w", err)
	}

	// Write to output file
	if err := os.WriteFile(outputPath, output, 0644); err != nil {
		return fmt.Errorf("failed to write output file: %w", err)
	}

	return nil
}

// treeToFiles converts an OSTree tree to a map of file entries.
func treeToFiles(tree []parser.DirEntry) map[string]*filesystem.FileEntry {
	files := make(map[string]*filesystem.FileEntry)

	if tree == nil {
		return files
	}

	for _, entry := range tree {
		fullPath := entry.Name
		if !strings.HasPrefix(fullPath, "/") {
			fullPath = "/" + fullPath
		}

		switch entry.Type {
		case parser.ObjectTypeFile:
			// File entries have a hash that references the file content
			// In a full implementation, we would load the content from the repo
			files[fullPath] = &filesystem.FileEntry{
				Data: []byte{}, // Will be populated in full implementation
				Mode: entry.Mode,
			}
		case parser.ObjectTypeDir:
			// Directory entries are handled implicitly by file paths
			// No need to explicitly create directories
		case parser.ObjectTypeSymlink:
			// Symlink entries have the target in the Link field
			files[fullPath] = &filesystem.FileEntry{
				SymlinkTarget: entry.Link,
				Mode:            0777, // Symlinks have mode 0777
			}
		case parser.ObjectTypeHardlink:
			// Hardlinks are skipped in this simplified implementation
			// A full implementation would track inode mappings
		}
	}

	return files
}
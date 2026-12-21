package pipeline

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bootc-qcow2-builder/internal/cleanup"
	"github.com/bootc-qcow2-builder/internal/disk"

	"github.com/diskfs/go-diskfs"
	"github.com/diskfs/go-diskfs/partition/gpt"
)

// rootPartitionType returns the GPT type GUID for the root partition of
// an image of the given architecture. arch is the OCI config
// architecture ("amd64", "arm64", ...); when it is empty, the kernel
// version suffix decides — the same fallback signal blsOptions uses.
// The type must describe the image, never the build host: an amd64
// image built on an arm64 host still gets the x86-64 root GUID.
// Architectures without a root GUID keep the generic Linux filesystem
// type, which every tool accepts.
func rootPartitionType(arch, kver string) gpt.Type {
	if arch == "" {
		if strings.HasSuffix(kver, ".x86_64") {
			arch = "amd64"
		} else if strings.HasSuffix(kver, ".aarch64") {
			arch = "arm64"
		}
	}
	switch arch {
	case "amd64":
		return gpt.LinuxRootX86_64
	case "arm64", "aarch64":
		return gpt.LinuxRootArm64
	default:
		return gpt.LinuxFilesystem
	}
}

// assembleDisk creates the raw GPT disk image at rawPath containing the ESP
// and the root disk. rootType is the root partition's GPT type GUID (see
// rootPartitionType).
func assembleDisk(rawPath, espPath, rootPath string, diskGiB int64, rootType gpt.Type, verbose bool, w io.Writer) error {
	logf := func(format string, args ...interface{}) {
		if verbose {
			fmt.Fprintf(w, format+"\n", args...)
		}
	}

	espInfo, err := os.Stat(espPath)
	if err != nil {
		return fmt.Errorf("ESP image %s: %w", espPath, err)
	}
	if espInfo.Size() != int64(espSectorsBytes) {
		return fmt.Errorf("ESP image %s has size %d, want %d", espPath, espInfo.Size(), espSectorsBytes)
	}
	rootInfo, err := os.Stat(rootPath)
	if err != nil {
		return fmt.Errorf("root image %s: %w", rootPath, err)
	}

	total := diskGiB * 1024 * 1024 * 1024
	expectedRoot := total - int64(espOffsetSectors)*512 - int64(espSectorsBytes) - int64(gptBackupSectors)*512
	if rootInfo.Size() > expectedRoot {
		return fmt.Errorf("root image %s has size %d, larger than expected %d", rootPath, rootInfo.Size(), expectedRoot)
	}
	if rootInfo.Size() < expectedRoot {
		// mke2fs rounds the filesystem down to whole blocks/clusters; pad
		// the image to the exact partition size with zeros so the GPT
		// partition and the filesystem agree.
		f, err := os.OpenFile(rootPath, os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		if err := f.Truncate(expectedRoot); err != nil {
			f.Close()
			return fmt.Errorf("pad root image to %d: %w", expectedRoot, err)
		}
		if err := f.Close(); err != nil {
			return err
		}
	}

	// Create the raw disk with a GPT partition table.
	logf("creating GPT disk %s (ESP %d MiB, root %d MiB)", rawPath, espSectorsBytes/1024/1024, expectedRoot/1024/1024)
	d, err := diskfs.Create(rawPath, total, diskfs.SectorSizeDefault)
	if err != nil {
		return fmt.Errorf("create disk: %w", err)
	}

	espGUID, err := randomUUID()
	if err != nil {
		return err
	}
	rootGUID, err := randomUUID()
	if err != nil {
		return err
	}

	partitions := []*gpt.Partition{
		{
			Index: 1,
			Start: espOffsetSectors,
			Size:  espSectorsBytes,
			Type:  gpt.EFISystemPartition,
			GUID:  espGUID,
			Name:  "EFI System Partition",
		},
		{
			Index: 2,
			Start: rootStartSector,
			Size:  uint64(expectedRoot),
			Type:  rootType,
			GUID:  rootGUID,
			Name:  "root",
		},
	}
	table := &gpt.Table{
		LogicalSectorSize:  512,
		PhysicalSectorSize: 512,
		Partitions:         partitions,
	}
	if err := d.Partition(table); err != nil {
		return fmt.Errorf("write GPT: %w", err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("close disk: %w", err)
	}
	// The protective MBR is required for the firmware to classify this disk
	// as GPT (some EDK2 builds refuse to boot a GPT disk without it).
	if err := writeProtectiveMBR(rawPath, uint64(total/512)); err != nil {
		return fmt.Errorf("write protective MBR: %w", err)
	}

	// Write the partition contents.
	f, err := os.OpenFile(rawPath, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := copyAt(f, espPath, int64(espOffsetSectors)*512); err != nil {
		return fmt.Errorf("write ESP at offset: %w", err)
	}
	if err := copyAt(f, rootPath, int64(rootStartSector)*512); err != nil {
		return fmt.Errorf("write root filesystem at offset: %w", err)
	}
	return nil
}

// writeProtectiveMBR writes a standard GPT protective MBR at sector 0:
// a single partition entry of type 0xEE covering the whole disk plus the
// 0x55AA boot signature.
func writeProtectiveMBR(rawPath string, totalSectors uint64) error {
	f, err := os.OpenFile(rawPath, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	mbr := make([]byte, 512)
	size := totalSectors - 1
	if size > 0xFFFFFFFF {
		size = 0xFFFFFFFF
	}
	part := []byte{
		0x00,             // status
		0x00, 0x02, 0x00, // CHS first (sector 2, head 0, cylinder 0)
		0xEE,             // type: GPT protective
		0xFF, 0xFF, 0xFF, // CHS last (max)
	}
	part = append(part, byte(1), byte(0), byte(0), byte(0)) // LBA start
	part = append(part, byte(size), byte(size>>8), byte(size>>16), byte(size>>24))
	copy(mbr[446:462], part)
	mbr[510] = 0x55
	mbr[511] = 0xAA
	if _, err := f.WriteAt(mbr, 0); err != nil {
		return err
	}
	return nil
}

func copyAt(dst *os.File, srcPath string, offset int64) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	_, err = src.Seek(0, io.SeekStart)
	if err != nil {
		return err
	}
	buf := make([]byte, 4*1024*1024)
	off := offset
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.WriteAt(buf[:n], off); werr != nil {
				return werr
			}
			off += int64(n)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// convertToQCOW2 converts the raw disk at rawPath to a sparse qcow2 at
// outputPath. The conversion is atomic: it streams into a temporary file
// next to outputPath (the same directory, so the final rename cannot
// cross a filesystem) and moves it into place as the last step. A
// failure — or a signal, through internal/cleanup — leaves a
// pre-existing outputPath untouched and removes the partial temporary
// file; no truncated qcow2 ever appears at the destination.
func convertToQCOW2(rawPath, outputPath string, virtualSize int64, verbose bool, w io.Writer) error {
	rawFile, err := os.Open(rawPath)
	if err != nil {
		return err
	}
	defer rawFile.Close()

	tmp, err := os.CreateTemp(filepath.Dir(outputPath), ".bootc-qcow2-*")
	if err != nil {
		return fmt.Errorf("create temporary output next to %s: %w", outputPath, err)
	}
	tmpPath := tmp.Name()
	// A signal skips every defer; the registry removes the partial file.
	cleanup.Register(tmpPath)
	defer func() {
		tmp.Close()
		_ = os.Remove(tmpPath) // gone already after a successful rename
		cleanup.Unregister(tmpPath)
	}()

	if err := disk.ConvertRawToQCOW2(tmp, rawFile, virtualSize, disk.QCOW2DefaultBits); err != nil {
		return err
	}
	// CreateTemp uses 0600; the previous writer produced 0644.
	if err := tmp.Chmod(0o644); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outputPath); err != nil {
		return fmt.Errorf("move qcow2 into place: %w", err)
	}
	return nil
}

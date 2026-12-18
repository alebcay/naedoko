package esp

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// espGrubCfg is the shim fallback configuration installed at
// /EFI/fedora/grub.cfg. It locates the root filesystem via the UUID of the
// root partition (written into bootuuid.cfg by the build) and chainloads the
// GRUB configuration in /boot/grub2.
const espGrubCfg = `if [ -e (md/md-boot) ]; then
  set prefix=md/md-boot
else
  if [ -f ${config_directory}/bootuuid.cfg ]; then
    source ${config_directory}/bootuuid.cfg
  fi
  if [ -n "${BOOT_UUID}" ]; then
    search --fs-uuid "${BOOT_UUID}" --set prefix --no-floppy
  else
    search --label boot --set prefix --no-floppy
  fi
fi
if [ -d ($prefix)/grub2 ]; then
  set prefix=($prefix)/grub2
  configfile $prefix/grub.cfg
else
  set prefix=($prefix)/boot/grub2
  configfile $prefix/grub.cfg
fi

`

// BuildESP creates a FAT32 image at espPath with the shim/GRUB2 EFI
// payloads from the map efiFiles (keys are paths relative to the FAT root,
// e.g. "EFI/BOOT/BOOTAA64.EFI"; the caller collects them from the staged
// image tree) plus the generated shim configuration files.
func BuildESP(espPath string, efiFiles map[string][]byte, hiddenSectors uint32, rootUUID string, verbose bool, w io.Writer) error {
	logf := func(format string, args ...interface{}) {
		if verbose {
			fmt.Fprintf(w, format+"\n", args...)
		}
	}

	files := make(map[string][]byte, len(efiFiles)+2)
	for k, v := range efiFiles {
		files[k] = v
	}

	// Sanity check: we need a shim and a GRUB EFI binary.
	if findFile(files, "EFI/BOOT/BOOT") == "" {
		return fmt.Errorf("image has no EFI/BOOT/BOOT*.EFI shim binary")
	}
	if findFile(files, "EFI/fedora/grub") == "" {
		return fmt.Errorf("image has no EFI/fedora/grub*.efi binary")
	}

	// Generated shim configuration.
	files["EFI/fedora/grub.cfg"] = []byte(espGrubCfg)
	files["EFI/fedora/bootuuid.cfg"] = []byte(fmt.Sprintf("set BOOT_UUID=%q\n", rootUUID))

	logf("ESP: %d files (root UUID %s)", len(files), rootUUID)
	for k := range files {
		logf("  %s", k)
	}

	return WriteFAT32Image(espPath, 512*1024*1024, hiddenSectors, files)
}

// findFile returns the first path in files with the given prefix, or "".
func findFile(files map[string][]byte, prefix string) string {
	var matches []string
	for k := range files {
		if strings.HasPrefix(k, prefix) {
			matches = append(matches, k)
		}
	}
	sort.Strings(matches)
	if len(matches) == 0 {
		return ""
	}
	return matches[0]
}

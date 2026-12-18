// Offline bootable builds are implemented in offline_build.go. This file
// holds the shared disk-layout constants and the random UUID helper used by
// the GPT assembly.
package pipeline

import (
	"crypto/rand"
	"fmt"
)

const (
	espOffsetSectors = uint64(2048)                    // 1 MiB
	espSectors       = uint64(512 * 1024 * 1024 / 512) // 512 MiB ESP
	espSectorsBytes  = espSectors * 512
	gptBackupSectors = uint64(33) // backup GPT at the disk end
	rootStartSector  = espOffsetSectors + espSectors
)

// randomUUID returns a random RFC 4122 version 4 UUID.
func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

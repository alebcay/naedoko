package ostree

import (
	"fmt"
	"time"
)

// SelectCommit picks the newest commit in the store by timestamp.
func SelectCommit(store *ObjectStore) (string, error) {
	if len(store.Commits) == 0 {
		return "", fmt.Errorf("no .commit objects found in image; is this a bootc/ostree image?")
	}
	bestHash := ""
	var bestTime time.Time
	for hash, entry := range store.Commits {
		content, err := DecompressObject(entry.Content)
		if err != nil {
			return "", fmt.Errorf("decompress commit %s: %w", hash, err)
		}
		info, err := ParseCommitReal(content)
		if err != nil {
			return "", fmt.Errorf("parse commit %s: %w", hash, err)
		}
		if bestHash == "" || info.Timestamp.After(bestTime) || (info.Timestamp.Equal(bestTime) && hash < bestHash) {
			bestHash, bestTime = hash, info.Timestamp
		}
	}
	return bestHash, nil
}

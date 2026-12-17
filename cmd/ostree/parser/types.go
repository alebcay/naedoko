// Package parser provides OSTree repository parsing capabilities.
package parser

import (
	"strings"
	"time"
)

// ObjectType represents the type of an OSTree object.
type ObjectType string

const (
	// ObjectTypeCommit represents a commit object.
	ObjectTypeCommit ObjectType = "commit"
	// ObjectTypeDir represents a directory tree object.
	ObjectTypeDir ObjectType = "directory"
	// ObjectTypeFile represents a file object.
	ObjectTypeFile ObjectType = "file"
	// ObjectTypeSymlink represents a symlink object.
	ObjectTypeSymlink ObjectType = "symlink"
	// ObjectTypeHardlink represents a hardlink object.
	ObjectTypeHardlink ObjectType = "hardlink"
)

// Object represents an OSTree stored object.
type Object struct {
	Type    ObjectType
	Content []byte // Raw content (may be compressed)
	Hash    string // Object hash (SHA256)
	Mode    uint32 // Unix file mode
}

// Commit represents an OSTree commit object.
type Commit struct {
	ID      string
	Parent  []string
	Tree    string
	Author  Author
	Date    time.Time
	Message string
}

// Author represents the author/commit metadata.
type Author struct {
	Name  string
	Email string
}

// DirEntry represents an entry in a directory tree object.
type DirEntry struct {
	Name string
	Mode uint32
	Hash string
	Type ObjectType
	Link string // For symlinks: the target path
}

// Repository represents an OSTree repository.
type Repository struct {
	Path string
}

// RepoConfig represents the repository configuration.
type RepoConfig struct {
	Version int
	Mode    string
}

// GetObjectPath returns the path where an object should be stored.
// OSTree stores objects at: objects/<first-2-chars>/<remaining-chars>
func GetObjectPath(hash string) string {
	if len(hash) < 3 {
		return ""
	}
	return "objects/" + hash[:2] + "/" + hash[2:]
}

// ParseCommit parses commit content from raw bytes.
// Format:
//
//	commit <tree-hash>
//
//	timestamp <unix> <tz-offset>
//	author <name> <email> <timestamp>
//	committer <name> <email> <timestamp>
//
//	<commit message>
//
//	tree <hash>
//	parent <hash> (optional, multiple allowed)
func ParseCommit(content []byte) (*Commit, error) {
	lines := strings.Split(string(content), "\n")

	var commit Commit
	var messageLines []string
	state := "header" // or "message" or "trailer"

	for _, line := range lines {
		switch state {
		case "header":
			// Skip commit hash line
			if strings.HasPrefix(line, "commit ") {
				continue
			}

			// Skip timestamp, author, committer lines (metadata before message)
			if strings.HasPrefix(line, "timestamp ") {
				commit.Date = parseTimestamp(line)
				continue
			}
			if strings.HasPrefix(line, "committer ") {
				continue
			}

			// Parse author line
			if strings.HasPrefix(line, "author ") {
				commit.Author = parseAuthorLine(strings.TrimPrefix(line, "author "))
				continue
			}

			// Empty line signals start of message
			if line == "" {
				state = "message"
				continue
			}

		case "message":
			// Check for tree/parent lines (end of message section)
			if strings.HasPrefix(line, "tree ") {
				commit.Tree = strings.TrimPrefix(line, "tree ")
				state = "trailer"
				continue
			}
			if strings.HasPrefix(line, "parent ") {
				commit.Parent = append(commit.Parent, strings.TrimPrefix(line, "parent "))
				continue
			}

			// Empty line after message ends the message section
			if line == "" {
				state = "trailer"
				continue
			}

			// Collect message lines
			messageLines = append(messageLines, line)

		case "trailer":
			// Process tree and parent in trailer
			if strings.HasPrefix(line, "tree ") {
				commit.Tree = strings.TrimPrefix(line, "tree ")
			} else if strings.HasPrefix(line, "parent ") {
				commit.Parent = append(commit.Parent, strings.TrimPrefix(line, "parent "))
			}
		}
	}

	commit.Message = strings.Join(messageLines, "\n")
	commit.ID = "" // Will be set after hash calculation

	return &commit, nil
}

// ParseAuthorLine parses an author line from a commit.
func parseAuthorLine(line string) Author {
	// Format: name <email> <timestamp>
	// Find the email in angle brackets
	start := strings.Index(line, "<")
	end := strings.Index(line, ">")

	if start == -1 || end == -1 || end <= start {
		return Author{Name: line, Email: ""}
	}

	name := strings.TrimSpace(line[:start])
	email := line[start+1 : end]

	// Parse the remaining part (timestamp) for the Author struct if needed
	// The Author struct stores the timestamp separately on the Commit

	return Author{Name: name, Email: email}
}

// parseTimestamp parses a timestamp line from a commit.
// Format: timestamp <unix-seconds> <tz-offset-hours>
func parseTimestamp(line string) time.Time {
	parts := strings.Fields(strings.TrimPrefix(line, "timestamp "))
	if len(parts) < 2 {
		return time.Time{}
	}

	// Parse Unix timestamp (seconds since epoch)
	// We use strconv to parse the integer safely
	var unixSec int64
	for _, c := range parts[0] {
		if c >= '0' && c <= '9' {
			unixSec = unixSec*10 + int64(c-'0')
		}
	}

	return time.Unix(unixSec, 0).UTC()
}
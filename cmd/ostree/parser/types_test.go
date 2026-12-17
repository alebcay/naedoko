// Package parser provides OSTree repository parsing capabilities.
package parser

import (
	"strings"
	"testing"
)

func TestParseCommit(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expectTree  string
		expectParentCount int
		wantErr     bool
	}{
		{
			name: "basic commit with tree and parent",
			input: `commit 0000000000000000000000000000000000000000000000000000000000000000
timestamp 1700000000 0
author Test User <test@example.com> 1700000000
committer Test User <test@example.com> 1700000000

Initial commit

tree abc123def456
parent def456abc123
`,
			expectTree:        "abc123def456",
			expectParentCount: 1,
			wantErr:           false,
		},
		{
			name: "commit with multiple parents",
			input: `commit 0000000000000000000000000000000000000000000000000000000000000000
author Test User <test@example.com> 1700000000
committer Test User <test@example.com> 1700000000

Merge commit

tree abc123def456
parent def456abc123
parent fedcba987654
`,
			expectTree:        "abc123def456",
			expectParentCount: 2,
			wantErr:           false,
		},
		{
			name: "commit without parent (initial)",
			input: `commit 0000000000000000000000000000000000000000000000000000000000000000
author Test User <test@example.com> 1700000000
committer Test User <test@example.com> 1700000000

Initial commit

tree abc123def456
`,
			expectTree:        "abc123def456",
			expectParentCount: 0,
			wantErr:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseCommit([]byte(tt.input))
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseCommit() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got == nil {
				t.Fatal("ParseCommit() returned nil")
			}

			if got.Tree != tt.expectTree {
				t.Errorf("Tree = %q, want %q", got.Tree, tt.expectTree)
			}
			if len(got.Parent) != tt.expectParentCount {
				t.Errorf("Parent len = %d, want %d", len(got.Parent), tt.expectParentCount)
			}
			if got.Message == "" && tt.expectParentCount == 0 {
				t.Error("Message should not be empty for test case with message")
			}
		})
	}
}

func TestParseAuthorLine(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected Author
	}{
		{
			name:     "with email",
			input:    "Test User <test@example.com>",
			expected: Author{Name: "Test User", Email: "test@example.com"},
		},
		{
			name:     "with email and extra spaces",
			input:    "Test User  <test@example.com>  ",
			expected: Author{Name: "Test User", Email: "test@example.com"},
		},
		{
			name:     "without email",
			input:    "Test User",
			expected: Author{Name: "Test User", Email: ""},
		},
		{
			name:     "empty",
			input:    "",
			expected: Author{Name: "", Email: ""},
		},
		{
			name:     "email only",
			input:    "<test@example.com>",
			expected: Author{Name: "", Email: "test@example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseAuthorLine(tt.input)
			if got != tt.expected {
				t.Errorf("parseAuthorLine(%q) = %+v, want %+v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestGetObjectPath(t *testing.T) {
	tests := []struct {
		name     string
		hash     string
		expected string
	}{
		{
			name:     "standard SHA256",
			hash:     "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
			expected: "objects/ab/cdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
		},
		{
			name:     "short hash",
			hash:     "abc",
			expected: "objects/ab/c",
		},
		{
			name:     "too short",
			hash:     "ab",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GetObjectPath(tt.hash)
			if got != tt.expected {
				t.Errorf("GetObjectPath(%q) = %q, want %q", tt.hash, got, tt.expected)
			}
		})
	}
}

func TestParseCommitTimestamps(t *testing.T) {
	// Test that the commit format handles timestamps and author lines correctly
	input := `commit abc123
timestamp 1700000000 0
author Test User <test@example.com> 1700000000
committer Test User <test@example.com> 1700000000

Test message

tree def456
`
	commit, err := ParseCommit([]byte(input))
	if err != nil {
		t.Fatalf("ParseCommit() error = %v", err)
	}
	// Verify tree hash is parsed
	if commit.Tree != "def456" {
		t.Errorf("Tree = %q, want %q", commit.Tree, "def456")
	}
	// Verify message is parsed
	if !strings.Contains(commit.Message, "Test message") {
		t.Errorf("Message = %q, should contain 'Test message'", commit.Message)
	}
}

func TestParseCommitWithNewlinesInMessage(t *testing.T) {
	// Test commit with multi-line message
	input := `commit abc123
author Test <test@example.com> 1700000000
committer Test <test@example.com> 1700000000

First line
Second line

end

tree def456
`
	commit, err := ParseCommit([]byte(input))
	if err != nil {
		t.Fatalf("ParseCommit() error = %v", err)
	}
	// The message should preserve line breaks up to the trailing empty line
	// (Note: the message stops at the first empty line in our simple implementation)
	if !strings.Contains(commit.Message, "First line") {
		t.Errorf("Message should contain 'First line', got %q", commit.Message)
	}
}

func TestParseCommitNoTree(t *testing.T) {
	// Test commit without tree (edge case)
	input := `commit abc123
author Test <test@example.com> 1700000000
committer Test <test@example.com> 1700000000

Just a message

`
	commit, err := ParseCommit([]byte(input))
	if err != nil {
		t.Fatalf("ParseCommit() error = %v", err)
	}
	if commit.Tree != "" {
		t.Errorf("Tree should be empty, got %q", commit.Tree)
	}
}
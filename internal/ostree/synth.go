package ostree

// Phase 8c: OSTree object synthesis. A labeled stage.Tree (flattened
// container filesystem + SELinux contexts from Phase 8a/8b) becomes a
// complete bare-split-xattrs repository: .file, .file-xattrs-link,
// .dirmeta, .dirtree and .commit objects, the refs/heads/default ref
// and the repository config.
//
// All encoders are byte-exact against libostree (verified against the
// GLib golden fixtures and every object of the real Fedora bootc
// reference repository), and the synthesis is deterministic: the same
// tree produces the same commit checksum.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/bootc-qcow2-builder/internal/stage"
)

// SynthFileChecksum computes the .file object name: the SHA-256 of the
// length-prefixed file header variant followed by the content
// (mirrors libostree's _ostree_file_header_new +
// variant_to_lenprefixed_buffer + ostree_checksum_file_from_input).
//
// mode includes the file type bits (S_IFREG/S_IFLNK); symlinkTarget is
// the link target for symlinks ("" for regular files); content is the
// file payload (nil/empty for symlinks). xattrs carry verbatim values
// (SELinux values include their trailing NUL) and are part of the
// checksum, so two files that differ only in labels are distinct
// objects — which is what keeps the per-file xattrs links honest.
func SynthFileChecksum(uid, gid uint32, mode uint32, symlinkTarget string, xattrs map[string][]byte, content []byte) string {
	h := sha256.New()
	h.Write(synthFileHeader(uid, gid, mode, symlinkTarget, xattrs))
	if len(content) > 0 {
		h.Write(content)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// synthFileHeader builds the hash-input header: a 4-byte big-endian
// size, 4 zero padding bytes, then the "(uuuus@a(ayay))" variant with
// big-endian uid/gid/mode, zero rdev, the symlink target and the
// sorted xattrs array.
func synthFileHeader(uid, gid uint32, mode uint32, symlinkTarget string, xattrs map[string][]byte) []byte {
	body := make([]byte, 0, 64)
	body = gvAppendBE32(body, uid)
	body = gvAppendBE32(body, gid)
	body = gvAppendBE32(body, mode)
	body = gvAppendBE32(body, 0) // rdev, always zero
	strEnd := 0
	if symlinkTarget != "" {
		body = gvPad(body, 4)
		body = append(body, gvString(symlinkTarget)...)
		strEnd = len(body)
	} else {
		// Empty string at offset 16 (already 4-aligned); its end
		// includes the NUL terminator.
		body = append(body, 0)
		strEnd = len(body)
	}
	body = gvAppendXattrsArray(body, xattrs)
	offSize := gvOffsetSize(len(body), 1)
	body = gvAppendOffset(body, strEnd, offSize)

	out := make([]byte, 8, 8+len(body))
	binarySize := uint32(len(body))
	out[0] = byte(binarySize >> 24)
	out[1] = byte(binarySize >> 16)
	out[2] = byte(binarySize >> 8)
	out[3] = byte(binarySize)
	// out[4:8] stay zero (alignment padding).
	return append(out, body...)
}

// SynthXattrsLink serializes a .file-xattrs-link object: an a(ayay)
// GVariant with the file's xattrs, sorted by name. The object's NAME
// is the owning .file checksum (bare-split-xattrs convention).
func SynthXattrsLink(xattrs map[string][]byte) []byte {
	return gvAppendXattrsArray(nil, xattrs)
}

// SynthDirMeta serializes a .dirmeta object: "(uuu@a(ayay))" with
// big-endian uid/gid/mode (mode includes S_IFDIR) and the sorted
// xattrs. The object name is the SHA-256 of the bytes.
func SynthDirMeta(uid, gid uint32, mode uint32, xattrs map[string][]byte) []byte {
	body := make([]byte, 0, 16+len(xattrs)*8)
	body = gvAppendBE32(body, uid)
	body = gvAppendBE32(body, gid)
	body = gvAppendBE32(body, mode)
	body = gvAppendXattrsArray(body, xattrs)
	return body
}

// SynthFileEntry is one file (or symlink) in a dirtree.
type SynthFileEntry struct {
	Name     string
	Checksum string // 64-hex .file object checksum
}

// SynthDirEntry is one subdirectory in a dirtree.
type SynthDirEntry struct {
	Name         string
	TreeChecksum string
	MetaChecksum string
}

// SynthDirTree serializes a .dirtree object. Entries are written in
// the order given (libostree writes insertion order; SynthesizeRepo
// sorts its children for determinism). The object name is the SHA-256
// of the bytes.
func SynthDirTree(files []SynthFileEntry, dirs []SynthDirEntry) []byte {
	filesData := gvFileEntries(files)
	dirsData := gvDirEntries(dirs)

	body := append([]byte{}, filesData...)
	filesEnd := len(body)
	body = append(body, dirsData...)
	// Tuple offset table: the files array is a variable non-last
	// member; its slot is the LAST byte.
	offSize := gvOffsetSize(len(body), 1)
	body = gvAppendOffset(body, filesEnd, offSize)
	return body
}

// SynthMetaEntry is one a{sv} commit-metadata entry. Entries are
// written in the order given (insertion order, like libostree).
type SynthMetaEntry struct {
	Key   string
	Value SynthMetaValue
}

// SynthMetaValue is a commit-metadata value. Type is "s" (string),
// "b" (boolean), "t" (big-endian uint64) or "ay" (byte array).
type SynthMetaValue struct {
	Type  string
	Str   string
	Bool  bool
	U64   uint64
	Bytes []byte
}

// SynthRelatedEntry is one related-object ref in a commit.
type SynthRelatedEntry struct {
	Key      string
	Checksum string
}

// SynthCommitInput describes a .commit object.
type SynthCommitInput struct {
	Metadata     []SynthMetaEntry
	Parent       string // 64-hex parent commit, or "" for a root commit
	Related      []SynthRelatedEntry
	Subject      string
	Body         string
	Timestamp    uint64
	TreeChecksum string
	MetaChecksum string
}

// SynthCommit serializes a .commit object: "(a{sv}aya(say)sstayay)".
// Members pack back to back except the timestamp (8-aligned); the six
// tuple slots are written in reverse member order: meta start, tree
// start, body start, subject start, related start, parent start (the
// parent slot is the last byte). The object name is the SHA-256 of
// the bytes.
func SynthCommit(in SynthCommitInput) ([]byte, error) {
	if len(in.TreeChecksum) != 64 || (in.MetaChecksum != "" && len(in.MetaChecksum) != 64) {
		return nil, fmt.Errorf("commit tree/meta checksums must be 64 hex chars")
	}
	if in.Parent != "" && len(in.Parent) != 64 {
		return nil, fmt.Errorf("commit parent must be 64 hex chars or empty")
	}
	metaData, err := gvMetadata(in.Metadata)
	if err != nil {
		return nil, err
	}

	var body []byte
	// m0: a{sv} (align 8; the first member starts at 0).
	body = append(body, metaData...)
	parentStart := len(body)
	// m1: parent ay (align 1, packs).
	body = gvAppendBytesArray(body, checksumBytes(in.Parent))
	relatedStart := len(body)
	// m2: related a(say) (align 1, packs).
	body = append(body, gvRelatedEntries(in.Related)...)
	subjectStart := len(body)
	// m3: subject s (align 1, packs).
	body = append(body, gvString(in.Subject)...)
	bodyStart := len(body)
	// m4: body s (align 1, packs).
	body = append(body, gvString(in.Body)...)
	bodyEnd := len(body)
	// m5: timestamp t — 8-aligned.
	for len(body)%8 != 0 {
		body = append(body, 0)
	}
	body = gvAppendBE64(body, in.Timestamp)
	// m6: root tree ay (align 1, packs).
	body = gvAppendBytesArray(body, checksumBytes(in.TreeChecksum))
	// m7: root dirmeta ay (align 1, packs; LAST member).
	metaStart := len(body)
	body = gvAppendBytesArray(body, checksumBytes(in.MetaChecksum))

	// Tuple offset table, reverse member order (slot 0 is the last
	// byte). Per the GVariant framing rules — verified byte-for-byte
	// against libostree's serialization — each offset names the END of
	// its member, before alignment padding:
	//   slot(0) = parent end (= related start),
	//   slot(1) = related end (= subject start),
	//   slot(2) = subject end (= body start),
	//   slot(3) = body end, before the 8-alignment padding,
	//   slot(4) = tree end (= meta start),
	//   slot(5) = meta end (= the body-region end).
	// Written descending: 5, 4, 3, 2, 1, 0.
	table := []int{metaStart, bodyEnd, bodyStart, subjectStart, relatedStart, parentStart}
	offSize := gvOffsetSize(len(body)+len(table), len(table))
	for _, start := range table {
		body = gvAppendOffset(body, start, offSize)
	}
	return body, nil
}

// gvAppendBytesArray appends an 'ay' member: raw bytes, no framing.
func gvAppendBytesArray(buf []byte, b []byte) []byte {
	return append(buf, b...)
}

// gvPad pads the buffer to the given alignment.
func gvPad(buf []byte, align int) []byte {
	if align <= 1 {
		return buf
	}
	for len(buf)%align != 0 {
		buf = append(buf, 0)
	}
	return buf
}

// SynthObject is one repository object.
type SynthObject struct {
	Name string // 64-hex checksum
	Type string // ".file", ".file-xattrs-link", ".dirtree", ".dirmeta", ".commit"
	Data []byte
	// For .file objects: the metadata the checkout inherits from the
	// object file (bare mode). Mode carries the permission bits.
	Mode          uint32
	UID, GID      int
	IsSymlink     bool
	SymlinkTarget string
	// HasMode distinguishes a .file with permission mode 0000 (real:
	// /etc/shadow) from a metadata object whose Mode was never set
	// (WriteRepo defaults those to 0644).
	HasMode bool
}

// SynthRepo is a synthesized repository.
type SynthRepo struct {
	Objects []*SynthObject
	Commit  string // root commit checksum
}

// SynthOptions tune the synthesized commit. The zero value is fine;
// Timestamp 0 and empty fields keep the commit deterministic.
type SynthOptions struct {
	Subject   string
	Body      string
	Timestamp uint64
	Metadata  []SynthMetaEntry
}

// SynthesizeRepo walks the tree and produces every OSTree object
// needed for a complete repository: one dirmeta+dirtree per directory,
// one .file per file/symlink (raw content or symlink), one
// .file-xattrs-link per file/symlink (even empty — the reference
// repositories carry one link per file), and a root commit.
func SynthesizeRepo(tree *stage.Tree, opts SynthOptions) (*SynthRepo, error) {
	if err := tree.Validate(); err != nil {
		return nil, fmt.Errorf("tree: %w", err)
	}
	// Children grouped by parent, sorted bytewise by path.
	children := map[string][]string{}
	for _, p := range tree.Paths() {
		if p == "/" {
			continue
		}
		parent := "/"
		if idx := strings.LastIndex(p, "/"); idx > 0 {
			parent = p[:idx]
		}
		children[parent] = append(children[parent], p)
	}
	for _, kids := range children {
		sort.Strings(kids)
	}

	repo := &SynthRepo{}
	seen := map[string]bool{}
	add := func(o *SynthObject) {
		key := o.Name + "|" + o.Type
		if seen[key] {
			return // content-addressed dedup (identical content, one object)
		}
		seen[key] = true
		repo.Objects = append(repo.Objects, o)
	}

	var synthDir func(path string) (string, string, error)
	synthDir = func(path string) (string, string, error) {
		node, _ := tree.Node(path)
		meta := SynthDirMeta(uint32(node.UID), uint32(node.GID), 0o40000|node.Mode, node.Xattrs)
		metaHash := hashHex(meta)
		add(&SynthObject{Name: metaHash, Type: ".dirmeta", Data: meta, Mode: node.Mode, UID: node.UID, GID: node.GID})

		var files []SynthFileEntry
		var dirs []SynthDirEntry
		for _, child := range children[path] {
			cn, _ := tree.Node(child)
			name := child[len(path):]
			if path != "/" {
				name = child[len(path)+1:]
			} else {
				name = child[1:]
			}
			switch cn.Type {
			case stage.TypeDirectory:
				ct, cm, err := synthDir(child)
				if err != nil {
					return "", "", err
				}
				dirs = append(dirs, SynthDirEntry{Name: name, TreeChecksum: ct, MetaChecksum: cm})
			case stage.TypeFile:
				csum := SynthFileChecksum(uint32(cn.UID), uint32(cn.GID), 0o100000|cn.Mode, "", cn.Xattrs, cn.Content)
				add(&SynthObject{Name: csum, Type: ".file", Data: cn.Content, Mode: cn.Mode, UID: cn.UID, GID: cn.GID, HasMode: true})
				add(&SynthObject{Name: csum, Type: ".file-xattrs-link", Data: SynthXattrsLink(cn.Xattrs)})
				files = append(files, SynthFileEntry{Name: name, Checksum: csum})
			case stage.TypeSymlink:
				csum := SynthFileChecksum(uint32(cn.UID), uint32(cn.GID), 0o120000|0o777, cn.Target, cn.Xattrs, nil)
				add(&SynthObject{Name: csum, Type: ".file", Data: nil, Mode: 0o777, UID: cn.UID, GID: cn.GID, IsSymlink: true, SymlinkTarget: cn.Target, HasMode: true})
				add(&SynthObject{Name: csum, Type: ".file-xattrs-link", Data: SynthXattrsLink(cn.Xattrs)})
				files = append(files, SynthFileEntry{Name: name, Checksum: csum})
			default:
				return "", "", fmt.Errorf("node %s has unsupported type", child)
			}
		}
		dt := SynthDirTree(files, dirs)
		treeHash := hashHex(dt)
		add(&SynthObject{Name: treeHash, Type: ".dirtree", Data: dt})
		return treeHash, metaHash, nil
	}

	treeHash, metaHash, err := synthDir("/")
	if err != nil {
		return nil, err
	}
	commitData, err := SynthCommit(SynthCommitInput{
		Metadata:     opts.Metadata,
		Subject:      opts.Subject,
		Body:         opts.Body,
		Timestamp:    opts.Timestamp,
		TreeChecksum: treeHash,
		MetaChecksum: metaHash,
	})
	if err != nil {
		return nil, err
	}
	commitHash := hashHex(commitData)
	add(&SynthObject{Name: commitHash, Type: ".commit", Data: commitData})
	repo.Commit = commitHash

	sort.Slice(repo.Objects, func(i, j int) bool {
		if repo.Objects[i].Name != repo.Objects[j].Name {
			return repo.Objects[i].Name < repo.Objects[j].Name
		}
		return repo.Objects[i].Type < repo.Objects[j].Type
	})
	return repo, nil
}

// WriteRepo writes the repository to a directory: objects/<xx>/<62>.<type>,
// refs/heads/default and the repository config. Files carry their mode;
// symlinks are written as symlinks. Ownership is NOT set (an
// unprivileged process cannot chown); the deployment pipeline carries
// uid/gid through its own image writers.
//
// The process umask is cleared while writing: on BSD/macOS the symlink
// mode inherits the umask (0755 with the default 022), and a symlink
// OSTree object must read back as 0777 — Linux always reports 0777, so
// this only matters on the development hosts. Regular files are
// chmod'ed explicitly and are unaffected.
func (r *SynthRepo) WriteRepo(dir string) error {
	oldUmask := syscall.Umask(0)
	defer syscall.Umask(oldUmask)
	for _, d := range []string{
		filepath.Join(dir, "refs", "heads"),
		filepath.Join(dir, "refs", "remotes"),
		filepath.Join(dir, "tmp"),
		filepath.Join(dir, "extensions"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	config := "[core]\nrepo_version=1\nmode=bare-split-xattrs\n"
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(config), 0o644); err != nil {
		return err
	}
	ref := []byte(r.Commit + "\n")
	if err := os.WriteFile(filepath.Join(dir, "refs", "heads", "default"), ref, 0o644); err != nil {
		return err
	}
	for _, o := range r.Objects {
		shard := filepath.Join(dir, "objects", o.Name[:2])
		if err := os.MkdirAll(shard, 0o755); err != nil {
			return err
		}
		path := filepath.Join(shard, o.Name[2:]+o.Type)
		if o.IsSymlink {
			_ = os.Remove(path)
			if err := os.Symlink(o.SymlinkTarget, path); err != nil {
				return err
			}
			continue
		}
		mode := o.Mode
		if !o.HasMode && mode == 0 {
			mode = 0o644 // metadata objects (.dirtree/.dirmeta/.commit/.file-xattrs-link)
		}
		if err := os.WriteFile(path, o.Data, goFileMode(mode)); err != nil {
			return err
		}
		if err := os.Chmod(path, goFileMode(mode)); err != nil {
			return err
		}
	}
	return nil
}

// goFileMode converts a unix permission word (0777 plus setuid/setgid/
// sticky) to os.FileMode; Go's FileMode uses its own bit layout, so
// os.FileMode(0o4755) would silently drop the setuid bit.
func goFileMode(m uint32) os.FileMode {
	fm := os.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		fm |= os.ModeSetuid
	}
	if m&0o2000 != 0 {
		fm |= os.ModeSetgid
	}
	if m&0o1000 != 0 {
		fm |= os.ModeSticky
	}
	return fm
}

// StoreFromSynthRepo builds an ObjectStore view over a synthesized
// repository so the pipeline can consume it exactly like a repository
// extracted from image layers: commit walks, reachability and xattrs-link
// lookups all work unchanged. Content slices are shared, not copied.
func StoreFromSynthRepo(r *SynthRepo) *ObjectStore {
	store := newObjectStore()
	store.Compression = "bare-split-xattrs"
	for _, o := range r.Objects {
		switch o.Type {
		case ".file":
			store.Files[o.Name] = &FileEntry{
				Content:       o.Data,
				Mode:          o.Mode,
				UID:           o.UID,
				GID:           o.GID,
				SymlinkTarget: o.SymlinkTarget,
				IsSymlink:     o.IsSymlink,
			}
		case ".file-xattrs-link":
			store.XattrsMap[o.Name] = &FileEntry{Content: o.Data}
		case ".dirtree":
			store.DirTrees[o.Name] = &FileEntry{Content: o.Data}
		case ".dirmeta":
			store.DirMetas[o.Name] = &FileEntry{Content: o.Data}
		case ".commit":
			store.Commits[o.Name] = &FileEntry{Content: o.Data}
		}
	}
	return store
}

func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// checksumBytes decodes a 64-hex checksum into its 32 bytes; an empty
// or invalid checksum yields nil (an empty 'ay' member).
func checksumBytes(s string) []byte {
	if len(s) != 64 {
		return nil
	}
	out := make([]byte, 32)
	for i := 0; i < 32; i++ {
		hi := hexVal(s[i*2])
		lo := hexVal(s[i*2+1])
		if hi < 0 || lo < 0 {
			return nil
		}
		out[i] = byte(hi<<4 | lo)
	}
	return out
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

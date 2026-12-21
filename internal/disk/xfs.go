// Package disk — XFS writer (Phase 6c).
//
// WriteXFSImage builds a filesystem image the same way FileEXT4Image
// builds an ext4 image: a bare (partitionless) XFS v5 filesystem,
// written directly to path, sized size bytes. The filesystem carries
// the 256 root overlayfs whiteouts only if present in files (it does
// not add them); it always creates "lost+found" at the root, like
// mkfs.xfs.
//
// The log is left as zeros (all-zero log mounts cleanly). The image
// is deterministic for a given file map and UUID: inodes are assigned
// breadth-first from the root, blocks are allocated by a bump
// allocator, all timestamps are the epoch, and no metadata depends on
// wall-clock time.
//
// Feature set (deliberately minimal): XFS v5 + CRCs, ftype, attr2,
// projid32, lazy superblock counters, shortform/dir2/3 directories.
// No finobt, rmapbt, reflink, parent pointers, metadir or bigtime.
package disk

import (
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
)

// WriteXFSImage builds a bare XFS (v5, CRC) filesystem at path.
// files maps absolute paths to entries; directories, files and
// symlinks are written parents-first. hardlinks lists groups of paths
// sharing a single inode; every member after the first aliases the
// representative's inode. The file at path must not exist.
//
// Returns the number of extended attributes written.
func WriteXFSImage(path string, files map[string]*FileEntry, size int64, uuidStr string, hardlinks [][]string) (int, error) {
	if size <= 0 {
		return 0, fmt.Errorf("size must be positive")
	}
	fsuuid, err := uuid.Parse(uuidStr)
	if err != nil {
		return 0, fmt.Errorf("parse uuid %q: %w", uuidStr, err)
	}
	dblocks := uint64(size) / xfsBlockSize
	// Single allocation group: agblocks equals dblocks, so every
	// filesystem block decodes as (agno 0, agbno fsb) and the linear
	// block numbering below is valid for the kernel.
	agblocks := dblocks
	// Geometry floor: the 4 MiB internal log sits at the end of the
	// single allocation group, after the 16 reserved metadata blocks.
	// Smaller images place the log over the AG headers or wrap the
	// offset arithmetic past the filesystem end, which used to
	// produce a silently unmountable image.
	if err := xfsCheckLogGeometry(dblocks); err != nil {
		return 0, err
	}

	plan, err := planXFSTree(files, hardlinks)
	if err != nil {
		return 0, err
	}

	cnt := &xfsCounters{}
	if err := plan.layout(dblocks, agblocks, fsuuid, cnt); err != nil {
		return 0, err
	}
	if err := writeXFSImage(path, plan, fsuuid, dblocks, agblocks, cnt); err != nil {
		return 0, err
	}
	return cnt.xattrs, nil
}

// xfsPlanEntry is the emission plan for one filesystem node.
type xfsPlanEntry struct {
	rel        string
	isDir      bool
	isSy       bool
	isFile     bool
	mode       uint32
	uid, gid   int
	xattrs     map[string][]byte
	data       []byte
	linkTarget string
	size       uint64

	ino      uint64
	hlGroup  int // -1 when not hardlinked
	children []*xfsPlanEntry
	parent   *xfsPlanEntry

	// layout outputs
	format    uint8
	localData []byte // format=LOCAL payload (symlink target, SF dir)
	extents   []xfsExtent
	dataStart uint64   // absolute block of the entry's first data block (dirs)
	ndata     int      // dir data blocks
	nodeFmt   bool     // dir in NODE format
	leaf1     bool     // dir in LEAF1 format
	dirBlocks [][]byte // realized 4 KiB blocks (dirs), in extent order
	nblocks   uint64   // di_nblocks
	fileSize  uint64   // di_size
}

// xfsPlan is the whole emission plan.
type xfsPlan struct {
	entries      []*xfsPlanEntry
	byPath       map[string]*xfsPlanEntry
	children     map[string][]*xfsPlanEntry
	hlGroups     [][]int
	root         *xfsPlanEntry
	alloc        *xfsAllocator
	chunksNeeded uint64
	dblocks      uint64
	agblocks     uint64
}

func planXFSTree(files map[string]*FileEntry, hardlinks [][]string) (*xfsPlan, error) {
	p := &xfsPlan{byPath: map[string]*xfsPlanEntry{}}

	normalized := make([]string, 0, len(files))
	for raw := range files {
		normalized = append(normalized, strings.TrimPrefix(raw, "/"))
	}
	sort.Strings(normalized)

	for _, rel := range normalized {
		if err := validateXFSName(rel); err != nil {
			return nil, fmt.Errorf("file %q: %w", "/"+rel, err)
		}
		e := files["/"+rel]
		pe := &xfsPlanEntry{
			rel:     rel,
			isDir:   e.IsDir,
			isSy:    !e.IsDir && e.SymlinkTarget != "",
			mode:    e.Mode,
			uid:     e.UID,
			gid:     e.GID,
			xattrs:  e.Xattrs,
			hlGroup: -1,
		}
		switch {
		case pe.isDir:
		case pe.isSy:
			pe.linkTarget = e.SymlinkTarget
			pe.size = uint64(len(e.SymlinkTarget))
		default:
			pe.isFile = true
			pe.data = e.Data
			pe.size = uint64(len(e.Data))
		}
		p.entries = append(p.entries, pe)
	}
	for _, e := range p.entries {
		p.byPath[e.rel] = e
	}

	// lost+found at the root, like mkfs.xfs.
	if _, ok := p.byPath["lost+found"]; !ok {
		lost := &xfsPlanEntry{rel: "lost+found", isDir: true, mode: 0o700, hlGroup: -1}
		p.entries = append(p.entries, lost)
		p.byPath["lost+found"] = lost
	}

	// Children map (bytewise order for determinism).
	p.children = map[string][]*xfsPlanEntry{}
	for _, e := range p.entries {
		if e.rel == "" {
			continue // the root is not a child of itself
		}
		p.children[parentOfRel(e.rel)] = append(p.children[parentOfRel(e.rel)], e)
	}
	for k := range p.children {
		kids := p.children[k]
		sort.Slice(kids, func(i, j int) bool { return kids[i].rel < kids[j].rel })
	}

	// Hardlink groups: all regular files or all symlinks, never dirs.
	p.hlGroups = make([][]int, 0, len(hardlinks))
	for _, g := range hardlinks {
		var idxs []int
		for _, raw := range g {
			norm := strings.TrimPrefix(raw, "/")
			e, ok := p.byPath[norm]
			if !ok {
				return nil, fmt.Errorf("hardlink group member %q not in the file map", raw)
			}
			idxs = append(idxs, indexOfEntry(p.entries, e))
		}
		if len(idxs) < 2 {
			continue
		}
		rep := p.entries[idxs[0]]
		for _, idx := range idxs {
			e := p.entries[idx]
			if e.isDir {
				return nil, fmt.Errorf("hardlink group contains a directory (%q)", e.rel)
			}
			if e.isFile != rep.isFile {
				return nil, fmt.Errorf("hardlink group mixes regular files and symlinks (%q and %q)", rep.rel, e.rel)
			}
		}
		p.hlGroups = append(p.hlGroups, idxs)
	}
	for i, g := range p.hlGroups {
		for _, idx := range g {
			p.entries[idx].hlGroup = i
		}
	}

	// Root must exist.
	p.root = p.byPath[""]
	if p.root == nil {
		return nil, fmt.Errorf("file map has no root directory (\"/\")")
	}

	// BFS inode assignment: root=128, others from 131 (129/130 reserved
	// for rbmino/rsumino).
	p.assignInodes()
	return p, nil
}

func parentOfRel(rel string) string {
	idx := strings.LastIndex(rel, "/")
	if idx < 0 {
		return ""
	}
	return rel[:idx]
}

// validateXFSName rejects name components the XFS on-disk format cannot
// store. Shortform and data-block entries keep the name length in a
// single byte (kernel NAME_MAX is 255, and xfs_dir2_namecheck also
// rejects NUL bytes), so a longer component would wrap that byte and
// silently desynchronize the directory block parser.
func validateXFSName(rel string) error {
	for _, comp := range strings.Split(rel, "/") {
		if len(comp) > 255 {
			return fmt.Errorf("name component is %d bytes; XFS limits name components to 255 bytes", len(comp))
		}
		if strings.IndexByte(comp, 0) >= 0 {
			return fmt.Errorf("name component %q contains a NUL byte", comp)
		}
	}
	return nil
}

func indexOfEntry(entries []*xfsPlanEntry, e *xfsPlanEntry) int {
	for i, x := range entries {
		if x == e {
			return i
		}
	}
	return -1
}

// assignInodes BFS-assigns inodes, parents before children, in stable
// (bytewise) order.
func (p *xfsPlan) assignInodes() {
	next := uint64(128)
	queue := []*xfsPlanEntry{p.root}
	for len(queue) > 0 {
		e := queue[0]
		queue = queue[1:]
		if next == 129 || next == 130 {
			next = 131
		}
		e.ino = next
		next++
		for _, c := range p.children[e.rel] {
			queue = append(queue, c)
		}
	}
	// Hardlink aliasing: members beyond the representative share its ino.
	for _, g := range p.hlGroups {
		repIno := p.entries[g[0]].ino
		for _, idx := range g[1:] {
			p.entries[idx].ino = repIno
		}
	}
	// Compact inode numbers: remove gaps so every allocated inode slot
	// in every chunk is used; XFS requires allocated chunks to be fully
	// populated by valid inodes.
	used := map[uint64]bool{129: true, 130: true}
	for _, e := range p.entries {
		used[e.ino] = true
	}
	sorted := make([]uint64, 0, len(used))
	for ino := range used {
		sorted = append(sorted, ino)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	mapping := make(map[uint64]uint64, len(used))
	nextIno := uint64(128)
	for _, ino := range sorted {
		for nextIno == 129 || nextIno == 130 {
			nextIno++
		}
		mapping[ino] = nextIno
		nextIno++
	}
	for _, e := range p.entries {
		e.ino = mapping[e.ino]
	}
}

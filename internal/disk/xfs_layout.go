package disk

import (
	"fmt"
	"math/bits"
	"sort"
)

// xfsCounters carries small bookkeeping across the layout.
type xfsCounters struct {
	xattrs int
}

// xfsAllocator hands out filesystem blocks from the single allocation
// group by a bump cursor. In one AG the agbno equals the fsb.
// Reserved regions (AG metadata, inode chunks and the internal log)
// are pre-seeded into used ranges so free space is computed honestly.
type xfsAllocator struct {
	dblocks uint64
	next    uint64 // agbno cursor
	limit   uint64 // first agbno of the internal log
	used    [][2]uint64
}

// xfsMinDBlocks is the smallest data-block count for which the
// internal log fits into the single allocation group: 16 reserved
// metadata blocks plus xfsLogBlocks. Smaller images place the log
// over the AG headers or wrap the offset arithmetic past the
// filesystem end.
const xfsMinDBlocks = 16 + xfsLogBlocks

// xfsLogStartRel returns the block offset of the internal log in the
// single allocation group, computed in signed arithmetic so undersized
// geometries are detected instead of wrapping around uint64. A negative
// result means the log does not fit; 0..15 would overlap the AG's
// reserved metadata blocks (headers in block 0, btrees up to block 15).
func xfsLogStartRel(dblocks uint64) int64 {
	return int64(dblocks) - xfsLogBlocks
}

// xfsCheckLogGeometry validates that the internal log fits into the
// single allocation group, after the reserved metadata blocks.
func xfsCheckLogGeometry(dblocks uint64) error {
	if xfsLogStartRel(dblocks) < 16 {
		return fmt.Errorf("xfs image too small: %d blocks (%d bytes); the %d-block internal log must fit after the allocation group's metadata (minimum %d blocks, a ~4.1 MiB image)", dblocks, dblocks*xfsBlockSize, xfsLogBlocks, xfsMinDBlocks)
	}
	return nil
}

func newXFSAllocator(dblocks uint64, chunkEnd uint64) (*xfsAllocator, error) {
	if err := xfsCheckLogGeometry(dblocks); err != nil {
		return nil, err
	}
	// The signed check above guarantees logRel >= 16.
	logRel := uint64(xfsLogStartRel(dblocks))
	if chunkEnd > logRel {
		return nil, fmt.Errorf("xfs image too small: %d blocks (%d bytes); the inode chunks end at block %d, past the %d-block internal log at block %d", dblocks, dblocks*xfsBlockSize, chunkEnd, xfsLogBlocks, logRel)
	}
	a := &xfsAllocator{dblocks: dblocks, next: chunkEnd, limit: logRel}
	// The AG metadata, the inode chunks and the log are not free space.
	a.used = [][2]uint64{{0, chunkEnd}, {logRel, dblocks}}
	return a, nil
}

// alloc allocates need contiguous blocks and returns the first fsb.
// It fails when the free region before the log is full.
func (a *xfsAllocator) alloc(need uint64) (uint64, error) {
	if a.next+need <= a.limit {
		start := a.next
		a.next += need
		a.used = append(a.used, [2]uint64{start, a.next})
		return start, nil
	}
	return 0, fmt.Errorf("xfs image too small for the tree")
}

// freeExtents returns the sorted free extents of the allocation group
// as [start, end) ranges relative to the AG. The log region at the AG
// end is already marked used.
func (a *xfsAllocator) freeExtents() [][2]uint64 {
	limit := a.dblocks
	used := append([][2]uint64(nil), a.used...)
	sort.Slice(used, func(i, j int) bool { return used[i][0] < used[j][0] })
	var free [][2]uint64
	prev := uint64(0)
	for _, r := range used {
		if r[0] > prev {
			free = append(free, [2]uint64{prev, r[0]})
		}
		if r[1] > prev {
			prev = r[1]
		}
	}
	if prev < limit {
		free = append(free, [2]uint64{prev, limit})
	}
	// Remove zero-length ranges and merge adjacency.
	var merged [][2]uint64
	for _, r := range free {
		if r[1] <= r[0] {
			continue
		}
		if len(merged) > 0 && merged[len(merged)-1][1] == r[0] {
			merged[len(merged)-1][1] = r[1]
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// freeBlocksTotal sums all free extents.
func (a *xfsAllocator) freeBlocksTotal() uint64 {
	var n uint64
	for _, r := range a.freeExtents() {
		n += r[1] - r[0]
	}
	return n
}

func (p *xfsPlan) assignParentLinks() {
	for _, e := range p.entries {
		if e.rel == "" {
			continue
		}
		e.parent = p.byPath[parentOfRel(e.rel)]
	}
}

// dirEntryLists builds the SF list (children only) and the full list
// (. .. children) for a directory.
func (p *xfsPlan) dirEntryLists(e *xfsPlanEntry) (sfEntries, fullEntries []xfsDirEntry) {
	parentIno := e.ino
	if e.parent != nil {
		parentIno = e.parent.ino
	}
	ft := func(x *xfsPlanEntry) uint8 {
		switch {
		case x.isDir:
			return xfsFtDir
		case x.isSy:
			return xfsFtSymlink
		default:
			return xfsFtRegFile
		}
	}
	for _, c := range p.children[e.rel] {
		rel := c.rel
		base := rel[len(parentOfRel(rel)):]
		if len(parentOfRel(rel)) > 0 {
			base = rel[len(parentOfRel(rel))+1:]
		}
		sf := xfsDirEntry{Name: base, Ino: c.ino, Ftype: ft(c)}
		sfEntries = append(sfEntries, sf)
	}
	fullEntries = append(fullEntries,
		xfsDirEntry{Name: ".", Ino: e.ino, Ftype: xfsFtDir},
		xfsDirEntry{Name: "..", Ino: parentIno, Ftype: xfsFtDir},
	)
	fullEntries = append(fullEntries, sfEntries...)
	return sfEntries, fullEntries
}

// dirNlink computes 2 + number of child directories.
func (p *xfsPlan) dirNlink(e *xfsPlanEntry) uint32 {
	n := uint32(2)
	for _, c := range p.children[e.rel] {
		if c.isDir {
			n++
		}
	}
	return n
}

// dataForkBytes returns how much room the data fork has with these xattrs.
// An attr fork that leaves no data-fork slot is an error, not a silent
// corruption: di_forkoff would wrap to 0 (or negative) and the kernel
// would reject the inode.
func dataForkBytes(xattrs map[string][]byte) (int, error) {
	n := xfsInodeSize - xfsInodeCoreSize
	if len(xattrs) == 0 {
		return n, nil
	}
	attrs, err := buildXattrList(xattrs)
	if err != nil {
		return 0, err
	}
	aligned := (len(serializeSfattr(attrs)) + 7) &^ 7
	fork := n - aligned
	if fork < 8 {
		return 0, fmt.Errorf("shortform attribute fork of %d bytes leaves no data fork space in the %d-byte inode literal area", aligned, n)
	}
	return fork, nil
}

// layout computes formats, allocates blocks and fills in per-entry
// extent data.
func (p *xfsPlan) layout(dblocks, agblocks uint64, uuid [16]byte, cnt *xfsCounters) error {
	p.assignParentLinks()

	// Capacity check: all inodes live in AG 0.
	maxIno := uint64(0)
	for _, e := range p.entries {
		if e.ino > maxIno {
			maxIno = e.ino
		}
	}
	aginoLog := bits.Len64(uint64(agblocks*uint64(xfsInodesPerBlock) - 1))
	aginoPerAg := uint64(1) << aginoLog
	if maxIno >= aginoPerAg {
		return fmt.Errorf("too many inodes (%d) for allocation group 0 of this filesystem size", maxIno+1)
	}

	// Chunks needed in AG 0 (inodes 128..maxIno).
	chunksNeeded := uint64(maxIno-128)/xfsInodesPerChunk + 1
	chunkEndAG0 := uint64(16) + chunksNeeded*8

	a, err := newXFSAllocator(dblocks, chunkEndAG0)
	if err != nil {
		return err
	}

	// BFS iteration order for locality.
	bfs := []*xfsPlanEntry{}
	queue := []*xfsPlanEntry{p.root}
	for len(queue) > 0 {
		e := queue[0]
		queue = queue[1:]
		bfs = append(bfs, e)
		for _, c := range p.children[e.rel] {
			queue = append(queue, c)
		}
	}

	for _, e := range bfs {
		switch {
		case e.isFile:
			isRep := true
			if e.hlGroup >= 0 {
				isRep = p.hlGroups[e.hlGroup][0] == indexOfEntry(p.entries, e)
			}
			if isRep {
				n := (uint64(len(e.data)) + xfsBlockSize - 1) / xfsBlockSize
				if n > 0 {
					abs, err := a.alloc(n)
					if err != nil {
						return err
					}
					e.extents = []xfsExtent{{StartOff: 0, StartBlock: abs, BlockCount: n}}
				}
			}
			e.format = xfsFmtExtents
			e.fileSize = uint64(len(e.data))
			e.nblocks = e.extentsBlocks()
		case e.isSy:
			fork, err := dataForkBytes(e.xattrs)
			if err != nil {
				return fmt.Errorf("symlink %q: %w", e.rel, err)
			}
			if len(e.linkTarget) > fork {
				return fmt.Errorf("symlink %q target too long for inline storage", e.rel)
			}
			e.format = xfsFmtLocal
			e.localData = []byte(e.linkTarget)
			e.fileSize = uint64(len(e.linkTarget))
			e.nblocks = 0
		case e.isDir:
			if err := p.layoutDir(e, a, uuid, cnt); err != nil {
				return err
			}
		}
	}
	// Hardlink aliases share the representative's extents.
	for _, g := range p.hlGroups {
		rep := p.entries[g[0]]
		for _, idx := range g[1:] {
			m := p.entries[idx]
			m.extents = rep.extents
			m.nblocks = rep.nblocks
			m.format = rep.format
		}
	}
	p.alloc = a
	p.chunksNeeded = chunksNeeded
	p.dblocks = dblocks
	p.agblocks = agblocks
	return nil
}

func (e *xfsPlanEntry) extentsBlocks() uint64 {
	var n uint64
	for _, x := range e.extents {
		n += x.BlockCount
	}
	return n
}

// layoutDir computes a directory's format and allocates its blocks.
func (p *xfsPlan) layoutDir(e *xfsPlanEntry, a *xfsAllocator, uuid [16]byte, cnt *xfsCounters) error {
	parentIno := e.ino
	if e.parent != nil {
		parentIno = e.parent.ino
	}
	sfEntries, fullEntries := p.dirEntryLists(e)
	sf := encodeShortformDir(sfEntries, parentIno)
	fork, err := dataForkBytes(e.xattrs)
	if err != nil {
		return fmt.Errorf("directory %q: %w", e.rel, err)
	}
	if len(sf) <= fork {
		e.format = xfsFmtLocal
		e.localData = sf
		e.fileSize = uint64(len(sf))
		e.nblocks = 0
		return nil
	}

	// BLOCK format.
	if blockBytes, err := encodeDirBlockFormat(fullEntries, e.ino, uuid, 0); err == nil {
		abs, err := a.alloc(1)
		if err != nil {
			return err
		}
		blockBytes, err = encodeDirBlockFormat(fullEntries, e.ino, uuid, abs)
		if err != nil {
			return err
		}
		e.dirBlocks = [][]byte{blockBytes}
		e.extents = []xfsExtent{{StartOff: 0, StartBlock: abs, BlockCount: 1}}
		e.format = xfsFmtExtents
		e.fileSize = xfsBlockSize
		e.nblocks = 1
		return nil
	}

	// Count data blocks first (size pass with absolute base 0).
	packed, _, err := packDirDataBlocks(fullEntries, e.ino, uuid, 0)
	if err != nil {
		return err
	}
	ndata := uint64(len(packed))
	nEnt := uint64(len(fullEntries))

	// LEAF1 only when its tail (one bests entry per data block plus the
	// bestcount) leaves room for every entry; a negative capacity must
	// NOT wrap through uint64 — that used to pick LEAF1 for huge dirs
	// and panic writing past the block. Fall through to NODE instead.
	if c := leaf1Capacity(int(ndata)); c > 0 && nEnt <= uint64(c) {
		// LEAF1: data blocks at file offset 0, leaf at dblock 8388608.
		absData, err := a.alloc(ndata + 1)
		if err != nil {
			return err
		}
		blocks, placements, err := packDirDataBlocks(fullEntries, e.ino, uuid, absData)
		if err != nil {
			return err
		}
		leafBlock := absData + ndata
		leaf, err := encodeDirLeafBlock(leafEntriesFor(fullEntries, placements), leafBlock*8,
			e.ino, uuid, 0, 0, true, dirBestfrees(blocks))
		if err != nil {
			return err
		}
		e.dirBlocks = concatBlocks(blocks)
		e.dirBlocks = append(e.dirBlocks, leaf)
		e.extents = []xfsExtent{
			{StartOff: 0, StartBlock: absData, BlockCount: ndata},
			{StartOff: xfsDirLeafDBlock, StartBlock: leafBlock, BlockCount: 1},
		}
		e.format = xfsFmtExtents
		e.fileSize = ndata * xfsBlockSize
		e.nblocks = ndata + 1
		return nil
	}

	// NODE: data blocks, node root at dblock 8388608, leaves, free index.
	nleaf := int((nEnt + dirLeafNMax - 1) / dirLeafNMax)
	if nleaf > dirLeafNMax {
		return fmt.Errorf("directory %q needs %d leaf blocks; the node root holds at most %d", e.rel, nleaf, dirLeafNMax)
	}
	// One XDF3 free-index block tracks dirFreeBestsMax data blocks:
	// free block k sits at dblock xfsDirFreeDBlock+k and covers data
	// blocks [k*dirFreeBestsMax, (k+1)*dirFreeBestsMax) — the kernel's
	// xfs_dir2_db_to_fdb/xfs_dir2_db_to_fdindex mapping.
	nfree := int((ndata + dirFreeBestsMax - 1) / dirFreeBestsMax)
	total := ndata + uint64(nleaf) + uint64(nfree) + 1
	absData, err := a.alloc(total)
	if err != nil {
		return err
	}
	blocks, placements, err := packDirDataBlocks(fullEntries, e.ino, uuid, absData)
	if err != nil {
		return err
	}
	nodeBlock := absData + ndata
	leaf0 := nodeBlock + 1
	free0 := leaf0 + uint64(nleaf)

	leafEnts := leafEntriesFor(fullEntries, placements)
	// Split hash-sorted entries into even, deterministic chunks.
	chunks := splitLeafEven(leafEnts, nleaf)
	leafBytes := make([][]byte, nleaf)
	for i, chunk := range chunks {
		var forw, back uint32
		if i+1 < len(chunks) {
			forw = uint32(xfsDirLeafDBlock + 1 + i + 1)
		}
		if i > 0 {
			back = uint32(xfsDirLeafDBlock + 1 + i - 1)
		}
		leafBytes[i], err = encodeDirLeafBlock(chunk, (leaf0+uint64(i))*8, e.ino, uuid, forw, back, false, nil)
		if err != nil {
			return err
		}
	}
	keys := make([]dirLeafEntry, nleaf)
	befores := make([]uint32, nleaf)
	for i, chunk := range chunks {
		// The key for a child is the GREATEST hash it contains
		// (unlike the freespace btrees).
		keys[i] = chunk[len(chunk)-1]
		befores[i] = uint32(xfsDirLeafDBlock + 1 + i)
	}
	nodeBytes, err := encodeDirNodeBlock(keys, befores, nodeBlock*8, e.ino, uuid, 1)
	if err != nil {
		return err
	}
	bests := dirBestfrees(blocks)
	freeBytes := make([][]byte, nfree)
	for k := 0; k < nfree; k++ {
		lo := k * dirFreeBestsMax
		hi := lo + dirFreeBestsMax
		if hi > len(bests) {
			hi = len(bests)
		}
		freeBytes[k], err = encodeDirFreeBlock(uint32(lo), bests[lo:hi], (free0+uint64(k))*8, e.ino, uuid)
		if err != nil {
			return err
		}
	}

	e.dirBlocks = concatBlocks(blocks)
	e.dirBlocks = append(e.dirBlocks, nodeBytes)
	e.dirBlocks = append(e.dirBlocks, leafBytes...)
	e.dirBlocks = append(e.dirBlocks, freeBytes...)

	e.extents = []xfsExtent{
		{StartOff: 0, StartBlock: absData, BlockCount: ndata},
		{StartOff: xfsDirLeafDBlock, StartBlock: nodeBlock, BlockCount: 1},
		{StartOff: xfsDirLeafDBlock + 1, StartBlock: leaf0, BlockCount: uint64(nleaf)},
		{StartOff: xfsDirFreeDBlock, StartBlock: free0, BlockCount: uint64(nfree)},
	}
	e.format = xfsFmtExtents
	e.fileSize = ndata * xfsBlockSize
	e.nblocks = total
	return nil
}

func splitLeafEven(entries []dirLeafEntry, n int) [][]dirLeafEntry {
	if n <= 0 {
		n = 1
	}
	base := len(entries) / n
	rem := len(entries) % n
	chunks := make([][]dirLeafEntry, 0, n)
	off := 0
	for i := 0; i < n; i++ {
		sz := base
		if i < rem {
			sz++
		}
		chunks = append(chunks, entries[off:off+sz])
		off += sz
	}
	return chunks
}

func concatBlocks(blocks []*dirDataBlock) [][]byte {
	out := make([][]byte, len(blocks))
	for i, b := range blocks {
		out[i] = b.data
	}
	return out
}

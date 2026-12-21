package disk

import (
	"bytes"
	"fmt"
	"math/bits"
	"sort"
)

// xfsNodeInfo describes one node in a built image. It is filled in by
// walkXFSImage and used by both the unit tests and VerifyXFSImage.
type xfsNodeInfo struct {
	Path      string
	Ino       uint64
	IsDir     bool
	IsSymlink bool
	Mode      uint16 // st_mode including type bits
	UID, GID  uint32
	Nlink     uint32
	Size      uint64
	Content   []byte // regular files
	Symlink   string // symlinks
	Xattrs    map[string][]byte
	Children  []string // base names of dir children (excluding . and ..)
	Format    uint8
	Extents   []xfsExtent
}

// walkXFSImage decodes a bare XFS image and calls fn for every node,
// parents before children (BFS from the root). It performs full
// verification: every CRC, every directory hash index against the
// linear data blocks, inode positions, hardlink and nlink counts.
func walkXFSImage(image []byte, fn func(*xfsNodeInfo) error) error {
	w := &xfsWalker{image: image}
	if err := w.loadMeta(); err != nil {
		return err
	}
	if err := w.walk(fn); err != nil {
		return err
	}
	return nil
}

// VerifyXFSImage validates a bare XFS image end to end.
func VerifyXFSImage(image []byte) error {
	w := &xfsWalker{image: image}
	if err := w.loadMeta(); err != nil {
		return err
	}
	if err := w.walk(func(*xfsNodeInfo) error { return nil }); err != nil {
		return err
	}
	// Cross-inode invariants.
	if err := w.checkExtentsDisjoint(); err != nil {
		return err
	}
	if err := w.checkNlinkConsistency(); err != nil {
		return err
	}
	if _, ok := w.byPath["/lost+found"]; !ok {
		return fmt.Errorf("lost+found missing")
	}
	return nil
}

type xfsWalker struct {
	image []byte

	sb             *xfsSuperBlock
	inodes         map[uint64]*xfsInode
	rawinos        map[uint64][]byte
	offs           map[uint64]int64
	extentSet      [][2]uint64 // [agbno, agbno+count) pairs for overlap checks (absolute blocks)
	pathToIno      map[string]uint64
	byPath         map[string]*xfsNodeInfo
	dirRefs        map[uint64]int // ino -> number of directory references
	nchildren      map[uint64]int
	nodes          []*xfsNodeInfo
	seenForExtents map[uint64]bool
}

func isZeroInode(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// --- metadata ---

func (w *xfsWalker) agInfo(agno uint64) (base int64, agLen uint64) {
	agCount := uint64(w.sb.Agcount)
	agLen = uint64(w.sb.Agblocks)
	base = int64(agno) * int64(w.sb.Agblocks) * xfsBlockSize
	if agno == agCount-1 {
		agLen = w.sb.Dblocks - (agCount-1)*uint64(w.sb.Agblocks)
	}
	return base, agLen
}

func (w *xfsWalker) loadMeta() error {
	if len(w.image) < 2*xfsBlockSize {
		return fmt.Errorf("image too small")
	}
	sb, err := decodeXFSSuperBlock(w.image[:512])
	if err != nil {
		return err
	}
	w.sb = sb

	// Secondary superblock copies are byte-identical.
	for ag := uint64(1); ag < uint64(sb.Agcount); ag++ {
		base, _ := w.agInfo(ag)
		if !bytes.Equal(w.image[base:base+512], w.image[:512]) {
			return fmt.Errorf("secondary superblock at AG %d differs from the primary", ag)
		}
		if _, err := decodeXFSSuperBlock(w.image[base : base+512]); err != nil {
			return fmt.Errorf("ag %d: %w", ag, err)
		}
	}

	// AG headers.
	for ag := uint64(0); ag < uint64(sb.Agcount); ag++ {
		base, agLen := w.agInfo(ag)
		agf, err := decodeXFSAGF(w.image[base+512 : base+1024])
		if err != nil {
			return fmt.Errorf("ag %d: %w", ag, err)
		}
		if uint64(agf.Seqno) != ag || uint64(agf.Length) != agLen {
			return fmt.Errorf("ag %d: agf seqno/length = %d/%d", ag, agf.Seqno, agf.Length)
		}
		// agf_btreeblks counts the rmapbt and refcountbt blocks.
		// Both features are off, so it must be zero. mkfs.xfs writes
		// zero; a nonzero value fails xfs_repair accounting.
		if w.sb.FeaturesROCompat&(xfsFeatRORmapbt|xfsFeatROReflink) == 0 && agf.Btreeblks != 0 {
			return fmt.Errorf("ag %d: agf_btreeblks = %d, want 0 (rmapbt and refcountbt are off)", ag, agf.Btreeblks)
		}
		agi, err := decodeXFSAGI(w.image[base+1024 : base+1536])
		if err != nil {
			return fmt.Errorf("ag %d: %w", ag, err)
		}
		if uint64(agi.Seqno) != ag {
			return fmt.Errorf("ag %d: agi seqno = %d", ag, agi.Seqno)
		}
		agfl, err := decodeXFSAGFL(w.image[base+1536 : base+2048])
		if err != nil {
			return fmt.Errorf("ag %d: %w", ag, err)
		}
		if err := checkAGFL(agLen, agf, agfl); err != nil {
			return fmt.Errorf("ag %d: %w", ag, err)
		}
		// Free space btrees: CRC and bounds.
		bnp, _, err := decodeBtreeBlockV5(w.image[base+xfsBlockSize : base+2*xfsBlockSize])
		if err != nil {
			return fmt.Errorf("ag %d bnobt: %w", ag, err)
		}
		if bnp.Magic != xfsABTBMagic {
			return fmt.Errorf("ag %d: bnobt magic %#010x", ag, bnp.Magic)
		}
		cnp, _, err := decodeBtreeBlockV5(w.image[base+2*xfsBlockSize : base+3*xfsBlockSize])
		if err != nil {
			return fmt.Errorf("ag %d cntbt: %w", ag, err)
		}
		if cnp.Magic != xfsABTCMagic {
			return fmt.Errorf("ag %d: cntbt magic %#010x", ag, cnp.Magic)
		}
		freeSum := uint64(0)
		bnoRecs := [][2]uint64{}
		for i := 0; i < int(bnp.Numrecs); i++ {
			start := u32be(w.image[base+int64(xfsBlockSize)+56+int64(i)*8:], 0)
			count := u32be(w.image[base+int64(xfsBlockSize)+56+int64(i)*8:], 4)
			if uint64(start)+uint64(count) > agLen {
				return fmt.Errorf("ag %d bnobt rec %d out of range: [%d, %d)", ag, i, start, uint64(start)+uint64(count))
			}
			bnoRecs = append(bnoRecs, [2]uint64{uint64(start), uint64(count)})
			if n := len(bnoRecs); n >= 2 {
				prev, cur := bnoRecs[n-2], bnoRecs[n-1]
				if cur[0] < prev[0] {
					return fmt.Errorf("ag %d bnobt rec %d out of order by startblock", ag, n-1)
				}
			}
			freeSum += uint64(count)
		}
		if freeSum != uint64(agf.Freeblks) {
			return fmt.Errorf("ag %d: bnobt sums to %d blocks, agf.freeblks = %d", ag, freeSum, agf.Freeblks)
		}
		// The cntbt stores the same records as the bnobt, ordered by
		// (length, startblock). Anything else breaks the kernel's
		// allocation lookup and repair's double-accounting.
		cntRecs := [][2]uint64{}
		for i := 0; i < int(cnp.Numrecs); i++ {
			start := u32be(w.image[base+2*int64(xfsBlockSize)+56+int64(i)*8:], 0)
			count := u32be(w.image[base+2*int64(xfsBlockSize)+56+int64(i)*8:], 4)
			if uint64(start)+uint64(count) > agLen {
				return fmt.Errorf("ag %d cntbt rec %d out of range: [%d, %d)", ag, i, start, uint64(start)+uint64(count))
			}
			cntRecs = append(cntRecs, [2]uint64{uint64(start), uint64(count)})
			if n := len(cntRecs); n >= 2 {
				prev, cur := cntRecs[n-2], cntRecs[n-1]
				if cur[1] < prev[1] || (cur[1] == prev[1] && cur[0] < prev[0]) {
					return fmt.Errorf("ag %d cntbt rec %d out of order by (length, startblock)", ag, n-1)
				}
			}
		}
		if len(cntRecs) != len(bnoRecs) {
			return fmt.Errorf("ag %d: cntbt has %d records, bnobt has %d", ag, len(cntRecs), len(bnoRecs))
		}
		bnoSet := map[[2]uint64]int{}
		for _, r := range bnoRecs {
			bnoSet[r]++
		}
		for _, r := range cntRecs {
			bnoSet[r]--
			if bnoSet[r] < 0 {
				return fmt.Errorf("ag %d: cntbt record [%d, %d) not present in bnobt", ag, r[0], r[0]+r[1])
			}
		}
	}
	return w.loadInodes()
}

func (w *xfsWalker) aginoLog() int {
	return bits.Len64(uint64(w.sb.Agblocks)*uint64(xfsInodesPerBlock) - 1)
}

// checkAGFL ports the kernel's freelist checks: the state rule of
// xfs_agfl_needs_reset (fs/xfs/libxfs/xfs_alloc.c) and the entry rule
// of xfs_agfl_verify. The kernel keeps a filesystem that fails these
// online with a warning and a block leak; the verifier must reject the
// state outright, so the writer can never ship it.
func checkAGFL(agLen uint64, agf *xfsAGF, agfl *xfsAGFL) error {
	f := uint64(agf.FlFirst)
	l := uint64(agf.FlLast)
	c := uint64(agf.FlCount)
	agflSize := uint64(len(agfl.Blocks))
	if f >= agflSize || l >= agflSize || c > agflSize {
		return fmt.Errorf("agfl freelist state flfirst=%d fllast=%d flcount=%d exceeds the %d-entry array", f, l, c, agflSize)
	}
	var active uint64
	switch {
	case c == 0:
		active = 0
	case l >= f:
		active = l - f + 1
	default:
		active = agflSize - f + l + 1
	}
	if active != c {
		return fmt.Errorf("agfl freelist state is inconsistent: flfirst=%d fllast=%d gives %d active entries but flcount=%d", f, l, active, c)
	}
	for i, bno := range agfl.Blocks {
		if bno == xfsNullAgBlock {
			continue
		}
		if uint64(bno) >= agLen {
			return fmt.Errorf("agfl entry %d = block %d, out of range for %d ag blocks", i, bno, agLen)
		}
	}
	return nil
}

func (w *xfsWalker) loadInodes() error {
	w.inodes = map[uint64]*xfsInode{}
	w.rawinos = map[uint64][]byte{}
	w.offs = map[uint64]int64{}
	aginoLog := w.aginoLog()
	for ag := uint64(0); ag < uint64(w.sb.Agcount); ag++ {
		base, agLen := w.agInfo(ag)
		agi, err := decodeXFSAGI(w.image[base+1024 : base+1536])
		if err != nil {
			return fmt.Errorf("ag %d: %w", ag, err)
		}
		nchunks := agi.Count / xfsInodesPerChunk
		for c := uint64(0); c < uint64(nchunks); c++ {
			agbno := uint64(16) + c*8
			if agbno+8 > agLen {
				return fmt.Errorf("ag %d: inode chunk block %d out of range", ag, agbno)
			}
			// The internal log must not overlap the inode chunk: the
			// kernel formats the log at the first mount, and an overlap
			// destroys the inodes. XFS numbers the log as a filesystem
			// block; decode it against the superblock's own numbers,
			// like the kernel.
			if w.sb.Logstart != 0 {
				agblkLog := uint64(w.sb.Agblklog)
				chunkStart := ag<<agblkLog | agbno
				chunkEnd := chunkStart + 8
				logStart := w.sb.Logstart
				logEnd := logStart + uint64(w.sb.Logblocks)
				if chunkStart < logEnd && logStart < chunkEnd {
					return fmt.Errorf("ag %d: inode chunk block %d overlaps the internal log (fsb %d..%d)", ag, agbno, logStart, logEnd)
				}
			}
			// inobt record check happens in the btree leaf after this loop
			for slot := uint64(0); slot < xfsInodesPerChunk; slot++ {
				off := base + int64(agbno)*xfsBlockSize + int64(slot)*xfsInodeSize
				raw := w.image[off : off+xfsInodeSize]
				if isZeroInode(raw) {
					continue
				}
				n, err := decodeXFSIno(raw)
				if err != nil {
					return fmt.Errorf("ag %d chunk %d slot %d: %w", ag, c, slot, err)
				}
				expectedIno := ag<<aginoLog | agbno*xfsInodesPerBlock + slot
				if n.ino != expectedIno {
					return fmt.Errorf("ag %d chunk %d slot %d: ino = %d, want %d", ag, c, slot, n.ino, expectedIno)
				}
				if n.format == 0 && n.mode == 0 && n.nlink == 0 {
					// Free inode slot in an allocated chunk: valid under
					// the kernel's cluster verify; skip content checks.
					continue
				}
				w.inodes[n.ino] = n
				w.rawinos[n.ino] = raw
				w.offs[n.ino] = off
			}
		}
		// inobt consistency: walk the whole tree (leaf or
		// level-2 root + leaves), check the sibling chain,
		// and sum the masks against agi.freecount.
		if err := verifyInobtTree(w.image, base, ag, agi, agLen); err != nil {
			return err
		}
	}
	return nil
}

// verifyInobtTree walks the inobt of one AG and validates:
//   - record masks popcount == freecount, records ascend by startino
//   - total free bits == agi.freecount
//   - for a level-2 tree: root keys match leaf first records, and
//     leaves form a sibling chain terminated by xfsNullAgBlock
func verifyInobtTree(img []byte, base int64, ag uint64, agi *xfsAGI, agLen uint64) error {
	leafAGs := []uint32{}
	var rootKeys []uint32
	switch agi.Level {
	case 1:
		leafAGs = []uint32{agi.Root}
	case 2:
		rootOff := base + int64(agi.Root)*xfsBlockSize
		h, _, err := decodeBtreeBlockV5(img[rootOff : rootOff+xfsBlockSize])
		if err != nil {
			return fmt.Errorf("ag %d inobt root: %w", ag, err)
		}
		if h.Magic != xfsIBTMagic {
			return fmt.Errorf("ag %d inobt root magic %#010x", ag, h.Magic)
		}
		if h.Level != 1 {
			return fmt.Errorf("ag %d inobt root level = %d, want 1", ag, h.Level)
		}
		maxrecs := (xfsBlockSize - xfsBtreeV5HeaderLen) / 8
		h56 := rootOff + xfsBtreeV5HeaderLen
		for i := 0; i < int(h.Numrecs); i++ {
			rootKeys = append(rootKeys, u32be(img[h56+int64(i)*4:], 0))
		}
		for i := 0; i < int(h.Numrecs); i++ {
			leafAGs = append(leafAGs, u32be(img[h56+int64(maxrecs)*4+int64(i)*4:], 0))
		}
	default:
		return fmt.Errorf("ag %d inobt level = %d, want 1 or 2", ag, agi.Level)
	}
	maxInobtRec := (xfsBlockSize - xfsBtreeV5HeaderLen) / 16
	var totalFree uint64
	var prevStart uint64
	for li, agbno := range leafAGs {
		if uint64(agbno)+1 > agLen {
			return fmt.Errorf("ag %d inobt leaf %d agbno %d out of range", ag, li, agbno)
		}
		leafOff := base + int64(agbno)*xfsBlockSize
		h, recs, err := decodeBtreeBlockV5(img[leafOff : leafOff+xfsBlockSize])
		if err != nil {
			return fmt.Errorf("ag %d inobt leaf %d: %w", ag, li, err)
		}
		if h.Magic != xfsIBTMagic {
			return fmt.Errorf("ag %d inobt leaf %d magic %#010x", ag, li, h.Magic)
		}
		if h.Level != 0 {
			return fmt.Errorf("ag %d inobt leaf %d level = %d, want 0", ag, li, h.Level)
		}
		wantLeft := uint32(xfsNullAgBlock)
		if li > 0 {
			wantLeft = leafAGs[li-1]
		}
		wantRight := uint32(xfsNullAgBlock)
		if li+1 < len(leafAGs) {
			wantRight = leafAGs[li+1]
		}
		if h.Leftsib != wantLeft {
			return fmt.Errorf("ag %d inobt leaf %d leftsib = %#x, want %#x", ag, li, h.Leftsib, wantLeft)
		}
		if h.Rightsib != wantRight {
			return fmt.Errorf("ag %d inobt leaf %d rightsib = %#x, want %#x", ag, li, h.Rightsib, wantRight)
		}
		if int(h.Numrecs) > maxInobtRec {
			return fmt.Errorf("ag %d inobt leaf %d numrecs = %d, max %d", ag, li, h.Numrecs, maxInobtRec)
		}
		for i := 0; i < int(h.Numrecs); i++ {
			rec := recs[i*16:]
			start := uint64(u32be(rec, 0))
			freecount := u32be(rec, 4)
			mask := u64be(rec, 8)
			if i == 0 && len(rootKeys) > 0 && start != uint64(rootKeys[li]) {
				return fmt.Errorf("ag %d inobt leaf %d first rec startino = %d, root key = %d", ag, li, start, rootKeys[li])
			}
			if (li > 0 || i > 0) && start <= prevStart {
				return fmt.Errorf("ag %d inobt leaf %d rec %d: startino %d not greater than previous %d", ag, li, i, start, prevStart)
			}
			prevStart = start
			if uint64(bits.OnesCount64(mask)) != uint64(freecount) {
				return fmt.Errorf("ag %d inobt leaf %d rec %d: freecount %d != mask popcount %d", ag, li, i, freecount, bits.OnesCount64(mask))
			}
			totalFree += uint64(freecount)
		}
	}
	if totalFree != uint64(agi.Freecount) {
		return fmt.Errorf("ag %d: inobt marks %d free inodes, agi.freecount = %d", ag, totalFree, agi.Freecount)
	}
	return nil
}

// --- kernel extent validation ---

// verifyFSB mirrors the kernel's xfs_verify_fsbno. The kernel decodes
// a filesystem block number as (agno << sb_agblklog) | agbno and
// accepts it only when agno < sb_agcount and agbno < sb_agblocks.
// The writer and this walker once shared the assumption that fsbs
// number allocation groups contiguously. An extent outside the
// superblock's own window passed every check here, but the kernel
// rejected it with "Bmap BTree record corruption" and returned EIO.
func (w *xfsWalker) verifyFSB(path string, fsb uint64) error {
	if w.sb.Agblklog >= 64 {
		return fmt.Errorf("%s: superblock agblklog %d cannot decode any block", path, w.sb.Agblklog)
	}
	agno := fsb >> uint(w.sb.Agblklog)
	agbno := fsb & ((uint64(1) << uint(w.sb.Agblklog)) - 1)
	if agno >= uint64(w.sb.Agcount) || agbno >= uint64(w.sb.Agblocks) {
		return fmt.Errorf("%s: filesystem block %d decodes as (agno %d, agbno %d); the superblock allows agno < %d and agbno < %d", path, fsb, agno, agbno, w.sb.Agcount, w.sb.Agblocks)
	}
	return nil
}

// verifyExtentFSB mirrors the kernel's xfs_verify_fsbext: an extent is
// valid only when both its first and its last block decode valid.
func (w *xfsWalker) verifyExtentFSB(path string, ex xfsExtent) error {
	if ex.BlockCount == 0 {
		return nil
	}
	if err := w.verifyFSB(path, ex.StartBlock); err != nil {
		return err
	}
	return w.verifyFSB(path, ex.StartBlock+ex.BlockCount-1)
}

// --- directory decoding ---

// decodeDataEntries decodes data entries linearly from a dir data
// block (XDD3) or block-format block (XDB3), stopping at an unused
// marker, the start of the leaf area (BLOCK format only), or zeros.
type decodedDirEntry struct {
	xfsDirEntry
	offset int
	addr   uint32 // dataptr = (db*4096 + offset) >> 3
}

func decodeDataEntries(blk []byte, leafStart int) ([]decodedDirEntry, error) {
	var out []decodedDirEntry
	off := 64
	for {
		if off >= len(blk) {
			break // exactly-full data block
		}
		if leafStart >= 0 && off >= leafStart {
			break
		}
		if off+2 <= len(blk) && u16be(blk, off) == 0xffff {
			break // XFS_DIR2_DATA_FREE_TAG
		}
		if off+8 <= len(blk) && u64be(blk, off) == 0 {
			break // zero region
		}
		if off+12 > len(blk) {
			zero := true
			for _, b := range blk[off:] {
				if b != 0 {
					zero = false
					break
				}
			}
			if zero {
				break // trailing gap
			}
			return nil, fmt.Errorf("dir block overrun at %#x", off)
		}
		ino := u64be(blk, off)
		nameLen := int(blk[off+8])
		if nameLen == 0 || off+9+nameLen+3 > len(blk) {
			return nil, fmt.Errorf("dir entry at %#x malformed (namelen %d)", off, nameLen)
		}
		name := string(blk[off+9 : off+9+nameLen])
		ftype := blk[off+9+nameLen]
		size := dirDataEntsize(nameLen)
		// tag at the very end of the slot
		tag := u16be(blk, off+size-2)
		if int(tag) != off {
			return nil, fmt.Errorf("dir entry %q tag = %#x, want %#x", name, tag, off)
		}
		out = append(out, decodedDirEntry{
			xfsDirEntry: xfsDirEntry{Name: name, Ino: ino, Ftype: ftype},
			offset:      off,
		})
		off += size
	}
	return out, nil
}

func (w *xfsWalker) blockDirEntries(blk []byte) ([]xfsDirEntry, error) {
	if u32be(blk, 0) != xfsDir3BlockMagic {
		return nil, fmt.Errorf("block-dir magic %#010x, want XDB3", u32be(blk, 0))
	}
	count := u32be(blk, 4096-8)
	leafStart := 4096 - 8 - 8*int(count)
	decoded, err := decodeDataEntries(blk, leafStart)
	if err != nil {
		return nil, err
	}
	entries := make([]xfsDirEntry, len(decoded))
	for i, d := range decoded {
		decoded[i].addr = uint32(decoded[i].offset >> 3)
		entries[i] = d.xfsDirEntry
	}
	if int(count) != len(decoded) {
		return nil, fmt.Errorf("block-dir tail count = %d, decoded %d entries", count, len(decoded))
	}
	for i := 0; i < int(count); i++ {
		h := u32be(blk, leafStart+i*8)
		addr := u32be(blk, leafStart+i*8+4)
		found := false
		for _, d := range decoded {
			if uint32(d.offset>>3) == addr {
				if xfsDirHash(d.Name) != h {
					return nil, fmt.Errorf("block-dir leaf hash mismatch for %q", d.Name)
				}
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("block-dir leaf entry addr %#x matches no data entry", addr)
		}
	}
	return entries, nil
}

func (w *xfsWalker) dataBlockEntries(n *xfsInode, absBlock uint64, db uint64) ([]decodedDirEntry, error) {
	blk := w.image[int64(absBlock)*xfsBlockSize : (int64(absBlock)+1)*xfsBlockSize]
	if u32be(blk, 0) != xfsDir3DataMagic {
		return nil, fmt.Errorf("data block magic %#010x, want XDD3", u32be(blk, 0))
	}
	// CRC check: the whole 4 KiB block with the crc field zeroed.
	stored := u32le(blk, 4)
	zeroed := append([]byte(nil), blk...)
	zeroed[4], zeroed[5], zeroed[6], zeroed[7] = 0, 0, 0, 0
	if got := crc32c(zeroed); got != stored {
		return nil, fmt.Errorf("data block crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	d, err := decodeDataEntries(blk, -1)
	if err != nil {
		return nil, err
	}
	for i := range d {
		d[i].addr = uint32((db*4096 + uint64(d[i].offset)) >> 3)
	}
	return d, nil
}

func (w *xfsWalker) leafBlockEntries(absBlock uint64, isLeaf1 bool) ([]dirLeafEntry, error) {
	blk := w.image[int64(absBlock)*xfsBlockSize : (int64(absBlock)+1)*xfsBlockSize]
	magic := u16be(blk, 8)
	want := uint16(xfsDir3LeafNMagic)
	if isLeaf1 {
		want = xfsDir3Leaf1Magic
	}
	if magic != want {
		return nil, fmt.Errorf("leaf block magic %#06x, want %#06x", magic, want)
	}
	stored := u32le(blk, 12)
	zeroed := append([]byte(nil), blk...)
	for i := 12; i < 16; i++ {
		zeroed[i] = 0
	}
	if got := crc32c(zeroed); got != stored {
		return nil, fmt.Errorf("leaf block crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	count := u16be(blk, 56)
	entries := make([]dirLeafEntry, 0, count)
	for i := 0; i < int(count); i++ {
		entries = append(entries, dirLeafEntry{hash: u32be(blk, 64+i*8), addr: u32be(blk, 64+i*8+4)})
	}
	// hash-sorted, non-decreasing
	for i := 1; i < len(entries); i++ {
		if entries[i].hash < entries[i-1].hash {
			return nil, fmt.Errorf("leaf entries not hash-sorted at %d", i)
		}
	}
	return entries, nil
}

func (w *xfsWalker) nodeBlockEntries(absBlock uint64) ([]dirLeafEntry, uint16, error) {
	blk := w.image[int64(absBlock)*xfsBlockSize : (int64(absBlock)+1)*xfsBlockSize]
	if u16be(blk, 8) != xfsDir3NodeMagic {
		return nil, 0, fmt.Errorf("node block magic %#06x, want %#06x", u16be(blk, 8), xfsDir3NodeMagic)
	}
	stored := u32le(blk, 12)
	zeroed := append([]byte(nil), blk...)
	for i := 12; i < 16; i++ {
		zeroed[i] = 0
	}
	if got := crc32c(zeroed); got != stored {
		return nil, 0, fmt.Errorf("node block crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	count := u16be(blk, 56)
	level := u16be(blk, 58)
	entries := make([]dirLeafEntry, 0, count)
	for i := 0; i < int(count); i++ {
		entries = append(entries, dirLeafEntry{hash: u32be(blk, 64+i*8), addr: u32be(blk, 64+i*8+4)})
	}
	for i := 1; i < len(entries); i++ {
		if entries[i].hash < entries[i-1].hash {
			return nil, 0, fmt.Errorf("node entries not hash-sorted at %d", i)
		}
	}
	return entries, level, nil
}

func (w *xfsWalker) freeBlockBests(absBlock uint64) (firstdb uint32, bests []uint16, err error) {
	blk := w.image[int64(absBlock)*xfsBlockSize : (int64(absBlock)+1)*xfsBlockSize]
	if u32be(blk, 0) != xfsDir3FreeMagic {
		return 0, nil, fmt.Errorf("free block magic %#010x, want XDF3", u32be(blk, 0))
	}
	stored := u32le(blk, 4)
	zeroed := append([]byte(nil), blk...)
	zeroed[4], zeroed[5], zeroed[6], zeroed[7] = 0, 0, 0, 0
	if got := crc32c(zeroed); got != stored {
		return 0, nil, fmt.Errorf("free block crc mismatch: stored %#010x computed %#010x", stored, got)
	}
	firstdb = u32be(blk, 48)
	nvalid := u32be(blk, 52)
	nused := u32be(blk, 56)
	if nvalid != nused {
		return 0, nil, fmt.Errorf("free block nvalid %d != nused %d", nvalid, nused)
	}
	if nvalid > dirFreeBestsMax {
		return 0, nil, fmt.Errorf("free block nvalid %d exceeds the %d-entry block", nvalid, dirFreeBestsMax)
	}
	bests = make([]uint16, nvalid)
	for i := range bests {
		bests[i] = u16be(blk, 64+i*2)
	}
	return firstdb, bests, nil
}

// readDirAll decodes all data entries of a directory inode (including
// . and ..) and cross-checks the hash index when present. The caller
// patches the parent ino in the synthetic ".." entry for shortform dirs.
func (w *xfsWalker) readDirAll(n *xfsInode) ([]xfsDirEntry, error) {
	switch n.format {
	case xfsFmtLocal:
		_, entries, err := decodeShortformDir(n.localData)
		if err != nil {
			return nil, fmt.Errorf("inode %d: %w", n.ino, err)
		}
		return entries, nil
	case xfsFmtExtents:
	default:
		return nil, fmt.Errorf("inode %d: bad format %d", n.ino, n.format)
	}

	var dataExtent, leafExtent, freeExtent *xfsExtent
	for i := range n.extents {
		ex := &n.extents[i]
		switch ex.StartOff {
		case 0:
			dataExtent = ex
		case xfsDirLeafDBlock:
			leafExtent = ex
		case xfsDirFreeDBlock:
			freeExtent = ex
		}
	}

	// BLOCK format: single extent, one block holding data and leaf.
	if dataExtent != nil && dataExtent.BlockCount == 1 && len(n.extents) == 1 {
		blk := w.image[int64(dataExtent.StartBlock)*xfsBlockSize : (int64(dataExtent.StartBlock)+1)*xfsBlockSize]
		if u32be(blk, 0) == xfsDir3BlockMagic {
			return w.blockDirEntries(blk)
		}
	}
	if dataExtent == nil {
		return nil, fmt.Errorf("inode %d: no data extent found", n.ino)
	}

	// Collect data entries from all data blocks.
	var decoded []decodedDirEntry
	for i := uint64(0); i < dataExtent.BlockCount; i++ {
		d, err := w.dataBlockEntries(n, dataExtent.StartBlock+i, i)
		if err != nil {
			return nil, fmt.Errorf("inode %d data block %d: %w", n.ino, dataExtent.StartBlock+i, err)
		}
		decoded = append(decoded, d...)
	}
	dataCount := len(decoded)

	// Hash index cross-check.
	if leafExtent != nil {
		blk := w.image[int64(leafExtent.StartBlock)*xfsBlockSize : (int64(leafExtent.StartBlock)+1)*xfsBlockSize]
		switch u16be(blk, 8) {
		case xfsDir3Leaf1Magic:
			leafEnts, err := w.leafBlockEntries(leafExtent.StartBlock, true)
			if err != nil {
				return nil, fmt.Errorf("inode %d: %w", n.ino, err)
			}
			if len(leafEnts) != dataCount {
				return nil, fmt.Errorf("inode %d: LEAF1 holds %d entries, data blocks hold %d", n.ino, len(leafEnts), dataCount)
			}
			if err := w.checkLeafAgainstData(leafEnts, decoded); err != nil {
				return nil, fmt.Errorf("inode %d: %w", n.ino, err)
			}
			ndata := uint64(dataExtent.BlockCount)
			if bestcount := uint64(u32be(blk, 4096-4)); bestcount != ndata {
				return nil, fmt.Errorf("inode %d: LEAF1 bestcount = %d, want %d data blocks", n.ino, bestcount, ndata)
			}
		case xfsDir3NodeMagic:
			keys, level, err := w.nodeBlockEntries(leafExtent.StartBlock)
			if err != nil {
				return nil, fmt.Errorf("inode %d: %w", n.ino, err)
			}
			if level != 1 {
				return nil, fmt.Errorf("inode %d: node level = %d, want 1", n.ino, level)
			}
			if leafExtent.BlockCount != 1 {
				return nil, fmt.Errorf("inode %d: node extent covers %d blocks, want exactly the node block", n.ino, leafExtent.BlockCount)
			}
			// The leaves live right after the node block; find them via
			// the node's own leaf extent (startoff xfsDirLeafDBlock+1).
			var leafStartExtent *xfsExtent
			for i := range n.extents {
				if n.extents[i].StartOff == xfsDirLeafDBlock+1 {
					leafStartExtent = &n.extents[i]
				}
			}
			if leafStartExtent == nil {
				return nil, fmt.Errorf("inode %d: node dir has no leaf extent at dblock %d", n.ino, xfsDirLeafDBlock+1)
			}
			leafStart := leafStartExtent.StartBlock
			var allLeaf []dirLeafEntry
			for i := 0; i < len(keys); i++ {
				leafEnts, err := w.leafBlockEntries(leafStart+uint64(i), false)
				if err != nil {
					return nil, fmt.Errorf("inode %d leaf %d: %w", n.ino, i, err)
				}
				if len(leafEnts) == 0 {
					return nil, fmt.Errorf("inode %d leaf %d: empty", n.ino, i)
				}
				if leafEnts[len(leafEnts)-1].hash != keys[i].hash {
					return nil, fmt.Errorf("inode %d: node key %#x != leaf %d greatest hash %#x", n.ino, keys[i].hash, i, leafEnts[len(leafEnts)-1].hash)
				}
				allLeaf = append(allLeaf, leafEnts...)
			}
			if len(allLeaf) != dataCount {
				return nil, fmt.Errorf("inode %d: NODE leaves hold %d entries, data blocks hold %d", n.ino, len(allLeaf), dataCount)
			}
			if err := w.checkLeafAgainstData(allLeaf, decoded); err != nil {
				return nil, fmt.Errorf("inode %d: %w", n.ino, err)
			}
		default:
			return nil, fmt.Errorf("inode %d: unexpected leaf/node magic %#06x", n.ino, u16be(blk, 8))
		}
	}
	if freeExtent != nil {
		// Free index blocks: free block k covers data blocks
		// [k*dirFreeBestsMax, ...) and sits at dblock
		// xfsDirFreeDBlock+k (kernel xfs_dir2_db_to_fdb). The header
		// check mirrors xfs_dir3_free_header_check: firstdb == k*
		// dirFreeBestsMax, nvalid <= dirFreeBestsMax.
		wantFree := (dataExtent.BlockCount + dirFreeBestsMax - 1) / dirFreeBestsMax
		if freeExtent.BlockCount != wantFree {
			return nil, fmt.Errorf("inode %d: free index covers %d blocks, want %d", n.ino, freeExtent.BlockCount, wantFree)
		}
		var seenBests uint64
		for k := uint64(0); k < freeExtent.BlockCount; k++ {
			firstdb, bests, err := w.freeBlockBests(freeExtent.StartBlock + k)
			if err != nil {
				return nil, fmt.Errorf("inode %d free block %d: %w", n.ino, k, err)
			}
			if want := uint32(k * dirFreeBestsMax); firstdb != want {
				return nil, fmt.Errorf("inode %d free block %d: firstdb = %d, want %d", n.ino, k, firstdb, want)
			}
			seenBests += uint64(len(bests))
		}
		if seenBests != dataExtent.BlockCount {
			return nil, fmt.Errorf("inode %d: free index tracks %d data blocks, want %d", n.ino, seenBests, dataExtent.BlockCount)
		}
	}

	entries := make([]xfsDirEntry, len(decoded))
	for i, d := range decoded {
		entries[i] = d.xfsDirEntry
	}
	return entries, nil
}

func (w *xfsWalker) checkLeafAgainstData(leafEnts []dirLeafEntry, data []decodedDirEntry) error {
	byAddr := make(map[uint32]string, len(data))
	for _, d := range data {
		byAddr[d.addr] = d.Name
	}
	seen := make(map[uint32]bool, len(leafEnts))
	for _, le := range leafEnts {
		name, ok := byAddr[le.addr]
		if !ok {
			return fmt.Errorf("leaf entry addr %#x names no data entry", le.addr)
		}
		if xfsDirHash(name) != le.hash {
			return fmt.Errorf("leaf entry hash %#x mismatch for %q (hash %#x)", le.hash, name, xfsDirHash(name))
		}
		seen[le.addr] = true
	}
	if len(seen) != len(data) {
		return fmt.Errorf("leaves name %d data entries, data blocks hold %d", len(seen), len(data))
	}
	return nil
}

// --- tree walk ---

func joinPath(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

func (w *xfsWalker) walk(fn func(*xfsNodeInfo) error) error {
	w.byPath = map[string]*xfsNodeInfo{}
	w.pathToIno = map[string]uint64{}
	w.dirRefs = map[uint64]int{}
	w.seenForExtents = map[uint64]bool{}

	root := w.inodes[w.sb.Rootino]
	if root == nil {
		return fmt.Errorf("root inode %d not found", w.sb.Rootino)
	}

	type item struct {
		ino       uint64
		path      string
		parentIno uint64
	}
	queue := []item{{root.ino, "", root.ino}}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		n := w.inodes[it.ino]

		node := &xfsNodeInfo{
			Ino:       it.ino,
			IsDir:     n.isDirInode(),
			IsSymlink: n.isSymlinkInode(),
			Format:    n.format,
			Extents:   append([]xfsExtent(nil), n.extents...),
			Nlink:     n.nlink,
			UID:       n.uid,
			GID:       n.gid,
			Size:      n.fileSize,
			Mode:      n.mode,
		}
		node.Path = "/" + it.path

		// Kernel extent check: every block of every extent must decode
		// as a valid (agno, agbno) pair in the superblock's window.
		for _, ex := range node.Extents {
			if err := w.verifyExtentFSB(node.Path, ex); err != nil {
				return err
			}
		}

		// xattrs
		if len(n.attrs) > 0 {
			node.Xattrs = map[string][]byte{}
			for _, a := range n.attrs {
				full, err := attrFullName(a)
				if err != nil {
					return fmt.Errorf("%s: %w", node.Path, err)
				}
				node.Xattrs[full] = a.Value
			}
		}

		// content / extent bookkeeping
		switch {
		case node.IsDir:
		case node.IsSymlink:
			node.Symlink = string(n.localData)
		default:
			var buf []byte
			for _, ex := range n.extents {
				if ex.Unwritten {
					return fmt.Errorf("%s: unwritten extent", node.Path)
				}
				off := int64(ex.StartBlock) * xfsBlockSize
				end := off + int64(ex.BlockCount)*xfsBlockSize
				if end > int64(w.sb.Dblocks)*xfsBlockSize {
					return fmt.Errorf("%s: extent out of image", node.Path)
				}
				buf = append(buf, w.image[off:end]...)
			}
			if !w.seenForExtents[it.ino] {
				w.seenForExtents[it.ino] = true
				for _, ex := range n.extents {
					w.extentSet = append(w.extentSet, [2]uint64{ex.StartBlock, ex.StartBlock + ex.BlockCount})
				}
			}
			if uint64(len(buf)) < n.fileSize {
				return fmt.Errorf("%s: extents too short for file size %d", node.Path, n.fileSize)
			}
			node.Content = buf[:n.fileSize]
		}

		if node.IsDir {
			entries, err := w.readDirAll(n)
			if err != nil {
				return fmt.Errorf("%s: %w", node.Path, err)
			}
			var rest []xfsDirEntry
			var dot, dotdot *xfsDirEntry
			for i := range entries {
				switch entries[i].Name {
				case ".":
					if dot != nil {
						return fmt.Errorf("%s: duplicate . entry", node.Path)
					}
					dot = &entries[i]
				case "..":
					if dotdot != nil {
						return fmt.Errorf("%s: duplicate .. entry", node.Path)
					}
					dotdot = &entries[i]
				default:
					rest = append(rest, entries[i])
				}
			}
			if n.format == xfsFmtLocal {
				// . and .. are implicit in shortform dirs
				dot = &xfsDirEntry{Name: ".", Ino: it.ino, Ftype: xfsFtDir}
				dotdot = &xfsDirEntry{Name: "..", Ino: it.parentIno, Ftype: xfsFtDir}
				rest = entries
			}
			if dot == nil || dot.Ino != it.ino {
				return fmt.Errorf("%s: bad . entry", node.Path)
			}
			if dotdot == nil || dotdot.Ino != it.parentIno {
				var got uint64
				if dotdot != nil {
					got = dotdot.Ino
				}
				return fmt.Errorf("%s: bad .. entry (ino %d, want parent %d)", node.Path, got, it.parentIno)
			}
			// Count references from . and ..
			w.dirRefs[it.ino]++
			w.dirRefs[it.parentIno]++

			node.Children = make([]string, 0, len(rest))
			for _, e := range rest {
				if e.Name == "." || e.Name == ".." {
					return fmt.Errorf("%s: stray %q entry", node.Path, e.Name)
				}
				full := joinPath(it.path, e.Name)
				key := "/" + full
				if _, ok := w.pathToIno[key]; ok {
					return fmt.Errorf("duplicate path %q", key)
				}
				w.pathToIno[key] = e.Ino
				w.dirRefs[e.Ino]++
				child := w.inodes[e.Ino]
				if child == nil {
					return fmt.Errorf("%s: dangling inode %d for entry %q", node.Path, e.Ino, e.Name)
				}
				switch e.Ftype {
				case xfsFtDir:
					if !child.isDirInode() {
						return fmt.Errorf("%s: entry %q: not a directory inode", node.Path, e.Name)
					}
				case xfsFtRegFile:
					if child.isDirInode() || child.isSymlinkInode() {
						return fmt.Errorf("%s: entry %q: not a regular file inode", node.Path, e.Name)
					}
				case xfsFtSymlink:
					if !child.isSymlinkInode() {
						return fmt.Errorf("%s: entry %q: not a symlink inode", node.Path, e.Name)
					}
				default:
					return fmt.Errorf("%s: entry %q: bad ftype %d", node.Path, e.Name, e.Ftype)
				}
				node.Children = append(node.Children, e.Name)
				queue = append(queue, item{e.Ino, full, it.ino})
			}
		}

		w.nodes = append(w.nodes, node)
		w.byPath[node.Path] = node
		if err := fn(node); err != nil {
			return err
		}
	}
	return nil
}

func (w *xfsWalker) checkExtentsDisjoint() error {
	r := append([][2]uint64(nil), w.extentSet...)
	sort.Slice(r, func(i, j int) bool { return r[i][0] < r[j][0] })
	limit := uint64(w.sb.Dblocks)
	for i, x := range r {
		if x[1] > limit {
			return fmt.Errorf("extent at block %d out of image", x[0])
		}
		if i > 0 && r[i][0] < r[i-1][1] {
			return fmt.Errorf("extents overlap at blocks [%d, %d) and previous [%d, %d)", r[i][0], r[i][1], r[i-1][0], r[i-1][1])
		}
	}
	return nil
}

func (w *xfsWalker) checkNlinkConsistency() error {
	for ino, n := range w.inodes {
		if ino == 129 || ino == 130 {
			continue // rbmino/rsumino are unlinked
		}
		if refs := w.dirRefs[ino]; uint32(refs) != n.nlink {
			return fmt.Errorf("ino %d: nlink %d != directory references %d", ino, n.nlink, refs)
		}
	}
	return nil
}

package disk

import (
	"fmt"
	"math/bits"
	"os"
	"sort"
)

func stModeForEntry(e *xfsPlanEntry) uint16 {
	perm := uint16(e.mode & 0o7777)
	switch {
	case e.isDir:
		return 0o040000 | perm
	case e.isSy:
		return 0o120777 // symlinks: 0777
	default:
		return 0o100000 | perm
	}
}

func buildSuperBlock(uuid [16]byte, dblocks, agblocks uint64, icount, ifree, fdblocks uint64) ([]byte, error) {
	var fname [12]byte
	copy(fname[:], "rootfs")
	// sb_logstart is an fsbno, not an absolute block: the kernel and
	// repair decode the log as (agno << sb_agblklog) | agbno. The log
	// lives at the end of the last allocation group; computing the AG
	// relative offset in signed arithmetic refuses geometries where the
	// log does not fit (it would otherwise wrap and point outside the
	// filesystem).
	logRel := xfsLogStartRel(dblocks, agblocks)
	if logRel < 16 {
		return nil, fmt.Errorf("xfs image geometry: internal log offset %d is inside the last allocation group's reserved blocks (%d blocks, %d per AG)", logRel, dblocks, agblocks)
	}
	aginfoLog := uint(bits.Len(uint(agblocks - 1)))
	logAG := uint64(xfsAGCount - 1)
	logFSB := (logAG << aginfoLog) | uint64(logRel)
	sb := &xfsSuperBlock{
		Magicnum:  xfsSBMagic,
		Blocksize: xfsBlockSize,
		Dblocks:   dblocks,
		UUID:      uuid,
		Logstart:  logFSB,
		Rootino:   128, Rbmino: 129, Rsumino: 130,
		Rextsize: 1,
		Agblocks: uint32(agblocks), Agcount: xfsAGCount,
		Logblocks:  xfsLogBlocks,
		Versionnum: 0xb4b5,
		Sectsize:   512, Inodesize: 512, Inopb: 8,
		Fname:    fname,
		Blocklog: 12, Sectlog: 9, Inodelog: 9, InopbLog: 3,
		Agblklog:   uint8(bits.Len(uint(agblocks - 1))),
		Inprogress: 0, ImaxPct: 25,
		Icount: icount, Ifree: ifree, Fdblocks: fdblocks,
		Uquotino: ^uint64(0), Gquotino: ^uint64(0), Pquotino: ^uint64(0),
		Qflags: 0, Flags: 0, SharedVn: 0,
		InoAlign: 4, Unit: 0, Width: 0, // v5: XFS_INODE_BIG_CLUSTER_SIZE * (inodesize/256) >> blocklog — matches mkfs.xfs
		DirBlkLog: 0, LogSectLog: 0, LogSectSize: 0, Logsunit: 1,
		Features2: 0x18a, BadFeatures2: 0x18a,
		FeaturesCompat: 0, FeaturesROCompat: 0, FeaturesIncompat: 0x1, FeaturesLogIncompat: 0,
		SpinoAlign: 0, // only valid with XFS_SB_FEAT_INCOMPAT_SPINODES
		LSN:        0,
		MetaUUID:   uuid,
	}
	return sb.encode(), nil
}

func writeXFSImage(path string, plan *xfsPlan, uuid [16]byte, dblocks, agblocks uint64, cnt *xfsCounters) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create image %s: %w", path, err)
	}
	defer f.Close()
	if err := f.Truncate(int64(dblocks) * xfsBlockSize); err != nil {
		return fmt.Errorf("truncate image: %w", err)
	}

	// Node table for inode writing, including rbmino/rsumino.
	inos := map[uint64]*xfsPlanEntry{}
	for _, e := range plan.entries {
		inos[e.ino] = e
	}
	rbmino := &xfsPlanEntry{rel: "rbmino", isFile: true, mode: 0o100644, ino: 129, format: xfsFmtExtents, hlGroup: -1}
	rsumino := &xfsPlanEntry{rel: "rsumino", isFile: true, mode: 0o100644, ino: 130, format: xfsFmtExtents, hlGroup: -1}
	inos[129] = rbmino
	inos[130] = rsumino

	nlinkOf := func(e *xfsPlanEntry) uint32 {
		switch {
		case e.isDir:
			n := uint32(2)
			for _, c := range plan.children[e.rel] {
				if c.isDir {
					n++
				}
			}
			return n
		case e.hlGroup >= 0:
			return uint32(len(plan.hlGroups[e.hlGroup]))
		default:
			return 1
		}
	}

	// Distinct inodes (hardlink aliases share) plus rbmino/rsumino.
	distinct := map[uint64]bool{129: true, 130: true}
	for _, e := range plan.entries {
		distinct[e.ino] = true
	}
	usedInodes := uint64(len(distinct))
	chunksNeeded := plan.chunksNeeded
	icount := chunksNeeded * xfsInodesPerChunk
	ifree := icount - usedInodes

	// Per-AG free extents and totals.
	type agFreeInfo struct {
		free    [][2]uint64
		total   uint64
		longest uint64
	}
	agFree := make([]agFreeInfo, xfsAGCount)
	var fdblocks uint64
	for ag := uint64(0); ag < xfsAGCount; ag++ {
		fe := plan.alloc.freeExtents(ag)
		var total, longest uint64
		for _, r := range fe {
			total += r[1] - r[0]
			if r[1]-r[0] > longest {
				longest = r[1] - r[0]
			}
		}
		agFree[ag] = agFreeInfo{free: fe, total: total, longest: longest}
		fdblocks += total
	}

	// --- write file data ---
	for _, e := range plan.entries {
		if !e.isFile {
			continue
		}
		// hardlink aliases share the representative's blocks
		if e.hlGroup >= 0 && plan.entries[plan.hlGroups[e.hlGroup][0]] != e {
			continue
		}
		for _, x := range e.extents {
			absOff := int64(x.StartBlock) * xfsBlockSize
			if _, err := f.WriteAt(e.data, absOff); err != nil {
				return fmt.Errorf("write file %q: %w", e.rel, err)
			}
		}
	}
	// rbmino/rsumino have no blocks (size 0).
	_, _ = rbmino, rsumino

	// --- write directory blocks ---
	for _, e := range plan.entries {
		if !e.isDir || len(e.dirBlocks) == 0 {
			continue
		}
		pos := 0
		for _, x := range e.extents {
			for j := uint64(0); j < x.BlockCount && pos < len(e.dirBlocks); j++ {
				absOff := int64(x.StartBlock+j) * xfsBlockSize
				if _, err := f.WriteAt(e.dirBlocks[pos], absOff); err != nil {
					return fmt.Errorf("write dir %q block: %w", e.rel, err)
				}
				pos++
			}
		}
	}

	// --- write inode chunks in AG 0 ---
	for c := uint64(0); c < chunksNeeded; c++ {
		chunkAgbno := uint64(16) + c*8
		for slot := uint64(0); slot < xfsInodesPerChunk; slot++ {
			ino := uint64(128) + c*xfsInodesPerChunk + slot
			e := inos[ino]
			if e == nil {
				// Free slot in an allocated chunk: XFS requires every
				// slot to be a valid inode (magic, version, next_unlinked).
				n := &xfsInode{ino: ino}
				inodeBytes, err := encodeXFSIno(n, uuid)
				if err != nil {
					return fmt.Errorf("encode free inode %d: %w", ino, err)
				}
				chunkAgbno := uint64(16) + c*8
				absOff := int64(chunkAgbno+slot/xfsInodesPerBlock) * xfsBlockSize
				inodeOff := absOff + int64(slot%xfsInodesPerBlock)*xfsInodeSize
				if _, err := f.WriteAt(inodeBytes, inodeOff); err != nil {
					return fmt.Errorf("write free inode %d: %w", ino, err)
				}
				continue
			}
			mode := stModeForEntry(e)
			n := &xfsInode{
				path: e.rel, ino: ino, mode: mode,
				nlink: nlinkOf(e), uid: clampUid(e.uid), gid: clampGid(e.gid),
				isDir: e.isDir, isSymlink: e.isSy, linkTarget: e.linkTarget,
				extents: e.extents, format: e.format,
				fileSize: e.fileSize, nblocks: e.nblocks,
				localData: e.localData,
			}
			attrs, err := buildXattrList(e.xattrs)
			if err != nil {
				return fmt.Errorf("file %q: %w", "/"+e.rel, err)
			}
			n.attrs = attrs
			absOff := int64(chunkAgbno+slot/xfsInodesPerBlock) * xfsBlockSize
			inodeOff := absOff + int64(slot%xfsInodesPerBlock)*xfsInodeSize
			inodeBytes, err := encodeXFSIno(n, uuid)
			if err != nil {
				return fmt.Errorf("encode inode %d: %w", ino, err)
			}
			if _, err := f.WriteAt(inodeBytes, inodeOff); err != nil {
				return fmt.Errorf("write inode %d: %w", ino, err)
			}
		}
	}

	// --- compute inode btree records (AG 0 only) ---
	inobtRecs := make([][3]uint64, 0, chunksNeeded)
	for c := uint64(0); c < chunksNeeded; c++ {
		startino := uint64(16+c*8) * xfsInodesPerBlock
		mask := uint64(0)
		freecount := uint32(0)
		for slot := uint64(0); slot < xfsInodesPerChunk; slot++ {
			ino := uint64(128) + c*xfsInodesPerChunk + slot
			if !distinct[ino] {
				mask |= 1 << slot
				freecount++
			}
		}
		inobtRecs = append(inobtRecs, [3]uint64{startino, uint64(freecount), mask})
	}

	// inobt blocks: one leaf block up to maxInobtRec records; if more,
	// leave headroom by placing leaves first and one root after them.
	maxInobtRec := (xfsBlockSize - xfsBtreeV5HeaderLen) / 16
	nLeaf := (uint64(len(inobtRecs)) + uint64(maxInobtRec) - 1) / uint64(maxInobtRec)
	if nLeaf == 0 {
		nLeaf = 1
	}
	inobtLevel := 1
	if nLeaf > 1 {
		inobtLevel = 2
	}
	numInodeBlocks := nLeaf
	if nLeaf > 1 {
		numInodeBlocks = nLeaf + 1
	}
	if numInodeBlocks > 13 {
		return fmt.Errorf("too many inodes for inode btree metadata (%d chunks)", chunksNeeded)
	}
	inobtRoot := uint32(3) + uint32(numInodeBlocks) - 1

	// --- write AG metadata ---
	totalFree := uint64(0)
	for ag := uint64(0); ag < xfsAGCount; ag++ {
		totalFree += agFree[ag].total
	}
	sbBytes, err := buildSuperBlock(uuid, dblocks, agblocks, icount, ifree, totalFree)
	if err != nil {
		return err
	}

	for ag := uint64(0); ag < xfsAGCount; ag++ {
		agLen := agblocks
		if ag == xfsAGCount-1 {
			agLen = dblocks - (xfsAGCount-1)*agblocks
		}
		base := ag * agblocks * xfsBlockSize
		writeBlock := func(agbno uint64, data []byte) error {
			if agbno >= agLen {
				return fmt.Errorf("ag %d: block %d out of allocation group (len %d)", ag, agbno, agLen)
			}
			_, err := f.WriteAt(data, int64(base+agbno*xfsBlockSize))
			return err
		}

		free := agFree[ag]
		// BNOBT (agbno 1) and CNTBT (agbno 2), single leaf blocks.
		bno := encodeBtreeBlockV5(xfsBtreeBlockV5{
			Magic: xfsABTBMagic, Level: 0, Numrecs: uint16(len(free.free)),
			Leftsib: xfsNullAgBlock, Rightsib: xfsNullAgBlock,
			Block: (ag*agblocks + 1) * 8, Owner: uint32(ag), UUID: uuid,
		}, len(free.free), func(dst []byte) {
			for i, r := range free.free {
				putBE32(dst, i*8, uint32(r[0]))
				putBE32(dst, i*8+4, uint32(r[1]-r[0]))
			}
		})
		cntRecs := append([][2]uint64(nil), free.free...)
		sort.Slice(cntRecs, func(i, j int) bool {
			li, lj := cntRecs[i][1]-cntRecs[i][0], cntRecs[j][1]-cntRecs[j][0]
			if li == lj {
				return cntRecs[i][0] < cntRecs[j][0]
			}
			return li < lj
		})
		cntBlk := encodeBtreeBlockV5(xfsBtreeBlockV5{
			Magic: xfsABTCMagic, Level: 0, Numrecs: uint16(len(cntRecs)),
			Leftsib: xfsNullAgBlock, Rightsib: xfsNullAgBlock,
			Block: (ag*agblocks + 2) * 8, Owner: uint32(ag), UUID: uuid,
		}, len(cntRecs), func(dst []byte) {
			// The on-disk record for both alloc btrees is
			// {ar_startblock, ar_blockcount}. Only the key order
			// inside the cntbt leaf (by length) differs.
			for i, r := range cntRecs {
				putBE32(dst, i*8, uint32(r[0]))
				putBE32(dst, i*8+4, uint32(r[1]-r[0]))
			}
		})
		if err := writeBlock(1, bno); err != nil {
			return err
		}
		if err := writeBlock(2, cntBlk); err != nil {
			return err
		}

		// INOBT blocks (agbno 3+); AG 1-3 get a single empty leaf.
		if ag == 0 {
			for b := uint64(0); b < nLeaf; b++ {
				lo := b * uint64(maxInobtRec)
				hi := lo + uint64(maxInobtRec)
				if hi > uint64(len(inobtRecs)) {
					hi = uint64(len(inobtRecs))
				}
				recs := inobtRecs[lo:hi]
				// Leaves of a multi-leaf inobt must form a sibling chain;
				// the kernel's btree increment walks rightsib across leaves.
				leftSib := uint32(xfsNullAgBlock)
				if b > 0 {
					leftSib = uint32(3 + b - 1)
				}
				rightSib := uint32(xfsNullAgBlock)
				if b+1 < nLeaf {
					rightSib = uint32(3 + b + 1)
				}
				blk := encodeBtreeBlockV5(xfsBtreeBlockV5{
					Magic: xfsIBTMagic, Level: 0, Numrecs: uint16(len(recs)),
					Leftsib: leftSib, Rightsib: rightSib,
					Block: (ag*agblocks + 3 + b) * 8, Owner: uint32(ag), UUID: uuid,
				}, len(recs), func(dst []byte) {
					for i, r := range recs {
						putBE32(dst, i*16, uint32(r[0]))
						putBE32(dst, i*16+4, uint32(r[1]))
						putBE64(dst, i*16+8, r[2])
					}
				})
				if err := writeBlock(3+b, blk); err != nil {
					return err
				}
			}
			if nLeaf > 1 {
				keys := make([]uint32, nLeaf)
				befores := make([]uint32, nLeaf)
				for b := uint64(0); b < nLeaf; b++ {
					keys[b] = uint32(inobtRecs[b*uint64(maxInobtRec)][0])
					befores[b] = uint32(3 + b)
				}
				root := encodeInodeBtreeRoot(xfsBtreeBlockV5{
					Magic: xfsIBTMagic, Level: 1, Numrecs: uint16(len(keys)),
					Leftsib: xfsNullAgBlock, Rightsib: xfsNullAgBlock,
					Block: (ag*agblocks + uint64(inobtRoot)) * 8, Owner: uint32(ag), UUID: uuid,
				}, keys, befores)
				if err := writeBlock(uint64(inobtRoot), root); err != nil {
					return err
				}
			}
		} else {
			blk := encodeBtreeBlockV5(xfsBtreeBlockV5{
				Magic: xfsIBTMagic, Level: 0, Numrecs: 0,
				Leftsib: xfsNullAgBlock, Rightsib: xfsNullAgBlock,
				Block: (ag*agblocks + 3) * 8, Owner: uint32(ag), UUID: uuid,
			}, 0, func(dst []byte) {})
			if err := writeBlock(3, blk); err != nil {
				return err
			}
		}

		// AG headers
		var unlinked [64]uint32
		for i := range unlinked {
			unlinked[i] = 0xffffffff
		}
		agf := &xfsAGF{
			Magicnum: xfsAGFmagic, Versionnum: 1, Seqno: uint32(ag), Length: uint32(agLen),
			BnoRoot: 1, CntRoot: 2, RmapRoot: xfsNullAgBlock,
			BnoLevel: 1, CntLevel: 1, RmapLevel: 0,
			Freeblks: uint32(free.total), Longest: uint32(free.longest), Btreeblks: 2,
			UUID:         uuid,
			RefCountRoot: xfsNullAgBlock,
		}
		agiRoot := inobtRoot
		agiLevel := inobtLevel
		agiIblocks := uint32(numInodeBlocks)
		if ag != 0 {
			agiRoot = 3
			agiLevel = 1
			agiIblocks = 1
		}
		agi := &xfsAGI{
			Magicnum: xfsAGImagic, Versionnum: 1, Seqno: uint32(ag), Length: uint32(agLen),
			Root: agiRoot, Level: uint32(agiLevel),
			Newino: 0, Dirino: 0xffffffff,
			Unlinked: unlinked, UUID: uuid,
			FreeRoot: xfsNullAgBlock, FreeLevel: 0,
			Iblocks: agiIblocks, Fblocks: 0,
		}
		if ag == 0 {
			agi.Count = uint32(icount)
			agi.Freecount = uint32(ifree)
			agi.Newino = 128
		}
		var agflBlocks [119]uint32
		for i := range agflBlocks {
			agflBlocks[i] = xfsNullAgBlock
		}
		agfl := &xfsAGFL{Magicnum: xfsAGFLmagic, Seqno: uint32(ag), UUID: uuid, Blocks: agflBlocks}

		// Sector-sized pieces of the AG's first block.
		sb := make([]byte, 0, xfsBlockSize)
		sb = append(sb, sbBytes...)
		// primary superblock occupies the 512-byte sector; AGF/AGI/AGFL next
		chunk := make([]byte, xfsBlockSize)
		copy(chunk[0:512], sbBytes)
		copy(chunk[512:1024], agf.encode())
		copy(chunk[1024:1536], agi.encode())
		copy(chunk[1536:2048], agfl.encode())
		if _, err := f.WriteAt(chunk, int64(base)); err != nil {
			return err
		}
	}

	return nil
}

func clampUid(v int) uint32 {
	if v < 0 {
		return 0
	}
	return uint32(v)
}

func clampGid(v int) uint32 {
	if v < 0 {
		return 0
	}
	return uint32(v)
}

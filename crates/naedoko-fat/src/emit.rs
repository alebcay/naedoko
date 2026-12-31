//! FAT32 allocation and emission.

use std::collections::VecDeque;

use naedoko_block::BlockDevice;

use crate::{Dir, Fat32Image, FatError, File};

const FAT_EOC: u32 = 0x0FFFFFFF;
const FAT_MEDIA: u8 = 0xF8;
const FAT_CLUSTER0: u32 = 2;
const ATTR_VOLUME_LABEL: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;

fn capacity_exceeded(needed_clusters: u32, max_clusters: u32, bpc: u64) -> FatError {
    let needed_bytes = u64::from(needed_clusters).saturating_mul(bpc);
    let available_bytes = u64::from(max_clusters).saturating_mul(bpc);
    FatError::CapacityExceeded {
        needed_bytes,
        available_bytes,
    }
}

fn used_clusters(next_cluster: u32) -> Result<u32, FatError> {
    next_cluster
        .checked_sub(FAT_CLUSTER0)
        .ok_or_else(|| FatError::Io(std::io::Error::other("next_cluster underflow")))
}

impl Fat32Image {
    /// Streams the complete filesystem to `dst`: boot sector, FSInfo,
    /// both FATs, the directory clusters, the file data. Consumes the
    /// builder. Deterministic: the byte output depends only on the
    /// model and the constructor arguments.
    pub fn write_into(mut self, dst: &mut (dyn BlockDevice + '_)) -> Result<(), FatError> {
        self.allocate()?;
        self.write_directories(dst)?;
        self.write_file_data(dst)?;
        self.write_fats(dst)?;
        self.write_boot_sectors(dst)?;
        Ok(())
    }

    fn bytes_per_cluster(&self) -> u64 {
        u64::from(self.sectors_per_cluster) * 512
    }

    fn data_start_sector(&self) -> u64 {
        u64::from(self.reserved_sectors) + 2 * u64::from(self.fat_sectors)
    }

    fn cluster_sector(&self, cluster: u32) -> Result<u64, FatError> {
        let data_start = self.data_start_sector();
        let offset_clusters = u64::from(cluster.checked_sub(FAT_CLUSTER0).ok_or_else(|| {
            FatError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cluster below 2",
            ))
        })?) * u64::from(self.sectors_per_cluster);
        data_start.checked_add(offset_clusters).ok_or_else(|| {
            FatError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cluster sector overflow",
            ))
        })
    }

    fn cluster_offset(&self, cluster: u32) -> Result<u64, FatError> {
        let sector = self.cluster_sector(cluster)?;
        sector.checked_mul(512).ok_or_else(|| {
            FatError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cluster offset overflow",
            ))
        })
    }

    fn allocate(&mut self) -> Result<(), FatError> {
        let bpc = self.bytes_per_cluster();
        // BFS over directories so parents get lower cluster numbers.
        // Collect directory paths in BFS order, then assign.
        let mut bfs_paths: Vec<Vec<String>> = Vec::new();
        let mut queue: VecDeque<Vec<String>> = VecDeque::from([Vec::new()]); // root = empty path
        while let Some(path) = queue.pop_front() {
            bfs_paths.push(path.clone());
            // Find dir at path to enqueue its children.
            let dir = dir_ref(&self.root, &path).ok_or_else(|| {
                FatError::Io(std::io::Error::other("internal: dir not found in BFS"))
            })?;
            for child_name in dir.children.keys() {
                let mut child_path = path.clone();
                child_path.push(child_name.clone());
                queue.push_back(child_path);
            }
        }

        // Early check: each directory must fit in one cluster.
        for path in &bfs_paths {
            let dir = dir_ref(&self.root, path).ok_or_else(|| {
                FatError::Io(std::io::Error::other(
                    "internal: dir not found for size check",
                ))
            })?;
            let file_entries: usize = dir
                .files
                .values()
                .map(|f| {
                    if let Some(long) = &f.long_name {
                        // LFN entries for long name plus one 8.3 entry
                        let units: Vec<u16> = long.encode_utf16().collect();
                        let with_term = units.len() + 1;
                        let lfn = with_term.div_ceil(13);
                        1 + lfn
                    } else {
                        1
                    }
                })
                .sum();
            let entries = if path.is_empty() {
                1usize
                    .checked_add(dir.children.len())
                    .and_then(|v| v.checked_add(file_entries))
                    .ok_or_else(|| FatError::Io(std::io::Error::other("entry count overflow")))?
            } else {
                2usize
                    .checked_add(dir.children.len())
                    .and_then(|v| v.checked_add(file_entries))
                    .ok_or_else(|| FatError::Io(std::io::Error::other("entry count overflow")))?
            };
            let needed_bytes = (entries as u64)
                .checked_mul(32)
                .ok_or_else(|| FatError::Io(std::io::Error::other("needed bytes overflow")))?;
            if needed_bytes > bpc {
                let display = if path.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", path.join("/"))
                };
                return Err(FatError::DirectoryTooLarge {
                    path: display,
                    needed_bytes,
                    available_bytes: bpc,
                });
            }
        }

        for path in &bfs_paths {
            let used = used_clusters(self.next_cluster)?;
            if used >= self.max_clusters {
                let needed_clusters = used.checked_add(1).ok_or_else(|| {
                    FatError::Io(std::io::Error::other("needed clusters overflow"))
                })?;
                return Err(capacity_exceeded(needed_clusters, self.max_clusters, bpc));
            }
            let cluster = self.next_cluster;
            // Mutate dir to assign cluster.
            let dir_mut = dir_mut(&mut self.root, path).ok_or_else(|| {
                FatError::Io(std::io::Error::other("internal: dir mut not found"))
            })?;
            dir_mut.cluster = cluster;
            self.fat.insert(cluster, FAT_EOC);
            self.next_cluster = self
                .next_cluster
                .checked_add(1)
                .ok_or_else(|| FatError::Io(std::io::Error::other("next_cluster overflow")))?;
        }

        // File data clusters in path order (sorted).
        let mut file_paths: Vec<String> = Vec::new();
        collect_file_paths(&self.root, String::new(), &mut file_paths);
        file_paths.sort();

        for path in &file_paths {
            let file_len = {
                let f = file_ref(&self.root, path)
                    .ok_or_else(|| FatError::Io(std::io::Error::other("file not found")))?;
                f.data.len() as u64
            };
            let count_u64 = if file_len == 0 {
                1
            } else {
                file_len.div_ceil(bpc)
            };
            let count = u32::try_from(count_u64).map_err(|_| {
                FatError::Io(std::io::Error::other("file cluster count does not fit u32"))
            })?;
            if count == 0 {
                // Should not happen because div_ceil with non-zero gives >=1, zero case gives 1.
                continue;
            }
            let used = used_clusters(self.next_cluster)?;
            let needed = used
                .checked_add(count)
                .ok_or_else(|| FatError::Io(std::io::Error::other("needed overflow")))?;
            if needed > self.max_clusters {
                return Err(capacity_exceeded(needed, self.max_clusters, bpc));
            }
            let start = self.next_cluster;
            let fmut = file_mut(&mut self.root, path)
                .ok_or_else(|| FatError::Io(std::io::Error::other("file mut not found")))?;
            fmut.cluster = start;
            for i in 0..count {
                let cl = self.next_cluster;
                let next = if i == count - 1 {
                    FAT_EOC
                } else {
                    cl.checked_add(1)
                        .ok_or_else(|| FatError::Io(std::io::Error::other("fat next overflow")))?
                };
                self.fat.insert(cl, next);
                self.next_cluster = self
                    .next_cluster
                    .checked_add(1)
                    .ok_or_else(|| FatError::Io(std::io::Error::other("next_cluster overflow")))?;
            }
        }
        Ok(())
    }

    fn write_directories(&self, dst: &mut (dyn BlockDevice + '_)) -> Result<(), FatError> {
        // BFS queue mirrors Go's writeDirectories: root first, then each level.
        // First-level subdirectories carry 0 in their ".." entry: the FAT32
        // spec's root-directory special case, what fsck.fat 4.2 requires, and
        // Go parity. A 5d-era divergence wrote the root cluster (2) instead;
        // the first Rust oracle CI run rejected it ("Invalid '..' entry in
        // the second slot") and the divergence is reversed.
        let mut queue: VecDeque<(&Dir, u32, bool)> = VecDeque::new();
        // (dir, parent_cluster, is_root)
        queue.push_back((&self.root, 0, true));
        while let Some((dir, parent_cluster, is_root)) = queue.pop_front() {
            self.write_dir(dst, dir, parent_cluster, is_root)?;
            for child in dir.children.values() {
                let p = if is_root { 0 } else { dir.cluster };
                queue.push_back((child, p, false));
            }
        }
        Ok(())
    }

    fn write_dir(
        &self,
        dst: &mut (dyn BlockDevice + '_),
        dir: &Dir,
        parent_cluster: u32,
        is_root: bool,
    ) -> Result<(), FatError> {
        let mut buf = Vec::new();
        if is_root {
            let e = make_dir_entry(&crate::names::padded_11("ESP"), ATTR_VOLUME_LABEL, 0, 0);
            buf.extend_from_slice(&e);
        } else {
            let dot = make_dir_entry(&pad83_dot(1), ATTR_DIRECTORY, dir.cluster, 0);
            buf.extend_from_slice(&dot);
            let dotdot = make_dir_entry(&pad83_dot(2), ATTR_DIRECTORY, parent_cluster, 0);
            buf.extend_from_slice(&dotdot);
        }
        for child in dir.children.values() {
            let e = make_dir_entry(
                &crate::names::padded_11(&child.name),
                ATTR_DIRECTORY,
                child.cluster,
                0,
            );
            buf.extend_from_slice(&e);
        }
        for file in dir.files.values() {
            let size = u32::try_from(file.data.len()).map_err(|_| {
                FatError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "file size does not fit u32",
                ))
            })?;
            if let Some(long) = &file.long_name {
                let padded = crate::names::padded_11(&file.name);
                let checksum = crate::lfn_checksum(&padded);
                for lfn in crate::lfn_entries(long, checksum) {
                    buf.extend_from_slice(&lfn);
                }
            }
            let e = make_dir_entry(
                &crate::names::padded_11(&file.name),
                ATTR_ARCHIVE,
                file.cluster,
                size,
            );
            buf.extend_from_slice(&e);
        }
        self.write_cluster(dst, dir.cluster, &buf)?;
        Ok(())
    }

    fn write_file_data(&self, dst: &mut (dyn BlockDevice + '_)) -> Result<(), FatError> {
        let mut file_paths: Vec<String> = Vec::new();
        collect_file_paths(&self.root, String::new(), &mut file_paths);
        file_paths.sort();
        let bpc = self.bytes_per_cluster();
        for path in &file_paths {
            let file = file_ref(&self.root, path).ok_or_else(|| {
                FatError::Io(std::io::Error::other("file ref missing in write_file_data"))
            })?;
            let mut cluster = file.cluster;
            let mut data = file.data.as_slice();
            loop {
                let chunk_len = std::cmp::min(data.len(), bpc as usize);
                let chunk = &data[..chunk_len];
                self.write_cluster(dst, cluster, chunk)?;
                data = &data[chunk_len..];
                // allocate inserts every chain cluster, so a missing entry
                // is an invariant violation, not a silent truncation.
                let next = *self
                    .fat
                    .get(&cluster)
                    .ok_or(FatError::MissingFatEntry { cluster })?;
                if next == FAT_EOC || data.is_empty() {
                    break;
                }
                cluster = next;
            }
        }
        Ok(())
    }

    /// Writes `data` into `cluster`, zero-padding to the cluster size.
    ///
    /// Every directory must fit in a single cluster; this matches the Go
    /// anchor's ESP use case where directories contain only a few entries
    /// and avoids multi-cluster directory chains.
    fn write_cluster(
        &self,
        dst: &mut (dyn BlockDevice + '_),
        cluster: u32,
        data: &[u8],
    ) -> Result<(), FatError> {
        let off = self.cluster_offset(cluster)?;
        let bpc = self.bytes_per_cluster() as usize;
        if data.len() > bpc {
            return Err(FatError::CapacityExceeded {
                needed_bytes: data.len() as u64,
                available_bytes: bpc as u64,
            });
        }
        let mut buf = vec![0u8; bpc];
        buf[..data.len()].copy_from_slice(data);
        dst.write_at(off, &buf).map_err(FatError::Io)?;
        Ok(())
    }

    fn write_fats(&self, dst: &mut (dyn BlockDevice + '_)) -> Result<(), FatError> {
        let fat_len = self.fat_sectors as usize * 512;
        let mut fat_bytes = vec![0u8; fat_len];
        fat_bytes[0..4].copy_from_slice(&0x0FFFFFF8u32.to_le_bytes());
        fat_bytes[4..8].copy_from_slice(&FAT_EOC.to_le_bytes());
        for (cluster, next) in &self.fat {
            let off = (*cluster as usize)
                .checked_mul(4)
                .ok_or_else(|| FatError::Io(std::io::Error::other("fat offset overflow")))?;
            if off + 4 > fat_bytes.len() {
                return Err(FatError::Io(std::io::Error::other(
                    "fat entry beyond fat size",
                )));
            }
            fat_bytes[off..off + 4].copy_from_slice(&next.to_le_bytes());
        }
        for copy_idx in 0u32..2 {
            let off = (u64::from(self.reserved_sectors)
                + u64::from(copy_idx) * u64::from(self.fat_sectors))
            .checked_mul(512)
            .ok_or_else(|| FatError::Io(std::io::Error::other("fat copy offset overflow")))?;
            dst.write_at(off, &fat_bytes).map_err(FatError::Io)?;
        }
        Ok(())
    }

    fn write_boot_sectors(&self, dst: &mut (dyn BlockDevice + '_)) -> Result<(), FatError> {
        let mut boot = [0u8; 512];
        boot[0] = 0xEB;
        boot[1] = 0x58;
        boot[2] = 0x90;
        boot[3..11].copy_from_slice(b"mkfs.fat");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = self.sectors_per_cluster as u8;
        boot[14..16].copy_from_slice(&(self.reserved_sectors as u16).to_le_bytes());
        boot[16] = 2;
        // 17..19 root entries 0
        // 19..21 total sectors16 0
        boot[21] = FAT_MEDIA;
        // 22..24 FAT size16 0
        boot[24..26].copy_from_slice(&32u16.to_le_bytes());
        boot[26..28].copy_from_slice(&64u16.to_le_bytes());
        boot[28..32].copy_from_slice(&self.hidden_sectors.to_le_bytes());
        boot[32..36].copy_from_slice(&self.total_sectors.to_le_bytes());
        boot[36..40].copy_from_slice(&self.fat_sectors.to_le_bytes());
        // 40..42 extended flags 0
        // 42..44 fs version 0
        boot[44..48].copy_from_slice(&FAT_CLUSTER0.to_le_bytes());
        boot[48..50].copy_from_slice(&1u16.to_le_bytes());
        boot[50..52].copy_from_slice(&6u16.to_le_bytes());
        boot[64] = 0x80;
        boot[66] = 0x29;
        boot[67..71].copy_from_slice(&0x4F534544u32.to_le_bytes());
        boot[71..82].copy_from_slice(b"ESP        ");
        boot[82..90].copy_from_slice(b"FAT32   ");
        boot[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());

        for sector in [0u32, 6u32] {
            let off = u64::from(sector) * 512;
            dst.write_at(off, &boot).map_err(FatError::Io)?;
        }

        let mut fsinfo = [0u8; 512];
        fsinfo[0..4].copy_from_slice(&0x41615252u32.to_le_bytes());
        fsinfo[484..488].copy_from_slice(&0x61417272u32.to_le_bytes());
        let bpc = self.bytes_per_cluster();
        let used = self.next_cluster.checked_sub(FAT_CLUSTER0).ok_or_else(|| {
            let available_bytes = u64::from(self.max_clusters).saturating_mul(bpc);
            let needed_bytes = available_bytes.saturating_add(bpc);
            FatError::CapacityExceeded {
                needed_bytes,
                available_bytes,
            }
        })?;
        let free = self.max_clusters.checked_sub(used).ok_or_else(|| {
            let available_bytes = u64::from(self.max_clusters).saturating_mul(bpc);
            let needed_bytes = u64::from(used).saturating_mul(bpc);
            FatError::CapacityExceeded {
                needed_bytes,
                available_bytes,
            }
        })?;
        fsinfo[488..492].copy_from_slice(&free.to_le_bytes());
        fsinfo[492..496].copy_from_slice(&self.next_cluster.to_le_bytes());
        fsinfo[508..512].copy_from_slice(&0xAA550000u32.to_le_bytes());
        dst.write_at(512, &fsinfo).map_err(FatError::Io)?;
        // Go's writeBootSectors writes FSInfo only at sector 1. This
        // port writes the backup copy at sector 7 (backup boot sector 6
        // plus one) so the image is self-consistent and mirrors
        // mkfs.fat, intentionally diverging from the Go anchor.
        dst.write_at(7 * 512, &fsinfo).map_err(FatError::Io)?;
        Ok(())
    }
}

fn pad83_dot(dots: usize) -> [u8; 11] {
    let mut out = [b' '; 11];
    for slot in out.iter_mut().take(dots) {
        *slot = b'.';
    }
    out
}

fn make_dir_entry(name: &[u8; 11], attr: u8, cluster: u32, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0..11].copy_from_slice(name);
    e[11] = attr;
    // creation date 0x0021 at 16, last access 18, wrt date 24
    e[16..18].copy_from_slice(&0x0021u16.to_le_bytes());
    e[18..20].copy_from_slice(&0x0021u16.to_le_bytes());
    e[24..26].copy_from_slice(&0x0021u16.to_le_bytes());
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

fn dir_ref<'a>(root: &'a Dir, path: &[String]) -> Option<&'a Dir> {
    let mut cur = root;
    for comp in path {
        cur = cur.children.get(comp)?;
    }
    Some(cur)
}

fn dir_mut<'a>(root: &'a mut Dir, path: &[String]) -> Option<&'a mut Dir> {
    let mut cur = root;
    for comp in path {
        cur = cur.children.get_mut(comp)?;
    }
    Some(cur)
}

fn collect_file_paths(dir: &Dir, prefix: String, out: &mut Vec<String>) {
    let mut queue: VecDeque<(&Dir, String)> = VecDeque::new();
    queue.push_back((dir, prefix));
    while let Some((cur, cur_prefix)) = queue.pop_front() {
        for file in cur.files.values() {
            let path = if cur_prefix.is_empty() {
                file.name.clone()
            } else {
                format!("{}/{}", cur_prefix, file.name)
            };
            out.push(path);
        }
        for child in cur.children.values() {
            let child_prefix = if cur_prefix.is_empty() {
                child.name.clone()
            } else {
                format!("{}/{}", cur_prefix, child.name)
            };
            queue.push_back((child, child_prefix));
        }
    }
}

fn file_ref<'a>(root: &'a Dir, path: &str) -> Option<&'a File> {
    let parts: Vec<&str> = path.split('/').collect();
    let mut dir = root;
    for (i, part) in parts.iter().enumerate() {
        if i == parts.len() - 1 {
            return dir.files.get(*part);
        }
        dir = dir.children.get(*part)?;
    }
    None
}

fn file_mut<'a>(root: &'a mut Dir, path: &str) -> Option<&'a mut File> {
    let parts: Vec<&str> = path.split('/').collect();
    let mut dir = root;
    for (i, part) in parts.iter().enumerate() {
        if i == parts.len() - 1 {
            return dir.files.get_mut(*part);
        }
        dir = dir.children.get_mut(*part)?;
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::BTreeMap;

    use crate::Fat32Image;
    use naedoko_block::BlockDevice;
    use naedoko_testutil::InMemory;

    struct Fat32Reader {
        data: Vec<u8>,
        bpb: Bpb,
    }

    struct Bpb {
        bytes_per_sector: u16,
        sectors_per_cluster: u8,
        reserved: u16,
        num_fats: u8,
        hidden: u32,
        total_sectors: u32,
        fat_size: u32,
        root_cluster: u32,
    }

    impl Fat32Reader {
        fn new(data: Vec<u8>) -> Self {
            let bytes_per_sector = u16::from_le_bytes([data[11], data[12]]);
            let sectors_per_cluster = data[13];
            let reserved = u16::from_le_bytes([data[14], data[15]]);
            let num_fats = data[16];
            let hidden = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);
            let total_sectors = u32::from_le_bytes([data[32], data[33], data[34], data[35]]);
            let fat_size = u32::from_le_bytes([data[36], data[37], data[38], data[39]]);
            let root_cluster = u32::from_le_bytes([data[44], data[45], data[46], data[47]]);
            Self {
                data,
                bpb: Bpb {
                    bytes_per_sector,
                    sectors_per_cluster,
                    reserved,
                    num_fats,
                    hidden,
                    total_sectors,
                    fat_size,
                    root_cluster,
                },
            }
        }

        fn fat_entry(&self, cluster: u32) -> u32 {
            let off =
                u32::from(self.bpb.reserved) * u32::from(self.bpb.bytes_per_sector) + cluster * 4;
            let off = off as usize;
            u32::from_le_bytes(self.data[off..off + 4].try_into().unwrap()) & 0x0FFFFFFF
        }

        fn cluster_offset(&self, cluster: u32) -> usize {
            let data_start =
                u32::from(self.bpb.reserved) + u32::from(self.bpb.num_fats) * self.bpb.fat_size;
            let off = (data_start + (cluster - 2) * u32::from(self.bpb.sectors_per_cluster))
                * u32::from(self.bpb.bytes_per_sector);
            off as usize
        }

        fn read_cluster_chain(&self, cluster: u32) -> Vec<u8> {
            let mut out = Vec::new();
            let mut c = cluster;
            let bps = u32::from(self.bpb.bytes_per_sector) as usize;
            let spc = u32::from(self.bpb.sectors_per_cluster) as usize;
            let cluster_bytes = bps * spc;
            while c < 0x0FFFFFF8 {
                let off = self.cluster_offset(c);
                out.extend_from_slice(&self.data[off..off + cluster_bytes]);
                c = self.fat_entry(c);
            }
            out
        }

        fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
            let parts: Vec<String> = path.split('/').map(|p| p.to_ascii_uppercase()).collect();
            let mut cluster = self.bpb.root_cluster;
            for (i, part) in parts.iter().enumerate() {
                let dir_data = self.read_cluster_chain(cluster);
                let entries = parse_dir_entries(&dir_data);
                let e = entries
                    .get(part)
                    .ok_or_else(|| format!("{part:?} not found in directory"))?;
                if i == parts.len() - 1 {
                    if e.is_dir {
                        return Err(format!("{part:?} is a directory"));
                    }
                    let data = self.read_cluster_chain(e.cluster);
                    return Ok(data[..e.size as usize].to_vec());
                }
                if !e.is_dir {
                    return Err(format!("{part:?} is not a directory"));
                }
                cluster = e.cluster;
            }
            Err("unreachable".to_string())
        }
    }

    struct DirEntry {
        cluster: u32,
        size: u32,
        is_dir: bool,
    }

    fn parse_dir_entries(buf: &[u8]) -> BTreeMap<String, DirEntry> {
        let mut out = BTreeMap::new();
        for chunk in buf.chunks(32) {
            if chunk.len() < 32 {
                break;
            }
            if chunk[0] == 0x00 {
                break;
            }
            if chunk[0] == 0xE5 {
                continue;
            }
            let attr = chunk[11];
            if attr == 0x0F {
                continue;
            }
            let base = &chunk[0..8];
            let ext = &chunk[8..11];
            let base_str = String::from_utf8_lossy(base)
                .trim_end_matches(' ')
                .to_string();
            let ext_str = String::from_utf8_lossy(ext)
                .trim_end_matches(' ')
                .to_string();
            let name = if ext_str.is_empty() {
                base_str
            } else {
                format!("{base_str}.{ext_str}")
            };
            let cluster_hi = u16::from_le_bytes([chunk[20], chunk[21]]) as u32;
            let cluster_lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
            let cluster = (cluster_hi << 16) | cluster_lo;
            let size = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]);
            let is_dir = attr & 0x10 != 0;
            out.insert(
                name,
                DirEntry {
                    cluster,
                    size,
                    is_dir,
                },
            );
        }
        out
    }

    fn read_device(dev: &InMemory) -> Vec<u8> {
        let size = dev.size();
        let mut buf = vec![0u8; size as usize];
        dev.read_at(0, &mut buf).unwrap();
        buf
    }

    #[test]
    fn roundtrip() {
        // Seven EFI-shaped files including the 910 KB multi-cluster GRUB blob,
        // written to a 512 MiB InMemory with 2048 hidden sectors.
        let size = 512u64 * 1024 * 1024;
        let mut img = Fat32Image::new(size, 2048).unwrap();

        let grub = b"GRUB-CONTENT-".repeat(70000);
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("EFI/BOOT/BOOTAA64.EFI", vec![0xAA; 1_048_576]),
            ("EFI/BOOT/fbaa64.efi", vec![0xBB; 120_688]),
            ("EFI/fedora/grubaa64.efi", grub),
            ("EFI/fedora/shimaa64.efi", vec![0xCC; 912_240]),
            ("EFI/fedora/mmaa64.efi", vec![0xDD; 1_045_768]),
            (
                "EFI/fedora/grub.cfg",
                b"search --fs-uuid --set=root deadbeef\n".to_vec(),
            ),
            (
                "EFI/fedora/BOOTAA64.CSV",
                b"shimaa64.efi,Fedora,,This is the boot entry for Fedora\n".to_vec(),
            ),
        ];
        for (p, data) in &files {
            img.add_file(p, data).unwrap();
        }
        let mut dev = InMemory::new(size).unwrap();
        img.write_into(&mut dev).unwrap();

        let data = read_device(&dev);
        let reader = Fat32Reader::new(data);
        assert_eq!(
            reader.bpb.hidden, 2048,
            "hidden must equal ESP_START_LBA 2048"
        );
        assert_eq!(
            reader.bpb.total_sectors,
            (size / 512) as u32,
            "total_sectors must equal image sector count"
        );
        for (path, want) in &files {
            let got = reader
                .read_file(path)
                .unwrap_or_else(|e| panic!("read {path}: {e}"));
            assert_eq!(
                got.len(),
                want.len(),
                "{path}: got {} bytes, want {}",
                got.len(),
                want.len()
            );
            assert_eq!(got, *want, "{path}: content mismatch");
        }
    }

    #[test]
    fn fsinfo_free_count() {
        // First-principles: FSInfo free count equals data-cluster total minus allocated,
        // and both FAT copies are identical. Also check the 121 case from Go test.
        let size = 512u64 * 1024;
        let mut img = Fat32Image::new(size, 0).unwrap();
        img.add_file("A.TXT", b"hello").unwrap();
        let mut dev = InMemory::new(size).unwrap();
        img.write_into(&mut dev).unwrap();
        let data = read_device(&dev);

        // FSInfo at sector 1 (offset 512)
        let free = u32::from_le_bytes(data[512 + 488..512 + 492].try_into().unwrap());
        let next_free = u32::from_le_bytes(data[512 + 492..512 + 496].try_into().unwrap());
        assert_eq!(free, 121, "FSInfo free clusters = {free}, want 121");
        // First-principles: data clusters from BPB
        let bytes_per_sector = u16::from_le_bytes([data[11], data[12]]) as u32;
        assert_eq!(bytes_per_sector, 512);
        let sectors_per_cluster = data[13] as u32;
        let reserved = u16::from_le_bytes([data[14], data[15]]) as u32;
        let total_sectors = u32::from_le_bytes([data[32], data[33], data[34], data[35]]);
        let fat_sectors = u32::from_le_bytes([data[36], data[37], data[38], data[39]]);
        let data_sectors = total_sectors - reserved - 2 * fat_sectors;
        let max_clusters = data_sectors / sectors_per_cluster;
        assert_eq!(max_clusters, 123, "max clusters should be 123 for 512 KiB");
        let used = next_free - 2;
        let expected_free = max_clusters - used;
        assert_eq!(
            free, expected_free,
            "FSInfo free {free} != max {max_clusters} - used {used}"
        );
        // Both FAT copies identical
        let fat_len = fat_sectors as usize * 512;
        let fat1_off = reserved as usize * 512;
        let fat2_off = (reserved + fat_sectors) as usize * 512;
        let fat1 = &data[fat1_off..fat1_off + fat_len];
        let fat2 = &data[fat2_off..fat2_off + fat_len];
        assert_eq!(fat1, fat2, "both FAT copies must be identical");
        // FSInfo signatures
        assert_eq!(
            u32::from_le_bytes(data[512..516].try_into().unwrap()),
            0x41615252
        );
        assert_eq!(
            u32::from_le_bytes(data[512 + 484..512 + 488].try_into().unwrap()),
            0x61417272
        );
        assert_eq!(
            u32::from_le_bytes(data[512 + 508..512 + 512].try_into().unwrap()),
            0xAA550000
        );
    }

    #[test]
    fn over_capacity_fails_cleanly() {
        let size = 512u64 * 1024;
        let mut img = Fat32Image::new(size, 0).unwrap();
        img.add_file("EFI/BOOT/BIG.BIN", &vec![0x01; 600_000])
            .unwrap();
        let mut dev = InMemory::new(size).unwrap();
        let err = img.write_into(&mut dev).unwrap_err();
        match err {
            crate::FatError::CapacityExceeded {
                needed_bytes,
                available_bytes,
            } => {
                assert!(
                    needed_bytes > available_bytes,
                    "needed {needed_bytes} should exceed available {available_bytes}"
                );
                // Available should correspond to 123 clusters * 4096
                assert_eq!(available_bytes, 123 * 4096);
                assert_eq!(needed_bytes, 150 * 4096);
            }
            other => panic!("expected CapacityExceeded, got {other:?}"),
        }
        let data = read_device(&dev);
        assert!(
            data.iter().all(|&b| b == 0),
            "device must stay all zeros after capacity failure"
        );
    }

    #[test]
    fn dates_are_pinned() {
        let size = 512u64 * 1024 * 1024;
        let mut img = Fat32Image::new(size, 2048).unwrap();
        img.add_file("EFI/BOOT/FILE.TXT", b"hello world").unwrap();
        let mut dev = InMemory::new(size).unwrap();
        img.write_into(&mut dev).unwrap();
        let data = read_device(&dev);
        let reader = Fat32Reader::new(data.clone());

        // Root cluster chain contains volume label entry.
        let root_data = reader.read_cluster_chain(reader.bpb.root_cluster);
        // Find volume label entry (attr 0x08) and any file/dir entries.
        for chunk in root_data.chunks(32) {
            if chunk.len() < 32 || chunk[0] == 0x00 {
                break;
            }
            if chunk[0] == 0xE5 || chunk[11] == 0x0F {
                continue;
            }
            let attr = chunk[11];
            // Check date/time fields are pinned for all entries including volume label.
            let crt_time = u16::from_le_bytes([chunk[14], chunk[15]]);
            let crt_date = u16::from_le_bytes([chunk[16], chunk[17]]);
            let lst_acc = u16::from_le_bytes([chunk[18], chunk[19]]);
            let wrt_time = u16::from_le_bytes([chunk[22], chunk[23]]);
            let wrt_date = u16::from_le_bytes([chunk[24], chunk[25]]);
            assert_eq!(
                crt_time, 0,
                "creation time must be zero, got {crt_time:#x} attr {attr:#x}"
            );
            assert_eq!(
                crt_date, 0x0021,
                "creation date must be 0x0021, got {crt_date:#x}"
            );
            assert_eq!(
                lst_acc, 0x0021,
                "last access date must be 0x0021, got {lst_acc:#x}"
            );
            assert_eq!(
                wrt_time, 0,
                "modification time must be zero, got {wrt_time:#x}"
            );
            assert_eq!(
                wrt_date, 0x0021,
                "modification date must be 0x0021, got {wrt_date:#x}"
            );
        }

        // Also check a file entry inside EFI/BOOT
        let efi_data = {
            let dir_data = reader.read_cluster_chain(reader.bpb.root_cluster);
            let entries = parse_dir_entries(&dir_data);
            let efi = entries.get("EFI").unwrap();
            assert!(efi.is_dir);
            reader.read_cluster_chain(efi.cluster)
        };
        for chunk in efi_data.chunks(32) {
            if chunk.len() < 32 || chunk[0] == 0x00 {
                break;
            }
            if chunk[0] == 0xE5 || chunk[11] == 0x0F {
                continue;
            }
            let crt_date = u16::from_le_bytes([chunk[16], chunk[17]]);
            let wrt_date = u16::from_le_bytes([chunk[24], chunk[25]]);
            assert_eq!(crt_date, 0x0021);
            assert_eq!(wrt_date, 0x0021);
        }
    }
}

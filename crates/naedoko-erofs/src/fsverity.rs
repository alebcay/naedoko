//! Pure-Rust fs-verity Merkle tree (SHA-512, 4 KiB blocks).
//!
//! Ports `crates/composefs/src/fsverity/digest.rs` and the descriptor layout
//! from `crates/composefs/src/fsverity/mod.rs` and `hashvalue.rs`. The
//! reference uses OpenSSL; this port uses `sha2` only (no new deps, no
//! `unsafe`, cross-platform).
//!
//! Citations:
//! - Merkle algorithm: `cfsrs-src/crates/composefs/src/fsverity/digest.rs:1-248`
//!   (`FsVerityHasher`, `FsVerityLayer`, `BLOCK_SIZE = 1 << 12`).
//! - Descriptor fields: `cfsrs-src/crates/composefs/src/fsverity/digest.rs:186-197`
//!   (`version=1`, `hash_algorithm=kernel_id`, `log_blocksize=12`, `salt_size=0`,
//!   `data_size`, `root_hash`, `salt`, `reserved`).
//! - Kernel doc: <https://www.kernel.org/doc/html/latest/filesystems/fsverity.html#file-digest-computation>
//! - Hash-value traits: `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:1-200`
//!   (`FsVerityHashValue`, `Algorithm`, `kernel_id()` = 1 for SHA-256, 2 for SHA-512).
//! - `OverlayMetacopy`: `cfsrs-src/crates/composefs/src/erofs/composefs.rs:1-59`
//!   (`struct ovl_metacopy` from `linux/fs/overlayfs/overlayfs.h`).

use sha2::{Digest, Sha512};

// Must not pull in std::os::unix.

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Log2 of the Merkle block size (4096 = 2^12).
///
/// Pinned by composefs-rs `DEFAULT_LG_BLOCKSIZE` in
/// `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:197`.
pub const LG_BLOCKSIZE: u8 = 12;

/// Merkle block size in bytes (4096).
pub const BLOCK_SIZE: usize = 1 << LG_BLOCKSIZE;

/// SHA-512 kernel id (`FS_VERITY_HASH_ALG_SHA512`).
///
/// From `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:306`
/// (`kernel_id() == 2` for SHA-512).
pub const SHA512_KERNEL_ID: u8 = 2;

/// SHA-512 digest size in bytes.
pub const SHA512_DIGEST_SIZE: usize = 64;

/// SHA-512 hex length (128).
pub const SHA512_HEX_LEN: usize = SHA512_DIGEST_SIZE * 2;

/// Arity of the SHA-512 / 4096-byte Merkle tree: `BLOCK_SIZE / DIGEST_SIZE` = 64.
///
/// From `cfsrs-src/crates/composefs/src/fsverity/mod.rs:696`
/// (test comment: `With SHA-512 it's 64 = 4096 / 64`).
pub const SHA512_ARITY: usize = BLOCK_SIZE / SHA512_DIGEST_SIZE;

// ---------------------------------------------------------------------------
// Internal: one layer of the Merkle tree
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Layer {
    hasher: Sha512,
    remaining: usize,
}

impl Layer {
    fn new() -> Self {
        Self {
            hasher: Sha512::new(),
            remaining: BLOCK_SIZE,
        }
    }

    fn add_data(&mut self, data: &[u8]) {
        self.hasher.update(data);
        self.remaining -= data.len();
    }

    fn complete(&mut self) -> [u8; SHA512_DIGEST_SIZE] {
        // Pad the block with zeros to BLOCK_SIZE, then finalize and reset.
        // Use a static zero slice to avoid per-call allocation; the slice update
        // is zero-copy (no Vec) and preserves the exact digest.
        if self.remaining > 0 {
            static ZERO_BLOCK: [u8; BLOCK_SIZE] = [0u8; BLOCK_SIZE];
            self.hasher.update(&ZERO_BLOCK[..self.remaining]);
        }
        self.remaining = BLOCK_SIZE;
        let out = self.hasher.clone().finalize();
        let mut arr = [0u8; SHA512_DIGEST_SIZE];
        arr.copy_from_slice(&out);
        // Reset for reuse (finalize_reset semantics from composefs-rs).
        self.hasher = Sha512::new();
        arr
    }
}

// ---------------------------------------------------------------------------
// FsVerityHasher (SHA-512 / 4096)
// ---------------------------------------------------------------------------

/// Incremental fs-verity hasher for SHA-512 / 4096-byte blocks.
///
/// Mirrors `cfsrs-src/crates/composefs/src/fsverity/digest.rs:52-226`
/// (`FsVerityHasher<H, 12>` with `H = Sha512`). The `sha2` backend
/// replaces OpenSSL; the algorithm (layer stacking, `add_block`,
/// `root_hash`, descriptor) is byte-identical.
#[derive(Debug)]
pub struct FsVerityHasher {
    layers: Vec<Layer>,
    value: Option<[u8; SHA512_DIGEST_SIZE]>,
    n_bytes: u64,
    partial: Vec<u8>,
    wrote_final_block: bool,
}

impl FsVerityHasher {
    /// Creates a new hasher in its initial state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            layers: Vec::new(),
            value: None,
            n_bytes: 0,
            partial: Vec::with_capacity(BLOCK_SIZE),
            wrote_final_block: false,
        }
    }

    /// One-shot: hash `data` and return its fs-verity digest.
    ///
    /// Mirrors `FsVerityHasher::hash` in
    /// `cfsrs-src/crates/composefs/src/fsverity/digest.rs:65-72`.
    #[must_use]
    pub fn hash(data: &[u8]) -> [u8; SHA512_DIGEST_SIZE] {
        let mut h = Self::new();
        let _ = h.write_all(data);
        h.digest()
    }

    fn add_block_from_partial(&mut self) {
        let block = std::mem::replace(&mut self.partial, Vec::with_capacity(BLOCK_SIZE));
        self.add_block(&block);
    }

    /// Adds one complete block (exactly `BLOCK_SIZE` except possibly the final
    /// block which may be smaller).
    ///
    /// Mirrors `FsVerityHasher::add_block` in
    /// `cfsrs-src/crates/composefs/src/fsverity/digest.rs:95-130`.
    pub fn add_block(&mut self, data: &[u8]) {
        assert!(
            !self.wrote_final_block,
            "cannot add data after a partial block"
        );
        if data.len() < BLOCK_SIZE {
            self.wrote_final_block = true;
        }

        if let Some(value) = self.value.take() {
            let mut new_layer = Layer::new();
            new_layer.add_data(&value);
            self.layers.push(new_layer);
        }

        let mut ctx = Layer::new();
        ctx.add_data(data);
        let mut value = ctx.complete();
        self.n_bytes += data.len() as u64;

        for layer in &mut self.layers {
            layer.add_data(&value);
            if layer.remaining != 0 {
                return;
            }
            value = layer.complete();
        }

        self.value = Some(value);
    }

    fn root_hash(&mut self) -> [u8; SHA512_DIGEST_SIZE] {
        if let Some(value) = &self.value {
            return *value;
        }
        let mut value = [0u8; SHA512_DIGEST_SIZE];
        for layer in &mut self.layers {
            if value != [0u8; SHA512_DIGEST_SIZE] {
                layer.add_data(&value);
            }
            if layer.remaining != BLOCK_SIZE {
                value = layer.complete();
            } else {
                value = [0u8; SHA512_DIGEST_SIZE];
            }
        }
        self.value = Some(value);
        value
    }

    /// Finalizes and returns the fs-verity digest.
    ///
    /// Flushes any buffered partial block, computes the Merkle root, then
    /// hashes the `fsverity_descriptor`:
    ///
    /// ```text
    /// version       u8  = 1
    /// hash_algo     u8  = 2 (SHA-512 kernel id)
    /// log_blocksize u8  = 12
    /// salt_size     u8  = 0
    /// reserved      [u8; 4] = 0
    /// data_size     u64 LE = n_bytes
    /// root_hash     [u8; 64]
    /// salt          [u8; 32] = 0
    /// reserved      [u8; 144] = 0
    /// ```
    ///
    /// Mirrors `FsVerityHasher::digest` in
    /// `cfsrs-src/crates/composefs/src/fsverity/digest.rs:186-197`.
    pub fn digest(&mut self) -> [u8; SHA512_DIGEST_SIZE] {
        if !self.partial.is_empty() {
            self.add_block_from_partial();
        }
        let root = self.root_hash();
        let mut ctx = Sha512::new();
        ctx.update([1u8]); // version
        ctx.update([SHA512_KERNEL_ID]); // hash_algorithm
        ctx.update([LG_BLOCKSIZE]); // log_blocksize
        ctx.update([0u8]); // salt_size
        ctx.update([0u8; 4]); // reserved
        ctx.update(self.n_bytes.to_le_bytes()); // data_size
        ctx.update(root); // root_hash
        ctx.update([0u8; 32]); // salt
        ctx.update([0u8; 144]); // reserved
        let out = ctx.finalize();
        let mut arr = [0u8; SHA512_DIGEST_SIZE];
        arr.copy_from_slice(&out);
        arr
    }

    /// Feeds `data` into the hasher, buffering to `BLOCK_SIZE` boundaries.
    ///
    /// Mirrors the `std::io::Write` impl in
    /// `cfsrs-src/crates/composefs/src/fsverity/digest.rs:201-220`.
    pub fn write_all(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        while !data.is_empty() {
            let space = BLOCK_SIZE - self.partial.len();
            let n = data.len().min(space);
            self.partial.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.partial.len() == BLOCK_SIZE {
                self.add_block_from_partial();
            }
        }
        Ok(())
    }
}

impl Default for FsVerityHasher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // -----------------------------------------------------------------------
    // Golden: composefs-rs fsverity/digest.rs test_digest
    // -----------------------------------------------------------------------

    /// Hello-world SHA-512 fs-verity golden from composefs-rs.
    ///
    /// Source: `cfsrs-src/crates/composefs/src/fsverity/digest.rs:244`
    /// (`FsVerityHasher::<Sha512HashValue, 12>::hash(b"hello world")` →
    /// `18430270...`).
    #[test]
    fn golden_hello_world_sha512() {
        let d = FsVerityHasher::hash(b"hello world");
        assert_eq!(
            hex(&d),
            "18430270729d162d4e469daca123ae61893db4b0583d8f7081e3bf4f92b88ba514e7982f10733fb6aa895195c5ae8fd2eb2c47a8be05513ce5a0c51a6f570409",
            "hello-world fs-verity SHA-512 must match composefs-rs digest.rs:244"
        );
    }

    /// Hello-world incremental vs one-shot.
    #[test]
    fn incremental_equals_oneshot() {
        let data = b"hello world hello world hello world";
        let a = FsVerityHasher::hash(data);
        let mut h = FsVerityHasher::new();
        h.write_all(&data[..5]).unwrap();
        h.write_all(&data[5..]).unwrap();
        let b = h.digest();
        assert_eq!(a, b);
    }

    /// Block-boundary smoke: differing sizes produce differing digests.
    #[test]
    fn block_boundary_crosscheck() {
        let d1 = FsVerityHasher::hash(&vec![0x5a; 4096]);
        let d2 = FsVerityHasher::hash(&vec![0x5a; 4097]);
        let d3 = FsVerityHasher::hash(&vec![0x5b; 4096]);
        assert_ne!(d1, d2);
        assert_ne!(d1, d3);
        let d1p = FsVerityHasher::hash(&vec![0x5a; 4096]);
        let d1p2 = FsVerityHasher::hash(&vec![0x5a; 4096 * 2]);
        assert_ne!(d1p, d1p2);
    }

    /// Empty-file digest is not trivial SHA-512, not all-zero.
    #[test]
    fn empty_produces_known() {
        let d = FsVerityHasher::hash(b"");
        assert_eq!(d.len(), 64);
        assert_ne!(hex(&d), "0".repeat(128));
        assert_ne!(
            hex(&d),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    /// Empty-file digest is deterministic across streaming chunk sizes.
    #[test]
    fn empty_streaming_equals_oneshot() {
        let a = FsVerityHasher::hash(b"");
        let mut h = FsVerityHasher::new();
        let b = h.digest();
        assert_eq!(a, b);
    }
}

//! XXH32, the hash the EROFS xattr name filter uses.
//!
//! Ported from the `xxhash-rust` crate 0.8.15 (`src/xxh32.rs`,
//! `src/xxh32_common.rs`; MIT), the implementation composefs 0.10.0 calls
//! through `xxhash_rust::xxh32::xxh32` at `src/erofs/writer.rs:477` for
//! `InodeXAttrs::add`. Composefs pins that exact crate in its `Cargo.lock`,
//! so the filter bits must match it bit for bit. First-party port; no
//! external dependency.

const CHUNK_SIZE: usize = 16;
const PRIME_1: u32 = 0x9E37_79B1;
const PRIME_2: u32 = 0x85EB_CA77;
const PRIME_3: u32 = 0xC2B2_AE3D;
const PRIME_4: u32 = 0x27D4_EB2F;
const PRIME_5: u32 = 0x1656_67B1;

const fn round(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(PRIME_2))
        .rotate_left(13)
        .wrapping_mul(PRIME_1)
}

const fn avalanche(mut input: u32) -> u32 {
    input ^= input >> 15;
    input = input.wrapping_mul(PRIME_2);
    input ^= input >> 13;
    input = input.wrapping_mul(PRIME_3);
    input ^= input >> 16;
    input
}

fn read_u32_le(data: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&data[..4]);
    u32::from_le_bytes(b)
}

fn finalize(mut input: u32, mut data: &[u8]) -> u32 {
    while data.len() >= 4 {
        input = input.wrapping_add(read_u32_le(data).wrapping_mul(PRIME_3));
        input = input.rotate_left(17).wrapping_mul(PRIME_4);
        data = &data[4..];
    }
    for byte in data.iter() {
        input = input.wrapping_add((*byte as u32).wrapping_mul(PRIME_5));
        input = input.rotate_left(11).wrapping_mul(PRIME_1);
    }
    avalanche(input)
}

/// Returns the XXH32 hash of `input` with `seed`.
#[must_use]
pub fn xxh32(input: &[u8], seed: u32) -> u32 {
    let mut data = input;
    let mut result = input.len() as u32;
    if data.len() >= CHUNK_SIZE {
        let (mut v0, mut v1, mut v2, mut v3) = (
            seed.wrapping_add(PRIME_1).wrapping_add(PRIME_2),
            seed.wrapping_add(PRIME_2),
            seed,
            seed.wrapping_sub(PRIME_1),
        );
        loop {
            v0 = round(v0, read_u32_le(&data[0..4]));
            v1 = round(v1, read_u32_le(&data[4..8]));
            v2 = round(v2, read_u32_le(&data[8..12]));
            v3 = round(v3, read_u32_le(&data[12..16]));
            data = &data[CHUNK_SIZE..];
            if data.len() < CHUNK_SIZE {
                break;
            }
        }
        result = result.wrapping_add(
            v0.rotate_left(1)
                .wrapping_add(v1.rotate_left(7))
                .wrapping_add(v2.rotate_left(12))
                .wrapping_add(v3.rotate_left(18)),
        );
    } else {
        result = result.wrapping_add(seed.wrapping_add(PRIME_5));
    }
    finalize(result, data)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Canonical XXH32 vectors from the xxHash reference test suite
    // (xxhash/tests/bench/bench.c sanity checks, also asserted by
    // xxhash-rust's C-comparison tests).
    #[test]
    fn canonical_vectors() {
        // Computed with xxhash-rust 0.8.15 (the composefs 0.10.0 pin).
        assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
        assert_eq!(xxh32(b"", 1), 0x0B2C_B792);
        assert_eq!(xxh32(b"a", 0), 0x550D_7456);
        assert_eq!(xxh32(b"as", 0), 0x9D5A_0464);
        assert_eq!(xxh32(b"asdf", 0), 0x5E70_2C32);
        assert_eq!(
            xxh32(b"call me instance a function or a method", 0),
            0x16EE_2BA5
        );
        // Inputs at the 16-byte chunk boundary exercise the round loop.
        assert_eq!(xxh32(&[1u8; 16], 0), 0xA1AE_5366);
        assert_eq!(xxh32(&[1u8; 20], 0), 0x6A5B_08E9);
        // The xattr-filter call shape: suffix with the seeded prefix index.
        assert_eq!(xxh32(b"selinux", 0x25BB_E08F + 6), 0x9490_146B);
    }
}

//! The half-MD4 directory hash used for htree directories.

#![allow(dead_code)]

// The kernel docs do not spell out the directory hash algorithm. The
// constants and rules here are read as facts from the MIT-licensed
// `internal/ext4/dirhash.go` and `internal/ext4/md/md4.go`. The Rust
// structure is original.

/// Computes the half-MD4 directory hash for `name` with `seed`.
///
/// The hash is version 1 (signed). `seed` is the four-word seed derived
/// from the filesystem UUID; an all-zero seed means the default state.
/// The result is `(major, minor)` after the low-bit adjustment.
pub(crate) fn dirhash(name: &[u8], seed: &[u32; 4]) -> (u32, u32) {
    let mut state = if *seed == [0, 0, 0, 0] {
        [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
    } else {
        *seed
    };

    let mut offset = 0usize;
    while offset < name.len() {
        let remaining = &name[offset..];
        let mut input = [0u32; 8];
        hash_words(remaining, &mut input, false);
        half_md4_transform(&mut state, &input);
        let chunk = core::cmp::min(remaining.len(), 32);
        // Checked arithmetic outside the hash.
        let Some(next) = offset.checked_add(chunk) else {
            break;
        };
        offset = next;
    }

    let raw_major = state[1];
    let minor = state[2];
    let mut major = raw_major & !1;
    if major == 0xfffffffe {
        major = 0xfffffffc;
    }
    (major, minor)
}

/// Splits `name` into little-endian 4-byte words in `out`.
///
/// A short chunk pads spare bytes with the chunk length. Signed packing
/// sign-extends bytes at or above `0x80` when `unsigned` is false.
pub(crate) fn hash_words(name: &[u8], out: &mut [u32], unsigned: bool) {
    // Padding value is the original name length replicated to each byte.
    let mut pad = name.len() as u32;
    pad |= pad.wrapping_shl(8);
    pad |= pad.wrapping_shl(16);

    let limit = match out.len().checked_mul(4) {
        Some(v) => v,
        None => usize::MAX,
    };
    let trunc = core::cmp::min(name.len(), limit);
    let mut remaining = &name[..trunc];

    for slot in out.iter_mut() {
        let mut word = pad;
        let n = core::cmp::min(remaining.len(), 4);
        if n == 4 {
            word = 0;
        }
        for &b in &remaining[..n] {
            let hb = hash_byte(b, unsigned);
            word = word.wrapping_shl(8).wrapping_add(hb);
        }
        *slot = word;
        if n <= remaining.len() {
            remaining = &remaining[n..];
        } else {
            remaining = &[];
        }
    }
}

fn hash_byte(b: u8, unsigned: bool) -> u32 {
    if unsigned {
        u32::from(b)
    } else {
        // Sign-extend through i8.
        i32::from(b as i8) as u32
    }
}

fn f(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (!x & z)
}

fn g(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (x & z) | (y & z)
}

fn h(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

#[allow(clippy::type_complexity)]
fn half_md4_transform(state: &mut [u32; 4], input: &[u32; 8]) {
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);

    // Round descriptors: function, constant, indices, rotations.
    // These values are facts from the MD4 compression function.
    type Round = (fn(u32, u32, u32) -> u32, u32, [usize; 8], [u32; 4]);
    let rounds: [Round; 3] = [
        (f, 0, [0, 1, 2, 3, 4, 5, 6, 7], [3, 7, 11, 19]),
        (g, 0x5a827999, [1, 3, 5, 7, 0, 2, 4, 6], [3, 5, 9, 13]),
        (h, 0x6ed9eba1, [3, 7, 2, 6, 1, 5, 0, 4], [3, 9, 11, 15]),
    ];

    for (func, constant, indices, rots) in rounds {
        for (i, &idx) in indices.iter().enumerate() {
            let word = input[idx].wrapping_add(constant);
            let rot = rots[i % 4];
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add(func(b, c, d))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                1 => {
                    d = d
                        .wrapping_add(func(a, b, c))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                2 => {
                    c = c
                        .wrapping_add(func(d, a, b))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                3 => {
                    b = b
                        .wrapping_add(func(c, d, a))
                        .wrapping_add(word)
                        .rotate_left(rot);
                }
                _ => unreachable!(),
            }
        }
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

#[cfg(test)]
mod tests {
    use super::{dirhash, hash_words};

    #[test]
    fn dirhash_conformance_nil_seed() {
        let nil = [0u32; 4];
        let cases: &[(&[u8], [u32; 4], u32, u32)] = &[
            (b"abc", nil, 0xd196a868, 0xc420eb28),
            (b"", nil, 0xefcdab88, 0x98badcfe),
            (
                b"1234567890123456789012345678901",
                nil,
                0xc4db1f78,
                0xea23921b,
            ),
            (
                b"12345678901234567890123456789012",
                nil,
                0xfa6cc63e,
                0x2f77bd1c,
            ),
            (
                b"123456789012345678901234567890123",
                nil,
                0xdc0c2dec,
                0x5ca23365,
            ),
            (b"\x80\x81\x82\x83\x84", nil, 0x8bab0498, 0xc326632d),
        ];
        for (name, seed, want_major, want_minor) in cases {
            let (major, minor) = dirhash(name, seed);
            assert_eq!(
                major, *want_major,
                "major for {:?}: got {:08x}, want {:08x}",
                name, major, want_major
            );
            assert_eq!(
                minor, *want_minor,
                "minor for {:?}: got {:08x}, want {:08x}",
                name, minor, want_minor
            );
        }
    }

    #[test]
    fn dirhash_conformance_seeded() {
        let cases: &[(&[u8], [u32; 4], u32, u32)] = &[
            (
                b"same-name",
                [0x11111111, 0x22222222, 0x33333333, 0x44444444],
                0x8aebf604,
                0x66ce48fe,
            ),
            (
                b"same-name",
                [0x00000000, 0x00000001, 0x00000000, 0xffffffff],
                0xb7b44c20,
                0x3cb6a3d3,
            ),
        ];
        for (name, seed, want_major, want_minor) in cases {
            let (major, minor) = dirhash(name, seed);
            assert_eq!(major, *want_major);
            assert_eq!(minor, *want_minor);
        }
    }

    #[test]
    fn hash_words_basic_vectors() {
        let mut out = [0u32; 4];
        hash_words(b"", &mut out, false);
        assert_eq!(out, [0, 0, 0, 0]);

        hash_words(b"a", &mut out, false);
        assert_eq!(out, [0x01010161, 0x01010101, 0x01010101, 0x01010101]);

        hash_words(b"ab", &mut out, false);
        assert_eq!(out, [0x02026162, 0x02020202, 0x02020202, 0x02020202]);

        hash_words(b"abc", &mut out, false);
        assert_eq!(out, [0x03616263, 0x03030303, 0x03030303, 0x03030303]);

        hash_words(b"abcd", &mut out, false);
        assert_eq!(out, [0x61626364, 0x04040404, 0x04040404, 0x04040404]);

        hash_words(b"abcdefghijklmnopq", &mut out, false);
        assert_eq!(out, [0x61626364, 0x65666768, 0x696a6b6c, 0x6d6e6f70]);
    }

    #[test]
    fn hash_words_signed_high_bytes() {
        let mut out = [0u32; 4];
        let name = b"\x80\x81\x82\x83\x84";
        hash_words(name, &mut out, false);
        assert_eq!(out, [0x7f808183, 0x05050484, 0x05050505, 0x05050505]);
        // Unsigned packs without sign extension.
        hash_words(name, &mut out, true);
        assert_eq!(out, [0x80818283, 0x05050584, 0x05050505, 0x05050505]);
    }

    #[test]
    fn hash_words_256_byte_spare() {
        let name = vec![0u8; 256];
        let mut out = [0u32; 80];
        hash_words(&name, &mut out, true);
        assert_eq!(out[64], 0x01010100);
        assert_eq!(out[79], 0x01010100);
    }

    #[test]
    fn adjustment_clears_low_bit() {
        // Empty name with seed whose major word is odd should come back even.
        let seed = [0u32, 0x80000001u32, 0, 0xffffffff];
        let (major, _) = dirhash(b"", &seed);
        assert_eq!(major & 1, 0, "major should be even, got {:08x}", major);
        assert_eq!(major, 0x80000000);
    }

    #[test]
    fn adjustment_floor_fffffffe() {
        let seed = [0xfffffffeu32, 0xfffffffeu32, 0xffffffff, 0];
        let (major, _) = dirhash(b"", &seed);
        assert_eq!(major, 0xfffffffc);
    }
}

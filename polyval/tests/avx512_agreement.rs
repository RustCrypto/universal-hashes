//! Bit-exact agreement tests for the POLYVAL backends.
//!
//! Compares `Polyval` (whichever backend is compiled in and autodetected, including the opt-in
//! AVX-512 + VPCLMULQDQ backend under `--cfg polyval_avx512`) against an independent bit-serial
//! reference implementation of POLYVAL, for many input lengths, chunked/unaligned updates, and
//! `reset()`.

use polyval::{BLOCK_SIZE, Polyval, universal_hash::UniversalHash};

/// POLYVAL's dot product: carryless product of two 128-bit little-endian polynomials,
/// multiplied by `x^-128` modulo `x^128 + x^127 + x^126 + x^121 + 1` (RFC 8452, section 3).
fn gf_mul(a: u128, b: u128) -> u128 {
    // Schoolbook product in four 64-bit limbs.
    let a_limbs = [a as u64, (a >> 64) as u64];
    let b_limbs = [b as u64, (b >> 64) as u64];
    let mut v = [0u64; 4];
    for (i, &ai) in a_limbs.iter().enumerate() {
        for (j, &bj) in b_limbs.iter().enumerate() {
            for bit in 0..64 {
                if (bj >> bit) & 1 == 1 {
                    v[i + j] ^= ai << bit;
                    if bit != 0 {
                        v[i + j + 1] ^= ai >> (64 - bit);
                    }
                }
            }
        }
    }

    // Montgomery reduction (fold the low 128 bits into the high 128 bits).
    let (v0, mut v1, mut v2, mut v3) = (v[0], v[1], v[2], v[3]);
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    u128::from(v2) | (u128::from(v3) << 64)
}

/// Reference POLYVAL over already padded input.
fn reference(h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let h = u128::from_le_bytes(*h);
    let mut y: u128 = 0;
    let mut chunks = data.chunks_exact(BLOCK_SIZE);
    for block in &mut chunks {
        let x = u128::from_le_bytes(block.try_into().unwrap());
        y = gf_mul(y ^ x, h);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut padded = [0u8; BLOCK_SIZE];
        padded[..rem.len()].copy_from_slice(rem);
        y = gf_mul(y ^ u128::from_le_bytes(padded), h);
    }
    y.to_le_bytes()
}

/// Deterministic pseudo-random bytes (xorshift64).
struct Rng(u64);

impl Rng {
    fn next_u8(&mut self) -> u8 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 24) as u8
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u8()).collect()
    }
}

fn block_counts() -> Vec<usize> {
    let mut v: Vec<usize> = (0..=32).collect();
    v.extend([63, 64, 65, 127, 128, 129, 1023, 1024, 1025]);
    v
}

#[test]
fn reference_matches_rfc8452_vector() {
    use hex_literal::hex;
    let h = hex!("25629347589242761d31f826ba4b757b");
    let mut data = Vec::new();
    data.extend_from_slice(&hex!("4f4f95668c83dfb6401762bb2d01a262"));
    data.extend_from_slice(&hex!("d1a24ddd2721d006bbe45f20d3c9f362"));
    assert_eq!(
        reference(&h, &data),
        hex!("f7a3b47b846119fae5b7866cf5e5b77e")
    );
}

#[test]
fn one_shot_matches_reference() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..4 {
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
        for blocks in block_counts() {
            let data = rng.bytes(blocks * BLOCK_SIZE);
            let mut poly = Polyval::new(&key.into());
            poly.update_padded(&data);
            assert_eq!(
                poly.finalize().as_slice(),
                &reference(&key, &data),
                "mismatch at {blocks} blocks"
            );
        }
    }
}

#[test]
fn partial_block_padding_matches_reference() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
    for blocks in block_counts() {
        for extra in 1..BLOCK_SIZE {
            let data = rng.bytes(blocks * BLOCK_SIZE + extra);
            let mut poly = Polyval::new(&key.into());
            poly.update_padded(&data);
            assert_eq!(
                poly.finalize().as_slice(),
                &reference(&key, &data),
                "mismatch at {blocks} blocks + {extra} bytes"
            );
        }
    }
}

#[test]
fn chunked_and_unaligned_updates_match_reference() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
    for blocks in block_counts() {
        let data = rng.bytes(blocks * BLOCK_SIZE);
        let expected = reference(&key, &data);

        // Unaligned start: copy into a buffer offset by 1 byte.
        let mut unaligned = vec![0u8; data.len() + 1];
        unaligned[1..].copy_from_slice(&data);
        let mut poly = Polyval::new(&key.into());
        poly.update_padded(&unaligned[1..]);
        assert_eq!(poly.finalize().as_slice(), &expected, "unaligned {blocks}");

        // Chunked updates of varying block counts, including splits inside a 4-block group.
        for chunk_blocks in [1usize, 2, 3, 4, 5, 7, 8, 13] {
            let mut poly = Polyval::new(&key.into());
            for chunk in data.chunks(chunk_blocks * BLOCK_SIZE) {
                poly.update_padded(chunk);
            }
            assert_eq!(
                poly.finalize().as_slice(),
                &expected,
                "chunked {blocks} by {chunk_blocks}"
            );
        }

        // Byte-granular chunking: partial blocks are buffered by `update_padded`, so feed
        // whole blocks only via `update`, and check odd byte splits that end on block borders.
        for chunk_bytes in [16usize, 48, 80, 112] {
            let mut poly = Polyval::new(&key.into());
            for chunk in data.chunks(chunk_bytes) {
                poly.update_padded(chunk);
            }
            assert_eq!(
                poly.finalize().as_slice(),
                &expected,
                "chunked {blocks} by {chunk_bytes} bytes"
            );
        }
    }
}

#[test]
fn reset_matches_reference() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
    let mut poly = Polyval::new(&key.into());

    for blocks in block_counts() {
        let first = rng.bytes((blocks + 3) * BLOCK_SIZE);
        poly.update_padded(&first);
        let _ = poly.finalize_reset();

        let data = rng.bytes(blocks * BLOCK_SIZE);
        poly.update_padded(&data);
        let got = poly.finalize_reset();
        assert_eq!(
            got.as_slice(),
            &reference(&key, &data),
            "reset mismatch at {blocks} blocks"
        );

        // After reset, an empty message yields the zero tag.
        assert_eq!(poly.clone().finalize().as_slice(), &[0u8; 16]);
    }
}

#[test]
fn clone_continues_identically() {
    let mut rng = Rng(0x0BAD_C0DE_DEAD_BEEF);
    let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
    let prefix = rng.bytes(5 * BLOCK_SIZE);
    let suffix = rng.bytes(9 * BLOCK_SIZE);

    let mut poly = Polyval::new(&key.into());
    poly.update_padded(&prefix);
    let mut cloned = poly.clone();
    poly.update_padded(&suffix);
    cloned.update_padded(&suffix);

    let mut all = prefix.clone();
    all.extend_from_slice(&suffix);
    let expected = reference(&key, &all);
    assert_eq!(poly.finalize().as_slice(), &expected);
    assert_eq!(cloned.finalize().as_slice(), &expected);
}

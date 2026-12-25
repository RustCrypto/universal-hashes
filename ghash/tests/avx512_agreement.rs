//! Bit-exact agreement tests for GHASH on top of `polyval`'s opt-in AVX-512 backend.
//!
//! Compares `GHash` against an independent bit-serial reference for 0..=40 blocks and odd byte
//! lengths, including chunked updates that straddle the 16-block AVX-512 chunk boundary.

use ghash::{GHash, universal_hash::UniversalHash};

const BLOCK_SIZE: usize = 16;

/// POLYVAL field multiplication (bit serial), RFC 8452.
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

fn mulx(v: u128) -> u128 {
    let hi = v >> 127;
    (v << 1) ^ hi ^ (hi << 127) ^ (hi << 126) ^ (hi << 121)
}

fn bswap(b: &[u8]) -> u128 {
    let mut x = [0u8; 16];
    x.copy_from_slice(b);
    x.reverse();
    u128::from_le_bytes(x)
}

/// Reference GHASH: POLYVAL over byte-reversed blocks with key `mulx(reverse(H))`, output reversed.
fn reference(h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let hp = mulx(bswap(h));
    let mut y: u128 = 0;
    for chunk in data.chunks(BLOCK_SIZE) {
        let mut padded = [0u8; 16];
        padded[..chunk.len()].copy_from_slice(chunk);
        y = gf_mul(y ^ bswap(&padded), hp);
    }
    let mut out = y.to_le_bytes();
    out.reverse();
    out
}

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

#[test]
fn ghash_matches_reference_1_to_40_blocks_and_odd_lengths() {
    let mut rng = Rng(0xA5A5_1234_DEAD_BEEF);
    for _ in 0..4 {
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
        for len in 0..=(40 * BLOCK_SIZE + 15) {
            let data = rng.bytes(len);
            let expected = reference(&key, &data);

            let mut g = GHash::new(&key.into());
            g.update_padded(&data);
            assert_eq!(g.finalize().as_slice(), &expected, "one-shot len {len}");

            // Chunked by whole blocks at sizes around the 4- and 16-block boundaries.
            for chunk_blocks in [1usize, 3, 4, 5, 7, 15, 16, 17, 31, 33] {
                let mut g = GHash::new(&key.into());
                for chunk in data.chunks(chunk_blocks * BLOCK_SIZE) {
                    g.update_padded(chunk);
                }
                assert_eq!(
                    g.clone().finalize().as_slice(),
                    &expected,
                    "chunked len {len} by {chunk_blocks} blocks"
                );
            }
        }
    }
}

#[test]
fn ghash_rfc8452_vector() {
    use ghash::universal_hash::UniversalHash as _;
    let h: [u8; 16] = [
        0x25, 0x62, 0x93, 0x47, 0x58, 0x92, 0x42, 0x76, 0x1d, 0x31, 0xf8, 0x26, 0xba, 0x4b, 0x75,
        0x7b,
    ];
    let mut data = vec![
        0x4f, 0x4f, 0x95, 0x66, 0x8c, 0x83, 0xdf, 0xb6, 0x40, 0x17, 0x62, 0xbb, 0x2d, 0x01, 0xa2,
        0x62,
    ];
    data.extend_from_slice(&[
        0xd1, 0xa2, 0x4d, 0xdd, 0x27, 0x21, 0xd0, 0x06, 0xbb, 0xe4, 0x5f, 0x20, 0xd3, 0xc9, 0xf3,
        0x62,
    ]);
    let expected: [u8; 16] = [
        0xbd, 0x9b, 0x39, 0x97, 0x04, 0x67, 0x31, 0xfb, 0x96, 0x25, 0x1b, 0x91, 0xf9, 0xc9, 0x9d,
        0x7a,
    ];
    assert_eq!(reference(&h, &data), expected);
    let mut g = GHash::new(&h.into());
    g.update_padded(&data);
    assert_eq!(g.finalize().as_slice(), &expected);
}

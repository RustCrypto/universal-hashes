//! NEON helpers for implementing Poly1305 using 26-bit limbs.
//!
//! Integers modulo 2^130 - 5 are represented with five 26-bit limbs, as in the "NEON
//! crypto" paper of Bernstein and Schwabe (<https://cr.yp.to/highspeed/neoncrypto-20120320.pdf>).
//! The four lanes of the polynomial are kept with one vector of four 32-bit words for
//! each limb, so that the products of the limbs can be accumulated into 64-bit words
//! with widening multiplies, and no shuffles. The polynomial is only merged down to a
//! single integer once per message, so the types that hold a single integer use scalar
//! arithmetic on the same limbs.
//!
//! Limbs are allowed to grow past 26 bits between reductions. The bounds that the
//! arithmetic relies on are:
//!
//! - A reduction produces limbs below 2^26 + 2^11.
//! - A block is loaded into limbs below 2^26.
//! - The operands of a multiplication are therefore below 2^27.1 on one side (a reduced
//!   integer plus a block), and below 2^26 + 2^11 on the other (a power of R, which is
//!   always reduced). The multiples of 5 of the latter are below 2^28.4, and fit in a
//!   32-bit word.
//! - Each of the five products that are summed into a limb of the result is then below
//!   2^55.5, so the limb is below 2^57.9. Up to four such results can be added before
//!   reducing, giving limbs below 2^59.9.
//! - While reducing limbs below 2^60, every carry is below 2^34.1, and its multiple of
//!   5 is below 2^36.5, so nothing overflows a 64-bit word.
//!
//! This module is only compiled when NEON is enabled for the whole crate, so it has a
//! safe API.

use core::arch::aarch64::*;
use core::ops::{Add, Mul};

use crate::{Block, Key};

const MASK26: u32 = 0x3ff_ffff;

/// Reads a little-endian 32-bit word.
#[inline(always)]
fn le_word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four bytes"))
}

/// Derives the Poly1305 addition and polynomial keys.
#[inline(always)]
pub(super) fn prepare_keys(key: &Key) -> (AdditionKey, Multiplier130) {
    // r &= 0x0ffffffc_0ffffffc_0ffffffc_0fffffff
    let r = Aligned130([
        le_word(&key[0..4]) & 0x3ff_ffff,
        (le_word(&key[3..7]) >> 2) & 0x3ff_ff03,
        (le_word(&key[6..10]) >> 4) & 0x3ff_c0ff,
        (le_word(&key[9..13]) >> 6) & 0x3f0_3fff,
        (le_word(&key[12..16]) >> 8) & 0x00f_ffff,
    ]);

    let k = AdditionKey([
        le_word(&key[16..20]),
        le_word(&key[20..24]),
        le_word(&key[24..28]),
        le_word(&key[28..32]),
    ]);

    (k, r.into())
}

/// A 130-bit integer aligned across five 26-bit limbs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Aligned130([u32; 5]);

impl Aligned130 {
    /// Aligns a 16-byte Poly1305 block at 26-bit boundaries within 32-bit words, and sets
    /// the high bit.
    #[inline(always)]
    pub(super) fn from_block(block: &Block) -> Self {
        Aligned130::new(block, 1 << 24)
    }

    /// Aligns a partial Poly1305 block at 26-bit boundaries within 32-bit words.
    ///
    /// Assumes that the high bit is already correctly set for the partial block.
    #[inline(always)]
    pub(super) fn from_partial_block(block: &Block) -> Self {
        Aligned130::new(block, 0)
    }

    /// Aligns a 16-byte block at 26-bit boundaries, and adds `hibit` to its top limb.
    #[inline(always)]
    fn new(block: &Block, hibit: u32) -> Self {
        Aligned130([
            le_word(&block[0..4]) & MASK26,
            (le_word(&block[3..7]) >> 2) & MASK26,
            (le_word(&block[6..10]) >> 4) & MASK26,
            (le_word(&block[9..13]) >> 6) & MASK26,
            (le_word(&block[12..16]) >> 8) | hibit,
        ])
    }
}

impl Add<Aligned130> for Aligned130 {
    type Output = Aligned130;

    /// Adds two integers, without reducing the result.
    #[inline(always)]
    fn add(self, other: Aligned130) -> Aligned130 {
        // With 26-bit limbs inside 32-bit words, there is plenty of space for unreduced
        // addition.
        let (a, b) = (self.0, other.0);
        Aligned130([
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ])
    }
}

/// A reduced power of R. Only the four-lane multiplier caches the upper limbs
/// scaled by five: the scalar products reuse them too little to justify storing them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Multiplier130 {
    a: [u32; 5],
}

impl From<Aligned130> for Multiplier130 {
    #[inline(always)]
    fn from(r: Aligned130) -> Self {
        Multiplier130 { a: r.0 }
    }
}

impl Mul<Multiplier130> for Multiplier130 {
    type Output = Unreduced130;

    #[inline(always)]
    fn mul(self, other: Multiplier130) -> Unreduced130 {
        Aligned130(self.a) * other
    }
}

impl Mul<Multiplier130> for Aligned130 {
    type Output = Unreduced130;

    /// Multiplies 2 values using lazy reduction.
    ///
    /// Context switches from 32 bit to 64 bit.
    #[inline(always)]
    fn mul(self, other: Multiplier130) -> Unreduced130 {
        let [a0, a1, a2, a3, a4] = self.0.map(u64::from);
        let [r0, r1, r2, r3, r4] = other.a.map(u64::from);
        let [s1, s2, s3, s4] = [r1 * 5, r2 * 5, r3 * 5, r4 * 5];

        Unreduced130([
            a0 * r0 + a1 * s4 + a2 * s3 + a3 * s2 + a4 * s1,
            a0 * r1 + a1 * r0 + a2 * s4 + a3 * s3 + a4 * s2,
            a0 * r2 + a1 * r1 + a2 * r0 + a3 * s4 + a4 * s3,
            a0 * r3 + a1 * r2 + a2 * r1 + a3 * r0 + a4 * s4,
            a0 * r4 + a1 * r3 + a2 * r2 + a3 * r1 + a4 * r0,
        ])
    }
}

/// The unreduced output of an `Aligned130` multiplication.
///
/// Represented internally with 64-bit limbs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Unreduced130([u64; 5]);

impl Unreduced130 {
    /// Reduces x modulo 2^130 - 5.
    ///
    /// Context switches from 64 bit to 32 bit. The limbs of the result are below
    /// 2^26 + 2^11.
    #[inline(always)]
    pub(super) fn reduce(self) -> Aligned130 {
        let mask = u64::from(MASK26);
        let [d0, mut d1, mut d2, mut d3, mut d4] = self.0;

        d1 += d0 >> 26;
        d2 += d1 >> 26;
        d3 += d2 >> 26;
        d4 += d3 >> 26;

        // 2^130 = 5 mod 2^130 - 5.
        let h0 = (d0 & mask) + (d4 >> 26) * 5;
        let h1 = (d1 & mask) + (h0 >> 26);

        Aligned130([
            (h0 & mask) as u32,
            h1 as u32,
            (d2 & mask) as u32,
            (d3 & mask) as u32,
            (d4 & mask) as u32,
        ])
    }
}

impl Add<Unreduced130> for Unreduced130 {
    type Output = Unreduced130;

    /// Adds two products without reducing either of them first.
    #[inline(always)]
    fn add(self, other: Unreduced130) -> Unreduced130 {
        let (a, b) = (self.0, other.0);
        Unreduced130([
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ])
    }
}

/// Four 130-bit integers, with each of their five 26-bit limbs in a vector of its own.
///
/// Limb `i` of integer `k` is in 32-bit word `k` of vector `i`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limbs4x130([uint32x4_t; 5]);

impl Limbs4x130 {
    /// Aligns four 16-byte Poly1305 blocks at 26-bit boundaries, and sets the high bit
    /// for each block.
    #[inline(always)]
    pub(super) fn from_blocks(src: &[Block; 4]) -> Self {
        // SAFETY: NEON is enabled at compile time, and each load reads the 16 bytes of
        // a block.
        unsafe {
            let b0 = vreinterpretq_u32_u8(vld1q_u8(src[0].as_ptr()));
            let b1 = vreinterpretq_u32_u8(vld1q_u8(src[1].as_ptr()));
            let b2 = vreinterpretq_u32_u8(vld1q_u8(src[2].as_ptr()));
            let b3 = vreinterpretq_u32_u8(vld1q_u8(src[3].as_ptr()));

            // Transpose, so that each vector holds the same 32-bit word of every block.
            let t0 = vzip1q_u32(b0, b2);
            let t1 = vzip2q_u32(b0, b2);
            let t2 = vzip1q_u32(b1, b3);
            let t3 = vzip2q_u32(b1, b3);
            let w0 = vzip1q_u32(t0, t2);
            let w1 = vzip2q_u32(t0, t2);
            let w2 = vzip1q_u32(t1, t3);
            let w3 = vzip2q_u32(t1, t3);

            // Split the four 32-bit words into five 26-bit limbs.
            let mask = vdupq_n_u32(MASK26);
            Limbs4x130([
                vandq_u32(w0, mask),
                vandq_u32(vsliq_n_u32::<6>(vshrq_n_u32::<26>(w0), w1), mask),
                vandq_u32(vsliq_n_u32::<12>(vshrq_n_u32::<20>(w1), w2), mask),
                vandq_u32(vsliq_n_u32::<18>(vshrq_n_u32::<14>(w2), w3), mask),
                vorrq_u32(vshrq_n_u32::<8>(w3), vdupq_n_u32(1 << 24)),
            ])
        }
    }
}

impl Add<Limbs4x130> for Limbs4x130 {
    type Output = Limbs4x130;

    /// Adds the integers pairwise, without reducing the results.
    #[inline(always)]
    fn add(self, other: Limbs4x130) -> Limbs4x130 {
        // With 26-bit limbs inside 32-bit words, there is plenty of space for unreduced
        // addition.
        let (a, b) = (self.0, other.0);
        // SAFETY: NEON is enabled at compile time.
        unsafe {
            Limbs4x130([
                vaddq_u32(a[0], b[0]),
                vaddq_u32(a[1], b[1]),
                vaddq_u32(a[2], b[2]),
                vaddq_u32(a[3], b[3]),
                vaddq_u32(a[4], b[4]),
            ])
        }
    }
}

/// A multiplier for each of the four integers of a [`Limbs4x130`].
///
/// The AVX2 backend has separate types for multiplying the integers by the same value,
/// and by `(R^4, R^3, R^2, R)`. This layout serves for both.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Multiplier4x130 {
    /// The limbs of the multipliers.
    a: [uint32x4_t; 5],
    /// Five times each of the upper four limbs of the multipliers, for the products
    /// that wrap around 2^130.
    a_5: [uint32x4_t; 4],
}

impl Multiplier4x130 {
    /// Returns `(multipliers, R^4)`, where the multipliers take 130-bit integers
    /// `(x3, x2, x1, x0)` and compute `(x3·R^4, x2·R^3, x1·R^2, x0·R) mod 2^130 - 5`.
    #[inline(always)]
    pub(super) fn spaced(r1: Multiplier130, r2: Multiplier130) -> (Self, Multiplier130) {
        let r3 = Multiplier130::from((r2 * r1).reduce());
        let r4 = Multiplier130::from((r2 * r2).reduce());

        // The first integer is the oldest, which is multiplied by the highest power of
        // R.
        (Multiplier4x130::new([r4, r3, r2, r1]), r4)
    }

    /// Builds the multipliers for each integer, first integer first.
    #[inline(always)]
    fn new(m: [Multiplier130; 4]) -> Self {
        // SAFETY: NEON is enabled at compile time, and each load reads an array of four
        // words.
        unsafe {
            Multiplier4x130 {
                a: [0, 1, 2, 3, 4].map(|i| vld1q_u32(m.map(|m| m.a[i]).as_ptr())),
                a_5: [1, 2, 3, 4].map(|i| vld1q_u32(m.map(|m| m.a[i] * 5).as_ptr())),
            }
        }
    }
}

impl From<Multiplier130> for Multiplier4x130 {
    /// Broadcasts a multiplier, for multiplying all four integers by the same value.
    #[inline(always)]
    fn from(m: Multiplier130) -> Self {
        Multiplier4x130::new([m; 4])
    }
}

impl Mul<&Multiplier4x130> for &Limbs4x130 {
    type Output = Unreduced4x130;

    /// Multiplies each of the four integers by its multiplier, using lazy reduction.
    #[inline(always)]
    fn mul(self, other: &Multiplier4x130) -> Unreduced4x130 {
        Unreduced4x130::zero().add_product(self, other)
    }
}

/// The unreduced output of a multiplication of four 130-bit integers.
///
/// Represented internally with two vectors of 64-bit words for each limb.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Unreduced4x130 {
    /// The limbs of the first two integers.
    low: [uint64x2_t; 5],
    /// The limbs of the last two integers.
    high: [uint64x2_t; 5],
}

/// Adds `a * b` to `acc`, for the first two integers of the operands.
#[inline(always)]
fn mlal_low(acc: uint64x2_t, a: uint32x4_t, b: uint32x4_t) -> uint64x2_t {
    // SAFETY: NEON is enabled at compile time.
    unsafe { vmlal_u32(acc, vget_low_u32(a), vget_low_u32(b)) }
}

/// Adds `a * b` to `acc`, for the last two integers of the operands.
#[inline(always)]
fn mlal_high(acc: uint64x2_t, a: uint32x4_t, b: uint32x4_t) -> uint64x2_t {
    // SAFETY: NEON is enabled at compile time.
    unsafe { vmlal_high_u32(acc, a, b) }
}

/// Adds the product of two integers to five unreduced limbs, for two of the four
/// integers.
///
/// With `s_j = 5·r_j` for the products that wrap around 2^130:
///
/// ```text
/// d_0 += p_0·r_0 + p_1·s_4 + p_2·s_3 + p_3·s_2 + p_4·s_1
/// d_1 += p_0·r_1 + p_1·r_0 + p_2·s_4 + p_3·s_3 + p_4·s_2
/// d_2 += p_0·r_2 + p_1·r_1 + p_2·r_0 + p_3·s_4 + p_4·s_3
/// d_3 += p_0·r_3 + p_1·r_2 + p_2·r_1 + p_3·r_0 + p_4·s_4
/// d_4 += p_0·r_4 + p_1·r_3 + p_2·r_2 + p_3·r_1 + p_4·r_0
/// ```
///
/// The products are accumulated a column of this table at a time.
macro_rules! add_product {
    ($mlal:ident, $d:expr, $p:expr, $m:expr) => {{
        let [p0, p1, p2, p3, p4] = $p.0;
        let [r0, r1, r2, r3, r4] = $m.a;
        let [s1, s2, s3, s4] = $m.a_5;
        let [mut d0, mut d1, mut d2, mut d3, mut d4] = $d;

        d0 = $mlal(d0, p0, r0);
        d1 = $mlal(d1, p0, r1);
        d2 = $mlal(d2, p0, r2);
        d3 = $mlal(d3, p0, r3);
        d4 = $mlal(d4, p0, r4);

        d0 = $mlal(d0, p1, s4);
        d1 = $mlal(d1, p1, r0);
        d2 = $mlal(d2, p1, r1);
        d3 = $mlal(d3, p1, r2);
        d4 = $mlal(d4, p1, r3);

        d0 = $mlal(d0, p2, s3);
        d1 = $mlal(d1, p2, s4);
        d2 = $mlal(d2, p2, r0);
        d3 = $mlal(d3, p2, r1);
        d4 = $mlal(d4, p2, r2);

        d0 = $mlal(d0, p3, s2);
        d1 = $mlal(d1, p3, s3);
        d2 = $mlal(d2, p3, s4);
        d3 = $mlal(d3, p3, r0);
        d4 = $mlal(d4, p3, r1);

        d0 = $mlal(d0, p4, s1);
        d1 = $mlal(d1, p4, s2);
        d2 = $mlal(d2, p4, s3);
        d3 = $mlal(d3, p4, s4);
        d4 = $mlal(d4, p4, r0);

        [d0, d1, d2, d3, d4]
    }};
}

/// Reduces five unreduced limbs to below 2^26 + 2^11, for two of the four integers.
///
/// The carries are propagated along two interleaved chains, so that the result is ready
/// after four steps instead of six:
///
/// ```text
/// d_0 -> d_1 -> d_2 -> d_3 -> d_4
/// d_3 -> d_4 -> d_0 -> d_1
/// ```
#[inline(always)]
fn reduce_pair(d: [uint64x2_t; 5]) -> [uint64x2_t; 5] {
    let [d0, d1, d2, d3, d4] = d;

    // SAFETY: NEON is enabled at compile time.
    unsafe {
        let mask = vdupq_n_u64(u64::from(MASK26));

        let d4 = vaddq_u64(d4, vshrq_n_u64::<26>(d3));
        let h3 = vandq_u64(d3, mask);
        let d1 = vaddq_u64(d1, vshrq_n_u64::<26>(d0));
        let h0 = vandq_u64(d0, mask);

        // 2^130 = 5 mod 2^130 - 5.
        let c4 = vshrq_n_u64::<26>(d4);
        let h4 = vandq_u64(d4, mask);
        let h0 = vaddq_u64(h0, vaddq_u64(c4, vshlq_n_u64::<2>(c4)));
        let d2 = vaddq_u64(d2, vshrq_n_u64::<26>(d1));
        let h1 = vandq_u64(d1, mask);

        let h3 = vaddq_u64(h3, vshrq_n_u64::<26>(d2));
        let h2 = vandq_u64(d2, mask);
        let h1 = vaddq_u64(h1, vshrq_n_u64::<26>(h0));
        let h0 = vandq_u64(h0, mask);

        let h4 = vaddq_u64(h4, vshrq_n_u64::<26>(h3));
        let h3 = vandq_u64(h3, mask);

        [h0, h1, h2, h3, h4]
    }
}

impl Unreduced4x130 {
    #[inline(always)]
    fn zero() -> Self {
        // SAFETY: NEON is enabled at compile time.
        let zero = unsafe { vdupq_n_u64(0) };
        Unreduced4x130 {
            low: [zero; 5],
            high: [zero; 5],
        }
    }

    /// Adds `p * m` to each integer.
    ///
    /// This takes the place of adding two products together, as it accumulates the
    /// second product directly instead of into words of its own.
    #[inline(always)]
    pub(super) fn add_product(self, p: &Limbs4x130, m: &Multiplier4x130) -> Self {
        Unreduced4x130 {
            low: add_product!(mlal_low, self.low, p, m),
            high: add_product!(mlal_high, self.high, p, m),
        }
    }

    /// Reduces the four integers in parallel, to limbs below 2^26 + 2^11.
    #[inline(always)]
    pub(super) fn reduce(self) -> Limbs4x130 {
        let low = reduce_pair(self.low);
        let high = reduce_pair(self.high);

        // SAFETY: NEON is enabled at compile time.
        unsafe {
            Limbs4x130([
                vcombine_u32(vmovn_u64(low[0]), vmovn_u64(high[0])),
                vcombine_u32(vmovn_u64(low[1]), vmovn_u64(high[1])),
                vcombine_u32(vmovn_u64(low[2]), vmovn_u64(high[2])),
                vcombine_u32(vmovn_u64(low[3]), vmovn_u64(high[3])),
                vcombine_u32(vmovn_u64(low[4]), vmovn_u64(high[4])),
            ])
        }
    }

    /// Returns the unreduced sum of the four 130-bit integers.
    #[inline(always)]
    pub(super) fn sum(self) -> Unreduced130 {
        // SAFETY: NEON is enabled at compile time.
        unsafe {
            Unreduced130([
                vaddvq_u64(vaddq_u64(self.low[0], self.high[0])),
                vaddvq_u64(vaddq_u64(self.low[1], self.high[1])),
                vaddvq_u64(vaddq_u64(self.low[2], self.high[2])),
                vaddvq_u64(vaddq_u64(self.low[3], self.high[3])),
                vaddvq_u64(vaddq_u64(self.low[4], self.high[4])),
            ])
        }
    }
}

/// The 128-bit integer that is added to the polynomial to produce the tag, as four
/// 32-bit words.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AdditionKey([u32; 4]);

impl Add<Aligned130> for AdditionKey {
    type Output = IntegerTag;

    /// Computes x + k mod 2^128
    #[inline(always)]
    fn add(self, x: Aligned130) -> IntegerTag {
        let [h0, h1, h2, h3, h4] = x.0.map(u128::from);
        // Adjacent limbs can overlap before carrying, but alternating limbs cannot.
        // Add the even and odd limbs to get the low 128 bits of h + 5 and its carry.
        let even = (h0 + 5) | (h2 << 52) | (h4 << 104);
        let odd = (h1 << 26) | (h3 << 78);
        let (lo, carry) = even.overflowing_add(odd);
        let hi = (h4 >> 24) + u128::from(carry);
        debug_assert!(hi <= 4, "x must be the output of a reduction");

        // h < 2p by the limb bounds, so bit 130 of h + 5 is set exactly when h >= p.
        // In that case lo already holds h - p (mod 2^128); otherwise undo the +5.
        let [k0, k1, k2, k3] = self.0.map(u128::from);
        let k = k0 | (k1 << 32) | (k2 << 64) | (k3 << 96);
        let correction = 5 & 0u64.wrapping_sub(u64::from(hi < 4));
        let tag = lo.wrapping_add(k).wrapping_sub(u128::from(correction));
        IntegerTag([
            tag as u32,
            (tag >> 32) as u32,
            (tag >> 64) as u32,
            (tag >> 96) as u32,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_near_modulus() {
        let m = MASK26;
        let base = m + 1;
        // p-1, p, p+1, 2^130, and two equivalent non-normalized representations.
        for (limbs, value) in [
            ([m - 5, m, m, m, m], u128::MAX - 5),
            ([m - 4, m, m, m, m], 0),
            ([m - 3, m, m, m, m], 1),
            ([0, 0, 0, 0, base], 5),
            ([0, base, m, m, m], 5),
            ([base, m, m, m, m], 5),
        ] {
            for key in [0, 1, u128::MAX] {
                let words = |n: u128| {
                    [
                        n as u32,
                        (n >> 32) as u32,
                        (n >> 64) as u32,
                        (n >> 96) as u32,
                    ]
                };
                let tag = AdditionKey(words(key)) + Aligned130(limbs);
                assert_eq!(tag.0, words(value.wrapping_add(key)));
            }
        }
    }
}

/// A Poly1305 tag, as four 32-bit words.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IntegerTag([u32; 4]);

impl From<AdditionKey> for IntegerTag {
    #[inline(always)]
    fn from(k: AdditionKey) -> Self {
        IntegerTag(k.0)
    }
}

impl IntegerTag {
    /// Writes the tag into the given 16-byte buffer.
    #[inline(always)]
    pub(super) fn write(self, tag: &mut [u8]) {
        for (bytes, word) in tag.chunks_exact_mut(4).zip(self.0) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
    }
}

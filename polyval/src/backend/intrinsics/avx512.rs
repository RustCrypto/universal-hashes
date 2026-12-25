//! AVX-512 + VPCLMULQDQ optimized POLYVAL implementation using the R/F algorithm.
//!
//! Opt-in backend enabled with `--cfg polyval_avx512` (similar to how the `aes` crate gated its
//! AVX-512 VAES backend behind a `cfg`). `Polyval::ParBlocksSize` stays 4 blocks, so
//! `proc_par_blocks` keeps using the 4-block XMM backend. Instead, `Polyval::update` (and
//! `update_padded`, which calls it) hands the whole block slice to this backend, which processes
//! every complete 16-block (256-byte) chunk with lane-parallel ZMM multiplications, aggregated
//! unreduced R/F sums, and a single reduction:
//!
//! - 4 ZMM CLMULs for the R/F multiplication of each 4 blocks (vs. 16 XMM CLMULs)
//! - horizontal XOR of the 4 lanes of R and of F
//! - 1 XMM CLMUL for the aggregated R/F reduction of the whole chunk
//!
//! There is no buffering: every block handed to the backend is absorbed into the accumulator
//! before the call returns. Inputs shorter than `WIDE_BLOCKS` reach the backend as single
//! blocks or, through the `UniversalHash::update` override, as 4-block groups, and use the
//! existing XMM backend.
//!
//! Only compiled on `x86_64`.

#![allow(unsafe_op_in_unsafe_fn)]

use super::ExpandedKey;
use crate::field_element::FieldElement;
use core::arch::x86_64::*;

/// Number of 16-byte blocks in one AVX-512 chunk.
pub(crate) const WIDE_BLOCKS: usize = 16;

/// P1 polynomial: x^63 + x^62 + x^57 = 0xC200000000000000
const P1: u64 = 0xC200000000000000;

cpufeatures::new!(avx512_vpclmulqdq, "avx512f", "vpclmulqdq");
pub(crate) use avx512_vpclmulqdq::InitToken;

/// Byte array which is the inner type of `FieldElement`
type ByteArray = [u8; 16];

/// Convert 16 bytes into `__m128i`.
///
/// # Safety
/// Requires SSE2 support
#[target_feature(enable = "sse2")]
#[inline]
unsafe fn load_bytes(bytes: &ByteArray) -> __m128i {
    _mm_loadu_si128(bytes.as_ptr().cast())
}

/// Convert a `FieldElement` into `__m128i`.
///
/// # Safety
/// Requires SSE2 support
#[target_feature(enable = "sse2")]
#[inline]
unsafe fn to_m128i(fe: FieldElement) -> __m128i {
    load_bytes(&fe.into())
}

/// Convert `__m128i` into a `FieldElement`.
///
/// # Safety
/// Requires SSE2 support
#[target_feature(enable = "sse2")]
#[inline]
unsafe fn from_m128i(reg: __m128i) -> FieldElement {
    let mut out = ByteArray::default();
    _mm_storeu_si128(out.as_mut_ptr().cast(), reg);
    out.into()
}

/// Pack 4 `FieldElement`s into the 4 lanes of a ZMM register, in the given lane order.
///
/// # Safety
/// Requires AVX-512F support
#[target_feature(enable = "avx512f")]
#[inline]
unsafe fn pack4(l0: FieldElement, l1: FieldElement, l2: FieldElement, l3: FieldElement) -> __m512i {
    let mut z = _mm512_castsi128_si512(to_m128i(l0));
    z = _mm512_inserti32x4::<1>(z, to_m128i(l1));
    z = _mm512_inserti32x4::<2>(z, to_m128i(l2));
    _mm512_inserti32x4::<3>(z, to_m128i(l3))
}

/// Key powers `H^5..=H^WIDE_BLOCKS` and matching `D` values.
///
/// `H^1..=H^4` and `D^1..=D^4` are not duplicated here: they are read from the XMM backend's
/// `ExpandedKey`.
#[derive(Clone)]
pub(crate) struct WideKeys {
    /// `h[i] = H^(i+5)`
    h: [FieldElement; WIDE_BLOCKS - 4],
    /// `d[i] = D^(i+5)`
    d: [FieldElement; WIDE_BLOCKS - 4],
}

impl WideKeys {
    /// Compute the higher powers of `H` and `D` from an expanded key.
    pub(crate) fn new(key: &ExpandedKey) -> Self {
        // Powers computed with the portable field arithmetic (key setup only).
        let h1 = key.h1;
        let mut h = [FieldElement::default(); WIDE_BLOCKS - 4];
        let mut d = [FieldElement::default(); WIDE_BLOCKS - 4];
        let mut prev = key.h4;
        for i in 0..WIDE_BLOCKS - 4 {
            prev *= h1;
            h[i] = prev;
            d[i] = compute_d(prev);
        }
        Self { h, d }
    }

    /// `H^p` and `D^p` for `1 <= p <= WIDE_BLOCKS`.
    #[inline]
    fn power(&self, key: &ExpandedKey, p: usize) -> (FieldElement, FieldElement) {
        match p {
            1 => (key.h1, key.d1),
            2 => (key.h2, key.d2),
            3 => (key.h3, key.d3),
            4 => (key.h4, key.d4),
            _ => (self.h[p - 5], self.d[p - 5]),
        }
    }
}

/// Process `n` groups of 4 blocks (`1 <= n <= WIDE_BLOCKS / 4`) starting at `ptr`, with
/// lane-parallel ZMM multiplications, aggregated unreduced R/F sums, and a single reduction.
///
/// # Safety
/// Requires AVX-512F and VPCLMULQDQ support. `n` must be in `1..=WIDE_BLOCKS / 4`, and `ptr`
/// must point to at least `64 * n` readable bytes.
#[target_feature(enable = "avx512f,avx512bw,vpclmulqdq")]
#[inline]
unsafe fn proc_groups(
    keys: &WideKeys,
    key: &ExpandedKey,
    acc: FieldElement,
    ptr: *const u8,
    n: usize,
    reverse: bool,
) -> FieldElement {
    let mut r = _mm512_setzero_si512();
    let mut f = _mm512_setzero_si512();
    for g in 0..n {
        let mut m = _mm512_loadu_si512(ptr.add(g * 64).cast());
        if reverse {
            // GHASH byte order: reverse the bytes within each 128-bit lane.
            m = reverse_lanes(m);
        }
        if g == 0 {
            // XOR the accumulator into the first block (lane 0) only
            m = _mm512_xor_si512(m, _mm512_zextsi128_si512(to_m128i(acc)));
        }
        // Lane-wise unreduced R/F multiplication (4 ZMM CLMULs per group):
        // R = M0*D1 ^ M1*H1, F = M0*D0 ^ M1*H0
        // Lane 0 of group g multiplies by H^(4n-4g)
        let top = 4 * n - 4 * g; // 1-based power index for lane 0
        let (h0, d0) = keys.power(key, top);
        let (h1, d1) = keys.power(key, top - 1);
        let (h2, d2) = keys.power(key, top - 2);
        let (h3, d3) = keys.power(key, top - 3);
        let h = pack4(h0, h1, h2, h3);
        let d = pack4(d0, d1, d2, d3);
        r = _mm512_xor_si512(
            r,
            _mm512_xor_si512(
                _mm512_clmulepi64_epi128::<0x10>(m, d),
                _mm512_clmulepi64_epi128::<0x11>(m, h),
            ),
        );
        f = _mm512_xor_si512(
            f,
            _mm512_xor_si512(
                _mm512_clmulepi64_epi128::<0x00>(m, d),
                _mm512_clmulepi64_epi128::<0x01>(m, h),
            ),
        );
    }
    from_m128i(reduce_rf(xor_lanes(r), xor_lanes(f)))
}

/// Process every complete `WIDE_BLOCKS`-block chunk of `blocks` in one AVX-512 region, so the
/// AVX/SSE transition (`vzeroupper`) happens once per call rather than once per chunk.
///
/// Returns the new accumulator and the number of blocks processed.
///
/// # Safety
/// Requires AVX-512F and VPCLMULQDQ support.
#[target_feature(enable = "avx512f,avx512bw,vpclmulqdq")]
#[inline]
pub(super) unsafe fn proc_wide_chunks(
    keys: &WideKeys,
    key: &ExpandedKey,
    mut acc: FieldElement,
    blocks: &[crate::Block],
) -> (FieldElement, usize) {
    let mut done = 0;
    while blocks.len() - done >= WIDE_BLOCKS {
        let ptr: *const u8 = blocks.as_ptr().cast();
        acc = proc_groups(keys, key, acc, ptr.add(done * 16), WIDE_BLOCKS / 4, false);
        done += WIDE_BLOCKS;
    }
    (acc, done)
}

/// Same as [`proc_wide_chunks`], but reverses the bytes of every 16-byte block on load
/// (GHASH byte order), so no reversed copy of the input is needed.
///
/// # Safety
/// Requires AVX-512F, AVX-512BW and VPCLMULQDQ support. Every CPU that implements VPCLMULQDQ
/// also implements AVX-512BW.
#[target_feature(enable = "avx512f,avx512bw,vpclmulqdq")]
#[inline]
pub(super) unsafe fn proc_wide_chunks_reversed(
    keys: &WideKeys,
    key: &ExpandedKey,
    mut acc: FieldElement,
    blocks: &[crate::Block],
) -> (FieldElement, usize) {
    let mut done = 0;
    while blocks.len() - done >= WIDE_BLOCKS {
        let ptr: *const u8 = blocks.as_ptr().cast();
        acc = proc_groups(keys, key, acc, ptr.add(done * 16), WIDE_BLOCKS / 4, true);
        done += WIDE_BLOCKS;
    }
    (acc, done)
}

/// Reverse the bytes within each of the four 128-bit lanes of a ZMM register.
///
/// # Safety
/// Requires AVX-512BW support
#[target_feature(enable = "avx512bw")]
#[inline]
unsafe fn reverse_lanes(v: __m512i) -> __m512i {
    // Byte indices 15..=0, repeated for each of the four lanes.
    const LANE: u64 = 0x0001_0203_0405_0607;
    const LANE_HI: u64 = 0x0809_0a0b_0c0d_0e0f;
    #[allow(clippy::cast_possible_wrap)]
    let mask = _mm512_set_epi64(
        LANE as i64,
        LANE_HI as i64,
        LANE as i64,
        LANE_HI as i64,
        LANE as i64,
        LANE_HI as i64,
        LANE as i64,
        LANE_HI as i64,
    );
    _mm512_shuffle_epi8(v, mask)
}

/// `D = swap(H) ^ (H0 * P1)` computed with portable arithmetic.
fn compute_d(h: FieldElement) -> FieldElement {
    let bytes: [u8; 16] = h.into();
    let h0 = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    // Carryless product h0 * P1 (P1 = x^63 + x^62 + x^57); fits in 128 bits.
    let mut t: u128 = 0;
    for bit in [63u32, 62, 57] {
        t ^= u128::from(h0) << bit;
    }
    let mut swapped = [0u8; 16];
    swapped[..8].copy_from_slice(&bytes[8..]);
    swapped[8..].copy_from_slice(&bytes[..8]);
    FieldElement::from(swapped) + FieldElement::from(t)
}

/// XOR the four 128-bit lanes of a ZMM register together.
///
/// # Safety
/// Requires AVX-512F support
#[target_feature(enable = "avx512f")]
#[inline]
unsafe fn xor_lanes(v: __m512i) -> __m128i {
    let l0 = _mm512_castsi512_si128(v);
    let l1 = _mm512_extracti32x4_epi32::<1>(v);
    let l2 = _mm512_extracti32x4_epi32::<2>(v);
    let l3 = _mm512_extracti32x4_epi32::<3>(v);
    _mm_xor_si128(_mm_xor_si128(l0, l1), _mm_xor_si128(l2, l3))
}

/// Reduction using Lemma 3: Result = R ^ F1 ^ (x^64*F0) ^ (P1*F0)
///
/// Uses 1 CLMUL for reduction. Identical to the XMM backend's reduction.
///
/// # Safety
/// Requires AVX and VPCLMULQDQ (or PCLMULQDQ) support
#[target_feature(enable = "avx,vpclmulqdq")]
#[inline]
unsafe fn reduce_rf(r: __m128i, f: __m128i) -> __m128i {
    #[allow(clippy::cast_possible_wrap)]
    let p1 = _mm_set_epi64x(0, P1 as i64);

    // F1 in low position
    let f1 = _mm_srli_si128::<8>(f);

    // x^64*F0 (shift F0 to high position)
    let f0_shifted = _mm_slli_si128::<8>(f);

    // P1*F0
    let p1_f0 = _mm_clmulepi64_si128::<0x00>(f, p1);

    // Result = R ^ F1 ^ (x^64*F0) ^ (P1*F0)
    let result = _mm_xor_si128(r, f1);
    let result = _mm_xor_si128(result, f0_shifted);
    _mm_xor_si128(result, p1_f0)
}

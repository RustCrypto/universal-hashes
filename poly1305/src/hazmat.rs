//! Scalar arithmetic for interleaving Poly1305 with vectorized cipher rounds.
//!
//! Use [`Poly1305`](crate::Poly1305) unless you need to schedule individual multiplications.
//! This module always uses scalar arithmetic with 64-bit limbs, even on CPUs with AVX2 or NEON.
//!
//! <div class="warning">
//! Use a fresh one-time key for each message. The multiplier and accumulator are
//! sensitive. With the `zeroize` feature, callers can explicitly wipe both.
//! The low-level types are `Copy` and do not wipe themselves on drop.
//! </div>
//!
//! # Example
//!
//! Compute the ChaCha20-Poly1305 tag from [RFC 8439, Section 2.8.2][rfc].
//!
//! ```
//! # use hex_literal::hex;
//! use poly1305::{
//!     Block, Key, Tag,
//!     hazmat::{FieldElement, Multiplier},
//!     universal_hash::consts::U16,
//! };
//!
//! fn authenticate(key: &Key, aad: &[u8], ciphertext: &[u8]) -> Tag {
//!     let (r, s) = key.split_ref::<U16>();
//!     let r = Multiplier::new(r);
//!     let mut h = FieldElement::ZERO;
//!     h.absorb_padded(aad, &r);
//!     h.absorb_padded(ciphertext, &r);
//!
//!     let mut lengths = Block::default();
//!     lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
//!     lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
//!     h.absorb_block(&lengths, &r);
//!     h.to_tag(s)
//! }
//! # let key = Key::from(hex!("7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff"));
//! # let aad = hex!("50515253c0c1c2c3c4c5c6c7");
//! # let ciphertext = hex!(
//! #     "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6
//! #      3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
//! #      92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
//! #      3ff4def08e4b7a9de576d26586cec64b 6116"
//! # );
//! # let tag = authenticate(&key, &aad, &ciphertext);
//! # assert_eq!(tag.as_slice(), &hex!("1ae10b594f09e26a7e902ecbd0600691"));
//! ```
//!
//! [rfc]: https://www.rfc-editor.org/rfc/rfc8439#section-2.8.2

use crate::{Block, Tag};
use core::fmt;
use universal_hash::consts::U8;

/// The clamped Poly1305 multiplier `r`.
///
/// Clamping bounds each limb below `2^60`. The four widening products in
/// [`FieldElement::absorb_block`] rely on this bound.
#[derive(Clone, Copy)]
pub struct Multiplier([u64; 2]);

impl Multiplier {
    /// Decode and clamp the first 16 bytes of a Poly1305 one-time key.
    #[inline]
    #[must_use]
    pub fn new(r: &Block) -> Self {
        let r = u128::from_le_bytes(r.0) & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
        Self([r as u64, (r >> 64) as u64])
    }
}

impl fmt::Debug for Multiplier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Multiplier").finish_non_exhaustive()
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for Multiplier {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// An element of the Poly1305 prime field modulo `2^130 - 5`.
///
/// Addition of a message block and multiplication by a [`Multiplier`] are fused
/// so the partially reduced accumulator stays bounded between blocks.
#[derive(Clone, Copy, Default)]
pub struct FieldElement([u64; 3]);

impl FieldElement {
    /// The initial accumulator.
    pub const ZERO: Self = Self([0; 3]);

    /// Compute `h = (h + m + 2^128) * r` in the field for a full little-endian block `m`.
    #[inline(always)]
    pub fn absorb_block(&mut self, block: &Block, r: &Multiplier) {
        self.absorb_inner(block, r, false);
    }

    /// Process full blocks, zero-padding a nonempty tail to a full block.
    ///
    /// Each call pads independently, as required for AAD and ciphertext in
    /// ChaCha20-Poly1305. This differs from the short final block encoding of
    /// [`Poly1305::compute_unpadded`](crate::Poly1305::compute_unpadded).
    pub fn absorb_padded(&mut self, data: &[u8], r: &Multiplier) {
        let (blocks, tail) = Block::slice_as_chunks(data);
        for block in blocks {
            self.absorb_block(block, r);
        }
        if !tail.is_empty() {
            let mut block = Block::default();
            block[..tail.len()].copy_from_slice(tail);
            self.absorb_block(&block, r);
        }
    }

    // Partial blocks already contain their terminator inside the block.
    #[inline(always)]
    pub(crate) fn absorb_inner(&mut self, block: &Block, r: &Multiplier, partial: bool) {
        let [r0, r1] = r.0;
        let [h0, h1, h2] = self.0;

        // The top limb is at most 5 after reduction and at most 7 after adding
        // the block, its carry, and the high bit. Each limb of r is below 2^60.
        let (m0, m1) = block.split_ref::<U8>();
        let (h0, h1, carry) = add(h0, h1, u64::from_le_bytes(m0.0), u64::from_le_bytes(m1.0));
        let h2 = h2 + carry + u64::from(!partial);

        // h *= r
        let d0 = u128::from(h0) * u128::from(r0);
        let d1 = u128::from(h1) * u128::from(r0) + u128::from(h0) * u128::from(r1) + (d0 >> 64);
        let d2 = u128::from(h2 * r0) + u128::from(h1) * u128::from(r1) + (d1 >> 64);
        let d3 = h2 * r1 + (d2 >> 64) as u64;

        // Fold the part c above bit 129 back in as 5*c = 4*c + c.
        // The two remaining bits plus at most two carries give h2 <= 5.
        let d2 = d2 as u64;
        let h2 = d2 & 3;
        let (lo, hi, c0) = add(d0 as u64, d1 as u64, d2 & !3, d3);
        let c = (u128::from(d2) | (u128::from(d3) << 64)) >> 2;
        let (lo, hi, c1) = add(lo, hi, c as u64, (c >> 64) as u64);
        self.0 = [lo, hi, h2 + c0 + c1];
    }

    /// Reduce modulo `2^130 - 5`, then add the second half of the one-time key
    /// (`s`) modulo `2^128` to obtain the little-endian tag.
    #[inline]
    #[must_use]
    pub fn to_tag(self, s: &Block) -> Tag {
        let [h0, h1, h2] = self.0;

        // Since h < 2p, h + 5 reaches 2^130 exactly when h >= p.
        // In that case its low 128 bits are those of h - p.
        let (g0, c) = h0.overflowing_add(5);
        let (g1, c) = h1.overflowing_add(u64::from(c));
        let g2 = h2 + u64::from(c);
        let mask = (g2 >> 2).wrapping_neg();
        let h0 = (h0 & !mask) | (g0 & mask);
        let h1 = (h1 & !mask) | (g1 & mask);

        let h = u128::from(h0) | (u128::from(h1) << 64);
        h.wrapping_add(u128::from_le_bytes(s.0))
            .to_le_bytes()
            .into()
    }
}

impl fmt::Debug for FieldElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldElement").finish_non_exhaustive()
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::DefaultIsZeroes for FieldElement {}

// Keep carry detection at native width. A u128 overflow comparison can
// compile to a secret-dependent branch on RV64.
#[inline(always)]
fn add(lo: u64, hi: u64, rhs_lo: u64, rhs_hi: u64) -> (u64, u64, u64) {
    let (lo, c0) = lo.overflowing_add(rhs_lo);
    let (hi, c1) = hi.overflowing_add(rhs_hi);
    let (hi, c2) = hi.overflowing_add(u64::from(c0));
    // If the high sum wrapped, it is at most u64::MAX - 1, so adding c0 cannot wrap.
    (lo, hi, u64::from(c1) + u64::from(c2))
}

#[cfg(test)]
mod tests {
    use super::{FieldElement, Multiplier};
    use crate::{
        Block, Poly1305,
        tests::{keys, messages},
        universal_hash::{KeyInit, UniversalHash, consts::U16},
    };

    #[test]
    fn reduction_and_pad_carry() {
        let r = Multiplier::new(&1u128.to_le_bytes().into());
        let max = Block::from([0xff; 16]);

        // With r = 1, these pairs of full blocks sum to p-1, p, and p+1.
        for (delta, expected) in [(4, u128::MAX - 5), (3, 0), (2, 1)] {
            let mut h = FieldElement::ZERO;
            h.absorb_block(&max, &r);
            h.absorb_block(&(u128::MAX - delta).to_le_bytes().into(), &r);
            assert_eq!(h.to_tag(&Block::default()).0, expected.to_le_bytes());
            assert_eq!(h.to_tag(&max).0, expected.wrapping_sub(1).to_le_bytes());
        }
    }

    #[test]
    fn padded_segments_match_poly1305() {
        for key in keys() {
            let (r, s) = key.split_ref::<U16>();
            let r = Multiplier::new(r);
            for message in messages() {
                for split in 0..=message.len() {
                    let (aad, ciphertext) = message.split_at(split);
                    let mut h = FieldElement::ZERO;
                    h.absorb_padded(aad, &r);
                    h.absorb_padded(ciphertext, &r);

                    let mut mac = Poly1305::new(&key);
                    mac.update_padded(aad);
                    mac.update_padded(ciphertext);
                    assert_eq!(h.to_tag(s), mac.finalize(), "split {split}");
                }
            }
        }
    }
}

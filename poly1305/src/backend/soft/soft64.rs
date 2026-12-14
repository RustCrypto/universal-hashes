//! Software implementation of the Poly1305 state machine with 64-bit limbs.
//!
//! The accumulator is held in three limbs of 64, 64, and a few bits, and `r` in two
//! limbs of 64 bits. Each block costs four widening multiplications.

use universal_hash::{
    UhfBackend, UhfClosure,
    common::{BlockSizeUser, ParBlocksSizeUser},
    consts::{U1, U16},
};

use crate::{Block, Key, Tag};

#[derive(Clone, Default)]
pub(crate) struct State {
    r: [u64; 2],
    /// The accumulator, partially reduced: the top limb is at most 5.
    h: [u64; 3],
    pad: [u64; 2],
}

impl State {
    /// Initialize Poly1305 [`State`] with the given key
    pub(crate) fn new(key: &Key) -> State {
        let word = |i: usize| u64::from_le_bytes(key[i..i + 8].try_into().unwrap());

        State {
            // r &= 0x0ffffffc_0ffffffc_0ffffffc_0fffffff
            r: [
                word(0) & 0x0fff_fffc_0fff_ffff,
                word(8) & 0x0fff_fffc_0fff_fffc,
            ],
            h: [0; 3],
            pad: [word(16), word(24)],
        }
    }

    /// Compute a Poly1305 block
    #[inline(always)]
    pub(crate) fn compute_block(&mut self, block: &Block, partial: bool) {
        let hibit = u64::from(!partial);

        let [r0, r1] = self.r;
        let [h0, h1, h2] = self.h;

        // h += m
        let (h0, c0) = h0.overflowing_add(u64::from_le_bytes(block[..8].try_into().unwrap()));
        let (h1, c1) = h1.overflowing_add(u64::from_le_bytes(block[8..].try_into().unwrap()));
        let (h1, c2) = h1.overflowing_add(u64::from(c0));
        let h2 = h2 + hibit + u64::from(c1) + u64::from(c2);

        // h *= r
        //
        // The clamping of r leaves it below 2^124, and h2 is at most 8 here, so none
        // of these sums overflow.
        let d0 = u128::from(h0) * u128::from(r0);
        let d1 = u128::from(h1) * u128::from(r0) + u128::from(h0) * u128::from(r1) + (d0 >> 64);
        let d2 = u128::from(h2 * r0) + u128::from(h1) * u128::from(r1) + (d1 >> 64);
        let d3 = h2 * r1 + (d2 >> 64) as u64;

        // (partial) h %= p
        //
        // With c the part of the product above 2^130, this adds 5 * c to the part
        // below it, as 4 * c (which is c in place, without its low two bits) plus c.
        let low = u128::from(d0 as u64) | (u128::from(d1 as u64) << 64);
        let high = u128::from(d2 as u64) | (u128::from(d3) << 64);
        let h2 = (d2 as u64) & 3;
        let (low, c0) = low.overflowing_add(high & !3);
        let (low, c1) = low.overflowing_add(high >> 2);
        let h2 = h2 + u64::from(c0) + u64::from(c1);

        self.h = [low as u64, (low >> 64) as u64, h2];
    }

    #[allow(unused, reason = "this method is used by some targets")]
    pub(crate) fn update_with_backend(&mut self, f: impl UhfClosure<BlockSize = U16>) {
        f.call(self);
    }

    /// Finalize output producing a [`Tag`]
    pub(crate) fn finalize(&mut self) -> Tag {
        let [h0, h1, h2] = self.h;

        // compute h + -p
        let (g0, c) = h0.overflowing_add(5);
        let (g1, c) = h1.overflowing_add(u64::from(c));
        let g2 = h2 + u64::from(c);

        // select h if h < p, or h + -p if h >= p
        //
        // h is below 2p, so h + 5 reaches 2^130 exactly when h >= p. Its top limb shifted
        // down is then 1, and its low 128 bits are those of h - p.
        let mask = (g2 >> 2).wrapping_neg();
        let h0 = (h0 & !mask) | (g0 & mask);
        let h1 = (h1 & !mask) | (g1 & mask);

        // h = mac = (h + pad) % (2^128)
        let (t0, c) = h0.overflowing_add(self.pad[0]);
        let t1 = h1.wrapping_add(self.pad[1]).wrapping_add(u64::from(c));

        let mut tag = Block::default();
        tag[..8].copy_from_slice(&t0.to_le_bytes());
        tag[8..].copy_from_slice(&t1.to_le_bytes());

        tag
    }
}

impl BlockSizeUser for State {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for State {
    type ParBlocksSize = U1;
}

impl UhfBackend for State {
    #[inline(always)]
    fn proc_block(&mut self, block: &Block) {
        self.compute_block(block, false);
    }
}

#[cfg(test)]
mod tests {
    use super::State;
    use crate::{
        Block,
        backend::soft::soft32,
        tests::{keys, messages},
    };

    #[test]
    fn matches_soft32() {
        for key in keys() {
            for message in messages() {
                for len in 0..=message.len() {
                    let (blocks, remaining) = Block::slice_as_chunks(&message[..len]);
                    let mut state = State::new(&key);
                    let mut expected = soft32::State::new(&key);
                    for block in blocks {
                        state.compute_block(block, false);
                        expected.compute_block(block, false);
                    }
                    if !remaining.is_empty() {
                        let mut block = Block::default();
                        block[..remaining.len()].copy_from_slice(remaining);
                        block[remaining.len()] = 1;
                        state.compute_block(&block, true);
                        expected.compute_block(&block, true);
                    }
                    assert_eq!(state.finalize(), expected.finalize(), "len {len}");
                }
            }
        }
    }
}

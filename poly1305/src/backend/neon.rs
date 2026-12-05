//! NEON implementation of the Poly1305 state machine.
//!
//! The state machine itself is [`simd::State`]; this provides its arithmetic.
#![allow(unsafe_op_in_unsafe_fn)]

use universal_hash::{UhfClosure, consts::U16};

use super::simd::{self, Arithmetic, ParBlocks};
use crate::{Block, Key, Tag};

mod helpers;
use self::helpers::*;

/// The Poly1305 state machine, using NEON.
///
/// This module is only compiled when NEON is enabled for the whole crate, so unlike
/// [`simd::State`] this has a safe API.
#[derive(Clone)]
pub(crate) struct State(simd::State<Neon>);

impl State {
    /// Initialize Poly1305 [`State`] with the given key
    #[inline]
    pub(crate) fn new(key: &Key) -> Self {
        // SAFETY: NEON is enabled at compile time.
        Self(unsafe { simd::State::new(key) })
    }

    /// Compute a Poly1305 block
    #[inline]
    pub(crate) fn compute_block(&mut self, block: &Block, partial: bool) {
        // SAFETY: NEON is enabled at compile time.
        unsafe { self.0.compute_block(block, partial) }
    }

    #[inline]
    pub(crate) fn update_with_backend(&mut self, f: impl UhfClosure<BlockSize = U16>) {
        f.call(&mut self.0);
    }

    /// Finalize output producing a [`Tag`]
    #[inline]
    pub(crate) fn finalize(&mut self) -> Tag {
        // SAFETY: NEON is enabled at compile time.
        unsafe { self.0.finalize() }
    }
}

/// Poly1305 arithmetic on four lanes of 26-bit limbs, using NEON.
pub(crate) struct Neon;

impl Arithmetic for Neon {
    type AdditionKey = AdditionKey;
    type Multiplier = Multiplier130;
    type Integer = Aligned130;
    type Lanes = Limbs4x130;
    type LanesMultiplier = Multiplier4x130;
    type Merger = Multiplier4x130;

    #[inline]
    unsafe fn new(key: &Key) -> simd::State<Self> {
        #[inline]
        #[target_feature(enable = "neon")]
        unsafe fn new_neon(key: &Key) -> simd::State<Neon> {
            simd::State::new_inner(key)
        }

        new_neon(key)
    }

    #[inline]
    unsafe fn compute_fourth_block(state: &mut simd::State<Self>, block: &Block) {
        // Unlike in the AVX2 backend, this is left for the compiler to inline. On an
        // Apple M4 Max, that made `update_padded` on 100 bytes 21% faster, at a cost of
        // 1-3% for a whole MAC over 16 bytes and for `update_padded` on 192 bytes.
        #[inline]
        #[target_feature(enable = "neon")]
        unsafe fn compute_fourth_block_neon(state: &mut simd::State<Neon>, block: &Block) {
            state.compute_fourth_block_inner(block);
        }

        compute_fourth_block_neon(state, block);
    }

    #[inline(always)]
    unsafe fn compute_par_blocks(state: &mut simd::State<Self>, blocks: &ParBlocks<Self>) {
        #[inline]
        #[target_feature(enable = "neon")]
        unsafe fn compute_par_blocks_neon(state: &mut simd::State<Neon>, blocks: &ParBlocks<Neon>) {
            state.compute_par_blocks_inner(blocks);
        }

        compute_par_blocks_neon(state, blocks);
    }

    #[inline]
    unsafe fn compute_unaligned_par_blocks(
        state: &mut simd::State<Self>,
        blocks: &ParBlocks<Self>,
    ) {
        #[inline(never)]
        #[target_feature(enable = "neon")]
        unsafe fn compute_unaligned_par_blocks_neon(
            state: &mut simd::State<Neon>,
            blocks: &ParBlocks<Neon>,
        ) {
            state.compute_unaligned_par_blocks_inner(blocks);
        }

        compute_unaligned_par_blocks_neon(state, blocks);
    }

    #[inline]
    unsafe fn finalize(state: &mut simd::State<Self>) -> Tag {
        #[target_feature(enable = "neon")]
        unsafe fn finalize_neon(state: &mut simd::State<Neon>) -> Tag {
            state.finalize_inner()
        }

        finalize_neon(state)
    }

    #[inline(always)]
    unsafe fn prepare_keys(key: &Key) -> (AdditionKey, Multiplier130) {
        prepare_keys(key)
    }

    #[inline(always)]
    unsafe fn mul_multipliers(a: Multiplier130, b: Multiplier130) -> Multiplier130 {
        (a * b).reduce().into()
    }

    #[inline(always)]
    unsafe fn broadcast(m: Multiplier130) -> Multiplier4x130 {
        m.into()
    }

    #[inline(always)]
    unsafe fn merger(r1: Multiplier130, r2: Multiplier130) -> (Multiplier4x130, Multiplier130) {
        Multiplier4x130::spaced(r1, r2)
    }

    #[inline(always)]
    unsafe fn load_blocks(blocks: &[Block; 4]) -> Limbs4x130 {
        Limbs4x130::from_blocks(blocks)
    }

    #[inline(always)]
    unsafe fn mul_add(p: &Limbs4x130, m: &Multiplier4x130, blocks: Limbs4x130) -> Limbs4x130 {
        (p * m).reduce() + blocks
    }

    #[inline(always)]
    unsafe fn mul_add_two(
        p: &Limbs4x130,
        m2: &Multiplier4x130,
        first: &Limbs4x130,
        m1: &Multiplier4x130,
        second: Limbs4x130,
    ) -> Limbs4x130 {
        // Start with the input blocks, which do not depend on the previous accumulator.
        (first * m1).add_product(p, m2).reduce() + second
    }

    #[inline(always)]
    unsafe fn merge(p: Limbs4x130, m: Multiplier4x130) -> Aligned130 {
        (&p * &m).sum().reduce()
    }

    #[inline(always)]
    unsafe fn absorb_two_blocks(
        p: Option<Aligned130>,
        blocks: &[Block; 2],
        r1: Multiplier130,
        r2: Multiplier130,
    ) -> Aligned130 {
        let mut c = Aligned130::from_block(&blocks[0]);
        if let Some(p) = p {
            c = c + p;
        }
        ((c * r2) + (Aligned130::from_block(&blocks[1]) * r1)).reduce()
    }

    #[inline(always)]
    unsafe fn absorb_block(p: Option<Aligned130>, block: &Block, r1: Multiplier130) -> Aligned130 {
        let mut c = Aligned130::from_block(block);
        if let Some(p) = p {
            c = c + p;
        }
        (c * r1).reduce()
    }

    #[inline(always)]
    unsafe fn absorb_partial_block(
        p: Option<Aligned130>,
        block: &Block,
        r1: Multiplier130,
    ) -> Aligned130 {
        let mut c = Aligned130::from_partial_block(block);
        if let Some(p) = p {
            c = c + p;
        }
        (c * r1).reduce()
    }

    #[inline(always)]
    unsafe fn tag(k: AdditionKey, p: Option<Aligned130>) -> Tag {
        let mut tag = Tag::default();
        let tag_int = if let Some(p) = p { k + p } else { k.into() };
        tag_int.write(tag.as_mut_slice());
        tag
    }
}

#[cfg(test)]
mod tests {
    use universal_hash::{KeyInit, UniversalHash};

    use super::State;
    use crate::{
        BLOCK_SIZE, Block, Poly1305,
        tests::{keys, messages, soft_unpadded},
    };

    #[test]
    fn matches_soft_block_by_block() {
        for key in keys() {
            for message in messages() {
                for len in 0..=message.len() {
                    let data = &message[..len];

                    let mut state = State::new(&key);
                    let (blocks, remaining) = Block::slice_as_chunks(data);
                    for block in blocks {
                        state.compute_block(block, false);
                    }
                    if !remaining.is_empty() {
                        let mut block = Block::default();
                        block[..remaining.len()].copy_from_slice(remaining);
                        block[remaining.len()] = 1;
                        state.compute_block(&block, true);
                    }

                    assert_eq!(state.finalize(), soft_unpadded(&key, data), "len {len}");
                }
            }
        }
    }

    #[test]
    fn matches_soft_with_parallel_blocks() {
        for key in keys() {
            for message in messages() {
                for blocks in 0..=(message.len() / BLOCK_SIZE) {
                    let data = &message[..blocks * BLOCK_SIZE];
                    let expected = soft_unpadded(&key, data);

                    // Splitting the message leaves between zero and three blocks
                    // cached when the rest of it is provided, which exercises both the
                    // aligned and the unaligned parallel paths.
                    for split in 0..=blocks.min(9) {
                        let (first, second) = data.split_at(split * BLOCK_SIZE);
                        let mut mac = Poly1305::new(&key);
                        mac.update_padded(first);
                        mac.update_padded(second);
                        assert_eq!(mac.finalize(), expected, "blocks {blocks}, split {split}");
                    }
                }
            }
        }
    }
}

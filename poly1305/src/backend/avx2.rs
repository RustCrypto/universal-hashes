//! AVX2 implementation of the Poly1305 state machine.
//!
//! The state machine itself is [`simd::State`]; this provides its arithmetic.
#![allow(unsafe_op_in_unsafe_fn)]

use universal_hash::array::Array;

use super::simd::{self, Arithmetic, ParBlocks};
use crate::{Block, Key, Tag};

mod helpers;
use self::helpers::*;

/// The Poly1305 state machine, using AVX2.
pub(crate) type State = simd::State<Avx2>;

/// Poly1305 arithmetic on four lanes of 26-bit limbs, using AVX2.
pub(crate) struct Avx2;

impl Arithmetic for Avx2 {
    type AdditionKey = AdditionKey;
    type Multiplier = PrecomputedMultiplier;
    type Integer = Aligned130;
    type Lanes = Limbs4x130;
    type LanesMultiplier = BroadcastMultiplier;
    type Merger = SpacedMultiplier4x130;

    #[inline]
    unsafe fn new(key: &Key) -> State {
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn new_avx2(key: &Key) -> State {
            State::new_inner(key)
        }

        new_avx2(key)
    }

    #[inline]
    unsafe fn compute_fourth_block(state: &mut State, block: &Block) {
        #[inline(never)]
        #[target_feature(enable = "avx2")]
        unsafe fn compute_fourth_block_avx2(state: &mut State, block: &Block) {
            state.compute_fourth_block_inner(block);
        }

        compute_fourth_block_avx2(state, block);
    }

    #[inline(always)]
    unsafe fn compute_par_blocks(state: &mut State, blocks: &ParBlocks<Self>) {
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn compute_par_blocks_avx2(state: &mut State, blocks: &ParBlocks<Avx2>) {
            state.compute_par_blocks_inner(blocks);
        }

        compute_par_blocks_avx2(state, blocks);
    }

    #[inline]
    unsafe fn compute_unaligned_par_blocks(state: &mut State, blocks: &ParBlocks<Self>) {
        #[inline(never)]
        #[target_feature(enable = "avx2")]
        unsafe fn compute_unaligned_par_blocks_avx2(state: &mut State, blocks: &ParBlocks<Avx2>) {
            state.compute_unaligned_par_blocks_inner(blocks);
        }

        compute_unaligned_par_blocks_avx2(state, blocks);
    }

    #[inline]
    unsafe fn finalize(state: &mut State) -> Tag {
        #[target_feature(enable = "avx2")]
        unsafe fn finalize_avx2(state: &mut State) -> Tag {
            state.finalize_inner()
        }

        finalize_avx2(state)
    }

    #[inline(always)]
    unsafe fn prepare_keys(key: &Key) -> (AdditionKey, PrecomputedMultiplier) {
        prepare_keys(key)
    }

    #[inline(always)]
    unsafe fn mul_multipliers(
        a: PrecomputedMultiplier,
        b: PrecomputedMultiplier,
    ) -> PrecomputedMultiplier {
        (a * b).reduce().into()
    }

    #[inline(always)]
    unsafe fn broadcast(m: PrecomputedMultiplier) -> BroadcastMultiplier {
        m.into()
    }

    #[inline(always)]
    unsafe fn merger(
        r1: PrecomputedMultiplier,
        r2: PrecomputedMultiplier,
    ) -> (SpacedMultiplier4x130, PrecomputedMultiplier) {
        SpacedMultiplier4x130::new(r1, r2)
    }

    #[inline(always)]
    unsafe fn load_blocks(blocks: &[Block; 4]) -> Limbs4x130 {
        Limbs4x130::from_blocks(blocks)
    }

    #[inline(always)]
    unsafe fn mul_add(p: &Limbs4x130, m: &BroadcastMultiplier, blocks: Limbs4x130) -> Limbs4x130 {
        (p * m).reduce() + blocks
    }

    #[inline(always)]
    unsafe fn mul_add_two(
        p: &Limbs4x130,
        m2: &BroadcastMultiplier,
        first: &Limbs4x130,
        m1: &BroadcastMultiplier,
        second: Limbs4x130,
    ) -> Limbs4x130 {
        ((p * m2) + (first * m1)).reduce() + second
    }

    #[inline(always)]
    unsafe fn merge(p: Limbs4x130, m: SpacedMultiplier4x130) -> Aligned130 {
        (p.pack() * m).sum().reduce()
    }

    #[inline(always)]
    unsafe fn absorb_two_blocks(
        p: Option<Aligned130>,
        blocks: &[Block; 2],
        r1: PrecomputedMultiplier,
        r2: PrecomputedMultiplier,
    ) -> Aligned130 {
        let mut c = Aligned2x130::from_blocks(blocks);
        if let Some(p) = p {
            c = c + p;
        }
        c.mul_and_sum(r1, r2).reduce()
    }

    #[inline(always)]
    unsafe fn absorb_block(
        p: Option<Aligned130>,
        block: &Block,
        r1: PrecomputedMultiplier,
    ) -> Aligned130 {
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
        r1: PrecomputedMultiplier,
    ) -> Aligned130 {
        let mut c = Aligned130::from_partial_block(block);
        if let Some(p) = p {
            c = c + p;
        }
        (c * r1).reduce()
    }

    #[inline(always)]
    unsafe fn tag(k: AdditionKey, p: Option<Aligned130>) -> Tag {
        let mut tag = Array::<u8, _>::default();
        let tag_int = if let Some(p) = p { k + p } else { k.into() };
        tag_int.write(tag.as_mut_slice());
        tag
    }
}

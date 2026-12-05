//! AVX2 implementation of the Poly1305 state machine.

// The State struct and its logic was originally derived from Goll and Gueron's AVX2 C
// code:
//     [Vectorization of Poly1305 message authentication code](https://ieeexplore.ieee.org/document/7113463)
//
// which was sourced from Bhattacharyya and Sarkar's modified variant:
//     [Improved SIMD Implementation of Poly1305](https://eprint.iacr.org/2019/842)
//     https://github.com/Sreyosi/Improved-SIMD-Implementation-of-Poly1305
//
// The logic has been extensively rewritten and documented, and several bugs in the
// original C code were fixed.
//
// Note that State only implements the original Goll-Gueron algorithm, not the
// optimisations provided by Bhattacharyya and Sarkar. The latter require the message
// length to be known, which is incompatible with the streaming API of UniversalHash.
#![allow(unsafe_op_in_unsafe_fn)]

use universal_hash::{
    UhfBackend,
    array::Array,
    common::{BlockSizeUser, ParBlocksSizeUser},
    consts::{U8, U16},
};

use crate::{Block, Key, Tag};

mod helpers;
use self::helpers::*;

/// Eight Poly1305 blocks (128-bytes)
type ParBlocks = universal_hash::ParBlocks<State>;

#[derive(Copy, Clone)]
struct Initialized {
    p: Limbs4x130,
    m: SpacedMultiplier4x130,
    r4: PrecomputedMultiplier,
    r4_broadcast: BroadcastMultiplier,
    /// Computed the first time that eight blocks are processed at once.
    r8_broadcast: Option<BroadcastMultiplier>,
}

#[derive(Clone)]
pub(crate) struct State {
    k: AdditionKey,
    r1: PrecomputedMultiplier,
    r2: PrecomputedMultiplier,
    initialized: Option<Initialized>,
    cached_blocks: [Block; 4],
    num_cached_blocks: usize,
    partial_block: Option<Block>,
}

impl State {
    /// Initialize Poly1305 [`State`] with the given key
    #[target_feature(enable = "avx2")]
    pub(crate) unsafe fn new(key: &Key) -> Self {
        // Prepare addition key and polynomial key.
        let (k, r1) = prepare_keys(key);

        // Precompute R^2.
        let r2 = (r1 * r1).reduce();

        State {
            k,
            r1,
            r2: r2.into(),
            initialized: None,
            cached_blocks: [Block::default(); 4],
            num_cached_blocks: 0,
            partial_block: None,
        }
    }

    /// Process eight Poly1305 blocks at once.
    ///
    /// The polynomial is evaluated four blocks at a time, where each step multiplies
    /// the accumulator by R^4 and must complete before the next can start. This instead
    /// computes `P <-- R^8 * P + R^4 * blocks[..4] + blocks[4..]`: the two
    /// multiplications are independent, and share a single reduction.
    ///
    /// This is inlined into callers that enable AVX2, so that a loop over several sets of
    /// blocks doesn't make a function call for each of them. It enables AVX2 itself, so
    /// that a caller which doesn't (such as a closure that wasn't inlined into
    /// `update_with_backend`) makes a single call for each set of blocks.
    ///
    /// # Safety
    ///
    /// AVX2 must be available.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(crate) unsafe fn compute_par_blocks(&mut self, blocks: &ParBlocks) {
        assert!(self.partial_block.is_none());
        assert_eq!(self.num_cached_blocks, 0);

        let (first, second) = blocks.split_at(4);
        let first = Limbs4x130::from_blocks(first.try_into().expect("four blocks"));
        let second = Limbs4x130::from_blocks(second.try_into().expect("four blocks"));
        self.process_eight_blocks(first, second);
    }

    /// Process eight Poly1305 blocks at once, when some blocks are already cached.
    ///
    /// The first of the new blocks complete the cached group of four, which is processed
    /// together with the four blocks that follow them. The remaining blocks are cached
    /// in turn, so the number of cached blocks is unchanged.
    ///
    /// This is kept out of line, so that the aligned and single-block paths that it
    /// would otherwise be inlined alongside stay small.
    #[inline(never)]
    #[target_feature(enable = "avx2")]
    unsafe fn compute_unaligned_par_blocks(&mut self, blocks: &ParBlocks) {
        assert!(self.partial_block.is_none());
        let cached = self.num_cached_blocks;
        assert!((1..4).contains(&cached));

        let (fill, rest) = blocks.split_at(4 - cached);
        let (second, rest) = rest.split_at(4);
        self.cached_blocks[cached..].copy_from_slice(fill);
        let first = Limbs4x130::from_blocks(&self.cached_blocks);
        let second = Limbs4x130::from_blocks(second.try_into().expect("four blocks"));
        self.process_eight_blocks(first, second);
        self.cached_blocks[..cached].copy_from_slice(rest);
    }

    /// Adds two sets of four blocks to the polynomial.
    ///
    /// # Safety
    ///
    /// AVX2 must be available, and the caller must enable it.
    #[inline(always)]
    unsafe fn process_eight_blocks(&mut self, first: Limbs4x130, second: Limbs4x130) {
        if let Some(inner) = &mut self.initialized {
            // This isn't written with a closure, because a closure wouldn't be compiled
            // with AVX2 enabled.
            if inner.r8_broadcast.is_none() {
                inner.r8_broadcast = Some(BroadcastMultiplier::from(PrecomputedMultiplier::from(
                    (inner.r4 * inner.r4).reduce(),
                )));
            }
            let Some(r8) = &inner.r8_broadcast else {
                unreachable!()
            };
            inner.p = ((&inner.p * r8) + (&first * &inner.r4_broadcast)).reduce() + second;
        } else {
            self.process_blocks(first);
            self.process_blocks(second);
        }
    }

    /// Compute a Poly1305 block
    ///
    /// A block is only cached unless it completes a group of four, and caching it
    /// doesn't need AVX2. That is done here, so that it is inlined into callers whether
    /// or not they enable AVX2, and only every fourth block makes a call to the
    /// arithmetic.
    ///
    /// # Safety
    ///
    /// AVX2 must be available.
    #[inline]
    pub(crate) unsafe fn compute_block(&mut self, block: &Block, partial: bool) {
        // We can cache a single partial block.
        if partial {
            assert!(self.partial_block.is_none());
            self.partial_block = Some(*block);
            return;
        }

        if let Some(slot) = self.cached_blocks[..3].get_mut(self.num_cached_blocks) {
            *slot = *block;
            self.num_cached_blocks += 1;
        } else {
            self.compute_fourth_block(block);
        }
    }

    /// Adds the three cached blocks and `block` to the polynomial, and empties the cache.
    ///
    /// This is kept out of line, so that [`State::compute_block`] stays small. It stores
    /// `block` itself, rather than leaving that to [`State::compute_block`]: storing it
    /// there made every call that processes blocks in parallel around 1 ns slower.
    #[inline(never)]
    #[target_feature(enable = "avx2")]
    unsafe fn compute_fourth_block(&mut self, block: &Block) {
        self.cached_blocks[3] = *block;
        self.num_cached_blocks = 0;
        self.process_blocks(Limbs4x130::from_blocks(&self.cached_blocks));
    }

    /// Adds four blocks to the polynomial.
    ///
    /// This is always inlined into its callers (which enable AVX2) so that the
    /// polynomial can be kept in registers across a loop over the blocks.
    ///
    /// # Safety
    ///
    /// AVX2 must be available, and the caller must enable it.
    #[inline(always)]
    unsafe fn process_blocks(&mut self, blocks: Limbs4x130) {
        if let Some(inner) = &mut self.initialized {
            // P <-- R^4 * P + blocks
            inner.p = (&inner.p * &inner.r4_broadcast).reduce() + blocks;
        } else {
            // Initialize the polynomial.
            let p = blocks;

            // Initialize the multiplier (used to merge down the polynomial during
            // finalization).
            let (m, r4) = SpacedMultiplier4x130::new(self.r1, self.r2);

            self.initialized = Some(Initialized {
                p,
                m,
                r4,
                r4_broadcast: r4.into(),
                r8_broadcast: None,
            });
        }
    }

    /// Finalize output producing a [`Tag`]
    #[target_feature(enable = "avx2")]
    pub(crate) unsafe fn finalize(&mut self) -> Tag {
        assert!(self.num_cached_blocks < 4);
        let mut data = &self.cached_blocks[..];

        // T ← R◦T
        // P = T_0 + T_1 + T_2 + T_3
        let mut p = self
            .initialized
            .take()
            .map(|inner| (inner.p.pack() * inner.m).sum().reduce());

        if self.num_cached_blocks >= 2 {
            // Compute 32 byte block (remaining data < 64 bytes)
            let mut c = Aligned2x130::from_blocks(data[..2].try_into().unwrap());
            if let Some(p) = p {
                c = c + p;
            }
            p = Some(c.mul_and_sum(self.r1, self.r2).reduce());
            data = &data[2..];
            self.num_cached_blocks -= 2;
        }

        if self.num_cached_blocks == 1 {
            // Compute 16 byte block (remaining data < 32 bytes)
            let mut c = Aligned130::from_block(&data[0]);
            if let Some(p) = p {
                c = c + p;
            }
            p = Some((c * self.r1).reduce());
            self.num_cached_blocks -= 1;
        }

        if let Some(block) = &self.partial_block {
            // Compute last block (remaining data < 16 bytes)
            let mut c = Aligned130::from_partial_block(block);
            if let Some(p) = p {
                c = c + p;
            }
            p = Some((c * self.r1).reduce());
        }

        // Compute tag: p + k mod 2^128
        let mut tag = Array::<u8, _>::default();
        let tag_int = if let Some(p) = p {
            self.k + p
        } else {
            self.k.into()
        };
        tag_int.write(tag.as_mut_slice());

        tag
    }
}

impl BlockSizeUser for State {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for State {
    type ParBlocksSize = U8;
}

impl UhfBackend for State {
    #[inline(always)]
    fn proc_block(&mut self, block: &Block) {
        unsafe { self.compute_block(block, false) };
    }

    #[inline(always)]
    fn proc_par_blocks(&mut self, blocks: &ParBlocks) {
        if self.num_cached_blocks == 0 {
            // Fast path.
            unsafe { self.compute_par_blocks(blocks) };
        } else {
            unsafe { self.compute_unaligned_par_blocks(blocks) };
        }
    }

    #[inline(always)]
    fn blocks_needed_to_align(&self) -> usize {
        if self.num_cached_blocks == 0 {
            // There are no cached blocks; fast path is available.
            0
        } else {
            // There are cached blocks; report how many more we need.
            self.cached_blocks.len() - self.num_cached_blocks
        }
    }
}

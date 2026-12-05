//! Poly1305 state machine for backends that evaluate the polynomial in four parallel
//! lanes.
//!
//! [`State`] holds the logic that doesn't depend on how the arithmetic is vectorised:
//! caching blocks until there are enough to process in parallel, the parallel steps
//! themselves, and merging the lanes down to a single tag. The arithmetic, and the
//! target features that it needs, are provided by an implementation of [`Arithmetic`].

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
    common::{BlockSizeUser, ParBlocksSizeUser},
    consts::{U8, U16},
};

use crate::{Block, Key, Tag};

/// Eight Poly1305 blocks (128-bytes)
pub(crate) type ParBlocks<A> = universal_hash::ParBlocks<State<A>>;

/// The vectorised arithmetic that a [`State`] is built from.
///
/// # Safety of the methods
///
/// Every method requires that the target features of the implementation are available.
///
/// The methods fall into two groups, which differ in who enables those features:
///
/// - The entry points ([`new`], [`compute_fourth_block`], [`compute_par_blocks`],
///   [`compute_unaligned_par_blocks`], and [`finalize`]) can be called from any context.
///   Each must be implemented as a function that enables the target features and then
///   calls the method of [`State`] that it is documented as wrapping.
/// - The remaining methods are the arithmetic. They are only called by [`State`] from
///   within an entry point, so their caller has already enabled the target features.
///   They must be `#[inline(always)]`, so that they are compiled with those features.
///
/// [`new`]: Arithmetic::new
/// [`compute_fourth_block`]: Arithmetic::compute_fourth_block
/// [`compute_par_blocks`]: Arithmetic::compute_par_blocks
/// [`compute_unaligned_par_blocks`]: Arithmetic::compute_unaligned_par_blocks
/// [`finalize`]: Arithmetic::finalize
pub(crate) trait Arithmetic: Sized {
    /// The 128-bit integer that is added to the polynomial to produce the tag.
    type AdditionKey: Copy;

    /// A power of R, in a form that integers can be multiplied by.
    type Multiplier: Copy;

    /// An integer modulo 2^130 - 5.
    type Integer: Copy;

    /// Four integers modulo 2^130 - 5, which are the lanes of the polynomial.
    type Lanes: Copy;

    /// A power of R, in a form that every lane can be multiplied by.
    type LanesMultiplier: Copy;

    /// The multiplier `(R^4, R^3, R^2, R)` that merges the lanes during finalization.
    type Merger: Copy;

    /// Wraps [`State::new_inner`].
    unsafe fn new(key: &Key) -> State<Self>;

    /// Wraps [`State::compute_fourth_block_inner`].
    ///
    /// [`State::compute_block`] is inlined into its callers, and calls this for every
    /// fourth block. Whether this is inlined in turn is up to the implementation:
    /// keeping it out of line keeps those callers small, but which of the two is faster
    /// depends on the target.
    unsafe fn compute_fourth_block(state: &mut State<Self>, block: &Block);

    /// Wraps [`State::compute_par_blocks_inner`].
    ///
    /// This should be inlinable into callers that enable the target features, so that a
    /// loop over several sets of blocks doesn't make a function call for each of them.
    /// A caller that doesn't enable them (such as a closure that wasn't inlined into
    /// the backend's `update_with_backend`) then makes a single call for each set of
    /// blocks.
    unsafe fn compute_par_blocks(state: &mut State<Self>, blocks: &ParBlocks<Self>);

    /// Wraps [`State::compute_unaligned_par_blocks_inner`].
    ///
    /// This should be kept out of line, so that the aligned and single-block paths that
    /// it would otherwise be inlined alongside stay small.
    unsafe fn compute_unaligned_par_blocks(state: &mut State<Self>, blocks: &ParBlocks<Self>);

    /// Wraps [`State::finalize_inner`].
    unsafe fn finalize(state: &mut State<Self>) -> Tag;

    /// Derives the addition key and R from the Poly1305 key.
    unsafe fn prepare_keys(key: &Key) -> (Self::AdditionKey, Self::Multiplier);

    /// Computes `a * b`.
    unsafe fn mul_multipliers(a: Self::Multiplier, b: Self::Multiplier) -> Self::Multiplier;

    /// Converts a multiplier into the form that every lane can be multiplied by.
    unsafe fn broadcast(m: Self::Multiplier) -> Self::LanesMultiplier;

    /// Given R and R^2, computes the multiplier that merges the lanes, and R^4.
    unsafe fn merger(
        r1: Self::Multiplier,
        r2: Self::Multiplier,
    ) -> (Self::Merger, Self::Multiplier);

    /// Loads four blocks, one into each lane.
    unsafe fn load_blocks(blocks: &[Block; 4]) -> Self::Lanes;

    /// Computes `m * p + blocks`.
    unsafe fn mul_add(
        p: &Self::Lanes,
        m: &Self::LanesMultiplier,
        blocks: Self::Lanes,
    ) -> Self::Lanes;

    /// Computes `m2 * p + m1 * first + second`.
    ///
    /// The two multiplications are independent of each other, which is what makes this
    /// faster than two calls to [`Arithmetic::mul_add`].
    unsafe fn mul_add_two(
        p: &Self::Lanes,
        m2: &Self::LanesMultiplier,
        first: &Self::Lanes,
        m1: &Self::LanesMultiplier,
        second: Self::Lanes,
    ) -> Self::Lanes;

    /// Merges the lanes into a single integer: with lanes `(p3, p2, p1, p0)`, computes
    /// `R^4 * p3 + R^3 * p2 + R^2 * p1 + R * p0`.
    unsafe fn merge(p: Self::Lanes, m: Self::Merger) -> Self::Integer;

    /// Computes `R^2 * (p + blocks[0]) + R * blocks[1]`.
    unsafe fn absorb_two_blocks(
        p: Option<Self::Integer>,
        blocks: &[Block; 2],
        r1: Self::Multiplier,
        r2: Self::Multiplier,
    ) -> Self::Integer;

    /// Computes `R * (p + block)`.
    unsafe fn absorb_block(
        p: Option<Self::Integer>,
        block: &Block,
        r1: Self::Multiplier,
    ) -> Self::Integer;

    /// Computes `R * (p + block)`, for a final block that was shorter than 16 bytes and
    /// has already been padded.
    unsafe fn absorb_partial_block(
        p: Option<Self::Integer>,
        block: &Block,
        r1: Self::Multiplier,
    ) -> Self::Integer;

    /// Computes the tag `p + k mod 2^128`.
    unsafe fn tag(k: Self::AdditionKey, p: Option<Self::Integer>) -> Tag;
}

struct Initialized<A: Arithmetic> {
    p: A::Lanes,
    m: A::Merger,
    r4: A::Multiplier,
    r4_broadcast: A::LanesMultiplier,
    /// Computed the first time that eight blocks are processed at once.
    r8_broadcast: Option<A::LanesMultiplier>,
}

impl<A: Arithmetic> Clone for Initialized<A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A: Arithmetic> Copy for Initialized<A> {}

pub(crate) struct State<A: Arithmetic> {
    k: A::AdditionKey,
    r1: A::Multiplier,
    r2: A::Multiplier,
    initialized: Option<Initialized<A>>,
    cached_blocks: [Block; 4],
    num_cached_blocks: usize,
    partial_block: Option<Block>,
}

impl<A: Arithmetic> Clone for State<A> {
    fn clone(&self) -> Self {
        Self {
            k: self.k,
            r1: self.r1,
            r2: self.r2,
            initialized: self.initialized,
            cached_blocks: self.cached_blocks,
            num_cached_blocks: self.num_cached_blocks,
            partial_block: self.partial_block,
        }
    }
}

impl<A: Arithmetic> State<A> {
    /// Initialize Poly1305 [`State`] with the given key
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available.
    #[inline]
    pub(crate) unsafe fn new(key: &Key) -> Self {
        A::new(key)
    }

    /// Compute a Poly1305 block
    ///
    /// A block is only cached unless it completes a group of four, and caching it needs
    /// none of the target features of `A`. That is done here, so that it is inlined into
    /// callers whether or not they enable those features, and only every fourth block
    /// makes a call to the arithmetic.
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available.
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
            A::compute_fourth_block(self, block);
        }
    }

    /// Finalize output producing a [`Tag`]
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available.
    #[inline]
    pub(crate) unsafe fn finalize(&mut self) -> Tag {
        A::finalize(self)
    }

    /// The implementation of [`State::new`].
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available, and the caller must enable them.
    #[inline(always)]
    pub(super) unsafe fn new_inner(key: &Key) -> Self {
        // Prepare addition key and polynomial key.
        let (k, r1) = A::prepare_keys(key);

        // Precompute R^2.
        let r2 = A::mul_multipliers(r1, r1);

        State {
            k,
            r1,
            r2,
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
    /// This is the implementation of [`Arithmetic::compute_par_blocks`].
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available, and the caller must enable them.
    #[inline(always)]
    pub(super) unsafe fn compute_par_blocks_inner(&mut self, blocks: &ParBlocks<A>) {
        assert!(self.partial_block.is_none());
        assert_eq!(self.num_cached_blocks, 0);

        let (first, second) = blocks.split_at(4);
        let first = A::load_blocks(first.try_into().expect("four blocks"));
        let second = A::load_blocks(second.try_into().expect("four blocks"));
        self.process_eight_blocks(first, second);
    }

    /// Process eight Poly1305 blocks at once, when some blocks are already cached.
    ///
    /// The first of the new blocks complete the cached group of four, which is processed
    /// together with the four blocks that follow them. The remaining blocks are cached
    /// in turn, so the number of cached blocks is unchanged.
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available, and the caller must enable them.
    #[inline(always)]
    pub(super) unsafe fn compute_unaligned_par_blocks_inner(&mut self, blocks: &ParBlocks<A>) {
        assert!(self.partial_block.is_none());
        let cached = self.num_cached_blocks;
        assert!((1..4).contains(&cached));

        let (fill, rest) = blocks.split_at(4 - cached);
        let (second, rest) = rest.split_at(4);
        self.cached_blocks[cached..].copy_from_slice(fill);
        let first = A::load_blocks(&self.cached_blocks);
        let second = A::load_blocks(second.try_into().expect("four blocks"));
        self.process_eight_blocks(first, second);
        self.cached_blocks[..cached].copy_from_slice(rest);
    }

    /// Adds two sets of four blocks to the polynomial.
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available, and the caller must enable them.
    #[inline(always)]
    unsafe fn process_eight_blocks(&mut self, first: A::Lanes, second: A::Lanes) {
        if let Some(inner) = &mut self.initialized {
            // This isn't written with a closure, because a closure wouldn't be compiled
            // with the target features enabled.
            if inner.r8_broadcast.is_none() {
                inner.r8_broadcast = Some(A::broadcast(A::mul_multipliers(inner.r4, inner.r4)));
            }
            let Some(r8) = &inner.r8_broadcast else {
                unreachable!()
            };
            inner.p = A::mul_add_two(&inner.p, r8, &first, &inner.r4_broadcast, second);
        } else {
            self.process_blocks(first);
            self.process_blocks(second);
        }
    }

    /// Adds the three cached blocks and `block` to the polynomial, and empties the cache.
    ///
    /// This is the implementation of [`Arithmetic::compute_fourth_block`]. It stores
    /// `block` itself, rather than leaving that to [`State::compute_block`]: storing it
    /// there made every call that processes blocks in parallel around 1 ns slower with
    /// AVX2.
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available, and the caller must enable them.
    #[inline(always)]
    pub(super) unsafe fn compute_fourth_block_inner(&mut self, block: &Block) {
        self.cached_blocks[3] = *block;
        self.num_cached_blocks = 0;
        self.process_blocks(A::load_blocks(&self.cached_blocks));
    }

    /// Adds four blocks to the polynomial.
    ///
    /// This is always inlined into its callers (which enable the target features of
    /// `A`) so that the polynomial can be kept in registers across a loop over the
    /// blocks.
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available, and the caller must enable them.
    #[inline(always)]
    unsafe fn process_blocks(&mut self, blocks: A::Lanes) {
        if let Some(inner) = &mut self.initialized {
            // P <-- R^4 * P + blocks
            inner.p = A::mul_add(&inner.p, &inner.r4_broadcast, blocks);
        } else {
            // Initialize the polynomial.
            let p = blocks;

            // Initialize the multiplier (used to merge down the polynomial during
            // finalization).
            let (m, r4) = A::merger(self.r1, self.r2);

            self.initialized = Some(Initialized {
                p,
                m,
                r4,
                r4_broadcast: A::broadcast(r4),
                r8_broadcast: None,
            });
        }
    }

    /// The implementation of [`State::finalize`].
    ///
    /// # Safety
    ///
    /// The target features of `A` must be available, and the caller must enable them.
    #[inline(always)]
    pub(super) unsafe fn finalize_inner(&mut self) -> Tag {
        assert!(self.num_cached_blocks < 4);
        let mut data = &self.cached_blocks[..];

        // T ← R◦T
        // P = T_0 + T_1 + T_2 + T_3
        let mut p = None;
        if let Some(inner) = self.initialized.take() {
            p = Some(A::merge(inner.p, inner.m));
        }

        if self.num_cached_blocks >= 2 {
            // Compute 32 byte block (remaining data < 64 bytes)
            p = Some(A::absorb_two_blocks(
                p,
                data[..2].try_into().unwrap(),
                self.r1,
                self.r2,
            ));
            data = &data[2..];
            self.num_cached_blocks -= 2;
        }

        if self.num_cached_blocks == 1 {
            // Compute 16 byte block (remaining data < 32 bytes)
            p = Some(A::absorb_block(p, &data[0], self.r1));
            self.num_cached_blocks -= 1;
        }

        if let Some(block) = &self.partial_block {
            // Compute last block (remaining data < 16 bytes)
            p = Some(A::absorb_partial_block(p, block, self.r1));
        }

        // Compute tag: p + k mod 2^128
        A::tag(self.k, p)
    }
}

impl<A: Arithmetic> BlockSizeUser for State<A> {
    type BlockSize = U16;
}

impl<A: Arithmetic> ParBlocksSizeUser for State<A> {
    type ParBlocksSize = U8;
}

impl<A: Arithmetic> UhfBackend for State<A> {
    #[inline(always)]
    fn proc_block(&mut self, block: &Block) {
        unsafe { self.compute_block(block, false) };
    }

    #[inline(always)]
    fn proc_par_blocks(&mut self, blocks: &ParBlocks<A>) {
        if self.num_cached_blocks == 0 {
            // Fast path.
            unsafe { A::compute_par_blocks(self, blocks) };
        } else {
            unsafe { A::compute_unaligned_par_blocks(self, blocks) };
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

//! Low-level access to a Poly1305 implementation that only uses scalar arithmetic.
//!
//! This is for callers that interleave Poly1305 with vectorized code of their own, such
//! as an AEAD that computes the MAC in between the rounds of its cipher: the two then
//! use different execution resources of the CPU. Everything else should use
//! [`Poly1305`](crate::Poly1305), which is faster on its own.

use crate::{Block, Key, Tag, backend::soft::soft64::State};

/// The state of Poly1305 over 64-bit limbs.
#[derive(Clone)]
pub struct ScalarPoly1305 {
    state: State,
}

impl ScalarPoly1305 {
    /// Initializes the state with the given key.
    #[must_use]
    pub fn new(key: &Key) -> Self {
        Self {
            state: State::new(key),
        }
    }

    /// Processes a whole block.
    #[inline(always)]
    pub fn block(&mut self, block: &Block) {
        self.state.compute_block(block, false);
    }

    /// Processes data, padding it with zeroes to a whole number of blocks.
    pub fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rest) = Block::slice_as_chunks(data);
        for block in blocks {
            self.block(block);
        }
        if !rest.is_empty() {
            let mut block = Block::default();
            block[..rest.len()].copy_from_slice(rest);
            self.block(&block);
        }
    }

    /// Returns the tag.
    #[must_use]
    pub fn finalize(mut self) -> Tag {
        self.state.finalize()
    }
}

impl core::fmt::Debug for ScalarPoly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScalarPoly1305").finish_non_exhaustive()
    }
}

impl Drop for ScalarPoly1305 {
    fn drop(&mut self) {
        // SAFETY: `ScalarPoly1305` satisfies the safety conditions of `zeroize_flat_type`
        #[cfg(feature = "zeroize")]
        unsafe {
            zeroize::zeroize_flat_type(self);
        }
    }
}

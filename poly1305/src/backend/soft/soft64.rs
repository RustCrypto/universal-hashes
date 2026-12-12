//! Software implementation of the Poly1305 state machine with 64-bit limbs.

use universal_hash::{
    UhfBackend, UhfClosure,
    common::{BlockSizeUser, ParBlocksSizeUser},
    consts::{U1, U16},
};

use crate::{
    Block, Key, Tag,
    hazmat::{FieldElement, Multiplier},
};

#[derive(Clone)]
pub(crate) struct State {
    r: Multiplier,
    h: FieldElement,
    pad: Block,
}

impl State {
    /// Initialize Poly1305 [`State`] with the given key
    pub(crate) fn new(key: &Key) -> State {
        let (r, pad) = key.split_ref::<U16>();
        State {
            r: Multiplier::new(r),
            h: FieldElement::ZERO,
            pad: *pad,
        }
    }

    /// Compute a Poly1305 block
    #[inline(always)]
    pub(crate) fn compute_block(&mut self, block: &Block, partial: bool) {
        self.h.absorb_inner(block, &self.r, partial);
    }

    #[allow(unused, reason = "this method is used by some targets")]
    pub(crate) fn update_with_backend(&mut self, f: impl UhfClosure<BlockSize = U16>) {
        f.call(self);
    }

    /// Finalize output producing a [`Tag`]
    pub(crate) fn finalize(&mut self) -> Tag {
        self.h.to_tag(&self.pad)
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

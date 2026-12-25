//! Support for CPU feature autodetection with a portable pure Rust fallback.

use crate::{Block, Key, ParBlocks, Tag, field_element::FieldElement};

#[cfg_attr(target_arch = "aarch64", path = "intrinsics/armv8.rs")]
#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    path = "intrinsics/x86.rs"
)]
mod intrinsics_impl;
use intrinsics_impl::InitToken;

/// Opt-in AVX-512 + VPCLMULQDQ backend (`--cfg polyval_avx512`, `x86_64` only).
#[cfg(all(polyval_avx512, target_arch = "x86_64"))]
#[path = "intrinsics/avx512.rs"]
mod avx512;

/// State of a POLYVAL hash operation.
#[derive(Clone)]
pub(crate) struct State {
    /// Expanded key.
    expanded_key: ExpandedKey,

    /// Accumulator for the POLYVAL computation in progress (a.k.a. `y`).
    acc: FieldElement,

    /// CPU feature detection initialization token.
    init_token: InitToken,

    /// CPU feature detection token for the AVX-512 backend.
    #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
    avx512_token: avx512::InitToken,

    /// Higher `H`/`D` powers for the AVX-512 backend (`None` if AVX-512 is unavailable).
    #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
    wide_keys: Option<avx512::WideKeys>,
}

impl State {
    pub(crate) fn new(h: &Key) -> Self {
        let (init_token, has_intrinsics) = InitToken::init_get();

        let expanded_key = if has_intrinsics {
            // SAFETY: we have just used CPU feature detection to ensure intrinsics are available
            unsafe { intrinsics_impl::expand_key(&h.0) }
        } else {
            // Fallback to software-only implementation
            // TODO(tarcieri): use `ExpandedKey` space to store powers-of-H
            ExpandedKey {
                h1: FieldElement::from(*h),
                ..Default::default()
            }
        };

        let y = FieldElement::default();

        Self {
            expanded_key,
            acc: y,
            init_token,
            #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
            avx512_token: avx512::InitToken::init(),
            #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
            wide_keys: None,
        }
        .init_wide_keys(has_intrinsics)
    }

    /// Compute the higher key powers if the AVX-512 backend is available.
    #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
    fn init_wide_keys(mut self, has_intrinsics: bool) -> Self {
        if has_intrinsics && self.avx512_token.get() {
            self.wide_keys = Some(avx512::WideKeys::new(&self.expanded_key));
        }
        self
    }

    /// No-op when the AVX-512 backend is not compiled in.
    #[cfg(not(all(polyval_avx512, target_arch = "x86_64")))]
    fn init_wide_keys(self, _has_intrinsics: bool) -> Self {
        self
    }

    pub(crate) fn proc_block(&mut self, block: &Block) {
        self.acc = if self.has_intrinsics() {
            // SAFETY: we have just used CPU feature detection to ensure intrinsics are available
            unsafe { intrinsics_impl::proc_block(&self.expanded_key, self.acc, block) }
        } else {
            (self.acc + block.into()) * self.expanded_key.h1
        };
    }

    pub(crate) fn proc_par_blocks(&mut self, par_blocks: &ParBlocks) {
        // `ParBlocks` is always 4 blocks, so this stays on the 4-block XMM path even when the
        // AVX-512 backend is compiled in. The AVX-512 path is reached through `proc_blocks`.
        if self.has_intrinsics() {
            // SAFETY: we have just used CPU feature detection to ensure intrinsics are available
            self.acc = unsafe {
                intrinsics_impl::proc_par_blocks(&self.expanded_key, self.acc, par_blocks)
            };
        } else {
            // TODO(tarcieri): use powers-of-H since we have the space in `ExpandedKey`
            for block in par_blocks {
                self.proc_block(block);
            }
        }
    }

    /// Absorb a slice of blocks: widened AVX-512 chunks first (when available), then 4-block
    /// XMM groups, then single blocks. Nothing is buffered between calls.
    #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
    pub(crate) fn proc_blocks(&mut self, blocks: &[Block]) {
        let mut rest = blocks;
        if let Some(wide_keys) = &self.wide_keys {
            if rest.len() >= avx512::WIDE_BLOCKS {
                // SAFETY: `wide_keys` is only `Some` when CPU feature detection confirmed
                // `avx512f` and `vpclmulqdq` are available (or enabled at compile time).
                let (acc, done) = unsafe {
                    avx512::proc_wide_chunks(wide_keys, &self.expanded_key, self.acc, rest)
                };
                self.acc = acc;
                rest = &rest[done..];
            }
        }
        self.proc_blocks_xmm(rest);
    }

    /// Absorb a slice of GHASH-order blocks, byte-reversing each block on the fly: 16-block
    /// AVX-512 chunks (reversed inside the kernel), then 4-block XMM groups, then single blocks.
    #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
    pub(crate) fn proc_blocks_reversed(&mut self, blocks: &[Block]) {
        let mut rest = blocks;
        if let Some(wide_keys) = &self.wide_keys {
            if rest.len() >= avx512::WIDE_BLOCKS {
                // SAFETY: `wide_keys` is only `Some` when CPU feature detection confirmed
                // `avx512f` and `vpclmulqdq` are available (or enabled at compile time).
                let (acc, done) = unsafe {
                    avx512::proc_wide_chunks_reversed(
                        wide_keys,
                        &self.expanded_key,
                        self.acc,
                        rest,
                    )
                };
                self.acc = acc;
                rest = &rest[done..];
            }
        }

        let (groups, tail) = rest.as_chunks::<4>();
        for group in groups {
            let mut reversed = [Block::default(); 4];
            for (dst, src) in reversed.iter_mut().zip(group) {
                dst.0.copy_from_slice(&src.0);
                dst.0.reverse();
            }
            if self.has_intrinsics() {
                // SAFETY: we have just used CPU feature detection to ensure intrinsics are available
                self.acc = unsafe {
                    intrinsics_impl::proc_4_blocks(&self.expanded_key, self.acc, &reversed)
                };
            } else {
                for block in &reversed {
                    self.proc_block(block);
                }
            }
        }
        for block in tail {
            let mut reversed = *block;
            reversed.0.reverse();
            self.proc_block(&reversed);
        }
    }

    /// Absorb a slice of blocks with the XMM backend: 4-block groups, then single blocks.
    #[cfg(all(polyval_avx512, target_arch = "x86_64"))]
    fn proc_blocks_xmm(&mut self, blocks: &[Block]) {
        let (groups, tail) = blocks.as_chunks::<4>();
        for group in groups {
            if self.has_intrinsics() {
                // SAFETY: we have just used CPU feature detection to ensure intrinsics are available
                self.acc = unsafe {
                    intrinsics_impl::proc_4_blocks(&self.expanded_key, self.acc, group)
                };
            } else {
                for block in group {
                    self.proc_block(block);
                }
            }
        }
        for block in tail {
            self.proc_block(block);
        }
    }

    pub(crate) fn finalize(&self) -> Tag {
        self.acc.into()
    }

    pub(crate) fn reset(&mut self) {
        self.acc = FieldElement::default();
    }

    #[inline]
    fn has_intrinsics(&self) -> bool {
        self.init_token.get()
    }
}

/// Precomputed key material for POLYVAL using R/F algorithm
///
/// Stores H and D values for each power, where D = swap(H) ⊕ (H0 × P1)
#[derive(Clone, Default)]
pub(crate) struct ExpandedKey {
    /// H^1 packed as [h1_hi : h1_lo]
    h1: FieldElement,
    /// D^1 = computed from H^1
    d1: FieldElement,
    /// H^2
    h2: FieldElement,
    /// D^2
    d2: FieldElement,
    /// H^3
    h3: FieldElement,
    /// D^3
    d3: FieldElement,
    /// H^4
    h4: FieldElement,
    /// D^4
    d4: FieldElement,
}

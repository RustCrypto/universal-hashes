#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg"
)]

pub use universal_hash;

use core::fmt::{self, Debug};
use universal_hash::{
    KeyInit, UhfClosure, UniversalHash,
    common::{BlockSizeUser, KeySizeUser},
    consts::{U16, U32},
};

mod backend;

// Include 64-bit CPUs with a 32-bit pointer ABI, such as x86-64 x32.
#[cfg(any(
    target_pointer_width = "64",
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
pub mod hazmat;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(poly1305_backend = "soft"),
    target_feature = "avx2", // Fuzz tests bypass AVX2 autodetection code
    any(fuzzing, test)
))]
mod fuzz;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(poly1305_backend = "soft")
))]
use crate::backend::autodetect::State;

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little",
    not(poly1305_backend = "soft")
))]
use crate::backend::neon::State;

#[cfg(not(all(
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )
    ),
    not(poly1305_backend = "soft")
)))]
use crate::backend::soft::State;

/// Size of a Poly1305 key
pub const KEY_SIZE: usize = 32;

/// Size of the blocks Poly1305 acts upon
pub const BLOCK_SIZE: usize = 16;

/// Poly1305 keys (32-bytes)
pub type Key = universal_hash::Key<Poly1305>;

/// Poly1305 blocks (16-bytes)
pub type Block = universal_hash::Block<Poly1305>;

/// Poly1305 tags (16-bytes)
pub type Tag = universal_hash::Block<Poly1305>;

/// The Poly1305 universal hash function.
///
/// Note that Poly1305 is not a traditional MAC and is single-use only
/// (a.k.a. "one-time authenticator").
///
/// For this reason it doesn't impl the `crypto_mac::Mac` trait.
#[derive(Clone)]
pub struct Poly1305 {
    state: State,
}

impl KeySizeUser for Poly1305 {
    type KeySize = U32;
}

impl KeyInit for Poly1305 {
    /// Initialize Poly1305 with the given key
    fn new(key: &Key) -> Poly1305 {
        Poly1305 {
            state: State::new(key),
        }
    }
}

impl BlockSizeUser for Poly1305 {
    type BlockSize = U16;
}

impl UniversalHash for Poly1305 {
    fn update_with_backend(&mut self, f: impl UhfClosure<BlockSize = Self::BlockSize>) {
        self.state.update_with_backend(f);
    }

    /// Get the hashed output
    fn finalize(mut self) -> Tag {
        self.state.finalize()
    }
}

impl Poly1305 {
    /// Compute unpadded Poly1305 for the given input data.
    ///
    /// The main use case for this is XSalsa20Poly1305.
    #[must_use]
    pub fn compute_unpadded(mut self, data: &[u8]) -> Tag {
        let (blocks, remaining) = Block::slice_as_chunks(data);

        // Keep the eight-block loop out of the short-message path. A short final
        // block still needs the unpadded encoding below.
        #[inline(never)]
        fn update_long(mac: &mut Poly1305, blocks: &[Block]) {
            mac.update(blocks);
        }
        if blocks.len() >= 8 {
            update_long(&mut self, blocks);
        } else {
            for block in blocks {
                self.state.compute_block(block, false);
            }
        }

        if !remaining.is_empty() {
            let mut block = Block::default();
            block[..remaining.len()].copy_from_slice(remaining);
            block[remaining.len()] = 1;
            self.state.compute_block(&block, true);
        }

        self.state.finalize()
    }
}

impl Debug for Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poly1305").finish_non_exhaustive()
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        // SAFETY: `Poly1305` satisfies the safety conditions of `zeroize_flat_type`
        #[cfg(feature = "zeroize")]
        unsafe {
            zeroize::zeroize_flat_type(self);
        }
    }
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(poly1305_backend = "soft"),
    target_feature = "avx2", // Fuzz tests bypass AVX2 autodetection code
    any(fuzzing, test)
))]
pub use crate::fuzz::fuzz_avx2;

#[cfg(test)]
pub(crate) mod tests {
    use universal_hash::{KeyInit, UniversalHash};

    use crate::{BLOCK_SIZE, Block, Key, Poly1305, backend::soft};

    /// A small deterministic generator of test data.
    struct Xorshift(u64);

    impl Xorshift {
        fn fill(&mut self, bytes: &mut [u8]) {
            for byte in bytes {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = (self.0 >> 32) as u8;
            }
        }
    }

    pub(crate) fn keys() -> [Key; 4] {
        let mut rng = Xorshift(0x243f_6a88_85a3_08d3);
        let mut random = Key::default();
        rng.fill(&mut random);

        let mut max_r = Key::default();
        max_r.fill(0xff);

        let mut max_r_zero_k = max_r;
        max_r_zero_k[16..].fill(0);

        [random, max_r, max_r_zero_k, Key::default()]
    }

    pub(crate) fn messages() -> impl Iterator<Item = [u8; 600]> {
        let mut rng = Xorshift(0x1319_8a2e_0370_7344);
        let mut random = [0; 600];
        rng.fill(&mut random);

        [random, [0xff; 600], [0; 600]].into_iter()
    }

    /// The tag that the software backend computes over `data`, with a final partial
    /// block handled as `Poly1305::compute_unpadded` does.
    pub(crate) fn soft_unpadded(key: &Key, data: &[u8]) -> Block {
        let mut state = soft::State::new(key);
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
        state.finalize()
    }

    #[test]
    fn unpadded_after_full_blocks_matches_soft() {
        for key in keys() {
            for message in messages() {
                for prefix in (0..=128).step_by(BLOCK_SIZE) {
                    let mut mac = Poly1305::new(&key);
                    mac.update_padded(&message[..prefix]);
                    for end in prefix..=message.len() {
                        assert_eq!(
                            mac.clone().compute_unpadded(&message[prefix..end]),
                            soft_unpadded(&key, &message[..end]),
                            "prefix {prefix}, end {end}"
                        );
                    }
                }
            }
        }
    }
}

//! Poly1305 benchmarks.

#![feature(test)]

extern crate test;

use poly1305::{
    Block, Poly1305,
    universal_hash::{KeyInit, UniversalHash},
};
use test::{Bencher, black_box};

// TODO(tarcieri): move this into the `universal-hash` crate
macro_rules! bench {
    ($name:ident, $bs:expr) => {
        #[bench]
        fn $name(b: &mut Bencher) {
            let key = Default::default();
            let mut m = Poly1305::new(&key);
            let data = [0; $bs];

            b.iter(|| {
                m.update_padded(&data);
            });

            b.bytes = $bs;
        }
    };
}

bench!(bench_poly1305_1_10, 10);
bench!(bench_poly1305_2_100, 100);
bench!(bench_poly1305_3_1000, 1000);
bench!(bench_poly1305_4_10000, 10000);

// The input sizes of the `chacha20` benchmarks, for comparing the two halves of
// ChaCha20Poly1305. Unlike the sizes above, these are whole numbers of blocks, and all
// but the first are multiples of the largest parallel step of any backend, so the
// hasher is left aligned for the next iteration.
bench!(bench_poly1305_blocks_1_16b, 16);
bench!(bench_poly1305_blocks_2_256b, 256);
bench!(bench_poly1305_blocks_3_1kib, 1024);
bench!(bench_poly1305_blocks_4_16kib, 16384);

/// Benchmarks authenticating a whole message the way that an AEAD does: a new
/// `Poly1305` for every message (as the key is derived from the nonce), the padded
/// message, a block that encodes the lengths, and the tag.
macro_rules! bench_message {
    ($name:ident, $bs:expr) => {
        #[bench]
        fn $name(b: &mut Bencher) {
            const BS: u64 = $bs;
            let key = black_box(Default::default());
            let data = [0; $bs];
            let mut lengths = Block::default();
            lengths[8..].copy_from_slice(&BS.to_le_bytes());

            b.iter(|| {
                let mut m = Poly1305::new(&key);
                m.update_padded(black_box(&data));
                m.update(&[lengths]);
                black_box(m.finalize())
            });

            b.bytes = $bs;
        }
    };
}

bench_message!(bench_poly1305_message_1_16b, 16);
bench_message!(bench_poly1305_message_2_256b, 256);
bench_message!(bench_poly1305_message_3_1kib, 1024);
bench_message!(bench_poly1305_message_4_16kib, 16384);

/// Benchmarks authenticating a whole message with `compute_unpadded`, the way that it
/// is used by constructions that don't pad their input to a whole number of blocks
/// (such as XSalsa20Poly1305).
macro_rules! bench_unpadded {
    ($name:ident, $bs:expr) => {
        #[bench]
        fn $name(b: &mut Bencher) {
            let key = black_box(Default::default());
            let data = [0; $bs];

            b.iter(|| {
                let m = Poly1305::new(&key);
                black_box(m.compute_unpadded(black_box(&data)))
            });

            b.bytes = $bs;
        }
    };
}

bench_unpadded!(bench_poly1305_unpadded_1_16b, 16);
bench_unpadded!(bench_poly1305_unpadded_2_256b, 256);
bench_unpadded!(bench_poly1305_unpadded_3_1kib, 1024);
bench_unpadded!(bench_poly1305_unpadded_4_16kib, 16384);

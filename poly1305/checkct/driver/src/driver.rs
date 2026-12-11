use crate::rng::{PrivateRng, PublicRng};
use checkct_macros::checkct;
use core::hint::black_box;
use poly1305::{
    Block, Key, Poly1305,
    universal_hash::{KeyInit, UniversalHash},
};

// The second block runs with an accumulator derived from the secret key.
fn inputs() -> (Key, [Block; 2]) {
    let mut key = Key::default();
    let mut blocks = [Block::default(); 2];
    PrivateRng.fill_bytes(&mut key);
    for block in &mut blocks {
        PublicRng.fill_bytes(block);
    }
    (key, blocks)
}

#[checkct]
pub fn update_blocks() {
    let (key, blocks) = inputs();
    let mut mac = Poly1305::new(&key);
    black_box(&mut mac).update(black_box(&blocks));
    black_box(mac.finalize());
}

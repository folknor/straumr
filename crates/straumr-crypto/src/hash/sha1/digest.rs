use super::{IV, Sha1Compression};
use crate::hash::{Digest, merkle_damgard::MdBuffer};
/// The SHA-1 hash function.
#[derive(Clone)]
pub struct Sha1 {
    state: MdBuffer<64, Sha1Compression>,
}

crate::hash::merkle_damgard::keyed_digest!(Sha1, Sha1Compression, IV, 64, [u32; 5], 20);

impl Digest for Sha1 {
    type Output = [u8; 20];
    type Block = [u8; 64];

    #[inline]
    fn new() -> Self {
        Sha1 {
            state: MdBuffer::new(IV),
        }
    }
    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }
    #[inline]
    fn finalize_into(self, out: &mut [u8; 20]) {
        self.state.finalize_into(out);
    }
}

/// Computes the SHA-1 digest of `data`.
#[inline]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data)
}

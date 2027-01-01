use super::{H256, Sha256Compression};
use crate::hash::{Digest, merkle_damgard::MdBuffer};
/// The SHA-256 hash function.
#[derive(Clone)]
pub struct Sha256 {
    state: MdBuffer<64, Sha256Compression>,
}

crate::hash::merkle_damgard::keyed_digest!(Sha256, Sha256Compression, H256, 64, [u32; 8], 32);

impl Digest for Sha256 {
    type Output = [u8; 32];
    type Block = [u8; 64];

    #[inline]
    fn new() -> Self {
        Sha256 {
            state: MdBuffer::new(H256),
        }
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }

    #[inline]
    fn finalize_into(self, out: &mut [u8; 32]) {
        self.state.finalize_into(out);
    }
}

/// Computes the SHA-256 digest of `data`.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data)
}

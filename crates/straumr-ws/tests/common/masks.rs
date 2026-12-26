//! Reproducible masking bytes for tests and fuzzing only.

use std::sync::atomic::{AtomicU32, Ordering};

pub fn client(seed: [u8; 32]) -> straumr_ws::Connection {
    let counter = AtomicU32::new(0);
    let source = straumr_ws::straumr_crypto::rng::entropy_source(move |batch| {
        for (index, chunk) in batch.chunks_mut(4).enumerate() {
            let key = counter.fetch_add(1, Ordering::Relaxed).to_le_bytes();
            for (offset, byte) in chunk.iter_mut().enumerate() {
                *byte = key[offset] ^ seed[(index % 8) * 4 + offset];
            }
        }
        Ok(())
    });
    straumr_ws::Connection::try_client_with_entropy(source).unwrap()
}

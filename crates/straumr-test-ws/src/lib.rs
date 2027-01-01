//! What the integration tests of straumr-ws and its fuzz targets share. The unit tests of
//! straumr-ws have other types than this crate, which stands on the finished library.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU32, Ordering};

use straumr_ws::entropy::entropy_source;
use straumr_ws::{Connection, ConnectionId, ConnectionOptions};

/// A client whose masks follow from `seed`, and are the same in every run. For tests and fuzzing
/// only: a mask that can be foreseen protects nobody.
pub fn client(seed: [u8; 32]) -> Connection {
    client_with(&ConnectionOptions::new(), seed)
}

/// As [`client`], with these settings.
pub fn client_with(options: &ConnectionOptions, seed: [u8; 32]) -> Connection {
    let counter = AtomicU32::new(0);
    let source = entropy_source(move |batch| {
        for (index, chunk) in batch.chunks_mut(4).enumerate() {
            let key = counter.fetch_add(1, Ordering::Relaxed).to_le_bytes();
            for (offset, byte) in chunk.iter_mut().enumerate() {
                *byte = key[offset] ^ seed[(index % 8) * 4 + offset];
            }
        }
        Ok(())
    });
    options
        .client_numbered(ConnectionId::next(), source)
        .unwrap()
}

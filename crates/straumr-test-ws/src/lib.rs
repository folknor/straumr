//! Shared WebSocket test peers, frames and connection drivers. Unit tests
//! can use the stream and wire helpers directly. The connection helpers
//! use the types of the separately built library, as do the integration
//! tests and fuzz targets.
#![forbid(unsafe_code)]

#[cfg(feature = "dial")]
pub mod closing;
#[cfg(feature = "dial")]
pub mod dial;
#[cfg(feature = "dial")]
pub mod echo;
pub mod frames;
pub mod line;
#[cfg(feature = "dial")]
pub mod soak;
#[cfg(feature = "dial")]
pub mod test_env;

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

//! WebAssembly entropy backends for [`OsRng`](super::OsRng).
//!
//! `wasm32` has no ambient operating-system CSPRNG the way Unix (`/dev/urandom`)
//! or Windows (`ProcessPrng`) do, so entropy must be routed in from the host.
//!
//! * **Browser / generic host** - `wasm32-unknown-unknown`. Calls an imported
//!   host function `straumr_tls.random_get(ptr, len) -> i32` that the
//!   embedder must supply, typically wired to `crypto.getRandomValues` in the
//!   browser or `crypto.randomFillSync` under Node. It returns `0` when it
//!   filled the whole buffer and any other value when it could not; the
//!   glue should catch its own exceptions and return nonzero rather than
//!   throw, since a throw traps the module. A nonzero status is
//!   [`RngError::Os`](super::RngError::Os) carrying that value. If the
//!   import is absent the module fails to instantiate.
//!
//!   A host can still report success without writing, so the buffer is
//!   requested in chunks of at most 65536 bytes (the
//!   `crypto.getRandomValues` per-call cap) and at least 16 bytes (shorter
//!   draws are served from a 16-byte scratch buffer), each pre-poisoned
//!   with a sentinel pattern and checked afterwards - including its final
//!   bytes - so glue that silently no-ops, or fills only the first
//!   `getRandomValues`-sized chunk, is an error instead of yielding keys
//!   derived from stale linear memory. See [`host_fill`](super::host_fill).
//!   Do not rely on this as a randomness check - it only rejects "the host
//!   did not write (all of) the bytes".
//!
//! Example browser wiring (JS), given the instance's linear `memory`:
//!
//! ```js
//! const imports = {
//!   straumr_tls: {
//!     random_get(ptr, len) {
//!       // `len` is always 16..=65536 (the crypto.getRandomValues per-call
//!       // cap): the library chunks larger requests, and pads shorter ones,
//!       // on its side.
//!       try {
//!         crypto.getRandomValues(new Uint8Array(memory.buffer, ptr, len));
//!         return 0;
//!       } catch {
//!         return 1;
//!       }
//!     },
//!   },
//! };
//! ```

#![allow(unsafe_code)]
// `rng/` is one of the two crate-wide `unsafe_code = "deny"` carve-outs; the
// only `unsafe` here is the FFI declaration of the host entropy import.

use super::{CryptoRng, RngCore};

/// Operating-system entropy source (WebAssembly).
///
/// Draws from the host: the imported `straumr_tls.random_get` on
/// `wasm32-unknown-unknown`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

// --- Browser / generic host import backend --------------------------------
#[cfg(target_os = "unknown")]
mod backend {
    #[link(wasm_import_module = "straumr_tls")]
    unsafe extern "C" {
        /// Fills `len` bytes starting at `ptr` with CSPRNG output and returns
        /// `0`, or returns a nonzero status when it cannot. Supplied by the
        /// embedder. `len` is between `host_fill::TAIL_WINDOW` (16) and
        /// `host_fill::MAX_CHUNK` (65536) bytes per call.
        pub(super) fn random_get(ptr: *mut u8, len: usize) -> i32;
    }

    pub(super) fn fill(dest: &mut [u8]) -> Result<(), super::super::RngError> {
        use crate::rng::host_fill::{FillError, try_fill_chunked};
        // `host_fill` chunks the request, pre-poisons each chunk with a
        // sentinel pattern and reports failure if the host returned a
        // nonzero status or did not overwrite all of it. See that module's
        // docs for the failure modes this guards against.
        try_fill_chunked(dest, |chunk| {
            // SAFETY: `chunk` is a valid, uniquely-borrowed slice of
            // `chunk.len()` bytes living in linear memory; the host contract
            // is to write at most that many bytes into it and nothing beyond.
            unsafe { random_get(chunk.as_mut_ptr(), chunk.len()) }
        })
        .map_err(|error| match error {
            FillError::Host(status) => super::super::RngError::Os(status),
            FillError::Unwritten(_) => super::super::RngError::Unavailable,
        })
    }
}

impl RngCore for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).expect("host entropy failed");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), super::RngError> {
        backend::fill(dest)
    }
}

impl CryptoRng for OsRng {}

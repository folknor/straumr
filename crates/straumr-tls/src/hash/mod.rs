//! Digest algorithms, SHAKE and HMAC for keys, X.509 and TLS.
mod algorithm;
mod block;
pub mod compress;
mod hmac;
pub(crate) mod keccak;
// Batched Keccak for the matrix / tree expansion of ML-KEM, ML-DSA and
// SLH-DSA-SHAKE (x86_64), and for the KangarooTwelve / MarsupilamiFourteen
// leaf pairs (aarch64, where it is always compiled with `std`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) mod keccak_x4;
mod md5;
mod sha1;
pub(crate) mod sha256;
// The multi-buffer kernels exist for the hash-based signature schemes' WOTS
// chains; nothing else in the crate calls them, so they are compiled only when
// one of those modules is in the build (otherwise they are entirely dead code).
mod sha3;
pub(crate) mod sha512;
// SHA-NI / aarch64 SHA: x86_64 always (run-time CPUID detection needs no
// `std`); aarch64 with `std` (OS detection) or with the `sha2` target feature
// enabled at compile time (see `crate::cpu`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod sha_hw;
mod shake;
mod state;
mod zeroize;

// Used by `ascon::AsconHash256` (its own feature), so unused in a build
// without it.
#[cfg_attr(not(any()), allow(unused_imports))]
pub(crate) use algorithm::impl_dyn_digest;
pub use algorithm::{
    DynDigest, HashAlgorithm, HashOutput, Hasher, InvalidOutputLen, UnknownHashAlgorithm,
};
// `#[macro_export]` puts it at the crate root; re-export it here so it is
// documented and importable alongside the enum it dispatches on.
pub use crate::dispatch_digest;
pub use hmac::{
    Hmac, HmacSha224, HmacSha256, HmacSha384, HmacSha512, HmacSha512_224, HmacSha512_256,
};
pub use keccak::KeccakReader;
pub use md5::{Md5, md5};
pub use sha1::{Sha1, sha1};
pub use sha3::{
    Keccak256, Sha3_224, Sha3_256, Sha3_384, Sha3_512, keccak256, sha3_224, sha3_256, sha3_384,
    sha3_512,
};
pub use sha256::{Sha224, Sha256, sha224, sha256};
pub use sha512::{Sha384, Sha512, Sha512_224, Sha512_256, sha384, sha512, sha512_224, sha512_256};
pub use shake::{Shake128, Shake256, shake128, shake256};
pub use state::{ExportableState, STATE_FORMAT_VERSION, StateError};

/// A cryptographic hash function with an incremental (streaming) interface.
///
/// Feed data with repeated [`update`](Digest::update) calls, then consume the
/// hasher with [`finalize`](Digest::finalize) to obtain the digest. The result
/// is identical regardless of how the input is chunked across `update` calls.
pub trait Digest: Clone {
    /// The fixed-size output type, e.g. `[u8; 32]` for SHA-256.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// A block-sized byte buffer (`[u8; BLOCK_LEN]`), used by block-oriented
    /// constructions such as HMAC that cannot name `[u8; BLOCK_LEN]` directly
    /// in generic code on stable Rust.
    type Block: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// Digest output length, in bytes.
    const OUTPUT_LEN: usize;

    /// Internal block length, in bytes (the unit the compression function
    /// consumes).
    const BLOCK_LEN: usize;

    /// Creates a hasher in its initial state.
    fn new() -> Self;

    /// Returns a zeroed [block buffer](Digest::Block).
    fn zeroed_block() -> Self::Block;

    /// Returns a zeroed [output buffer](Digest::Output). Useful to seed
    /// fixed-size state generically (e.g. HMAC-DRBG's `K`/`V`).
    fn zeroed_output() -> Self::Output;

    /// Feeds `data` into the hasher. May be called any number of times.
    fn update(&mut self, data: &[u8]);

    /// Consumes the hasher and returns the final digest.
    fn finalize(self) -> Self::Output;

    /// Crate-internal fast path for iterated HMAC (the PBKDF2 inner loop);
    /// not part of the stable API. Given the HMAC `inner`/`outer` hashers
    /// right after their pad blocks, runs `rounds` times
    /// `u = HMAC(K, u); acc ^= u` on bare compressions and returns `true`, or
    /// returns `false` without touching anything when the digest has no such
    /// path (the default) or the states are not in the expected shape.
    #[doc(hidden)]
    #[inline]
    fn hmac_iterate(
        inner: &Self,
        outer: &Self,
        u: &mut Self::Output,
        acc: &mut Self::Output,
        rounds: u32,
    ) -> bool {
        let _ = (inner, outer, u, acc, rounds);
        false
    }

    /// Crate-internal fast path for a short HMAC; not part of the stable
    /// API. Given the HMAC `inner`/`outer` hashers (the inner one right after
    /// its pad block or with a short message buffered behind it, the outer
    /// one right after its pad block), returns the tag over the buffered
    /// message followed by `parts`, computed as exactly two bare
    /// compressions of one pre-padded block template - when the whole
    /// message fits a single padded block (`BLOCK_LEN - 9` bytes for the
    /// 64-byte-block hashes, `BLOCK_LEN - 17` for SHA-512). Returns `None`
    /// without touching anything when the digest has no such path (the
    /// default), the states are not in that shape, or the message is too
    /// long; the caller then takes the streaming route.
    #[doc(hidden)]
    #[inline]
    fn hmac_short(inner: &Self, outer: &Self, parts: &[&[u8]]) -> Option<Self::Output> {
        let _ = (inner, outer, parts);
        None
    }

    /// Hashes `data` in a single call.
    #[inline]
    fn digest(data: &[u8]) -> Self::Output {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Best-effort wipe of the hasher's internal state.
    ///
    /// Defaults to a no-op; concrete hashers override it to zero their state
    /// words and buffers. Keyed constructions such as [`Hmac`] call this on
    /// drop so the key-derived state does not linger in memory.
    #[inline]
    fn zeroize(&mut self) {}
}

/// An extendable-output function (XOF): like a hash, but it produces an output
/// stream of arbitrary length.
///
/// Feed data with [`update`](ExtendableOutput::update), then call
/// [`finalize_xof`](ExtendableOutput::finalize_xof) to obtain a
/// [`XofReader`] from which any number of output bytes can be squeezed.
pub trait ExtendableOutput: Clone {
    /// The reader that squeezes output bytes after finalization.
    type Reader: XofReader;

    /// Internal block length (rate), in bytes - the unit HMAC-style
    /// constructions key on.
    const BLOCK_LEN: usize;

    /// Creates an XOF in its initial state.
    fn new() -> Self;

    /// Feeds `data` into the XOF. May be called any number of times.
    fn update(&mut self, data: &[u8]);

    /// Finalizes absorption and returns a reader for the output stream.
    fn finalize_xof(self) -> Self::Reader;

    /// Convenience: finalize and squeeze exactly `out.len()` bytes.
    #[inline]
    fn finalize_into(self, out: &mut [u8]) {
        self.finalize_xof().read(out);
    }

    /// One-shot: hash `data` and squeeze `out.len()` output bytes.
    #[inline]
    fn xof(data: &[u8], out: &mut [u8]) {
        let mut x = Self::new();
        x.update(data);
        x.finalize_into(out);
    }
}

/// A reader over an [`ExtendableOutput`] result. Successive [`read`](XofReader::read)
/// calls yield consecutive bytes of the same output stream.
pub trait XofReader {
    /// Fills `out` with the next output bytes.
    fn read(&mut self, out: &mut [u8]);
}

/// A message authentication code: a keyed function producing an
/// authentication tag, with constant-time verification.
///
/// Implemented by [`Hmac`], [`Kmac128`]/[`Kmac256`], and
/// [`Blake2bMac`]/[`Blake2sMac`]. Each is constructed by its own keyed
/// constructor; this trait unifies the post-construction interface so generic
/// code can feed data, produce a tag, and verify it.
pub trait Mac: Clone {
    /// The fixed tag length, in bytes, for MACs whose output size is fixed by
    /// the construction (e.g. [`Hmac`], CMAC, GMAC).
    ///
    /// `None` (the default) marks a variable-output MAC - [`Kmac128`],
    /// [`Kmac256`], [`Blake2bMac`], [`Blake2sMac`] - whose tag length is the
    /// caller-chosen `out.len()`. When this is `Some(n)`, the default
    /// [`verify`](Mac::verify) rejects any `expected` whose length is not
    /// exactly `n`, so a truncated tag cannot be accepted by comparing only a
    /// prefix.
    const OUTPUT_LEN: Option<usize> = None;

    /// Feeds message bytes. May be called any number of times.
    fn update(&mut self, data: &[u8]);

    /// Consumes the MAC and writes the tag into `out`.
    ///
    /// For variable-length MACs (KMAC) the tag length is `out.len()`. For
    /// fixed-length MACs (HMAC) the full digest is written, truncated to
    /// `out.len()` if shorter.
    ///
    /// [`Blake2bMac`]/[`Blake2sMac`] are the exception: BLAKE2 binds the digest
    /// length into its parameter block, so their tag length is fixed at
    /// construction and they **panic** unless `out.len()` equals it. Truncating
    /// their output is not the same value as a shorter-parameter BLAKE2 MAC, so
    /// they cannot silently accept a shorter `out`.
    fn finalize_into(self, out: &mut [u8]);

    /// Consumes the MAC and checks the tag against `expected` in constant time.
    ///
    /// The comparison time depends only on the (public) tag length, not on
    /// where a mismatch occurs.
    ///
    /// For variable-output MACs (`OUTPUT_LEN == None`) the tag length is the
    /// caller-provided `expected.len()`, which on a verification path is
    /// **attacker-supplied**: a one-byte tag would be guessable with
    /// probability 1/256. The default implementation therefore rejects any
    /// `expected` shorter than [`MIN_VARIABLE_TAG_LEN`] (16 bytes) outright,
    /// without recomputing the MAC. A protocol that genuinely needs shorter
    /// tags must pin the length itself - [`finalize_into`](Mac::finalize_into)
    /// at that fixed length plus
    /// [`ConstantTimeEq`](crate::ct::ConstantTimeEq) - rather than taking the
    /// length from the wire.
    ///
    /// Tags longer than 64 bytes are supported when the crate is built with
    /// the `alloc` feature (the recomputed tag is buffered on the heap);
    /// without `alloc` they are rejected, since the tag cannot be materialized.
    fn verify(self, expected: &[u8]) -> crate::ct::Choice {
        use crate::ct::ConstantTimeEq;
        // For fixed-output MACs, compare against the *full* tag: comparing only
        // `expected.len()` bytes of a truncated `expected` would accept a
        // forged short tag. Computing the natural-length tag and requiring an
        // exact length match closes that off. `ct_eq` fails closed on the
        // length mismatch, so the early reject does not leak timing.
        let n = match Self::OUTPUT_LEN {
            Some(len) => len,
            None => {
                // The tag length is public, so rejecting on it leaks nothing.
                // A zero-length tag would compare zero bytes and trivially
                // succeed (an unconditional bypass); anything under
                // `MIN_VARIABLE_TAG_LEN` is a brute-forceable tag the attacker
                // chose the length of.
                if expected.len() < MIN_VARIABLE_TAG_LEN {
                    return crate::ct::Choice::from(0u8);
                }
                expected.len()
            }
        };
        if n > 64 {
            return verify_long_tag(self, expected, n);
        }
        let mut buf = [0u8; 64];
        self.finalize_into(&mut buf[..n]);
        // `ct_eq` fails closed when `n != expected.len()` (length mismatch).
        let eq = buf[..n].ct_eq(expected);
        zeroize::zero_bytes(&mut buf);
        eq
    }
}

/// Shortest tag the default [`Mac::verify`] accepts from a variable-output MAC
/// (`OUTPUT_LEN == None`, e.g. [`Kmac128`]/[`Kmac256`]), where the tag length
/// is whatever the verifier was handed. 16 bytes bounds a blind forgery at
/// 2⁻¹²⁸; shorter tags are rejected as a verification failure.
pub const MIN_VARIABLE_TAG_LEN: usize = 16;

/// The `n > 64` arm of the default [`Mac::verify`]: recomputes an over-long tag
/// in a heap buffer and compares it in constant time.
fn verify_long_tag<M: Mac>(mac: M, expected: &[u8], n: usize) -> crate::ct::Choice {
    use crate::ct::ConstantTimeEq;
    let mut buf = alloc::vec![0u8; n];
    mac.finalize_into(&mut buf);
    // Fails closed when `n != expected.len()`.
    let eq = buf[..].ct_eq(expected);
    zeroize::zero_bytes(&mut buf);
    eq
}

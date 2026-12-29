//! Digest algorithms, SHAKE and HMAC.
use crate::der::Oid;

pub(crate) mod batches;
mod block;
mod hmac;
pub(crate) mod keccak;
#[cfg(target_arch = "x86_64")]
pub(crate) mod keccak_batch;
#[cfg(feature = "legacy-digests")]
pub mod legacy;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
mod rounds;
mod sha1;
pub(crate) mod sha256;
mod sha3;
pub(crate) mod sha512;
#[cfg(any(test, target_arch = "aarch64"))]
mod sha512_arm;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod sha_hw;
mod shake;

pub use hmac::{Hmac, HmacKey, HmacSha256, MacTag, PreparedHmac};
pub use sha1::{Sha1, sha1};
pub use sha3::{Sha3_256, Sha3_512, sha3_256, sha3_512};
pub use sha256::{Sha256, sha256};
pub use sha512::{Sha384, Sha512, sha384, sha512};
pub use shake::{Shake128, Shake256, shake128, shake256};

/// The digest and Keccak kernels this process dispatches to, as
/// (primitive, kernel) pairs, under the active CPU profile (including any
/// `STRAUMR_TEST_CPU` mask). Keccak reports the widest available ML-KEM lane set.
pub(crate) fn selected_kernels() -> [(&'static str, &'static str); 5] {
    #[cfg(target_arch = "x86_64")]
    let sha1 = if sha1::backend().is_some() {
        "sha-ni"
    } else {
        "scalar"
    };
    #[cfg(target_arch = "aarch64")]
    let sha1 = if sha1::backend().is_some() {
        "armv8-sha1"
    } else {
        "scalar"
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let sha1 = "scalar";
    let keccak = batches::widest();
    [
        ("sha1", sha1),
        ("sha256", sha256::selected_kernel()),
        ("sha512", sha512::selected_kernel(usize::MAX)),
        ("sha512_one_block", sha512::selected_kernel(1)),
        ("keccak_x4", keccak),
    ]
}

/// Evaluates an expression with the type of the digest that a [`HashId`](crate::hash::HashId)
/// stands for, which is how a digest known only at run time gets to a function that is generic
/// over it. The expression is compiled for each of them and has the same type for all.
///
/// ```
/// use straumr_crypto::{hash::{Digest, HashId}, with_digest};
///
/// let length = |hash: HashId| with_digest!(hash, D => D::digest(b"").as_ref().len());
/// assert_eq!(length(HashId::Sha384), 48);
/// ```
#[macro_export]
macro_rules! with_digest {
    ($hash:expr, $digest:ident => $body:expr) => {
        $crate::with_digest!(@rows dispatch ($hash, $digest, $body))
    };
    (@rows $action:ident $args:tt) => {
        $crate::with_digest! { @$action $args Sha256 ID_SHA256, Sha384 ID_SHA384, Sha512 ID_SHA512 }
    };
    (@dispatch ($hash:expr, $digest:ident, $body:expr) $($name:ident $oid:ident),+) => {
        match $hash {
            $($crate::hash::HashId::$name => {
                type $digest = $crate::hash::$name;
                $body
            })+
        }
    };
    (@declare ($callback:ident) $($name:ident $oid:ident),+) => {
        $callback! { $($name $oid),+ }
    };
}

/// Associates a concrete digest with its registry identity.
pub trait IdentifiedDigest: Digest {
    /// The registry identity of this digest.
    const ID: HashId;
}

macro_rules! sha2_identities {
    ($($name:ident $oid:ident),+ $(,)?) => {
        /// Identified SHA-2 digests.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum HashId { $(#[doc = stringify!($name)] $name,)+ }
        impl HashId {
            /// All registered digests.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];
            /// The digest's object identifier.
            pub const fn oid(self) -> Oid<'static> {
                match self { $(Self::$name => crate::algorithm_oid::$oid,)+ }
            }
            /// Look up a registered digest by object identifier.
            pub fn from_oid(oid: Oid<'_>) -> Option<Self> {
                Self::ALL.iter().copied().find(|hash| hash.oid() == oid)
            }
        }
        $(
            impl IdentifiedDigest for $name {
                const ID: HashId = HashId::$name;
            }
        )+

        impl HashId {
            /// Digest output length in bytes.
            pub const fn output_len(self) -> usize {
                match self {
                    $(Self::$name => $name::OUTPUT_LEN,)+
                }
            }
        }
    };
}

with_digest! { @rows declare (sha2_identities) }

#[test]
fn registered_sha2_identifiers() {
    let expected = [(Sha256::ID, 1), (Sha384::ID, 2), (Sha512::ID, 3)];
    assert_eq!(expected.len(), HashId::ALL.len());
    for (id, arc) in expected {
        assert_eq!(id.oid().body(), &[96, 134, 72, 1, 101, 3, 4, 2, arc]);
        assert_eq!(HashId::from_oid(id.oid()), Some(id));
        assert_eq!(with_digest!(id, D => D::ID), id);
    }
    assert_eq!(HashId::from_oid(crate::algorithm_oid::ID_SHA1), None);
}

// Only digest implementations whose state wipes itself on drop may
// supply the keyed compression paths.
mod sealed {
    pub trait FastPaths<O> {
        /// Crate-internal fast path for iterated HMAC (the PBKDF2 inner loop);
        /// not part of the stable API. Given the HMAC `inner`/`outer` hashers
        /// right after their pad blocks, runs `rounds` times
        /// `u = HMAC(K, u); acc ^= u` on bare compressions and returns `true`, or
        /// returns `false` without touching anything when the digest has no such
        /// path (the default) or the states are not in the expected shape.
        #[inline]
        fn hmac_iterate(inner: &Self, outer: &Self, u: &mut O, acc: &mut O, rounds: u32) -> bool {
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
        #[inline]
        fn hmac_short(inner: &Self, outer: &Self, parts: &[&[u8]]) -> Option<O> {
            let _ = (inner, outer, parts);
            None
        }
    }
}

/// A cryptographic hash function with an incremental (streaming) interface.
///
/// Feed data with repeated [`update`](Digest::update) calls, then consume the
/// hasher with [`finalize`](Digest::finalize) to obtain the digest. The result
/// is identical regardless of how the input is chunked across `update` calls.
///
/// Sealed to hashers that wipe their state on drop.
pub trait Digest: Clone + sealed::FastPaths<<Self as Digest>::Output> {
    /// The fixed-size output type, e.g. `[u8; 32]` for SHA-256. Hold one that is
    /// secret, such as a derived key, in [`Zeroizing`](crate::Zeroizing), which wipes it.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy + crate::Zeroize;

    /// A block-sized byte buffer (`[u8; BLOCK_LEN]`), used by block-oriented
    /// constructions such as HMAC that cannot name `[u8; BLOCK_LEN]` directly
    /// in generic code on stable Rust.
    type Block: AsRef<[u8]> + AsMut<[u8]> + Copy + crate::Zeroize;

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

    /// Feeds `data` into the hasher. Across all calls, keep SHA-1 and SHA-256
    /// inputs below 2^61 bytes and SHA-384 and SHA-512 inputs below 2^125
    /// bytes. Include any HMAC pad block in these totals. This infallible
    /// interface encodes the low 64 or 128 bits of the bit count even outside
    /// that domain, where the result is no longer a standard SHA digest.
    /// Legacy digests with eight-byte lengths encode the count modulo 2^64.
    /// SHA-3 absorbs blocks without a length field.
    fn update(&mut self, data: &[u8]);

    /// Consumes the hasher and returns the final digest.
    fn finalize(self) -> Self::Output;

    /// Hashes `data` in a single call.
    #[inline]
    fn digest(data: &[u8]) -> Self::Output {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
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

#[cfg(test)]
mod drop_tests {
    use super::*;

    #[test]
    fn unfinished_hashes_and_keyed_states_have_drop_glue() {
        fn check<D: Digest>() {
            assert!(core::mem::needs_drop::<D>());
            assert!(core::mem::needs_drop::<Hmac<D>>());
        }

        check::<Sha1>();
        check::<Sha256>();
        check::<Sha384>();
        check::<Sha512>();
        check::<Sha3_256>();
        check::<Sha3_512>();
        assert!(core::mem::needs_drop::<Shake128>());
        assert!(core::mem::needs_drop::<Shake256>());
        assert!(core::mem::needs_drop::<keccak::KeccakReader>());
    }
}

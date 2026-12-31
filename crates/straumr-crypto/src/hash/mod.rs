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
/// `STRAUMR_TEST_CPU` mask). Keccak reports the widest set of
/// lanes for independent SHAKE streams.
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
        ("keccak_widest", keccak),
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

mod sealed {
    use straumr_base::wipe::Zeroizing;

    pub trait Array: AsRef<[u8]> + AsMut<[u8]> + Copy + straumr_base::wipe::Zeroize {
        const LEN: usize;
        const ZERO: Self;
    }
    impl<const N: usize> Array for [u8; N] {
        const LEN: usize = N;
        const ZERO: Self = [0; N];
    }

    // The chaining value immediately after a normalized HMAC pad.
    // What it computes is secret, so it only writes into guards.
    pub trait Implementation<O: straumr_base::wipe::Zeroize, B>: Sized {
        type Keyed: Clone + straumr_base::wipe::ZeroizeOnDrop;
        fn absorb_pad(block: &B) -> Self::Keyed;
        fn resume(key: &Self::Keyed) -> Self;
        /// Puts the whole tag into `tag` and returns true, or leaves it as it is.
        fn short(&self, outer: &Self::Keyed, parts: &[&[u8]], tag: &mut Zeroizing<O>) -> bool;
        fn iterate(
            inner: &Self::Keyed,
            outer: &Self::Keyed,
            u: &mut Zeroizing<O>,
            acc: &mut Zeroizing<O>,
            rounds: u32,
        );
    }
}
use sealed::Array;
use straumr_base::wipe::Zeroizing;

/// A cryptographic hash function with an incremental (streaming) interface.
///
/// Feed data with repeated [`update`](Digest::update) calls, then consume the
/// hasher with [`finalize`](Digest::finalize) to obtain the digest. The result
/// is identical regardless of how the input is chunked across `update` calls.
/// Where the digest is a secret, as that of a key or a password is, use
/// [`finalize_secret`](Digest::finalize_secret) or
/// [`digest_secret`](Digest::digest_secret).
///
/// Sealed to hashers that wipe their state on drop.
pub trait Digest:
    straumr_base::wipe::ZeroizeOnDrop
    + Clone
    + sealed::Implementation<<Self as Digest>::Output, <Self as Digest>::Block>
{
    /// The fixed-size output type, e.g. `[u8; 32]` for SHA-256. It is a plain array,
    /// which nothing wipes.
    type Output: Array;

    /// A block-sized byte buffer (`[u8; BLOCK_LEN]`), used by block-oriented
    /// constructions such as HMAC that cannot name `[u8; BLOCK_LEN]` directly
    /// in generic code on stable Rust.
    type Block: Array;

    /// Digest output length, in bytes.
    const OUTPUT_LEN: usize = Self::Output::LEN;

    /// Internal block length, in bytes (the unit the compression function
    /// consumes).
    const BLOCK_LEN: usize = Self::Block::LEN;

    /// Creates a hasher in its initial state.
    fn new() -> Self;

    /// Returns a zeroed [block buffer](Digest::Block).
    fn zeroed_block() -> Self::Block {
        Self::Block::ZERO
    }

    /// Returns a zeroed [output buffer](Digest::Output). Useful to seed
    /// fixed-size state generically (e.g. HMAC-DRBG's `K`/`V`).
    fn zeroed_output() -> Self::Output {
        Self::Output::ZERO
    }

    /// Feeds `data` into the hasher. Across all calls, keep SHA-1 and SHA-256
    /// inputs below 2^61 bytes and SHA-384 and SHA-512 inputs below 2^125
    /// bytes. Include any HMAC pad block in these totals. This infallible
    /// interface encodes the low 64 or 128 bits of the bit count even outside
    /// that domain, where the result is no longer a standard SHA digest.
    /// Legacy digests with eight-byte lengths encode the count modulo 2^64.
    /// SHA-3 absorbs blocks without a length field.
    fn update(&mut self, data: &[u8]);

    /// Consumes the hasher and overwrites every byte of `out` with the digest, whatever
    /// was there. To wipe a secret one is up to the owner of `out`. This is the way to put
    /// it where it is to stay: a guard that is moved can leave a copy behind.
    fn finalize_into(self, out: &mut Self::Output);

    /// Consumes the hasher and returns the final digest, which is public.
    #[inline]
    fn finalize(self) -> Self::Output {
        let mut out = Self::zeroed_output();
        self.finalize_into(&mut out);
        out
    }

    /// Consumes the hasher and returns a digest that is secret. It is written into the
    /// guard that wipes it.
    #[inline]
    fn finalize_secret(self) -> Zeroizing<Self::Output> {
        let mut out = Zeroizing::new(Self::zeroed_output());
        self.finalize_into(&mut out);
        out
    }

    /// Hashes `data` in a single call. The digest is public.
    #[inline]
    fn digest(data: &[u8]) -> Self::Output {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Hashes `data` in a single call to a digest that is secret, as
    /// [`finalize_secret`](Digest::finalize_secret) does.
    #[inline]
    fn digest_secret(data: &[u8]) -> Zeroizing<Self::Output> {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize_secret()
    }
}

/// An extendable-output function (XOF): like a hash, but it produces an output
/// stream of arbitrary length.
///
/// Feed data with [`update`](ExtendableOutput::update), then call
/// [`finalize_xof`](ExtendableOutput::finalize_xof) to obtain a
/// [`XofReader`] from which any number of output bytes can be squeezed.
pub trait ExtendableOutput: straumr_base::wipe::ZeroizeOnDrop + Clone {
    /// The reader that squeezes output bytes after finalization.
    type Reader: XofReader + straumr_base::wipe::ZeroizeOnDrop;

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
    fn unfinished_hashes_and_keyed_states_wipe_on_drop() {
        fn wipes<T: straumr_base::wipe::ZeroizeOnDrop>() {
            assert!(core::mem::needs_drop::<T>());
        }
        fn check<D: Digest>() {
            assert_eq!(D::zeroed_output().as_ref(), &alloc::vec![0; D::OUTPUT_LEN]);
            assert_eq!(D::zeroed_block().as_ref(), &alloc::vec![0; D::BLOCK_LEN]);
            wipes::<PreparedHmac<D>>();
            wipes::<D>();
            wipes::<HmacKey<D>>();
            wipes::<Hmac<D>>();
            wipes::<MacTag<D>>();
        }

        check::<Sha1>();
        for &id in HashId::ALL {
            with_digest!(id, D => check::<D>());
        }
        #[cfg(feature = "legacy-digests")]
        {
            check::<legacy::Md4>();
            check::<legacy::Md5>();
        }
        check::<Sha3_256>();
        check::<Sha3_512>();
        wipes::<Shake128>();
        wipes::<Shake256>();
        wipes::<keccak::KeccakReader<168>>();
    }

    /// Of `abc` and of the long message that FIPS 180 has for SHA-512. All of its 112 bytes
    /// need a block more for the padding with blocks of 128 bytes, and 56 with those of 64.
    #[test]
    fn a_digest_replaces_all_that_its_destination_held() {
        use straumr_test_support::from_hex_vec;

        const LONG: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklm\
            ghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

        fn check<D: Digest>(abc: &str, half: &str, long: &str) {
            for (message, want) in [(&b"abc"[..], abc), (&LONG[..56], half), (LONG, long)] {
                let want = from_hex_vec(want);
                assert_eq!(D::digest(message).as_ref(), want);
                assert_eq!((*D::digest_secret(message)).as_ref(), want);
                for before in [0, 0xa5, 0xff] {
                    let mut out = D::zeroed_output();
                    out.as_mut().fill(before);
                    let mut hasher = D::new();
                    hasher.update(message);
                    hasher.finalize_into(&mut out);
                    assert_eq!(out.as_ref(), want, "over {before:#x}");
                }
            }
        }

        check::<Sha1>(
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "c01fbfbc822046b03c598e28d43d56a4906e22ad",
            "a49b2446a02c645bf419f995b67091253a04a259",
        );
        check::<Sha256>(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "078c0dfc3278fd7759920f5cca94c6d55db2c694510f6e26a8fe5c5b50a4f417",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        );
        check::<Sha384>(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            "c5f9c3dababedfd4f6699609507c3b671de8565c42ac3374a2803fea722986b8f719e3aab6086d01405ea4aaf76a84ad",
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        );
        check::<Sha512>(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "67f20f480d9389d48ec17345e0d6e406ea193253c53786219ecac20fe3a30437f4a459c851bfa06db990bed6f9058f870853939f8c0981a50091fd57159396a0",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        );
        check::<Sha3_256>(
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "e1faab763592a2939e763d6af2808552b6b2f16c0005c02ce517b3e4bf70b2b6",
            "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18",
        );
        check::<Sha3_512>(
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            "ed578915d3c30aefc0896919da617409ece8181b3de127825490a4ea6dd941b6e0d7f15eaded0f465d0ede79af2e74ec49a3775baa063e89b52da6a472bc7e45",
            "afebb2ef542e6579c50cad06d2e578f9f8dd6881d7dc824d26360feebf18a4fa73e3261122948efcfd492e74e82e2189ed0fb440d187f382270cb455f21dd185",
        );
        #[cfg(feature = "legacy-digests")]
        {
            check::<legacy::Md4>(
                "a448017aaf21d8525fc10ae87aa6729d",
                "de7cfe9059c612b3ec3beb7d602068f0",
                "2102d1d94bd58ebf5aa25c305bb783ad",
            );
            check::<legacy::Md5>(
                "900150983cd24fb0d6963f7d28e17f72",
                "2a745e5e842e564a443a717111991c3a",
                "03dd8807a93175fb062dfb55dc7d359c",
            );
        }
    }
}

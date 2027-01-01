//! Digest algorithms, SHAKE and HMAC.
mod digest;
mod registry;
use digest::sealed;
pub use digest::{Digest, ExtendableOutput, XofReader};
pub use registry::{HashId, IdentifiedDigest};

pub(crate) mod batches;
mod hmac;
pub(crate) mod keccak;
#[cfg(feature = "legacy-digests")]
pub mod legacy;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "memcheck_tests.rs"]
mod memcheck;
mod merkle_damgard;
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod retention_tests;
mod rounds;
mod sha1;
pub(crate) mod sha256;
mod sha3;
pub(crate) mod sha512;
mod shake;

pub use hmac::{Hmac, HmacKey, HmacSha256, MacTag, PreparedHmac};
pub use sha1::{Sha1, sha1};
pub use sha3::{Sha3_256, Sha3_512, sha3_256, sha3_512};
pub use sha256::{Sha256, sha256};
pub use sha512::{Sha384, Sha512, sha384, sha512};
pub use shake::{Shake128, Shake256, shake128, shake256};

/// What the digests run on, for [`kernels`](crate::kernels): each from the dispatcher
/// that decides it.
pub(crate) mod selected {
    pub(crate) use super::batches::widest as keccak_widest;
    pub(crate) use super::sha1::selected as sha1;
    pub(crate) use super::sha256::selected as sha256;
    pub(crate) use super::sha512::selected as sha512;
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
            crate::with_digest!(id, D => check::<D>());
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
        use straumr_test_base::from_hex_vec;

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

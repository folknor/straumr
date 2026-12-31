//! SHA3-256 and SHA3-512 (FIPS 202).
//!
//! Built on the shared Keccak-`f`[1600] sponge ([`super::keccak`]). SHA-3 uses
//! the `0x06` domain byte; the original Keccak (as used by Ethereum) uses
//! `0x01`. The rate (and the block size HMAC keys on) is `200 - 2*output_len`.

use super::Digest;
use super::keccak::Keccak;

/// Generates a fixed-output Keccak hash with the SHA-3 domain byte and rate fixed by the output size.
macro_rules! keccak_hash {
    ($name:ident, $func:ident, $out:expr, $rate:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name {
            keccak: Keccak<Self, $rate>,
        }

        crate::secret_type!($name, keccak);
        impl super::keccak::Parameters<$rate> for $name {
            const DOMAIN: u8 = 0x06;
        }
        impl super::sealed::Implementation<[u8; $out], [u8; $rate]> for $name {
            type Keyed = super::keccak::SpongePad<Self>;
            fn absorb_pad(block: &[u8; $rate]) -> Self::Keyed {
                Keccak::<Self, $rate>::keyed(block)
            }
            fn resume(key: &Self::Keyed) -> Self {
                Self {
                    keccak: Keccak::resume(key),
                }
            }
            fn short(
                &self,
                _: &Self::Keyed,
                _: &[&[u8]],
                _: &mut straumr_base::wipe::Zeroizing<[u8; $out]>,
            ) -> bool {
                false
            }
            fn iterate(
                inner: &Self::Keyed,
                outer: &Self::Keyed,
                u: &mut straumr_base::wipe::Zeroizing<[u8; $out]>,
                acc: &mut straumr_base::wipe::Zeroizing<[u8; $out]>,
                rounds: u32,
            ) {
                for _ in 0..rounds {
                    let mut hash = Self::resume(inner);
                    hash.update(&u[..]);
                    hash.finalize_into(u);
                    let mut hash = Self::resume(outer);
                    hash.update(&u[..]);
                    hash.finalize_into(u);
                    for (a, b) in acc.iter_mut().zip(u.iter()) {
                        *a ^= b;
                    }
                }
            }
        }

        impl Digest for $name {
            type Output = [u8; $out];
            type Block = [u8; $rate];

            #[inline]
            fn new() -> Self {
                $name {
                    keccak: Keccak::new(),
                }
            }
            #[inline]
            fn update(&mut self, data: &[u8]) {
                self.keccak.update(data);
            }
            #[inline]
            fn finalize_into(self, out: &mut [u8; $out]) {
                self.keccak.finalize().squeeze(out);
            }
        }

        #[doc = $doc]
        #[inline]
        pub fn $func(data: &[u8]) -> [u8; $out] {
            $name::digest(data)
        }
    };
}

keccak_hash!(Sha3_256, sha3_256, 32, 136, "The SHA3-256 hash function.");
keccak_hash!(Sha3_512, sha3_512, 64, 72, "The SHA3-512 hash function.");
#[cfg(test)]
mod tests {
    use super::*;
    use straumr_test_support::from_hex;

    #[test]
    fn sha3_256_vectors() {
        assert_eq!(
            sha3_256(b""),
            from_hex::<32>("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
        assert_eq!(
            sha3_256(b"abc"),
            from_hex::<32>("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );
    }

    #[test]
    fn sha3_512_vectors() {
        assert_eq!(
            sha3_512(b""),
            from_hex::<64>(
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
            )
        );
        assert_eq!(
            sha3_512(b"abc"),
            from_hex::<64>(
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
            )
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        // A message spanning multiple SHA3-256 blocks (rate 136).
        let msg = [0x5au8; 400];
        let oneshot = sha3_256(&msg);
        let mut h = Sha3_256::new();
        h.update(&msg[..1]);
        h.update(&msg[1..137]);
        h.update(&msg[137..300]);
        h.update(&msg[300..]);
        assert_eq!(h.finalize(), oneshot);
    }
}

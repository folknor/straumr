//! Reproducible keys and streams for tests, fuzz inputs and bench instruments.
//! The CryptoRng marker lets tests exercise signing. These streams are predictable.

pub mod pss;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_crypto::hash::Sha256;
use straumr_crypto::rsa::RsaPrivateKey;

use straumr_crypto::{
    hash::Digest,
    rng::{CryptoRng, DrbgInput, HmacDrbg, RngCore, RngError},
};
use straumr_test_support_unobserved as straumr_test_support;

#[derive(Clone)]
pub struct FixtureDrbg<D: Digest>(HmacDrbg<D>);
impl<D: Digest> FixtureDrbg<D> {
    pub fn new(seed: &[u8], nonce: &[u8]) -> Result<Self, straumr_crypto::rng::EmptySeed> {
        HmacDrbg::new(DrbgInput {
            seed,
            nonce,
            personalization: &[],
        })
        .map(Self)
    }
}
impl<D: Digest> RngCore for FixtureDrbg<D> {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        self.0.try_fill_bytes(out)
    }
}
impl CryptoRng for FixtureDrbg<Sha256> {}

/// A generator with a fixed seed, which must not be empty.
#[track_caller]
pub fn drbg(seed: &[u8], nonce: &[u8]) -> FixtureDrbg<Sha256> {
    FixtureDrbg::new(seed, nonce).expect("a fixed seed is not empty")
}

/// The P-384 test key `label` names: the same key for the same label.
pub fn p384_key(label: &[u8]) -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(CurveId::P384, &mut drbg(label, b"p384")).unwrap()
}

fn rsa_key(pem: &str) -> RsaPrivateKey {
    use straumr_crypto::keys::{PrivateFormat, PrivateKeyReadOptions};
    PrivateKeyReadOptions::new()
        .pem_format(PrivateFormat::Pkcs1)
        .read_pem_as(pem)
        .expect("parse RSA test key")
}

/// A fixed 2048-bit RSA key, so that a test does not have to generate one.
pub fn rsa_test_key_a() -> RsaPrivateKey {
    rsa_key(straumr_test_support::pem::RSA_2048)
}

/// A second one.
pub fn rsa_test_key_b() -> RsaPrivateKey {
    rsa_key(straumr_test_support::pem::RSA_2048_B)
}

/// A key that can be read and signs nothing: one of its two factors is no
/// prime, which no reader tests.
pub fn rsa_key_with_a_composite_factor() -> RsaPrivateKey {
    rsa_key(straumr_test_support::pem::RSA_COMPOSITE_FACTOR)
}

/// `2^(bits-1) + 1`. Admission reads only the width of a modulus, so it need not be that
/// of a real RSA key.
pub fn modulus_of(bits: usize) -> Vec<u8> {
    let mut n = vec![0u8; bits.div_ceil(8)];
    n[0] = 1 << ((bits - 1) % 8);
    *n.last_mut().unwrap() |= 1;
    n
}

/// An RSA public key with that modulus and `e = 65537`, subject to the given size policy.
pub fn rsa_key_of(
    bits: usize,
    sizes: straumr_crypto::rsa::ModulusSizes,
) -> straumr_crypto::rsa::RsaPublicKey {
    use straumr_crypto::rsa::{BoxedUint, RsaPublicKey};
    RsaPublicKey::try_new_with_sizes(
        BoxedUint::from_be_bytes(&modulus_of(bits)),
        BoxedUint::from_be_bytes(&[1, 0, 1]),
        sizes,
    )
    .expect("synthetic RSA key outside the requested policy")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_moduli_keep_partial_octets() {
        use straumr_crypto::rsa::ModulusSizes;
        assert_eq!(
            rsa_key_of(1023, ModulusSizes::SUPPORTED).modulus_bits(),
            1023
        );
        assert_eq!(rsa_key_of(1024, ModulusSizes::DEFAULT).modulus_bits(), 1024);
    }

    #[test]
    #[should_panic(expected = "synthetic RSA key outside the requested policy")]
    fn synthetic_moduli_respect_the_default_floor() {
        let _key = rsa_key_of(1023, straumr_crypto::rsa::ModulusSizes::DEFAULT);
    }

    #[test]
    fn fixture_stream_is_stable() {
        let mut bytes = [0; 32];
        drbg(b"fixture", b"nonce")
            .try_fill_bytes(&mut bytes)
            .unwrap();
        assert_eq!(
            bytes,
            straumr_test_support::from_hex::<32>(
                "c48014f195ea16a664b2618a15b83b4cba3728c52c4601c279f74c111c375ab9"
            )
        );
    }
}

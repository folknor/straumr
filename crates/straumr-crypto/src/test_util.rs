//! Private fixtures use this unit-test build of crypto. Depending on
//! straumr-test-crypto would give us keys and traits from a second build.
use crate::ec::{CurveId, EcdsaPrivateKey};
use crate::hash::Sha256;
use crate::rsa::RsaPrivateKey;

use crate::{
    hash::Digest,
    rng::{CryptoRng, DrbgInput, HmacDrbg, RngCore, RngError},
};

// The private imports keep every shared key tied to a crypto test. Removing
// the last reader leaves an unused import, even if other crates use the key.
#[deny(unused_imports)]
pub(crate) use straumr_test_base::pem::{
    EXPLICIT_P256, P256_ENCRYPTED, RSA_512, RSA_2048, RSA_2048_B, RSA_COMPOSITE_FACTOR,
};

#[derive(Clone)]
pub(crate) struct FixtureDrbg<D: Digest>(HmacDrbg<D>);
impl<D: Digest> FixtureDrbg<D> {
    pub(crate) fn new(seed: &[u8], nonce: &[u8]) -> Result<Self, crate::rng::EmptySeed> {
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
pub(crate) fn drbg(seed: &[u8], nonce: &[u8]) -> FixtureDrbg<Sha256> {
    FixtureDrbg::new(seed, nonce).expect("a fixed seed is not empty")
}

/// The P-384 test key `label` names: the same key for the same label.
pub(crate) fn p384_key(label: &[u8]) -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(CurveId::P384, &mut drbg(label, b"p384")).unwrap()
}

fn rsa_key(pem: &str) -> RsaPrivateKey {
    use crate::keys::{PrivateFormat, PrivateKeyReadOptions};
    PrivateKeyReadOptions::new()
        .pem_format(PrivateFormat::Pkcs1)
        .read_pem_as(pem)
        .expect("parse RSA test key")
}

/// A fixed 2048-bit RSA key, so that a test does not have to generate one.
pub(crate) fn rsa_test_key_a() -> RsaPrivateKey {
    rsa_key(RSA_2048)
}

/// A second one.
pub(crate) fn rsa_test_key_b() -> RsaPrivateKey {
    rsa_key(RSA_2048_B)
}

/// A key that can be read and signs nothing: one of its two factors is no
/// prime, which no reader tests.
pub(crate) fn rsa_key_with_a_composite_factor() -> RsaPrivateKey {
    rsa_key(RSA_COMPOSITE_FACTOR)
}

mod tests {
    use super::*;

    #[test]
    fn fixture_stream_is_stable() {
        let mut bytes = [0; 32];
        drbg(b"fixture", b"nonce")
            .try_fill_bytes(&mut bytes)
            .unwrap();
        assert_eq!(
            bytes,
            straumr_test_base::from_hex::<32>(
                "c48014f195ea16a664b2618a15b83b4cba3728c52c4601c279f74c111c375ab9"
            )
        );
    }
}

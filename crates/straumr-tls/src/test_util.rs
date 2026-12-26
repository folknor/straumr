//! Keys and a random generator that are the same in every run.
//!
//! The cryptography and what stands on it both use these, so they are made of the public API
//! alone: nothing here may take a way in that only this crate has.

use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
use crate::hash::Sha256;
use crate::rng::HmacDrbg;
use crate::rsa::BoxedRsaPrivateKey;

/// A generator with a fixed seed, which must not be empty.
#[track_caller]
pub(crate) fn drbg(seed: &[u8], nonce: &[u8]) -> HmacDrbg<Sha256> {
    HmacDrbg::new(seed, nonce, &[]).expect("a fixed seed is not empty")
}

/// The P-384 test key `label` names: the same key for the same label.
pub(crate) fn p384_key(label: &[u8]) -> BoxedEcdsaPrivateKey {
    BoxedEcdsaPrivateKey::try_generate(CurveId::P384, &mut drbg(label, b"p384")).unwrap()
}

/// A fixed 2048-bit RSA key, so that a test does not have to generate one.
pub(crate) fn rsa_test_key_a() -> BoxedRsaPrivateKey {
    BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../testdata/rsa2048_test_a.pem"))
        .expect("parse RSA-2048 test key A")
}

/// A second one.
pub(crate) fn rsa_test_key_b() -> BoxedRsaPrivateKey {
    BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../testdata/rsa2048_test_b.pem"))
        .expect("parse RSA-2048 test key B")
}

/// A key that can be read and signs nothing: one of its two factors is no
/// prime, which no reader tests.
pub(crate) fn rsa_key_with_a_composite_factor() -> BoxedRsaPrivateKey {
    BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../testdata/rsa2048_composite_factor.pem"))
        .expect("parse the RSA key with a composite factor")
}

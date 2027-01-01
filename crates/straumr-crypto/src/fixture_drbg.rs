//! Reproducible fixture streams for tests, fuzz inputs and bench instruments.
//! Compiled only by those callers. Never part of the published RNG API.
use straumr_crypto::{
    hash::Digest,
    rng::{CryptoRng, DrbgInput, HmacDrbg, RngCore, RngError},
};

#[derive(Clone)]
pub(crate) struct FixtureDrbg<D: Digest>(HmacDrbg<D>);
impl<D: Digest> FixtureDrbg<D> {
    pub(crate) fn new(seed: &[u8], nonce: &[u8]) -> Result<Self, straumr_crypto::rng::EmptySeed> {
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
impl CryptoRng for FixtureDrbg<straumr_crypto::hash::Sha256> {}

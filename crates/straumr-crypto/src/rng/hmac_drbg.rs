//! HMAC-DRBG - deterministic random bit generator (NIST SP 800-90A), generic
//! over any [`Digest`].

use super::{CryptoRng, EmptySeed, ReseedRequired, RngCore, RngError};
use crate::hash::{Digest, PreparedHmac};
use straumr_base::wipe::Zeroizing;

/// Inputs to a reproducible stream. No guarantee of entropy is implied.
pub struct DrbgInput<'a> {
    pub seed: &'a [u8],
    pub nonce: &'a [u8],
    pub personalization: &'a [u8],
}

/// Deterministic SP 800-90A state. A clone repeats the stream. Use
/// [`SecureDrbg`] or [`straumr_base::entropy::OsRng`] for secrets. The request limit
/// applies to deterministic and secure generators alike.
#[derive(Clone)]
pub struct HmacDrbg<D: Digest> {
    /// HMAC keyed with the current key `K`: the ipad/opad blocks absorbed
    /// once per key, cloned for every HMAC under that key. `K` itself is
    /// never needed again (every SP 800-90A use of `K` is as an HMAC key).
    /// It wipes its state on drop.
    keyed: PreparedHmac<D>,
    /// Internal value updated on each output block.
    v: Zeroizing<D::Output>,
    reseed_counter: u64,
}

/// SP 800-90A Table 2 `max_number_of_bits_per_request` for HMAC-DRBG:
/// `2^19` bits = 65_536 bytes. [`HmacDrbg::generate`] satisfies larger
/// fills by internally splitting them into multiple requests (ratcheting
/// K/V between chunks), so callers never see the limit.
const MAX_BYTES_PER_REQUEST: usize = 1 << 16;

impl<D: Digest> HmacDrbg<D> {
    /// SP 800-90A §10.1.2.4 reseed interval for HMAC-DRBG: the requests one
    /// instantiation or reseed may serve, `2^48`. A fill larger than 64 KiB
    /// counts as one request per 64 KiB.
    pub const RESEED_INTERVAL: u64 = 1u64 << 48;

    /// Instantiates the DRBG from a seed, a `nonce`, and an optional
    /// `personalization` string (`nonce` / `personalization` may be empty;
    /// `entropy` must not be).
    ///
    /// # Errors
    /// Returns [`EmptySeed`] when `entropy` is empty.
    pub fn new(input: DrbgInput<'_>) -> Result<Self, EmptySeed> {
        if input.seed.is_empty() {
            return Err(EmptySeed);
        }
        Ok(Self::instantiate(input))
    }

    /// The caller supplies a nonempty seed of a known size.
    pub(crate) fn instantiate(
        DrbgInput {
            seed: entropy,
            nonce,
            personalization,
        }: DrbgInput<'_>,
    ) -> Self {
        debug_assert!(!entropy.is_empty());
        // K = 0x00..., V = 0x01...
        let k = Zeroizing::new(D::zeroed_output());
        let mut v = Zeroizing::new(D::zeroed_output());
        for b in (*v).as_mut() {
            *b = 0x01;
        }
        let mut drbg = HmacDrbg {
            keyed: PreparedHmac::new(crate::hash::HmacKey::new((*k).as_ref())),
            v,
            reseed_counter: 1,
        };
        drbg.update(&[entropy, nonce, personalization]);
        drbg
    }

    /// `HMAC(K, V)` under the cached key - a one-block message, so on the
    /// keyed state's raw-compression short path for the SHA-2 family.
    #[inline]
    fn mac_v(&self) -> Zeroizing<D::Output> {
        self.keyed.mac_parts(&[(*self.v).as_ref()]).into_secret()
    }

    /// Re-keys to `K = HMAC(K, V || sep || provided)` and then sets
    /// `V = HMAC(K, V)` under the new key.
    fn rekey(&mut self, sep: u8, provided: &[&[u8]]) {
        // `V ‖ sep ‖ provided...` as one parts list: at most three provided
        // pieces reach here (entropy, nonce, personalization). With empty
        // provided input - every `generate` without additional input - the
        // message is `V ‖ sep`, one block, so this is the short path too.
        let sep = [sep];
        let mut parts: [&[u8]; 5] = [&[]; 5];
        parts[0] = (*self.v).as_ref();
        parts[1] = &sep;
        let end = 2 + provided.len();
        parts[2..end].copy_from_slice(provided);
        let k = self.keyed.mac_parts(&parts[..end]).into_secret();
        self.keyed = PreparedHmac::new(crate::hash::HmacKey::new((*k).as_ref()));
        self.v = self.mac_v();
    }

    /// The SP 800-90A `HMAC_DRBG_Update` step over the concatenation of
    /// `provided`.
    fn update(&mut self, provided: &[&[u8]]) {
        self.rekey(0x00, provided);
        // The second pass runs only when there was provided data.
        if provided.iter().any(|p| !p.is_empty()) {
            self.rekey(0x01, provided);
        }
    }

    /// Reseeds with fresh `entropy` and optional `additional` input.
    ///
    /// For production use, supply enough fresh entropy to meet the intended
    /// security strength, typically by drawing from [`OsRng`][straumr_base::entropy::OsRng].
    /// The caller is responsible for the quality and amount of entropy.
    ///
    /// # Errors
    /// Empty entropy returns [`EmptySeed`] before any state change.
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), EmptySeed> {
        if entropy.is_empty() {
            return Err(EmptySeed);
        }
        self.reseed_nonempty(entropy, additional);
        Ok(())
    }

    fn reseed_nonempty(&mut self, entropy: &[u8], additional: &[u8]) {
        self.update(&[entropy, additional]);
        self.reseed_counter = 1;
    }

    /// Fills `out` with generated bytes, optionally mixing in `additional`
    /// input.
    ///
    /// SP 800-90A Table 2 caps a single HMAC-DRBG request at `2^19` bits
    /// (65_536 bytes). Larger `out` buffers are transparently served as a
    /// sequence of maximum-size requests - the K/V state ratchets through
    /// the standard update step between chunks (and the reseed counter
    /// advances once per chunk), so no single request exceeds the bound.
    /// `additional` input is mixed into the first chunk only.
    ///
    /// # Errors
    /// [`ReseedRequired`], with `out` untouched, when the requests
    /// would take the per-instance count past SP 800-90A's reseed interval
    /// ([`Self::RESEED_INTERVAL`]). Call [`reseed`](Self::reseed) before
    /// that happens.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), ReseedRequired> {
        let requests = out.len().div_ceil(MAX_BYTES_PER_REQUEST).max(1) as u64;
        // The counter starts at one and names the next request. Check the
        // last request in this fill before writing any of its chunks.
        if self.reseed_counter.saturating_add(requests - 1) > Self::RESEED_INTERVAL {
            return Err(ReseedRequired);
        }
        if out.len() <= MAX_BYTES_PER_REQUEST {
            self.generate_request(out, additional);
            return Ok(());
        }
        let mut first = true;
        for chunk in out.chunks_mut(MAX_BYTES_PER_REQUEST) {
            self.generate_request(chunk, if first { additional } else { &[] });
            first = false;
        }
        Ok(())
    }

    /// One SP 800-90A `HMAC_DRBG_Generate` request (`out` must satisfy
    /// `max_number_of_bits_per_request`, and the reseed interval must have
    /// room; [`generate`](Self::generate) checks both).
    fn generate_request(&mut self, out: &mut [u8], additional: &[u8]) {
        debug_assert!(out.len() <= MAX_BYTES_PER_REQUEST);
        debug_assert!(self.reseed_counter <= Self::RESEED_INTERVAL);
        if !additional.is_empty() {
            self.update(&[additional]);
        }

        let mut filled = 0;
        while filled < out.len() {
            self.v = self.mac_v();
            let block = (*self.v).as_ref();
            let n = (out.len() - filled).min(block.len());
            out[filled..filled + n].copy_from_slice(&block[..n]);
            filled += n;
        }

        self.update(&[additional]);
        self.reseed_counter += 1;
    }
}

/// Deterministic ECDSA rejected every nonce. Retrying with the same key
/// and message would repeat the same sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceExhausted;

impl core::fmt::Display for NonceExhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ECDSA nonce retry limit exceeded")
    }
}
impl core::error::Error for NonceExhausted
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for NonceExhausted {}

/// RFC 6979 §3.2 nonce sampling. Each generate request ends with the
/// K/V update needed if the candidate is rejected. The caller supplies
/// order-width scratch space and interprets and checks each candidate.
pub(crate) fn rfc6979<D: Digest, T>(
    secret: &[u8],
    hash: &[u8],
    scratch: &mut [u8],
    mut accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, NonceExhausted> {
    let mut drbg = HmacDrbg::<D>::instantiate(DrbgInput {
        seed: secret,
        nonce: hash,
        personalization: &[],
    });
    // One order-width request per attempt on a fresh instance.
    const ATTEMPTS: u64 = 128;
    const { assert!(ATTEMPTS <= HmacDrbg::<D>::RESEED_INTERVAL) };
    assert!(scratch.len() <= MAX_BYTES_PER_REQUEST);
    for _ in 0..ATTEMPTS {
        drbg.generate_request(scratch, &[]);
        if let Some(candidate) = accept(scratch) {
            return Ok(candidate);
        }
    }
    Err(NonceExhausted)
}

crate::secret_type!(HmacDrbg<D>, keyed, v);

impl<D: Digest> RngCore for HmacDrbg<D> {
    /// [`generate`](HmacDrbg::generate) without additional input. An
    /// exhausted reseed interval is [`RngError::ReseedRequired`].
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.generate(dest, &[]).map_err(Into::into)
    }
}

/// Assertion by the caller that the seed came from a cryptographically
/// secure source, is independent of other streams and has never been used.
/// The array size alone cannot establish these properties.
pub struct TrustedSeed<'a> {
    entropy: &'a [u8; 32],
    nonce: &'a [u8],
    personalization: &'a [u8],
}

impl<'a> TrustedSeed<'a> {
    /// Assert that the seed is secret, independent and freshly drawn from a secure source.
    pub const fn assert_fresh_secret(entropy: &'a [u8; 32]) -> Self {
        Self {
            entropy,
            nonce: &[],
            personalization: &[],
        }
    }
    #[must_use]
    pub const fn nonce(mut self, nonce: &'a [u8]) -> Self {
        self.nonce = nonce;
        self
    }
    #[must_use]
    pub const fn personalization(mut self, bytes: &'a [u8]) -> Self {
        self.personalization = bytes;
        self
    }
}

/// An entropy-backed generator. After a process fork, instantiate a new
/// stream or reseed the inherited one before the first request in the child.
pub struct SecureDrbg<D: Digest>(HmacDrbg<D>);
impl<D: Digest> SecureDrbg<D> {
    pub fn new(
        source: &(impl straumr_base::entropy::EntropySource + ?Sized),
        personalization: &[u8],
    ) -> Result<Self, straumr_base::entropy::EntropyError> {
        let mut entropy = Zeroizing::new([0; 32]);
        let mut nonce = Zeroizing::new([0; 16]);
        source.try_fill(&mut entropy[..])?;
        source.try_fill(&mut nonce[..])?;
        Ok(Self::from_trusted_seed(
            TrustedSeed::assert_fresh_secret(&entropy)
                .nonce(&nonce[..])
                .personalization(personalization),
        ))
    }
    /// Use only for a seed already reserved from a trusted source.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "consume the assertion of seed freshness once"
    )]
    pub fn from_trusted_seed(input: TrustedSeed<'_>) -> Self {
        Self(HmacDrbg::instantiate(DrbgInput {
            seed: input.entropy,
            nonce: input.nonce,
            personalization: input.personalization,
        }))
    }
    pub fn reseed(
        &mut self,
        source: &(impl straumr_base::entropy::EntropySource + ?Sized),
        additional: &[u8],
    ) -> Result<(), straumr_base::entropy::EntropyError> {
        let mut entropy = Zeroizing::new([0; 32]);
        source.try_fill(&mut entropy[..])?;
        self.0.reseed_nonempty(&entropy[..], additional);
        Ok(())
    }
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), ReseedRequired> {
        self.0.generate(out, additional)
    }
}
impl<D: Digest> RngCore for SecureDrbg<D> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.generate(dest, &[]).map_err(Into::into)
    }
}
crate::secret_type!(SecureDrbg<D>, 0);

// Adding a digest for protocol interoperability must never implicitly opt
// its generator into key generation.
impl CryptoRng for SecureDrbg<crate::hash::Sha1> {}
impl CryptoRng for SecureDrbg<crate::hash::Sha256> {}
impl CryptoRng for SecureDrbg<crate::hash::Sha384> {}
impl CryptoRng for SecureDrbg<crate::hash::Sha512> {}
impl CryptoRng for SecureDrbg<crate::hash::Sha3_256> {}
impl CryptoRng for SecureDrbg<crate::hash::Sha3_512> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;

    #[cfg(feature = "legacy-digests")]
    #[test]
    fn legacy_generators_are_not_crypto_rngs() {
        use crate::hash::legacy::{Md4, Md5};

        // Either legacy generator acquiring CryptoRng makes its impl
        // overlap the blanket impl and fails compilation.
        trait Check {}
        impl<R: CryptoRng> Check for R {}
        impl Check for SecureDrbg<Md4> {}
        impl Check for SecureDrbg<Md5> {}

        fn check<R: Check + RngCore>() {}
        check::<SecureDrbg<Md4>>();
        check::<SecureDrbg<Md5>>();
        check::<SecureDrbg<Sha256>>();
    }

    #[test]
    fn deterministic_streams_are_never_crypto_rngs() {
        trait Check {}
        impl<T: CryptoRng> Check for T {}
        impl Check for HmacDrbg<Sha256> {}
        fn check<T: Check + RngCore>() {}
        check::<HmacDrbg<Sha256>>();
        check::<SecureDrbg<Sha256>>();
    }

    #[test]
    fn secure_generator_draws_fresh_seed_and_preserves_state_on_source_failure() {
        let source = straumr_base::entropy::entropy_source(|bytes| {
            bytes.fill(13);
            Ok(())
        });
        let broken = straumr_base::entropy::entropy_source(|_| {
            Err(straumr_base::entropy::EntropyError::Unavailable)
        });
        let mut secure = SecureDrbg::<Sha256>::new(&*source, b"context").unwrap();
        let mut reference = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: &[13; 32],
            nonce: &[13; 16],
            personalization: b"context",
        })
        .unwrap();
        assert_eq!(
            secure.reseed(&*broken, &[]),
            Err(straumr_base::entropy::EntropyError::Unavailable)
        );
        for reseed in [false, true] {
            if reseed {
                secure.reseed(&*source, b"more").unwrap();
                reference.reseed(&[13; 32], b"more").unwrap();
            }
            let (mut a, mut b) = ([0; 48], [0; 48]);
            secure.try_fill_bytes(&mut a).unwrap();
            reference.try_fill_bytes(&mut b).unwrap();
            assert_eq!(a, b);
        }
    }
    #[test]
    fn request_boundary_preflights_the_whole_fill() {
        let mut d = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        d.reseed_counter = HmacDrbg::<Sha256>::RESEED_INTERVAL - 1;
        let mut control = d.clone();
        let mut out = alloc::vec![0x5a; 2 * MAX_BYTES_PER_REQUEST + 1];
        assert_eq!(d.generate(&mut out, b"discard"), Err(ReseedRequired));
        assert!(out.iter().all(|&b| b == 0x5a));
        out.pop();
        d.generate(&mut out, b"accepted").unwrap();
        let mut expected = [0; MAX_BYTES_PER_REQUEST];
        control.generate(&mut expected, b"accepted").unwrap();
        assert_eq!(&out[..MAX_BYTES_PER_REQUEST], &expected);
        control.try_fill_bytes(&mut expected).unwrap();
        assert_eq!(&out[MAX_BYTES_PER_REQUEST..], &expected);
        assert_eq!(d.try_fill_bytes(&mut [0]), Err(RngError::ReseedRequired));
    }

    #[test]
    fn try_fill_reports_exhausted_reseed_interval() {
        let mut d = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy-entropy-entropy",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        d.reseed_counter = HmacDrbg::<Sha256>::RESEED_INTERVAL - 1;
        let mut out = [0u8; 16];
        assert_eq!(d.try_fill_bytes(&mut out), Ok(()));
        assert_eq!(d.reseed_counter, HmacDrbg::<Sha256>::RESEED_INTERVAL);
        assert_eq!(d.try_fill_bytes(&mut out), Ok(()));
        assert_eq!(d.try_fill_bytes(&mut out), Err(RngError::ReseedRequired));
        // `generate` reports it too, and leaves the buffer alone.
        let mut untouched = [0x5au8; 16];
        assert_eq!(d.generate(&mut untouched, b"x"), Err(ReseedRequired));
        assert_eq!(untouched, [0x5a; 16]);
        // A reseed restores it.
        d.reseed(b"fresh-entropy", &[]).unwrap();
        assert_eq!(d.generate(&mut untouched, &[]), Ok(()));
    }
    use straumr_test_support::from_hex;

    #[test]
    fn nist_hmac_drbg_sha256() {
        // NIST CAVP HMAC_DRBG SHA-256, no reseed / no prediction resistance,
        // empty personalization & additional input, COUNT 0. Two 1024-bit
        // generate calls; the second is the known answer.
        let entropy =
            from_hex::<32>("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488");
        let nonce = from_hex::<16>("659ba96c601dc69fc902940805ec0ca8");
        let expected = from_hex::<128>(
            "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89\
             d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc1\
             07694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668\
             961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8",
        );

        let mut drbg = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: &entropy,
            nonce: &nonce,
            personalization: &[],
        })
        .unwrap();
        let mut buf = [0u8; 128];
        drbg.generate(&mut buf, &[]).unwrap(); // discarded
        drbg.generate(&mut buf, &[]).unwrap();
        assert_eq!(buf, expected);
    }

    struct Ref<D: Digest> {
        k: D::Output,
        v: D::Output,
    }
    impl<D: Digest> Ref<D> {
        fn hmac(&self, parts: &[&[u8]]) -> D::Output {
            let mut m = crate::hash::Hmac::<D>::new(crate::hash::HmacKey::new(self.k.as_ref()));
            for p in parts {
                m.update(p);
            }
            m.finalize().into_public()
        }
        fn update(&mut self, provided: &[&[u8]]) {
            let mut parts = alloc::vec![self.v.as_ref(), &[0x00][..]];
            parts.extend_from_slice(provided);
            self.k = self.hmac(&parts);
            self.v = self.hmac(&[self.v.as_ref()]);
            if provided.iter().any(|p| !p.is_empty()) {
                let mut parts = alloc::vec![self.v.as_ref(), &[0x01][..]];
                parts.extend_from_slice(provided);
                self.k = self.hmac(&parts);
                self.v = self.hmac(&[self.v.as_ref()]);
            }
        }
        fn new(entropy: &[u8], nonce: &[u8], pers: &[u8]) -> Self {
            let mut v = D::zeroed_output();
            for b in v.as_mut() {
                *b = 0x01;
            }
            let mut r = Ref {
                k: D::zeroed_output(),
                v,
            };
            r.update(&[entropy, nonce, pers]);
            r
        }
        fn generate(&mut self, out: &mut [u8], additional: &[u8]) {
            if !additional.is_empty() {
                self.update(&[additional]);
            }
            let mut filled = 0;
            while filled < out.len() {
                self.v = self.hmac(&[self.v.as_ref()]);
                let n = (out.len() - filled).min(self.v.as_ref().len());
                out[filled..filled + n].copy_from_slice(&self.v.as_ref()[..n]);
                filled += n;
            }
            self.update(&[additional]);
        }
    }

    /// The generator must equal a plain transcription of SP 800-90A §10.1.2
    /// over `Hmac::new`/`update`/`finalize` (no fast paths), through
    /// instantiate, generate with and without additional input, and reseed -
    /// for SHA-256 (fast short-HMAC path) and SHA-512 (wider block) alike.
    #[test]
    fn matches_textbook_transcription() {
        fn check<D: Digest>() {
            let mut a = HmacDrbg::<D>::new(DrbgInput {
                seed: b"entropy-input-bytes",
                nonce: b"nonce",
                personalization: b"pers",
            })
            .unwrap();
            let mut r = Ref::<D>::new(b"entropy-input-bytes", b"nonce", b"pers");
            let (mut x, mut y) = ([0u8; 100], [0u8; 100]);
            for (len, add) in [
                (32usize, &b""[..]),
                (16, b"additional"),
                (100, b""),
                (1, b"x"),
            ] {
                a.generate(&mut x[..len], add).unwrap();
                r.generate(&mut y[..len], add);
                assert_eq!(x[..len], y[..len], "{} len {len}", D::OUTPUT_LEN);
            }
            a.reseed(b"fresh-entropy", b"more").unwrap();
            r.update(&[b"fresh-entropy", b"more"]);
            a.generate(&mut x[..48], &[]).unwrap();
            r.generate(&mut y[..48], &[]);
            assert_eq!(x[..48], y[..48], "{} after reseed", D::OUTPUT_LEN);
        }
        check::<Sha256>();
        check::<crate::hash::Sha512>();
        check::<crate::hash::Sha1>();
    }

    #[test]
    fn deterministic_and_seed_sensitive() {
        let mk = |seed: &[u8]| {
            let mut d = HmacDrbg::<Sha256>::new(DrbgInput {
                seed,
                nonce: b"nonce",
                personalization: &[],
            })
            .unwrap();
            let mut o = [0u8; 48];
            d.try_fill_bytes(&mut o).unwrap();
            o
        };
        assert_eq!(mk(b"seed-a"), mk(b"seed-a"));
        assert_ne!(mk(b"seed-a"), mk(b"seed-b"));
    }

    #[test]
    fn multiblock_generate_is_deterministic() {
        // 100 bytes spans four SHA-256 output blocks, exercising block
        // stitching within a single request; two equally seeded generators
        // must agree byte-for-byte.
        let mut a = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy-source",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        let mut b = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy-source",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        let mut whole = [0u8; 100];
        let mut whole2 = [0u8; 100];
        a.try_fill_bytes(&mut whole).unwrap();
        b.try_fill_bytes(&mut whole2).unwrap();
        assert_ne!(whole, [0u8; 100]);
        assert_eq!(whole, whole2);
    }

    #[test]
    fn reseed_changes_stream() {
        let mut a = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"seed",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        let mut b = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"seed",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        b.reseed(b"more-entropy", &[]).unwrap();
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        a.try_fill_bytes(&mut x).unwrap();
        b.try_fill_bytes(&mut y).unwrap();
        assert_ne!(x, y);
    }

    /// Empty entropy is rejected at instantiation.
    #[test]
    fn empty_entropy_rejected() {
        assert!(matches!(
            HmacDrbg::<Sha256>::new(DrbgInput {
                seed: b"",
                nonce: b"nonce",
                personalization: b"pers"
            }),
            Err(EmptySeed)
        ));
    }

    /// Additional input cannot replace the required reseed entropy.
    #[test]
    fn empty_reseed_entropy_rejected() {
        let mut d = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"seed",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        d.reseed_counter = HmacDrbg::<Sha256>::RESEED_INTERVAL + 1;
        assert_eq!(
            d.reseed(b"", b"additional-input-is-not-entropy"),
            Err(EmptySeed)
        );
        assert_eq!(d.try_fill_bytes(&mut [0]), Err(RngError::ReseedRequired));
    }

    /// A fill larger than SP 800-90A's 65_536-byte per-request cap is
    /// served as a sequence of capped requests: it must equal issuing the
    /// chunked requests by hand, and the reseed counter advances once per
    /// internal request.
    #[test]
    fn oversized_fill_splits_into_capped_requests() {
        let mut a = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        let mut b = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();

        const TOTAL: usize = MAX_BYTES_PER_REQUEST + 1000;
        let mut whole = [0u8; TOTAL];
        a.generate(&mut whole, b"addl").unwrap();

        let mut parts = [0u8; TOTAL];
        let (first, rest) = parts.split_at_mut(MAX_BYTES_PER_REQUEST);
        b.generate(first, b"addl").unwrap();
        b.generate(rest, &[]).unwrap();

        assert_eq!(whole, parts);
        // Two internal requests each: counters must agree and have advanced.
        assert_eq!(a.reseed_counter, b.reseed_counter);
        assert_eq!(a.reseed_counter, 3); // instantiated at 1, +2 requests
    }

    /// Requests at or below the cap are a single request.
    #[test]
    fn at_cap_fill_is_single_request() {
        let mut a = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy",
            nonce: b"nonce",
            personalization: &[],
        })
        .unwrap();
        let mut buf = [0u8; MAX_BYTES_PER_REQUEST];
        a.generate(&mut buf, &[]).unwrap();
        assert_eq!(a.reseed_counter, 2);
    }

    #[test]
    fn matches_rekeying_reference() {
        let mut x = straumr_test_support::random::Stream::seeded(0x0123_4567_89ab_cdef);
        let mut bytes = [0u8; 200];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i.to_le_bytes()[0].wrapping_mul(37) ^ 0x5c;
        }
        for _ in 0..40 {
            let (e, n, p) = (1 + x.index(64), x.index(32), x.index(80));
            let mut d = HmacDrbg::<Sha256>::new(DrbgInput {
                seed: &bytes[..e],
                nonce: &bytes[50..50 + n],
                personalization: &bytes[100..100 + p],
            })
            .unwrap();
            let mut r = Ref::<Sha256>::new(&bytes[..e], &bytes[50..50 + n], &bytes[100..100 + p]);
            for _ in 0..4 {
                let len = x.index(130);
                let add = &bytes[x.index(100)..][..x.index(3) * 17];
                let (mut a, mut b) = ([0u8; 130], [0u8; 130]);
                d.generate(&mut a[..len], add).unwrap();
                r.generate(&mut b[..len], add);
                assert_eq!(a[..len], b[..len]);
                if x.index(3) == 0 {
                    let ent = &bytes[x.index(100)..][..1 + x.index(40)];
                    d.reseed(ent, add).unwrap();
                    r.update(&[ent, add]);
                }
            }
        }
    }

    #[test]
    fn drops_cleanly_after_use() {
        // The Drop impl zeroizes the secret key and chaining value; this
        // exercises that path (no use-after-free / panic) and documents that
        // an instantiated, used DRBG can be dropped. Correctness of the wipe
        // itself cannot be observed once the memory is freed.
        let mut d = HmacDrbg::<Sha256>::new(DrbgInput {
            seed: b"entropy",
            nonce: b"nonce",
            personalization: b"pers",
        })
        .unwrap();
        let mut o = [0u8; 32];
        d.try_fill_bytes(&mut o).unwrap();
        drop(d);
    }
}

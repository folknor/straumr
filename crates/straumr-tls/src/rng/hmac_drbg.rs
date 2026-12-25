//! HMAC-DRBG - deterministic random bit generator (NIST SP 800-90A), generic
//! over any [`Digest`].
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::{CryptoRng, RngCore, RngError};
use crate::hash::{Digest, Hmac};
use crate::zeroize::{DigestBuffer, Zeroizing};

/// HMAC-DRBG instantiated with hash function `D`.
///
/// Seed it with [`new`](HmacDrbg::new) from a high-entropy source (e.g.
/// [`OsRng`][super::OsRng]), then draw bytes via [`RngCore`]. Given the same
/// seed it is fully deterministic, which is what makes it testable against the
/// NIST known-answer vectors.
///
/// SP 800-90A §10.1.2.4 permits up to `2^48` requests per seed
/// ([`RESEED_INTERVAL`](Self::RESEED_INTERVAL)). After the last request,
/// [`generate`](Self::generate) and
/// `try_fill_bytes` report [`RngError::ReseedRequired`] until
/// [`reseed`](Self::reseed) is called.
///
/// # Production use - fork safety and reseeding
///
/// `HmacDrbg` is a *deterministic* generator: given the same seed it
/// produces the same output forever. That is desirable for known-answer
/// tests, for protocols that require deterministic nonces (e.g. RFC 6979
/// ECDSA signatures), and for replay debugging, but it makes the type
/// **unsafe for naive production use**. In particular:
///
/// * **Fork safety.** A `HmacDrbg` cloned across `fork(2)` (whether by an
///   explicit `Clone` or by virtue of being captured in a parent's heap
///   that the child inherits) generates the *same* output stream on
///   both sides of the fork. The two processes will then produce
///   colliding nonces, blinding factors, or session secrets. Either
///   re-seed in the child via [`OsRng`][super::OsRng] before any draw,
///   or use [`OsRng`][super::OsRng] directly in fork-prone code paths.
/// * **Initial entropy.** Seeding from a low-entropy source (e.g. a
///   constant or a millisecond timestamp) leaks the entire stream to
///   anyone who can guess the seed. Production callers MUST seed from
///   the operating system CSPRNG, typically [`OsRng`][super::OsRng].
/// * **Long-running processes.** Per SP 800-90A §10.1.2.4 the DRBG must
///   be reseeded after at most `2^48` requests. This type
///   refuses to draw past it, but the caller is responsible for *invoking*
///   [`reseed`](Self::reseed) with fresh entropy before that point.
///
/// For one-shot key generation, signatures, and other transient secrets
/// in a single-process context, [`OsRng`][super::OsRng] is the simpler
/// choice. Reach for `HmacDrbg` when you specifically need determinism.
#[derive(Clone)]
pub struct HmacDrbg<D: Digest> {
    /// HMAC keyed with the current key `K`: the ipad/opad blocks absorbed
    /// once per key, cloned for every HMAC under that key. `K` itself is
    /// never needed again (every SP 800-90A use of `K` is as an HMAC key).
    /// `Hmac` wipes its state on drop.
    keyed: Hmac<D>,
    /// Internal value updated on each output block.
    v: Zeroizing<DigestBuffer<D::Output>>,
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

    /// Instantiates the DRBG from `entropy`, a `nonce`, and an optional
    /// `personalization` string (`nonce` / `personalization` may be empty;
    /// `entropy` must not be).
    ///
    /// # Errors
    /// Returns [`RngError::EmptyEntropy`] when `entropy` is empty.
    pub fn new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<Self, RngError> {
        if entropy.is_empty() {
            return Err(RngError::EmptyEntropy);
        }
        // K = 0x00..., V = 0x01...
        let k = Zeroizing::digest(D::zeroed_output());
        let mut v = Zeroizing::digest(D::zeroed_output());
        for b in v.bytes.as_mut() {
            *b = 0x01;
        }
        let mut drbg = HmacDrbg {
            keyed: Hmac::new(crate::hash::HmacKey::new(k.bytes.as_ref())),
            v,
            reseed_counter: 1,
        };
        drbg.update(&[entropy, nonce, personalization]);
        Ok(drbg)
    }

    /// [`new`](Self::new) for tests, whose seeds are literals: an empty one is a
    /// mistake in the test. Code that ships handles the error.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn fixed(seed: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        Self::new(seed, nonce, personalization).expect("a fixed seed is not empty")
    }

    /// `HMAC(K, V)` under the cached key - a one-block message, so on the
    /// keyed state's raw-compression short path for the SHA-2 family.
    #[inline]
    fn mac_v(&self) -> D::Output {
        self.keyed.mac_parts(&[self.v.bytes.as_ref()])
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
        parts[0] = self.v.bytes.as_ref();
        parts[1] = &sep;
        let end = 2 + provided.len();
        parts[2..end].copy_from_slice(provided);
        let k = Zeroizing::digest(self.keyed.mac_parts(&parts[..end]));
        self.keyed = Hmac::new(crate::hash::HmacKey::new(k.bytes.as_ref()));
        self.v.bytes = self.mac_v();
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
    /// security strength, typically by drawing from [`OsRng`][super::OsRng].
    /// The caller is responsible for the quality and amount of entropy.
    ///
    /// # Errors
    /// Empty entropy returns [`RngError::EmptyEntropy`] before any state change.
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), RngError> {
        if entropy.is_empty() {
            return Err(RngError::EmptyEntropy);
        }
        self.update(&[entropy, additional]);
        self.reseed_counter = 1;
        Ok(())
    }

    /// Fills `out` with generated bytes, optionally mixing in `additional`
    /// input.
    ///
    /// SP 800-90A Table 2 caps a single HMAC-DRBG request at `2^19` bits
    /// (65_536 bytes). Larger `out` buffers are transparently served as a
    /// sequence of maximum-size requests - the K/V state ratchets through
    /// the standard update step between chunks (and the reseed counter
    /// advances once per chunk), so no single request exceeds the bound.
    /// `additional` input is mixed into the first chunk only. Requests of
    /// at most 65_536 bytes produce byte-identical output to previous
    /// releases.
    ///
    /// # Errors
    /// [`RngError::ReseedRequired`], with `out` untouched, when the requests
    /// would take the per-instance count past SP 800-90A's reseed interval
    /// ([`Self::RESEED_INTERVAL`]). Call [`reseed`](Self::reseed) before
    /// that happens.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), RngError> {
        let requests = out.len().div_ceil(MAX_BYTES_PER_REQUEST).max(1) as u64;
        // The counter starts at one and names the next request. Check the
        // last request in this fill before writing any of its chunks.
        if self.reseed_counter.saturating_add(requests - 1) > Self::RESEED_INTERVAL {
            return Err(RngError::ReseedRequired);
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
            self.v.bytes = self.mac_v();
            let block = self.v.bytes.as_ref();
            let n = (out.len() - filled).min(block.len());
            out[filled..filled + n].copy_from_slice(&block[..n]);
            filled += n;
        }

        self.update(&[additional]);
        self.reseed_counter += 1;
    }
}

/// RFC 6979 §3.2 nonce sampling. Each generate request ends with the
/// K/V update needed if the candidate is rejected. The caller supplies
/// order-width scratch space and interprets and checks each candidate.
pub(crate) fn rfc6979<D: Digest, T>(
    secret: &[u8],
    hash: &[u8],
    scratch: &mut [u8],
    mut accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, RngError> {
    let mut drbg = HmacDrbg::<D>::new(secret, hash, &[])?;
    loop {
        drbg.generate(scratch, &[])?;
        if let Some(candidate) = accept(scratch) {
            return Ok(candidate);
        }
    }
}

impl<D: Digest> crate::zeroize::ZeroizeOnDrop for HmacDrbg<D> {}

impl<D: Digest> RngCore for HmacDrbg<D> {
    /// [`generate`](HmacDrbg::generate) without additional input. An
    /// exhausted reseed interval is [`RngError::ReseedRequired`].
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.generate(dest, &[])
    }
}

impl<D: Digest> CryptoRng for HmacDrbg<D> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;

    #[test]
    fn request_boundary_preflights_the_whole_fill() {
        let mut d = HmacDrbg::<Sha256>::new(b"entropy", b"nonce", &[]).unwrap();
        d.reseed_counter = HmacDrbg::<Sha256>::RESEED_INTERVAL - 1;
        let mut control = d.clone();
        let mut out = alloc::vec![0x5a; 2 * MAX_BYTES_PER_REQUEST + 1];
        assert_eq!(
            d.generate(&mut out, b"discard"),
            Err(RngError::ReseedRequired)
        );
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
        let mut d = HmacDrbg::<Sha256>::new(b"entropy-entropy-entropy", b"nonce", &[]).unwrap();
        d.reseed_counter = HmacDrbg::<Sha256>::RESEED_INTERVAL - 1;
        let mut out = [0u8; 16];
        assert_eq!(d.try_fill_bytes(&mut out), Ok(()));
        assert_eq!(d.reseed_counter, HmacDrbg::<Sha256>::RESEED_INTERVAL);
        assert_eq!(d.try_fill_bytes(&mut out), Ok(()));
        assert_eq!(d.try_fill_bytes(&mut out), Err(RngError::ReseedRequired));
        // `generate` reports it too, and leaves the buffer alone.
        let mut untouched = [0x5au8; 16];
        assert_eq!(
            d.generate(&mut untouched, b"x"),
            Err(RngError::ReseedRequired)
        );
        assert_eq!(untouched, [0x5a; 16]);
        // A reseed restores it.
        d.reseed(b"fresh-entropy", &[]).unwrap();
        assert_eq!(d.generate(&mut untouched, &[]), Ok(()));
    }
    use crate::test_util::from_hex;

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

        let mut drbg = HmacDrbg::<Sha256>::new(&entropy, &nonce, &[]).unwrap();
        let mut buf = [0u8; 128];
        drbg.generate(&mut buf, &[]).unwrap(); // discarded
        drbg.generate(&mut buf, &[]).unwrap();
        assert_eq!(buf, expected);
    }

    /// The generator must equal a plain transcription of SP 800-90A §10.1.2
    /// over `Hmac::new`/`update`/`finalize` (no fast paths), through
    /// instantiate, generate with and without additional input, and reseed -
    /// for SHA-256 (fast short-HMAC path) and SHA-512 (wider block) alike.
    #[test]
    fn matches_textbook_transcription() {
        struct Ref<D: Digest> {
            k: D::Output,
            v: D::Output,
        }
        impl<D: Digest> Ref<D> {
            fn hmac(&self, parts: &[&[u8]]) -> D::Output {
                let mut m = Hmac::<D>::new(crate::hash::HmacKey::new(self.k.as_ref()));
                for p in parts {
                    m.update(p);
                }
                m.finalize()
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
        fn check<D: Digest>() {
            let mut a = HmacDrbg::<D>::new(b"entropy-input-bytes", b"nonce", b"pers").unwrap();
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
            let mut d = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]).unwrap();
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
        let mut a = HmacDrbg::<Sha256>::new(b"entropy-source", b"nonce", &[]).unwrap();
        let mut b = HmacDrbg::<Sha256>::new(b"entropy-source", b"nonce", &[]).unwrap();
        let mut whole = [0u8; 100];
        let mut whole2 = [0u8; 100];
        a.try_fill_bytes(&mut whole).unwrap();
        b.try_fill_bytes(&mut whole2).unwrap();
        assert_ne!(whole, [0u8; 100]);
        assert_eq!(whole, whole2);
    }

    #[test]
    fn reseed_changes_stream() {
        let mut a = HmacDrbg::<Sha256>::new(b"seed", b"nonce", &[]).unwrap();
        let mut b = HmacDrbg::<Sha256>::new(b"seed", b"nonce", &[]).unwrap();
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
            HmacDrbg::<Sha256>::new(b"", b"nonce", b"pers"),
            Err(RngError::EmptyEntropy)
        ));
    }

    /// Additional input cannot replace the required reseed entropy.
    #[test]
    fn empty_reseed_entropy_rejected() {
        let mut d = HmacDrbg::<Sha256>::new(b"seed", b"nonce", &[]).unwrap();
        d.reseed_counter = HmacDrbg::<Sha256>::RESEED_INTERVAL + 1;
        assert_eq!(
            d.reseed(b"", b"additional-input-is-not-entropy"),
            Err(RngError::EmptyEntropy)
        );
        assert_eq!(d.try_fill_bytes(&mut [0]), Err(RngError::ReseedRequired));
    }

    /// A fill larger than SP 800-90A's 65_536-byte per-request cap is
    /// served as a sequence of capped requests: it must equal issuing the
    /// chunked requests by hand, and the reseed counter advances once per
    /// internal request.
    #[test]
    fn oversized_fill_splits_into_capped_requests() {
        let mut a = HmacDrbg::<Sha256>::new(b"entropy", b"nonce", &[]).unwrap();
        let mut b = HmacDrbg::<Sha256>::new(b"entropy", b"nonce", &[]).unwrap();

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

    /// Requests at or below the cap are a single request - output and
    /// counter behaviour are unchanged from previous releases.
    #[test]
    fn at_cap_fill_is_single_request() {
        let mut a = HmacDrbg::<Sha256>::new(b"entropy", b"nonce", &[]).unwrap();
        let mut buf = [0u8; MAX_BYTES_PER_REQUEST];
        a.generate(&mut buf, &[]).unwrap();
        assert_eq!(a.reseed_counter, 2);
    }

    /// The literal SP 800-90A HMAC-DRBG, re-keying `HMAC(K, ·)` from the raw
    /// key on every call (the implementation the cached-key one replaced),
    /// as a bit-exact oracle.
    struct RefDrbg {
        k: [u8; 32],
        v: [u8; 32],
    }

    impl RefDrbg {
        fn update(&mut self, provided: &[&[u8]]) {
            for sep in [0u8, 1] {
                if sep == 1 && provided.iter().all(|p| p.is_empty()) {
                    break;
                }
                let mut mac = Hmac::<Sha256>::new(crate::hash::HmacKey::new(&self.k));
                mac.update(&self.v);
                mac.update(&[sep]);
                for p in provided {
                    mac.update(p);
                }
                self.k = mac.finalize();
                self.v = Hmac::<Sha256>::mac(crate::hash::HmacKey::new(&self.k), &self.v);
            }
        }

        fn generate(&mut self, out: &mut [u8], additional: &[u8]) {
            if !additional.is_empty() {
                self.update(&[additional]);
            }
            for chunk in out.chunks_mut(32) {
                self.v = Hmac::<Sha256>::mac(crate::hash::HmacKey::new(&self.k), &self.v);
                chunk.copy_from_slice(&self.v[..chunk.len()]);
            }
            self.update(&[additional]);
        }
    }

    #[test]
    fn matches_rekeying_reference() {
        let mut x = 0x0123_4567_89ab_cdefu64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut bytes = [0u8; 200];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37) ^ 0x5c;
        }
        for _ in 0..40 {
            let (e, n, p) = (
                1 + next() as usize % 64,
                next() as usize % 32,
                next() as usize % 80,
            );
            let mut d =
                HmacDrbg::<Sha256>::new(&bytes[..e], &bytes[50..50 + n], &bytes[100..100 + p])
                    .unwrap();
            let mut r = RefDrbg {
                k: [0; 32],
                v: [1; 32],
            };
            r.update(&[&bytes[..e], &bytes[50..50 + n], &bytes[100..100 + p]]);
            for _ in 0..4 {
                let len = next() as usize % 130;
                let add = &bytes[next() as usize % 100..][..next() as usize % 3 * 17];
                let (mut a, mut b) = ([0u8; 130], [0u8; 130]);
                d.generate(&mut a[..len], add).unwrap();
                r.generate(&mut b[..len], add);
                assert_eq!(a[..len], b[..len]);
                if next() % 3 == 0 {
                    let ent = &bytes[next() as usize % 100..][..1 + next() as usize % 40];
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
        let mut d = HmacDrbg::<Sha256>::new(b"entropy", b"nonce", b"pers").unwrap();
        let mut o = [0u8; 32];
        d.try_fill_bytes(&mut o).unwrap();
        drop(d);
    }
}

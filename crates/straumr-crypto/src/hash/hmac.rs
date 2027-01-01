//! HMAC - Hash-based Message Authentication Code (RFC 2104), generic over any
//! [`Digest`].
//!
//! # Choose a constant-time digest
//!
//! `Hmac::new` seeds the hash state with `K' ^ ipad` / `K' ^ opad`, so the
//! whole first compression is driven by the key. Use a digest without secret-indexed loads.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
use super::Digest;
use crate::ct::{Choice, ConstantTimeEq};
use straumr_base::wipe::Zeroizing;

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// An HMAC key normalized to the block size of digest D. Its storage
/// stays guarded while both keyed digest states are initialized.
pub struct HmacKey<D: Digest>(Zeroizing<D::Block>);

crate::secret_type!(HmacKey<D>, 0);
crate::secret_type!(Hmac<D>, inner, outer);
crate::secret_type!(MacTag<D>, 0);
crate::secret_type!(PreparedHmac<D>, inner, outer);

impl<D: Digest> HmacKey<D> {
    /// Reduce a long key with D and zero-pad to a full block.
    pub fn new(key: &[u8]) -> Self {
        let mut block = Zeroizing::new(D::zeroed_block());
        let buf = (*block).as_mut();
        if key.len() > buf.len() {
            let hashed = D::digest_secret(key);
            let h = (*hashed).as_ref();
            buf[..h.len()].copy_from_slice(h);
        } else {
            buf[..key.len()].copy_from_slice(key);
        }
        Self(block)
    }
}

/// Full-length authentication tag under digest D. It may as well be a derived key, so it is
/// a secret, and wiped on drop, until [`into_public`](Self::into_public) says otherwise.
/// To send one or compare it, borrow the bytes.
pub struct MacTag<D: Digest>(Zeroizing<D::Output>);

impl<D: Digest> AsRef<[u8]> for MacTag<D> {
    fn as_ref(&self) -> &[u8] {
        (*self.0).as_ref()
    }
}

impl<D: Digest> MacTag<D> {
    /// Where the tag is written, rather than wrapped once it is there.
    fn unwritten() -> Self {
        Self(Zeroizing::new(D::zeroed_output()))
    }

    /// Compares with a tag that was presented, in constant time. Only the full length is
    /// accepted: a prefix never matches.
    ///
    /// The time depends on the (public) lengths alone and not on where a mismatch
    /// occurs, as that of a byte-by-byte `==` would.
    pub fn verify(&self, expected: &[u8]) -> Choice {
        self.as_ref().ct_eq(expected)
    }

    /// The tag as a plain array, which nothing wipes. Only for one that everybody may see.
    pub fn into_public(self) -> D::Output {
        *self.0
    }

    /// The output of a keyed derivation, still in its guard.
    pub fn into_secret(self) -> Zeroizing<D::Output> {
        self.0
    }
}

/// Keyed pads before any message has been absorbed.
#[derive(Clone)]
pub struct PreparedHmac<D: Digest> {
    inner: D::Keyed,
    outer: D::Keyed,
}

/// HMAC keyed with a hash function `D`.
///
/// `HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))`, where `K'` is the key
/// reduced to a single block: hashed first if longer than the block size, then
/// zero-padded.
///
/// ```
/// use straumr_crypto::hash::{HmacKey, HmacSha256};
/// let tag = HmacSha256::mac(HmacKey::new(b"key"), b"message");
/// let again = HmacSha256::new(HmacKey::new(b"key")).chain(b"message").finalize();
/// assert!(again.verify(tag.as_ref()).declassify());
/// ```
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    /// Hasher fed `K' ^ ipad`, then the message.
    inner: D,
    /// Hasher fed `K' ^ opad`, finalized over the inner digest at the end.
    outer: D::Keyed,
}

impl<D: Digest> Hmac<D> {
    /// Creates an HMAC instance keyed with `key`.
    pub fn new(key: HmacKey<D>) -> Self {
        let pads = PreparedHmac::new(key);
        Self {
            inner: D::resume(&pads.inner),
            outer: pads.outer,
        }
    }

    /// Feeds `data` into the MAC. May be called any number of times.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Feeds `data` and returns `self`, for call chaining.
    #[inline]
    pub fn chain(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// Consumes the MAC and returns the authentication tag.
    #[inline]
    pub fn finalize(self) -> MacTag<D> {
        // When the buffered suffix and padding fit, use a single block
        // template for both compressions.
        let mut tag = MacTag::unwritten();
        if self.inner.short(&self.outer, &[], &mut tag.0) {
            return tag;
        }
        let inner = self.inner.finalize_secret();
        let mut outer = D::resume(&self.outer);
        outer.update((*inner).as_ref());
        outer.finalize_into(&mut tag.0);
        tag
    }

    /// Computes the tag for `data` under `key` in one call.
    #[inline]
    pub fn mac(key: HmacKey<D>, data: &[u8]) -> MacTag<D> {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize()
    }

    /// The tag over whatever this MAC was fed already and then `parts`, one after
    /// the other. The MAC stays as it is, so one that is keyed once serves for any
    /// number of messages.
    pub fn mac_parts(&self, parts: &[&[u8]]) -> MacTag<D> {
        // A message that fits one padded block takes the digest's bare compressions,
        // which also saves cloning and wiping a second pair of hashers.
        let mut tag = MacTag::unwritten();
        if self.inner.short(&self.outer, parts, &mut tag.0) {
            return tag;
        }
        let mut mac = self.clone();
        for part in parts {
            mac.update(part);
        }
        mac.finalize()
    }
}

impl<D: Digest> PreparedHmac<D> {
    /// Absorb both keyed pad blocks once.
    pub fn new(mut key: HmacKey<D>) -> Self {
        for b in (*key.0).as_mut() {
            *b ^= IPAD;
        }
        let inner = D::absorb_pad(&key.0);
        for b in (*key.0).as_mut() {
            *b ^= IPAD ^ OPAD;
        }
        Self {
            inner,
            outer: D::absorb_pad(&key.0),
        }
    }

    /// Begin a new streaming message.
    pub fn start(&self) -> Hmac<D> {
        Hmac {
            inner: D::resume(&self.inner),
            outer: self.outer.clone(),
        }
    }

    /// Authenticate one message split into parts.
    pub fn mac_parts(&self, parts: &[&[u8]]) -> MacTag<D> {
        let mut mac = self.start();
        let mut tag = MacTag::unwritten();
        if mac.inner.short(&mac.outer, parts, &mut tag.0) {
            return tag;
        }
        for part in parts {
            mac.update(part);
        }
        mac.finalize()
    }

    /// PBKDF2 inner loop. Each round replaces u with its MAC and XORs
    /// the result into acc, resuming from the two pad states.
    pub(crate) fn iterate_xor(
        &self,
        u: &mut Zeroizing<D::Output>,
        acc: &mut Zeroizing<D::Output>,
        rounds: u32,
    ) {
        D::iterate(&self.inner, &self.outer, u, acc, rounds);
    }
}

/// HMAC-SHA-256.
pub type HmacSha256 = Hmac<super::Sha256>;
#[cfg(test)]
mod tests {
    use super::*;
    use straumr_test_support::from_hex;

    /// Two chaining values, and beside each, in no more than its alignment, the kernel
    /// that goes on with it.
    #[test]
    fn prepared_hmac_stores_only_two_chaining_values() {
        use crate::hash::{Sha1, Sha3_256, Sha3_512, Sha256, Sha384, Sha512};
        fn check<D: Digest>(value: usize) {
            let (size, align) = (size_of::<PreparedHmac<D>>(), align_of::<PreparedHmac<D>>());
            assert!((2 * value..=2 * (value + align)).contains(&size), "{size}");
        }
        check::<Sha1>(20);
        check::<Sha256>(32);
        check::<Sha384>(64);
        check::<Sha512>(64);
        assert_eq!(size_of::<PreparedHmac<Sha3_256>>(), 400);
        assert_eq!(size_of::<PreparedHmac<Sha3_512>>(), 400);
    }

    /// Compare both the compression and sponge paths with repeated
    /// one-shot HMACs using short and over-long keys.
    #[test]
    fn hmac_iterate_fast_paths_match_generic_loop() {
        fn check<D: Digest>() {
            let long_key = [0x5au8; 200];
            for key in [&b"pw"[..], &long_key[..]] {
                let mac = PreparedHmac::<D>::new(HmacKey::new(key));
                for rounds in [0u32, 1, 2, 7] {
                    let mut u = mac
                        .start()
                        .chain(b"salt\0\0\0\x01")
                        .finalize()
                        .into_secret();
                    let mut acc = u.clone();
                    let (mut u_ref, mut acc_ref) = (*u, *acc);
                    for _ in 0..rounds {
                        u_ref = Hmac::<D>::mac(HmacKey::new(key), u_ref.as_ref()).into_public();
                        for (a, b) in acc_ref.as_mut().iter_mut().zip(u_ref.as_ref()) {
                            *a ^= *b;
                        }
                    }
                    mac.iterate_xor(&mut u, &mut acc, rounds);
                    assert_eq!(
                        (*u).as_ref(),
                        u_ref.as_ref(),
                        "{} r={rounds}",
                        D::OUTPUT_LEN
                    );
                    assert_eq!(
                        (*acc).as_ref(),
                        acc_ref.as_ref(),
                        "{} r={rounds}",
                        D::OUTPUT_LEN
                    );
                }
            }
        }
        check::<crate::hash::Sha1>();
        check::<crate::hash::Sha256>();
        check::<crate::hash::Sha384>();
        check::<crate::hash::Sha512>();
        check::<crate::hash::Sha3_256>();
        check::<crate::hash::Sha3_512>();
        #[cfg(feature = "legacy-digests")]
        {
            check::<crate::hash::legacy::Md4>();
            check::<crate::hash::legacy::Md5>();
        }
    }

    /// The raw-compression `hmac_short` fast path (behind `finalize` and
    /// `mac_parts`) must equal the textbook two-hash HMAC bit for bit, for
    /// every message length from empty through past the one-block limit
    /// (where it must decline and the streaming path takes over), split
    /// between the buffered inner state and `parts` in every way, for short
    /// and over-long keys and every digest that has the fast path (plus one
    /// without it, exercising the fallback).
    #[test]
    fn hmac_short_fast_path_matches_two_hash_reference() {
        fn reference<D: Digest>(key: &[u8], msg: &[u8]) -> D::Output {
            let mut block = D::zeroed_block();
            let buf = block.as_mut();
            if key.len() > buf.len() {
                let h = D::digest(key);
                buf[..h.as_ref().len()].copy_from_slice(h.as_ref());
            } else {
                buf[..key.len()].copy_from_slice(key);
            }
            let (mut ipad, mut opad) = (block, block);
            for b in ipad.as_mut() {
                *b ^= IPAD;
            }
            for b in opad.as_mut() {
                *b ^= OPAD;
            }
            let mut inner = D::new();
            inner.update(ipad.as_ref());
            inner.update(msg);
            let inner = inner.finalize();
            let mut outer = D::new();
            outer.update(opad.as_ref());
            outer.update(inner.as_ref());
            outer.finalize()
        }
        fn check<D: Digest>(has_fast_path: bool) {
            let msg: [u8; 200] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x5a);
            let long_key = [0x5au8; 200];
            let max = D::BLOCK_LEN - if D::BLOCK_LEN == 128 { 17 } else { 9 };
            for key in [&b"pw"[..], &long_key[..]] {
                let mac = Hmac::<D>::new(HmacKey::new(key));
                for len in 0..=D::BLOCK_LEN + 1 {
                    let want = reference::<D>(key, &msg[..len]);
                    // Everything streamed into the inner hasher, then `finalize`.
                    assert_eq!(
                        mac.clone().chain(&msg[..len]).finalize().as_ref(),
                        want.as_ref(),
                        "{} len {len} finalize",
                        D::OUTPUT_LEN
                    );
                    // Every split between the buffered prefix and `parts`,
                    // with `parts` itself split in two.
                    for cut in 0..=len {
                        let mut fed = mac.clone();
                        fed.update(&msg[..cut]);
                        let rest = &msg[cut..len];
                        let mid = rest.len() / 2;
                        let got = fed.mac_parts(&[&rest[..mid], &rest[mid..]]);
                        assert_eq!(
                            got.as_ref(),
                            want.as_ref(),
                            "{} len {len} cut {cut} mac_parts",
                            D::OUTPUT_LEN
                        );
                        let mut before = D::zeroed_output();
                        before.as_mut().fill(0xa5);
                        let mut direct = Zeroizing::new(before);
                        let taken = fed.inner.short(&fed.outer, &[rest], &mut direct);
                        assert_eq!(
                            taken,
                            has_fast_path && cut % D::BLOCK_LEN + rest.len() <= max,
                            "{} len {len} cut {cut}: fast path taken?",
                            D::OUTPUT_LEN
                        );
                        assert_eq!(
                            (*direct).as_ref(),
                            if taken {
                                want.as_ref()
                            } else {
                                before.as_ref()
                            },
                            "{} len {len} cut {cut}: all of the tag or nothing",
                            D::OUTPUT_LEN
                        );
                    }
                }
            }
        }
        check::<crate::hash::Sha1>(true);
        check::<crate::hash::Sha256>(true);
        check::<crate::hash::Sha384>(true);
        check::<crate::hash::Sha512>(true);
        check::<crate::hash::Sha3_256>(false);
        check::<crate::hash::Sha3_512>(false);
        #[cfg(feature = "legacy-digests")]
        {
            check::<crate::hash::legacy::Md4>(true);
            check::<crate::hash::legacy::Md5>(true);
        }
    }

    // RFC 4231 test vectors.

    #[test]
    fn rfc4231_tc1() {
        // 20-byte key, short message.
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            HmacSha256::mac(HmacKey::new(&key), data).into_public(),
            from_hex::<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        assert_eq!(
            Hmac::<crate::hash::Sha384>::mac(HmacKey::new(&key), data).into_public(),
            from_hex::<48>(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6"
            )
        );
        assert_eq!(
            Hmac::<crate::hash::Sha512>::mac(HmacKey::new(&key), data).into_public(),
            from_hex::<64>(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                 daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
            )
        );
    }

    #[test]
    fn rfc4231_tc2() {
        // 4-byte key.
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        assert_eq!(
            HmacSha256::mac(HmacKey::new(key), data).into_public(),
            from_hex::<32>("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            Hmac::<crate::hash::Sha512>::mac(HmacKey::new(key), data).into_public(),
            from_hex::<64>(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                 9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
            )
        );
    }

    #[test]
    fn rfc4231_tc6_long_key() {
        // 131-byte key (> 64-byte block) forces the hash-the-key path.
        let key = [0xaau8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            HmacSha256::mac(HmacKey::new(&key), data).into_public(),
            from_hex::<32>("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
    }

    #[test]
    fn prepared_starts_are_independent() {
        let key = PreparedHmac::<crate::hash::Sha256>::new(HmacKey::new(b"key"));
        let tag = key.start().chain(b"a").mac_parts(&[b"b"]);
        assert!(tag.verify(key.mac_parts(&[b"ab"]).as_ref()).declassify());
        assert!(!tag.verify(key.mac_parts(&[b"b"]).as_ref()).declassify());
        assert!(!tag.verify(&tag.as_ref()[..31]).declassify());
    }

    #[test]
    fn streaming_matches_oneshot() {
        let key = b"secret key";
        let msg = b"The quick brown fox jumps over the lazy dog";
        let oneshot = HmacSha256::mac(HmacKey::new(key), msg);
        let mut h = HmacSha256::new(HmacKey::new(key));
        for &byte in msg {
            h.update(&[byte]);
        }
        assert_eq!(h.finalize().as_ref(), oneshot.as_ref());
    }

    #[test]
    fn verify_constant_time() {
        let key = b"k";
        let msg = b"data";
        let tag = HmacSha256::mac(HmacKey::new(key), msg);
        assert!(bool::from(
            HmacSha256::new(HmacKey::new(key))
                .chain(msg)
                .finalize()
                .verify(tag.as_ref())
        ));

        // A flipped bit must fail.
        let mut bad = tag.as_ref().to_vec();
        bad[0] ^= 1;
        assert!(!bool::from(
            HmacSha256::new(HmacKey::new(key))
                .chain(msg)
                .finalize()
                .verify(&bad)
        ));
        // Wrong length must fail.
        assert!(!bool::from(
            HmacSha256::new(HmacKey::new(key))
                .chain(msg)
                .finalize()
                .verify(&tag.as_ref()[..31])
        ));
    }

    #[test]
    fn verify_rejects_short_and_long_tags() {
        let key = b"k";
        let msg = b"data";
        let tag = HmacSha256::mac(HmacKey::new(key), msg);

        // The full-length tag verifies.
        let m = HmacSha256::new(HmacKey::new(key)).chain(msg).finalize();
        assert!(bool::from(m.verify(tag.as_ref())));

        // A truncated tag must be rejected: a prefix of the tag cannot
        // forge a match.
        for trunc in [16usize, 24, 31] {
            let m = HmacSha256::new(HmacKey::new(key)).chain(msg).finalize();
            assert!(
                !bool::from(m.verify(&tag.as_ref()[..trunc])),
                "truncated tag of len {trunc} was accepted"
            );
        }

        // A trailing-zero-padded over-length tag must also fail.
        let mut over = [0u8; 40];
        over[..tag.as_ref().len()].copy_from_slice(tag.as_ref());
        let m = HmacSha256::new(HmacKey::new(key)).chain(msg).finalize();
        assert!(!bool::from(m.verify(&over)));
    }
}

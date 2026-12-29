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
use crate::Zeroizing;
use crate::ct::{Choice, ConstantTimeEq};

/// Keyed compression lives here so a digest only selects an implementation.
pub trait Engine<D, O> {
    fn iterate(inner: &D, outer: &D, u: &mut O, acc: &mut O, rounds: u32) -> bool;
    fn short(inner: &D, outer: &D, parts: &[&[u8]]) -> Option<O>;
}

pub struct Streaming;
impl<D, O> Engine<D, O> for Streaming {
    fn iterate(_: &D, _: &D, _: &mut O, _: &mut O, _: u32) -> bool {
        false
    }
    fn short(_: &D, _: &D, _: &[&[u8]]) -> Option<O> {
        None
    }
}

pub struct Blocks;
macro_rules! block_mac {
    ($name:ident) => {
        impl super::sealed::Implementation<<Self as Digest>::Output> for $name {
            type Mac = super::hmac::Blocks;
        }
        impl super::hmac::Engine<$name, <$name as Digest>::Output> for super::hmac::Blocks {
            fn iterate(
                inner: &$name,
                outer: &$name,
                u: &mut <$name as Digest>::Output,
                acc: &mut <$name as Digest>::Output,
                rounds: u32,
            ) -> bool {
                inner.state.hmac_iterate(&outer.state, u, acc, rounds)
            }
            fn short(
                inner: &$name,
                outer: &$name,
                parts: &[&[u8]],
            ) -> Option<<$name as Digest>::Output> {
                inner.state.hmac_short(&outer.state, parts)
            }
        }
    };
}
pub(super) use block_mac;

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// An HMAC key normalized to the block size of digest D. Its storage
/// stays guarded while both keyed digest states are initialized.
pub struct HmacKey<D: Digest>(Zeroizing<D::Block>);

impl<D: Digest> crate::ZeroizeOnDrop for HmacKey<D> {}

impl<D: Digest> HmacKey<D> {
    /// Reduce a long key with D and zero-pad to a full block.
    pub fn new(key: &[u8]) -> Self {
        let mut block = Zeroizing::new(D::zeroed_block());
        let buf = (*block).as_mut();
        if key.len() > buf.len() {
            let hashed = Zeroizing::new(D::digest(key));
            let h = (*hashed).as_ref();
            buf[..h.len()].copy_from_slice(h);
        } else {
            buf[..key.len()].copy_from_slice(key);
        }
        Self(block)
    }
}

/// Full-length authentication tag under digest D.
pub struct MacTag<D: Digest>(D::Output);

impl<D: Digest> AsRef<[u8]> for MacTag<D> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<D: Digest> MacTag<D> {
    /// Compare all bytes, rejecting any other length.
    pub fn verify(&self, expected: &[u8]) -> Choice {
        self.as_ref().ct_eq(expected)
    }

    /// Extract the digest-sized array.
    pub fn into_bytes(self) -> D::Output {
        self.0
    }

    /// Guard the output of a keyed derivation.
    pub fn into_secret(self) -> Zeroizing<D::Output> {
        Zeroizing::new(self.0)
    }
}

/// Keyed pads before any message has been absorbed.
#[derive(Clone)]
pub struct PreparedHmac<D: Digest>(Hmac<D>);

/// HMAC keyed with a hash function `D`.
///
/// `HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))`, where `K'` is the key
/// reduced to a single block: hashed first if longer than the block size, then
/// zero-padded.
///
/// ```
/// use straumr_crypto::hash::{HmacKey, HmacSha256};
/// let tag = HmacSha256::mac(HmacKey::new(b"key"), b"message");
/// assert!(HmacSha256::new(HmacKey::new(b"key")).chain(b"message").verify(tag.as_ref()).declassify());
/// ```
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    /// Hasher fed `K' ^ ipad`, then the message.
    inner: D,
    /// Hasher fed `K' ^ opad`, finalized over the inner digest at the end.
    outer: D,
}

impl<D: Digest> Hmac<D> {
    /// Creates an HMAC instance keyed with `key`.
    pub fn new(mut key: HmacKey<D>) -> Self {
        let mut mac = Self {
            inner: D::new(),
            outer: D::new(),
        };
        // Both pads are key-equivalent. Reuse the guarded block in place.
        let pad = (*key.0).as_mut();
        for b in &mut *pad {
            *b ^= IPAD;
        }
        mac.inner.update(pad);
        for b in &mut *pad {
            *b ^= IPAD ^ OPAD;
        }
        mac.outer.update(pad);
        mac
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
    pub fn finalize(mut self) -> MacTag<D> {
        // Short message entirely buffered behind the inner pad block: two
        // bare compressions of one block template, no fresh hashers, no
        // padding logic and one wipe (`self` is still dropped, which wipes
        // the keyed states as usual).
        if let Some(tag) = D::Mac::short(&self.inner, &self.outer, &[]) {
            return MacTag(tag);
        }
        let inner = Zeroizing::new(self.inner.finalize());
        self.outer.update((*inner).as_ref());
        MacTag(self.outer.finalize())
    }

    /// Consumes the MAC and checks it against `expected` in constant time.
    ///
    /// The comparison time depends only on the (public) tag length, not on
    /// where a mismatch occurs - avoiding the timing leak of a byte-by-byte
    /// `==`.
    #[inline]
    pub fn verify(self, expected: &[u8]) -> Choice {
        let tag = self.finalize().into_secret();
        (*tag).as_ref().ct_eq(expected)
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
    /// number of messages. Where the tag is a secret, as in a key derivation, hold it
    /// in [`Zeroizing`].
    pub fn mac_parts(&self, parts: &[&[u8]]) -> MacTag<D> {
        // A message that fits one padded block takes the digest's bare compressions,
        // which also saves cloning and wiping a second pair of hashers.
        if let Some(tag) = D::Mac::short(&self.inner, &self.outer, parts) {
            return MacTag(tag);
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
    pub fn new(key: HmacKey<D>) -> Self {
        Self(Hmac::new(key))
    }

    /// Begin a new streaming message.
    pub fn start(&self) -> Hmac<D> {
        self.0.clone()
    }

    /// Authenticate one message split into parts.
    pub fn mac_parts(&self, parts: &[&[u8]]) -> MacTag<D> {
        self.0.mac_parts(parts)
    }

    /// Iterated HMAC, the PBKDF2 inner loop: `rounds` times sets
    /// `u = HMAC(K, u)` and XORs the new `u` into `acc`. Uses the digest's
    /// raw-compression fast path (`hmac_iterate`) when it has one,
    /// else clones the keyed state per round.
    pub(crate) fn iterate_xor(&self, u: &mut D::Output, acc: &mut D::Output, rounds: u32) {
        if D::Mac::iterate(&self.0.inner, &self.0.outer, u, acc, rounds) {
            return;
        }
        for _ in 0..rounds {
            *u = self.start().chain(u.as_ref()).finalize().into_bytes();
            for (a, b) in acc.as_mut().iter_mut().zip(u.as_ref().iter()) {
                *a ^= *b;
            }
        }
    }
}

/// HMAC-SHA-256.
pub type HmacSha256 = Hmac<super::Sha256>;
#[cfg(test)]
mod tests {
    use super::*;
    use straumr_test_support::from_hex;

    /// The raw-compression `hmac_iterate` fast paths must equal repeated
    /// one-shot HMACs bit for bit, for short and over-long keys,
    /// several round counts and every digest that has the fast path (plus
    /// one without it, to exercise the fallback through `iterate_xor`).
    #[test]
    fn hmac_iterate_fast_paths_match_generic_loop() {
        fn check<D: Digest>(has_fast_path: bool) {
            let long_key = [0x5au8; 200];
            for key in [&b"pw"[..], &long_key[..]] {
                let mac = PreparedHmac::<D>::new(HmacKey::new(key));
                for rounds in [0u32, 1, 2, 7] {
                    let mut u = mac.start().chain(b"salt\0\0\0\x01").finalize().into_bytes();
                    let mut acc = u;
                    let (mut raw, mut sum) = (u, acc);
                    let taken =
                        D::Mac::iterate(&mac.0.inner, &mac.0.outer, &mut raw, &mut sum, rounds);
                    assert_eq!(taken, has_fast_path);
                    let (mut u_ref, mut acc_ref) = (u, acc);
                    for _ in 0..rounds {
                        u_ref = Hmac::<D>::mac(HmacKey::new(key), u_ref.as_ref()).into_bytes();
                        for (a, b) in acc_ref.as_mut().iter_mut().zip(u_ref.as_ref()) {
                            *a ^= *b;
                        }
                    }
                    // A declined fast path must leave both inputs untouched.
                    let (last, xor) = if taken { (u_ref, acc_ref) } else { (u, acc) };
                    assert_eq!(raw.as_ref(), last.as_ref());
                    assert_eq!(sum.as_ref(), xor.as_ref());
                    mac.iterate_xor(&mut u, &mut acc, rounds);
                    assert_eq!(u.as_ref(), u_ref.as_ref(), "{} r={rounds}", D::OUTPUT_LEN);
                    assert_eq!(
                        acc.as_ref(),
                        acc_ref.as_ref(),
                        "{} r={rounds}",
                        D::OUTPUT_LEN
                    );
                }
            }
            // A state that is not right after the pad block must be refused.
            let mut mac = Hmac::<D>::new(HmacKey::new(b"k"));
            mac.update(b"x");
            let (mut u, mut acc) = (D::zeroed_output(), D::zeroed_output());
            assert!(!D::Mac::iterate(
                &mac.inner, &mac.outer, &mut u, &mut acc, 1
            ));
        }
        check::<crate::hash::Sha1>(true);
        check::<crate::hash::Sha256>(true);
        check::<crate::hash::Sha384>(true);
        check::<crate::hash::Sha512>(true);
        check::<crate::hash::Sha3_256>(false);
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
                        let direct = D::Mac::short(&fed.inner, &fed.outer, &[rest]);
                        assert_eq!(
                            direct.is_some(),
                            has_fast_path && len <= max,
                            "{} len {len} cut {cut}: fast path taken?",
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
    }

    // RFC 4231 test vectors.

    #[test]
    fn rfc4231_tc1() {
        // 20-byte key, short message.
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            HmacSha256::mac(HmacKey::new(&key), data).into_bytes(),
            from_hex::<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        assert_eq!(
            Hmac::<crate::hash::Sha384>::mac(HmacKey::new(&key), data).into_bytes(),
            from_hex::<48>(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6"
            )
        );
        assert_eq!(
            Hmac::<crate::hash::Sha512>::mac(HmacKey::new(&key), data).into_bytes(),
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
            HmacSha256::mac(HmacKey::new(key), data).into_bytes(),
            from_hex::<32>("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            Hmac::<crate::hash::Sha512>::mac(HmacKey::new(key), data).into_bytes(),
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
            HmacSha256::mac(HmacKey::new(&key), data).into_bytes(),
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
                .verify(tag.as_ref())
        ));

        // A flipped bit must fail.
        let mut bad = tag.0;
        bad[0] ^= 1;
        assert!(!bool::from(
            HmacSha256::new(HmacKey::new(key)).chain(msg).verify(&bad)
        ));
        // Wrong length must fail.
        assert!(!bool::from(
            HmacSha256::new(HmacKey::new(key))
                .chain(msg)
                .verify(&tag.as_ref()[..31])
        ));
    }

    #[test]
    fn verify_rejects_short_and_long_tags() {
        let key = b"k";
        let msg = b"data";
        let tag = HmacSha256::mac(HmacKey::new(key), msg);

        // The full-length tag verifies through the trait path.
        let m = HmacSha256::new(HmacKey::new(key)).chain(msg);
        assert!(bool::from(m.verify(tag.as_ref())));

        // A truncated tag must be rejected via the trait path: the default
        // `Hmac::verify` is length-strict for fixed-output MACs, so checking
        // only a prefix of the tag cannot forge a match.
        for trunc in [16usize, 24, 31] {
            let m = HmacSha256::new(HmacKey::new(key)).chain(msg);
            assert!(
                !bool::from(m.verify(&tag.as_ref()[..trunc])),
                "truncated tag of len {trunc} was accepted"
            );
        }

        // A trailing-zero-padded over-length tag must also fail.
        let mut over = [0u8; 40];
        over[..tag.as_ref().len()].copy_from_slice(tag.as_ref());
        let m = HmacSha256::new(HmacKey::new(key)).chain(msg);
        assert!(!bool::from(m.verify(&over)));
    }
}

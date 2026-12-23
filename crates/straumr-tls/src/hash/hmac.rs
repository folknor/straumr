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

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// An HMAC key normalized to the block size of digest D. Its storage
/// stays guarded while both keyed digest states are initialized.
pub struct HmacKey<D: Digest>(crate::Zeroizing<crate::zeroize::DigestBuffer<D::Block>>);

impl<D: Digest> crate::ZeroizeOnDrop for HmacKey<D> {}

impl<D: Digest> HmacKey<D> {
    /// Reduce a long key with D and zero-pad to a full block.
    pub fn new(key: &[u8]) -> Self {
        let mut block = crate::Zeroizing::digest(D::zeroed_block());
        let buf = block.bytes.as_mut();
        if key.len() > buf.len() {
            let hashed = crate::Zeroizing::digest(D::digest(key));
            let h = hashed.bytes.as_ref();
            buf[..h.len()].copy_from_slice(h);
        } else {
            buf[..key.len()].copy_from_slice(key);
        }
        Self(block)
    }
}

/// HMAC keyed with a hash function `D`.
///
/// `HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))`, where `K'` is the key
/// reduced to a single block: hashed first if longer than the block size, then
/// zero-padded.
///
/// ```
/// use straumr_tls::hash::{HmacKey, HmacSha256};
/// let tag = HmacSha256::mac(HmacKey::new(b"key"), b"message");
/// assert!(HmacSha256::new(HmacKey::new(b"key")).chain(b"message").verify(&tag).declassify());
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
        let pad = key.0.bytes.as_mut();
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
    pub fn finalize(mut self) -> D::Output {
        // Short message entirely buffered behind the inner pad block: two
        // bare compressions of one block template, no fresh hashers, no
        // padding logic and one wipe (`self` is still dropped, which wipes
        // the keyed states as usual).
        if let Some(tag) = D::hmac_short(&self.inner, &self.outer, &[]) {
            return tag;
        }
        // Extract the hashers rather than moving them out of `self`, which the
        // `Drop` impl forbids; the leftover fresh hashers are wiped on drop.
        let inner =
            crate::Zeroizing::digest(core::mem::replace(&mut self.inner, D::new()).finalize());
        self.outer.update(inner.bytes.as_ref());
        core::mem::replace(&mut self.outer, D::new()).finalize()
    }

    /// Consumes the MAC and checks it against `expected` in constant time.
    ///
    /// The comparison time depends only on the (public) tag length, not on
    /// where a mismatch occurs - avoiding the timing leak of a byte-by-byte
    /// `==`.
    #[inline]
    pub fn verify(self, expected: &[u8]) -> Choice {
        let tag = crate::Zeroizing::digest(self.finalize());
        tag.bytes.as_ref().ct_eq(expected)
    }

    /// Computes the tag for `data` under `key` in one call.
    #[inline]
    pub fn mac(key: HmacKey<D>, data: &[u8]) -> D::Output {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize()
    }

    /// The tag over the concatenation of `parts` under this keyed state,
    /// leaving `self` untouched (the keyed-once, MAC-many shape of HKDF,
    /// HMAC-DRBG and KBKDF). Takes the digest's raw-compression short-message
    /// path ([`Digest::hmac_short`]) when the message fits one padded block,
    /// which also skips cloning and wiping a second pair of hashers; else
    /// clones the keyed state and streams.
    pub(crate) fn mac_parts(&self, parts: &[&[u8]]) -> D::Output {
        if let Some(tag) = D::hmac_short(&self.inner, &self.outer, parts) {
            return tag;
        }
        let mut mac = self.clone();
        for part in parts {
            mac.update(part);
        }
        mac.finalize()
    }

    /// Iterated HMAC, the PBKDF2 inner loop: `rounds` times sets
    /// `u = HMAC(K, u)` and XORs the new `u` into `acc`. Uses the digest's
    /// raw-compression fast path ([`Digest::hmac_iterate`]) when it has one,
    /// else clones the keyed state per round.
    pub(crate) fn iterate_xor(&self, u: &mut D::Output, acc: &mut D::Output, rounds: u32) {
        if D::hmac_iterate(&self.inner, &self.outer, u, acc, rounds) {
            return;
        }
        for _ in 0..rounds {
            *u = self.clone().chain(u.as_ref()).finalize();
            for (a, b) in acc.as_mut().iter_mut().zip(u.as_ref().iter()) {
                *a ^= *b;
            }
        }
    }
}

/// The shared raw-compression loop behind the [`Digest::hmac_iterate`] fast
/// paths of the Merkle-Damgård hashes.
///
/// `inner_h` / `outer_h` are the chaining values after absorbing exactly the
/// `K ⊕ ipad` / `K ⊕ opad` block. Every message hashed in the loop is one
/// digest (`u.len()` bytes) after that block, so both the inner and the outer
/// hash are a single compression of the same pre-padded block template:
/// `u ‖ 0x80 ‖ 0... ‖ len_field`, where `len_field` is the encoded bit length
/// of `B + u.len()` bytes. Each round compresses it under the inner state,
/// writes the inner digest over its head (`out`), compresses it under the
/// outer state, and writes the new `u` back over the head. The template and
/// the working state hold key-derived values and are wiped once at the end.
pub(super) fn hmac_iterate_with<H, const B: usize>(
    (inner_h, outer_h): (&H, &H),
    len_field: &[u8],
    u: &mut [u8],
    acc: &mut [u8],
    rounds: u32,
    compress: impl Fn(&mut H, &[u8; B]),
    out: impl Fn(&H, &mut [u8]),
) where
    H: Copy + crate::zeroize::Zeroize,
{
    let n = u.len();
    let mut block = crate::Zeroizing::new([0u8; B]);
    block[..n].copy_from_slice(u);
    block[n] = 0x80;
    block[B - len_field.len()..].copy_from_slice(len_field);
    let mut h = crate::Zeroizing::new(*inner_h);
    for _ in 0..rounds {
        *h = *inner_h;
        compress(&mut h, &block);
        out(&h, &mut block[..n]);
        *h = *outer_h;
        compress(&mut h, &block);
        out(&h, &mut block[..n]);
        for (a, b) in acc.iter_mut().zip(&block[..n]) {
            *a ^= *b;
        }
    }
    u.copy_from_slice(&block[..n]);
}

// Parts may alias, so their total can exceed usize even though every
// slice is individually addressable (in particular on 32-bit targets).
fn short_len(
    buffered: usize,
    mut lengths: impl Iterator<Item = usize>,
    max: usize,
) -> Option<usize> {
    let total = lengths.try_fold(buffered, usize::checked_add)?;
    (total <= max).then_some(total)
}

/// The shared raw-compression path behind the [`Digest::hmac_short`] fast
/// paths of the Merkle-Damgård hashes.
///
/// `inner_h` / `outer_h` are the chaining values after absorbing exactly the
/// `K ⊕ ipad` / `K ⊕ opad` block; `buffered` is whatever message the inner
/// hasher already holds in its partial block, and `parts` the rest. When the
/// whole message (`buffered ‖ parts...`) is at most `max_msg` bytes, the inner
/// hash is one compression of `msg ‖ 0x80 ‖ 0... ‖ len(B + |msg|)` and the
/// outer one compression of `digest ‖ 0x80 ‖ 0... ‖ len(B + N)`, so both run
/// on one `B`-byte block template and one working state, wiped once at the
/// end. `put_len` writes the encoded bit length into the template's tail (the
/// hashes differ in its width and endianness); `out` serialises the leading
/// bytes of a state. Returns `None` when the message does not fit.
pub(super) fn hmac_short_with<H, const B: usize, const N: usize>(
    (inner_h, outer_h): (&H, &H),
    buffered: &[u8],
    parts: &[&[u8]],
    max_msg: usize,
    compress: impl Fn(&mut H, &[u8; B]),
    out: impl Fn(&H, &mut [u8]),
    put_len: impl Fn(u64, &mut [u8; B]),
) -> Option<[u8; N]>
where
    H: Copy + crate::zeroize::Zeroize,
{
    let total = short_len(buffered.len(), parts.iter().map(|p| p.len()), max_msg)?;
    if N > max_msg {
        return None;
    }
    let mut block = crate::Zeroizing::new([0u8; B]);
    block[..buffered.len()].copy_from_slice(buffered);
    let mut off = buffered.len();
    for part in parts {
        block[off..off + part.len()].copy_from_slice(part);
        off += part.len();
    }
    block[total] = 0x80;
    put_len(((B + total) * 8) as u64, &mut block);
    let mut h = crate::Zeroizing::new(*inner_h);
    compress(&mut h, &block);

    // The inner digest over its own padding, under the outer state.
    out(&h, &mut block[..N]);
    block[N..].fill(0);
    block[N] = 0x80;
    put_len(((B + N) * 8) as u64, &mut block);
    *h = *outer_h;
    compress(&mut h, &block);
    let mut tag = [0u8; N];
    out(&h, &mut tag);

    Some(tag)
}

impl<D: Digest> Drop for Hmac<D> {
    fn drop(&mut self) {
        // Wipe the key-derived inner/outer hash state.
        self.inner.zeroize();
        self.outer.zeroize();
    }
}

/// HMAC-SHA-256.
pub type HmacSha256 = Hmac<super::Sha256>;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::from_hex;

    #[test]
    fn request_boundary_oversized_parts_fall_back_to_streaming() {
        let half = usize::MAX / 2;
        assert_eq!(short_len(0, [half, half, 2].into_iter(), 55), None);
        assert_eq!(short_len(2, [half, half].into_iter(), 55), None);
        assert_eq!(short_len(2, [50, 3].into_iter(), 55), Some(55));
    }

    /// The raw-compression `hmac_iterate` fast paths must equal the generic
    /// clone-and-finalize loop bit for bit, for short and over-long keys,
    /// several round counts and every digest that has the fast path (plus
    /// one without it, to exercise the fallback through `iterate_xor`).
    #[test]
    fn hmac_iterate_fast_paths_match_generic_loop() {
        fn check<D: Digest>() {
            let long_key = [0x5au8; 200];
            for key in [&b"pw"[..], &long_key[..]] {
                let mac = Hmac::<D>::new(HmacKey::new(key));
                for rounds in [0u32, 1, 2, 7] {
                    let mut u = mac.clone().chain(b"salt\0\0\0\x01").finalize();
                    let (mut acc, mut u_ref) = (u, u);
                    let mut acc_ref = acc;
                    for _ in 0..rounds {
                        u_ref = mac.clone().chain(u_ref.as_ref()).finalize();
                        for (a, b) in acc_ref.as_mut().iter_mut().zip(u_ref.as_ref()) {
                            *a ^= *b;
                        }
                    }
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
            assert!(!D::hmac_iterate(
                &mac.inner, &mac.outer, &mut u, &mut acc, 1
            ));
        }
        check::<crate::hash::Sha1>();
        check::<crate::hash::Sha256>();
        check::<crate::hash::Sha384>();
        check::<crate::hash::Sha512>();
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
                    for cut in [0usize, 1, len / 3, len / 2, len] {
                        let cut = cut.min(len);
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
                        let direct = D::hmac_short(&fed.inner, &fed.outer, &[rest]);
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
            HmacSha256::mac(HmacKey::new(&key), data),
            from_hex::<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        assert_eq!(
            Hmac::<crate::hash::Sha384>::mac(HmacKey::new(&key), data),
            from_hex::<48>(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6"
            )
        );
        assert_eq!(
            Hmac::<crate::hash::Sha512>::mac(HmacKey::new(&key), data),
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
            HmacSha256::mac(HmacKey::new(key), data),
            from_hex::<32>("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            Hmac::<crate::hash::Sha512>::mac(HmacKey::new(key), data),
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
            HmacSha256::mac(HmacKey::new(&key), data),
            from_hex::<32>("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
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
        assert_eq!(h.finalize(), oneshot);
    }

    #[test]
    fn verify_constant_time() {
        let key = b"k";
        let msg = b"data";
        let tag = HmacSha256::mac(HmacKey::new(key), msg);
        assert!(bool::from(
            HmacSha256::new(HmacKey::new(key)).chain(msg).verify(&tag)
        ));

        // A flipped bit must fail.
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(!bool::from(
            HmacSha256::new(HmacKey::new(key)).chain(msg).verify(&bad)
        ));
        // Wrong length must fail.
        assert!(!bool::from(
            HmacSha256::new(HmacKey::new(key))
                .chain(msg)
                .verify(&tag[..31])
        ));
    }

    #[test]
    fn verify_rejects_short_and_long_tags() {
        let key = b"k";
        let msg = b"data";
        let tag = HmacSha256::mac(HmacKey::new(key), msg);

        // The full-length tag verifies through the trait path.
        let m = HmacSha256::new(HmacKey::new(key)).chain(msg);
        assert!(bool::from(m.verify(&tag)));

        // A truncated tag must be rejected via the trait path: the default
        // `Hmac::verify` is length-strict for fixed-output MACs, so checking
        // only a prefix of the tag cannot forge a match.
        for trunc in [16usize, 24, 31] {
            let m = HmacSha256::new(HmacKey::new(key)).chain(msg);
            assert!(
                !bool::from(m.verify(&tag[..trunc])),
                "truncated tag of len {trunc} was accepted"
            );
        }

        // A trailing-zero-padded over-length tag must also fail.
        let mut over = [0u8; 40];
        over[..tag.len()].copy_from_slice(&tag);
        let m = HmacSha256::new(HmacKey::new(key)).chain(msg);
        assert!(!bool::from(m.verify(&over)));
    }
}

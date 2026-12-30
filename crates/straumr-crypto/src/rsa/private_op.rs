//! The private operation of the runtime-sized key: base blinding, the CRT and the
//! check of the result.
//!
//! Coron base blinding needs, per operation, a secret `r` together with
//! `rᵉ` (to blind the input) and `r⁻¹` (to unblind the output): a [`Blinder`]. To
//! draw one takes a few hashes, a power with the public exponent and an inversion.
//! Like OpenSSL's `BN_BLINDING`, the key instead
//! keeps a pair `(A, B) = (rᵉ, r⁻¹) mod n` and *updates* it for the next use,
//! which costs a few modular multiplications.
//!
//! The update is not a bare squaring (OpenSSL's `r ← r²`): it
//! also multiplies in a power `xᵗ` of the refresh-time base `x`, with
//! `t ∈ 0..16` derived from the operation's salt ([`salt_from`]) and the
//! key ([`blind_walk_index`]), so the blinder walks
//! `rₖ₊₁ = rₖ² · x^tₖ`. The table `xᵗ`, `x^(−t)` (both kept with the
//! `e`-th power where needed) is built once per refresh, the multiplier is
//! picked by a constant-time scan, so the update is a fixed sequence of two
//! squarings, two multiplications and two table scans. The fresh `t` is what
//! keeps two copies of the same state - a key inherited across `fork(2)` -
//! from replaying each other's blinders: at every update their `t` differ
//! with probability 15/16. That rests on the salt, so there is no private
//! operation without one: if the source fails, so does the operation. A clone
//! starts with an empty cache.
//!
//! After [`REFRESH_INTERVAL`] pairs, or a fault, the next one is derived from scratch
//! (a fresh HMAC-derived `x` and its inverse).
//!
//! The state is in a lock that nobody waits for: an operation that finds the
//! cache busy - another thread is using the same key - draws a blinder of its own,
//! which costs it a few hundredths of a signature. The lock is held for the update,
//! which is much less, and once in a while for deriving the pair and its table anew.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::RsaPrivateKey;
use super::SignError as Error;
use crate::bignum::PublicExponent;
use crate::bignum::{BoxedMontModulus, BoxedUint};
use crate::ct::{ConstantTimeEq, ConstantTimeLess};
use crate::rng::RngCore;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
pub(super) mod blinding;
mod crt;
#[cfg(any(test, straumr_probe))]
pub use blinding::assert_fresh_blinding;
#[cfg(not(test))]
use blinding::{Blinder, blinding_pair};
#[cfg(test)]
pub(super) use blinding::{Blinder, blinding_pair, derive_blinder};
pub(super) use blinding::{Blinding, salt_from};
use blinding::{BlindingSalt, blind_walk_index};
use crt::candidate as raw_private_crt;
pub(super) use crt::{RsaCrt, derive_crt};
#[cfg(test)]
pub(super) fn crt_for_test(key: &RsaPrivateKey, c: &BoxedUint, pair: &Blinder) -> BoxedUint {
    raw_private_crt(key, c, pair)
}
// For the memcheck of this module alone.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(super) fn full_for_test(key: &RsaPrivateKey, c: &BoxedUint, pair: &Blinder) -> BoxedUint {
    raw_private_full_width(key, c, pair)
}

#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) struct Checked(BoxedUint);
impl Checked {
    pub(super) fn signature(self, mut em: Vec<u8>, width: usize) -> Result<Vec<u8>, Error> {
        em.resize(width, 0);
        self.0
            .write_be_bytes(&mut em)
            .map_err(|_| Error::SelfCheck)?;
        crate::ct::declassify_mut(em.as_mut_slice());
        Ok(em)
    }
}
#[cfg(test)]
impl core::ops::Deref for Checked {
    type Target = BoxedUint;
    fn deref(&self) -> &BoxedUint {
        &self.0
    }
}
#[cfg(test)]
impl PartialEq<BoxedUint> for Checked {
    fn eq(&self, other: &BoxedUint) -> bool {
        self.0.eq(other)
    }
}
/// One private operation on the CRT path alone. Signing goes on without that path if
/// its result is wrong, so a signature would not tell that it does not work.
pub(super) fn check(key: &RsaPrivateKey, rng: &mut impl RngCore) -> Result<(), Error> {
    let salt = salt_from(rng).map_err(Error::Entropy)?;
    let c = BoxedUint::from_u64(2);
    // A number of its own, or a second attempt would derive the same blinder again.
    let nonce = key.blinding.counter.fetch_add(1, Ordering::Relaxed);
    let m = raw_private_crt(key, &c, &Blinder::draw(key, nonce, &salt, &c)?);
    let back = key
        .public
        .mont
        .pow_public(&m, PublicExponent(key.public.exponent()));
    if (m.ct_lt(key.public.modulus()) & back.ct_eq(&c)).declassify() {
        Ok(())
    } else {
        straumr_diagnostics::report!(straumr_diagnostics::Event::RsaFault { recovered: false });
        Err(Error::SelfCheck)
    }
}

/// The full-width (non-CRT) private operation `c^d mod n`, blinded with `pair`.
fn raw_private_full_width(key: &RsaPrivateKey, c: &BoxedUint, pair: &Blinder) -> BoxedUint {
    let mont = &key.public.mont;
    let c_blind = mont.mul_plain(&mont.reduce(c), &pair.a);
    mont.mul_plain(&mont.reduce(&mont.pow(c_blind.integer(), &key.d)), &pair.b)
        .into_integer()
}

/// Check every private result before release: one that went wrong in one half of the
/// CRT can be enough to factor the modulus. ECDSA and ML-DSA do not check theirs, which
/// is a decision and stands in `docs/security.md`. A failed CRT attempt gets one
/// full-width recomputation, blinded as well.
/// A failed full-width check returns an error even for padded signatures.
///
/// A fault is reported to diagnostics. It is not made the caller's error if the second
/// attempt succeeds: no faulty value leaves either way, and refusing would only take a
/// server down for a result that can still be had. Nor is the CRT given up for this key after a
/// fault: a machine that miscomputed once would then sign at a quarter of the
/// speed until it is restarted.
pub(super) fn raw_private_checked(
    key: &RsaPrivateKey,
    c: &BoxedUint,
    salt: &BlindingSalt,
) -> Result<Checked, super::SignError> {
    let mont = &key.public.mont;
    let nonce = key.blinding.counter.fetch_add(1, Ordering::Relaxed);
    // EMSA always supplies a reduced representative. Normalize wider inputs
    // of the raw primitive before blinding as well as before comparison.
    let reduced;
    let c = if c.ct_lt(key.public.modulus()).declassify() {
        c
    } else {
        reduced = mont.reduce(c).into_integer();
        &reduced
    };
    let verified = |m: &BoxedUint| {
        let recovered = mont.pow_public(m, PublicExponent(key.public.exponent()));
        (m.ct_lt(key.public.modulus()) & recovered.ct_eq(c)).declassify()
    };
    let draw = |nonce| Blinder::draw(key, nonce, salt, c);
    let t = blind_walk_index(&key.blinding.seed, nonce, salt);
    let pair = match blinding_pair(key, t, || draw(nonce))? {
        Some(pair) => pair,
        None => draw(nonce)?,
    };
    let m = raw_private_crt(key, c, &pair);
    if verified(&m) {
        return Ok(Checked(m));
    }
    // The damage may be in the cached pair, which later ones are made from. The second
    // attempt has another one.
    key.blinding.cache.discard();
    let pair = draw(key.blinding.counter.fetch_add(1, Ordering::Relaxed));
    let result = pair.and_then(|pair| {
        let m = raw_private_full_width(key, c, &pair);
        if verified(&m) {
            Ok(Checked(m))
        } else {
            Err(super::SignError::SelfCheck)
        }
    });
    straumr_diagnostics::report!(straumr_diagnostics::Event::RsaFault {
        recovered: result.is_ok(),
    });
    result
}

/// The way that is taken after a fault gives the same as the plain power, whatever
/// it is blinded with.
#[test]
fn the_full_width_path_is_the_plain_power() {
    let two = crate::test_util::rsa_test_key_a();
    let three = super::fixtures::three_prime_key(b"full width");
    for key in [&two, &three] {
        for value in [0, 1, 2, u64::MAX] {
            let c = BoxedUint::from_u64(value);
            let plain = key.public.mont.pow(&c, &key.d);
            for salt in [[0; 16], [7; 16]].map(crate::Zeroizing::new) {
                let pair = Blinder::draw(key, 3, &salt, &c).unwrap();
                let m = raw_private_full_width(key, &c, &pair);
                assert!(m == plain, "{value}");
            }
        }
    }
}

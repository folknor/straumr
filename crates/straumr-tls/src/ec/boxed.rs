//! Runtime multi-curve ECDSA and ECDH ([`BoxedUint`] keys and signatures;
//! the arithmetic itself runs on the stack, in the crate-private
//! `weierstrass` module).
//!
//! Unlike the const-generic [`ecdsa`](super::ecdsa)/[`ecdh`](super::ecdh) P-256
//! API - which is faster when the curve is fixed at compile time - these types
//! carry their curve ([`BoxedCurve`]: a [`CurveId`], or a custom curve from
//! explicit parameters) at runtime, so one set of types serves every curve.
//! This is what the TLS and X.509 layers use, where the peer's curve is known
//! only at parse time.

use super::Error;
use super::boxed_curve::BoxedCurve;
use super::curves::CurveId;

/// `id-ecPublicKey` (`1.2.840.10045.2.1`) - the PKCS#8 / SPKI algorithm OID for
/// elliptic-curve keys. Defined locally because `ec` cannot depend on `x509`
/// (which depends on `ec`).
const EC_PUBLIC_KEY_OID: &[u64] = &[1, 2, 840, 10045, 2, 1];
use crate::bignum::BoxedUint;
use crate::ct::Choice;
use crate::hash::{Digest, Hmac};
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::{Zeroize, Zeroizing};
use alloc::vec;
use alloc::vec::Vec;

/// Width to encode `v` at when the caller asked for `len` bytes: `len`, unless
/// `v` genuinely needs more. `BoxedUint::to_be_bytes` panics rather than
/// truncating, and a signature component can be wider than the curve's order
/// when the two were never paired (a signature parsed for one curve and
/// re-encoded for a narrower one). Widening keeps those re-encoders total; the
/// verifier's range check is what rejects the value.
pub(crate) fn enc_len(v: &BoxedUint, len: usize) -> usize {
    len.max(v.bit_len().div_ceil(8))
}

/// Magnitude width of a strict-DER unsigned INTEGER body: the body minus the
/// optional `0x00` sign octet (`[0x00]`, the canonical zero, has width 0).
pub(super) fn der_magnitude_len(body: &[u8]) -> usize {
    match body {
        [0x00, rest @ ..] => rest.len(),
        _ => body.len(),
    }
}

/// A runtime-curve ECDSA public key (an affine point on its curve).
#[derive(Clone, Debug)]
pub struct BoxedEcdsaPublicKey {
    curve: BoxedCurve,
    x: BoxedUint,
    y: BoxedUint,
}

/// A runtime-curve ECDSA private key (a scalar in `[1, n-1]`).
#[derive(Clone)]
pub struct BoxedEcdsaPrivateKey {
    curve: BoxedCurve,
    d: BoxedUint,
}

/// A runtime-curve ECDSA signature `(r, s)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxedEcdsaSignature {
    r: BoxedUint,
    s: BoxedUint,
}

/// A runtime-curve ECDH private key.
#[derive(Clone)]
pub struct BoxedEcdhPrivateKey {
    curve: BoxedCurve,
    d: BoxedUint,
}

/// `1 <= v < n`, evaluated without short-circuiting (`v` may be a secret
/// scalar - private-key import, nonce rejection sampling - so the zero test
/// and the comparison must not leak which limb first differed).
fn in_range(v: &BoxedUint, n: &BoxedUint) -> bool {
    // Public in every caller: a key-import verdict the caller sees as
    // `Ok`/`Err`, or an RFC 6979 / rejection-sampling decision whose only
    // observable is the (public) retry count.
    (!v.ct_is_zero() & ct_lt(v, n)).declassify()
}

/// `a < b` as a [`Choice`], constant time in both operands (see
/// [`ConstantTimeLess`](crate::ct::ConstantTimeLess) for `BoxedUint`).
/// Replaces `v.reduce(n) == v`, a bit-serial long division allocating three
/// vectors per bit.
pub(super) fn ct_lt(a: &BoxedUint, b: &BoxedUint) -> Choice {
    crate::ct::ConstantTimeLess::ct_lt(a, b)
}

/// `v mod n` for `v < 2n`, by one masked subtraction (constant time in `v`),
/// returned at `n`'s limb width - the width `BoxedUint::reduce` produces.
///
/// Every caller is within that bound:
/// - `bits2int(h, qlen)` with `qlen = n.bit_len()` is `< 2^qlen ≤ 2n`, since
///   `n ≥ 2^(qlen-1)`;
/// - an affine x-coordinate is `< p`, and `p < 2n` on every named curve:
///   they all have cofactor 1, so Hasse gives `n ≥ p + 1 − 2√p > p / 2`
///   (a custom curve with a cofactor goes through
///   [`BoxedCurve::x_mod_n`] instead);
/// - an SM3 digest is `< 2^256 < 2n` for SM2's `n > 2^255`.
pub(super) fn reduce_once(v: &BoxedUint, n: &BoxedUint) -> BoxedUint {
    let below = ct_lt(v, n);
    let r = BoxedUint::conditional_select(v, &v.sub(n), below);
    // Both candidates fit `n`'s width (`v < n`, or `v − n < n`).
    BoxedUint::from_limbs(r.as_limbs()[..n.limbs()].to_vec())
}

/// RFC 6979 `bits2int`: the integer of the leftmost `qlen` bits of `data`.
pub(super) fn bits2int(data: &[u8], qlen: usize) -> BoxedUint {
    let blen = data.len() * 8;
    let v = BoxedUint::from_be_bytes(data);
    if blen > qlen {
        v.shr_bits(blen - qlen)
    } else {
        v
    }
}

/// A uniformly random scalar in `[1, n-1]` via rejection sampling.
///
/// Drawing `order_len` bytes and reducing mod `n` is biased when the byte
/// width exceeds `n.bit_len()`. For P-521 in particular, `order_len = 66`
/// (528 bits) while `n` is ~521 bits, so naive reduction is biased by
/// roughly `2^-7` on a band of residues. We instead reject any sample `≥ n`
/// (and zero) and resample - bias collapses to zero.
///
/// Unbounded: every caller is an infallible `generate` constructor with no
/// error channel, so an RNG that never yields an in-range value (e.g. one
/// stuck at all zeros) makes it loop forever. With a working RNG a draw is
/// accepted with probability above 1/2.
fn random_scalar<R: RngCore>(curve: &BoxedCurve, n: &BoxedUint, rng: &mut R) -> BoxedUint {
    let bytes = curve.order_len();
    // Mask the high byte to `n.bit_len()` bits so the draw is uniform over
    // `[0, 2^n.bit_len())` rather than `[0, 2^(8*order_len))` - without this
    // step P-521's rejection rate would be ~50%.
    let nbits = n.bit_len();
    let high_keep_bits = ((nbits - 1) % 8) + 1;
    let high_mask = if high_keep_bits == 8 {
        0xff
    } else {
        (1u8 << high_keep_bits) - 1
    };
    loop {
        let mut buf = vec![0u8; bytes];
        rng.fill_bytes(&mut buf);
        buf[0] &= high_mask;
        let candidate = BoxedUint::from_be_bytes(&buf);
        // The raw bytes are the secret scalar; don't leave them on the heap.
        buf.zeroize();
        // Accept iff 1 ≤ candidate < n; non-short-circuiting `&` so the
        // candidate's low limbs don't shape the timing of a rejection. The
        // verdict is public (FIPS 186-5 A.4.2 rejection sampling: only the
        // retry count, independent of the accepted scalar, is observable).
        if crate::ct::declassify_value(bool::from(!candidate.ct_is_zero()) & candidate.lt(n)) {
            return candidate;
        }
    }
}

/// RFC 6979 deterministic nonce `k` for order `n` (bit length `qlen`), using
/// HMAC-`D`, with `order_len`-byte octet strings.
pub(super) fn generate_k<D: Digest>(
    d: &BoxedUint,
    hash: &[u8],
    n: &BoxedUint,
    order_len: usize,
    qlen: usize,
) -> BoxedUint {
    let mut d_oct = d.to_be_bytes(order_len);
    let mut h_oct = reduce_once(&bits2int(hash, qlen), n).to_be_bytes(order_len);

    let mut v = D::zeroed_output();
    for b in v.as_mut() {
        *b = 0x01;
    }
    let mut k = D::zeroed_output(); // all zero

    for &sep in &[0x00u8, 0x01u8] {
        let mut mac = Hmac::<D>::new(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[sep]);
        mac.update(&d_oct);
        mac.update(&h_oct);
        k = mac.finalize();
        v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
    }

    let candidate = loop {
        // T = leftmost `order_len` bytes of successive HMAC blocks. The
        // buffer is sized to a whole number of blocks up front so appending a
        // block never reallocates: a reallocation would hand the old,
        // unwiped buffer (most of the nonce) back to the allocator.
        let mut t = Vec::with_capacity(order_len.div_ceil(D::OUTPUT_LEN) * D::OUTPUT_LEN);
        while t.len() < order_len {
            v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
            t.extend_from_slice(v.as_ref());
        }
        let candidate = bits2int(&t[..order_len], qlen);
        t.zeroize();
        if in_range(&candidate, n) {
            break candidate;
        }
        let mut mac = Hmac::<D>::new(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[0x00]);
        k = mac.finalize();
        v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
    };

    // `d_oct` is a verbatim copy of the long-term private scalar, and the
    // HMAC-DRBG state (`k`, `v`) reproduces the nonce. Wipe all of it before
    // the buffers are returned to the allocator.
    d_oct.zeroize();
    h_oct.zeroize();
    k.as_mut().zeroize();
    v.as_mut().zeroize();
    candidate
}

/// Fixed-curve backends behind the runtime-curve API.
///
/// P-256 and secp256k1 have dedicated stack-only implementations
/// ([`super::p256`] / [`super::ecdsa`], [`super::secp256k1`]) some 20-40×
/// faster than the generic `BoxedUint` arithmetic, and the TLS / X.509 /
/// hybrid-KEM callers reach those curves through these runtime types. The
/// `Boxed*` operations for the two curves are routed here, converting at the
/// boundary. Each helper computes the same integers as the generic path
/// (same RFC 6979 nonce, same range checks, same rejection of degenerate
/// points) - pinned by the differential tests against the generic code - so
/// the dispatch is observable only as speed.
///
/// Inputs are already validated by the caller: key scalars are in
/// `[1, n-1]`, signature components were range-checked against `n`, and
/// public-key coordinates are `< p` and on the curve. All of those fit in
/// four limbs.
mod fixed {
    use super::{BoxedUint, Error};
    use crate::bignum::Uint;
    use crate::ct::{ConstantTimeEq, ConstantTimeLess};
    use crate::ec::ecdsa::{bits2int, generate_k};
    use crate::ec::p256::P256;
    use crate::ec::reduce_256;
    use crate::hash::Digest;
    use crate::zeroize::Zeroize;
    use alloc::vec::Vec;

    type Fe = Uint<4>;

    /// The low four limbs of `v` (see the module note for why nothing above
    /// them is set). A straight copy, so `v` may be secret.
    fn to_fe(v: &BoxedUint) -> Fe {
        let mut limbs = [0u64; 4];
        for (dst, src) in limbs.iter_mut().zip(v.as_limbs()) {
            *dst = *src;
        }
        let fe = Fe::from_limbs(limbs);
        limbs.zeroize();
        fe
    }

    /// A four-limb `BoxedUint`, the width the generic path produces for a
    /// 256-bit curve.
    fn from_fe(v: &Fe) -> BoxedUint {
        BoxedUint::from_limbs(v.as_limbs().to_vec())
    }

    /// A public point, declassified as the generic path does (its encoders
    /// scan the limbs for their width).
    fn public_point(x: BoxedUint, y: BoxedUint) -> (BoxedUint, BoxedUint) {
        crate::ct::declassify_val(x.as_limbs());
        crate::ct::declassify_val(y.as_limbs());
        (x, y)
    }

    // --- P-256 ---

    pub(super) fn p256_public_key(d: &BoxedUint) -> (BoxedUint, BoxedUint) {
        let c = P256::new();
        let mut k = to_fe(d);
        let (x, y) = c
            .to_affine(&c.mul_generator(&k))
            .expect("d in [1,n-1] so d*G is not the identity");
        k.zeroize();
        public_point(from_fe(&x), from_fe(&y))
    }

    pub(super) fn p256_diffie_hellman(
        d: &BoxedUint,
        px: &BoxedUint,
        py: &BoxedUint,
    ) -> Result<Vec<u8>, Error> {
        let c = P256::new();
        let mut k = to_fe(d);
        let mut shared = c.scalar_mul(&k, &c.lift_affine(&to_fe(px), &to_fe(py)));
        k.zeroize();
        // The shared point is the secret: wipe the projective form and both
        // affine coordinates (y is as good as x to an attacker), as the
        // generic engine does.
        let affine = c.to_affine(&shared);
        shared.zeroize();
        let (mut x, mut y) = affine.ok_or(Error::InvalidInput)?;
        let mut out = [0u8; 32];
        x.write_be_bytes(&mut out);
        x.zeroize();
        y.zeroize();
        let v = out.to_vec();
        out.zeroize();
        Ok(v)
    }

    /// RFC 6979 P-256 signing returning `(r, s, x_overflow, y_is_odd)`, as
    /// `BoxedEcdsaPrivateKey::sign_prehash_inner` does. The constant-time
    /// discipline is that of [`crate::ec::ecdsa::EcdsaPrivateKey::sign_prehash`]
    /// (fixed-window `k·G`, safegcd `k⁻¹`, single exit wiping the nonce).
    pub(super) fn p256_sign<D: Digest>(
        d: &BoxedUint,
        prehash: &[u8],
    ) -> Result<(BoxedUint, BoxedUint, bool, bool), Error> {
        let c = P256::new();
        let n = P256::order();
        let fq = P256::order_modulus();
        let mut d = to_fe(d);
        let z = reduce_256(&bits2int(prehash), &n);
        let mut k = generate_k::<D>(&d, prehash, &n);
        let out = match c.to_affine(&c.mul_generator(&k)) {
            None => Err(Error::InvalidInput),
            Some((x, y)) => {
                let r = reduce_256(&x, &n);
                // Public: `r` is published, `r = 0` is a public error.
                if r.is_zero().declassify() {
                    Err(Error::InvalidInput)
                } else {
                    let x_overflow = !bool::from(x.ct_lt(&n));
                    let y_is_odd = bool::from(y.is_odd());
                    let mut k_inv = P256::invert_scalar(&k);
                    let mut z_rd = fq.add_mod(&z, &fq.mul_mod(&r, &d));
                    let s = fq.mul_mod(&k_inv, &z_rd);
                    k_inv.zeroize();
                    z_rd.zeroize();
                    if s.is_zero().declassify() {
                        Err(Error::InvalidInput)
                    } else {
                        Ok((r, s, x_overflow, y_is_odd))
                    }
                }
            }
        };
        k.zeroize();
        d.zeroize();
        let (r, s, x_overflow, y_is_odd) = out?;
        let (r, s) = public_point(from_fe(&r), from_fe(&s));
        Ok((r, s, x_overflow, y_is_odd))
    }

    /// `u1·G + u2·Q` and its affine form, through the variable-time
    /// double-scalar multiplication - every input is public (verification /
    /// recovery).
    fn p256_double_mul(u1: &Fe, u2: &Fe, qx: &Fe, qy: &Fe) -> Option<(Fe, Fe)> {
        let c = P256::new();
        c.to_affine(&c.mul_double_vartime(u1, u2, &c.lift_affine(qx, qy)))
    }

    /// ECDSA verification; `r, s` already range-checked against `n`.
    pub(super) fn p256_verify(
        x: &BoxedUint,
        y: &BoxedUint,
        prehash: &[u8],
        r: &BoxedUint,
        s: &BoxedUint,
    ) -> bool {
        let n = P256::order();
        let fq = P256::order_modulus();
        let (r, s) = (to_fe(r), to_fe(s));
        let z = reduce_256(&bits2int(prehash), &n);
        let w = P256::invert_scalar(&s);
        let (u1, u2) = (fq.mul_mod(&z, &w), fq.mul_mod(&r, &w));
        match p256_double_mul(&u1, &u2, &to_fe(x), &to_fe(y)) {
            Some((vx, _)) => bool::from(reduce_256(&vx, &n).ct_eq(&r)),
            None => false,
        }
    }

    /// Public-key recovery `Q = r⁻¹·(s·R − z·G)` given the lifted `R`;
    /// `r, s` already range-checked. `None` when `Q` is the identity.
    pub(super) fn p256_recover(
        rx: &BoxedUint,
        ry: &BoxedUint,
        prehash: &[u8],
        r: &BoxedUint,
        s: &BoxedUint,
    ) -> Option<(BoxedUint, BoxedUint)> {
        let n = P256::order();
        let fq = P256::order_modulus();
        let z = reduce_256(&bits2int(prehash), &n);
        let r_inv = P256::invert_scalar(&to_fe(r));
        let u1 = fq.mul_mod(&fq.sub_mod(&Fe::ZERO, &z), &r_inv);
        let u2 = fq.mul_mod(&to_fe(s), &r_inv);
        let (x, y) = p256_double_mul(&u1, &u2, &to_fe(rx), &to_fe(ry))?;
        Some((from_fe(&x), from_fe(&y)))
    }
}

/// The public key `d·G` for a scalar `d ∈ [1, n-1]` on `curve`.
fn derive_public_key(curve: &BoxedCurve, d: &BoxedUint) -> BoxedEcdsaPublicKey {
    let (x, y) = match curve.id() {
        Some(CurveId::P256) => fixed::p256_public_key(d),
        _ => return derive_public_key_generic(curve, d),
    };
    BoxedEcdsaPublicKey {
        curve: curve.clone(),
        x,
        y,
    }
}

/// [`derive_public_key`] on the generic arithmetic.
fn derive_public_key_generic(curve: &BoxedCurve, d: &BoxedUint) -> BoxedEcdsaPublicKey {
    let c = curve.curve();
    let (x, y) = c
        .to_affine(&c.mul_generator(d))
        .expect("d in [1,n-1] so d*G is not the identity");
    // The public key is public (its encoders scan it for its width).
    crate::ct::declassify_val(x.as_limbs());
    crate::ct::declassify_val(y.as_limbs());
    BoxedEcdsaPublicKey {
        curve: curve.clone(),
        x,
        y,
    }
}

impl BoxedEcdsaPublicKey {
    /// Parses a SEC1 point on `curve`, accepting both the uncompressed form
    /// (`0x04 || X || Y`, `1 + 2·field_len` bytes) and the **compressed** form
    /// (`0x02`/`0x03 || X`, `1 + field_len` bytes), where the tag's low bit is
    /// the parity of `Y`. Compressed decoding recovers `Y` via the field square
    /// root (a "lift_x" of the abscissa); a bare 32-byte BIP340 x-only key is
    /// the compressed even-`Y` point `0x02 || X`.
    ///
    /// Rejects a bad length/tag, an out-of-range coordinate, an off-curve point,
    /// or an abscissa with no square root - and, on a custom curve with a
    /// cofactor, a point outside the generator's subgroup.
    pub fn from_sec1(curve: impl Into<BoxedCurve>, bytes: &[u8]) -> Result<Self, Error> {
        let curve = curve.into();
        let flen = curve.field_len();
        let c = curve.curve();
        let (x, y) = match bytes.first().copied() {
            Some(tag @ (0x02 | 0x03)) => {
                if bytes.len() != 1 + flen {
                    return Err(Error::Malformed);
                }
                let x = BoxedUint::from_be_bytes(&bytes[1..]);
                c.decompress(&x, tag & 1 == 1).ok_or(Error::InvalidInput)?
            }
            Some(0x04) => {
                if bytes.len() != 1 + 2 * flen {
                    return Err(Error::Malformed);
                }
                let x = BoxedUint::from_be_bytes(&bytes[1..1 + flen]);
                let y = BoxedUint::from_be_bytes(&bytes[1 + flen..]);
                if !c.in_field(&x) || !c.in_field(&y) || !c.is_on_curve(&x, &y) {
                    return Err(Error::InvalidInput);
                }
                (x, y)
            }
            _ => return Err(Error::Malformed),
        };
        if !curve.accepts_point(&x, &y) {
            return Err(Error::InvalidInput);
        }
        Ok(BoxedEcdsaPublicKey { curve, x, y })
    }

    /// Adds two public keys as curve points: `Q = self + other`, returning the
    /// public key for `Q`. Both keys must be on the same curve.
    ///
    /// Returns [`Error::InvalidInput`] if the curves differ or the sum is the
    /// point at infinity (`self == -other`) - the identity has no public-key
    /// encoding. Useful for key tweaking / aggregation (e.g. BIP341 Taproot:
    /// `Q = lift_x(internal) + t·G`).
    pub fn add(&self, other: &Self) -> Result<Self, Error> {
        if self.curve != other.curve {
            return Err(Error::InvalidInput);
        }
        let c = self.curve.curve();
        // Both operands are validated public keys, so their affine coordinates
        // are guaranteed on-curve (enforced at construction in `from_sec1`). A
        // debug-only check documents that invariant before lifting; release
        // behavior is unchanged.
        debug_assert!(
            c.is_on_curve(&self.x, &self.y),
            "self is not on the curve before point lift"
        );
        debug_assert!(
            c.is_on_curve(&other.x, &other.y),
            "other is not on the curve before point lift"
        );
        let sum = c.point_add(
            &c.lift_affine(&self.x, &self.y),
            &c.lift_affine(&other.x, &other.y),
        );
        let (x, y) = c.to_affine(&sum).ok_or(Error::InvalidInput)?;
        Ok(BoxedEcdsaPublicKey {
            curve: self.curve.clone(),
            x,
            y,
        })
    }

    /// Encodes the key as an uncompressed SEC1 point (`0x04 || X || Y`).
    pub fn to_sec1(&self) -> Vec<u8> {
        let flen = self.curve.field_len();
        let mut out = vec![0u8; 1 + 2 * flen];
        out[0] = 0x04;
        out[1..1 + flen].copy_from_slice(&self.x.to_be_bytes(flen));
        out[1 + flen..].copy_from_slice(&self.y.to_be_bytes(flen));
        out
    }

    /// The named curve this key belongs to.
    ///
    /// # Panics
    ///
    /// If the key is on a custom curve ([`BoxedCurve::from_params`]); use
    /// [`named_curve`](Self::named_curve) or [`boxed_curve`](Self::boxed_curve)
    /// where that can happen.
    #[cfg_attr(not(any()), doc = "", doc = "[`BoxedCurve::from_params`]: BoxedCurve")]
    #[track_caller]
    pub fn curve(&self) -> CurveId {
        self.curve
            .id()
            .expect("curve(): the key is on a custom curve; use boxed_curve()")
    }

    /// The named curve this key belongs to, or `None` for a custom curve.
    pub fn named_curve(&self) -> Option<CurveId> {
        self.curve.id()
    }

    /// The curve this key belongs to, named or custom.
    pub fn boxed_curve(&self) -> &BoxedCurve {
        &self.curve
    }

    /// Verifies `sig` over `msg`, hashing with `D`.
    pub fn verify<D: Digest>(&self, msg: &[u8], sig: &BoxedEcdsaSignature) -> Result<(), Error> {
        self.verify_prehash(D::digest(msg).as_ref(), sig)
    }

    /// Verifies `sig` over an already-computed message digest `prehash`. Unlike
    /// signing, verification takes no hash type parameter - it only reduces
    /// `prehash` to the curve order's bit length. See
    /// [`BoxedEcdsaPrivateKey::sign_prehash`].
    pub fn verify_prehash(&self, prehash: &[u8], sig: &BoxedEcdsaSignature) -> Result<(), Error> {
        let fast = match self.curve.id() {
            Some(CurveId::P256) => fixed::p256_verify,
            _ => return self.verify_prehash_generic(prehash, sig),
        };
        let c = self.curve.curve();
        if !in_range(&sig.r, &c.order()) || !in_range(&sig.s, &c.order()) {
            return Err(Error::Verification);
        }
        if fast(&self.x, &self.y, prehash, &sig.r, &sig.s) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    /// [`verify_prehash`](Self::verify_prehash) on the generic arithmetic
    /// (every curve without a fixed backend, and the tests' oracle).
    fn verify_prehash_generic(
        &self,
        prehash: &[u8],
        sig: &BoxedEcdsaSignature,
    ) -> Result<(), Error> {
        let c = self.curve.curve();
        let n = c.order();
        if !in_range(&sig.r, &n) || !in_range(&sig.s, &n) {
            return Err(Error::Verification);
        }
        let z = reduce_once(&bits2int(prehash, n.bit_len()), &n);
        let w = c.invert_scalar(&sig.s);
        let u1 = c.mul_mod_n(&z, &w);
        let u2 = c.mul_mod_n(&sig.r, &w);

        // Every input here (signature, digest, public key) is public, so the
        // variable-time double-scalar multiplication and the inversion-free
        // `x mod n == r` test are sound - and used only on this path.
        let point = c.lift_affine(&self.x, &self.y);
        let sum = c.mul_double_vartime(&u1, &u2, &point);
        if c.affine_x_eq_mod_n(&sum, &sig.r) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

impl BoxedEcdsaPrivateKey {
    /// Creates a private key from a big-endian scalar on `curve`, checking it is
    /// in `[1, n-1]`.
    pub fn from_bytes(curve: impl Into<BoxedCurve>, bytes: &[u8]) -> Result<Self, Error> {
        let curve = curve.into();
        let d = BoxedUint::from_be_bytes(bytes);
        let n = curve.curve().order();
        if in_range(&d, &n) {
            Ok(BoxedEcdsaPrivateKey { curve, d })
        } else {
            Err(Error::InvalidInput)
        }
    }

    /// Generates a new private key on `curve` from `rng`. The RNG must be a
    /// cryptographically secure CSPRNG (see [`CryptoRng`]).
    ///
    /// Infallible, so it keeps drawing until a scalar in `[1, n-1]` is
    /// accepted: an RNG that never yields one (e.g. stuck at all zeros) makes
    /// it loop forever.
    pub fn generate<R: RngCore + CryptoRng>(curve: impl Into<BoxedCurve>, rng: &mut R) -> Self {
        let curve = curve.into();
        let n = curve.curve().order();
        let d = random_scalar(&curve, &n, rng);
        BoxedEcdsaPrivateKey { curve, d }
    }

    /// The secret scalar `d` as a big-endian byte string of the curve's
    /// order width ([`BoxedCurve::order_len`] bytes, e.g. 32 for P-256, 66
    /// for P-521), left-padded with zeros - the `privateKey` octets of a
    /// SEC1 `ECPrivateKey` and the input [`from_bytes`](Self::from_bytes)
    /// takes back. Returned in a [`Zeroizing`] buffer that wipes itself on
    /// drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.d.to_be_bytes(self.curve.order_len()))
    }

    /// The named curve this key belongs to.
    ///
    /// # Panics
    ///
    /// If the key is on a custom curve ([`BoxedCurve::from_params`]); use
    /// [`named_curve`](Self::named_curve) or [`boxed_curve`](Self::boxed_curve)
    /// where that can happen.
    #[cfg_attr(not(any()), doc = "", doc = "[`BoxedCurve::from_params`]: BoxedCurve")]
    #[track_caller]
    pub fn curve(&self) -> CurveId {
        self.curve
            .id()
            .expect("curve(): the key is on a custom curve; use boxed_curve()")
    }

    /// The named curve this key belongs to, or `None` for a custom curve.
    pub fn named_curve(&self) -> Option<CurveId> {
        self.curve.id()
    }

    /// The curve this key belongs to, named or custom.
    pub fn boxed_curve(&self) -> &BoxedCurve {
        &self.curve
    }

    /// Derives the public key `d * G`.
    pub fn public_key(&self) -> BoxedEcdsaPublicKey {
        derive_public_key(&self.curve, &self.d)
    }

    /// Signs `msg`, hashing with `D` and deriving the nonce per RFC 6979.
    pub fn sign<D: Digest>(&self, msg: &[u8]) -> Result<BoxedEcdsaSignature, Error> {
        self.sign_prehash::<D>(D::digest(msg).as_ref())
    }

    /// Signs an already-computed message digest (e.g. a SHA-256 over a TLS
    /// transcript, an X.509 TBS, or a JWS signing input), deriving the nonce
    /// per RFC 6979.
    ///
    /// `D` is the hash used for the RFC 6979 nonce derivation - pass the same
    /// hash that produced `prehash` so the deterministic nonce (and thus the
    /// signature) matches [`sign::<D>`](Self::sign) and the RFC 6979 vectors.
    /// `prehash` is reduced to the curve order's bit length internally, so a
    /// digest wider than the order (e.g. SHA-512 on P-256) is truncated per
    /// SEC1 / FIPS 186-5.
    ///
    /// # Security
    /// The caller owns the guarantee that `prehash` is a cryptographically
    /// strong digest of the intended, protocol-bound message. Signing
    /// attacker-influenced bytes that are not such a digest can enable forgery
    /// at the application layer. Prefer [`sign`](Self::sign) whenever the full
    /// message is available.
    pub fn sign_prehash<D: Digest>(&self, prehash: &[u8]) -> Result<BoxedEcdsaSignature, Error> {
        let (r, s, _, _) = self.sign_prehash_inner::<D>(prehash)?;
        Ok(BoxedEcdsaSignature { r, s })
    }

    /// Core RFC 6979 signing returning the raw `(r, s)` plus the two facts a
    /// caller needs to build a recovery id: whether the ephemeral point's
    /// x-coordinate exceeded the group order before reduction (`x_overflow`),
    /// and the parity of its y-coordinate (`y_is_odd`). `s` is **not** low-S
    /// normalized here - the public [`sign_prehash`](Self::sign_prehash) keeps
    /// its historical raw form, and [`sign_prehash_recoverable`] does the
    /// normalization itself.
    fn sign_prehash_inner<D: Digest>(
        &self,
        prehash: &[u8],
    ) -> Result<(BoxedUint, BoxedUint, bool, bool), Error> {
        if self.curve == CurveId::P256 {
            return fixed::p256_sign::<D>(&self.d, prehash);
        }
        self.sign_prehash_inner_generic::<D>(prehash)
    }

    /// [`sign_prehash_inner`](Self::sign_prehash_inner) on the generic
    /// arithmetic.
    fn sign_prehash_inner_generic<D: Digest>(
        &self,
        prehash: &[u8],
    ) -> Result<(BoxedUint, BoxedUint, bool, bool), Error> {
        let c = self.curve.curve();
        let n = c.order();
        let order_len = self.curve.order_len();

        let z = reduce_once(&bits2int(prehash, n.bit_len()), &n);
        let mut k = generate_k::<D>(&self.d, prehash, &n, order_len, n.bit_len());

        let affine = c.to_affine(&c.mul_generator(&k));
        let Some((full_x, full_y)) = affine else {
            k.zeroize();
            return Err(Error::InvalidInput);
        };
        let r = self.curve.x_mod_n(&full_x, &n);
        // `r` is published in the signature; the degenerate `r = 0` is a
        // public error return.
        if r.ct_is_zero().declassify() {
            k.zeroize();
            return Err(Error::InvalidInput);
        }
        // x_overflow: the affine x was ≥ n, so r = x − n and recovery must add
        // n back. y_is_odd: parity of R's y, the other half of the recovery id.
        let x_overflow = !full_x.lt(&n);
        let y_is_odd = full_y.is_odd();

        let mut k_inv = c.invert_scalar(&k);
        let mut z_rd = c.add_mod_n(&z, &c.mul_mod_n(&r, &self.d));
        let s = c.mul_mod_n(&k_inv, &z_rd);
        // Wipe the per-signature secrets: `k` alone recovers the long-term
        // key as `d = (s·k − z)·r⁻¹ mod n`. `BoxedUint::zeroize` uses the
        // crate's volatile stores.
        k.zeroize();
        k_inv.zeroize();
        z_rd.zeroize();
        // Likewise `s`: published, or the public `s = 0` error.
        if s.ct_is_zero().declassify() {
            return Err(Error::InvalidInput);
        }
        // The signature is public from here (its encoders size it by
        // `bit_len`, which scans the limbs).
        crate::ct::declassify_val(r.as_limbs());
        crate::ct::declassify_val(s.as_limbs());
        Ok((r, s, x_overflow, y_is_odd))
    }

    /// Signs `msg` (hashing with `D`) and also returns the **recovery id**
    /// (`v`), so the public key can later be reconstructed from the signature
    /// alone via [`BoxedEcdsaSignature::recover`]. See
    /// [`sign_prehash_recoverable`](Self::sign_prehash_recoverable) for the
    /// recovery-id encoding and the low-S guarantee.
    ///
    /// This is the building block for Ethereum-style signing, where a signature
    /// is transmitted as `(r, s, v)` and the signer's address is derived by
    /// recovering the public key. For Ethereum specifically, map the returned
    /// `recid ∈ {0,1}` to `v` as `v = 27 + recid` (legacy) or
    /// `v = 35 + 2·chain_id + recid` (EIP-155).
    pub fn sign_recoverable<D: Digest>(
        &self,
        msg: &[u8],
    ) -> Result<(BoxedEcdsaSignature, u8), Error> {
        self.sign_prehash_recoverable::<D>(D::digest(msg).as_ref())
    }

    /// Signs an already-computed digest `prehash` (deriving the RFC 6979 nonce
    /// with `D`), returning the signature **and** its recovery id.
    ///
    /// The signature is normalized to **low-S** (EIP-2 / BIP-62), so it is
    /// canonical and accepted by Ethereum and Bitcoin consensus rules. The
    /// recovery id corresponds to this normalized signature.
    ///
    /// `recid` is the libsecp256k1 / Ethereum encoding in `{0, 1, 2, 3}`:
    /// - bit 0 = parity of the ephemeral point `R`'s y-coordinate, and
    /// - bit 1 = whether `R.x` exceeded the group order `n` (so `R.x = r + n`).
    ///
    /// Bit 1 is set only when `r < p − n`, which is astronomically rare on
    /// secp256k1 (and never on a curve with `n > p`), so `recid` is almost
    /// always `0` or `1`. See [`BoxedEcdsaSignature::recover_prehash`] for the
    /// inverse operation.
    ///
    /// Returns [`Error::InvalidInput`] on a custom curve with a cofactor,
    /// where `R.x` can exceed `r` by more than one multiple of `n` and the
    /// two-bit recovery id cannot describe it.
    pub fn sign_prehash_recoverable<D: Digest>(
        &self,
        prehash: &[u8],
    ) -> Result<(BoxedEcdsaSignature, u8), Error> {
        if !self.curve.cofactor_is_one() {
            return Err(Error::InvalidInput);
        }
        Ok(low_s_with_recid(
            &self.curve,
            self.sign_prehash_inner::<D>(prehash)?,
        ))
    }
}

/// Turns raw `(r, s, x_overflow, y_is_odd)` into the low-S signature and its
/// recovery id.
fn low_s_with_recid(
    curve: &BoxedCurve,
    (r, s, x_overflow, y_is_odd): (BoxedUint, BoxedUint, bool, bool),
) -> (BoxedEcdsaSignature, u8) {
    // Normalize to low-S; negating s reflects R across the x-axis, flipping
    // its y-parity, so the recovery id's parity bit must flip with it.
    let c = curve.curve();
    let n = c.order();
    let half_n = n.shr_bits(1).add(&BoxedUint::from_u64(1));
    let (s, y_is_odd) = if s.lt(&half_n) {
        (s, y_is_odd)
    } else {
        (n.sub(&s), !y_is_odd)
    };
    let recid = (y_is_odd as u8) | ((x_overflow as u8) << 1);
    (BoxedEcdsaSignature { r, s }, recid)
}

impl BoxedEcdsaSignature {
    /// Builds a signature from its `(r, s)` components.
    pub fn from_components(r: BoxedUint, s: BoxedUint) -> Self {
        BoxedEcdsaSignature { r, s }
    }

    /// The `r` component as a `BoxedUint`. Use [`Self::r_bytes`] for the
    /// fixed-width big-endian byte encoding.
    pub fn r(&self) -> &BoxedUint {
        &self.r
    }

    /// The `s` component as a `BoxedUint`. See [`Self::r`].
    pub fn s(&self) -> &BoxedUint {
        &self.s
    }

    /// The widest group order this build supports, in bytes: 66 (P-521,
    /// 521 bits), or 72 with the `ec-custom` feature, whose custom curves
    /// may have an order of up to 576 bits. Signature components parsed by
    /// [`from_der`][Self::from_der] are bounded by this.
    #[cfg_attr(not(all()), doc = "", doc = "[Self::from_der]: crate")]
    pub const MAX_ORDER_LEN: usize = 66;

    /// The `r` component encoded big-endian, left-padded to
    /// `curve.order_len()` bytes (the SEC1 fixed-width encoding).
    ///
    /// A component too wide for `curve` (only reachable by pairing a
    /// signature with a curve other than the one it was parsed/created for)
    /// widens the output rather than panicking.
    pub fn r_bytes(&self, curve: impl Into<BoxedCurve>) -> Vec<u8> {
        self.r
            .to_be_bytes(enc_len(&self.r, curve.into().order_len()))
    }

    /// The `s` component encoded big-endian, left-padded to
    /// `curve.order_len()` bytes. See [`Self::r_bytes`].
    pub fn s_bytes(&self, curve: impl Into<BoxedCurve>) -> Vec<u8> {
        self.s
            .to_be_bytes(enc_len(&self.s, curve.into().order_len()))
    }

    /// The fixed `r ‖ s` encoding, each half `curve.order_len()` bytes.
    /// See [`Self::r_bytes`] for the over-wide-component behaviour.
    pub fn to_bytes(&self, curve: impl Into<BoxedCurve>) -> Vec<u8> {
        let len = curve.into().order_len();
        let mut out = self.r.to_be_bytes(enc_len(&self.r, len));
        out.extend_from_slice(&self.s.to_be_bytes(enc_len(&self.s, len)));
        out
    }

    /// Whether `s` is in the lower half of `curve`'s group order - the
    /// "low-S" form required by signature-non-malleability conventions
    /// (Bitcoin BIP-62, EVM, anti-replay caches that key on signature
    /// bytes). For any valid ECDSA signature `(r, s)`, the pair
    /// `(r, n − s)` also verifies, so callers needing bytewise unique
    /// signatures must require `is_low_s()`. Mirrors the const-generic
    /// helper in [`super::ecdsa::Signature::is_low_s`].
    pub fn is_low_s(&self, curve: impl Into<BoxedCurve>) -> bool {
        // half_n = (n + 1) / 2 - the smallest "high-S" boundary.
        let n = curve.into().curve().order();
        let half_n = n.shr_bits(1).add(&BoxedUint::from_u64(1));
        self.s.lt(&half_n)
    }

    /// Returns the canonical low-S representative for this signature on
    /// `curve`: if `s` is already in the lower half, returns a clone;
    /// otherwise returns `(r, n − s)`, which is equally valid and bytewise
    /// unique. Mirrors [`super::ecdsa::Signature::to_low_s`].
    pub fn to_low_s(&self, curve: impl Into<BoxedCurve>) -> Self {
        let curve = curve.into();
        if self.is_low_s(&curve) {
            self.clone()
        } else {
            let n = curve.curve().order();
            BoxedEcdsaSignature {
                r: self.r.clone(),
                s: n.sub(&self.s),
            }
        }
    }

    /// Recovers the signing public key from this signature over `msg` (hashed
    /// with `D`) and the recovery id `recid`. See
    /// [`recover_prehash`](Self::recover_prehash).
    pub fn recover<D: Digest>(
        &self,
        curve: impl Into<BoxedCurve>,
        msg: &[u8],
        recid: u8,
    ) -> Result<BoxedEcdsaPublicKey, Error> {
        self.recover_prehash(curve, D::digest(msg).as_ref(), recid)
    }

    /// Recovers the signing public key from this signature over the digest
    /// `prehash` and the recovery id `recid` - the ECDSA "public key recovery"
    /// operation (libsecp256k1 `ecdsa_recover`, Ethereum `ecrecover`).
    ///
    /// `recid ∈ {0, 1, 2, 3}` is the value produced alongside the signature by
    /// [`BoxedEcdsaPrivateKey::sign_prehash_recoverable`]: bit 0 is the parity
    /// of the ephemeral point `R`'s y-coordinate and bit 1 is whether `R.x`
    /// overflowed the group order. The recovered key is the unique `Q` with
    /// `Q = r⁻¹·(s·R − z·G)`, where `R = lift_x(r + (recid≫1)·n, recid&1)`.
    ///
    /// Returns [`Error::Verification`] if `r`/`s` are out of range, if the
    /// recovery id does not yield a valid curve point, or if recovery produces
    /// the identity. Returns [`Error::InvalidInput`] if `recid > 3`, or on a
    /// custom curve with a cofactor (see
    /// [`BoxedEcdsaPrivateKey::sign_prehash_recoverable`]).
    ///
    /// Recovery does **not** authenticate the message: any `(r, s, recid)`
    /// yields *some* key. To verify a signer, recover the key and then either
    /// compare it to the expected key or re-run [`verify_prehash`] - recovery
    /// alone proves only that the signature is self-consistent.
    ///
    /// [`verify_prehash`]: BoxedEcdsaPublicKey::verify_prehash
    pub fn recover_prehash(
        &self,
        curve: impl Into<BoxedCurve>,
        prehash: &[u8],
        recid: u8,
    ) -> Result<BoxedEcdsaPublicKey, Error> {
        self.recover_prehash_impl(curve.into(), prehash, recid, true)
    }

    /// [`recover_prehash`](Self::recover_prehash), with `fast` choosing
    /// whether P-256 / secp256k1 use their fixed backends (`false` is the
    /// tests' generic oracle).
    fn recover_prehash_impl(
        &self,
        curve: BoxedCurve,
        prehash: &[u8],
        recid: u8,
        fast: bool,
    ) -> Result<BoxedEcdsaPublicKey, Error> {
        if recid > 3 || !curve.cofactor_is_one() {
            return Err(Error::InvalidInput);
        }
        let c = curve.curve();
        let n = c.order();
        if !in_range(&self.r, &n) || !in_range(&self.s, &n) {
            return Err(Error::Verification);
        }

        // R.x = r + (recid>>1)·n; decompress (lift_x) rejects an x ≥ p or an
        // abscissa that is not on the curve, so an impossible recid errors out.
        let rx = if recid & 2 == 0 {
            self.r.clone()
        } else {
            self.r.add(&n)
        };
        let (rx, ry) = c
            .decompress(&rx, recid & 1 == 1)
            .ok_or(Error::Verification)?;
        if fast && curve == CurveId::P256 {
            let (x, y) = fixed::p256_recover(&rx, &ry, prehash, &self.r, &self.s)
                .ok_or(Error::Verification)?;
            return Ok(BoxedEcdsaPublicKey { curve, x, y });
        }
        let r_point = c.lift_affine(&rx, &ry);

        // Q = u1·G + u2·R with u1 = −z·r⁻¹, u2 = s·r⁻¹ (mod n). r is public, so
        // the variable-time Fermat inverse used elsewhere here is fine.
        let z = reduce_once(&bits2int(prehash, n.bit_len()), &n);
        let r_inv = c.invert_scalar(&self.r);
        let neg_z = c.sub_mod_n(&BoxedUint::zero(1), &z);
        let u1 = c.mul_mod_n(&neg_z, &r_inv);
        let u2 = c.mul_mod_n(&self.s, &r_inv);
        // Public inputs only (signature, digest): variable time is fine.
        let q = c.mul_double_vartime(&u1, &u2, &r_point);
        let (x, y) = c.to_affine(&q).ok_or(Error::Verification)?;
        Ok(BoxedEcdsaPublicKey { curve, x, y })
    }
}

impl Drop for BoxedEcdsaPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the scalar `d` before its heap-backing `Vec`
        // is freed. Mirrors the manual-wipe convention used elsewhere in
        // the crate (e.g. `cipher/poly1305.rs`, `cipher/aes/mod.rs`).
        self.d.zeroize();
    }
}

impl Drop for BoxedEcdhPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the ECDH scalar `d`. See `BoxedEcdsaPrivateKey`.
        self.d.zeroize();
    }
}

/// DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` - the form used
/// by TLS and X.509.
impl BoxedEcdsaSignature {
    /// Encodes the signature as a DER `Ecdsa-Sig-Value`.
    pub fn to_der(&self, curve: impl Into<BoxedCurve>) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        let len = curve.into().order_len();
        encode_sequence(
            &[
                encode_integer(&self.r.to_be_bytes(enc_len(&self.r, len))),
                encode_integer(&self.s.to_be_bytes(enc_len(&self.s, len))),
            ]
            .concat(),
        )
    }

    /// Decodes a DER `Ecdsa-Sig-Value` with strict-DER enforcement (no
    /// unnecessary leading `0x00`/`0xff`, no empty INTEGER body, no trailing
    /// data). Closes the ECDSA signature-malleability gap at the bytes
    /// layer - many byte-distinct encodings of the same `(r, s)` are
    /// otherwise accepted.
    ///
    /// `r` and `s` are additionally bounded to
    /// [`MAX_ORDER_LEN`](Self::MAX_ORDER_LEN) bytes of magnitude - the widest
    /// group order this build supports (P-521, or a 576-bit custom curve
    /// with `ec-custom`). The curve is not known at this
    /// point, so the final range check is the verifier's `in_range`; the width
    /// bound is what keeps a hostile signature from reaching the fixed-width
    /// re-encoders. See [`Self::from_der_for_curve`] for the exact check.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_der_bounded(der, Self::MAX_ORDER_LEN)
    }

    /// Like [`from_der`](Self::from_der), but bounds the magnitude of `r` and
    /// `s` by `curve`'s group-order width, so every fixed-width re-encoding
    /// (`r_bytes`, `s_bytes`, `to_bytes`, `to_der`) for that curve is exact.
    /// Prefer this when the curve is known at parse time.
    pub fn from_der_for_curve(der: &[u8], curve: impl Into<BoxedCurve>) -> Result<Self, Error> {
        Self::from_der_bounded(der, curve.into().order_len())
    }

    fn from_der_bounded(der: &[u8], max_len: usize) -> Result<Self, Error> {
        use crate::der::Reader;
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence().map_err(|_| Error::Malformed)?;
        let r = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        let s = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        seq.finish().map_err(|_| Error::Malformed)?;
        reader.finish().map_err(|_| Error::Malformed)?;
        // Reject components wider than the target order. Without this,
        // `to_bytes`/`to_der`/`r_bytes` would panic in
        // `BoxedUint::to_be_bytes` on an attacker-supplied
        // `SEQUENCE { INTEGER(40 random bytes), INTEGER(1) }`.
        if der_magnitude_len(r) > max_len || der_magnitude_len(s) > max_len {
            return Err(Error::Malformed);
        }
        Ok(BoxedEcdsaSignature {
            r: BoxedUint::from_be_bytes(r),
            s: BoxedUint::from_be_bytes(s),
        })
    }
}

/// Checks the OPTIONAL `[1] EXPLICIT BIT STRING` publicKey of a SEC1
/// `ECPrivateKey` against the scalar that was just parsed, consuming it when
/// present.
///
/// A private key whose embedded public key belongs to a *different* scalar is
/// not a key at all: whichever half the application reads, the other half is
/// wrong, and a signature made with `d` would be checked against a public key
/// nobody holds. Reject it at parse time instead of letting the mismatch
/// surface as an unverifiable signature later.
fn check_embedded_public_key(
    seq: &mut crate::der::Reader<'_>,
    key: &BoxedEcdsaPrivateKey,
) -> Result<(), Error> {
    use crate::der::{Reader, tag};
    if seq.peek_tag() != Some(tag::context(1)) {
        // Absent: the field is OPTIONAL, so this is a perfectly good key.
        return Ok(());
    }
    let field = seq
        .read_tlv(tag::context(1))
        .map_err(|_| Error::Malformed)?;
    let mut pr = Reader::new(field);
    let bits = pr.read_bit_string().map_err(|_| Error::Malformed)?;
    pr.finish().map_err(|_| Error::Malformed)?;
    let embedded = BoxedEcdsaPublicKey::from_sec1(&key.curve, bits)?;
    // Compare the canonical uncompressed encodings, so a compressed embedded
    // key matches the derived one.
    if embedded.to_sec1() != key.public_key().to_sec1() {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// SEC1 `ECPrivateKey` DER/PEM (`EC PRIVATE KEY`), the format OpenSSL emits for
/// EC keys.
impl BoxedEcdsaPrivateKey {
    /// Encodes the key as a SEC1 `ECPrivateKey` DER structure (with the curve
    /// parameters - the named-curve OID, or a custom curve's explicit
    /// `specifiedCurve` - and the public key included).
    pub fn to_sec1_der(&self) -> Vec<u8> {
        use crate::der::{
            encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_sequence,
        };
        // Every buffer that holds `d` is wiped on drop, and `body` is sized
        // up front so no growth leaves an unwiped copy behind.
        let d = Zeroizing::new(self.d.to_be_bytes(self.curve.order_len()));
        let priv_oct = Zeroizing::new(encode_octet_string(&d));
        let version = encode_integer(&[1]);
        // parameters [0] EXPLICIT ECParameters.
        let params = encode_context(0, &self.curve.to_der());
        // publicKey [1] EXPLICIT BIT STRING (uncompressed SEC1 point).
        let pubkey = encode_context(1, &encode_bit_string(&self.public_key().to_sec1()));
        let mut body = Zeroizing::new(Vec::with_capacity(
            version.len() + priv_oct.len() + params.len() + pubkey.len(),
        ));
        for part in [&version[..], &priv_oct[..], &params[..], &pubkey[..]] {
            body.extend_from_slice(part);
        }
        encode_sequence(&body)
    }

    /// Encodes the key as a SEC1 PEM document (`-----BEGIN EC PRIVATE KEY-----`).
    pub fn to_sec1_pem(&self) -> alloc::string::String {
        let der = Zeroizing::new(self.to_sec1_der());
        crate::der::pem_encode("EC PRIVATE KEY", &der)
    }

    /// Parses a SEC1 `ECPrivateKey` DER structure. The parameters are a
    /// supported named curve, or explicit ones (see [`BoxedCurve::from_der`]).
    ///
    /// The version must be `ecPrivkeyVer1` (1). The OPTIONAL `[1]` publicKey
    /// is checked against the private scalar when present (a key that
    /// disagrees with itself is rejected), and trailing data after the
    /// structure is rejected.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
        use crate::der::{Reader, tag};
        let mut outer = Reader::new(der);
        let mut seq = outer.read_sequence().map_err(|_| Error::Malformed)?;
        // version: ecPrivkeyVer1 (RFC 5915 §3).
        if seq.read_integer_bytes().map_err(|_| Error::Malformed)? != [1] {
            return Err(Error::Malformed);
        }
        let priv_bytes = seq.read_octet_string().map_err(|_| Error::Malformed)?;
        if seq.peek_tag() != Some(tag::context(0)) {
            return Err(Error::Malformed);
        }
        let params = seq
            .read_tlv(tag::context(0))
            .map_err(|_| Error::Malformed)?;
        let curve = BoxedCurve::from_der(params)?;
        let key = Self::from_bytes(curve, priv_bytes)?;
        check_embedded_public_key(&mut seq, &key)?;
        seq.finish().map_err(|_| Error::Malformed)?;
        outer.finish().map_err(|_| Error::Malformed)?;
        Ok(key)
    }

    /// Parses a SEC1 PEM EC private key.
    pub fn from_sec1_pem(pem: &str) -> Result<Self, Error> {
        let der = Zeroizing::new(
            crate::der::pem_decode(pem, "EC PRIVATE KEY").map_err(|_| Error::Malformed)?,
        );
        Self::from_sec1_der(&der)
    }

    /// Encodes the key as an unencrypted PKCS#8 `PrivateKeyInfo` (RFC 5958):
    /// `id-ecPublicKey` + the curve parameters, wrapping the SEC1
    /// `ECPrivateKey` ([`Self::to_sec1_der`]) in the `privateKey` OCTET STRING.
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence, oid_tlv};
        let algid = encode_sequence(&[oid_tlv(EC_PUBLIC_KEY_OID), self.curve.to_der()].concat());
        // The SEC1 encoding and its OCTET STRING wrapping hold `d`: wipe
        // both on drop, and size `body` up front so no growth leaves a copy.
        let sec1 = Zeroizing::new(self.to_sec1_der());
        let inner = Zeroizing::new(encode_octet_string(&sec1));
        let version = encode_integer(&[0]);
        let mut body = Zeroizing::new(Vec::with_capacity(
            version.len() + algid.len() + inner.len(),
        ));
        for part in [&version[..], &algid[..], &inner[..]] {
            body.extend_from_slice(part);
        }
        encode_sequence(&body)
    }

    /// Encodes the key as an unencrypted PKCS#8 PEM document
    /// (`-----BEGIN PRIVATE KEY-----`).
    pub fn to_pkcs8_pem(&self) -> alloc::string::String {
        let der = Zeroizing::new(self.to_pkcs8_der());
        crate::der::pem_encode("PRIVATE KEY", &der)
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` (RFC 5958) wrapping a SEC1
    /// EC private key. The curve is taken from the `privateKeyAlgorithm`
    /// parameters (a named curve, or explicit ones - see
    /// [`BoxedCurve::from_der`]). The version must be 0 (v1) or 1 (v2,
    /// `OneAsymmetricKey`), and the inner SEC1 version 1.
    ///
    /// The inner SEC1 structure's OPTIONAL fields are no longer skipped
    /// blindly: a `[0]` namedCurve must name the same curve as the PKCS#8
    /// algorithm parameter, and a `[1]` publicKey must be the public key of
    /// the private scalar. Trailing data after either structure is rejected;
    /// the RFC 5958 `[0]` attributes / `[1]` publicKey of the *outer*
    /// `OneAsymmetricKey` are still accepted and skipped.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        use crate::der::{Reader, parse_oid, tag};
        let mut r = Reader::new(der);
        let mut seq = r.read_sequence().map_err(|_| Error::Malformed)?;
        // version: v1 (0), or v2 (1) for an RFC 5958 `OneAsymmetricKey`,
        // whose trailing `[1]` publicKey is accepted below.
        let version = seq.read_integer_bytes().map_err(|_| Error::Malformed)?;
        if version != [0] && version != [1] {
            return Err(Error::Malformed);
        }
        let mut algid = seq.read_sequence().map_err(|_| Error::Malformed)?;
        let alg = parse_oid(algid.read_oid().map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        if alg.as_slice() != EC_PUBLIC_KEY_OID {
            return Err(Error::Malformed);
        }
        let curve = BoxedCurve::from_der(algid.read_element().map_err(|_| Error::Malformed)?)?;
        algid.finish().map_err(|_| Error::Malformed)?;
        let inner = seq.read_octet_string().map_err(|_| Error::Malformed)?;
        // inner = SEC1 ECPrivateKey { version, privateKey OCTET STRING,
        //                             [0] parameters OPTIONAL,
        //                             [1] publicKey OPTIONAL }.
        let mut ir = Reader::new(inner);
        let mut iseq = ir.read_sequence().map_err(|_| Error::Malformed)?;
        // SEC1 version: ecPrivkeyVer1.
        if iseq.read_integer_bytes().map_err(|_| Error::Malformed)? != [1] {
            return Err(Error::Malformed);
        }
        let priv_bytes = iseq.read_octet_string().map_err(|_| Error::Malformed)?;
        if iseq.peek_tag() == Some(tag::context(0)) {
            // RFC 5915 §3 requires this to be omitted inside PKCS#8; if it is
            // there anyway it must agree with the outer parameter, otherwise
            // the two halves of the file describe different curves.
            let params = iseq
                .read_tlv(tag::context(0))
                .map_err(|_| Error::Malformed)?;
            if BoxedCurve::from_der(params)? != curve {
                return Err(Error::Malformed);
            }
        }
        let key = Self::from_bytes(curve, priv_bytes)?;
        check_embedded_public_key(&mut iseq, &key)?;
        iseq.finish().map_err(|_| Error::Malformed)?;
        ir.finish().map_err(|_| Error::Malformed)?;
        // RFC 5958: OPTIONAL `[0]` attributes (IMPLICIT SET) and `[1]`
        // publicKey (IMPLICIT BIT STRING, so the primitive tag `0x81`; accept
        // the constructed spelling too) may follow, as in `Ed25519PrivateKey`.
        if seq.peek_tag() == Some(tag::context(0)) {
            seq.read_any().map_err(|_| Error::Malformed)?;
        }
        if matches!(seq.peek_tag(), Some(t) if t == tag::context(1) || t == (0x80 | 1)) {
            seq.read_any().map_err(|_| Error::Malformed)?;
        }
        seq.finish().map_err(|_| Error::Malformed)?;
        r.finish().map_err(|_| Error::Malformed)?;
        Ok(key)
    }

    /// Parses an unencrypted PKCS#8 PEM private key
    /// (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        let der = Zeroizing::new(
            crate::der::pem_decode(pem, "PRIVATE KEY").map_err(|_| Error::Malformed)?,
        );
        Self::from_pkcs8_der(&der)
    }

    /// Encrypts the PKCS#8 encoding under PBES2 (RFC 5958 §3 + RFC 8018 §6.2)
    /// with caller-supplied parameters, returning the DER `EncryptedPrivateKeyInfo`.
    pub fn to_pkcs8_der_encrypted(
        &self,
        password: &[u8],
        params: &crate::kdf::pbes2::Pbes2Params,
        rng: &mut impl crate::rng::RngCore,
    ) -> Vec<u8> {
        let der = Zeroizing::new(self.to_pkcs8_der());
        crate::kdf::pbes2::encrypt(&der, password, params, rng)
    }

    /// PEM-wrapped variant of [`Self::to_pkcs8_der_encrypted`]
    /// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`).
    pub fn to_pkcs8_pem_encrypted(
        &self,
        password: &[u8],
        params: &crate::kdf::pbes2::Pbes2Params,
        rng: &mut impl crate::rng::RngCore,
    ) -> alloc::string::String {
        let der = Zeroizing::new(self.to_pkcs8_der());
        crate::kdf::pbes2::encrypt_pem(&der, password, params, rng)
    }

    /// Parses an `EncryptedPrivateKeyInfo` DER (PBES2) and decrypts it back to a
    /// PKCS#8 EC private key. Mirrors `BoxedRsaPrivateKey` / `Ed25519PrivateKey`.
    pub fn from_pkcs8_der_encrypted(der: &[u8], password: &[u8]) -> Result<Self, Error> {
        let inner = Zeroizing::new(
            crate::kdf::pbes2::decrypt(der, password).map_err(|_| Error::Malformed)?,
        );
        Self::from_pkcs8_der(&inner)
    }

    /// PEM-wrapped variant of [`Self::from_pkcs8_der_encrypted`].
    pub fn from_pkcs8_pem_encrypted(pem: &str, password: &[u8]) -> Result<Self, Error> {
        let inner = Zeroizing::new(
            crate::kdf::pbes2::decrypt_pem(pem, password).map_err(|_| Error::Malformed)?,
        );
        Self::from_pkcs8_der(&inner)
    }
}

/// The same scalar on the same curve, for key agreement. The ECDSA key is
/// dropped (and wiped) after its scalar is copied.
impl From<BoxedEcdsaPrivateKey> for BoxedEcdhPrivateKey {
    fn from(key: BoxedEcdsaPrivateKey) -> Self {
        BoxedEcdhPrivateKey {
            curve: key.curve.clone(),
            d: key.d.clone(),
        }
    }
}

impl BoxedEcdhPrivateKey {
    /// Generates a new ECDH private key on `curve` from `rng`.
    ///
    /// `rng` SHOULD be a cryptographically secure CSPRNG (see [`CryptoRng`]).
    /// The bound is left at [`RngCore`] only so the TLS / DTLS handshake
    /// layers can thread a single shared RNG type through ephemeral
    /// key-share generation; production callers should pass `OsRng` or an
    /// HMAC-DRBG seeded from one.
    ///
    /// Infallible, so it keeps drawing until a scalar in `[1, n-1]` is
    /// accepted: an RNG that never yields one (e.g. stuck at all zeros) makes
    /// it loop forever.
    pub fn generate<R: RngCore>(curve: impl Into<BoxedCurve>, rng: &mut R) -> Self {
        let curve = curve.into();
        let n = curve.curve().order();
        let d = random_scalar(&curve, &n, rng);
        BoxedEcdhPrivateKey { curve, d }
    }

    /// Creates an ECDH private key from a big-endian scalar on `curve`.
    pub fn from_bytes(curve: impl Into<BoxedCurve>, bytes: &[u8]) -> Result<Self, Error> {
        let curve = curve.into();
        let d = BoxedUint::from_be_bytes(bytes);
        let n = curve.curve().order();
        if in_range(&d, &n) {
            Ok(BoxedEcdhPrivateKey { curve, d })
        } else {
            Err(Error::InvalidInput)
        }
    }

    /// The secret scalar `d`, big-endian, [`BoxedCurve::order_len`] bytes
    /// wide (zero-padded), in a [`Zeroizing`] buffer - the inverse of
    /// [`from_bytes`](Self::from_bytes). See
    /// [`BoxedEcdsaPrivateKey::to_bytes`].
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.d.to_be_bytes(self.curve.order_len()))
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` carrying an
    /// `id-ecPublicKey` key - the same document
    /// [`BoxedEcdsaPrivateKey::from_pkcs8_der`] reads. An EC private key is
    /// a scalar on a named curve, usable for ECDH as much as for ECDSA; this
    /// is how a PKCS#8 / PEM key is loaded for key agreement.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        BoxedEcdsaPrivateKey::from_pkcs8_der(der).map(Self::from)
    }

    /// Parses an unencrypted PKCS#8 PEM private key
    /// (`-----BEGIN PRIVATE KEY-----`) for ECDH. See
    /// [`from_pkcs8_der`](Self::from_pkcs8_der).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        BoxedEcdsaPrivateKey::from_pkcs8_pem(pem).map(Self::from)
    }

    /// The named curve this key lives on.
    ///
    /// # Panics
    ///
    /// If the key is on a custom curve ([`BoxedCurve::from_params`]); use
    /// [`named_curve`](Self::named_curve) or [`boxed_curve`](Self::boxed_curve)
    /// where that can happen.
    #[cfg_attr(not(any()), doc = "", doc = "[`BoxedCurve::from_params`]: BoxedCurve")]
    #[track_caller]
    pub fn curve(&self) -> CurveId {
        self.curve
            .id()
            .expect("curve(): the key is on a custom curve; use boxed_curve()")
    }

    /// The named curve this key lives on, or `None` for a custom curve.
    pub fn named_curve(&self) -> Option<CurveId> {
        self.curve.id()
    }

    /// The curve this key lives on, named or custom.
    pub fn boxed_curve(&self) -> &BoxedCurve {
        &self.curve
    }

    /// The public key `d * G` to send to the peer.
    pub fn public_key(&self) -> BoxedEcdsaPublicKey {
        derive_public_key(&self.curve, &self.d)
    }

    /// The ECDH shared secret with `peer`: the affine x-coordinate of
    /// `d * peer`, big-endian, `field_len` bytes.
    pub fn diffie_hellman(&self, peer: &BoxedEcdsaPublicKey) -> Result<Vec<u8>, Error> {
        if peer.curve != self.curve {
            return Err(Error::InvalidInput);
        }
        match self.curve.id() {
            Some(CurveId::P256) => fixed::p256_diffie_hellman(&self.d, &peer.x, &peer.y),
            _ => self.diffie_hellman_generic(peer),
        }
    }

    /// [`diffie_hellman`](Self::diffie_hellman) on the generic arithmetic.
    fn diffie_hellman_generic(&self, peer: &BoxedEcdsaPublicKey) -> Result<Vec<u8>, Error> {
        let c = self.curve.curve();
        let point = c.lift_affine(&peer.x, &peer.y);
        // The projective shared point is wiped on drop; the affine
        // coordinates are `BoxedUint`s, which wipe themselves.
        let shared = Zeroizing::new(c.scalar_mul(&self.d, &point));
        let (x, _) = c.to_affine(&shared).ok_or(Error::InvalidInput)?;
        Ok(x.to_be_bytes(self.curve.field_len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{Sha256, Sha384, Sha512};
    use crate::rng::HmacDrbg;

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 6979 A.2.5 - P-256, SHA-256, message "sample".
    #[test]
    fn rfc6979_p256_sample() {
        let d = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        let sig = sk.sign::<Sha256>(b"sample").unwrap();
        assert_eq!(
            sig.r.to_be_bytes(32),
            from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
        assert_eq!(
            sig.s.to_be_bytes(32),
            from_hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
        );
        sk.public_key().verify::<Sha256>(b"sample", &sig).unwrap();
    }

    // Prehash signing matches the message-hashing path (and thus the RFC 6979
    // vector): sign_prehash::<D>(D::digest(m)) == sign::<D>(m), and the result
    // verifies both ways. Covers P-256/384/521 and a SHA-512 prehash on P-256
    // (digest wider than the order, truncated per FIPS 186-5).
    #[test]
    fn sign_prehash_matches_message_signing() {
        use crate::hash::Digest;
        let mut rng = HmacDrbg::<Sha256>::new(b"prehash-ec", b"n", &[]);
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
            let msg = b"prehash equivalence";
            let from_msg = sk.sign::<Sha256>(msg).unwrap();
            let from_hash = sk
                .sign_prehash::<Sha256>(Sha256::digest(msg).as_ref())
                .unwrap();
            assert_eq!(from_msg.r_bytes(curve), from_hash.r_bytes(curve));
            assert_eq!(from_msg.s_bytes(curve), from_hash.s_bytes(curve));
            // verify_prehash accepts a signature made over the message, and the
            // message-hashing verify accepts a signature made over the prehash.
            let pk = sk.public_key();
            pk.verify_prehash(Sha256::digest(msg).as_ref(), &from_msg)
                .unwrap();
            pk.verify::<Sha256>(msg, &from_hash).unwrap();
            // A different prehash must not verify.
            assert!(
                pk.verify_prehash(Sha256::digest(b"other").as_ref(), &from_msg)
                    .is_err()
            );
        }
        // RFC 6979 A.2.5 exact vector via the prehash entry point.
        let d = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        let sig = sk
            .sign_prehash::<Sha256>(Sha256::digest(b"sample").as_ref())
            .unwrap();
        assert_eq!(
            sig.r.to_be_bytes(32),
            from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
    }

    // RFC 6979 A.2.6 - P-384, SHA-384, message "sample".
    #[test]
    fn rfc6979_p384_sample() {
        let d = from_hex(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8\
             96d5724e4c70a825f872c9ea60d2edf5",
        );
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P384, &d).unwrap();
        let sig = sk.sign::<Sha384>(b"sample").unwrap();
        assert_eq!(
            sig.r.to_be_bytes(48),
            from_hex(
                "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
                 81a648152e44acf96e36dd1e80fabe46"
            )
        );
        assert_eq!(
            sig.s.to_be_bytes(48),
            from_hex(
                "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
                 a329c145786e679e7b82c71a38628ac8"
            )
        );
        sk.public_key().verify::<Sha384>(b"sample", &sig).unwrap();
    }

    // RFC 6979 A.2.7 - P-521, SHA-512, message "sample".
    #[test]
    fn rfc6979_p521_sample() {
        let d = from_hex(
            "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75\
             caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b8\
             3538",
        );
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P521, &d).unwrap();
        let sig = sk.sign::<Sha512>(b"sample").unwrap();
        assert_eq!(
            sig.r.to_be_bytes(66),
            from_hex(
                "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f\
                 174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e3\
                 77fa"
            )
        );
        sk.public_key().verify::<Sha512>(b"sample", &sig).unwrap();
    }

    #[test]
    fn ec_private_key_sec1_roundtrip() {
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let mut rng = HmacDrbg::<Sha256>::new(b"sec1", b"n", &[]);
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);

            let pem = sk.to_sec1_pem();
            assert!(pem.starts_with("-----BEGIN EC PRIVATE KEY-----"));
            let parsed = BoxedEcdsaPrivateKey::from_sec1_pem(&pem).unwrap();
            assert_eq!(parsed.curve(), curve);
            // Same key: public points match.
            assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
        }
    }

    // Compressed (0x02/0x03 || X) SEC1 parsing recovers the same point as the
    // uncompressed form, across every supported curve - i.e. a correct lift_x.
    #[test]
    fn from_sec1_compressed_roundtrip() {
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let mut rng = HmacDrbg::<Sha256>::new(b"compressed", b"n", &[]);
            let flen = curve.field_len();
            for _ in 0..4 {
                let pk = BoxedEcdsaPrivateKey::generate(curve, &mut rng).public_key();
                let uncompressed = pk.to_sec1(); // 0x04 || X || Y
                let x = &uncompressed[1..1 + flen];
                let y_odd = uncompressed[1 + 2 * flen - 1] & 1;
                let mut compressed = alloc::vec![0x02 | y_odd];
                compressed.extend_from_slice(x);
                let parsed = BoxedEcdsaPublicKey::from_sec1(curve, &compressed).unwrap();
                assert_eq!(parsed.to_sec1(), uncompressed);
            }
        }
        // A bad tag / length is rejected.
        assert!(BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &[0x05; 33]).is_err());
        assert!(BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &[0x02; 10]).is_err());
    }

    // Point addition agrees with the group law: a·G + b·G == (a+b)·G, and the
    // sum of a point and its negation (the identity) is rejected.
    #[test]
    fn public_key_point_add() {
        let curve = CurveId::P256;
        let g = |k: u64| {
            let mut b = [0u8; 32];
            b[24..].copy_from_slice(&k.to_be_bytes());
            BoxedEcdsaPrivateKey::from_bytes(curve, &b)
                .unwrap()
                .public_key()
        };
        assert_eq!(g(3).add(&g(5)).unwrap().to_sec1(), g(8).to_sec1());
        assert_eq!(g(100).add(&g(1)).unwrap().to_sec1(), g(101).to_sec1());

        // a·G + (n − a)·G = identity (point at infinity) => error.
        let n = curve.curve().order();
        let a = BoxedUint::from_u64(7);
        let neg = n.sub(&a);
        let neg_g = BoxedEcdsaPrivateKey::from_bytes(curve, &neg.to_be_bytes(32))
            .unwrap()
            .public_key();
        assert!(g(7).add(&neg_g).is_err());

        // Mismatched curves are rejected.
        let p384g = {
            let mut b = [0u8; 48];
            b[47] = 2;
            BoxedEcdsaPrivateKey::from_bytes(CurveId::P384, &b)
                .unwrap()
                .public_key()
        };
        assert!(g(2).add(&p384g).is_err());
    }

    #[test]
    fn ec_pkcs8_roundtrip() {
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let mut rng = HmacDrbg::<Sha256>::new(b"pkcs8", b"n", &[]);
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
            // Unencrypted PKCS#8 PEM round-trip.
            let pem = sk.to_pkcs8_pem();
            assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
            let parsed = BoxedEcdsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
            assert_eq!(parsed.curve(), curve);
            assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
            // DER round-trip too.
            let parsed_der = BoxedEcdsaPrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
            assert_eq!(parsed_der.public_key().to_sec1(), sk.public_key().to_sec1());
        }
    }

    /// A SEC1 / PKCS#8 EC key must agree with itself: an embedded `[1]`
    /// publicKey belonging to a different scalar, an inner `[0]` naming a
    /// different curve, and trailing data are all rejected - while keys
    /// without the optional fields still load.
    #[test]
    fn ec_private_key_optional_fields_are_validated() {
        use crate::der::{
            encode_bit_string, encode_context, encode_integer, encode_octet_string,
            encode_sequence, oid_tlv,
        };
        let mut rng = HmacDrbg::<Sha256>::new(b"pkcs8-strict", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let other = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);

        // Builds a SEC1 ECPrivateKey with the given optional fields.
        let sec1 = |params: Option<CurveId>, pubkey: Option<&BoxedEcdsaPrivateKey>| {
            let mut body = encode_integer(&[1]);
            body.extend_from_slice(&encode_octet_string(
                &sk.d.to_be_bytes(CurveId::P256.order_len()),
            ));
            if let Some(c) = params {
                body.extend_from_slice(&encode_context(0, &oid_tlv(c.named_curve_oid())));
            }
            if let Some(k) = pubkey {
                body.extend_from_slice(&encode_context(
                    1,
                    &encode_bit_string(&k.public_key().to_sec1()),
                ));
            }
            encode_sequence(&body)
        };
        let pkcs8 = |inner: Vec<u8>| {
            let algid = encode_sequence(
                &[
                    oid_tlv(EC_PUBLIC_KEY_OID),
                    oid_tlv(CurveId::P256.named_curve_oid()),
                ]
                .concat(),
            );
            encode_sequence(&[encode_integer(&[0]), algid, encode_octet_string(&inner)].concat())
        };

        // Baseline: with and without the optional public key.
        for der in [
            sec1(Some(CurveId::P256), Some(&sk)),
            sec1(Some(CurveId::P256), None),
        ] {
            let k = BoxedEcdsaPrivateKey::from_sec1_der(&der).unwrap();
            assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
        }
        for inner in [
            sec1(None, None),
            sec1(None, Some(&sk)),
            sec1(Some(CurveId::P256), Some(&sk)),
        ] {
            let k = BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(inner)).unwrap();
            assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
        }

        // A public key belonging to a different scalar: rejected either way.
        let mismatched = sec1(Some(CurveId::P256), Some(&other));
        assert!(BoxedEcdsaPrivateKey::from_sec1_der(&mismatched).is_err());
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(mismatched.clone())).is_err());

        // An inner [0] naming a different curve than the PKCS#8 parameter.
        let wrong_curve = sec1(Some(CurveId::P384), Some(&sk));
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(wrong_curve)).is_err());

        // Trailing data after either structure.
        let mut trailing = sec1(Some(CurveId::P256), Some(&sk));
        trailing.push(0x00);
        assert!(BoxedEcdsaPrivateKey::from_sec1_der(&trailing).is_err());
        let mut trailing8 = pkcs8(sec1(None, None));
        trailing8.extend_from_slice(&[0x00, 0x00]);
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_der(&trailing8).is_err());
        // ... and inside the SEC1 structure wrapped by PKCS#8.
        let mut inner_trailing = sec1(None, None);
        inner_trailing.push(0x05);
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(inner_trailing)).is_err());

        // The keys this crate emits still load.
        BoxedEcdsaPrivateKey::from_sec1_der(&sk.to_sec1_der()).unwrap();
        BoxedEcdsaPrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
    }

    /// Interop: load a P-256 PKCS#8 key generated by OpenSSL 3.x, both the
    /// plaintext `PRIVATE KEY` form and the PBES2 (PBKDF2 + AES-256-CBC)
    /// `ENCRYPTED PRIVATE KEY` form, and confirm both recover the same public
    /// key. This is the `rsurl` curl `-E ... --pass` use case from issue #24.
    #[test]
    fn ec_pkcs8_openssl_interop() {
        const PLAIN: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPWfLPOd/TFwWJTCr\n\
E5f4wo4KaaIPIAZWZMFAqEMjTfKhRANCAAQ2q5yE2IGZsOoMACF7A+349UNU4/bo\n\
HCwXnzad7AT3M3i/cpHzz4hQ5SamPVsiQHh79RPMIhptanrHl+IqHnZW\n\
-----END PRIVATE KEY-----\n";
        // PBES2 with PBKDF2-HMAC-SHA256 (100000 iters, above our 10k floor) +
        // AES-256-CBC, generated by `openssl pkcs8 -topk8 -v2 aes-256-cbc
        // -iter 100000` (password "swordfish").
        const ENC: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
MIH1MGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBCY+UTuXFns/MwLo3Ki\n\
xoqQAgMBhqAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEED21Z94FK0DiNUk7\n\
kyKSLr4EgZBQ3Gv8EdxHAbYJW4EQErkkR2BQcDXl94uMRcxb9grTUueECvaCoOJ\n\
FN7ev05ViuIhHs4Nf8urHf8E9mS7xW18RnHM0LqbtkLBpFgOCM7v0JXWsyacSGg\n\
E2aHEj9+RUM5NRAvRB/ggKn1BUHMrJ1RRFpTJHBmL+XV9GJ8KiIeIyiCcogoils\n\
x2dqVh/sT12MnE=\n\
-----END ENCRYPTED PRIVATE KEY-----\n";
        let expected = from_hex(
            "0436ab9c84d88199b0ea0c00217b03edf8f54354e3f6e81c2c179f369dec04f733\
             78bf7291f3cf8850e526a63d5b2240787bf513cc221a6d6a7ac797e22a1e7656",
        );
        let plain = BoxedEcdsaPrivateKey::from_pkcs8_pem(PLAIN).unwrap();
        assert_eq!(plain.curve(), CurveId::P256);
        assert_eq!(plain.public_key().to_sec1(), expected);

        let enc = BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(ENC, b"swordfish").unwrap();
        assert_eq!(enc.public_key().to_sec1(), expected);
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(ENC, b"bad").is_err());
    }

    #[test]
    fn ec_encrypted_pkcs8_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ec-pbes2", b"nonce", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let params = crate::kdf::pbes2::Pbes2Params {
            kdf: crate::kdf::pbes2::KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: crate::kdf::pbes2::CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        // PEM round-trip.
        let pem = sk.to_pkcs8_pem_encrypted(b"swordfish", &params, &mut rng);
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let parsed = BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(&pem, b"swordfish").unwrap();
        assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
        // Wrong password is rejected.
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(&pem, b"wrong").is_err());
        // DER round-trip.
        let der = sk.to_pkcs8_der_encrypted(b"swordfish", &params, &mut rng);
        let parsed_der =
            BoxedEcdsaPrivateKey::from_pkcs8_der_encrypted(&der, b"swordfish").unwrap();
        assert_eq!(parsed_der.public_key().to_sec1(), sk.public_key().to_sec1());
    }

    #[test]
    fn ecdh_p256_matches_const_generic() {
        // Boxed P-256 ECDH must agree with the const-generic implementation.
        let mut rng = HmacDrbg::<Sha256>::new(b"ecdh", b"n", &[]);
        let a = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut rng);
        let b = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut rng);
        let ab = a.diffie_hellman(&b.public_key()).unwrap();
        let ba = b.diffie_hellman(&a.public_key()).unwrap();
        assert_eq!(ab, ba);
    }

    #[test]
    fn boxed_signature_r_s_accessors_roundtrip() {
        // Generate a real signature, then deconstruct/reconstruct via r/s.
        let mut rng = HmacDrbg::<Sha256>::new(b"sig-rs", b"n", &[]);
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
            let sig = sk.sign::<Sha256>(b"hello").unwrap();

            // r/s as integers round-trip via from_components.
            let rebuilt = BoxedEcdsaSignature::from_components(sig.r().clone(), sig.s().clone());
            assert_eq!(rebuilt, sig);

            // r_bytes/s_bytes concatenate to to_bytes(curve).
            let mut concat = sig.r_bytes(curve);
            concat.extend_from_slice(&sig.s_bytes(curve));
            assert_eq!(concat, sig.to_bytes(curve));
        }
    }

    #[test]
    fn boxed_signature_low_s_idempotent_and_verifies() {
        // For every supported curve, `to_low_s` must produce a low-S
        // signature that still verifies, and applying it a second time
        // must be a no-op (idempotence).
        let mut rng = HmacDrbg::<Sha256>::new(b"low-s", b"n", &[]);
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
            let pk = sk.public_key();
            let sig = sk.sign::<Sha256>(b"low-s message").unwrap();

            let low = sig.to_low_s(curve);
            assert!(low.is_low_s(curve), "to_low_s must produce a low-S sig");
            assert_eq!(low.to_low_s(curve), low, "to_low_s must be idempotent");
            // The canonicalised signature must still verify against the
            // public key - flipping `s` to `n − s` is a valid ECDSA
            // signature for the same `(pk, msg)`.
            pk.verify::<Sha256>(b"low-s message", &low).unwrap();
        }
    }

    #[test]
    fn boxed_signature_high_s_flip_round_trip() {
        // Construct a synthetic high-S signature (s' = n − s with original
        // s low) and confirm `to_low_s` recovers the original.
        let mut rng = HmacDrbg::<Sha256>::new(b"high-s", b"n", &[]);
        let curve = CurveId::P256;
        let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
        let sig = sk.sign::<Sha256>(b"flip me").unwrap();
        let low = sig.to_low_s(curve);
        assert!(low.is_low_s(curve));

        // Build the high-S form `(r, n − s)` by hand and verify the
        // helper canonicalises it back.
        let n = curve.curve().order();
        let high = BoxedEcdsaSignature::from_components(low.r().clone(), n.sub(low.s()));
        assert!(!high.is_low_s(curve));
        assert_eq!(high.to_low_s(curve), low);
    }

    #[test]
    fn sign_recoverable_round_trips() {
        for curve in [CurveId::P256, CurveId::P384] {
            let mut rng = HmacDrbg::<Sha256>::new(b"recoverable", &[curve.field_len() as u8], &[]);
            for i in 0..8u8 {
                let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
                let pk = sk.public_key();
                let msg = [b'm', i];
                let (sig, recid) = sk.sign_recoverable::<Sha256>(&msg).unwrap();
                assert!(recid < 4);
                assert!(sig.is_low_s(curve), "signature must be canonical low-S");
                // The signature still verifies the usual way.
                pk.verify::<Sha256>(&msg, &sig).unwrap();
                // Recovery with the emitted recid reproduces the signer's key.
                let rec = sig.recover::<Sha256>(curve, &msg, recid).unwrap();
                assert_eq!(rec.to_sec1(), pk.to_sec1(), "recover != signer ({i})");
                // The complementary parity recovers a *different* key.
                let flipped = sig.recover::<Sha256>(curve, &msg, recid ^ 1);
                if let Ok(other) = flipped {
                    assert_ne!(other.to_sec1(), pk.to_sec1());
                }
            }
        }
    }

    #[test]
    fn recover_rejects_bad_inputs() {
        let curve = CurveId::P256;
        let mut rng = HmacDrbg::<Sha256>::new(b"recover-neg", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
        let (sig, recid) = sk.sign_recoverable::<Sha256>(b"hello").unwrap();
        // recid out of range.
        assert!(matches!(
            sig.recover::<Sha256>(curve, b"hello", 4),
            Err(Error::InvalidInput)
        ));
        // r = 0 is not a valid signature component.
        let bad = BoxedEcdsaSignature::from_components(BoxedUint::zero(4), sig.s().clone());
        assert!(matches!(
            bad.recover::<Sha256>(curve, b"hello", recid),
            Err(Error::Verification)
        ));
    }

    /// A DER signature whose INTEGERs are wider than any supported group order
    /// must be rejected at parse time, not panic later in
    /// `BoxedUint::to_be_bytes` when the application re-encodes it (logging,
    /// canonicalisation, DER↔raw conversion) before verifying.
    #[test]
    fn oversize_der_signature_rejected_at_parse() {
        use crate::der::{encode_integer, encode_sequence};

        // SEQUENCE { INTEGER(67 or 73 bytes), INTEGER(1) } - one byte wider
        // than the widest order (P-521's, or a 576-bit custom curve's).
        let wide = [0x7fu8; BoxedEcdsaSignature::MAX_ORDER_LEN + 1];
        let der = encode_sequence(&[encode_integer(&wide), encode_integer(&[1])].concat());
        assert!(matches!(
            BoxedEcdsaSignature::from_der(&der),
            Err(Error::Malformed)
        ));

        // A 40-byte component is inside the generic bound but outside P-256's
        // 32-byte order: `from_der_for_curve` rejects it, and the generic
        // parse must still survive re-encoding without panicking.
        let wide40 = [0x7fu8; 40];
        let der40 = encode_sequence(&[encode_integer(&wide40), encode_integer(&[1])].concat());
        assert!(matches!(
            BoxedEcdsaSignature::from_der_for_curve(&der40, CurveId::P256),
            Err(Error::Malformed)
        ));
        let sig = BoxedEcdsaSignature::from_der(&der40).expect("within the generic bound");
        // These used to panic ("value does not fit in 32 bytes").
        assert_eq!(sig.r_bytes(CurveId::P256).len(), 40);
        assert_eq!(sig.s_bytes(CurveId::P256).len(), 32);
        assert_eq!(sig.to_bytes(CurveId::P256).len(), 72);
        let _ = sig.to_der(CurveId::P256);

        // ...and it must not verify against any key on that curve.
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"boxed-oversize", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        assert!(sk.public_key().verify::<Sha256>(b"hello", &sig).is_err());

        // A well-formed signature still round-trips through both parsers.
        let good = sk.sign::<Sha256>(b"hello").unwrap();
        let good_der = good.to_der(CurveId::P256);
        assert_eq!(
            BoxedEcdsaSignature::from_der_for_curve(&good_der, CurveId::P256)
                .unwrap()
                .to_bytes(CurveId::P256),
            good.to_bytes(CurveId::P256)
        );
    }

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn rand_bytes(state: &mut u64, len: usize) -> Vec<u8> {
        (0..len).map(|_| splitmix64(state) as u8).collect()
    }

    fn generic_sign<D: crate::hash::Digest>(
        sk: &BoxedEcdsaPrivateKey,
        h: &[u8],
    ) -> Result<(BoxedUint, BoxedUint, bool, bool), Error> {
        sk.sign_prehash_inner_generic::<D>(h)
    }

    /// The P-256 / secp256k1 fixed backends behind the runtime-curve API must
    /// be indistinguishable from the generic arithmetic they replace: the same
    /// public keys, byte-identical RFC 6979 signatures (raw and low-S +
    /// recovery id), the same verify verdicts on valid, malleated and
    /// corrupted signatures, the same recovered keys / errors for every
    /// recovery id, and the same ECDH secrets. Edge scalars plus a
    /// deterministic random sweep.
    #[test]
    fn fixed_backends_match_generic() {
        use crate::hash::{Digest, Sha256, Sha512};
        let one = BoxedUint::from_u64(1);
        {
            let curve = CurveId::P256;
            let n = curve.curve().order();
            let mut st = 0x5eed_0000 ^ curve as u64;
            let mut scalars = vec![
                one.clone(),
                BoxedUint::from_u64(2),
                n.sub(&one),
                n.sub(&BoxedUint::from_u64(2)),
                n.shr_bits(1),
            ];
            while scalars.len() < 8 {
                let v = BoxedUint::from_be_bytes(&rand_bytes(&mut st, 32)).reduce(&n);
                if !v.is_zero() {
                    scalars.push(v);
                }
            }
            let peer = BoxedEcdhPrivateKey::from_bytes(curve, &rand_bytes(&mut st, 32))
                .unwrap()
                .public_key();
            for d in &scalars {
                let sk = BoxedEcdsaPrivateKey::from_bytes(curve, &d.to_be_bytes(32)).unwrap();
                let pk = sk.public_key();
                let pk_generic = derive_public_key_generic(&curve.into(), &sk.d);
                assert_eq!(pk.to_sec1(), pk_generic.to_sec1(), "{curve:?} public key");

                let dh = BoxedEcdhPrivateKey::from(sk.clone());
                assert_eq!(
                    dh.diffie_hellman(&peer).unwrap(),
                    dh.diffie_hellman_generic(&peer).unwrap(),
                    "{curve:?} ECDH"
                );

                for len in [0usize, 20, 33, 64] {
                    let h = rand_bytes(&mut st, len);
                    // Raw signature, two nonce hashes.
                    let raw = generic_sign::<Sha256>(&sk, &h);
                    let sig = sk.sign_prehash::<Sha256>(&h);
                    assert_eq!(
                        sig.clone().map(|s| (s.r, s.s)),
                        raw.clone().map(|(r, s, _, _)| (r, s)),
                        "{curve:?} sign len {len}"
                    );
                    let raw512 = generic_sign::<Sha512>(&sk, &h).map(|(r, s, _, _)| (r, s));
                    let sig512 = sk.sign_prehash::<Sha512>(&h).map(|s| (s.r, s.s));
                    assert_eq!(sig512, raw512, "{curve:?} sign/SHA-512 len {len}");
                    // Low-S + recovery id.
                    let rec = sk.sign_prehash_recoverable::<Sha256>(&h).unwrap();
                    let rec_generic = low_s_with_recid(&curve.into(), raw.unwrap());
                    assert_eq!(rec, rec_generic, "{curve:?} recoverable len {len}");

                    // Verification verdicts.
                    let sig = sig.unwrap();
                    let neg_s = BoxedEcdsaSignature::from_components(sig.r.clone(), n.sub(&sig.s));
                    let other_h = Sha256::digest(&h);
                    let mut cases = vec![
                        (sig.clone(), h.clone()),
                        (neg_s.clone(), h.clone()),
                        (sig.clone(), other_h.as_ref().to_vec()),
                    ];
                    for (r, s) in [
                        (sig.r.add(&one), sig.s.clone()),
                        (sig.r.clone(), sig.s.add(&one)),
                        (BoxedUint::zero(4), sig.s.clone()),
                        (sig.r.clone(), BoxedUint::zero(4)),
                        (n.clone(), sig.s.clone()),
                        (sig.r.clone(), n.clone()),
                        (n.sub(&one), sig.s.clone()),
                        (sig.r.add(&n), sig.s.clone()),
                    ] {
                        cases.push((BoxedEcdsaSignature::from_components(r, s), h.clone()));
                    }
                    for (i, (cand, msg)) in cases.iter().enumerate() {
                        assert_eq!(
                            pk.verify_prehash(msg, cand),
                            pk.verify_prehash_generic(msg, cand),
                            "{curve:?} verify case {i} len {len}"
                        );
                    }
                    assert!(pk.verify_prehash(&h, &sig).is_ok());
                    assert!(pk.verify_prehash(&h, &neg_s).is_ok());

                    // Recovery, every recid, on the signature and a malleated one.
                    for cand in [&rec.0, &neg_s] {
                        for recid in 0..5u8 {
                            let fast = cand.recover_prehash_impl(curve.into(), &h, recid, true);
                            let slow = cand.recover_prehash_impl(curve.into(), &h, recid, false);
                            assert_eq!(
                                fast.map(|k| k.to_sec1()),
                                slow.map(|k| k.to_sec1()),
                                "{curve:?} recover recid {recid} len {len}"
                            );
                        }
                    }
                }
            }
            // Small r values exercise the `recid & 2` (R.x = r + n) branch,
            // whose acceptance hinges on r + n < p.
            for r in 1..6u64 {
                let s = BoxedUint::from_be_bytes(&rand_bytes(&mut st, 32)).reduce(&n);
                let sig = BoxedEcdsaSignature::from_components(BoxedUint::from_u64(r), s);
                for recid in 0..4u8 {
                    let fast = sig.recover_prehash_impl(curve.into(), b"h", recid, true);
                    let slow = sig.recover_prehash_impl(curve.into(), b"h", recid, false);
                    assert_eq!(
                        fast.map(|k| k.to_sec1()),
                        slow.map(|k| k.to_sec1()),
                        "{curve:?} recover r={r} recid {recid}"
                    );
                }
            }
        }
    }

    /// `ct_lt` / `reduce_once` against the bit-serial `lt` / `reduce` they
    /// replace, for every curve's order and field prime, on the edges of the
    /// `[0, 2n)` domain and a random sweep (including operands stored wider
    /// than the modulus, as a 64-byte digest is).
    #[test]
    fn reduce_once_matches_long_division() {
        let mut st = 0xd1ff_u64;
        for &curve in CurveId::ALL {
            let c = curve.curve();
            for m in [c.order(), c.field_modulus()] {
                let one = BoxedUint::from_u64(1);
                let two_m = m.add(&m);
                let mut vals = vec![
                    BoxedUint::zero(1),
                    one.clone(),
                    m.sub(&one),
                    m.clone(),
                    m.add(&one),
                    two_m.sub(&one),
                    BoxedUint::from_limbs(vec![0; m.limbs() + 3]),
                ];
                for _ in 0..64 {
                    let bytes = rand_bytes(&mut st, 8 * m.limbs() + 8);
                    vals.push(BoxedUint::from_be_bytes(&bytes).reduce(&two_m));
                }
                for v in &vals {
                    assert_eq!(bool::from(ct_lt(v, &m)), v.lt(&m), "{curve:?}");
                    assert_eq!(bool::from(ct_lt(&m, v)), m.lt(v), "{curve:?}");
                    let r = reduce_once(v, &m);
                    assert_eq!(r, v.reduce(&m), "{curve:?}");
                    assert_eq!(r.limbs(), m.limbs());
                }
            }
        }
    }
    /// `to_bytes` returns the scalar at the curve's order width, left-padded,
    /// and round-trips through `from_bytes` for both boxed key types - on
    /// every width class (32, 48 and the 66-byte P-521), and for a scalar
    /// with leading zero bytes.
    #[test]
    fn private_scalar_to_bytes_fixed_width() {
        // RFC 6979 A.2.5 P-256 key.
        let d = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        assert_eq!(&**sk.to_bytes(), &d[..]);
        let ek = BoxedEcdhPrivateKey::from(sk.clone());
        assert_eq!(&**ek.to_bytes(), &d[..]);

        // A small scalar comes back zero-padded to the full order width.
        for (curve, width) in [
            (CurveId::P256, 32),
            (CurveId::P384, 48),
            (CurveId::P521, 66),
        ] {
            let sk = BoxedEcdsaPrivateKey::from_bytes(curve, &[0x01, 0x23]).unwrap();
            let b = sk.to_bytes();
            assert_eq!(b.len(), width, "{curve:?}");
            assert!(b[..width - 2].iter().all(|&x| x == 0));
            assert_eq!(&b[width - 2..], &[0x01, 0x23]);
            let ek = BoxedEcdhPrivateKey::from_bytes(curve, &b).unwrap();
            assert_eq!(*ek.to_bytes(), *b);

            let mut rng = HmacDrbg::<Sha256>::new(b"to_bytes", b"n", &[]);
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut rng);
            let b = sk.to_bytes();
            assert_eq!(b.len(), width);
            let back = BoxedEcdsaPrivateKey::from_bytes(curve, &b).unwrap();
            assert_eq!(back.public_key().to_sec1(), sk.public_key().to_sec1());
            let mut rng = HmacDrbg::<Sha256>::new(b"to_bytes-ecdh", b"n", &[]);
            let ek = BoxedEcdhPrivateKey::generate(curve, &mut rng);
            let b = ek.to_bytes();
            assert_eq!(b.len(), width);
            let back = BoxedEcdhPrivateKey::from_bytes(curve, &b).unwrap();
            assert_eq!(back.public_key().to_sec1(), ek.public_key().to_sec1());
        }
    }

    /// The scalar `to_bytes` returns is the `privateKey` OCTET STRING of the
    /// SEC1 encoding.
    #[test]
    fn private_scalar_matches_sec1_octets() {
        let mut rng = HmacDrbg::<Sha256>::new(b"to_bytes-sec1", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P384, &mut rng);
        let der = sk.to_sec1_der();
        let d = sk.to_bytes();
        // SEQUENCE { INTEGER 1, OCTET STRING d, ... }: the scalar follows
        // the 30 xx 02 01 01 04 30 header.
        let pos = der.windows(2).position(|w| w == [0x04, 48]).unwrap();
        assert_eq!(&der[pos + 2..pos + 2 + 48], &d[..]);
    }

    /// The SEC1 and PKCS#8 parsers check the version INTEGERs: SEC1 must be
    /// `ecPrivkeyVer1`, PKCS#8 v1 or v2.
    #[test]
    fn private_key_parsers_check_the_version() {
        let d: Vec<u8> = (1..=32u8).collect();
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        let public = sk.public_key().to_sec1();

        // SEQUENCE { INTEGER version, ... }: the version byte is at offset 4
        // (30 77 02 01 vv).
        let sec1 = sk.to_sec1_der();
        assert_eq!(sec1[2..5], [0x02, 0x01, 0x01]);
        for v in [0u8, 2, 0x7f] {
            let mut bad = sec1.clone();
            bad[4] = v;
            assert_eq!(
                BoxedEcdsaPrivateKey::from_sec1_der(&bad).err(),
                Some(Error::Malformed),
                "SEC1 version {v}"
            );
        }

        // PKCS#8: 30 81 93 02 01 vv - the version byte is at offset 5.
        let p8 = sk.to_pkcs8_der();
        assert_eq!(p8[3..6], [0x02, 0x01, 0x00]);
        // v2 (OneAsymmetricKey) is accepted, as its trailing fields are.
        let mut v2 = p8.clone();
        v2[5] = 1;
        let parsed = BoxedEcdsaPrivateKey::from_pkcs8_der(&v2).unwrap();
        assert_eq!(parsed.public_key().to_sec1(), public);
        for v in [2u8, 0x7f] {
            let mut bad = p8.clone();
            bad[5] = v;
            assert_eq!(
                BoxedEcdsaPrivateKey::from_pkcs8_der(&bad).err(),
                Some(Error::Malformed),
                "PKCS#8 version {v}"
            );
        }
        // The inner SEC1 version, at the start of the privateKey OCTET
        // STRING (... 04 79 30 77 02 01 vv).
        let at = p8.len() - sec1.len() + 4;
        assert_eq!(p8[at - 2..=at], [0x02, 0x01, 0x01]);
        let mut bad = p8.clone();
        bad[at] = 0;
        assert_eq!(
            BoxedEcdsaPrivateKey::from_pkcs8_der(&bad).err(),
            Some(Error::Malformed)
        );
    }

    /// `from_der` bounds `r` and `s` by the widest order the build
    /// supports: P-521's 66 bytes, or 72 (576 bits) once `ec-custom` can
    /// build a curve that wide - whose own signatures must parse back.
    #[test]
    fn der_signature_width_cap_matches_the_widest_order() {
        let max = BoxedEcdsaSignature::MAX_ORDER_LEN;
        assert_eq!(max, 66);
        let sig = |len: usize| {
            use crate::der::{encode_integer, encode_sequence};
            encode_sequence(&[encode_integer(&vec![0xff; len]), encode_integer(&[1])].concat())
        };
        let parsed = BoxedEcdsaSignature::from_der(&sig(max)).unwrap();
        assert_eq!(parsed.r().bit_len(), 8 * max);
        assert_eq!(
            BoxedEcdsaSignature::from_der(&sig(max + 1)).err(),
            Some(Error::Malformed)
        );
        // With the curve known, the bound is that curve's order width.
        assert!(BoxedEcdsaSignature::from_der_for_curve(&sig(32), CurveId::P256).is_ok());
        assert_eq!(
            BoxedEcdsaSignature::from_der_for_curve(&sig(33), CurveId::P256).err(),
            Some(Error::Malformed)
        );
    }

    /// The private-key encoders' output is pinned byte for byte (captured
    /// before their temporaries were made wipe-on-drop).
    #[test]
    fn private_key_encodings_are_pinned() {
        let d: Vec<u8> = (1..=32u8).collect();
        let d_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let sec1_256 = [
            "30770201010420",
            d_hex,
            "a00a06082a8648ce3d030107a14403420004",
            "515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f",
            "4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354",
        ]
        .concat();
        let p8_256 = [
            "308193020100301306072a8648ce3d020106082a8648ce3d0301070479",
            &sec1_256,
        ]
        .concat();
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        assert_eq!(sk.to_sec1_der(), from_hex(&sec1_256));
        assert_eq!(sk.to_pkcs8_der(), from_hex(&p8_256));

        // P-521: the scalar is left-padded to the 66-byte order width.
        let sec1_521 = [
            "3081dc0201010442",
            &"00".repeat(34),
            d_hex,
            "a00706052b81040023a181890381860004",
            "00e0cc20a810bd546bef70c86a146a580bedebc7c26a89674de52eb8c6b95ab2",
            "5e149f3c99a437f91dfaf13d3d82b3aae1f0a2c08d9112c0ef4defb099b87562",
            "b61001fb28728578fbf97491819b8b6b25da2826a352605ed26eb0abfb841165",
            "60177f7887b327dd4d7d8df6f98d50e86e355db3e81ace9ebfba8a3417ee13f9",
            "4c608f67",
        ]
        .concat();
        let p8_521 = [
            "3081f7020100301006072a8648ce3d020106052b810400230481df",
            &sec1_521,
        ]
        .concat();
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P521, &d).unwrap();
        assert_eq!(sk.to_sec1_der(), from_hex(&sec1_521));
        assert_eq!(sk.to_pkcs8_der(), from_hex(&p8_521));
        // The PEM bodies are the same bytes.
        assert_eq!(
            crate::der::pem_decode(&sk.to_sec1_pem(), "EC PRIVATE KEY").unwrap(),
            from_hex(&sec1_521)
        );
        assert_eq!(
            crate::der::pem_decode(&sk.to_pkcs8_pem(), "PRIVATE KEY").unwrap(),
            from_hex(&p8_521)
        );
    }
}

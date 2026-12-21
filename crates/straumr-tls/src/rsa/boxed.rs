//! Runtime-sized RSA keys.
//!
//! [`BoxedRsaPublicKey`]/[`BoxedRsaPrivateKey`] hold their modulus as a
//! [`BoxedUint`], so they accept keys of a size only known at runtime (e.g.
//! parsed from a certificate). They share the EMSA padding code in
//! [`super::emsa`] with the const-generic keys, so PKCS#1 v1.5 and PSS behave
//! identically.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use alloc::vec;
use alloc::vec::Vec;

use super::emsa::{self, RawPrivate, RawPublic};
use super::{Error, Pkcs1Digest, PssShake};
use crate::bignum::{BoxedMontModulus, BoxedUint};
use crate::ct::ConstantTimeEq;
use crate::hash::{Digest, HmacSha256};
#[cfg(test)]
use crate::rng::CryptoRng;
use crate::rng::RngCore;
use crate::rsa::blinding::BlindingCache;
use core::sync::atomic::{AtomicU32, Ordering};

/// A runtime-sized RSA public key.
#[derive(Clone, Debug)]
pub struct BoxedRsaPublicKey {
    n: BoxedUint,
    e: BoxedUint,
    mont: BoxedMontModulus,
    /// Modulus length in octets.
    k: usize,
}

/// A runtime-sized RSA private key (signing uses `c^d mod n`; the prime factors
/// `p`, `q` are kept when the key was generated here, enabling PKCS#1 export
/// with CRT parameters, and are zero for keys imported without them).
///
/// # Multi-prime keys
///
/// RFC 8017 §3.2 multi-prime keys (`RSAPrivateKey` `version = 1` with
/// `otherPrimeInfos`, `n = p · q · r₃ ⋯ rᵤ`) are accepted by the PKCS#1 /
/// PKCS#8 parsers and by
/// [`from_components_with_other_primes`](Self::from_components_with_other_primes);
/// the extra primes are kept, the private operation runs the `u`-prime CRT
/// (RFC 8017 §5.1.2 step 2.b, Garner) under the same blinding and fault
/// check as the two-prime path, and the key re-serializes as `version = 1`.
/// Generating multi-prime keys is not supported. The public key is `(n, e)`
/// as always.
///
/// # Side-channel protection
///
/// When the prime factors are known the raw private operation runs Coron's
/// base blinding (see [`RsaPrivateKey`](super::RsaPrivateKey) for the full
/// recipe). The blinder is `HMAC-SHA256(seed, counter ‖ salt ‖ c)` - keyed by
/// a digest of `d`, so unpredictable without the private key, mixed with a
/// per-key operation counter, so replaying a ciphertext does not replay a
/// byte-identical computation, and with a random salt (fresh per operation
/// where the target has an OS CSPRNG, else per key instance) so that the
/// sequence is not predictable from the counter alone and clones / forks do
/// not replay each other. That freshness is what stops an attacker from
/// averaging many traces of the same exponentiation; without it the residual
/// data-dependent signal accumulates coherently while noise falls as
/// `1/√N`. This does not make the exponentiation trace-proof, it removes the
/// replay primitive.
///
/// Keys imported with [`from_components`](Self::from_components) (no primes)
/// fall back to plain `c^d mod n`; the constant-time Montgomery ladder still
/// applies, but base-blinding cannot.
pub struct BoxedRsaPrivateKey {
    n: BoxedUint,
    e: BoxedUint,
    d: BoxedUint,
    p: BoxedUint,
    q: BoxedUint,
    /// The primes beyond `p` and `q` of a multi-prime key (RFC 8017 §3.2
    /// `r_3 ... r_u`, in `otherPrimeInfos` order); empty for a two-prime key.
    other_primes: Vec<BoxedUint>,
    mont: BoxedMontModulus,
    k: usize,
    /// `φ(n) − 1 = ∏(rᵢ − 1) − 1` when the primes are known; `None` when
    /// the key was imported without them (then blinding is disabled).
    phi_n_minus_1: Option<BoxedUint>,
    /// CRT parameters (`dP`, `dQ`, `qInv`, Fermat exponents, and the
    /// per-extra-prime `(dᵢ, tᵢ)` of a multi-prime key) when the primes are
    /// known and usable; `None` disables the CRT fast path. Boxed so the
    /// extra `BoxedUint`s don't bloat every `AnyPrivateKey`.
    crt: Option<alloc::boxed::Box<BoxedRsaCrt>>,
    /// HMAC-SHA256 key (derived from `d`) for per-call blinding values.
    blinding_seed: [u8; 32],
    /// Per-key operation counter, mixed into every blinder so that repeating a
    /// ciphertext does not repeat the blinded computation. `AtomicU32` (not
    /// `u64`) because some 32-bit targets (e.g. 32-bit PowerPC and MIPS)
    /// have no 64-bit atomics.
    blind_counter: AtomicU32,
    /// The cached blinding pair of the two-prime CRT path (see
    /// [`super::blinding`]); empty on construction and on `Clone`.
    blind_cache: BlindingCache,
}

// Manual `Clone`: `AtomicU32` is not `Clone`. The clone starts from the
// original's current counter value.
impl Clone for BoxedRsaPrivateKey {
    fn clone(&self) -> Self {
        BoxedRsaPrivateKey {
            n: self.n.clone(),
            e: self.e.clone(),
            d: self.d.clone(),
            p: self.p.clone(),
            q: self.q.clone(),
            other_primes: self.other_primes.clone(),
            mont: self.mont.clone(),
            k: self.k,
            phi_n_minus_1: self.phi_n_minus_1.clone(),
            crt: self.crt.clone(),
            blinding_seed: self.blinding_seed,
            blind_counter: AtomicU32::new(self.blind_counter.load(Ordering::Relaxed)),
            // An empty blinding cache: the clone's blinders diverge from
            // the original's through each operation's salt.
            blind_cache: BlindingCache::new(self.mont.limbs()),
        }
    }
}

// Manual impl instead of `#[derive(Debug)]`: the derive printed `d`, `p`,
// `q`, `phi_n_minus_1`, the CRT parameters, and the blinding seed - a whole
// private key leaked into any log line that formats the struct. Only the
// public half is shown. (Kept as an impl rather than dropped entirely:
// removing the trait bound would be a breaking change for downstream code
// that formats key-bearing containers.)
impl core::fmt::Debug for BoxedRsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoxedRsaPrivateKey")
            .field("n", &self.n)
            .field("e", &self.e)
            .field("k", &self.k)
            .finish_non_exhaustive()
    }
}

impl Drop for BoxedRsaPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of every secret-bearing field. `n`, `e`, `mont`,
        // and `k` are public; `d`, `p`, `q`, `phi_n_minus_1`, and the
        // HMAC-SHA256 blinding seed all leak information about the secret
        // key and must be cleared. The volatile stores inside
        // `BoxedUint::zeroize` keep LLVM from eliding the writes.
        self.d.zeroize();
        self.p.zeroize();
        self.q.zeroize();
        for r in &mut self.other_primes {
            r.zeroize();
        }
        if let Some(phi) = self.phi_n_minus_1.as_mut() {
            phi.zeroize();
        }
        crate::zeroize::Zeroize::zeroize(&mut self.blinding_seed);
    }
}

impl crate::zeroize::ZeroizeOnDrop for BoxedRsaPrivateKey {}

/// Computes `φ(n) − 1 = ∏(rᵢ − 1) − 1` from the primes (if all are nonzero)
/// and the blinding HMAC key (always). `primes` is `p`, `q`, then any extra
/// primes of a multi-prime key.
fn derive_blinding_boxed(primes: &[&BoxedUint], d: &BoxedUint) -> (Option<BoxedUint>, [u8; 32]) {
    // "Does the key carry its primes" is a public property of the key (it
    // selects the blinded or the plain private path); the zero test itself
    // scans every limb of every prime.
    let missing = primes
        .iter()
        .fold(crate::ct::Choice::from(0), |acc, r| acc | r.ct_is_zero());
    let phi_n_minus_1 = if missing.declassify() {
        None
    } else {
        let one = BoxedUint::from_u64(1);
        let mut phi = one.clone();
        for r in primes {
            phi = phi.mul(&r.sub(&one));
        }
        Some(phi.sub(&one))
    };

    let seed = crate::rsa::blinding::derive_seed(d.as_limbs());
    (phi_n_minus_1, seed)
}

/// Precomputed CRT parameters for the runtime-sized private key: the
/// half-width exponents `dP`/`dQ`, the recombination coefficient
/// `qInv = q⁻¹ mod p`, and the Fermat exponents `p−2`/`q−2` used to invert
/// the per-call blinder inside each prime field. Everything here is derived
/// from (and as secret as) the prime factors.
#[derive(Clone)]
pub(crate) struct BoxedRsaCrt {
    dp: BoxedUint,
    dq: BoxedUint,
    qinv: BoxedUint,
    pm2: BoxedUint,
    qm2: BoxedUint,
    /// Montgomery contexts for the two primes. They depend only on `p`/`q`, so
    /// they are built once with the rest of the CRT parameters rather than on
    /// every private-key operation - constructing one costs about 100 us at
    /// 1024 bits (it reduces R² into the field), and the signing path needs
    /// two, which was ~9% of an RSA-2048 signature.
    mont_p: BoxedMontModulus,
    mont_q: BoxedMontModulus,
    /// The `(dᵢ, tᵢ)` of each extra prime of a multi-prime key (RFC 8017
    /// §3.2, in `otherPrimeInfos` order); empty for a two-prime key.
    others: Vec<BoxedRsaOtherPrime>,
}

/// CRT parameters of one extra prime `rᵢ` (`i ≥ 3`) of a multi-prime key:
/// the exponent `dᵢ = d mod (rᵢ − 1)`, the coefficient
/// `tᵢ = (r₁ ⋯ rᵢ₋₁)⁻¹ mod rᵢ`, the Fermat exponent `rᵢ − 2` for the
/// blinder inverse, and the Montgomery context for `rᵢ`. As secret as the
/// prime itself.
#[derive(Clone)]
pub(crate) struct BoxedRsaOtherPrime {
    d: BoxedUint,
    t: BoxedUint,
    rm2: BoxedUint,
    mont: BoxedMontModulus,
}

impl Drop for BoxedRsaOtherPrime {
    fn drop(&mut self) {
        self.d.zeroize();
        self.t.zeroize();
        self.rm2.zeroize();
        // `mont` holds `rᵢ` and is wiped by its own `Drop`.
    }
}

impl Drop for BoxedRsaCrt {
    fn drop(&mut self) {
        self.dp.zeroize();
        self.dq.zeroize();
        self.qinv.zeroize();
        self.pm2.zeroize();
        self.qm2.zeroize();
        // `mont_p` / `mont_q` hold `p` and `q` (plus their R² values) and are
        // wiped by `BoxedMontModulus`'s own `Drop`, which runs right after
        // this one; each `others` entry wipes itself.
    }
}

impl core::fmt::Debug for BoxedRsaCrt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Every field is secret key material - never print it.
        f.write_str("BoxedRsaCrt(<redacted>)")
    }
}

/// Derives the CRT parameters from the prime factors, or `None` when the key
/// has no (usable) primes. `qInv` is computed as `q^(p−2) mod p` through the
/// constant-time Montgomery ladder rather than `inv_mod_boxed` (whose binary
/// GCD is variable-time in its operands - fine for the one-time DER export,
/// not for something derived on every key parse); likewise each multi-prime
/// coefficient `tᵢ = (r₁ ⋯ rᵢ₋₁)^(rᵢ−2) mod rᵢ`. Degenerate primes (even,
/// tiny, or equal) yield `None`; a key whose primes merely *lie* (wrong
/// factors for `n`) still gets parameters, and the fault check in
/// [`raw_private_blinded_boxed`] routes it to the non-CRT path at runtime.
fn derive_crt_boxed(
    p: &BoxedUint,
    q: &BoxedUint,
    other_primes: &[BoxedUint],
    d: &BoxedUint,
) -> Option<alloc::boxed::Box<BoxedRsaCrt>> {
    // `r ≥ 4` (bit length ≥ 3) and odd, evaluated without scanning the
    // secret prime's limbs; the verdict ("this key has usable primes") is a
    // public property of the key - it selects the CRT or full-width path.
    let usable = |r: &BoxedUint| {
        let odd = crate::ct::Choice::from((r.as_limbs().first().copied().unwrap_or(0) & 1) as u8);
        (odd & !r.shr_bits(2).ct_is_zero()).declassify()
    };
    if !usable(p) || !usable(q) || !other_primes.iter().all(usable) {
        return None;
    }
    // Pairwise distinct: `p, q, r₃ ... rᵤ` are secret, so each comparison is
    // the constant-time limb compare; the verdict is public, like `usable`.
    let mut all: Vec<&BoxedUint> = Vec::with_capacity(2 + other_primes.len());
    all.push(p);
    all.push(q);
    all.extend(other_primes.iter());
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            if a.ct_eq(b).declassify() {
                return None;
            }
        }
    }
    let one = BoxedUint::from_u64(1);
    let two = BoxedUint::from_u64(2);
    let pm2 = p.sub(&two);
    let qm2 = q.sub(&two);
    let dp = d.reduce(&p.sub(&one));
    let dq = d.reduce(&q.sub(&one));
    let mont_p = BoxedMontModulus::new(p);
    let mont_q = BoxedMontModulus::new(q);
    let qinv = mont_p.pow(&mont_p.reduce(q), &pm2);
    // RFC 8017 §3.2: tᵢ = (r₁ · r₂ ⋯ rᵢ₋₁)⁻¹ mod rᵢ, with r₁ = p, r₂ = q.
    // `prod` is the running product of the preceding primes - secret
    // (it factors `n`), so it is wiped once the last coefficient is out.
    let mut prod = p.mul(q);
    let mut others = Vec::with_capacity(other_primes.len());
    for r in other_primes {
        let rm2 = r.sub(&two);
        let mont = BoxedMontModulus::new(r);
        let t = mont.pow(&mont.reduce(&prod), &rm2);
        others.push(BoxedRsaOtherPrime {
            d: d.reduce(&r.sub(&one)),
            t,
            rm2,
            mont,
        });
        prod = prod.mul(r);
    }
    prod.zeroize();
    Some(alloc::boxed::Box::new(BoxedRsaCrt {
        dp,
        dq,
        qinv,
        pm2,
        qm2,
        mont_p,
        mont_q,
        others,
    }))
}

/// Derives the per-call blinder `r` - `HMAC-SHA256(seed, nonce ‖ salt ‖ c)`, keyed by
/// the key-bound seed - reduced into `[2, n)`. `nonce` is the caller's
/// per-operation counter: it is what makes two operations on the *same*
/// ciphertext use different blinders, so an attacker cannot replay a
/// ciphertext and average traces of a byte-identical computation.
fn derive_blinder_boxed(
    mont: &BoxedMontModulus,
    blinding_seed: &[u8; 32],
    k_bytes: usize,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> BoxedUint {
    let c_bytes = c.to_be_bytes(k_bytes);
    // Reserve a whole number of HMAC tags: the loop appends 32 bytes at a
    // time and only stops once `k_bytes` are present, so for a modulus
    // length that is not a multiple of 32 (a 2056-bit key, say) the last
    // tag would overrun a `k_bytes` capacity. A `Vec` that grows copies its
    // contents and frees the old buffer *unwiped*, leaving most of the
    // blinder on the heap; sized up front, the buffer below is the only
    // copy and `wipe` reaches all of it.
    let reserved = k_bytes.div_ceil(32) * 32;
    let mut blinder_bytes = Vec::with_capacity(reserved);
    let cap = blinder_bytes.capacity();
    debug_assert!(cap >= reserved);
    let mut counter: u32 = 0;
    // Key the HMAC once; each chunk continues from a clone of that state.
    let keyed = HmacSha256::new(blinding_seed);
    while blinder_bytes.len() < k_bytes {
        let mut m = keyed.clone();
        m.update(b"r");
        m.update(&counter.to_be_bytes());
        m.update(&nonce.to_be_bytes());
        // Random salt (see the struct docs): the counter is predictable and
        // copied by `Clone` / inherited across `fork(2)`, so on its own it
        // does not make the blinder sequence unpredictable.
        m.update(salt);
        m.update(&c_bytes);
        let tag = m.finalize();
        blinder_bytes.extend_from_slice(tag.as_ref());
        counter += 1;
    }
    debug_assert_eq!(
        blinder_bytes.capacity(),
        cap,
        "derive_blinder_boxed: the blinder buffer must not reallocate"
    );
    blinder_bytes.truncate(k_bytes);
    let r_raw = BoxedUint::from_be_bytes(&blinder_bytes);
    // The blinder is as secret as the private exponent it masks: wipe the
    // byte form now that it lives in `r_raw` (a `BoxedUint`, which zeroizes
    // itself on drop).
    crate::zeroize::Zeroize::zeroize(&mut blinder_bytes[..]);
    let r = mont.reduce(&r_raw);
    // The blinder is secret: replace the two degenerate values by a masked
    // select rather than an early-exit compare.
    let degenerate = r.ct_is_zero() | r.ct_eq(&BoxedUint::from_u64(1));
    BoxedUint::conditional_select(&BoxedUint::from_u64(2), &r, degenerate)
}

/// Base-blinded raw RSA private op via the CRT: two half-width
/// exponentiations instead of one full-width one (~4× fewer limb
/// multiplications), with the blinder inverted per prime by Fermat - folded
/// into the same joint (Straus) ladder as the unblinding exponentiation, so
/// the inverse costs extra multiplies but no extra squarings.
///
/// ```text
///   c_blind = c · r^e mod n            (pow_public: e is public, base CT)
///   m_p     = (c_blind mod p)^dP · r^(p−2) mod p    ( = m·r·r⁻¹ = m mod p )
///   m_q     = (c_blind mod q)^dQ · r^(q−2) mod q
///   m       = m_q + q · (qInv·(m_p − m_q) mod p)    (Garner)
/// ```
///
/// A multi-prime key (RFC 8017 §5.1.2 step 2.b) continues the Garner
/// recombination over its extra primes, each with the same blinded
/// exponentiation and Fermat blinder inverse:
///
/// ```text
///   R = p · q
///   for i = 3 ... u:
///     m_i = (c_blind mod rᵢ)^dᵢ · r^(rᵢ−2) mod rᵢ
///     h   = tᵢ · (m_i − (m mod rᵢ)) mod rᵢ
///     m   = m + R · h;  R = R · rᵢ
/// ```
///
/// Every exponentiation runs the constant-time windowed ladder with secret
/// exponents of public width; the reductions mod each prime are
/// constant-time long division, and `sub_mod` / `mul_mod` / the widening
/// `add` and `mul` have operand-independent schedules. The caller MUST
/// fault-check the result (`m^e ≡ c mod n`) before releasing it: a fault in
/// one CRT half - or a key imported with inconsistent primes - otherwise
/// yields output that factors `n` (Boneh-DeMillo-Lipton).
fn raw_private_crt_blinded(
    key: &BoxedRsaPrivateKey,
    crt: &BoxedRsaCrt,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> BoxedUint {
    let mont = &key.mont;
    let mut r = derive_blinder_boxed(mont, &key.blinding_seed, key.k, nonce, salt, c);
    let mut r_e = mont.pow_public(&r, &key.e);
    let mut c_blind = mont.mul_mod(c, &r_e);

    let mont_p = &crt.mont_p;
    let mont_q = &crt.mont_q;

    let half = |mp: &BoxedMontModulus, dx: &BoxedUint, xm2: &BoxedUint| {
        let mut cx = mp.reduce(&c_blind);
        let mut rx = mp.reduce(&r);
        // cx^dx · rx^(x−2) in one joint ladder: the Fermat inverse of the
        // blinder shares the unblinding exponentiation's squarings. Both
        // exponents are below the prime, so its (public) width bounds them.
        let mx = mp.pow2_bits(&cx, dx, &rx, xm2, 64 * mp.limbs());
        cx.zeroize();
        rx.zeroize();
        mx
    };
    // The two halves are independent: run them as one pair (in lock step on
    // the IFMA backend).
    let (mut m_p, mut m_q) = {
        let mut cp = mont_p.reduce(&c_blind);
        let mut rp = mont_p.reduce(&r);
        let mut cq = mont_q.reduce(&c_blind);
        let mut rq = mont_q.reduce(&r);
        let bits = 64 * mont_p.limbs().max(mont_q.limbs());
        let out = BoxedMontModulus::pow2_bits_pair(
            mont_p,
            (&cp, &crt.dp, &rp, &crt.pm2),
            mont_q,
            (&cq, &crt.dq, &rq, &crt.qm2),
            bits,
        );
        cp.zeroize();
        rp.zeroize();
        cq.zeroize();
        rq.zeroize();
        out
    };

    let mut m = garner(key, crt, &m_p, &m_q);

    r_e.zeroize();
    m_p.zeroize();
    m_q.zeroize();

    // Multi-prime continuation (RFC 8017 §5.1.2 step 2.b.v): `m` is so far
    // the residue mod `R = p·q`; each extra prime lifts it to mod `R·rᵢ`.
    // `big_r` is a partial product of the primes - secret past `p·q`.
    if !crt.others.is_empty() {
        let mut big_r = key.p.mul(&key.q);
        for (op, r_i) in crt.others.iter().zip(key.other_primes.iter()) {
            let mut m_i = half(&op.mont, &op.d, &op.rm2);
            let mut m_mod_r = op.mont.reduce(&m);
            let mut diff = op.mont.sub_mod(&m_i, &m_mod_r);
            let mut h = op.mont.mul_mod(&diff, &op.t);
            let mut lifted = m.add(&big_r.mul(&h));
            core::mem::swap(&mut m, &mut lifted);
            lifted.zeroize();
            let mut next_r = big_r.mul(r_i);
            core::mem::swap(&mut big_r, &mut next_r);
            next_r.zeroize();
            m_i.zeroize();
            m_mod_r.zeroize();
            diff.zeroize();
            h.zeroize();
        }
        big_r.zeroize();
    }

    r.zeroize();
    c_blind.zeroize();
    m
}

/// Garner recombination of the two-prime CRT residues:
/// `m = m_q + q·(qInv·(m_p − m_q) mod p)`, the value below `p·q` congruent
/// to `m_p` mod `p` and `m_q` mod `q`. Constant-time arithmetic throughout
/// (masked `sub_mod`, Montgomery `mul_mod`, fixed-schedule `add` / `mul`).
fn garner(
    key: &BoxedRsaPrivateKey,
    crt: &BoxedRsaCrt,
    m_p: &BoxedUint,
    m_q: &BoxedUint,
) -> BoxedUint {
    let mont_p = &crt.mont_p;
    let mut m_q_mod_p = mont_p.reduce(m_q);
    let mut diff = mont_p.sub_mod(m_p, &m_q_mod_p);
    let mut h = mont_p.mul_mod(&diff, &crt.qinv);
    let mut qh = key.q.mul(&h);
    let m = m_q.add(&qh);
    m_q_mod_p.zeroize();
    diff.zeroize();
    h.zeroize();
    qh.zeroize();
    m
}

/// The per-operation multiplier index `t ∈ 0..16` of the cached blinding
/// walk (see [`super::blinding`]): four bits of
/// `HMAC-SHA256(seed, "t" ‖ nonce ‖ salt)`, so fresh whenever the salt is
/// (OS entropy per operation) and unpredictable without the key otherwise.
fn blind_walk_index(blinding_seed: &[u8; 32], nonce: u32, salt: &[u8; 16]) -> usize {
    let mut m = HmacSha256::new(blinding_seed);
    m.update(b"t");
    m.update(&nonce.to_be_bytes());
    m.update(salt);
    let tag = m.finalize();
    (tag.as_ref()[0] & 0x0f) as usize
}

/// A fresh blinding base for the cache: `(xᵉ, x⁻¹) mod n` for an
/// HMAC-derived `x` ([`derive_blinder_boxed`]), with `x⁻¹` by Fermat in each
/// prime field (`x^(p−2)`, `x^(q−2)`, run as one pair) and Garner. `None`
/// when `x` is not invertible mod `n` (only if it shares a factor with `n`,
/// or the key's primes are inconsistent) - checked by `x·x⁻¹ ≡ 1`.
fn fresh_blinding_base(
    key: &BoxedRsaPrivateKey,
    crt: &BoxedRsaCrt,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Option<(BoxedUint, BoxedUint)> {
    let mont = &key.mont;
    let (mont_p, mont_q) = (&crt.mont_p, &crt.mont_q);
    let mut x = derive_blinder_boxed(mont, &key.blinding_seed, key.k, nonce, salt, c);
    let mut xp = mont_p.reduce(&x);
    let mut xq = mont_q.reduce(&x);
    let bits = 64 * mont_p.limbs().max(mont_q.limbs());
    let (mut ip, mut iq) =
        BoxedMontModulus::pow_bits_pair(mont_p, &xp, &crt.pm2, mont_q, &xq, &crt.qm2, bits);
    let mut xinv = garner(key, crt, &ip, &iq);
    let mut check = mont.mul_mod(&x, &xinv);
    // Public verdict: true for every consistent key.
    let ok = check.ct_eq(&BoxedUint::from_u64(1)).declassify();
    let xe = mont.pow_public(&x, &key.e);
    for v in [&mut x, &mut xp, &mut xq, &mut ip, &mut iq, &mut check] {
        v.zeroize();
    }
    if ok {
        Some((xe, xinv))
    } else {
        let mut xe = xe;
        xe.zeroize();
        xinv.zeroize();
        None
    }
}

/// The two-prime CRT private op with a cached blinding pair
/// ([`super::blinding`]): `m = ((c·rᵉ)^d mod n)·r⁻¹`, the exponentiation
/// split by the CRT into `(c·rᵉ mod p)^dP` and `(c·rᵉ mod q)^dQ` - plain
/// fixed-window ladders, run as one pair - and recombined by Garner. No
/// inversion and no `rᵉ` exponentiation per operation: the cache hands out
/// the pair after a few multiplications.
///
/// `None` when the cache is busy (another thread is in it) or could not be
/// refreshed; the caller then runs [`raw_private_crt_blinded`]. Like that
/// path, the result MUST be fault-checked before release.
fn raw_private_crt_cached(
    key: &BoxedRsaPrivateKey,
    crt: &BoxedRsaCrt,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Option<BoxedUint> {
    let mont = &key.mont;
    let t = blind_walk_index(&key.blinding_seed, nonce, salt);
    let (mut a, mut b) = key
        .blind_cache
        .take(mont, t, || fresh_blinding_base(key, crt, nonce, salt, c))?;
    // `a`, `b` are in Montgomery form, so one Montgomery multiply by a plain
    // value yields the plain product.
    let mut cb = mont.mont_mul(c, &a);
    let (mont_p, mont_q) = (&crt.mont_p, &crt.mont_q);
    let mut cp = mont_p.reduce(&cb);
    let mut cq = mont_q.reduce(&cb);
    let bits = 64 * mont_p.limbs().max(mont_q.limbs());
    let (mut m_p, mut m_q) =
        BoxedMontModulus::pow_bits_pair(mont_p, &cp, &crt.dp, mont_q, &cq, &crt.dq, bits);
    let mut mr = garner(key, crt, &m_p, &m_q);
    let m = mont.mont_mul(&mr, &b);
    for v in [
        &mut a, &mut b, &mut cb, &mut cp, &mut cq, &mut m_p, &mut m_q, &mut mr,
    ] {
        v.zeroize();
    }
    Some(m)
}

/// The full-width (non-CRT) base-blinded private op, `c^d mod n`.
fn raw_private_full_width(
    key: &BoxedRsaPrivateKey,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> BoxedUint {
    let mont = &key.mont;
    let phi_n_minus_1 = match key.phi_n_minus_1.as_ref() {
        Some(v) => v,
        None => return mont.pow(c, &key.d), // imported key without primes
    };

    let r = derive_blinder_boxed(mont, &key.blinding_seed, key.k, nonce, salt, c);
    // `e` is public, so the exponent-length ladder applies (still branchless
    // and constant-time in the secret base `r`).
    let r_e = mont.pow_public(&r, &key.e);
    let c_blind = mont.mul_mod(c, &r_e);
    // c_blind^d · r^(φ(n)−1) - the unblinding and the Fermat inverse of the
    // blinder in one joint ladder. The bound is the (public) storage width
    // of the exponents, padded to the modulus as `pow` does.
    let bits = 64 * mont.limbs().max(key.d.limbs()).max(phi_n_minus_1.limbs());
    mont.pow2_bits(&c_blind, &key.d, &r, phi_n_minus_1, bits)
}

/// Base-blinded raw RSA private op for the runtime-sized key.
///
/// With CRT parameters available this runs [`raw_private_crt_blinded`] and
/// fault-checks the result with the (cheap, public-exponent) `m^e ≡ c mod n`
/// before releasing it, so a faulted CRT half can never escape
/// (Boneh-DeMillo-Lipton). On mismatch it recomputes with the full-width
/// path - and fault-checks *that* too: releasing an unverified full-width
/// result would hand back exactly the value the CRT check just refused to
/// trust. If the recomputation also fails to verify (a transient fault on
/// both attempts, or a key whose `e`, `d` and `n` are not consistent), the
/// op returns zero: a value that cannot be a valid signature or a
/// well-padded plaintext, so every caller fails closed instead of emitting
/// something an attacker could use to factor `n`.
pub(super) fn raw_private_blinded_boxed(
    key: &BoxedRsaPrivateKey,
    c: &BoxedUint,
    salt: &[u8; 16],
) -> BoxedUint {
    raw_private_checked_boxed(key, c, salt).unwrap_or_else(|| BoxedUint::zero(1))
}

/// [`raw_private_blinded_boxed`] with the double fault-check failure
/// reported as `None` instead of folded into a zero result. The padded
/// schemes want the zero (it fails every padding / signature check on its
/// own); the public [`BoxedRsaPrivateKey::raw_private`] has no padding to
/// fail, and `0` is the legitimate image of `c = 0`, so it needs the
/// distinction.
fn raw_private_checked_boxed(
    key: &BoxedRsaPrivateKey,
    c: &BoxedUint,
    salt: &[u8; 16],
) -> Option<BoxedUint> {
    let mont = &key.mont;
    // One counter bump per private operation. `Relaxed` is enough: the value
    // only has to differ between operations, it orders nothing else.
    let nonce = key.blind_counter.fetch_add(1, Ordering::Relaxed);
    let Some(crt) = key.crt.as_deref() else {
        return Some(raw_private_full_width(key, nonce, salt, c));
    };

    // Two-prime keys take the cached-blinding path unless another thread
    // holds the cache; multi-prime keys always the stateless one.
    let cached = if crt.others.is_empty() {
        raw_private_crt_cached(key, crt, nonce, salt, c)
    } else {
        None
    };
    let m = match cached {
        Some(m) => m,
        None => raw_private_crt_blinded(key, crt, nonce, salt, c),
    };
    // `c` is public in every caller (a ciphertext or an EMSA-encoded
    // digest), so the variable-time `lt` shortcut leaks nothing.
    let n = mont.modulus();
    let c_mod_n = if c.lt(&n) { c.clone() } else { mont.reduce(c) };
    // `m^e` is compared with the constant-time limb compare (the variable-
    // time `==` would scan a value derived from the secret `m`); the
    // verdict is public - it is `true` for every fault-free operation.
    if mont.pow_public(&m, &key.e).ct_eq(&c_mod_n).declassify() {
        return Some(m);
    }
    let mut m2 = raw_private_full_width(key, nonce, salt, c);
    if mont.pow_public(&m2, &key.e).ct_eq(&c_mod_n).declassify() {
        return Some(m2);
    }
    m2.zeroize();
    None
}

/// Smallest modulus [`BoxedRsaPrivateKey::generate`] /
/// [`try_generate`](BoxedRsaPrivateKey::try_generate) produce and
/// [`from_crt_components`](BoxedRsaPrivateKey::from_crt_components) accepts:
/// [`RsaPolicy::LEGACY`]'s floor, so every generated key reads back under it.
///
/// Far below anything secure - a 256-bit modulus factors in minutes - and
/// below the default parse floor; it exists for interop with
/// stacks that still create toy keys (PHP's `openssl_pkey_new` allows 384
/// bits, OpenSSL's `genrsa` historically 512). 256 is the smallest size at
/// which everything the key is built from still holds with margin: both
/// primes are ≥ 128 bits, so far above the trial-division table and the
/// usual exponents (`e = 65537` is 17 bits, so `gcd(e, p − 1) = 1` redraws
/// stay rare), the Miller-Rabin floor for 128-bit candidates is 24 rounds,
/// `k ≥ 32` octets leaves room for PKCS#1 v1.5 encryption padding
/// (`k ≥ 11`), and the "`e` below `n`" invariant the public-exponent check
/// enforces is still satisfiable (keygen requires `e < 2^(bits − 1) ≤ n`).
#[cfg(test)]
const MIN_RSA_KEYGEN_BITS: usize = RsaPolicy::LEGACY.min_bits;

use super::RsaPolicy;

/// Checks the modulus size against `policy`.
fn check_modulus_size(n: &BoxedUint, policy: &RsaPolicy) -> Result<(), Error> {
    if (policy.min_bits..=policy.max_bits).contains(&n.bit_len()) {
        Ok(())
    } else {
        Err(Error::InvalidLength)
    }
}

pub(super) fn validate_public_params(
    n: &BoxedUint,
    e: &BoxedUint,
    policy: &RsaPolicy,
) -> Result<(), Error> {
    check_modulus_size(n, policy)?;
    validate_public_exponent(n, e, policy)
}

/// Validates that `(n, e)` form a well-formed RSA public exponent. RFC 8017
/// §3.1 requires `e` coprime to `λ(n)`; without the prime factors we can only
/// enforce the structural shape: `n` odd (hence non-zero), `e ≥ 3`, `e` odd,
/// `e < n`, and `e` within `policy.max_exponent_bits`. These rule out the
/// degenerate values (`0`, `1`, even, oversized) that a malicious SPKI /
/// certificate could otherwise smuggle through and break downstream sign /
/// verify / encrypt math or turn verification into a DoS lever. The `n` odd
/// check is load-bearing: an even (or zero) modulus reaches
/// `BoxedMontModulus::new`, which asserts an odd modulus and would otherwise
/// panic on attacker-controlled input.
fn validate_public_exponent(n: &BoxedUint, e: &BoxedUint, policy: &RsaPolicy) -> Result<(), Error> {
    // A zero modulus is even, so the odd check also rejects `n = 0`.
    if !n.is_odd() {
        return Err(Error::InvalidKey);
    }
    if !public_exponent_shape(e, policy) || !e.lt(n) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Validates the private exponent's range: `1 ≤ d < n`. `d = 0` turns every
/// private operation into the constant `1`; `d ≥ n` is never what a
/// well-formed PKCS#1 blob carries (RFC 8017 §3.2 defines `d` as a positive
/// integer below `n`), and an oversized `d` widens the constant-time
/// exponentiation past the modulus width - leaking, via timing, that the key
/// is malformed and costing proportionally more per operation.
fn validate_private_exponent(n: &BoxedUint, d: &BoxedUint) -> Result<(), Error> {
    if d.is_zero() || !d.lt(n) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Validates that the parsed PKCS#1 / PKCS#8 private-key components are
/// internally consistent: each prime is odd and at least `5`, the primes are
/// pairwise distinct, and their product is `n` (RFC 8017 §3.2; `primes` is
/// `p`, `q`, then the extra primes of a multi-prime key). Without this check
/// a corrupted (or maliciously crafted) key file with mismatched primes
/// silently slips through and produces wrong signatures, leaks information
/// through the CRT recombination path, and in the worst case enables a
/// Bleichenbacher-style fault on the secret exponent. We reject before the
/// key is constructed.
///
/// The primes are size-checked *before* anything is multiplied: no prime may
/// be wider than `n`, and the bit lengths must sum to at most
/// `bits(n) + (#primes − 1)` (a product of factors of `b₁ ... b_k` bits has at
/// least `Σbᵢ − (k − 1)` bits, so a larger sum can never equal `n`). Without
/// this, an attacker-supplied blob with megabyte-sized "primes" drove the
/// schoolbook product quadratically (a 2 MB key file cost ~12 s of CPU)
/// before the final comparison rejected it.
///
/// The `≥ 5` floor (bit length ≥ 3) matches what `derive_crt_boxed` needs:
/// a prime of `3` is accepted by nothing else on the CRT path, so a key
/// carrying one used to import with no CRT parameters and re-export with
/// `qInv = 0`. No real RSA factor is anywhere near that small.
fn validate_private_components(n: &BoxedUint, primes: &[&BoxedUint]) -> Result<(), Error> {
    let n_bits = n.bit_len();
    let max_sum = n_bits + primes.len().saturating_sub(1);
    let mut sum = 0usize;
    for r in primes {
        let b = r.bit_len();
        if b > n_bits {
            return Err(Error::InvalidKey);
        }
        sum += b;
        if sum > max_sum {
            return Err(Error::InvalidKey);
        }
    }
    let one = BoxedUint::from_u64(1);
    let mut prod = one.clone();
    for (i, r) in primes.iter().enumerate() {
        // `r ≥ 4` (with the odd check below, `r ≥ 5`): rejects 0, 1 and the
        // CRT-unusable `3`. The bit length is already public above.
        if r.bit_len() < 3 {
            return Err(Error::InvalidKey);
        }
        // An even prime is invalid for RSA (the only even prime is 2, far
        // below the size of any legitimate factor). Reject even primes
        // explicitly: an even factor cannot be a real prime and never reaches
        // the assert-odd Montgomery path that an even `n` would.
        if !r.is_odd() {
            return Err(Error::InvalidKey);
        }
        // The primes are secret: compare without an early exit at the first
        // differing limb (the branch on the single verdict bit is fine).
        for other in &primes[i + 1..] {
            if bool::from(r.ct_eq(other)) {
                return Err(Error::InvalidKey);
            }
        }
        prod = prod.mul(r);
    }
    if !bool::from(prod.ct_eq(n)) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Validates that the private exponent really inverts `e` in every prime
/// field: `e·(d mod (rᵢ−1)) ≡ 1 (mod rᵢ−1)` for each prime (RFC 8017 §3.2).
/// This is exactly the relation the CRT exponentiations rely on, and a `d`
/// that violates it - a corrupted key file, a fault-injected blob, or a
/// deliberately inconsistent one - otherwise silently produces wrong
/// signatures whose CRT halves can reveal a factor of `n`. Cheap: one
/// reduction and one multiplication per prime, once per parse.
fn validate_crt_consistency(
    e: &BoxedUint,
    d: &BoxedUint,
    primes: &[&BoxedUint],
) -> Result<(), Error> {
    let one = BoxedUint::from_u64(1);
    for prime in primes {
        let pm1 = prime.sub(&one);
        let dx = d.reduce(&pm1);
        if !bool::from(e.mul(&dx).reduce(&pm1).ct_eq(&one)) {
            return Err(Error::InvalidKey);
        }
    }
    Ok(())
}

#[cfg(test)]
/// Whether `e` is a public exponent key generation can use for a `bits`-bit
/// modulus: odd, `≥ 3`, below `2^256` (FIPS 186-5 §A.1.1), and below
/// `2^(bits − 1)` - the generated `n` is at least that, so `e < n` holds and
/// the key passes [`validate_public_exponent`] (only binding for sizes
/// under 257 bits).
fn keygen_exponent_ok(bits: usize, e: &BoxedUint) -> bool {
    public_exponent_shape(e, &RsaPolicy::DEFAULT) && e.bit_len() < bits
}

fn public_exponent_shape(e: &BoxedUint, policy: &RsaPolicy) -> bool {
    e.is_odd() && (2..=policy.max_exponent_bits).contains(&e.bit_len())
}

#[cfg(test)]
/// Left-pads a raw-primitive `input` to the modulus width `k` and checks it
/// is a representative `< n` (RFC 8017 §5.1.1 / §5.1.2 step 1). The input
/// may be secret (the message of a raw private-key "encryption"), so the
/// range check is the constant-time byte compare and a rejected buffer is
/// wiped; only the verdict is branched on.
fn raw_input_be(k: usize, n: &BoxedUint, input: &[u8]) -> Result<Vec<u8>, Error> {
    if input.len() > k {
        return Err(Error::InvalidLength);
    }
    let mut buf = vec![0u8; k];
    buf[k - input.len()..].copy_from_slice(input);
    if !emsa::ct_lt_be(&buf, &n.to_be_bytes(k)) {
        crate::zeroize::Zeroize::zeroize(&mut buf[..]);
        return Err(Error::MessageTooLong);
    }
    Ok(buf)
}

impl BoxedRsaPublicKey {
    fn from_checked_components(n: BoxedUint, e: BoxedUint) -> Self {
        let k = n.bit_len().div_ceil(8);
        let mont = BoxedMontModulus::new(&n);
        BoxedRsaPublicKey { n, e, mont, k }
    }

    /// [`try_new_with_policy`](Self::try_new_with_policy) under
    /// [`RsaPolicy::DEFAULT`].
    pub fn try_new(n: BoxedUint, e: BoxedUint) -> Result<Self, Error> {
        Self::try_new_with_policy(n, e, &RsaPolicy::DEFAULT)
    }

    /// Builds a public key from modulus `n` and exponent `e`, rejecting a
    /// modulus size outside `policy` ([`Error::InvalidLength`]), a
    /// zero or even modulus or an exponent that fails the shape check (`e < 3`, `e`
    /// even, `e ≥ n`, or wider than `policy` allows: [`Error::InvalidKey`]).
    pub fn try_new_with_policy(
        n: BoxedUint,
        e: BoxedUint,
        policy: &RsaPolicy,
    ) -> Result<Self, Error> {
        validate_public_params(&n, &e, policy)?;
        Ok(Self::from_checked_components(n, e))
    }

    /// The modulus `n`.
    pub fn modulus(&self) -> &BoxedUint {
        &self.n
    }

    /// The public exponent `e`. Downstream protocols (SSH `ssh-rsa` key
    /// blobs, JWK `RSAPublicKey`) need to re-emit `(n, e)` byte-for-byte
    /// from a parsed key.
    pub fn exponent(&self) -> &BoxedUint {
        &self.e
    }

    /// Verifies a PKCS#1 v1.5 signature over `msg`, hashing with `D`.
    pub fn verify_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (mut em, mut expected) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pkcs1v15::<D, _>(self, msg, sig, &mut em, &mut expected)
    }

    /// Verifies an RSA-PSS signature over `msg`, hashing with `D` and
    /// requiring the salt length to equal `D`'s output length (the strict
    /// TLS 1.3 / X.509 profile).
    pub fn verify_pss<D: Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_mgf::<D, D>(msg, sig)
    }

    /// [`verify_pss`](Self::verify_pss) with a distinct MGF1 hash: `D`
    /// hashes the message and fixes the expected salt length, `M` is the
    /// digest MGF1 unmasks the data block with. RFC 8017 §8.1 allows `M` to
    /// differ from `D`; the common case is `M == D`, which is
    /// [`verify_pss`](Self::verify_pss).
    pub fn verify_pss_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss::<D, M, _>(self, msg, sig, &mut em, &mut db)
    }

    /// Verifies an RSA-PSS signature over `msg`, requiring the salt to be
    /// exactly `salt_len` octets.
    pub fn verify_pss_with_salt_len<D: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        self.verify_pss_with_salt_len_mgf::<D, D>(msg, sig, salt_len)
    }

    /// [`verify_pss_with_salt_len`](Self::verify_pss_with_salt_len) with a
    /// distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the
    /// message hash `D`). The common case is `M == D`, which is
    /// [`verify_pss_with_salt_len`](Self::verify_pss_with_salt_len).
    pub fn verify_pss_with_salt_len_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss_with_salt_len::<D, M, _>(self, msg, sig, salt_len, &mut em, &mut db)
    }

    #[cfg(test)]
    /// Verifies an RSA-PSS signature over `msg`, recovering the salt length
    /// from the encoded message (accepts any valid salt length). Use this for
    /// interop with signers that do not use the salt-length == digest-length
    /// profile.
    pub fn verify_pss_any_salt<D: Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_any_salt_mgf::<D, D>(msg, sig)
    }

    #[cfg(test)]
    /// [`verify_pss_any_salt`](Self::verify_pss_any_salt) with a distinct
    /// MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the message
    /// hash `D`). The common case is `M == D`, which is
    /// [`verify_pss_any_salt`](Self::verify_pss_any_salt).
    pub fn verify_pss_any_salt_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss_any_salt::<D, M, _>(self, msg, sig, &mut em, &mut db)
    }

    /// Verifies an RSASSA-PSS-SHAKE signature (RFC 8702) over `msg`: `X`
    /// (SHAKE128 or SHAKE256) is the hash and the mask generation function
    /// (squeezed directly, not through MGF1), and the salt must be
    /// `X::OUTPUT_LEN` octets (the RFC 8702 §3.1 profile).
    pub fn verify_pss_shake<X: PssShake>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_shake_with_salt_len::<X>(msg, sig, X::OUTPUT_LEN)
    }

    /// [`verify_pss_shake`](Self::verify_pss_shake) requiring the salt to be
    /// exactly `salt_len` octets.
    pub fn verify_pss_shake_with_salt_len<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss_shake::<X, _>(self, msg, sig, Some(salt_len), &mut em, &mut db)
    }

    #[cfg(test)]
    /// [`verify_pss_shake`](Self::verify_pss_shake) recovering the salt
    /// length from the encoded message (accepts any valid salt length).
    pub fn verify_pss_shake_any_salt<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss_shake::<X, _>(self, msg, sig, None, &mut em, &mut db)
    }
}

impl BoxedRsaPrivateKey {
    /// Builds a private key from `n`, `e`, and the private exponent `d` (without
    /// the prime factors, so CRT-based PKCS#1 export and base-blinding are
    /// unavailable; see the struct docs).
    ///
    /// This constructor performs **no validation** - it is intended for
    /// components that are already trusted. Untrusted input (key files,
    /// PKCS#1/PKCS#8 blobs) must go through the fallible parsers -
    /// [`Self::from_pkcs1_der`] / [`Self::from_pkcs8_der`] - which validate
    /// the components first.
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires
    /// an odd modulus).
    pub fn from_components(n: BoxedUint, e: BoxedUint, d: BoxedUint) -> Self {
        let k = n.bit_len().div_ceil(8);
        let mont = BoxedMontModulus::new(&n);
        let p = BoxedUint::zero(1);
        let q = BoxedUint::zero(1);
        let (phi_n_minus_1, blinding_seed) = derive_blinding_boxed(&[&p, &q], &d);
        BoxedRsaPrivateKey {
            n,
            e,
            d,
            p,
            q,
            other_primes: Vec::new(),
            mont,
            k,
            phi_n_minus_1,
            crt: None,
            blinding_seed,
            blind_counter: AtomicU32::new(0),
            blind_cache: BlindingCache::new(k.div_ceil(8)),
        }
    }

    /// Builds a private key from `n`, `e`, `d` **and** the prime factors
    /// `p`/`q`, so base-blinding stays enabled (unlike
    /// [`from_components`](Self::from_components), which drops the primes and
    /// thus the blinding). Used by [`RsaPrivateKey::to_boxed`](crate::rsa::RsaPrivateKey::to_boxed)
    /// to convert a fixed-size key without losing its side-channel protection.
    ///
    /// Like the other component constructors this performs **no validation**;
    /// the components must already be a consistent, trusted key.
    /// [`from_crt_components`](Self::from_crt_components) is the checked
    /// form for components that are not.
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires an
    /// odd modulus).
    pub fn from_components_with_primes(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
    ) -> Self {
        Self::from_components_with_other_primes(n, e, d, p, q, Vec::new())
    }

    /// Builds a multi-prime private key (RFC 8017 §3.2) from `n`, `e`, `d`,
    /// the first two primes `p`/`q` and the extra primes `r₃ ... rᵤ`
    /// (`other_primes`, in `otherPrimeInfos` order, so that
    /// `n = p · q · r₃ ⋯ rᵤ`). The CRT exponents and coefficients
    /// (`dP`, `dQ`, `qInv`, `dᵢ`, `tᵢ`) are derived here on the
    /// constant-time ladder; the private operation runs the `u`-prime CRT
    /// with the same blinding and fault check as the two-prime path. An
    /// empty `other_primes` is exactly
    /// [`from_components_with_primes`](Self::from_components_with_primes).
    ///
    /// Like the other component constructors this performs **no validation**;
    /// the components must already be a consistent, trusted key (untrusted
    /// blobs go through [`from_pkcs1_der`](Self::from_pkcs1_der) /
    /// [`from_pkcs8_der`](Self::from_pkcs8_der), which check the primes
    /// against `n` and `d` against `e` in every prime field). Degenerate
    /// primes (even, below 3 bits, or repeated) disable the CRT fast path
    /// rather than panic; a key whose primes do not actually factor `n` is
    /// caught by the per-operation fault check and served by the full-width
    /// `c^d mod n` path instead.
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires an
    /// odd modulus).
    pub fn from_components_with_other_primes(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
        other_primes: Vec<BoxedUint>,
    ) -> Self {
        let k = n.bit_len().div_ceil(8);
        let mont = BoxedMontModulus::new(&n);
        let (phi_n_minus_1, blinding_seed) = {
            let mut all: Vec<&BoxedUint> = alloc::vec![&p, &q];
            all.extend(other_primes.iter());
            derive_blinding_boxed(&all, &d)
        };
        let crt = derive_crt_boxed(&p, &q, &other_primes, &d);
        BoxedRsaPrivateKey {
            n,
            e,
            d,
            p,
            q,
            other_primes,
            mont,
            k,
            phi_n_minus_1,
            crt,
            blinding_seed,
            blind_counter: AtomicU32::new(0),
            blind_cache: BlindingCache::new(k.div_ceil(8)),
        }
    }

    #[cfg(test)]
    /// Builds a two-prime private key from all eight RFC 8017 §3.2
    /// `RSAPrivateKey` components - `n`, `e`, `d`, `p`, `q`,
    /// `dP = d mod (p − 1)`, `dQ = d mod (q − 1)` and `qInv = q⁻¹ mod p`
    /// (OpenSSL's `n`, `e`, `d`, `p`, `q`, `dmp1`, `dmq1`, `iqmp`) -
    /// checking that they form one consistent key, then building it with
    /// [`from_components_with_primes`](Self::from_components_with_primes).
    ///
    /// Unlike the other component constructors this **validates**, with the
    /// same checks as the PKCS#1 / PKCS#8 parsers (which ignore a blob's
    /// CRT values and recompute them) plus a comparison of the supplied CRT
    /// values against the recomputed ones:
    /// * `n` of 256 to 16384 bits (the keygen floor - lower than the
    ///   1024-bit parse floor - so any key [`generate`](Self::generate)
    ///   makes can be rebuilt here);
    /// * `e` odd, `3 ≤ e < n`, `e < 2^256`; `1 ≤ d < n`;
    /// * `p`, `q` odd, `> 1`, distinct, and `p · q = n`;
    /// * `e · d ≡ 1 (mod p − 1)` and `(mod q − 1)`, i.e. `d` inverts `e`
    ///   modulo `λ(n) = lcm(p − 1, q − 1)` (a `d` reduced mod `λ(n)` and the
    ///   textbook one mod `φ(n)` are both accepted);
    /// * `dP`, `dQ`, `qInv` equal to `d mod (p − 1)`, `d mod (q − 1)` and
    ///   `q⁻¹ mod p` (fully reduced, so `qInv · q ≡ 1 (mod p)`).
    ///
    /// `p` and `q` are not tested for primality (nor are they by the
    /// parsers): a composite factor breaks the CRT relations, which the
    /// per-operation fault check then catches. The secret comparisons run
    /// on the constant-time limb compare; which check failed is not
    /// reported.
    ///
    /// # Errors
    /// * [`Error::InvalidLength`] - `n` outside 256..=16384 bits.
    /// * [`Error::InvalidKey`] - any other inconsistency.
    #[allow(clippy::too_many_arguments)] // the eight RFC 8017 components
    #[expect(
        clippy::needless_pass_by_value,
        reason = "The public constructor takes ownership of the supplied private key components"
    )]
    pub fn from_crt_components(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
        dp: BoxedUint,
        dq: BoxedUint,
        qinv: BoxedUint,
    ) -> Result<Self, Error> {
        validate_public_params(&n, &e, &RsaPolicy::LEGACY)?;
        validate_private_exponent(&n, &d)?;
        validate_private_components(&n, &[&p, &q])?;
        validate_crt_consistency(&e, &d, &[&p, &q])?;
        let key = Self::from_components_with_primes(n, e, d, p, q);
        // `derive_crt_boxed` recomputed the three values on the
        // constant-time ladder. Of the primes the checks above let through
        // it declines none (`validate_private_components` already enforces
        // its 3-bit floor); the `else` arm is defensive.
        let Some(crt) = key.crt.as_deref() else {
            return Err(Error::InvalidKey);
        };
        // One public verdict over the three secret comparisons.
        let ok = crt.dp.ct_eq(&dp) & crt.dq.ct_eq(&dq) & crt.qinv.ct_eq(&qinv);
        if !ok.declassify() {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    #[cfg(test)]
    /// The number of prime factors the key carries: `2` for a two-prime key
    /// (including one imported without its primes), `u ≥ 3` for a
    /// multi-prime key (RFC 8017 §3.2).
    pub fn num_primes(&self) -> usize {
        2 + self.other_primes.len()
    }

    #[cfg(test)]
    /// Generates a runtime-sized RSA key pair with a `bits`-bit modulus and
    /// public exponent `e` (commonly 65537). The primes are `⌈bits/2⌉` and
    /// `⌊bits/2⌋` bits (equal for an even `bits`), each with its top two bits
    /// set, so `n` has exactly `bits` bits for odd sizes too. `rounds` is the
    /// Miller-Rabin count per candidate; it is clamped *up* to a
    /// size-appropriate floor (FIPS 186-5 Table B.1; see
    /// `prime::min_mr_rounds`), so passing 0 cannot yield a composite factor.
    ///
    /// Sizes below 2048 bits are insecure and supported for legacy interop
    /// only. [`try_generate`](Self::try_generate) is the fallible form, and
    /// also caps `bits` at the size the parsers accept back.
    ///
    /// # Panics
    /// Panics on parameters that can never yield a usable key rather than
    /// looping forever or producing a broken one:
    /// * `bits < 256` - see `MIN_RSA_KEYGEN_BITS` for why that floor;
    /// * `e < 3`, `e` even, `e ≥ 2^256` or `e ≥ 2^(bits − 1)` - an even `e`
    ///   is never coprime to `φ(n)` (the loop would spin forever), `e = 1`
    ///   makes `d = 1` (encryption is the identity), FIPS 186-5 §A.1.1
    ///   bounds `e` below `2^256`, and `e` must stay below `n`.
    ///
    /// # Side channels
    /// Key generation is shaped independently of the secret material it
    /// produces: `d = e⁻¹ mod φ(n)` comes from the fixed-trip-count
    /// [`inv_mod_ct_boxed`](crate::bignum::test_support::ct_inverse::inv_mod_ct_boxed), and the
    /// primality test of the candidate that becomes `p` or `q` uses no
    /// division instruction and a fixed number of squarings per Miller-Rabin
    /// round. What remains observable is public by nature: how many
    /// candidates were rejected, and whether the `|p − q|` / coprimality
    /// checks forced a redraw. Still generate keys somewhere an attacker
    /// cannot take power measurements. Every *use* of the key stays on the
    /// constant-time ladders; `qInv` for the PKCS#1 export comes from the
    /// constant-time CRT precomputation.
    ///
    /// `rng` must be a cryptographically secure CSPRNG (see [`CryptoRng`]).
    pub fn generate<R: RngCore + CryptoRng>(
        bits: usize,
        e: BoxedUint,
        rng: &mut R,
        rounds: usize,
    ) -> Self {
        assert!(
            bits >= MIN_RSA_KEYGEN_BITS,
            "RsaPrivateKey::generate: bits must be >= {MIN_RSA_KEYGEN_BITS} (got {bits})"
        );
        assert!(
            keygen_exponent_ok(bits, &e),
            "RsaPrivateKey::generate: e must be odd, >= 3, < 2^256 and < 2^(bits - 1)"
        );
        Self::generate_unchecked(bits, e, rng, rounds)
    }

    #[cfg(test)]
    /// Fallible [`generate`](Self::generate): any `bits` in
    /// `256..=16384` (odd sizes included), returning an error instead of
    /// panicking on out-of-range parameters.
    ///
    /// # Errors
    /// * [`Error::InvalidLength`] - `bits` below 256 or above 16384 (the
    ///   largest modulus the parsers accept back).
    /// * [`Error::InvalidKey`] - `e < 3`, `e` even, `e ≥ 2^256`, or
    ///   `e ≥ 2^(bits − 1)`.
    pub fn try_generate<R: RngCore + CryptoRng>(
        bits: usize,
        e: BoxedUint,
        rng: &mut R,
        rounds: usize,
    ) -> Result<Self, Error> {
        if !(MIN_RSA_KEYGEN_BITS..=RsaPolicy::LEGACY.max_bits).contains(&bits) {
            return Err(Error::InvalidLength);
        }
        if !keygen_exponent_ok(bits, &e) {
            return Err(Error::InvalidKey);
        }
        Ok(Self::generate_unchecked(bits, e, rng, rounds))
    }

    #[cfg(test)]
    /// The key-generation loop proper, for parameters [`generate`] /
    /// [`try_generate`] have already checked.
    ///
    /// [`generate`]: Self::generate
    /// [`try_generate`]: Self::try_generate
    fn generate_unchecked<R: RngCore + CryptoRng>(
        bits: usize,
        e: BoxedUint,
        rng: &mut R,
        rounds: usize,
    ) -> Self {
        use crate::bignum::test_support::ct_inverse::inv_mod_ct_boxed;
        let one = BoxedUint::from_u64(1);
        // An odd size splits as ⌈bits/2⌉ + ⌊bits/2⌋. With the top two bits of
        // each prime forced, p·q ≥ (3/4)·2^p_bits · (3/4)·2^q_bits
        // = (9/16)·2^bits ≥ 2^(bits−1), so `n` still has exactly `bits` bits.
        // For an even size both are `bits/2`: the FIPS 186-5 construction,
        // drawing exactly as before.
        let p_bits = bits.div_ceil(2);
        let q_bits = bits / 2;
        loop {
            let p = super::prime::random_prime_boxed(rng, p_bits, rounds);
            let q = super::prime::random_prime_boxed(rng, q_bits, rounds);
            // Redraw decisions are public (only their count is observable).
            if p.ct_eq(&q).declassify() {
                continue;
            }
            // FIPS 186-5 B.3.1: redraw if |p − q| < 2^(bits/2 − 100), which would
            // expose the modulus to Fermat factorization. `|p − q| < 2^k` iff its
            // bit length is ≤ k, so compare bit lengths without materializing the
            // power. `saturating_sub` keeps the bound total for sub-200-bit toy
            // sizes (where the threshold collapses to 0 and the check is a no-op
            // since `p ≠ q`). For an odd size `⌊bits/2⌋` is the bound; there
            // `p` is a bit longer than `q` with both top bits set, so
            // `p − q > 2^(q_bits − 1)` and the check always passes.
            //
            // Both differences are computed and one is selected, so which
            // prime is larger never steers a branch or a load, and the bound
            // is tested as `|p − q| >> k == 0` rather than by scanning the
            // secret difference for its length.
            let p_lt_q = crate::ct::Choice::from(p.lt(&q) as u8);
            let diff = BoxedUint::conditional_select(&q.sub(&p), &p.sub(&q), p_lt_q);
            if diff
                .shr_bits(q_bits.saturating_sub(100))
                .ct_is_zero()
                .declassify()
            {
                continue;
            }
            let n = p.mul(&q);
            // `n` is the public modulus.
            crate::ct::declassify_val(n.as_limbs());
            let phi = p.sub(&one).mul(&q.sub(&one));
            // d = e^-1 mod φ(n), computed without a data-dependent trip
            // count (`inv_mod_ct_boxed`); retry if e is not coprime to φ -
            // that outcome is public by nature.
            if let Some(d) = inv_mod_ct_boxed(&e, &phi).into_public_option() {
                return Self::from_components_with_primes(n, e, d, p, q);
            }
        }
    }

    /// The corresponding public key.
    pub fn public_key(&self) -> BoxedRsaPublicKey {
        BoxedRsaPublicKey::from_checked_components(self.n.clone(), self.e.clone())
    }

    /// The modulus.
    pub fn modulus(&self) -> &BoxedUint {
        &self.n
    }

    /// The private exponent `d`.
    pub fn private_exponent(&self) -> &BoxedUint {
        &self.d
    }

    /// `[n, e, d, p, q]` of a two-prime key (`p`, `q` zero when the key has
    /// none), or `None` for a multi-prime key: what the fixed-width
    /// [`RsaPrivateKey`](super::RsaPrivateKey) view over this key exposes.
    pub(super) fn two_prime_parts(&self) -> Option<[&BoxedUint; 5]> {
        self.other_primes
            .is_empty()
            .then_some([&self.n, &self.e, &self.d, &self.p, &self.q])
    }

    /// The prime factors `(p, q)`, or `None` for a key built with
    /// [`from_components`](Self::from_components) (which carries none).
    pub fn primes(&self) -> Option<(&BoxedUint, &BoxedUint)> {
        if self.p.is_zero() || self.q.is_zero() {
            None
        } else {
            Some((&self.p, &self.q))
        }
    }

    #[cfg(test)]
    /// The CRT parameters `(dP, dQ, qInv)` of RFC 8017 §3.2 -
    /// `d mod (p − 1)`, `d mod (q − 1)` and `q⁻¹ mod p` (OpenSSL's `dmp1`,
    /// `dmq1`, `iqmp`) - as the private operation uses them. `None` for a
    /// key without (usable) primes: one built with
    /// [`from_components`](Self::from_components), or whose primes are
    /// degenerate (even, below 3 bits, or equal). A multi-prime key's
    /// per-prime `(dᵢ, tᵢ)` are not included.
    ///
    /// These are as secret as `d`, `p` and `q`.
    pub fn crt_params(&self) -> Option<(&BoxedUint, &BoxedUint, &BoxedUint)> {
        self.crt.as_deref().map(|c| (&c.dp, &c.dq, &c.qinv))
    }

    #[cfg(test)]
    /// The raw RSA private operation `c^d mod n` (RFC 8017 §5.1.2 RSADP /
    /// §5.2.1 RSASP1) with no padding: the primitive behind OpenSSL's
    /// `RSA_private_decrypt` / `RSA_private_encrypt` with `RSA_NO_PADDING`.
    ///
    /// `input` is a big-endian integer of at most `k` octets (the modulus
    /// length; shorter input is read as left-padded with zeros); the result
    /// is always exactly `k` octets.
    ///
    /// This is the same private operation every padded scheme on this key
    /// runs: with the primes known, Coron base blinding (`c · r^e`, the
    /// blinder derived as described in the [type docs](Self), so no RNG is
    /// needed) over the CRT, with the result fault-checked by re-applying
    /// the public exponent (`m^e ≡ c mod n`) and recomputed on the
    /// full-width path if that fails. A key built with
    /// [`from_components`](Self::from_components) (no primes) runs the
    /// unblinded constant-time ladder and has no CRT result to check.
    ///
    /// Unpadded RSA is malleable and deterministic, and decrypting
    /// attacker-chosen inputs turns this key into a signing oracle - use it
    /// only to implement a padding scheme or interoperate with one.
    ///
    /// # Errors
    /// * [`Error::InvalidLength`] - `input` is longer than `k` octets.
    /// * [`Error::MessageTooLong`] - the value is `≥ n` (RFC 8017
    ///   "ciphertext / message representative out of range").
    /// * [`Error::InvalidKey`] - the result failed the fault check on both
    ///   the CRT and the full-width path (a persistent fault, or a key whose
    ///   `e`, `d` and primes are not consistent); nothing is released.
    pub fn raw_private(&self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buf = raw_input_be(self.k, &self.n, input)?;
        let c = BoxedUint::from_be_bytes(&buf);
        // `buf` held the input, which can be secret (a raw "private
        // encryption" of a message); `c` wipes itself on drop.
        crate::zeroize::Zeroize::zeroize(&mut buf[..]);
        let salt = crate::rsa::blinding::ambient_salt();
        let m = raw_private_checked_boxed(self, &c, &salt).ok_or(Error::InvalidKey)?;
        Ok(m.to_be_bytes(self.k))
    }

    /// Signs `msg` with PKCS#1 v1.5, hashing with `D`. The private
    /// operation's blinding salt comes from the OS, or is zero where there
    /// is none; [`sign_pkcs1v15_with_rng`](Self::sign_pkcs1v15_with_rng)
    /// takes it from the caller's source instead.
    pub fn sign_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        let salt = crate::rsa::blinding::ambient_salt();
        emsa::sign_pkcs1v15::<D, _>(self, msg, &salt, &mut out)?;
        Ok(out)
    }

    /// [`sign_pkcs1v15`](Self::sign_pkcs1v15) with the blinding salt drawn
    /// from `rng`. The signature is the same; a failing source is
    /// [`Error::Entropy`].
    pub fn sign_pkcs1v15_with_rng<D: Pkcs1Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        let mut salt = crate::rsa::blinding::salt_from(rng).map_err(Error::Entropy)?;
        let signed = emsa::sign_pkcs1v15::<D, _>(self, msg, &salt, &mut out);
        crate::zeroize::Zeroize::zeroize(&mut salt);
        signed?;
        Ok(out)
    }

    /// Signs `msg` with RSA-PSS, hashing with `D` and a salt of `D`'s output
    /// length (the TLS 1.3 / X.509 profile).
    pub fn sign_pss<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_mgf::<D, D, R>(msg, rng)
    }

    /// [`sign_pss`](Self::sign_pss) with a distinct MGF1 hash: `D` hashes
    /// the message and sets the salt length, `M` is the digest MGF1 masks
    /// the data block with. RFC 8017 §8.1 allows `M` to differ from `D`; the
    /// common case is `M == D`, which is [`sign_pss`](Self::sign_pss).
    pub fn sign_pss_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        emsa::sign_pss::<D, M, _, R>(self, msg, rng, &mut out)?;
        Ok(out)
    }

    #[cfg(test)]
    /// Signs `msg` with RSA-PSS using an explicit salt length (in octets).
    /// `salt_len == 0` is permitted; the maximum is bounded by the modulus
    /// size (`Error::MessageTooLong` otherwise).
    pub fn sign_pss_with_salt_len<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_with_salt_len_mgf::<D, D, R>(msg, salt_len, rng)
    }

    #[cfg(test)]
    /// [`sign_pss_with_salt_len`](Self::sign_pss_with_salt_len) with a
    /// distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the
    /// message hash `D`). The common case is `M == D`, which is
    /// [`sign_pss_with_salt_len`](Self::sign_pss_with_salt_len).
    pub fn sign_pss_with_salt_len_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        emsa::sign_pss_with_salt_len::<D, M, _, R>(self, msg, salt_len, rng, &mut out)?;
        Ok(out)
    }

    #[cfg(test)]
    /// Signs `msg` with RSASSA-PSS-SHAKE (RFC 8702): `X` (SHAKE128 or
    /// SHAKE256) is the hash and the mask generation function, the salt is
    /// `X::OUTPUT_LEN` octets (the RFC 8702 §3.1 profile).
    pub fn sign_pss_shake<X: PssShake, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_shake_with_salt_len::<X, R>(msg, X::OUTPUT_LEN, rng)
    }

    #[cfg(test)]
    /// [`sign_pss_shake`](Self::sign_pss_shake) with an explicit salt length
    /// (in octets; `0` is permitted, the maximum is bounded by the modulus
    /// size - `Error::MessageTooLong` otherwise).
    pub fn sign_pss_shake_with_salt_len<X: PssShake, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        emsa::sign_pss_shake::<X, _, R>(self, msg, salt_len, rng, &mut out)?;
        Ok(out)
    }
}

impl RawPublic for BoxedRsaPublicKey {
    fn key_size(&self) -> usize {
        self.k
    }
    fn modulus_bits(&self) -> usize {
        self.n.bit_len()
    }
    fn raw_public_in_place(&self, buf: &mut [u8]) {
        // `e` and `m` are both public on every RSA public-key op (signature
        // verification, encryption), so the public-exponent modexp - sized to
        // `e`'s bit length instead of the modulus width - is the right tool. It
        // is still branchless and leaks nothing about a secret. (For e = 65537
        // this is ~17 squarings instead of ~2048.)
        let out = self
            .mont
            .pow_public(&BoxedUint::from_be_bytes(buf), &self.e)
            .to_be_bytes(self.k);
        buf.copy_from_slice(&out);
    }
}

impl emsa::PublicModulus for BoxedRsaPublicKey {
    fn modulus_be_into(&self, out: &mut [u8]) {
        // `k`-wide big-endian `n`, matching the width of a validated signature
        // so the RSAVP1 `s < n` comparison in `emsa::verify_*` is over equal
        // lengths.
        out.copy_from_slice(&self.n.to_be_bytes(self.k));
    }
}

impl RawPrivate for BoxedRsaPrivateKey {
    fn key_size(&self) -> usize {
        self.k
    }
    fn modulus_bits(&self) -> usize {
        self.n.bit_len()
    }
    fn raw_private_in_place(&self, buf: &mut [u8], salt: &[u8; 16]) {
        let c_uint = BoxedUint::from_be_bytes(buf);
        let mut out = raw_private_blinded_boxed(self, &c_uint, salt).to_be_bytes(self.k);
        buf.copy_from_slice(&out);
        // `out` is the raw private-op result (decrypted EM / signature
        // representative): wipe the temporary before its Vec is freed.
        crate::zeroize::Zeroize::zeroize(&mut out[..]);
    }
}

/// PKCS#1 DER for runtime-sized keys.
impl BoxedRsaPublicKey {
    /// Parses a PKCS#1 `RSAPublicKey` DER structure (`SEQUENCE { n, e }`)
    /// under [`RsaPolicy::DEFAULT`].
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, crate::der::Error> {
        Self::from_pkcs1_der_with_policy(der, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs1_der`](Self::from_pkcs1_der) under `policy`
    /// ([`RsaPolicy::LEGACY`] reads keys down to 256 bits).
    pub fn from_pkcs1_der_with_policy(
        der: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, crate::der::Error> {
        let mut reader = crate::der::Reader::new(der);
        let mut seq = reader.read_sequence()?;
        let (n, bits) = seq.read_unsigned_integer_bits()?;
        let (e, exponent_bits) = seq.read_unsigned_integer_bits()?;
        seq.finish()?;
        reader.finish()?;
        if !(policy.min_bits..=policy.max_bits).contains(&bits)
            || exponent_bits > policy.max_exponent_bits
        {
            return Err(crate::der::Error::Malformed);
        }
        let n = BoxedUint::from_be_bytes(n);
        let e = BoxedUint::from_be_bytes(e);
        Self::try_new_with_policy(n, e, policy).map_err(|_| crate::der::Error::Malformed)
    }

    /// Encodes the key as a PKCS#1 `RSAPublicKey` DER structure.
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        let n = self.n.to_be_bytes(self.k);
        let e = self.e.to_be_bytes(self.e.bit_len().div_ceil(8).max(1));
        encode_sequence(&[encode_integer(&n), encode_integer(&e)].concat())
    }
}

/// DER OID arcs for `rsaEncryption` (RFC 3279 §2.3.1) - shared with the
/// const-generic encoder in [`super::encoding`].
use super::encoding::RSA_ENCRYPTION_OID;

/// PKCS#1 DER/PEM for runtime-sized private keys.
impl BoxedRsaPrivateKey {
    /// Parses a PKCS#1 `RSAPrivateKey` DER structure, retaining the modulus,
    /// public exponent, private exponent, and the prime factors (the CRT
    /// parameters `dP`/`dQ`/`qInv` - and a multi-prime key's `dᵢ`/`tᵢ` -
    /// are recomputed on the constant-time ladder, so the blob's copies are
    /// not used and need not round-trip). The primes enable base-blinding
    /// on the secret-side path.
    ///
    /// Both RFC 8017 A.1.2 forms are accepted: `version = 0` (two-prime, no
    /// `otherPrimeInfos`) and `version = 1` (multi-prime, with a non-empty
    /// `otherPrimeInfos SEQUENCE OF { prime, exponent, coefficient }`, at
    /// most [`RsaPolicy::max_primes`] primes in total). A version that does
    /// not match the presence of `otherPrimeInfos`, or any other version, is
    /// rejected.
    ///
    /// Under [`RsaPolicy::DEFAULT`], rejects moduli outside 1024..=16384
    /// bits, degenerate public exponents (`e < 3`, even, `≥ n`, or
    /// `≥ 2^256`), a private
    /// exponent outside `[1, n)`, primes `≤ 1` or even, repeated primes,
    /// a product of primes `≠ n`, and a `d` that does not invert `e` in
    /// every prime field (`e·dP ≢ 1 mod p−1`, `e·dQ ≢ 1 mod q−1`, and
    /// likewise `dᵢ`) - the relation the CRT path depends on. Any private
    /// INTEGER whose encoding is longer than `n`'s, a prime wider than `n`,
    /// or primes whose bit lengths cannot multiply out to `n`'s are rejected
    /// up front, before any bignum arithmetic runs on them.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, crate::der::Error> {
        Self::from_pkcs1_der_with_policy(der, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs1_der`](Self::from_pkcs1_der) under `policy`. Every
    /// consistency check runs whatever the policy; only the size, exponent
    /// and prime-count bounds move.
    pub fn from_pkcs1_der_with_policy(
        der: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, crate::der::Error> {
        let mut reader = crate::der::Reader::new(der);
        let mut seq = reader.read_sequence()?;
        // RFC 8017 A.1.2: `version` is 0 for the two-prime structure, 1 for
        // the multi-prime form with `otherPrimeInfos`. Anything but a
        // canonical 0 or 1 is rejected.
        let multi = match seq.read_integer_bytes()? {
            [0] => false,
            [1] => true,
            _ => return Err(crate::der::Error::Malformed),
        };
        let (n_der, modulus_bits) = seq.read_unsigned_integer_bits()?;
        let (e_der, exponent_bits) = seq.read_unsigned_integer_bits()?;
        if !(policy.min_bits..=policy.max_bits).contains(&modulus_bits)
            || exponent_bits > policy.max_exponent_bits
        {
            return Err(crate::der::Error::Malformed);
        }
        // Every private component is at most `n` (RFC 8017 §3.2), so its
        // minimal DER body is never longer than `n`'s. Bounding the raw
        // lengths up front keeps an oversized blob from reaching any
        // bignum arithmetic (see `validate_private_components`).
        let n_len = n_der.len();
        fn bounded<'a>(
            s: &mut crate::der::Reader<'a>,
            max_len: usize,
        ) -> Result<&'a [u8], crate::der::Error> {
            let v = s.read_unsigned_integer_bytes()?;
            if v.len() > max_len {
                return Err(crate::der::Error::Malformed);
            }
            Ok(v)
        }
        let n = BoxedUint::from_be_bytes(n_der);
        let e = BoxedUint::from_be_bytes(e_der);
        let d = BoxedUint::from_be_bytes(bounded(&mut seq, n_len)?);
        let p = BoxedUint::from_be_bytes(bounded(&mut seq, n_len)?);
        let q = BoxedUint::from_be_bytes(bounded(&mut seq, n_len)?);
        let _dp = bounded(&mut seq, n_len)?;
        let _dq = bounded(&mut seq, n_len)?;
        let _qinv = bounded(&mut seq, n_len)?;
        // otherPrimeInfos: "shall be omitted if version is 0 and shall
        // contain at least one instance of OtherPrimeInfo if version is 1".
        let mut other_primes = Vec::new();
        if multi {
            let mut infos = seq.read_sequence()?;
            while !infos.is_empty() {
                if other_primes.len() + 2 >= policy.max_primes {
                    return Err(crate::der::Error::Malformed);
                }
                let mut info = infos.read_sequence()?;
                let r = BoxedUint::from_be_bytes(bounded(&mut info, n_len)?);
                let _d_i = bounded(&mut info, n_len)?;
                let _t_i = bounded(&mut info, n_len)?;
                info.finish()?;
                other_primes.push(r);
            }
            if other_primes.is_empty() {
                return Err(crate::der::Error::Malformed);
            }
        }
        seq.finish()?;
        reader.finish()?;
        validate_public_params(&n, &e, policy).map_err(|_| crate::der::Error::Malformed)?;
        validate_private_exponent(&n, &d).map_err(|_| crate::der::Error::Malformed)?;
        {
            let mut all: Vec<&BoxedUint> = alloc::vec![&p, &q];
            all.extend(other_primes.iter());
            validate_private_components(&n, &all).map_err(|_| crate::der::Error::Malformed)?;
            validate_crt_consistency(&e, &d, &all).map_err(|_| crate::der::Error::Malformed)?;
        }
        Ok(Self::from_components_with_other_primes(
            n,
            e,
            d,
            p,
            q,
            other_primes,
        ))
    }

    /// Decodes a PKCS#1 PEM private key (`-----BEGIN RSA PRIVATE KEY-----`).
    pub fn from_pkcs1_pem(pem: &str) -> Result<Self, crate::der::Error> {
        Self::from_pkcs1_der(&crate::zeroize::Zeroizing::new(crate::der::pem_decode(
            pem,
            "RSA PRIVATE KEY",
        )?))
    }

    /// [`from_pkcs1_pem`](Self::from_pkcs1_pem) under `policy`.
    pub fn from_pkcs1_pem_with_policy(
        pem: &str,
        policy: &RsaPolicy,
    ) -> Result<Self, crate::der::Error> {
        Self::from_pkcs1_der_with_policy(
            &crate::zeroize::Zeroizing::new(crate::der::pem_decode(pem, "RSA PRIVATE KEY")?),
            policy,
        )
    }

    /// Encodes the key as a PKCS#1 `RSAPrivateKey` DER structure with the CRT
    /// parameters `dP`, `dQ`, `qInv`: `version = 0` for a two-prime key,
    /// `version = 1` with `otherPrimeInfos` (`prime`, `exponent`,
    /// `coefficient` per extra prime) for a multi-prime one.
    ///
    /// # Panics
    /// Panics if the prime factors are not retained (i.e. the key was built via
    /// [`from_components`](Self::from_components) or imported, not generated).
    ///
    /// The validating importers and [`from_crt_components`](Self::from_crt_components)
    /// reject primes the CRT precomputation cannot use (even, equal, or
    /// below `5`), so every key they return re-exports a real `qInv`. Only a
    /// key assembled through the unvalidated `from_components_with_*`
    /// constructors from degenerate primes can reach the fallback that
    /// writes `qInv = 0`.
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        use super::encoding::{into_plain, secret_concat, secret_integer, secret_tlv};
        use crate::der::{encode_integer, tag};
        use crate::zeroize::Zeroizing;
        assert!(
            !self.p.is_zero() && !self.q.is_zero(),
            "to_pkcs1_der requires the prime factors (generated keys only)"
        );
        let one = BoxedUint::from_u64(1);
        let dp = self.d.reduce(&self.p.sub(&one));
        let dq = self.d.reduce(&self.q.sub(&one));
        // Reuse the CRT precomputation's `qInv` (and the multi-prime `tᵢ`),
        // which are `q^(p−2) mod p` etc. through the constant-time
        // Montgomery ladder. A key whose primes are degenerate enough that
        // `derive_crt_boxed` refused them (even, tiny or equal) has no
        // meaningful coefficients; emit zero rather than run a
        // variable-time Euclid on the secret primes.
        let qinv = match self.crt.as_deref() {
            Some(crt) => crt.qinv.clone(),
            None => BoxedUint::zero(1),
        };
        // Every intermediate holding secret bytes (the big-endian limbs, the
        // encoded INTEGERs, the concatenated body) is allocated at its final
        // size and wiped on drop; only the returned encoding outlives this
        // call. (`BoxedUint` temporaries wipe themselves.)
        let int = |v: &BoxedUint| {
            secret_integer(&Zeroizing::new(
                v.to_be_bytes(v.bit_len().div_ceil(8).max(1)),
            ))
        };
        let multi = !self.other_primes.is_empty();
        let mut parts: Vec<Zeroizing<Vec<u8>>> = alloc::vec![
            encode_integer(&[u8::from(multi)]).into(),
            int(&self.n),
            int(&self.e),
            int(&self.d),
            int(&self.p),
            int(&self.q),
            int(&dp),
            int(&dq),
            int(&qinv),
        ];
        if multi {
            let mut infos: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(self.other_primes.len());
            for (i, r) in self.other_primes.iter().enumerate() {
                let d_i = self.d.reduce(&r.sub(&one));
                let t_i = match self.crt.as_deref() {
                    Some(crt) => crt.others[i].t.clone(),
                    None => BoxedUint::zero(1),
                };
                let fields = [int(r), int(&d_i), int(&t_i)];
                let body = secret_concat(&[&fields[0], &fields[1], &fields[2]]);
                infos.push(secret_tlv(tag::SEQUENCE, &body));
            }
            let refs: Vec<&[u8]> = infos.iter().map(|v| v.as_slice()).collect();
            parts.push(secret_tlv(tag::SEQUENCE, &secret_concat(&refs)));
        }
        let refs: Vec<&[u8]> = parts.iter().map(|v| v.as_slice()).collect();
        into_plain(secret_tlv(tag::SEQUENCE, &secret_concat(&refs)))
    }

    /// Encodes the key as a PKCS#1 PEM document.
    pub fn to_pkcs1_pem(&self) -> alloc::string::String {
        crate::der::pem_encode(
            "RSA PRIVATE KEY",
            &crate::zeroize::Zeroizing::new(self.to_pkcs1_der()),
        )
    }

    /// Encodes the key as an unencrypted PKCS#8 `PrivateKeyInfo` DER
    /// structure (RFC 5958 §2):
    ///
    /// ```text
    /// PrivateKeyInfo ::= SEQUENCE {
    ///     version INTEGER (0),
    ///     privateKeyAlgorithm AlgorithmIdentifier,  -- rsaEncryption + NULL
    ///     privateKey OCTET STRING                   -- the PKCS#1 DER
    /// }
    /// ```
    ///
    /// Encrypted PKCS#8 (`EncryptedPrivateKeyInfo`, RFC 5958 §3, PBES2 /
    /// PBKDF2) is intentionally not implemented - pick a stream-cipher AEAD
    /// envelope of your own choosing instead.
    ///
    /// # Panics
    /// Panics if the prime factors are not retained (i.e. the key was built
    /// via [`from_components`](Self::from_components) or imported, not
    /// generated). Matches [`to_pkcs1_der`](Self::to_pkcs1_der).
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        use super::encoding::{into_plain, secret_concat, secret_tlv};
        use crate::der::{encode_integer, encode_null, encode_sequence, oid_tlv, tag};
        let algid = encode_sequence(&[oid_tlv(RSA_ENCRYPTION_OID), encode_null()].concat());
        let pkcs1 = crate::zeroize::Zeroizing::new(self.to_pkcs1_der());
        let key = secret_tlv(tag::OCTET_STRING, &pkcs1);
        let body = secret_concat(&[&encode_integer(&[0]), &algid, &key]);
        into_plain(secret_tlv(tag::SEQUENCE, &body))
    }

    /// Encodes the key as a PKCS#8 PEM document
    /// (`-----BEGIN PRIVATE KEY-----`, RFC 7468). Distinct from the legacy
    /// `RSA PRIVATE KEY` label which carries a bare PKCS#1 body.
    pub fn to_pkcs8_pem(&self) -> alloc::string::String {
        crate::der::pem_encode(
            "PRIVATE KEY",
            &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
        )
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` DER structure for an
    /// RSA private key. Validates `version = 0`, `privateKeyAlgorithm` is
    /// `rsaEncryption` with explicit `NULL` parameters, and the inner OCTET
    /// STRING decodes as a valid PKCS#1 `RSAPrivateKey` (two-prime or
    /// multi-prime, see [`from_pkcs1_der`](Self::from_pkcs1_der)).
    ///
    /// Encrypted PKCS#8 (`EncryptedPrivateKeyInfo`, RFC 5958 §3) is rejected
    /// at the outer SEQUENCE - its first field is an `AlgorithmIdentifier`,
    /// not the version INTEGER.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, crate::der::Error> {
        Self::from_pkcs8_der_with_policy(der, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs8_der`](Self::from_pkcs8_der) under `policy`.
    pub fn from_pkcs8_der_with_policy(
        der: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, crate::der::Error> {
        let mut reader = crate::der::Reader::new(der);
        let mut outer = reader.read_sequence()?;
        let version = outer.read_integer_bytes()?;
        // RFC 5958 §2: version MUST be 0 for the v1 (unencrypted) form.
        // The v2 form (which permits an attribute set) uses version = 1.
        if version != [0] {
            return Err(crate::der::Error::Malformed);
        }
        let mut algid = outer.read_sequence()?;
        let alg = crate::der::parse_oid(algid.read_oid()?)?;
        if alg.as_slice() != RSA_ENCRYPTION_OID {
            return Err(crate::der::Error::Malformed);
        }
        algid.read_null()?;
        algid.finish()?;
        let inner = outer.read_octet_string()?;
        // PKCS#8 v1 has no further fields after the privateKey OCTET STRING
        // for our purposes (the optional `attributes [0]` set isn't carried
        // by anything mainstream for RSA). Reject trailing junk strictly.
        outer.finish()?;
        reader.finish()?;
        Self::from_pkcs1_der_with_policy(inner, policy)
    }

    /// Parses a PKCS#8 PEM document (`-----BEGIN PRIVATE KEY-----`,
    /// RFC 7468). The legacy `RSA PRIVATE KEY` PKCS#1 label is **not**
    /// accepted here - use [`from_pkcs1_pem`](Self::from_pkcs1_pem) for
    /// that form.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, crate::der::Error> {
        Self::from_pkcs8_der(&crate::zeroize::Zeroizing::new(crate::der::pem_decode(
            pem,
            "PRIVATE KEY",
        )?))
    }

    /// [`from_pkcs8_pem`](Self::from_pkcs8_pem) under `policy`.
    pub fn from_pkcs8_pem_with_policy(
        pem: &str,
        policy: &RsaPolicy,
    ) -> Result<Self, crate::der::Error> {
        Self::from_pkcs8_der_with_policy(
            &crate::zeroize::Zeroizing::new(crate::der::pem_decode(pem, "PRIVATE KEY")?),
            policy,
        )
    }

    /// Encrypts the PKCS#8 encoding under PBES2 (RFC 5958 §3 + RFC 8018
    /// §6.2) with caller-supplied parameters, returning the DER-encoded
    /// `EncryptedPrivateKeyInfo`. Errors as [`crate::kdf::pbes2::encrypt`].
    pub fn to_pkcs8_der_encrypted(
        &self,
        password: &[u8],
        params: &crate::kdf::pbes2::Pbes2Params,
        rng: &mut impl crate::rng::RngCore,
    ) -> Result<Vec<u8>, crate::kdf::pbes2::Error> {
        crate::kdf::pbes2::encrypt(
            &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
            password,
            params,
            rng,
        )
    }

    /// PEM-wrapped variant of [`Self::to_pkcs8_der_encrypted`]
    /// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`, RFC 7468 §11).
    pub fn to_pkcs8_pem_encrypted(
        &self,
        password: &[u8],
        params: &crate::kdf::pbes2::Pbes2Params,
        rng: &mut impl crate::rng::RngCore,
    ) -> Result<alloc::string::String, crate::kdf::pbes2::Error> {
        crate::kdf::pbes2::encrypt_pem(
            &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
            password,
            params,
            rng,
        )
    }

    /// Parses an `EncryptedPrivateKeyInfo` DER and decrypts it back to a
    /// PKCS#8 RSA private key.
    pub fn from_pkcs8_der_encrypted(
        der: &[u8],
        password: &[u8],
    ) -> Result<Self, crate::der::Error> {
        let inner = crate::zeroize::Zeroizing::new(
            crate::kdf::pbes2::decrypt(der, password).map_err(|_| crate::der::Error::Malformed)?,
        );
        Self::from_pkcs8_der(&inner)
    }

    #[cfg(test)]
    /// PEM-wrapped variant of [`Self::from_pkcs8_der_encrypted`].
    pub fn from_pkcs8_pem_encrypted(pem: &str, password: &[u8]) -> Result<Self, crate::der::Error> {
        let inner = crate::zeroize::Zeroizing::new(
            crate::kdf::pbes2::decrypt_pem(pem, password)
                .map_err(|_| crate::der::Error::Malformed)?,
        );
        Self::from_pkcs8_der(&inner)
    }
}

#[cfg(test)]
#[path = "tests/boxed.rs"]
mod tests;

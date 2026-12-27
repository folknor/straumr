//! Cached base-blinding pairs for the runtime-sized private key's CRT path.
//!
//! Coron base blinding needs, per operation, a secret `r` together with
//! `rᵉ` (to blind the input) and `r⁻¹` (to unblind the output). Deriving a
//! fresh `r` every time means a fresh inversion every time - about a fifth
//! of an RSA-2048 signature even when the Fermat inverse is folded into the
//! exponentiation's squarings. Like OpenSSL's `BN_BLINDING`, the key instead
//! keeps a pair `(A, B) = (rᵉ, r⁻¹) mod n` and *updates* it after each use,
//! which costs a few modular multiplications.
//!
//! The update is not a bare squaring (OpenSSL's `r ← r²`): every operation
//! also multiplies in a power `xᵗ` of the refresh-time base `x`, with
//! `t ∈ 0..16` taken from the per-operation blinder (keyed by the
//! operation's salt from [`salt_from`] or [`ambient_salt`]), so the blinder walks
//! `rₖ₊₁ = rₖ² · x^tₖ`. The table `xᵗ`, `x^(−t)` (both kept with the
//! `e`-th power where needed) is built once per refresh, the multiplier is
//! picked by a constant-time scan, so the update is a fixed sequence of two
//! squarings, two multiplications and two table scans. The fresh `t` is what
//! keeps two copies of the same state - a key inherited across `fork(2)` -
//! from replaying each other's blinders: they diverge with probability
//! 15/16 at every operation. That holds only where the salt is fresh
//! entropy (the caller's source, or the OS); on a target without either the
//! salt is zero and two forked copies replay each other. A clone starts
//! with an empty cache.
//!
//! Every [`REFRESH_INTERVAL`] operations the pair is re-derived from scratch
//! (a fresh HMAC-derived `x` and its Fermat inverse through the CRT).
//!
//! The state is in a lock that nobody waits for: an operation that finds the
//! cache busy - another thread is using the same key - takes the stateless path
//! (fresh blinder, inverse folded into the exponentiation) instead.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::BoxedRsaPrivateKey;
use crate::bignum::{PublicExponent, SecretExponent};
use crate::hash::HmacSha256;
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use straumr_base::Lock;

use crate::bignum::{BoxedMontModulus, BoxedUint, PowerTable};
use crate::ct::{ConstantTimeEq, ConstantTimeLess};

/// Domain label of the blinding-seed derivation.
const SEED_LABEL: &[u8] = b"straumr-rsa-blinding-seed-v1";

/// The HMAC key for per-operation blinders: `SHA-256(label ‖ d)`, with `d`
/// big-endian at the full width of its limb storage. Sizing by `bit_len()` would make the hashed
/// length depend on the leading zero bits of the private exponent. Each
/// limb's byte image is wiped after hashing.
pub(super) fn blinding_seed(d: &BoxedUint) -> Zeroizing<[u8; 32]> {
    use crate::hash::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(SEED_LABEL);
    for limb in d.as_limbs().iter().rev() {
        h.update(&Zeroizing::new(limb.to_be_bytes())[..]);
    }
    Zeroizing::new(h.finalize())
}

/// The salt mixed into one private operation's blinder, drawn from the
/// caller's entropy source. Every private operation that is handed a source
/// (key generation, PSS signing, `sign_pkcs1v15_with_rng`) takes
/// its salt here, so an injected source governs the blinding as well as the
/// PSS salt, and its failure is reported instead of degrading.
pub(super) fn salt_from<R: crate::rng::RngCore + ?Sized>(
    rng: &mut R,
) -> Result<Zeroizing<[u8; 16]>, crate::rng::RngError> {
    let mut salt = Zeroizing::new([0; 16]);
    rng.try_fill_bytes(&mut salt[..])?;
    Ok(salt)
}

/// The salt of a private operation whose caller supplied no entropy source
/// (`sign_pkcs1v15`, `PssSpec::sign_with_salt`): fresh OS entropy, or all-zero
/// when the target has no OS source or it fails. The blinder then rests on
/// the key-derived seed and the per-key operation counter alone, which still
/// changes on every operation but is shared by clones and forked copies.
/// Never panics. Keys hold no salt of their own, so constructing and
/// cloning a key never touches ambient entropy.
pub(super) fn ambient_salt() -> Zeroizing<[u8; 16]> {
    let mut salt = Zeroizing::new([0u8; 16]);
    if !crate::rng::try_os_entropy(&mut salt[..]) {
        straumr_diagnostics::report!(straumr_diagnostics::Event::EntropyUnavailable);
        salt.fill(0);
    }
    salt
}

/// Private operations between two full re-derivations of a key's cached
/// blinding pair (a fresh base and its inverse). Between refreshes the pair
/// is updated by squaring and a per-operation multiplier.
pub(super) const REFRESH_INTERVAL: u32 = 64;

/// The cached blinding state of one key instance (see the module docs).
pub(super) struct BlindingCache {
    /// A walk is taken out while it is worked on and only a whole one is put back, so
    /// after a panic there is none, and the next operation begins another.
    walk: Lock<Option<Walk>>,
    /// The walk must not be continued. Beside the lock, so that whoever finds a
    /// fault neither waits for the lock nor has its word overwritten by the one who
    /// has it.
    discarded: AtomicBool,
}

/// A blinding pair and what the next ones are made with, all in the Montgomery form
/// of the key's modulus.
struct Walk {
    /// `A = rᵉ`.
    a: BoxedUint,
    /// `B = r⁻¹`.
    b: BoxedUint,
    /// The multipliers `Xₜ = x^(e·t)`.
    x: PowerTable,
    /// The multipliers `Yₜ = x^(−t)`.
    y: PowerTable,
    /// Pairs to come before the next refresh.
    uses_left: u32,
}

impl Walk {
    /// The walk that begins with the plain pair `(xᵉ, x⁻¹)`.
    fn start(mont: &BoxedMontModulus, plain: (BoxedUint, BoxedUint)) -> Self {
        let (a, b) = {
            let (xe, xi) = plain;
            (mont.to_mont(&xe), mont.to_mont(&xi))
        };
        Walk {
            x: mont.powers(&a),
            y: mont.powers(&b),
            a,
            b,
            uses_left: REFRESH_INTERVAL - 1,
        }
    }

    /// `A ← A²·Xₜ`, `B ← B²·Yₜ`: still a valid pair, since
    /// `(r²·xᵗ)ᵉ = (rᵉ)²·x^(e·t)` and `(r²·xᵗ)⁻¹ = (r⁻¹)²·x^(−t)`.
    fn advance(self, mont: &BoxedMontModulus, t: usize) -> Self {
        Walk {
            a: mont.mont_mul(&mont.mont_sqr(&self.a), &self.x.gather(t)),
            b: mont.mont_mul(&mont.mont_sqr(&self.b), &self.y.gather(t)),
            uses_left: self.uses_left - 1,
            ..self
        }
    }
}

impl BlindingCache {
    pub(super) const fn new() -> Self {
        BlindingCache {
            walk: Lock::new(None),
            discarded: AtomicBool::new(false),
        }
    }

    fn take(
        &self,
        mont: &BoxedMontModulus,
        t: usize,
        refresh: impl FnOnce() -> Option<(BoxedUint, BoxedUint)>,
    ) -> Option<(BoxedUint, BoxedUint)> {
        let Some(mut slot) = self.walk.try_lock() else {
            straumr_diagnostics::report!(straumr_diagnostics::Event::RsaBlindingCacheBusy);
            return None;
        };
        let old = slot.take();
        // Before the work: a fault that is found meanwhile is about what this makes, too,
        // and stays for the next one to see.
        let discarded = self.discarded.swap(false, Ordering::Relaxed);
        let walk = match old {
            Some(walk) if !discarded && walk.uses_left > 0 => walk.advance(mont, t),
            old => {
                drop(old);
                Walk::start(mont, refresh()?)
            }
        };
        let pair = (walk.a.clone(), walk.b.clone());
        *slot = Some(walk);
        Some(pair)
    }

    /// Has the next operation that gets the cache derive a fresh pair.
    pub(super) fn discard(&self) {
        self.discarded.store(true, Ordering::Relaxed);
    }
}

/// Takes one blinding pair `(rᵉ·R, r⁻¹·R) mod n` (Montgomery form) from the cache of
/// `key`, refreshing that with `refresh` when it is empty or due.
/// `t` is this operation's fresh multiplier index (`< 16`), a secret.
///
/// Returns `None` when the cache is busy (another thread holds it) or
/// the refresh failed; the caller then takes the stateless path.
///
/// `refresh` returns `(xᵉ, x⁻¹)` (plain values `< n`) for a freshly
/// derived `x`, or `None` when it could not invert one.
pub(super) fn blinding_pair(
    key: &BoxedRsaPrivateKey,
    t: usize,
    refresh: impl FnOnce() -> Option<(BoxedUint, BoxedUint)>,
) -> Option<(BoxedUint, BoxedUint)> {
    key.blind_cache.take(&key.public.mont, t, refresh)
}

#[cfg(test)]
impl BlindingCache {
    /// Keeps the cache busy.
    pub(super) fn hold(&self) -> impl Sized + '_ {
        self.walk.try_lock().expect("nobody has the cache")
    }

    /// Whether there is no walk, not even a discarded one.
    pub(super) fn is_empty(&self) -> bool {
        self.walk.lock().is_none()
    }
}

#[cfg(any(test, straumr_probe))]
impl BlindingCache {
    /// Pairs to come before the next refresh. Waits for whoever has the cache.
    pub(super) fn uses_left(&self) -> u32 {
        let walk = self.walk.lock();
        if self.discarded.load(Ordering::Relaxed) {
            return 0;
        }
        walk.as_ref().map_or(0, |walk| walk.uses_left)
    }
}

/// Signs with two copies of `key` and returns what `sign` made of each. The
/// copies are alike in all that could tell their signatures apart, so whoever
/// draws nothing fresh for the blinding blinds both alike.
///
/// # Panics
/// Unless each signature took one blinding pair, the first of a new walk, and
/// the pairs differ.
#[cfg(any(test, straumr_probe))]
pub fn assert_fresh_blinding<R>(
    key: &BoxedRsaPrivateKey,
    mut sign: impl FnMut(&BoxedRsaPrivateKey) -> R,
) -> [R; 2] {
    let copies = [key.clone(), key.clone()];
    let counters = copies
        .each_ref()
        .map(|copy| copy.blind_counter.load(Ordering::SeqCst));
    assert_eq!(counters[0], counters[1], "the copies count alike");
    assert!(copies.iter().all(|copy| copy.blind_cache.uses_left() == 0));

    let made = copies.each_ref().map(&mut sign);
    let used = copies.each_ref().map(|copy| {
        assert_eq!(
            copy.blind_cache.uses_left(),
            REFRESH_INTERVAL - 1,
            "one signature by each copy"
        );
        let walk = copy.blind_cache.walk.lock();
        walk.as_ref().expect("the walk of that signature").a.clone()
    });
    // Not `assert_ne!`, which would print them.
    assert!(used[0] != used[1], "both signatures were blinded alike");
    made
}

/// `∏(rᵢ − 1) − 1` of the factors `p`, `q` and any more of a multi-prime key.
pub(super) fn totient_minus_1(factors: &[&BoxedUint]) -> BoxedUint {
    let one = BoxedUint::from_u64(1);
    let mut phi = one.clone();
    for r in factors {
        phi = phi.mul(&r.sub(&one));
    }
    phi.sub(&one)
}

/// Precomputed CRT parameters for the runtime-sized private key: the
/// half-width exponents `dP`/`dQ`, the recombination coefficient
/// `qInv = q⁻¹ mod p`, and the Fermat exponents `p−2`/`q−2` used to invert
/// the per-call blinder inside each prime field. Everything here is derived
/// from (and as secret as) the prime factors.
#[derive(Clone)]
pub(super) struct BoxedRsaCrt {
    pub(super) dp: BoxedUint,
    pub(super) dq: BoxedUint,
    pub(super) qinv: BoxedUint,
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
    pub(super) others: Vec<BoxedRsaOtherPrime>,
}

/// CRT parameters of one extra prime `rᵢ` (`i ≥ 3`) of a multi-prime key:
/// the exponent `dᵢ = d mod (rᵢ − 1)`, the coefficient
/// `tᵢ = (r₁ ⋯ rᵢ₋₁)⁻¹ mod rᵢ`, the Fermat exponent `rᵢ − 2` for the
/// blinder inverse, and the Montgomery context for `rᵢ`. As secret as the
/// prime itself.
#[derive(Clone)]
pub(super) struct BoxedRsaOtherPrime {
    pub(super) d: BoxedUint,
    pub(super) t: BoxedUint,
    rm2: BoxedUint,
    mont: BoxedMontModulus,
}

impl core::fmt::Debug for BoxedRsaCrt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Every field is secret key material - never print it.
        f.write_str("BoxedRsaCrt(<redacted>)")
    }
}

/// Derives the CRT parameters from the factors, which are odd, at least 5 and
/// distinct: a key is only made of such. `qInv` is computed as
/// `q^(p−2) mod p` through the constant-time Montgomery ladder. Likewise, each
/// multi-prime coefficient `tᵢ = (r₁ ⋯ rᵢ₋₁)^(rᵢ−2) mod rᵢ`. If a factor is not
/// prime, these are no inverses, and the check in [`raw_private_checked_boxed`]
/// refuses the results: the full-width path unblinds with the same factors and
/// is wrong as well.
pub(super) fn derive_crt_boxed(
    p: &BoxedUint,
    q: &BoxedUint,
    other_primes: &[BoxedUint],
    d: &BoxedUint,
) -> alloc::boxed::Box<BoxedRsaCrt> {
    let one = BoxedUint::from_u64(1);
    let two = BoxedUint::from_u64(2);
    let pm2 = p.sub(&two);
    let qm2 = q.sub(&two);
    let dp = d.reduce(&p.sub(&one));
    let dq = d.reduce(&q.sub(&one));
    let mont_p = BoxedMontModulus::new(p);
    let mont_q = BoxedMontModulus::new(q);
    let qinv = mont_p.pow(&mont_p.reduce(q), SecretExponent(&pm2));
    let mut others = Vec::with_capacity(other_primes.len());
    {
        // RFC 8017 §3.2: tᵢ = (r₁ · r₂ ⋯ rᵢ₋₁)⁻¹ mod rᵢ, with r₁ = p, r₂ = q.
        // `prod` is the running product of the preceding primes.
        let mut prod = p.mul(q);
        for r in other_primes {
            let rm2 = r.sub(&two);
            let mont = BoxedMontModulus::new(r);
            let t = mont.pow(&mont.reduce(&prod), SecretExponent(&rm2));
            others.push(BoxedRsaOtherPrime {
                d: d.reduce(&r.sub(&one)),
                t,
                rm2,
                mont,
            });
            prod = prod.mul(r);
        }
    }
    alloc::boxed::Box::new(BoxedRsaCrt {
        dp,
        dq,
        qinv,
        pm2,
        qm2,
        mont_p,
        mont_q,
        others,
    })
}

/// Derives the per-call blinder `r` - `HMAC-SHA256(seed, nonce ‖ salt ‖ c)`, keyed by
/// the key-bound seed - reduced into `[2, n)`. `nonce` is the caller's
/// per-operation counter: it is what makes two operations on the *same*
/// ciphertext use different blinders, so an attacker cannot replay a
/// ciphertext and average traces of a byte-identical computation.
pub(super) fn derive_blinder_boxed(
    mont: &BoxedMontModulus,
    blinding_seed: &[u8; 32],
    k_bytes: usize,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> BoxedUint {
    let c_bytes = Zeroizing::new(c.to_be_bytes(k_bytes));
    // Reserve a whole number of HMAC tags: the loop appends 32 bytes at a
    // time and only stops once `k_bytes` are present, so for a modulus
    // length that is not a multiple of 32 (a 2056-bit key, say) the last
    // tag would overrun a `k_bytes` capacity. A `Vec` that grows copies its
    // contents and frees the old buffer *unwiped*, leaving most of the
    // blinder on the heap; sized up front, the buffer below is the only
    // copy and `wipe` reaches all of it.
    let reserved = k_bytes.div_ceil(32) * 32;
    let mut blinder_bytes = Zeroizing::new(Vec::with_capacity(reserved));
    let cap = blinder_bytes.capacity();
    debug_assert!(cap >= reserved);
    let mut counter: u32 = 0;
    // Key the HMAC once; each chunk continues from a clone of that state.
    let keyed = HmacSha256::new(crate::hash::HmacKey::new(blinding_seed));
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
        let tag = Zeroizing::new(m.finalize());
        blinder_bytes.extend_from_slice(&tag[..]);
        counter += 1;
    }
    debug_assert_eq!(
        blinder_bytes.capacity(),
        cap,
        "derive_blinder_boxed: the blinder buffer must not reallocate"
    );
    // Keep the complete last tag in the wipe even for a partial block.
    let r_raw = BoxedUint::from_be_bytes(&blinder_bytes[..k_bytes]);
    let r = mont.reduce(&r_raw);
    // The blinder is secret: replace the two degenerate values by a masked
    // select rather than an early-exit compare.
    let degenerate = r.ct_is_zero() | r.ct_eq(&BoxedUint::from_u64(1));
    BoxedUint::conditional_select(&BoxedUint::from_u64(2), &r, degenerate)
}

/// The stateless and full-width paths need an invertible blinder, just
/// like the cache. In particular, a failed cache refresh can mean that
/// this very draw was a multiple of a prime. Retrying the same draw in
/// the fallback cannot help. Test all residues before deciding to redraw.
/// Only the sampling retry count is public.
fn invertible_blinder(
    key: &BoxedRsaPrivateKey,
    mut nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Result<BoxedUint, super::Error> {
    find_blinder(|attempt| {
        if attempt != 0 {
            nonce = key.blind_counter.fetch_add(1, Ordering::Relaxed);
        }
        let r = derive_blinder_boxed(
            &key.public.mont,
            &key.blinding_seed,
            key.public.k,
            nonce,
            salt,
            c,
        );
        let crt = &key.crt;
        let mut reject = crt.mont_p.reduce(&r).ct_is_zero() | crt.mont_q.reduce(&r).ct_is_zero();
        for extra in &crt.others {
            reject |= extra.mont.reduce(&r).ct_is_zero();
        }
        (!reject.declassify()).then_some(r)
    })
}

// Bound work even for factors that are not prime.
fn find_blinder(
    mut candidate: impl FnMut(u32) -> Option<BoxedUint>,
) -> Result<BoxedUint, super::Error> {
    for attempt in 0..64 {
        if let Some(r) = candidate(attempt) {
            return Ok(r);
        }
    }
    Err(super::Error::Entropy(
        crate::rng::RngError::RetryLimitExceeded,
    ))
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
/// exponents of public width; the reductions mod each prime are a fixed
/// number of Montgomery multiplications, and `sub_residues` / `mul_mod` / the
/// widening `add` and `mul` have operand-independent schedules. The caller MUST
/// fault-check the result (`m^e ≡ c mod n`) before releasing it: a fault in
/// one CRT half - or a key imported with inconsistent primes - otherwise
/// yields output that factors `n` (Boneh-DeMillo-Lipton).
pub(super) fn raw_private_crt_blinded(
    key: &BoxedRsaPrivateKey,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Result<BoxedUint, super::Error> {
    let (mont, crt) = (&key.public.mont, &*key.crt);
    let r = invertible_blinder(key, nonce, salt, c)?;
    let c_blind = mont.mul_mod(c, &mont.pow_public(&r, PublicExponent(&key.public.e)));

    // cx^dx · rx^(x−2) in one joint ladder: the Fermat inverse of the blinder
    // shares the unblinding exponentiation's squarings. Both exponents are below
    // the prime, so its (public) width bounds them. The two halves are
    // independent: run them as one pair (in lock step on the IFMA backend).
    let (m_p, m_q) = {
        let (mont_p, mont_q) = (&crt.mont_p, &crt.mont_q);
        let (cp, rp) = (mont_p.reduce(&c_blind), mont_p.reduce(&r));
        let (cq, rq) = (mont_q.reduce(&c_blind), mont_q.reduce(&r));
        let bits = 64 * mont_p.limbs().max(mont_q.limbs());
        BoxedMontModulus::pow2_bits_pair(
            mont_p,
            (&cp, SecretExponent(&crt.dp), &rp, SecretExponent(&crt.pm2)),
            mont_q,
            (&cq, SecretExponent(&crt.dq), &rq, SecretExponent(&crt.qm2)),
            bits,
        )
    };
    let mut m = garner(key, &m_p, &m_q);
    drop((m_p, m_q));

    // Multi-prime continuation (RFC 8017 §5.1.2 step 2.b.v): `m` is so far
    // the residue mod `R = p·q`; each extra prime lifts it to mod `R·rᵢ`.
    // `big_r` is a partial product of the primes - secret past `p·q`.
    if !crt.others.is_empty() {
        let mut big_r = key.p.mul(&key.q);
        for (op, r_i) in crt.others.iter().zip(key.other_primes.iter()) {
            let m_i = op.mont.pow2_bits(
                &op.mont.reduce(&c_blind),
                SecretExponent(&op.d),
                &op.mont.reduce(&r),
                SecretExponent(&op.rm2),
                64 * op.mont.limbs(),
            );
            let diff = op.mont.sub_residues(&m_i, &op.mont.reduce(&m));
            let h = op.mont.mul_mod(&diff, &op.t);
            m = m.add(&big_r.mul(&h));
            big_r = big_r.mul(r_i);
        }
    }
    Ok(m)
}

/// Garner recombination of the two-prime CRT residues:
/// `m = m_q + q·(qInv·(m_p − m_q) mod p)`, the value below `p·q` congruent
/// to `m_p` mod `p` and `m_q` mod `q`. Constant-time arithmetic throughout
/// (masked `sub_residues`, Montgomery `mul_mod`, fixed-schedule `add` / `mul`).
fn garner(key: &BoxedRsaPrivateKey, m_p: &BoxedUint, m_q: &BoxedUint) -> BoxedUint {
    let crt = &key.crt;
    let mont_p = &crt.mont_p;
    let diff = mont_p.sub_residues(m_p, &mont_p.reduce(m_q));
    let h = mont_p.mul_mod(&diff, &crt.qinv);
    m_q.add(&key.q.mul(&h))
}

/// The per-operation multiplier index `t ∈ 0..16` of the cached blinding
/// walk (see [`super::private_op`]): four bits of
/// `HMAC-SHA256(seed, "t" ‖ nonce ‖ salt)`, so fresh whenever the salt is
/// (OS entropy per operation) and unpredictable without the key otherwise.
fn blind_walk_index(blinding_seed: &[u8; 32], nonce: u32, salt: &[u8; 16]) -> usize {
    let mut m = HmacSha256::new(crate::hash::HmacKey::new(blinding_seed));
    m.update(b"t");
    m.update(&nonce.to_be_bytes());
    m.update(salt);
    let tag = Zeroizing::new(m.finalize());
    (tag[0] & 0x0f) as usize
}

/// A fresh blinding base for the cache: `(xᵉ, x⁻¹) mod n` for an
/// HMAC-derived `x` ([`derive_blinder_boxed`]), with `x⁻¹` by Fermat in each
/// prime field (`x^(p−2)`, `x^(q−2)`, run as one pair) and Garner. `None`
/// when `x` is not invertible mod `n` (only if it shares a factor with `n`,
/// or the key's primes are inconsistent) - checked by `x·x⁻¹ ≡ 1`.
pub(super) fn fresh_blinding_base(
    key: &BoxedRsaPrivateKey,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Option<(BoxedUint, BoxedUint)> {
    let (mont, crt) = (&key.public.mont, &*key.crt);
    let (mont_p, mont_q) = (&crt.mont_p, &crt.mont_q);
    let x = derive_blinder_boxed(mont, &key.blinding_seed, key.public.k, nonce, salt, c);
    let xp = mont_p.reduce(&x);
    let xq = mont_q.reduce(&x);
    let bits = 64 * mont_p.limbs().max(mont_q.limbs());
    let (ip, iq) = BoxedMontModulus::pow_bits_pair(
        mont_p,
        &xp,
        SecretExponent(&crt.pm2),
        mont_q,
        &xq,
        SecretExponent(&crt.qm2),
        bits,
    );
    let xinv = garner(key, &ip, &iq);
    let check = mont.mul_mod(&x, &xinv);
    // A non-invertible draw also fails this check on a consistent key.
    let ok = check.ct_eq(&BoxedUint::from_u64(1)).declassify();
    let xe = mont.pow_public(&x, PublicExponent(&key.public.e));
    ok.then_some((xe, xinv))
}

/// The two-prime CRT private op with a cached blinding pair
/// ([`super::private_op`]): `m = ((c·rᵉ)^d mod n)·r⁻¹`, the exponentiation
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
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Option<BoxedUint> {
    let (mont, crt) = (&key.public.mont, &*key.crt);
    let t = blind_walk_index(&key.blinding_seed, nonce, salt);
    let (a, b) = blinding_pair(key, t, || fresh_blinding_base(key, nonce, salt, c))?;
    // `a`, `b` are in Montgomery form, so one Montgomery multiply by a plain
    // value yields the plain product.
    let cb = mont.mont_mul(c, &a);
    let (mont_p, mont_q) = (&crt.mont_p, &crt.mont_q);
    let cp = mont_p.reduce(&cb);
    let cq = mont_q.reduce(&cb);
    let bits = 64 * mont_p.limbs().max(mont_q.limbs());
    let (m_p, m_q) = BoxedMontModulus::pow_bits_pair(
        mont_p,
        &cp,
        SecretExponent(&crt.dp),
        mont_q,
        &cq,
        SecretExponent(&crt.dq),
        bits,
    );
    Some(mont.mont_mul(&garner(key, &m_p, &m_q), &b))
}

/// The full-width (non-CRT) base-blinded private op, `c^d mod n`.
pub(super) fn raw_private_full_width(
    key: &BoxedRsaPrivateKey,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Result<BoxedUint, super::Error> {
    let mont = &key.public.mont;
    let r = invertible_blinder(key, nonce, salt, c)?;
    // `e` is public, so the exponent-length ladder applies (still branchless
    // and constant-time in the secret base `r`).
    let r_e = mont.pow_public(&r, PublicExponent(&key.public.e));
    let c_blind = mont.mul_mod(c, &r_e);
    // c_blind^d · r^(φ(n)−1) - the unblinding and the Fermat inverse of the
    // blinder in one joint ladder. The bound is the (public) storage width
    // of the exponents, padded to the modulus as `pow` does.
    let bits = 64
        * mont
            .limbs()
            .max(key.d.limbs())
            .max(key.phi_n_minus_1.limbs());
    Ok(mont.pow2_bits(
        &c_blind,
        SecretExponent(&key.d),
        &r,
        SecretExponent(&key.phi_n_minus_1),
        bits,
    ))
}

/// Check every private result before release. A failed CRT attempt gets one
/// full-width recomputation, blinded as well.
/// A failed full-width check returns an error even for padded signatures.
///
/// The fault is reported each time and not made the caller's error. No faulty
/// value leaves either way, and refusing would only take a server down for a
/// result that can still be had. Nor is the CRT given up for this key after a
/// fault: a machine that miscomputed once would then sign at a quarter of the
/// speed until it is restarted.
pub(super) fn raw_private_checked_boxed(
    key: &BoxedRsaPrivateKey,
    c: &BoxedUint,
    salt: &[u8; 16],
) -> Result<BoxedUint, super::Error> {
    let mont = &key.public.mont;
    let nonce = key.blind_counter.fetch_add(1, Ordering::Relaxed);
    // EMSA always supplies a reduced representative. Normalize wider inputs
    // of the raw primitive before blinding as well as before comparison.
    let reduced;
    let c = if c.ct_lt(&key.public.n).declassify() {
        c
    } else {
        reduced = mont.reduce(c);
        &reduced
    };
    let verified = |m: &BoxedUint| {
        let recovered = mont.pow_public(m, PublicExponent(&key.public.e));
        (m.ct_lt(&key.public.n) & recovered.ct_eq(c)).declassify()
    };
    let cached = if key.crt.others.is_empty() {
        raw_private_crt_cached(key, nonce, salt, c)
    } else {
        None
    };
    let m = match cached {
        Some(m) => m,
        None => raw_private_crt_blinded(key, nonce, salt, c)?,
    };
    if verified(&m) {
        return Ok(m);
    }
    // The damage may be in the cached pair, which later ones are made from.
    key.blind_cache.discard();
    let result = raw_private_full_width(key, nonce, salt, c).and_then(|m| {
        if verified(&m) {
            Ok(m)
        } else {
            Err(super::Error::InvalidKey)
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
            let plain = key.public.mont.pow(&c, SecretExponent(&key.d));
            for salt in [[0; 16], [7; 16]] {
                let m = raw_private_full_width(key, 3, &salt, &c).unwrap();
                assert!(m == plain, "{value}");
            }
        }
    }
}

#[test]
fn blinder_search_stops_after_repeated_rejection() {
    let mut calls = 0;
    let result = find_blinder(|_| {
        calls += 1;
        None
    });
    assert_eq!(calls, 64);
    assert_eq!(
        result.err(),
        Some(super::Error::Entropy(
            crate::rng::RngError::RetryLimitExceeded
        ))
    );
}

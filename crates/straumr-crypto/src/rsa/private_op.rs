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
//! The state is guarded by a try-lock built from atomics (no `unsafe`, no
//! `std::sync` lock): an operation that finds the cache busy - another thread is using
//! the same key - takes the stateless path (fresh blinder, inverse folded
//! into the exponentiation) instead of waiting.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::BoxedRsaPrivateKey;
use crate::bignum::{PublicExponent, SecretExponent};
use crate::hash::HmacSha256;
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::bignum::{BoxedMontModulus, BoxedUint};
use crate::ct::{ConstantTimeEq, ConstantTimeLess};

/// Domain label of the blinding-seed derivation.
const SEED_LABEL: &[u8] = b"straumr-rsa-blinding-seed-v1";

/// The HMAC key for per-operation blinders: `SHA-256(label ‖ d)`, with `d`
/// big-endian at the full width of its limb storage (`limbs` is
/// little-endian limb order). Sizing by `bit_len()` would make the hashed
/// length depend on the leading zero bits of the private exponent. Each
/// limb's byte image is wiped after hashing.
fn derive_seed(limbs: &[u64]) -> [u8; 32] {
    use crate::hash::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(SEED_LABEL);
    for limb in limbs.iter().rev() {
        h.update(&Zeroizing::new(limb.to_be_bytes())[..]);
    }
    h.finalize()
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

/// Size of the per-operation multiplier table (`t ∈ 0..TABLE`).
const TABLE: usize = 16;

/// Slots in [`BlindingCache::words`], each `limbs` 64-bit limbs.
const SLOT_A: usize = 0;
const SLOT_B: usize = 1;
const fn slot_x(t: usize) -> usize {
    2 + t
}
const fn slot_y(t: usize) -> usize {
    2 + TABLE + t
}
const SLOTS: usize = 2 + 2 * TABLE;

/// The cached blinding state of one key instance (see the module docs).
///
/// Values are stored in the Montgomery form of the key's modulus, as
/// `AtomicU32` halves of each limb - atomics because the cache is mutated
/// through `&self` from any thread (the try-lock orders the accesses), and
/// 32-bit ones because 64-bit atomics do not exist on every target.
pub(super) struct BlindingCache {
    lock: AtomicBool,
    /// Operations left before the next refresh; 0 means "empty".
    uses_left: AtomicU32,
    /// `SLOTS` values of `limbs` limbs: `A = rᵉ`, `B = r⁻¹`, then the
    /// multiplier tables `Xₜ = x^(e·t)` and `Yₜ = x^(−t)`.
    words: std::sync::OnceLock<Vec<AtomicU32>>,
    limbs: usize,
}

impl BlindingCache {
    /// An empty cache for a modulus of `limbs` limbs.
    pub(super) fn new(limbs: usize) -> Self {
        BlindingCache {
            lock: AtomicBool::new(false),
            uses_left: AtomicU32::new(0),
            words: std::sync::OnceLock::new(),
            limbs,
        }
    }

    fn words(&self) -> &[AtomicU32] {
        self.words.get_or_init(|| {
            let len = SLOTS * self.limbs * 2;
            let mut words = Vec::with_capacity(len);
            words.resize_with(len, || AtomicU32::new(0));
            words
        })
    }

    fn load(&self, slot: usize) -> BoxedUint {
        let base = slot * self.limbs * 2;
        let w = &self.words()[base..base + self.limbs * 2];
        let limbs = w
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| {
                p[0].load(Ordering::Relaxed) as u64 | ((p[1].load(Ordering::Relaxed) as u64) << 32)
            })
            .collect();
        BoxedUint::from_limbs(limbs)
    }

    fn store(&self, slot: usize, v: &BoxedUint) {
        let base = slot * self.limbs * 2;
        let w = &self.words()[base..base + self.limbs * 2];
        let src = v.as_limbs();
        for (j, p) in w.as_chunks::<2>().0.iter().enumerate() {
            let x = src.get(j).copied().unwrap_or(0);
            p[0].store(x as u32, Ordering::Relaxed);
            p[1].store((x >> 32) as u32, Ordering::Relaxed);
        }
    }

    /// Constant-time `table[t]` over the `TABLE` slots starting at
    /// `first(0)`: every entry is read, the match kept by a mask.
    fn gather(&self, first: fn(usize) -> usize, t: usize) -> BoxedUint {
        let mut acc = alloc::vec![0u64; self.limbs];
        for i in 0..TABLE {
            let mask = crate::ct::limb_mask(i.ct_eq(&t));
            let base = first(i) * self.limbs * 2;
            let w = &self.words()[base..base + self.limbs * 2];
            for (a, p) in acc.iter_mut().zip(w.as_chunks::<2>().0) {
                let x = p[0].load(Ordering::Relaxed) as u64
                    | ((p[1].load(Ordering::Relaxed) as u64) << 32);
                *a |= x & mask;
            }
        }
        BoxedUint::from_limbs(acc)
    }

    /// Takes one blinding pair `(rᵉ·R, r⁻¹·R) mod n` (Montgomery form of
    /// `mont`), refreshing the cache with `refresh` when it is empty or due.
    /// `t` is this operation's fresh multiplier index (`< 16`).
    ///
    /// Returns `None` when the cache is busy (another thread holds it) or
    /// the refresh failed; the caller then takes the stateless path.
    ///
    /// `refresh` returns `(xᵉ, x⁻¹)` (plain values `< n`) for a freshly
    /// derived `x`, or `None` when it could not invert one.
    pub(super) fn take(
        &self,
        mont: &BoxedMontModulus,
        t: usize,
        refresh: impl FnOnce() -> Option<(BoxedUint, BoxedUint)>,
    ) -> Option<(BoxedUint, BoxedUint)> {
        if mont.limbs() != self.limbs {
            return None;
        }
        let _guard = self.try_lock()?;
        self.take_locked(mont, t, refresh)
    }

    /// Has the next operation derive a fresh pair. One that is at work in
    /// another thread may still store its successor over this, which costs no
    /// more than another check that fails.
    fn discard(&self) {
        self.uses_left.store(0, Ordering::Relaxed);
    }

    pub(super) fn try_lock(&self) -> Option<BlindingLock<'_>> {
        self.lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .inspect_err(|_| {
                straumr_diagnostics::report!(straumr_diagnostics::Event::RsaBlindingCacheBusy);
            })
            .ok()?;
        Some(BlindingLock { cache: self })
    }

    fn take_locked(
        &self,
        mont: &BoxedMontModulus,
        t: usize,
        refresh: impl FnOnce() -> Option<(BoxedUint, BoxedUint)>,
    ) -> Option<(BoxedUint, BoxedUint)> {
        let left = self.uses_left.load(Ordering::Relaxed);
        if left == 0 {
            let (mut xe, mut xi) = refresh()?;
            // X₀ = Y₀ = 1, X₁ = xᵉ, Y₁ = x⁻¹, then powers.
            let one = mont.to_mont(&BoxedUint::from_u64(1));
            let x1 = mont.to_mont(&xe);
            let y1 = mont.to_mont(&xi);
            xe.zeroize();
            xi.zeroize();
            self.store(slot_x(0), &one);
            self.store(slot_y(0), &one);
            let (mut xp, mut yp) = (x1.clone(), y1.clone());
            for i in 1..TABLE {
                if i > 1 {
                    xp = mont.mont_mul(&xp, &x1);
                    yp = mont.mont_mul(&yp, &y1);
                }
                self.store(slot_x(i), &xp);
                self.store(slot_y(i), &yp);
            }
            xp.zeroize();
            yp.zeroize();
            self.store(SLOT_A, &x1);
            self.store(SLOT_B, &y1);
            self.uses_left
                .store(REFRESH_INTERVAL - 1, Ordering::Relaxed);
            return Some((x1, y1));
        }
        // A ← A²·Xₜ, B ← B²·Yₜ: still a valid pair, since
        // (r²·xᵗ)ᵉ = (rᵉ)²·x^(e·t) and (r²·xᵗ)⁻¹ = (r⁻¹)²·x^(−t).
        let mut a = self.load(SLOT_A);
        let mut b = self.load(SLOT_B);
        let mut xt = self.gather(slot_x, t);
        let mut yt = self.gather(slot_y, t);
        let mut a2 = mont.mont_sqr(&a);
        let mut b2 = mont.mont_sqr(&b);
        let na = mont.mont_mul(&a2, &xt);
        let nb = mont.mont_mul(&b2, &yt);
        for v in [&mut a, &mut b, &mut xt, &mut yt, &mut a2, &mut b2] {
            v.zeroize();
        }
        // An unwind between stores must force a fresh pair on the next use.
        self.uses_left.store(0, Ordering::Relaxed);
        self.store(SLOT_A, &na);
        self.store(SLOT_B, &nb);
        self.uses_left.store(left - 1, Ordering::Relaxed);
        Some((na, nb))
    }
}

pub(super) struct BlindingLock<'a> {
    cache: &'a BlindingCache,
}

impl Drop for BlindingLock<'_> {
    fn drop(&mut self) {
        self.cache.lock.store(false, Ordering::Release);
    }
}

#[cfg(any(test, straumr_probe))]
impl BlindingCache {
    #[cfg(test)]
    pub(super) fn allocated(&self) -> bool {
        self.words.get().is_some()
    }

    /// Operations left before the next refresh (0: empty).
    pub(super) fn uses_left(&self) -> u32 {
        self.uses_left.load(Ordering::SeqCst)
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
    // The next pair of a walk is a function of the one that was used.
    let next = copies.each_ref().map(|copy| {
        assert_eq!(
            copy.blind_cache.uses_left(),
            REFRESH_INTERVAL - 1,
            "one signature by each copy"
        );
        copy.blind_cache
            .take(&copy.public.mont, 0, || None)
            .expect("nobody else has the copy")
    });
    // Not `assert_ne!`, which would print them.
    assert!(next[0] != next[1], "both signatures were blinded alike");
    made
}

impl Drop for BlindingCache {
    fn drop(&mut self) {
        let Some(words) = self.words.get_mut() else {
            return;
        };
        for w in words {
            crate::zeroize::Zeroize::zeroize(w.get_mut());
        }
    }
}

/// Computes `φ(n) − 1 = ∏(rᵢ − 1) − 1` from the primes (if all are nonzero)
/// and the blinding HMAC key (always). `primes` is `p`, `q`, then any extra
/// primes of a multi-prime key.
pub(super) fn derive_blinding_boxed(
    primes: &[&BoxedUint],
    d: &BoxedUint,
) -> (Option<BoxedUint>, [u8; 32]) {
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

    let seed = derive_seed(d.as_limbs());
    (phi_n_minus_1, seed)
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
/// constant-time Montgomery ladder. Likewise, each multi-prime
/// coefficient `tᵢ = (r₁ ⋯ rᵢ₋₁)^(rᵢ−2) mod rᵢ`. Degenerate primes (even,
/// tiny, or equal) yield `None`; a key whose primes merely *lie* (wrong
/// factors for `n`) still gets parameters, and the check in
/// [`raw_private_checked_boxed`] refuses its results: the full-width path
/// unblinds with the same primes and is wrong as well.
pub(super) fn derive_crt_boxed(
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
    let qinv = mont_p.pow(&mont_p.reduce(q), SecretExponent(&pm2));
    // RFC 8017 §3.2: tᵢ = (r₁ · r₂ ⋯ rᵢ₋₁)⁻¹ mod rᵢ, with r₁ = p, r₂ = q.
    // `prod` is the running product of the preceding primes - secret
    // (it factors `n`), so it is wiped once the last coefficient is out.
    let mut prod = p.mul(q);
    let mut others = Vec::with_capacity(other_primes.len());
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
        let Some(crt) = key.crt.as_deref() else {
            // Only unchecked, unusable factors reach this path. The
            // public result check still applies.
            return Some(r);
        };
        let mut reject = crt.mont_p.reduce(&r).ct_is_zero() | crt.mont_q.reduce(&r).ct_is_zero();
        for extra in &crt.others {
            reject |= extra.mont.reduce(&r).ct_is_zero();
        }
        (!reject.declassify()).then_some(r)
    })
}

// Bound work even for unchecked factors.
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
    crt: &BoxedRsaCrt,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Result<BoxedUint, super::Error> {
    let mont = &key.public.mont;
    let mut r = invertible_blinder(key, nonce, salt, c)?;
    let mut r_e = mont.pow_public(&r, PublicExponent(&key.public.e));
    let mut c_blind = mont.mul_mod(c, &r_e);

    let mont_p = &crt.mont_p;
    let mont_q = &crt.mont_q;

    let half = |mp: &BoxedMontModulus, dx: &BoxedUint, xm2: &BoxedUint| {
        let mut cx = mp.reduce(&c_blind);
        let mut rx = mp.reduce(&r);
        // cx^dx · rx^(x−2) in one joint ladder: the Fermat inverse of the
        // blinder shares the unblinding exponentiation's squarings. Both
        // exponents are below the prime, so its (public) width bounds them.
        let mx = mp.pow2_bits(
            &cx,
            SecretExponent(dx),
            &rx,
            SecretExponent(xm2),
            64 * mp.limbs(),
        );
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
            (&cp, SecretExponent(&crt.dp), &rp, SecretExponent(&crt.pm2)),
            mont_q,
            (&cq, SecretExponent(&crt.dq), &rq, SecretExponent(&crt.qm2)),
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
            let mut diff = op.mont.sub_residues(&m_i, &m_mod_r);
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
    Ok(m)
}

/// Garner recombination of the two-prime CRT residues:
/// `m = m_q + q·(qInv·(m_p − m_q) mod p)`, the value below `p·q` congruent
/// to `m_p` mod `p` and `m_q` mod `q`. Constant-time arithmetic throughout
/// (masked `sub_residues`, Montgomery `mul_mod`, fixed-schedule `add` / `mul`).
fn garner(
    key: &BoxedRsaPrivateKey,
    crt: &BoxedRsaCrt,
    m_p: &BoxedUint,
    m_q: &BoxedUint,
) -> BoxedUint {
    let mont_p = &crt.mont_p;
    let mut m_q_mod_p = mont_p.reduce(m_q);
    let mut diff = mont_p.sub_residues(m_p, &m_q_mod_p);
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
    crt: &BoxedRsaCrt,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Option<(BoxedUint, BoxedUint)> {
    let mont = &key.public.mont;
    let (mont_p, mont_q) = (&crt.mont_p, &crt.mont_q);
    let mut x = derive_blinder_boxed(mont, &key.blinding_seed, key.public.k, nonce, salt, c);
    let mut xp = mont_p.reduce(&x);
    let mut xq = mont_q.reduce(&x);
    let bits = 64 * mont_p.limbs().max(mont_q.limbs());
    let (mut ip, mut iq) = BoxedMontModulus::pow_bits_pair(
        mont_p,
        &xp,
        SecretExponent(&crt.pm2),
        mont_q,
        &xq,
        SecretExponent(&crt.qm2),
        bits,
    );
    let mut xinv = garner(key, crt, &ip, &iq);
    let mut check = mont.mul_mod(&x, &xinv);
    // A non-invertible draw also fails this check on a consistent key.
    let ok = check.ct_eq(&BoxedUint::from_u64(1)).declassify();
    let xe = mont.pow_public(&x, PublicExponent(&key.public.e));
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
    crt: &BoxedRsaCrt,
    nonce: u32,
    salt: &[u8; 16],
    c: &BoxedUint,
) -> Option<BoxedUint> {
    let mont = &key.public.mont;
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
    let (mut m_p, mut m_q) = BoxedMontModulus::pow_bits_pair(
        mont_p,
        &cp,
        SecretExponent(&crt.dp),
        mont_q,
        &cq,
        SecretExponent(&crt.dq),
        bits,
    );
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
) -> Result<BoxedUint, super::Error> {
    let mont = &key.public.mont;
    let phi_n_minus_1 = match key.phi_n_minus_1.as_ref() {
        Some(v) => v,
        None => return Ok(mont.pow(c, SecretExponent(&key.d))), // imported key without primes
    };

    let r = invertible_blinder(key, nonce, salt, c)?;
    // `e` is public, so the exponent-length ladder applies (still branchless
    // and constant-time in the secret base `r`).
    let r_e = mont.pow_public(&r, PublicExponent(&key.public.e));
    let c_blind = mont.mul_mod(c, &r_e);
    // c_blind^d · r^(φ(n)−1) - the unblinding and the Fermat inverse of the
    // blinder in one joint ladder. The bound is the (public) storage width
    // of the exponents, padded to the modulus as `pow` does.
    let bits = 64 * mont.limbs().max(key.d.limbs()).max(phi_n_minus_1.limbs());
    Ok(mont.pow2_bits(
        &c_blind,
        SecretExponent(&key.d),
        &r,
        SecretExponent(phi_n_minus_1),
        bits,
    ))
}

/// Check every private result before release, including keys without
/// primes. A failed CRT attempt gets one full-width recomputation.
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
    if let Some(crt) = key.crt.as_deref() {
        let cached = if crt.others.is_empty() {
            raw_private_crt_cached(key, crt, nonce, salt, c)
        } else {
            None
        };
        let m = match cached {
            Some(m) => m,
            None => raw_private_crt_blinded(key, crt, nonce, salt, c)?,
        };
        if verified(&m) {
            return Ok(m);
        }
        // The damage may be in the cached pair, which later ones are made from.
        key.blind_cache.discard();
    }
    let result = raw_private_full_width(key, nonce, salt, c).and_then(|m| {
        if verified(&m) {
            Ok(m)
        } else {
            Err(super::Error::InvalidKey)
        }
    });
    if key.crt.is_some() {
        straumr_diagnostics::report!(straumr_diagnostics::Event::RsaFault {
            recovered: result.is_ok(),
        });
    }
    result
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

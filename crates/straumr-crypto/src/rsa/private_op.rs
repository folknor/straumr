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
use crate::bignum::{PublicExponent, SecretExponent};
use crate::hash::HmacSha256;
use crate::locks::BlindingLock;
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::bignum::safegcd::invert_odd;
use crate::bignum::{BoxedMontModulus, BoxedUint, Digit, PowerTable};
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

const _: () = assert!(Digit::BITS == 4);
const SALT_BYTES: usize = 16;
pub(super) type BlindingSalt = Zeroizing<[u8; SALT_BYTES]>;

/// The salt mixed into one private operation's blinder, drawn from the
/// caller's entropy source. Every private operation (key generation and
/// `sign_encoded`, which all signatures go through) takes its salt here. The
/// blinder would otherwise rest on the key-derived seed and the operation
/// counter alone, which clones and forked copies share, so a source that fails
/// is an error and no reason to go on without it.
pub(super) fn salt_from<R: crate::rng::RngCore + ?Sized>(
    rng: &mut R,
) -> Result<BlindingSalt, crate::rng::RngError> {
    let mut salt = BlindingSalt::new([0; SALT_BYTES]);
    rng.try_fill_bytes(&mut salt[..])?;
    Ok(salt)
}

use super::work::{BLINDER_ATTEMPTS, REFRESH_INTERVAL};

/// A blinding pair for one operation, in the Montgomery form of the key's modulus.
#[derive(Clone)]
pub(super) struct Blinder {
    /// `A = rᵉ`.
    pub(super) a: BoxedUint,
    /// `B = r⁻¹`.
    pub(super) b: BoxedUint,
}

impl Blinder {
    /// Derives `r` with [`derive_blinder`] and inverts it. An `r` that shares a factor
    /// with the modulus has no inverse, so another one is derived, with the next number
    /// of the key's counter. Only how often that happened is public.
    pub(super) fn draw(
        key: &RsaPrivateKey,
        mut nonce: u32,
        salt: &BlindingSalt,
        c: &BoxedUint,
    ) -> Result<Self, super::Error> {
        let public = &key.public;
        find_blinder(|attempt| {
            if attempt != 0 {
                nonce = key.blind_counter.fetch_add(1, Ordering::Relaxed);
            }
            let r = derive_blinder(&public.mont, &key.blinding_seed, public.k, nonce, salt, c);
            let (inverse, present) = invert_odd(&r, &public.n);
            present.declassify().then(|| {
                let power = public.mont.pow_public(&r, PublicExponent(&public.e));
                Blinder {
                    a: public.mont.to_mont(&power),
                    b: public.mont.to_mont(&inverse),
                }
            })
        })
    }
}

/// The cached blinding state of one key instance (see the module docs).
pub(super) struct BlindingCache {
    /// A walk is taken out while it is worked on and only a whole one is put back, so
    /// after a panic there is none, and the next operation begins another.
    walk: BlindingLock<Option<Walk>>,
    /// The walk must not be continued. Beside the lock, so that whoever finds a
    /// fault neither waits for the lock nor has its word overwritten by the one who
    /// has it.
    discarded: AtomicBool,
}

/// A blinding pair and what the next ones are made with, all in the Montgomery form
/// of the key's modulus.
struct Walk {
    pair: Blinder,
    /// The multipliers `Xₜ = x^(e·t)`.
    x: PowerTable,
    /// The multipliers `Yₜ = x^(−t)`.
    y: PowerTable,
    /// Pairs to come before the next refresh.
    uses_left: u32,
}

impl Walk {
    /// The walk that begins with the pair `(xᵉ, x⁻¹)`.
    fn start(mont: &BoxedMontModulus, pair: Blinder) -> Self {
        Walk {
            x: mont.powers(&pair.a),
            y: mont.powers(&pair.b),
            pair,
            uses_left: REFRESH_INTERVAL - 1,
        }
    }

    /// `A ← A²·Xₜ`, `B ← B²·Yₜ`: still a valid pair, since
    /// `(r²·xᵗ)ᵉ = (rᵉ)²·x^(e·t)` and `(r²·xᵗ)⁻¹ = (r⁻¹)²·x^(−t)`.
    fn advance(self, mont: &BoxedMontModulus, t: Digit) -> Self {
        let Blinder { a, b } = &self.pair;
        let pair = Blinder {
            a: mont.mont_mul(&mont.mont_sqr(a), &self.x.gather(t)),
            b: mont.mont_mul(&mont.mont_sqr(b), &self.y.gather(t)),
        };
        Walk {
            pair,
            uses_left: self.uses_left - 1,
            ..self
        }
    }
}

impl BlindingCache {
    pub(super) const fn new() -> Self {
        BlindingCache {
            walk: BlindingLock::new(None),
            discarded: AtomicBool::new(false),
        }
    }

    fn take(
        &self,
        mont: &BoxedMontModulus,
        t: Digit,
        refresh: impl FnOnce() -> Result<Blinder, super::Error>,
    ) -> Result<Option<Blinder>, super::Error> {
        let Some(mut slot) = self.walk.try_lock() else {
            straumr_diagnostics::report!(straumr_diagnostics::Event::RsaBlindingCacheBusy);
            return Ok(None);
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
        let pair = walk.pair.clone();
        *slot = Some(walk);
        Ok(Some(pair))
    }

    /// Has the next operation that gets the cache derive a fresh pair.
    pub(super) fn discard(&self) {
        self.discarded.store(true, Ordering::Relaxed);
    }
}

/// Takes one blinding pair from the cache of `key`, refreshing that with the pair of
/// `refresh` when it is empty or due.
/// `t` is this operation's fresh multiplier index (`< 16`), a secret.
///
/// Returns `None` when the cache is busy (another thread holds it). The caller then
/// draws a pair for itself.
pub(super) fn blinding_pair(
    key: &RsaPrivateKey,
    t: Digit,
    refresh: impl FnOnce() -> Result<Blinder, super::Error>,
) -> Result<Option<Blinder>, super::Error> {
    key.blind_cache.take(&key.public.mont, t, refresh)
}

#[cfg(test)]
impl BlindingCache {
    /// Keeps the cache busy for as long as `work` lasts, from another thread as it is at any
    /// other time.
    pub(super) fn held_during<T>(&self, work: impl FnOnce() -> T) -> T {
        let (holds, held) = std::sync::mpsc::channel();
        let (done, over) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let _walk = self.walk.try_lock().expect("nobody has the cache");
                holds.send(()).unwrap();
                // Or `work` has panicked.
                let _over = over.recv();
            });
            held.recv().unwrap();
            let result = work();
            drop(done);
            result
        })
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
    key: &RsaPrivateKey,
    mut sign: impl FnMut(&RsaPrivateKey) -> R,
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
        let walk = walk.as_ref().expect("the walk of that signature");
        walk.pair.a.clone()
    });
    // Not `assert_ne!`, which would print them.
    assert!(used[0] != used[1], "both signatures were blinded alike");
    made
}

/// Precomputed CRT parameters for the runtime-sized private key: the
/// exponents `dP`/`dQ` and the recombination coefficient
/// `qInv = q⁻¹ mod p`. Everything here is derived
/// from (and as secret as) the prime factors.
#[derive(Clone)]
pub(super) struct RsaCrt {
    pub(super) dp: BoxedUint,
    pub(super) dq: BoxedUint,
    pub(super) qinv: BoxedUint,
    /// Montgomery contexts for the two primes. They depend only on `p`/`q`, so
    /// they are built once with the rest of the CRT parameters rather than on
    /// every private-key operation.
    mont_p: BoxedMontModulus,
    mont_q: BoxedMontModulus,
    /// The `(dᵢ, tᵢ)` of each extra prime of a multi-prime key (RFC 8017
    /// §3.2, in `otherPrimeInfos` order); empty for a two-prime key.
    pub(super) others: Vec<RsaOtherPrime>,
}

/// CRT parameters of one extra prime `rᵢ` (`i ≥ 3`) of a multi-prime key:
/// the exponent `dᵢ = d mod (rᵢ − 1)`, the coefficient
/// `tᵢ = (r₁ ⋯ rᵢ₋₁)⁻¹ mod rᵢ` and the Montgomery context for `rᵢ`. As secret
/// as the prime itself.
#[derive(Clone)]
pub(super) struct RsaOtherPrime {
    pub(super) d: BoxedUint,
    pub(super) t: BoxedUint,
    mont: BoxedMontModulus,
}

impl core::fmt::Debug for RsaCrt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Every field is secret key material - never print it.
        f.write_str("RsaCrt(<redacted>)")
    }
}

/// Derives the CRT parameters from the factors, which are odd, at least 5 and
/// distinct: a key is only made of such. `exponents` has `d mod (rᵢ − 1)` for each of
/// them. There are none, and there is no key, if two factors have a divisor in common.
/// Then one of them is no prime, and a coefficient has no inverse. Nothing else shows
/// here that a factor is not prime. [`raw_private_checked`] releases no result that does
/// not pass its check, whatever the factors are.
pub(super) fn derive_crt(
    p: &BoxedUint,
    q: &BoxedUint,
    other_primes: &[BoxedUint],
    exponents: Vec<BoxedUint>,
) -> Option<alloc::boxed::Box<RsaCrt>> {
    let mut exponents = exponents.into_iter();
    let mut exponent = || exponents.next().expect("one for each factor");
    // `x⁻¹ mod r`, and whether there is one is public.
    let inverse = |x: &BoxedUint, r: &BoxedUint, mont: &BoxedMontModulus| {
        let (inverse, present) = invert_odd(&mont.reduce(x), r);
        present.declassify().then_some(inverse)
    };
    let (dp, dq) = (exponent(), exponent());
    let mont_p = BoxedMontModulus::new(p);
    let mont_q = BoxedMontModulus::new(q);
    let qinv = inverse(q, p, &mont_p)?;
    let mut others = Vec::with_capacity(other_primes.len());
    if !other_primes.is_empty() {
        // RFC 8017 §3.2: tᵢ = (r₁ · r₂ ⋯ rᵢ₋₁)⁻¹ mod rᵢ, with r₁ = p, r₂ = q.
        // `prod` is the running product of the preceding primes.
        let mut prod = p.mul(q);
        for r in other_primes {
            let mont = BoxedMontModulus::new(r);
            others.push(RsaOtherPrime {
                d: exponent(),
                t: inverse(&prod, r, &mont)?,
                mont,
            });
            prod = prod.mul(r);
        }
    }
    Some(alloc::boxed::Box::new(RsaCrt {
        dp,
        dq,
        qinv,
        mont_p,
        mont_q,
        others,
    }))
}

/// Derives the per-call blinder `r`: the blocks `HMAC-SHA256(seed, "r" ‖ i ‖ nonce ‖
/// salt ‖ c)` for `i = 0, 1, ...`, as many as the modulus is long, reduced into
/// `[2, n)`. `nonce` is a number from the key's counter. It and the salt vary the
/// blinder between operations on the *same* ciphertext, so that an attacker cannot
/// replay a ciphertext and average traces of a byte-identical computation.
pub(super) fn derive_blinder(
    mont: &BoxedMontModulus,
    blinding_seed: &[u8; 32],
    k_bytes: usize,
    nonce: u32,
    salt: &BlindingSalt,
    c: &BoxedUint,
) -> BoxedUint {
    let c_bytes = Zeroizing::new(
        c.to_be_bytes(k_bytes)
            .expect("representative reduced modulo n"),
    );
    // Reserve a whole number of HMAC tags: the loop appends 32 bytes at a
    // time and only stops once `k_bytes` are present, so for a modulus
    // length that is not a multiple of 32 (a 2056-bit key, say) the last
    // tag would overrun a `k_bytes` capacity. A `Vec` that grows copies its
    // contents and frees the old buffer *unwiped*, leaving most of the
    // blinder on the heap; sized up front, the buffer below stays where it
    // is and is wiped whole.
    let reserved = k_bytes.div_ceil(32) * 32;
    let mut blinder_bytes = Zeroizing::new(Vec::with_capacity(reserved));
    let cap = blinder_bytes.capacity();
    debug_assert!(cap >= reserved);
    let mut counter: u32 = 0;
    // Key the HMAC once; each chunk continues from a clone of that state.
    let keyed = crate::hash::PreparedHmac::<crate::hash::Sha256>::new(crate::hash::HmacKey::new(
        blinding_seed,
    ));
    while blinder_bytes.len() < k_bytes {
        let mut m = keyed.start();
        m.update(b"r");
        m.update(&counter.to_be_bytes());
        m.update(&nonce.to_be_bytes());
        // Random salt (see `salt_from`): the counter is predictable and
        // copied by `Clone` / inherited across `fork(2)`, so on its own it
        // does not make the blinder sequence unpredictable.
        m.update(&salt[..]);
        m.update(&c_bytes);
        let tag = m.finalize().into_secret();
        blinder_bytes.extend_from_slice(&tag[..]);
        counter += 1;
    }
    debug_assert_eq!(
        blinder_bytes.capacity(),
        cap,
        "derive_blinder: the blinder buffer must not reallocate"
    );
    // Keep the complete last tag in the wipe even for a partial block.
    let r_raw = BoxedUint::from_be_bytes(&blinder_bytes[..k_bytes]);
    let r = mont.reduce(&r_raw);
    // The blinder is secret: replace the two degenerate values by a masked
    // select rather than an early-exit compare.
    let degenerate = r.ct_is_zero() | r.ct_eq(&BoxedUint::from_u64(1));
    BoxedUint::conditional_select(&BoxedUint::from_u64(2), &r, degenerate)
}

// Bound work even for factors that are not prime.
fn find_blinder<T>(mut candidate: impl FnMut(u32) -> Option<T>) -> Result<T, super::Error> {
    for attempt in 0..BLINDER_ATTEMPTS {
        if let Some(r) = candidate(attempt) {
            return Ok(r);
        }
    }
    Err(super::Error::Entropy(
        crate::rng::RngError::RetryLimitExceeded,
    ))
}

/// Raw RSA private operation via the CRT, blinded with `pair`: one exponentiation
/// for each factor instead of one as wide as the modulus. The first two are as wide as the
/// larger of their factors, and each of the others as wide as its own. With two factors of
/// the same size that takes ~4× fewer limb multiplications.
///
/// ```text
///   c' = c · r^e mod n
///   m_p = (c' mod p)^dP mod p
///   m_q = (c' mod q)^dQ mod q
///   m'  = m_q + q · (qInv·(m_p − m_q) mod p)        (Garner)
///   m   = m' · r^−1 mod n
/// ```
///
/// A multi-prime key (RFC 8017 §5.1.2 step 2.b) continues the Garner
/// recombination over its extra primes before the last step:
///
/// ```text
///   R = p · q
///   for i = 3 ... u:
///     m_i = (c' mod rᵢ)^dᵢ mod rᵢ
///     h   = tᵢ · (m_i − (m' mod rᵢ)) mod rᵢ
///     m'  = m' + R · h;  R = R · rᵢ
/// ```
///
/// Every exponentiation runs the constant-time windowed ladder with secret
/// exponents of public width; the reductions mod each prime are a fixed
/// number of Montgomery multiplications, and `sub_residues` / `mul_mod` / the
/// widening `add` and `mul` have operand-independent schedules. The caller MUST
/// fault-check the result (`m^e ≡ c mod n`) before releasing it: a fault in
/// one CRT half - or a key imported with a composite factor - otherwise
/// can yield output that factors `n` (Boneh-DeMillo-Lipton).
pub(super) fn raw_private_crt(key: &RsaPrivateKey, c: &BoxedUint, pair: &Blinder) -> BoxedUint {
    let (mont, crt) = (&key.public.mont, &*key.crt);
    // The pair is in Montgomery form, so one Montgomery multiply by a plain
    // value yields the plain product.
    let c_blind = mont.mont_mul(c, &pair.a);
    let (mont_p, mont_q) = (&crt.mont_p, &crt.mont_q);
    // The two halves are independent: run them as one pair (in lock step on the
    // IFMA backend). Both exponents are below the prime, so its (public) width
    // bounds them.
    let bits = 64 * mont_p.limbs().max(mont_q.limbs());
    let (m_p, m_q) = BoxedMontModulus::pow_bits_pair(
        mont_p,
        &mont_p.reduce(&c_blind),
        SecretExponent(&crt.dp),
        mont_q,
        &mont_q.reduce(&c_blind),
        SecretExponent(&crt.dq),
        bits,
    );
    let mut m = garner(key, &m_p, &m_q);
    drop((m_p, m_q));

    // Multi-prime continuation (RFC 8017 §5.1.2 step 2.b.v): `m` is so far
    // the residue mod `R = p·q`; each extra prime lifts it to mod `R·rᵢ`.
    // `big_r` is a partial product of the primes - secret past `p·q`.
    if !crt.others.is_empty() {
        let mut big_r = key.p.mul(&key.q);
        for (op, r_i) in crt.others.iter().zip(key.other_primes.iter()) {
            let m_i = op.mont.pow_bits(
                &op.mont.reduce(&c_blind),
                SecretExponent(&op.d),
                64 * op.mont.limbs(),
            );
            let diff = op.mont.sub_residues(&m_i, &op.mont.reduce(&m));
            let h = op.mont.mul_mod(&diff, &op.t);
            m = m.add(&big_r.mul(&h));
            big_r = big_r.mul(r_i);
        }
    }
    mont.mont_mul(&m, &pair.b)
}

/// Garner recombination of the two-prime CRT residues:
/// `m = m_q + q·(qInv·(m_p − m_q) mod p)`, the value below `p·q` congruent
/// to `m_p` mod `p` and `m_q` mod `q`. Constant-time arithmetic throughout
/// (masked `sub_residues`, Montgomery `mul_mod`, fixed-schedule `add` / `mul`).
fn garner(key: &RsaPrivateKey, m_p: &BoxedUint, m_q: &BoxedUint) -> BoxedUint {
    let crt = &key.crt;
    let mont_p = &crt.mont_p;
    let diff = mont_p.sub_residues(m_p, &mont_p.reduce(m_q));
    let h = mont_p.mul_mod(&diff, &crt.qinv);
    m_q.add(&key.q.mul(&h))
}

/// The per-operation multiplier index `t ∈ 0..16` of the cached blinding
/// walk (see [`super::private_op`]): four bits of
/// `HMAC-SHA256(seed, "t" ‖ nonce ‖ salt)`, so fresh whenever the salt is
/// and unpredictable without the key otherwise.
fn blind_walk_index(blinding_seed: &[u8; 32], nonce: u32, salt: &BlindingSalt) -> Digit {
    let mut m = HmacSha256::new(crate::hash::HmacKey::new(blinding_seed));
    m.update(b"t");
    m.update(&nonce.to_be_bytes());
    m.update(&salt[..]);
    let tag = m.finalize().into_secret();
    Digit::low(usize::from(tag[0]))
}

/// The full-width (non-CRT) private operation `c^d mod n`, blinded with `pair`.
pub(super) fn raw_private_full_width(
    key: &RsaPrivateKey,
    c: &BoxedUint,
    pair: &Blinder,
) -> BoxedUint {
    let mont = &key.public.mont;
    let c_blind = mont.mont_mul(c, &pair.a);
    mont.mont_mul(&mont.pow(&c_blind, SecretExponent(&key.d)), &pair.b)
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
    let draw = |nonce| Blinder::draw(key, nonce, salt, c);
    let t = blind_walk_index(&key.blinding_seed, nonce, salt);
    let pair = match blinding_pair(key, t, || draw(nonce))? {
        Some(pair) => pair,
        None => draw(nonce)?,
    };
    let m = raw_private_crt(key, c, &pair);
    if verified(&m) {
        return Ok(m);
    }
    // The damage may be in the cached pair, which later ones are made from. The second
    // attempt has another one.
    key.blind_cache.discard();
    let pair = draw(key.blind_counter.fetch_add(1, Ordering::Relaxed));
    let result = pair.and_then(|pair| {
        let m = raw_private_full_width(key, c, &pair);
        if verified(&m) {
            Ok(m)
        } else {
            Err(super::Error::SelfCheck)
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
            for salt in [[0; 16], [7; 16]].map(crate::Zeroizing::new) {
                let pair = Blinder::draw(key, 3, &salt, &c).unwrap();
                let m = raw_private_full_width(key, &c, &pair);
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
        None::<()>
    });
    assert_eq!(calls, BLINDER_ATTEMPTS);
    let last = BLINDER_ATTEMPTS - 1;
    assert_eq!(find_blinder(|i| (i == last).then_some(i)).unwrap(), last);
    assert_eq!(
        result.err(),
        Some(super::Error::Entropy(
            crate::rng::RngError::RetryLimitExceeded
        ))
    );
}

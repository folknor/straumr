use super::{BoxedMontModulus, BoxedUint, ConstantTimeEq, PublicExponent, RsaPrivateKey};
use crate::bignum::{Digit, Montgomery, MontgomeryPowers};
use crate::hash::HmacSha256;
use crate::locks::BlindingLock;
use crate::zeroize::{SecretArray, Zeroizing};
use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::bignum::safegcd::invert_odd;

pub(in crate::rsa) struct Blinding {
    pub(in crate::rsa) seed: SecretArray<u8, 32>,
    // Also available on 32-bit targets without 64-bit atomics.
    pub(in crate::rsa) counter: AtomicU32,
    pub(in crate::rsa) cache: BlindingCache,
}

impl Blinding {
    pub(in crate::rsa) fn new(d: &crate::bignum::SecretInt) -> Self {
        Self {
            seed: blinding_seed(d),
            counter: AtomicU32::new(0),
            cache: BlindingCache::new(),
        }
    }
}
impl Clone for Blinding {
    fn clone(&self) -> Self {
        Self {
            seed: self.seed.clone(),
            counter: AtomicU32::new(self.counter.load(Ordering::Relaxed)),
            cache: BlindingCache::new(),
        }
    }
}

/// Domain label of the blinding-seed derivation.
const SEED_LABEL: &[u8] = b"straumr-rsa-blinding-seed-v1";

/// The HMAC key for per-operation blinders: `SHA-256(label ‖ d)`, with `d`
/// big-endian at the full width of its limb storage. Sizing by `bit_len()` would make the hashed
/// length depend on the leading zero bits of the private exponent. Each
/// limb's byte image is wiped after hashing.
pub(in crate::rsa) fn blinding_seed(d: &crate::bignum::SecretInt) -> SecretArray<u8, 32> {
    use crate::hash::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(SEED_LABEL);
    for limb in d.arithmetic().as_limbs().iter().rev() {
        h.update(&Zeroizing::new(limb.to_be_bytes())[..]);
    }
    let mut seed = SecretArray::new();
    h.finalize_into(&mut seed);
    seed
}

const _: () = assert!(Digit::BITS == 4);
const SALT_BYTES: usize = 16;
pub(in crate::rsa) type BlindingSalt = Zeroizing<[u8; SALT_BYTES]>;

/// The salt mixed into one private operation's blinder, drawn from the
/// caller's entropy source. Every private operation (key generation and
/// `sign_encoded`, which all signatures go through) takes its salt here. The
/// blinder would otherwise rest on the key-derived seed and the operation
/// counter alone, which clones and forked copies share, so a source that fails
/// is an error and no reason to go on without it.
pub(in crate::rsa) fn salt_from<R: crate::rng::RngCore + ?Sized>(
    rng: &mut R,
) -> Result<BlindingSalt, crate::rng::RngError> {
    let mut salt = BlindingSalt::new([0; SALT_BYTES]);
    rng.try_fill_bytes(&mut salt[..])?;
    Ok(salt)
}

/// Pairs that the cache of a key hands out for one full derivation (a fresh base and
/// its inverse): that one, and those it is updated to by squaring and a per-operation
/// multiplier.
pub(in crate::rsa) const REFRESH_INTERVAL: u32 = 64;

/// Stop a single derivation after repeated rejection. Independent of
/// the number of operations that can use a successful derivation.
const BLINDER_ATTEMPTS: u32 = 64;
const _: () = assert!(BLINDER_ATTEMPTS > 0 && REFRESH_INTERVAL > 0);

/// A blinding pair for one operation, in the Montgomery form of the key's modulus.
#[derive(Clone)]
pub(in crate::rsa) struct Blinder {
    /// `A = rᵉ`.
    pub(in crate::rsa) a: Montgomery,
    /// `B = r⁻¹`.
    pub(in crate::rsa) b: Montgomery,
}

impl Blinder {
    /// Derives `r` with [`derive_blinder`] and inverts it. An `r` that shares a factor
    /// with the modulus has no inverse, so another one is derived, with the next number
    /// of the key's counter. Only how often that happened is public.
    pub(in crate::rsa) fn draw(
        key: &RsaPrivateKey,
        mut nonce: u32,
        salt: &BlindingSalt,
        c: &BoxedUint,
    ) -> Result<Self, crate::rsa::SignError> {
        let public = &key.public;
        find_blinder(|attempt| {
            if attempt != 0 {
                nonce = key.blinding.counter.fetch_add(1, Ordering::Relaxed);
            }
            let r = derive_blinder(&public.mont, &key.blinding.seed, public.k, nonce, salt, c);
            let (inverse, present) = invert_odd(r.arithmetic(), public.modulus());
            present.declassify().then(|| {
                let power = public
                    .mont
                    .pow_public(r.arithmetic(), PublicExponent(public.exponent()));
                Blinder {
                    a: public.mont.to_mont(&power),
                    b: public.mont.to_mont(&inverse),
                }
            })
        })
    }
}

/// The cached blinding state of one key instance (see the module docs).
pub(in crate::rsa) struct BlindingCache {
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
    x: MontgomeryPowers,
    /// The multipliers `Yₜ = x^(−t)`.
    y: MontgomeryPowers,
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
    pub(in crate::rsa) const fn new() -> Self {
        BlindingCache {
            walk: BlindingLock::new(None),
            discarded: AtomicBool::new(false),
        }
    }

    fn take(
        &self,
        mont: &BoxedMontModulus,
        t: Digit,
        refresh: impl FnOnce() -> Result<Blinder, crate::rsa::SignError>,
    ) -> Result<Option<Blinder>, crate::rsa::SignError> {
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
    pub(in crate::rsa) fn discard(&self) {
        self.discarded.store(true, Ordering::Relaxed);
    }
}

/// Takes one blinding pair from the cache of `key`, refreshing that with the pair of
/// `refresh` when it is empty or due.
/// `t` is this operation's fresh multiplier index (`< 16`), a secret.
///
/// Returns `None` when the cache is busy (another thread holds it). The caller then
/// draws a pair for itself.
pub(in crate::rsa) fn blinding_pair(
    key: &RsaPrivateKey,
    t: Digit,
    refresh: impl FnOnce() -> Result<Blinder, crate::rsa::SignError>,
) -> Result<Option<Blinder>, crate::rsa::SignError> {
    key.blinding.cache.take(&key.public.mont, t, refresh)
}

#[cfg(test)]
impl BlindingCache {
    /// Keeps the cache busy for as long as `work` lasts, from another thread as it is at any
    /// other time.
    pub(in crate::rsa) fn held_during<T>(&self, work: impl FnOnce() -> T) -> T {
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
    pub(in crate::rsa) fn is_empty(&self) -> bool {
        self.walk.lock().is_none()
    }
}

#[cfg(any(test, straumr_probe))]
impl BlindingCache {
    /// Pairs to come before the next refresh. Waits for whoever has the cache.
    pub(in crate::rsa) fn uses_left(&self) -> u32 {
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
        .map(|copy| copy.blinding.counter.load(Ordering::SeqCst));
    assert_eq!(counters[0], counters[1], "the copies count alike");
    assert!(
        copies
            .iter()
            .all(|copy| copy.blinding.cache.uses_left() == 0)
    );

    let made = copies.each_ref().map(&mut sign);
    let used = copies.each_ref().map(|copy| {
        assert_eq!(
            copy.blinding.cache.uses_left(),
            REFRESH_INTERVAL - 1,
            "one signature by each copy"
        );
        let walk = copy.blinding.cache.walk.lock();
        let walk = walk.as_ref().expect("the walk of that signature");
        walk.pair.a.clone()
    });
    // Not `assert_ne!`, which would print them.
    assert!(
        !used[0].ct_eq(&used[1]).declassify(),
        "both signatures were blinded alike"
    );
    made
}

/// Derives the per-call blinder `r`: the blocks `HMAC-SHA256(seed, "r" ‖ i ‖ nonce ‖
/// salt ‖ c)` for `i = 0, 1, ...`, as many as the modulus is long, reduced into
/// `[2, n)`. `nonce` is a number from the key's counter. It and the salt vary the
/// blinder between operations on the *same* ciphertext, so that an attacker cannot
/// replay a ciphertext and average traces of a byte-identical computation.
pub(in crate::rsa) fn derive_blinder(
    mont: &BoxedMontModulus,
    blinding_seed: &[u8; 32],
    k_bytes: usize,
    nonce: u32,
    salt: &BlindingSalt,
    c: &BoxedUint,
) -> crate::bignum::SecretInt {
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
    let r = mont.reduce(&r_raw).into_integer();
    // The blinder is secret: replace the two degenerate values by a masked
    // select rather than an early-exit compare.
    let degenerate = r.ct_is_zero() | r.ct_eq(&BoxedUint::from_u64(1));
    BoxedUint::conditional_select(&BoxedUint::from_u64(2), &r, degenerate).into_secret()
}

// Bound work even for factors that are not prime.
fn find_blinder<T>(
    mut candidate: impl FnMut(u32) -> Option<T>,
) -> Result<T, crate::rsa::SignError> {
    for attempt in 0..BLINDER_ATTEMPTS {
        if let Some(r) = candidate(attempt) {
            return Ok(r);
        }
    }
    Err(crate::rsa::SignError::BlindingExhausted)
}

/// The per-operation multiplier index `t ∈ 0..16` of the cached blinding
/// walk (see [`crate::rsa::private_op`]): four bits of
/// `HMAC-SHA256(seed, "t" ‖ nonce ‖ salt)`, so fresh whenever the salt is
/// and unpredictable without the key otherwise.
pub(super) fn blind_walk_index(blinding_seed: &[u8; 32], nonce: u32, salt: &BlindingSalt) -> Digit {
    let mut m = HmacSha256::new(crate::hash::HmacKey::new(blinding_seed));
    m.update(b"t");
    m.update(&nonce.to_be_bytes());
    m.update(&salt[..]);
    let tag = m.finalize().into_secret();
    Digit::low(usize::from(tag[0]))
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
    assert_eq!(result.err(), Some(crate::rsa::SignError::BlindingExhausted));
}

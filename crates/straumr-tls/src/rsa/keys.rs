//! The fixed-width RSA key types.
//!
//! Keys are parameterized by the modulus width in 64-bit limbs (`LIMBS`), so a
//! 2048-bit modulus is `LIMBS = 32`, and every key value (`n`, `e`, `d`, `p`,
//! `q`) is a `Uint<LIMBS>`. The private key is a typed view over a
//! [`BoxedRsaPrivateKey`]: the private operation, its blinding, its fault
//! check and the wiping of its secrets exist once, in [`super::key`].

use super::BoxedRsaPrivateKey;
use crate::bignum::PublicExponent;
use crate::bignum::{BoxedUint, MontModulus, Uint};
use crate::ct::ConstantTimeLess;
#[cfg(test)]
use crate::rng::CryptoRng;
#[cfg(test)]
use crate::rng::RngCore;

/// An RSA public key `(n, e)`.
#[derive(Clone, Debug)]
pub struct RsaPublicKey<const LIMBS: usize> {
    n: Uint<LIMBS>,
    e: Uint<LIMBS>,
    /// Montgomery context for `n`, built once with the key so repeated
    /// verifications do not each derive `R² mod n`. Every constructor
    /// refuses an even modulus, so the context always exists.
    mont: MontModulus<LIMBS>,
}

// Equality is over the key material; the context is a function of `n`.
impl<const LIMBS: usize> PartialEq for RsaPublicKey<LIMBS> {
    fn eq(&self, other: &Self) -> bool {
        self.n == other.n && self.e == other.e
    }
}

impl<const LIMBS: usize> Eq for RsaPublicKey<LIMBS> {}

/// The Montgomery context for a modulus, or `None` when it is even or zero
/// (Montgomery arithmetic needs an odd modulus).
fn mont_for<const LIMBS: usize>(n: &Uint<LIMBS>) -> Option<MontModulus<LIMBS>> {
    // `n` is public; a plain branch on its parity is fine.
    if n.is_odd().declassify() {
        Some(MontModulus::new(*n))
    } else {
        None
    }
}

/// Big-endian bytes of `u` at the full `LIMBS * 8` width, wiped on drop.
fn be_bytes<const LIMBS: usize>(u: &Uint<LIMBS>) -> crate::zeroize::Zeroizing<alloc::vec::Vec<u8>> {
    let mut out = crate::zeroize::Zeroizing::new(alloc::vec![0u8; LIMBS * 8]);
    u.write_be_bytes(&mut out);
    out
}

/// `u` as a runtime-sized integer of `len` big-endian octets (the trailing
/// `len` of its full width; the caller guarantees the rest is zero).
fn to_boxed_uint<const LIMBS: usize>(u: &Uint<LIMBS>, len: usize) -> BoxedUint {
    let bytes = be_bytes(u);
    BoxedUint::from_be_bytes(&bytes[LIMBS * 8 - len..])
}

/// `v` as a fixed-width integer, or `None` when it does not fit `LIMBS`
/// limbs.
fn from_boxed_uint<const LIMBS: usize>(v: &BoxedUint) -> Option<Uint<LIMBS>> {
    if v.bit_len() > LIMBS * 64 {
        return None;
    }
    let bytes = crate::zeroize::Zeroizing::new(v.to_be_bytes(LIMBS * 8));
    Some(Uint::from_be_bytes(&bytes))
}

/// An RSA private key. Holds the private exponent `d` and the primes `p`, `q`.
///
/// Does not implement `Debug` - it would expose secret material.
///
/// # Side-channel protection
///
/// The private operation is [`BoxedRsaPrivateKey`]'s, on the same key:
/// Coron base blinding with a cached blinding pair when the primes are
/// known, the CRT with a fault check (`m^e ≡ c mod n`) and a checked
/// full-width fallback, and a zero result when both fail. See that type for
/// the blinder's derivation. A key built with
/// [`from_components`](Self::from_components) has no primes, so no
/// blinding.
#[derive(Clone)]
pub struct RsaPrivateKey<const LIMBS: usize> {
    n: Uint<LIMBS>,
    e: Uint<LIMBS>,
    d: Uint<LIMBS>,
    p: Uint<LIMBS>,
    q: Uint<LIMBS>,
    /// Montgomery context for `n`, for the public half.
    mont: MontModulus<LIMBS>,
    /// The same key at runtime size, which runs every private operation.
    inner: BoxedRsaPrivateKey,
}

impl<const LIMBS: usize> RsaPublicKey<LIMBS> {
    /// Creates a fixed-width public key under the default RSA policy.
    /// The modulus must occupy the top octet of the fixed-width type.
    pub fn new(n: Uint<LIMBS>, e: Uint<LIMBS>) -> Option<Self> {
        super::encoding::validate_modulus_width(&n).ok()?;
        super::key::validate_public_params(
            &to_boxed_uint(&n, LIMBS * 8),
            &to_boxed_uint(&e, LIMBS * 8),
            &super::RsaPolicy::DEFAULT,
        )
        .ok()?;
        let mont = mont_for(&n)?;
        Some(Self { n, e, mont })
    }

    pub(super) fn from_boxed(key: &super::BoxedRsaPublicKey) -> Result<Self, crate::der::Error> {
        use crate::der::Error::Malformed;
        let n = from_boxed_uint(key.modulus()).ok_or(Malformed)?;
        super::encoding::validate_modulus_width(&n)?;
        let e = from_boxed_uint(key.exponent()).ok_or(Malformed)?;
        let mont = mont_for(&n).ok_or(Malformed)?;
        Ok(Self { n, e, mont })
    }

    /// The modulus `n`.
    #[inline]
    pub fn modulus(&self) -> &Uint<LIMBS> {
        &self.n
    }

    /// The public exponent `e`.
    #[inline]
    pub fn exponent(&self) -> &Uint<LIMBS> {
        &self.e
    }

    /// The raw RSA public operation `m^e mod n` (encryption / signature
    /// verification primitive). `m` must be less than `n`.
    pub fn raw(&self, m: &Uint<LIMBS>) -> Uint<LIMBS> {
        // `e` is public, so use the public-exponent ladder (~17 squarings for
        // e = 65537) rather than the secret-width constant-time `pow`.
        self.mont.pow_public(m, PublicExponent(&self.e))
    }
}

// The `emsa` hooks for the fixed-width keys. `k == LIMBS * 8` is known at
// compile time, so the callers size their buffers to it.
impl<const LIMBS: usize> super::emsa::RawPublic for RsaPublicKey<LIMBS> {
    fn key_size(&self) -> usize {
        LIMBS * 8
    }
    fn modulus_bits(&self) -> usize {
        self.modulus().bit_len()
    }
    fn raw_public_in_place(&self, buf: &mut [u8]) {
        let out = self.raw(&Uint::<LIMBS>::from_be_bytes(buf));
        out.write_be_bytes(buf);
    }
}

impl<const LIMBS: usize> super::emsa::RawPrivate for RsaPrivateKey<LIMBS> {
    fn key_size(&self) -> usize {
        LIMBS * 8
    }
    fn modulus_bits(&self) -> usize {
        self.modulus().bit_len()
    }
    fn raw_private_in_place(&self, buf: &mut [u8], salt: &[u8; 16]) {
        let mut out = self.raw_with_salt(&Uint::<LIMBS>::from_be_bytes(buf), salt);
        out.write_be_bytes(buf);
        // `out` is the raw private-op result (decrypted EM / signature
        // representative) on the stack: wipe it before the frame is reused.
        crate::zeroize::Zeroize::zeroize(&mut out);
    }
}

impl<const LIMBS: usize> super::emsa::PublicModulus for RsaPublicKey<LIMBS> {
    fn modulus_be_into(&self, out: &mut [u8]) {
        // `key_size() == LIMBS * 8` big-endian octets of `n`, matching the
        // width of a validated signature so the RSAVP1 `s < n` comparison in
        // `emsa::verify_*` is over equal lengths.
        self.n.write_be_bytes(out);
    }
}

// The fixed-width copies of `d`, `p` and `q` are wiped here; the runtime-
// sized key wipes its own.
impl<const LIMBS: usize> Drop for RsaPrivateKey<LIMBS> {
    fn drop(&mut self) {
        use crate::zeroize::Zeroize;
        self.d.zeroize();
        self.p.zeroize();
        self.q.zeroize();
    }
}

impl<const LIMBS: usize> crate::zeroize::ZeroizeOnDrop for RsaPrivateKey<LIMBS> {}

impl<const LIMBS: usize> RsaPrivateKey<LIMBS> {
    #[cfg(test)]
    /// Generates an RSA key pair with an `LIMBS * 64`-bit modulus and the given
    /// public exponent `e` (commonly 65537), through
    /// [`BoxedRsaPrivateKey::generate`].
    ///
    /// `rounds` is the number of Miller-Rabin rounds per prime candidate. It
    /// is clamped *up* to a size-appropriate floor (FIPS 186-5 Table B.1; see
    /// `prime::min_mr_rounds`), so passing 0 cannot yield a composite factor.
    ///
    /// # Panics
    /// Panics if `e < 3`, `e` is even, or `e ≥ 2^256`: an even `e` is never
    /// coprime to `φ(n)`, so the generation loop would spin forever; `e = 1`
    /// yields `d = 1` (encryption is the identity); FIPS 186-5 §A.1.1 bounds
    /// `e` below `2^256`.
    ///
    /// `rng` must be a cryptographically secure CSPRNG (see [`CryptoRng`]).
    pub fn generate<R: RngCore + CryptoRng>(e: Uint<LIMBS>, rng: &mut R, rounds: usize) -> Self {
        let e = to_boxed_uint(&e, LIMBS * 8);
        let key = BoxedRsaPrivateKey::generate(LIMBS * 64, e, rng, rounds);
        Self::from_boxed(key).expect("a generated key fills its width")
    }

    /// Constructs a private key from raw components, without the prime factors
    /// `p`/`q` (so CRT-based speedups are unavailable), or `None` when the
    /// modulus is even or zero. Useful for importing an existing key.
    ///
    /// Side-channel note: without the primes base blinding is disabled
    /// (φ(n) is not known), so this key is more exposed to timing / cache
    /// side channels than one generated by [`generate`](Self::generate) or
    /// imported with its primes.
    ///
    /// Beyond the modulus parity this performs **no validation**. Untrusted
    /// input (key files, PKCS#1/PKCS#8 blobs) must go through the fallible
    /// parsers - [`Self::from_pkcs1_der`] / [`Self::from_pkcs8_der`] - which
    /// validate the components first.
    pub fn from_components(n: Uint<LIMBS>, e: Uint<LIMBS>, d: Uint<LIMBS>) -> Option<Self> {
        Self::from_components_with_primes(n, e, d, Uint::ZERO, Uint::ZERO)
    }

    /// Constructs a private key from all components, including the prime
    /// factors `p` and `q`, so that base blinding and the CRT private
    /// operation are available - the fixed-width counterpart of
    /// [`BoxedRsaPrivateKey::from_components_with_primes`]. `None` when the
    /// modulus is even or zero.
    ///
    /// Beyond that this performs **no validation** besides what the
    /// private operation's fault check enforces at runtime: primes that are
    /// not the factors of `n` make every private operation fall back to the
    /// (blinded) full-width path. Untrusted key material must go through the
    /// fallible parsers. Zero primes mean "unknown", as for
    /// [`from_components`](Self::from_components).
    ///
    /// Derives `dP`, `dQ`, `qInv` and the primes' Montgomery contexts once
    /// (a few hundred microseconds for a 2048-bit key), so build a key once
    /// and keep it rather than reconstructing it per operation.
    pub fn from_components_with_primes(
        n: Uint<LIMBS>,
        e: Uint<LIMBS>,
        d: Uint<LIMBS>,
        p: Uint<LIMBS>,
        q: Uint<LIMBS>,
    ) -> Option<Self> {
        let mont = mont_for(&n)?;
        // The runtime-sized key takes `n` at its octet length, as the
        // parsers produce it; the other values fit below `n`'s width or are
        // taken at the full width.
        let k = n.bit_len().div_ceil(8);
        let full = LIMBS * 8;
        let inner = BoxedRsaPrivateKey::from_components_with_primes(
            to_boxed_uint(&n, k),
            to_boxed_uint(&e, full),
            to_boxed_uint(&d, full),
            to_boxed_uint(&p, full),
            to_boxed_uint(&q, full),
        );
        Some(RsaPrivateKey {
            n,
            e,
            d,
            p,
            q,
            mont,
            inner,
        })
    }

    /// The fixed-width view of a validated runtime-sized key: two primes at
    /// most, and a modulus filling the type's top octet (the fixed-width
    /// encoders size every buffer to `LIMBS * 8` octets, see
    /// `encoding::validate_modulus_width`).
    pub(super) fn from_boxed(inner: BoxedRsaPrivateKey) -> Result<Self, crate::der::Error> {
        use crate::der::Error::Malformed;
        let [n, e, d, p, q] = inner.two_prime_parts().ok_or(Malformed)?;
        let n = from_boxed_uint::<LIMBS>(n).ok_or(Malformed)?;
        super::encoding::validate_modulus_width(&n)?;
        let e = from_boxed_uint(e).ok_or(Malformed)?;
        let d = from_boxed_uint(d).ok_or(Malformed)?;
        let p = from_boxed_uint(p).ok_or(Malformed)?;
        let q = from_boxed_uint(q).ok_or(Malformed)?;
        let mont = mont_for(&n).ok_or(Malformed)?;
        Ok(RsaPrivateKey {
            n,
            e,
            d,
            p,
            q,
            mont,
            inner,
        })
    }

    /// The runtime-sized key this view wraps.
    pub(super) fn as_boxed(&self) -> &BoxedRsaPrivateKey {
        &self.inner
    }

    /// The public half of this key pair.
    pub fn public_key(&self) -> RsaPublicKey<LIMBS> {
        RsaPublicKey {
            n: self.n,
            e: self.e,
            mont: self.mont.clone(),
        }
    }

    #[cfg(test)]
    /// This key as a runtime-sized [`BoxedRsaPrivateKey`] - e.g. to wrap in
    /// an `x509::AnyPrivateKey` for certificate issuance - with its primes,
    /// so base blinding stays enabled.
    pub fn to_boxed(&self) -> BoxedRsaPrivateKey {
        self.inner.clone()
    }

    /// The modulus `n`.
    #[inline]
    pub fn modulus(&self) -> &Uint<LIMBS> {
        &self.n
    }

    /// The two prime factors `(p, q)`, zero when the key carries none.
    #[inline]
    pub fn primes(&self) -> (&Uint<LIMBS>, &Uint<LIMBS>) {
        (&self.p, &self.q)
    }

    /// The public exponent `e`.
    #[inline]
    pub fn exponent(&self) -> &Uint<LIMBS> {
        &self.e
    }

    /// The private exponent `d`.
    #[inline]
    pub fn private_exponent(&self) -> &Uint<LIMBS> {
        &self.d
    }

    /// The raw RSA private operation `c^d mod n` (decryption / signing
    /// primitive), with base blinding when the prime factors are known. The
    /// blinding salt comes from the OS, or is zero where there is none.
    ///
    /// With the primes known the operation runs the CRT and fault-checks
    /// the result with the cheap public-exponent `m^e ≡ c mod n` before
    /// releasing it, so a faulted CRT half can never escape
    /// (Boneh-DeMillo-Lipton). On mismatch it recomputes with the full-width
    /// path - and fault-checks *that* too. If the recomputation also fails
    /// to verify (a transient fault on both attempts, or a key whose `e`,
    /// `d` and `n` are not consistent), the op returns zero: a value that
    /// cannot be a valid signature or a well-padded plaintext, so every
    /// caller fails closed.
    pub fn raw(&self, c: &Uint<LIMBS>) -> Uint<LIMBS> {
        self.raw_with_salt(c, &super::private_op::ambient_salt())
    }

    /// [`raw`](Self::raw) with an explicit blinding salt.
    fn raw_with_salt(&self, c: &Uint<LIMBS>, salt: &[u8; 16]) -> Uint<LIMBS> {
        // `c` is public in every caller (a ciphertext or an EMSA-encoded
        // digest), so a plain branch on its range leaks nothing. Reduced, it
        // fits `n`'s octet length.
        let c = if c.ct_lt(&self.n).declassify() {
            *c
        } else {
            self.mont.reduce(c)
        };
        let k = self.n.bit_len().div_ceil(8);
        let m =
            super::private_op::raw_private_blinded_boxed(&self.inner, &to_boxed_uint(&c, k), salt);
        // `m < n`, so it fits; zero (a failed fault check) does too.
        from_boxed_uint(&m).unwrap_or(Uint::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn rng() -> HmacDrbg<Sha256> {
        HmacDrbg::new(b"rsa-keygen-test", b"nonce", &[])
    }

    #[test]
    fn blinding_does_not_alter_result() {
        // Base blinding must be invisible at the result level - c^d mod n
        // is unchanged whether or not blinding ran. Compare the blinded
        // path against `from_components` (no primes, so no blinding).
        let key = crate::test_util::rsa_test_key_a();
        let (n, e, d) = (*key.modulus(), *key.exponent(), *key.private_exponent());
        let unblinded = RsaPrivateKey::<32>::from_components(n, e, d).unwrap();

        // Construct an arbitrary `c < n`.
        let mut c = Uint::<32>::from_be_bytes(b"some-message-bytes-for-the-rsa-private-op-1234567");
        c = c.reduce(&n);

        let blinded_result = key.raw(&c);
        let unblinded_result = unblinded.raw(&c);
        assert_eq!(
            blinded_result, unblinded_result,
            "base blinding must not change the mathematical result"
        );
        // Whatever the salt.
        assert_eq!(key.raw_with_salt(&c, &[7; 16]), blinded_result);
        // A representative at or above `n` is reduced first.
        let small = Uint::<32>::from_u64(5);
        assert_eq!(key.raw(&n.wrapping_add(&small)), key.raw(&small));
    }

    #[test]
    fn blinding_is_deterministic_for_same_input() {
        // The same ciphertext under the same key produces the same output
        // bit-for-bit, whatever blinder ran.
        let key = crate::test_util::rsa_test_key_a();
        let n = *key.modulus();
        let c = Uint::<32>::from_be_bytes(b"deterministic-c-bytes-here-xxxxx").reduce(&n);
        assert_eq!(key.raw(&c), key.raw(&c));
    }

    /// The blinding salt carries real entropy on any target with an OS
    /// CSPRNG: the operation counter alone starts at 0 on every parse, is
    /// copied by `Clone`, and is inherited across `fork(2)`, so without the
    /// salt the whole blinder sequence is predictable and replayable.
    #[cfg(any(unix, windows))]
    #[test]
    fn ambient_salts_are_random_where_an_os_csprng_exists() {
        let a = crate::rsa::private_op::ambient_salt();
        let b = crate::rsa::private_op::ambient_salt();
        assert_ne!(*a, [0u8; 16], "salt must not be all-zero on a hosted build");
        assert_ne!(*a, *b, "per-operation salts must differ");
    }

    /// A cloned key computes the same results.
    #[test]
    fn cloned_key_agrees() {
        let key = crate::test_util::rsa_test_key_a();
        let clone = key.clone();
        let n = *key.modulus();
        let c = Uint::<32>::from_be_bytes(b"clone-blinding-check-bytes-1234x").reduce(&n);
        assert_eq!(key.raw(&c), clone.raw(&c));
    }

    /// An even or zero modulus is refused at construction instead of
    /// panicking in the first private operation.
    #[test]
    fn even_modulus_is_refused() {
        let key = crate::test_util::rsa_test_key_a();
        let (n, e, d) = (*key.modulus(), *key.exponent(), *key.private_exponent());
        let even = n.wrapping_sub(&Uint::ONE);
        assert!(RsaPrivateKey::<32>::from_components(even, e, d).is_none());
        assert!(RsaPrivateKey::<32>::from_components(Uint::ZERO, e, d).is_none());
        let (p, q) = key.primes();
        assert!(RsaPrivateKey::<32>::from_components_with_primes(even, e, d, *p, *q).is_none());
        assert!(RsaPublicKey::<32>::new(even, e).is_none());
    }

    /// BN-5: an even `e` can never be inverted mod `φ(n)`; `generate` must
    /// refuse it before drawing a single prime instead of looping forever.
    #[test]
    #[should_panic(expected = "e must be odd")]
    fn generate_panics_on_even_exponent() {
        let mut r = rng();
        let _ = RsaPrivateKey::<16>::generate(Uint::from_u64(2), &mut r, 4);
    }

    // Generating a real RSA-2048 key is fast in release (~0.6s) but slow in an
    // unoptimized debug test build, so this is ignored by default. Run it with
    //   cargo test --release -- --ignored
    // Day-to-day RSA tests use the fixed embedded 2048-bit keys instead.
    #[test]
    #[ignore = "slow in debug; run with --release --ignored"]
    fn keygen_roundtrip_rsa2048() {
        let mut r = rng();
        let e = Uint::<32>::from_u64(65537);
        let key = RsaPrivateKey::<32>::generate(e, &mut r, 16);
        let pubkey = key.public_key();

        assert!(bool::from(key.modulus().is_odd()));
        assert_eq!(pubkey.exponent(), &e);
        assert_eq!(key.modulus().bit_len(), 2048);

        // Encrypt/decrypt round-trips, confirming d = e^-1 mod φ(n) is correct.
        let m = Uint::<32>::from_u64(0x0123_4567_89ab_cdef);
        let c = pubkey.raw(&m);
        assert_ne!(c, m);
        assert_eq!(key.raw(&c), m);
    }

    /// `to_boxed` produces a faithful runtime-sized key: a signature from the
    /// converted key verifies under both the converted and the *original*
    /// public key - proving n/e/d converted consistently - and (since p/q
    /// are carried over) base-blinding stays on.
    #[test]
    fn to_boxed_preserves_the_key() {
        let fixed = crate::test_util::rsa_test_key_a();
        let boxed = fixed.to_boxed();
        assert!(boxed.primes().is_some());
        let msg = b"to_boxed round-trip";
        let sig = boxed.sign_pkcs1v15::<Sha256>(msg).unwrap();
        boxed
            .public_key()
            .verify_pkcs1v15::<Sha256>(msg, &sig)
            .unwrap();
        fixed
            .public_key()
            .verify_pkcs1v15::<Sha256>(msg, &sig)
            .unwrap();
        assert_eq!(fixed.sign_pkcs1v15::<Sha256>(msg).unwrap(), sig);
    }
}

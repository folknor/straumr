use super::{Blinder, BoxedMontModulus, BoxedUint, RsaPrivateKey, SecretExponent, Vec};
use crate::bignum::safegcd::invert_odd;
/// Precomputed CRT parameters for the runtime-sized private key: the
/// exponents `dP`/`dQ` and the recombination coefficient
/// `qInv = q⁻¹ mod p`. Everything here is derived
/// from (and as secret as) the prime factors.
#[derive(Clone)]
pub(in crate::rsa) struct RsaCrt {
    pub(in crate::rsa) dp: BoxedUint,
    pub(in crate::rsa) dq: BoxedUint,
    pub(in crate::rsa) qinv: BoxedUint,
    /// Montgomery contexts for the two primes. They depend only on `p`/`q`, so
    /// they are built once with the rest of the CRT parameters rather than on
    /// every private-key operation.
    mont_p: BoxedMontModulus,
    mont_q: BoxedMontModulus,
    /// The `(dᵢ, tᵢ)` of each extra prime of a multi-prime key (RFC 8017
    /// §3.2, in `otherPrimeInfos` order); empty for a two-prime key.
    pub(in crate::rsa) others: Vec<RsaOtherPrime>,
}

/// CRT parameters of one extra prime `rᵢ` (`i ≥ 3`) of a multi-prime key:
/// the exponent `dᵢ = d mod (rᵢ − 1)`, the coefficient
/// `tᵢ = (r₁ ⋯ rᵢ₋₁)⁻¹ mod rᵢ` and the Montgomery context for `rᵢ`. As secret
/// as the prime itself.
#[derive(Clone)]
pub(in crate::rsa) struct RsaOtherPrime {
    pub(in crate::rsa) d: BoxedUint,
    pub(in crate::rsa) t: BoxedUint,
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
/// here that a factor is not prime. [`super::raw_private_checked`] releases no result that does
/// not pass its check, whatever the factors are.
pub(in crate::rsa) fn derive_crt(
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
pub(super) fn candidate(key: &RsaPrivateKey, c: &BoxedUint, pair: &Blinder) -> BoxedUint {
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

use super::{Blinder, BoxedMontModulus, BoxedUint, RsaPrivateKey, SecretExponent, Vec};
use crate::bignum::safegcd::invert_odd;
/// Precomputed CRT parameters for the runtime-sized private key: the
/// exponents `dP`/`dQ` and the recombination coefficient
/// `qInv = q⁻¹ mod p`. Everything here is derived
/// from (and as secret as) the prime factors.
#[derive(Clone)]
pub(in crate::rsa) struct RsaCrt {
    pub(in crate::rsa) p: Factor,
    pub(in crate::rsa) q: Factor,
    pub(in crate::rsa) qinv: BoxedUint,
    /// The `(dᵢ, tᵢ)` of each extra prime of a multi-prime key (RFC 8017
    /// §3.2, in `otherPrimeInfos` order); empty for a two-prime key.
    pub(in crate::rsa) others: Vec<ExtraFactor>,
}

/// CRT parameters of one extra prime `rᵢ` (`i ≥ 3`) of a multi-prime key:
/// the exponent `dᵢ = d mod (rᵢ − 1)`, the coefficient
/// `tᵢ = (r₁ ⋯ rᵢ₋₁)⁻¹ mod rᵢ` and the Montgomery context for `rᵢ`. As secret
/// as the prime itself.
#[derive(Clone)]
pub(in crate::rsa) struct ExtraFactor {
    pub(in crate::rsa) factor: Factor,
    pub(in crate::rsa) t: BoxedUint,
}

#[derive(Clone)]
pub(in crate::rsa) struct Factor {
    pub(in crate::rsa) value: BoxedUint,
    pub(in crate::rsa) d: BoxedUint,
    mont: BoxedMontModulus,
}

impl core::fmt::Debug for RsaCrt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Every field is secret key material - never print it.
        f.write_str("RsaCrt(<redacted>)")
    }
}

/// Keep the checked exponent and context with their factor throughout its life.
pub(in crate::rsa) fn derive_crt(
    factors: crate::rsa::Factors,
    e: &BoxedUint,
    d: &BoxedUint,
) -> Option<alloc::boxed::Box<RsaCrt>> {
    let prepare = |value: BoxedUint| {
        Some(Factor {
            d: crate::rsa::key::crt_exponent(e, d, &value).ok()?,
            mont: BoxedMontModulus::new(&value),
            value,
        })
    };
    let inverse = |x: &BoxedUint, r: &Factor| {
        let (inverse, present) = invert_odd(&r.mont.reduce(x), &r.value);
        present.declassify().then_some(inverse)
    };
    let p = prepare(factors.p)?;
    let q = prepare(factors.q)?;
    let qinv = inverse(&q.value, &p)?;
    let mut others = Vec::with_capacity(factors.others.len());
    if !factors.others.is_empty() {
        let mut prod = p.value.mul(&q.value);
        for r in factors.others {
            let factor = prepare(r)?;
            let t = inverse(&prod, &factor)?;
            prod = prod.mul(&factor.value);
            others.push(ExtraFactor { factor, t });
        }
    }
    Some(alloc::boxed::Box::new(RsaCrt { p, q, qinv, others }))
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
    let (mont_p, mont_q) = (&crt.p.mont, &crt.q.mont);
    // The two halves are independent: run them as one pair (in lock step on the
    // IFMA backend). Both exponents are below the prime, so its (public) width
    // bounds them.
    let bits = 64 * mont_p.limbs().max(mont_q.limbs());
    let (m_p, m_q) = BoxedMontModulus::pow_bits_pair(
        mont_p,
        &mont_p.reduce(&c_blind),
        SecretExponent(&crt.p.d),
        mont_q,
        &mont_q.reduce(&c_blind),
        SecretExponent(&crt.q.d),
        bits,
    );
    let mut m = garner(key, &m_p, &m_q);
    drop((m_p, m_q));

    // Multi-prime continuation (RFC 8017 §5.1.2 step 2.b.v): `m` is so far
    // the residue mod `R = p·q`; each extra prime lifts it to mod `R·rᵢ`.
    // `big_r` is a partial product of the primes - secret past `p·q`.
    if !crt.others.is_empty() {
        let mut big_r = crt.p.value.mul(&crt.q.value);
        for extra in &crt.others {
            let op = &extra.factor;
            let r_i = &op.value;
            let m_i = op.mont.pow_bits(
                &op.mont.reduce(&c_blind),
                SecretExponent(&op.d),
                64 * op.mont.limbs(),
            );
            let diff = op.mont.sub_residues(&m_i, &op.mont.reduce(&m));
            let h = op.mont.mul_mod(&diff, &extra.t);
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
    let mont_p = &crt.p.mont;
    let diff = mont_p.sub_residues(m_p, &mont_p.reduce(m_q));
    let h = mont_p.mul_mod(&diff, &crt.qinv);
    m_q.add(&crt.q.value.mul(&h))
}

use super::{Blinder, BoxedMontModulus, BoxedUint, RsaPrivateKey, Vec};
use crate::bignum::safegcd::invert_odd;
use crate::bignum::{FactorPower, Residue};
/// Precomputed CRT parameters for the runtime-sized private key: the
/// exponents `dP`/`dQ` and the recombination coefficient
/// `qInv = q⁻¹ mod p`. Everything here is derived
/// from (and as secret as) the prime factors.
#[derive(Clone)]
pub(in crate::rsa) struct RsaCrt {
    pub(in crate::rsa) p: Factor,
    pub(in crate::rsa) q: Factor,
    pub(in crate::rsa) qinv: Residue,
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
    pub(in crate::rsa) t: Residue,
}

#[derive(Clone)]
pub(in crate::rsa) struct Factor {
    pub(in crate::rsa) value: crate::bignum::SecretInt,
    pub(in crate::rsa) power: FactorPower,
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
    d: &crate::bignum::SecretInt,
) -> Result<alloc::boxed::Box<RsaCrt>, crate::rsa::Error> {
    let prepare = |value: crate::bignum::SecretInt| {
        Ok::<_, crate::rsa::Error>(Factor {
            power: FactorPower::new(
                BoxedMontModulus::new(value.arithmetic()),
                crate::rsa::key::crt_exponent(e, d.arithmetic(), value.arithmetic())?,
            ),
            value,
        })
    };
    let inverse = |x: &BoxedUint, r: &Factor| {
        let (inverse, present) =
            invert_odd(r.power.modulus().reduce(x).integer(), r.value.arithmetic());
        present
            .declassify()
            .then(|| r.power.modulus().reduce(&inverse))
            .ok_or(crate::rsa::Error::InvalidKey(
                crate::rsa::KeyFault::CommonDivisor,
            ))
    };
    let p = prepare(factors.p)?;
    let q = prepare(factors.q)?;
    let qinv = inverse(q.value.arithmetic(), &p)?;
    let mut others = Vec::with_capacity(factors.others.len());
    if !factors.others.is_empty() {
        let mut prod = p.value.arithmetic().mul(q.value.arithmetic());
        for r in factors.others {
            let factor = prepare(r)?;
            let t = inverse(&prod, &factor)?;
            prod = prod.mul(factor.value.arithmetic());
            others.push(ExtraFactor { factor, t });
        }
    }
    Ok(alloc::boxed::Box::new(RsaCrt { p, q, qinv, others }))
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
    let c_blind = mont.mul_plain(&mont.reduce(c), &pair.a);
    let (m_p, m_q) = crt.p.power.pair(&crt.q.power, c_blind.integer());
    let mut m = garner(key, &m_p, &m_q);
    drop((m_p, m_q));

    // Multi-prime continuation (RFC 8017 §5.1.2 step 2.b.v): `m` is so far
    // the residue mod `R = p·q`; each extra prime lifts it to mod `R·rᵢ`.
    // `big_r` is a partial product of the primes - secret past `p·q`.
    if !crt.others.is_empty() {
        let mut big_r = crt.p.value.arithmetic().mul(crt.q.value.arithmetic());
        for extra in &crt.others {
            let op = &extra.factor;
            let r_i = op.value.arithmetic();
            let m_i = op.power.run(c_blind.integer());
            let mont = op.power.modulus();
            let diff = mont.sub_residues(&m_i, &mont.reduce(&m));
            let h = mont.mul_mod(&diff, &extra.t);
            m = m.add(&big_r.mul(h.integer()));
            big_r = big_r.mul(r_i);
        }
    }
    mont.mul_plain(&mont.reduce(&m), &pair.b).into_integer()
}

/// Garner recombination of the two-prime CRT residues:
/// `m = m_q + q·(qInv·(m_p − m_q) mod p)`, the value below `p·q` congruent
/// to `m_p` mod `p` and `m_q` mod `q`. Constant-time arithmetic throughout
/// (masked `sub_residues`, Montgomery `mul_mod`, fixed-schedule `add` / `mul`).
fn garner(key: &RsaPrivateKey, m_p: &Residue, m_q: &Residue) -> BoxedUint {
    let crt = &key.crt;
    let mont_p = crt.p.power.modulus();
    let diff = mont_p.sub_residues(m_p, &mont_p.reduce(m_q.integer()));
    let h = mont_p.mul_mod(&diff, &crt.qinv);
    m_q.integer()
        .add(&crt.q.value.arithmetic().mul(h.integer()))
}

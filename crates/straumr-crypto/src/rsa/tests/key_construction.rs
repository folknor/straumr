use super::*;
use crate::bignum::prime::is_prime;
use crate::rsa::fixtures::crt_params;

mod fixture_generator;

/// Exhaustive `try_new` exponent shape rejection: 0, 1, 2 (even), `n`, `n+1`
/// all fail, while a legitimate 65537 against a real modulus passes.
#[test]
fn try_new_rejects_degenerate_exponents() {
    let (_, public) = test_key_pair();
    let n = public.modulus().clone();
    let cases: [(BoxedUint, &'static str); 5] = [
        (BoxedUint::from_u64(0), "e=0"),
        (BoxedUint::from_u64(1), "e=1"),
        (BoxedUint::from_u64(2), "e=2 (even)"),
        (n.clone(), "e=n"),
        (n.add(&BoxedUint::from_u64(1)), "e=n+1"),
    ];
    for (e, why) in cases {
        let expected = if e.bit_len() > 256 {
            Error::ExponentBits {
                bits: e.bit_len(),
                max: 256,
            }
        } else {
            Error::Exponent
        };
        assert_eq!(
            RsaPublicKey::try_new(n.clone(), e).err(),
            Some(expected),
            "{why}"
        );
    }
    // Only beside the smallest modulus can an exponent of a permitted size reach it.
    let mut rng = crate::test_util::drbg(b"rsa-exponent-of-n", b"nonce");
    let small =
        crate::rsa::fixtures::generate_fixture(256, BoxedUint::from_u64(65537), &mut rng).unwrap();
    let n256 = small.modulus().clone();
    let two = BoxedUint::from_u64(2);
    for (e, expected) in [
        (n256.sub(&two), None),
        (n256.clone(), Some(Error::Exponent)),
        (n256.add(&two), Some(Error::Exponent)),
    ] {
        assert_eq!(e.bit_len(), 256);
        let key = RsaPublicKey::try_new_with_sizes(n256.clone(), e, ModulusSizes::SUPPORTED);
        assert_eq!(key.err(), expected);
    }
    // Sanity: 65537 against a real 2048-bit modulus is accepted.
    assert!(RsaPublicKey::try_new(n, BoxedUint::from_u64(65537)).is_ok());
}

/// A prime too small for the CRT path (`3`) is rejected at
/// import instead of producing a key that re-exports `qInv = 0`; `5`,
/// the smallest odd value with bit length ≥ 3, passes the structural
/// check.
#[test]
fn validate_private_components_rejects_tiny_primes() {
    let sk = gen_small_key(b"rsa-tiny-prime");
    for tiny in [1u64, 3] {
        let t = BoxedUint::from_u64(tiny);
        let n = t.mul(sk.crt.p.value.arithmetic());
        assert!(validate_private_components(&n, &[&t, sk.crt.p.value.arithmetic()]).is_err());
        assert!(validate_private_components(&n, &[sk.crt.p.value.arithmetic(), &t]).is_err());
    }
    let five = BoxedUint::from_u64(5);
    let n = five.mul(sk.crt.p.value.arithmetic());
    assert!(validate_private_components(&n, &[&five, sk.crt.p.value.arithmetic()]).is_ok());
    // Multi-prime: a tiny extra prime is rejected too.
    let three = BoxedUint::from_u64(3);
    let n = sk
        .crt
        .p
        .value
        .arithmetic()
        .mul(sk.crt.q.value.arithmetic())
        .mul(&three);
    assert!(
        validate_private_components(
            &n,
            &[
                sk.crt.p.value.arithmetic(),
                sk.crt.q.value.arithmetic(),
                &three
            ]
        )
        .is_err()
    );
}

/// The eight RFC 8017 components of a key, as `from_crt_components`
/// takes them.
fn crt_parts(key: &RsaPrivateKey) -> [BoxedUint; 8] {
    let (dp, dq, qinv) = crt_params(key);
    let (p, q) = key.first_pair();
    let (p, q) = (p.arithmetic(), q.arithmetic());
    [
        key.public.modulus().clone(),
        key.public.exponent().clone(),
        key.d.arithmetic().clone(),
        p.clone(),
        q.clone(),
        dp.clone(),
        dq.clone(),
        qinv.clone(),
    ]
}

fn from_parts(parts: [BoxedUint; 8]) -> Result<RsaPrivateKey, Error> {
    let [n, e, d, p, q, dp, dq, qinv] = parts;
    RsaPrivateKey::from_crt_components(
        PrivateComponents {
            n,
            e,
            d: d.into_secret(),
            factors: Factors {
                p: p.into_secret(),
                q: q.into_secret(),
                others: vec![],
            },
        },
        SuppliedCrt {
            dp: dp.into_secret(),
            dq: dq.into_secret(),
            qinv: qinv.into_secret(),
            others: vec![],
        },
        ModulusSizes::SUPPORTED,
    )
}

/// `from_crt_components` accepts a consistent key - including one whose
/// `d` is reduced mod `λ(n)` rather than `φ(n)` - and the accessors
/// return exactly what PKCS#1 carries.
#[test]
fn from_crt_components_accepts_consistent_parts() {
    let key = rsa_test_key_a();
    let parts = crt_parts(&key);
    let one = BoxedUint::from_u64(1);
    let (p, q) = (&parts[3], &parts[4]);
    assert_eq!(parts[5], key.d.arithmetic().reduce(&p.sub(&one)));
    assert_eq!(parts[6], key.d.arithmetic().reduce(&q.sub(&one)));
    assert_eq!(parts[7], inv_mod_boxed(q, p).unwrap());

    let rebuilt = from_parts(parts.clone()).unwrap();
    let sig = rebuilt.sign_pkcs1v15::<Sha256>(b"from parts").unwrap();
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"from parts", crate::signature::Signature(&sig))
        .unwrap();
    assert_eq!(
        rebuilt.private_exponent().arithmetic(),
        key.private_exponent().arithmetic()
    );

    // d mod λ(n), λ = (p−1)(q−1) / gcd(p−1, q−1).
    let (pm1, qm1) = (p.sub(&one), q.sub(&one));
    let (mut a, mut b) = (pm1.clone(), qm1.clone());
    while !b.is_zero() {
        let r = a.reduce(&b);
        a = b;
        b = r;
    }
    let lambda = pm1.mul(&qm1).divrem(&a).0;
    let d_lambda = key.d.arithmetic().reduce(&lambda);
    let mut lp = parts.clone();
    lp[2] = d_lambda.clone();
    lp[5] = d_lambda.reduce(&pm1);
    lp[6] = d_lambda.reduce(&qm1);
    let k2 = from_parts(lp).expect("d mod λ(n) is a valid private exponent");
    assert_eq!(k2.sign_pkcs1v15::<Sha256>(b"from parts").unwrap(), sig);
}

/// Each kind of inconsistent part is refused.
#[test]
fn from_crt_components_rejects_inconsistent_parts() {
    let key = rsa_test_key_a();
    let other = gen_small_key(b"rsa-from-parts-other");
    let good = crt_parts(&key);
    let one = BoxedUint::from_u64(1);
    let two = BoxedUint::from_u64(2);
    let with = |i: usize, v: BoxedUint| {
        let mut parts = good.clone();
        parts[i] = v;
        parts
    };
    let (n, d, p, q) = (&good[0], &good[2], &good[3], &good[4]);
    let (dp, dq, qinv) = (&good[5], &good[6], &good[7]);
    let cases: alloc::vec::Vec<(&str, [BoxedUint; 8], Error)> = alloc::vec![
        // n
        (
            "n ≠ p·q",
            with(0, n.add(&two)),
            Error::InvalidKey(crate::rsa::KeyFault::Product)
        ),
        ("n even", with(0, n.add(&one)), Error::EvenModulus),
        (
            "n too small",
            with(0, BoxedUint::from_u64(0xffff_fff1)),
            Error::ModulusBits {
                bits: 32,
                allowed: ModulusSizes::SUPPORTED
            }
        ),
        // e
        (
            "e even",
            with(1, BoxedUint::from_u64(65536)),
            Error::Exponent
        ),
        ("e = 1", with(1, one.clone()), Error::Exponent),
        (
            "e ≠ the inverse of d",
            with(1, BoxedUint::from_u64(3)),
            Error::InvalidKey(crate::rsa::KeyFault::Inverse)
        ),
        (
            "e ≥ n",
            with(1, n.add(&two)),
            Error::ExponentBits {
                bits: n.add(&two).bit_len(),
                max: 256
            }
        ),
        // d
        (
            "d = 0",
            with(2, BoxedUint::zero(1)),
            Error::InvalidKey(crate::rsa::KeyFault::PrivateExponent)
        ),
        (
            "d ≥ n",
            with(2, n.add(&one)),
            Error::InvalidKey(crate::rsa::KeyFault::PrivateExponent)
        ),
        (
            "d not e⁻¹",
            with(2, d.sub(&two)),
            Error::InvalidKey(crate::rsa::KeyFault::Inverse)
        ),
        // p, q
        (
            "p = 1",
            with(3, one.clone()),
            Error::InvalidKey(crate::rsa::KeyFault::FactorSize)
        ),
        (
            "p even",
            with(3, p.add(&one)),
            Error::InvalidKey(crate::rsa::KeyFault::EvenFactor)
        ),
        (
            "p from another key",
            with(3, other.crt.p.value.arithmetic().clone()),
            Error::InvalidKey(crate::rsa::KeyFault::Product)
        ),
        (
            "q = p",
            with(4, p.clone()),
            Error::InvalidKey(crate::rsa::KeyFault::RepeatedFactor)
        ),
        (
            "q = 0",
            with(4, BoxedUint::zero(1)),
            Error::InvalidKey(crate::rsa::KeyFault::FactorSize)
        ),
        // CRT values
        (
            "dP off by two",
            with(5, dp.sub(&two)),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "dP unreduced",
            with(5, dp.add(&p.sub(&one))),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "dP = dQ",
            with(5, dq.clone()),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "dQ off by two",
            with(6, dq.add(&two)),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "dQ unreduced",
            with(6, dq.add(&q.sub(&one))),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "qInv off by one",
            with(7, qinv.add(&one)),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "qInv unreduced",
            with(7, qinv.add(p)),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "qInv = p⁻¹ mod q",
            with(7, inv_mod_boxed(p, q).unwrap()),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
        (
            "qInv = 0",
            with(7, BoxedUint::zero(1)),
            Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch)
        ),
    ];
    for (what, parts, want) in cases {
        if want == Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch) {
            use crate::der::{encode_integer, encode_sequence};
            let mut body = encode_integer(&[0]);
            for part in &parts {
                body.extend(encode_integer(&part.minimal_be_bytes()));
            }
            let der = encode_sequence(&body);
            assert_eq!(
                RsaPrivateKey::from_pkcs1_der(&der).err(),
                Some(want),
                "{what}"
            );
        }
        assert_eq!(from_parts(parts).err(), Some(want), "{what}");
    }
    // p and q swapped is a different (equally valid) labelling, but only
    // with the CRT values swapped and qInv recomputed to match.
    let mut swapped = good.clone();
    swapped.swap(3, 4);
    assert!(from_parts(swapped.clone()).is_err());
    swapped.swap(5, 6);
    swapped[7] = inv_mod_boxed(p, q).unwrap();
    let k2 = from_parts(swapped).expect("p/q swapped consistently");
    assert_eq!(
        raw_private(&[0x5a; 16], &k2, &[7; 32]).unwrap(),
        raw_private(&[0x5a; 16], &key, &[7; 32]).unwrap()
    );
    // The good parts themselves pass (so each case above failed for its
    // own reason).
    from_parts(good).unwrap();
}

/// Two factors with a divisor in common have no `qInv`, so there is no key, though all
/// else fits: `n = 21·15`, with `d` right modulo 20 and modulo 14. Neither is one of
/// more than two factors whose last shares one with those before it.
#[test]
fn factors_with_a_common_divisor_make_no_key() {
    let uint = BoxedUint::from_u64;
    // 3·47 = 141 = 1 (mod 20) and (mod 14).
    for (p, q) in [(21, 15), (15, 21)] {
        let key = RsaPrivateKey::test_key(uint(p * q), uint(3), uint(47), uint(p), uint(q), vec![]);
        assert_eq!(
            key.err(),
            Some(Error::InvalidKey(crate::rsa::KeyFault::CommonDivisor)),
            "{p} {q}"
        );
    }
    // 7·103 = 721 = 1 (mod 4), (mod 6) and (mod 24).
    let key = RsaPrivateKey::test_key(
        uint(5 * 7 * 25),
        uint(7),
        uint(103),
        uint(5),
        uint(7),
        vec![uint(25)],
    );
    assert_eq!(
        key.err(),
        Some(Error::InvalidKey(crate::rsa::KeyFault::CommonDivisor))
    );
}

/// Whoever makes a key, with whatever private components, it has consistent ones or
/// there is none.
#[test]
fn no_key_is_made_of_parts_that_do_not_fit() {
    let (good, other) = (rsa_test_key_a(), crate::test_util::rsa_test_key_b());
    let (one, two) = (BoxedUint::from_u64(1), BoxedUint::from_u64(2));
    let zero = BoxedUint::zero(1);
    let make = |d: &BoxedUint, p: &BoxedUint, q: &BoxedUint, more: &[&BoxedUint]| {
        let more = more.iter().map(|&r| r.clone()).collect();
        let (n, e) = (
            good.public.modulus().clone(),
            good.public.exponent().clone(),
        );
        RsaPrivateKey::test_key(n, e, d.clone(), p.clone(), q.clone(), more).err()
    };

    assert_eq!(
        make(
            good.d.arithmetic(),
            good.crt.p.value.arithmetic(),
            good.crt.q.value.arithmetic(),
            &[]
        ),
        None
    );
    assert_eq!(
        make(
            good.d.arithmetic(),
            other.crt.p.value.arithmetic(),
            other.crt.q.value.arithmetic(),
            &[]
        ),
        Some(Error::InvalidKey(crate::rsa::KeyFault::Product))
    );
    assert_eq!(
        make(good.d.arithmetic(), &zero, &zero, &[]),
        Some(Error::InvalidKey(crate::rsa::KeyFault::FactorSize))
    );
    assert_eq!(
        make(
            good.d.arithmetic(),
            good.crt.p.value.arithmetic(),
            good.crt.p.value.arithmetic(),
            &[]
        ),
        Some(Error::InvalidKey(crate::rsa::KeyFault::RepeatedFactor))
    );
    assert_eq!(
        make(
            good.d.arithmetic(),
            good.crt.p.value.arithmetic(),
            good.crt.q.value.arithmetic(),
            &[&one]
        ),
        Some(Error::InvalidKey(crate::rsa::KeyFault::FactorSize))
    );
    assert_eq!(
        make(
            &good.d.arithmetic().sub(&two),
            good.crt.p.value.arithmetic(),
            good.crt.q.value.arithmetic(),
            &[]
        ),
        Some(Error::InvalidKey(crate::rsa::KeyFault::Inverse))
    );
    assert_eq!(
        make(
            &zero,
            good.crt.p.value.arithmetic(),
            good.crt.q.value.arithmetic(),
            &[]
        ),
        Some(Error::InvalidKey(crate::rsa::KeyFault::PrivateExponent))
    );
    assert_eq!(
        make(
            good.public.modulus(),
            good.crt.p.value.arithmetic(),
            good.crt.q.value.arithmetic(),
            &[]
        ),
        Some(Error::InvalidKey(crate::rsa::KeyFault::PrivateExponent))
    );
}

#[test]
fn keygen_roundtrip_rsa2048() {
    let mut rng = crate::test_util::drbg(b"rsa-keygen-test", b"nonce");
    let e = BoxedUint::from_u64(65537);
    let key = RsaPrivateKey::try_generate(2048, &mut rng).unwrap();
    assert!(key.modulus().is_odd());
    assert_eq!(key.exponent(), &e);
    assert_eq!(key.modulus().bit_len(), 2048);
    let m = BoxedUint::from_u64(0x0123_4567_89ab_cdef)
        .to_be_bytes(256)
        .unwrap();
    let c = raw_public(key.public_key(), &m).unwrap();
    assert_ne!(c, m);
    assert_eq!(raw_private(&[0x5a; 16], &key, &c).unwrap(), m);
}

#[test]
fn openssh_checks_the_coefficient_and_derives_both_exponents() {
    let parts = crt_parts(&rsa_test_key_a());
    let import = |[n, e, d, p, q, _, _, iqmp]: [BoxedUint; 8]| {
        RsaPrivateKey::from_openssh_components(
            PrivateComponents {
                n,
                e,
                d: d.into_secret(),
                factors: Factors {
                    p: p.into_secret(),
                    q: q.into_secret(),
                    others: vec![],
                },
            },
            iqmp.into_secret(),
            ModulusSizes::SUPPORTED,
        )
    };
    assert_eq!(crt_parts(&import(parts.clone()).unwrap()), parts);
    let mut bad = parts;
    bad[7] = BoxedUint::from_u64(0);
    assert!(matches!(import(bad), Err(Error::InvalidKey(_))));
}

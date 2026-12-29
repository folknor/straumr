use super::*;
use crate::bignum::prime::is_prime;
use crate::rsa::fixtures::crt_params;

#[test]
fn generate_runtime_key_signs_and_exports() {
    // A small modulus keeps the test fast; the path is identical for larger
    // sizes.
    let mut r = crate::test_util::drbg(b"boxed-keygen", b"nonce");
    let key = crate::rsa::fixtures::try_generate(1024, BoxedUint::from_u64(65537), &mut r).unwrap();
    assert_eq!(key.modulus().bit_len(), 1024);

    let sig = key.sign_pkcs1v15::<Sha256>(b"runtime keygen").unwrap();
    let pk = key.public_key();
    pk.verify_pkcs1v15::<Sha256>(b"runtime keygen", &sig)
        .unwrap();
    assert!(pk.verify_pkcs1v15::<Sha256>(b"other", &sig).is_err());

    // PKCS#1 export (with CRT params) round-trips through the parser.
    let parsed = RsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let sig2 = parsed.sign_pkcs1v15::<Sha256>(b"via der").unwrap();
    pk.verify_pkcs1v15::<Sha256>(b"via der", &sig2).unwrap();
}

/// An even public exponent can never be coprime to φ(n), so
/// `try_generate` must refuse it up front instead of looping forever.
#[test]
fn try_generate_rejects_even_exponent() {
    let mut r = crate::test_util::drbg(b"boxed-keygen-bad-e", b"nonce");
    assert_eq!(
        crate::rsa::fixtures::try_generate(1024, BoxedUint::from_u64(2), &mut r).err(),
        Some(Error::InvalidKey)
    );
}

/// `e = 1` gives `d = 1` (the identity map); refused.
#[test]
fn try_generate_rejects_unit_exponent() {
    let mut r = crate::test_util::drbg(b"boxed-keygen-bad-e", b"nonce");
    assert_eq!(
        crate::rsa::fixtures::try_generate(1024, BoxedUint::from_u64(1), &mut r).err(),
        Some(Error::InvalidKey)
    );
}

/// `bits = 2` used to underflow inside the prime generator.
#[test]
fn try_generate_rejects_tiny_modulus() {
    let mut r = crate::test_util::drbg(b"boxed-keygen-bad-bits", b"nonce");
    assert_eq!(
        crate::rsa::fixtures::try_generate(2, BoxedUint::from_u64(65537), &mut r).err(),
        Some(Error::InvalidLength)
    );
}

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
        let permissive = RsaPolicy {
            max_exponent_bits: n.bit_len() + 1,
            ..RsaPolicy::DEFAULT
        };
        let expected = if e.bit_len() > 256 {
            Error::ExponentBits {
                bits: e.bit_len(),
                max: 256,
            }
        } else {
            Error::Exponent
        };
        assert_eq!(
            RsaPublicKey::try_new(n.clone(), e.clone()).err(),
            Some(expected),
            "{why}"
        );
        assert_eq!(
            RsaPublicKey::try_new_with_policy(n.clone(), e, &permissive).err(),
            Some(Error::Exponent),
            "{why}"
        );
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
        let n = t.mul(&sk.crt.p.value);
        assert!(validate_private_components(&n, &[&t, &sk.crt.p.value]).is_err());
        assert!(validate_private_components(&n, &[&sk.crt.p.value, &t]).is_err());
    }
    let five = BoxedUint::from_u64(5);
    let n = five.mul(&sk.crt.p.value);
    assert!(validate_private_components(&n, &[&five, &sk.crt.p.value]).is_ok());
    // Multi-prime: a tiny extra prime is rejected too.
    let three = BoxedUint::from_u64(3);
    let n = sk.crt.p.value.mul(&sk.crt.q.value).mul(&three);
    assert!(validate_private_components(&n, &[&sk.crt.p.value, &sk.crt.q.value, &three]).is_err());
}

/// The eight RFC 8017 components of a key, as `from_crt_components`
/// takes them.
fn crt_parts(key: &RsaPrivateKey) -> [BoxedUint; 8] {
    let (dp, dq, qinv) = crt_params(key);
    let (p, q) = key.first_pair();
    [
        key.public.n.clone(),
        key.public.e.clone(),
        key.d.clone(),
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
            d,
            factors: Factors {
                p,
                q,
                others: vec![],
            },
        },
        SuppliedCrt {
            dp,
            dq,
            qinv,
            others: vec![],
        },
        &RsaPolicy::LEGACY,
    )
}

/// Key generation at odd and sub-512-bit sizes: the modulus has exactly
/// the requested bit length, the primes split it as ⌈bits/2⌉ + ⌊bits/2⌋,
/// the key works (raw round trip and PKCS#1 v1.5 where it fits), and its
/// own parts rebuild it through the checked constructor.
#[test]
fn generate_accepts_odd_and_small_sizes() {
    for bits in [256usize, 384, 511, 513, 1023, 1025] {
        let mut rng = crate::test_util::drbg(b"rsa-odd-keygen", &bits.to_be_bytes());
        let key =
            crate::rsa::fixtures::try_generate(bits, BoxedUint::from_u64(65537), &mut rng).unwrap();
        assert_eq!(key.modulus().bit_len(), bits, "modulus size at {bits}");
        let (p, q) = key.first_pair();
        assert_eq!(p.bit_len(), bits.div_ceil(2), "p size at {bits}");
        assert_eq!(q.bit_len(), bits / 2, "q size at {bits}");
        assert!(is_prime(p, &mut rng, 20));
        assert!(is_prime(q, &mut rng, 20));

        let pk = key.public_key();
        let m = [0x5au8; 20];
        let c = raw_public(pk, &m).unwrap();
        assert_eq!(c.len(), bits.div_ceil(8));
        let back = raw_private(&[0x5a; 16], &key, &c).unwrap();
        assert_eq!(&back[back.len() - m.len()..], &m);
        assert!(back[..back.len() - m.len()].iter().all(|&b| b == 0));
        // SHA-256 DigestInfo is 51 octets, so PKCS#1 v1.5 needs k ≥ 62.
        if bits >= 512 {
            let sig = key.sign_pkcs1v15::<Sha256>(b"odd size").unwrap();
            pk.verify_pkcs1v15::<Sha256>(b"odd size", &sig).unwrap();
        }

        let rebuilt = from_parts(crt_parts(&key)).expect("own parts must rebuild");
        assert_eq!(raw_private(&[0x5a; 16], &rebuilt, &c).unwrap(), back);
    }
}

/// Identical DRBG seeds reproduce the same fixture.
#[test]
fn try_generate_is_reproducible_and_rejects_out_of_range() {
    let e = BoxedUint::from_u64(65537);
    let mut r1 = crate::test_util::drbg(b"rsa-try-keygen", b"nonce");
    let mut r2 = crate::test_util::drbg(b"rsa-try-keygen", b"nonce");
    let a = crate::rsa::fixtures::try_generate(1024, e.clone(), &mut r1).unwrap();
    let b = crate::rsa::fixtures::try_generate(1024, e.clone(), &mut r2).unwrap();
    assert_eq!(a.modulus(), b.modulus());
    assert_eq!(a.private_exponent(), b.private_exponent());

    let mut r = crate::test_util::drbg(b"rsa-try-keygen-bad", b"nonce");
    for bits in [0usize, 2, 255, RsaPolicy::DEFAULT.max_bits + 1] {
        assert_eq!(
            crate::rsa::fixtures::try_generate(bits, e.clone(), &mut r).err(),
            Some(Error::InvalidLength),
            "bits = {bits}"
        );
    }
    // e even, e = 1, e ≥ 2^256, and e that does not fit below n.
    let big_e = BoxedUint::from_limbs(alloc::vec![1, 0, 0, 0, 1]);
    let e_255 = BoxedUint::from_limbs(alloc::vec![1, 0, 0, 1 << 63]);
    for (bits, bad) in [
        (1024, BoxedUint::from_u64(65536)),
        (1024, BoxedUint::from_u64(1)),
        (1024, big_e),
        (256, e_255.clone()),
    ] {
        assert_eq!(
            crate::rsa::fixtures::try_generate(bits, bad, &mut r).err(),
            Some(Error::InvalidKey),
        );
    }
    // A 256-bit `e` is fine once the modulus is 257 bits or more.
    let key = crate::rsa::fixtures::try_generate(257, e_255, &mut r).unwrap();
    assert_eq!(key.modulus().bit_len(), 257);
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
    assert_eq!(parts[5], key.d.reduce(&p.sub(&one)));
    assert_eq!(parts[6], key.d.reduce(&q.sub(&one)));
    assert_eq!(parts[7], inv_mod_boxed(q, p).unwrap());

    let rebuilt = from_parts(parts.clone()).unwrap();
    let sig = rebuilt.sign_pkcs1v15::<Sha256>(b"from parts").unwrap();
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"from parts", &sig)
        .unwrap();
    assert_eq!(rebuilt.private_exponent(), key.private_exponent());

    // d mod λ(n), λ = (p−1)(q−1) / gcd(p−1, q−1).
    let (pm1, qm1) = (p.sub(&one), q.sub(&one));
    let (mut a, mut b) = (pm1.clone(), qm1.clone());
    while !b.is_zero() {
        let r = a.reduce(&b);
        a = b;
        b = r;
    }
    let lambda = pm1.mul(&qm1).divrem(&a).0;
    let d_lambda = key.d.reduce(&lambda);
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
            with(0, other.public.n.clone()),
            Error::InvalidKey
        ),
        ("n even", with(0, n.add(&one)), Error::EvenModulus),
        (
            "n too small",
            with(0, BoxedUint::from_u64(0xffff_fff1)),
            Error::ModulusBits {
                bits: 32,
                policy: RsaPolicy::LEGACY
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
            Error::InvalidKey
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
        ("d = 0", with(2, BoxedUint::zero(1)), Error::InvalidKey),
        ("d ≥ n", with(2, n.add(&one)), Error::InvalidKey),
        ("d not e⁻¹", with(2, d.sub(&two)), Error::InvalidKey),
        // p, q
        ("p = 1", with(3, one.clone()), Error::InvalidKey),
        ("p even", with(3, p.add(&one)), Error::InvalidKey),
        (
            "p from another key",
            with(3, other.crt.p.value.clone()),
            Error::InvalidKey
        ),
        ("q = p", with(4, p.clone()), Error::InvalidKey),
        ("q = 0", with(4, BoxedUint::zero(1)), Error::InvalidKey),
        // CRT values
        ("dP off by two", with(5, dp.sub(&two)), Error::InvalidKey),
        (
            "dP unreduced",
            with(5, dp.add(&p.sub(&one))),
            Error::InvalidKey
        ),
        ("dP = dQ", with(5, dq.clone()), Error::InvalidKey),
        ("dQ off by two", with(6, dq.add(&two)), Error::InvalidKey),
        (
            "dQ unreduced",
            with(6, dq.add(&q.sub(&one))),
            Error::InvalidKey
        ),
        (
            "qInv off by one",
            with(7, qinv.add(&one)),
            Error::InvalidKey
        ),
        ("qInv unreduced", with(7, qinv.add(p)), Error::InvalidKey),
        (
            "qInv = p⁻¹ mod q",
            with(7, inv_mod_boxed(p, q).unwrap()),
            Error::InvalidKey
        ),
        ("qInv = 0", with(7, BoxedUint::zero(1)), Error::InvalidKey),
    ];
    for (what, parts, want) in cases {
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
        assert_eq!(key.err(), Some(Error::InvalidKey), "{p} {q}");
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
    assert_eq!(key.err(), Some(Error::InvalidKey));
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
        let (n, e) = (good.public.n.clone(), good.public.e.clone());
        RsaPrivateKey::test_key(n, e, d.clone(), p.clone(), q.clone(), more).err()
    };
    let refused = Some(Error::InvalidKey);
    assert_eq!(
        make(&good.d, &good.crt.p.value, &good.crt.q.value, &[]),
        None
    );
    assert_eq!(
        make(&good.d, &other.crt.p.value, &other.crt.q.value, &[]),
        refused
    );
    assert_eq!(make(&good.d, &zero, &zero, &[]), refused);
    assert_eq!(
        make(&good.d, &good.crt.p.value, &good.crt.p.value, &[]),
        refused
    );
    assert_eq!(
        make(&good.d, &good.crt.p.value, &good.crt.q.value, &[&one]),
        refused
    );
    assert_eq!(
        make(&good.d.sub(&two), &good.crt.p.value, &good.crt.q.value, &[]),
        refused
    );
    assert_eq!(
        make(&zero, &good.crt.p.value, &good.crt.q.value, &[]),
        refused
    );
    assert_eq!(
        make(&good.public.n, &good.crt.p.value, &good.crt.q.value, &[]),
        refused
    );
}

#[test]
fn keygen_roundtrip_rsa2048() {
    let mut rng = crate::test_util::drbg(b"rsa-keygen-test", b"nonce");
    let e = BoxedUint::from_u64(65537);
    let key = crate::rsa::fixtures::try_generate(2048, e.clone(), &mut rng).unwrap();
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

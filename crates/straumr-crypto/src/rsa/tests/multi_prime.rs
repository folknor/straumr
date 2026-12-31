use super::*;
use crate::rsa::fixtures::ThreePrime;
use crate::rsa::private_op::{Blinder, crt_for_test};
use crate::telemetry::Event;
use straumr_test_support::observed;

// ---- Multi-prime (RFC 8017 §3.2) ----

/// Big-endian minimal encoding, as the DER encoder wants it.
fn be_min(v: &BoxedUint) -> Vec<u8> {
    v.minimal_be_bytes()
}

/// A hand-built PKCS#1 `RSAPrivateKey` blob: `version`, the two-prime
/// fields (with the CRT parameters as given), and - when `others` is
/// non-empty - an `otherPrimeInfos` SEQUENCE of `(r, d_i, t_i)` triples.
fn pkcs1_blob(
    version: u8,
    c: &ThreePrime,
    d: &BoxedUint,
    others: &[(&BoxedUint, &BoxedUint, &BoxedUint)],
    empty_infos: bool,
) -> Vec<u8> {
    use crate::der::{encode_integer, encode_sequence};
    let one = BoxedUint::from_u64(1);
    let dp = d.reduce(&c.p.sub(&one));
    let dq = d.reduce(&c.q.sub(&one));
    let qinv = inv_mod_boxed(&c.q, &c.p).unwrap();
    let mut body = [
        encode_integer(&[version]),
        encode_integer(&be_min(&c.n)),
        encode_integer(&be_min(&c.e)),
        encode_integer(&be_min(d)),
        encode_integer(&be_min(&c.p)),
        encode_integer(&be_min(&c.q)),
        encode_integer(&be_min(&dp)),
        encode_integer(&be_min(&dq)),
        encode_integer(&be_min(&qinv)),
    ]
    .concat();
    if !others.is_empty() || empty_infos {
        let mut infos = Vec::new();
        for (r, d_i, t_i) in others {
            infos.extend_from_slice(&encode_sequence(
                &[
                    encode_integer(&be_min(r)),
                    encode_integer(&be_min(d_i)),
                    encode_integer(&be_min(t_i)),
                ]
                .concat(),
            ));
        }
        body.extend_from_slice(&encode_sequence(&infos));
    }
    encode_sequence(&body)
}

/// A three-prime key takes the multi-prime CRT path and its result is
/// bit-identical to the plain `c^d mod n` - on the raw operation, on
/// deterministic PKCS#1 v1.5 signatures recomputed at full width, and
/// through PKCS#1 v1.5 / PSS round trips with the public key.
#[test]
fn three_prime_crt_matches_full_width_and_roundtrips() {
    let c = three_prime_components(b"rsa-three-prime-a");
    let key = c.key();
    assert_eq!(key.factor_count(), 3);
    let crt = &key.crt;
    assert_eq!(crt.others.len(), 1);
    // The derived coefficient is the RFC 8017 §3.2 `t₃ = (p·q)⁻¹ mod r`
    // and the exponent `d₃ = d mod (r − 1)`.
    let pq_inv = inv_mod_boxed(&c.p.mul(&c.q), &c.r).unwrap();
    assert_eq!(*crt.others[0].t.integer(), pq_inv);
    assert_eq!(
        crt.others[0].factor.power.exponent().arithmetic(),
        &c.d.reduce(&c.r.sub(&BoxedUint::from_u64(1)))
    );

    // Raw private op: blinded multi-prime CRT == direct c^d mod n.
    for v in [2u64, 0x1234_5678_9abc_def0, u64::MAX] {
        assert_crt(&key, &BoxedUint::from_u64(v));
    }
    assert_crt(&key, &c.n.sub(&BoxedUint::from_u64(12345)));

    let mut plain = key.clone();
    plain.crt.others[0]
        .factor
        .power
        .corrupt(BoxedUint::from_u64(0x1337));
    for msg in [&b"three primes"[..], b"", b"garner"] {
        let signature = without_a_fault(|| key.sign_pkcs1v15::<Sha256>(msg)).unwrap();
        let (full_width, told) = observed(|| plain.sign_pkcs1v15::<Sha256>(msg).unwrap());
        assert_eq!(told, [Event::RsaFault { recovered: true }]);
        assert_eq!(
            signature, full_width,
            "multi-prime CRT and full-width paths diverged"
        );
    }

    let pk = key.public_key();
    let mut rng = crate::test_util::drbg(b"rsa-three-prime-ops", b"n");
    without_a_fault(|| {
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"pss", &mut rng)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"pss", crate::signature::Signature(&sig))
            .unwrap();
        let sig = PssSpec::<ShakeScheme<crate::hash::Shake128>>::new(PssSalt::Digest)
            .sign(&key, b"pss", &mut rng)
            .unwrap();
        PssSpec::<ShakeScheme<crate::hash::Shake128>>::new(PssSalt::Digest)
            .verify(pk, b"pss", crate::signature::Signature(&sig))
            .unwrap();

        // The blinded operation stays correct across repeated calls (another
        // blinder each time) and a clone.
        let sig = key.sign_pkcs1v15::<Sha256>(b"again").unwrap();
        assert_eq!(key.sign_pkcs1v15::<Sha256>(b"again").unwrap(), sig);
        assert_eq!(key.clone().sign_pkcs1v15::<Sha256>(b"again").unwrap(), sig);
    });
}

/// A three-prime key serializes as `version = 1` with `otherPrimeInfos`
/// and parses back - through PKCS#1 and PKCS#8 - to a key that carries
/// the extra prime, re-encodes byte-identically and signs identically.
#[test]
fn three_prime_pkcs1_and_pkcs8_roundtrip() {
    use crate::der::{Reader, tag};
    let c = three_prime_components(b"rsa-three-prime-der");
    let key = c.key();
    let der = key.to_pkcs1_der();
    let body = Reader::new(&der).read_tlv(tag::SEQUENCE).unwrap();
    assert_eq!(&body[..3], &[0x02, 0x01, 0x01], "version = 1 leads");
    // The emitted blob is the hand-built one with the RFC's `t₃`.
    let one = BoxedUint::from_u64(1);
    let d3 = c.d.reduce(&c.r.sub(&one));
    let t3 = inv_mod_boxed(&c.p.mul(&c.q), &c.r).unwrap();
    assert_eq!(*der, pkcs1_blob(1, &c, &c.d, &[(&c.r, &d3, &t3)], false));

    let import = |coefficient: BoxedUint, policy: &RsaPolicy| {
        RsaPrivateKey::from_crt_components(
            PrivateComponents {
                n: c.n.clone(),
                e: c.e.clone(),
                d: c.d.clone().into_secret(),
                factors: Factors {
                    p: c.p.clone().into_secret(),
                    q: c.q.clone().into_secret(),
                    others: vec![c.r.clone().into_secret()],
                },
            },
            SuppliedCrt {
                dp: key.crt.p.power.exponent().clone(),
                dq: key.crt.q.power.exponent().clone(),
                qinv: key.crt.qinv.integer().clone().into_secret(),
                others: vec![ExtraCrt {
                    exponent: d3.clone().into_secret(),
                    coefficient: coefficient.into_secret(),
                }],
            },
            policy,
        )
    };
    assert_eq!(
        *import(t3.clone(), &RsaPolicy::DEFAULT)
            .unwrap()
            .to_pkcs1_der(),
        *der
    );
    assert!(matches!(
        import(BoxedUint::from_u64(0), &RsaPolicy::DEFAULT),
        Err(Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch))
    ));
    assert!(matches!(
        import(
            t3.clone(),
            &RsaPolicy {
                max_primes: 2,
                ..RsaPolicy::DEFAULT
            }
        ),
        Err(Error::PrimeCount {
            observed: 3,
            max: 2
        })
    ));
    let parsed = RsaPrivateKey::from_pkcs1_der(&der).unwrap();
    assert_eq!(parsed.factor_count(), 3);
    assert_eq!(parsed.crt.others.len(), 1);
    assert_eq!(
        parsed
            .factors()
            .map(crate::bignum::SecretInt::arithmetic)
            .collect::<Vec<_>>(),
        vec![&c.p, &c.q, &c.r]
    );
    assert_eq!(*parsed.to_pkcs1_der(), *der);
    assert_eq!(
        parsed.sign_pkcs1v15::<Sha256>(b"via der").unwrap(),
        key.sign_pkcs1v15::<Sha256>(b"via der").unwrap()
    );

    let pkcs8 = key.to_pkcs8_der();
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .read_der_as::<RsaPrivateKey>(&pkcs8)
        .unwrap();
    assert_eq!(parsed.factor_count(), 3);
    assert_eq!(*parsed.to_pkcs8_der(), *pkcs8);
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .pem_format(crate::keys::PrivateFormat::Pkcs8)
        .read_pem_as::<RsaPrivateKey>(&key.to_pkcs8_pem())
        .unwrap();
    assert_eq!(*parsed.to_pkcs1_der(), *der);
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .pem_format(crate::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(&key.to_pkcs1_pem())
        .unwrap();
    assert_eq!(*parsed.to_pkcs1_der(), *der);

    // A two-prime key still serializes as version 0 without the field.
    let two = gen_small_key(b"rsa-two-prime-still-v0");
    let der = two.to_pkcs1_der();
    let body = Reader::new(&der).read_tlv(tag::SEQUENCE).unwrap();
    assert_eq!(&body[..3], &[0x02, 0x01, 0x00]);
    assert_eq!(two.factor_count(), 2);
}

/// The multi-prime parser rejects: a version that disagrees with the
/// presence of `otherPrimeInfos`, an empty `otherPrimeInfos`, an extra
/// prime that does not divide `n`, a repeated prime, a `d` that does not
/// invert `e` mod `r − 1`, and more primes than the cap allows.
#[test]
fn three_prime_pkcs1_der_rejections() {
    let c = three_prime_components(b"rsa-three-prime-bad");
    let one = BoxedUint::from_u64(1);
    let two = BoxedUint::from_u64(2);
    let d3 = c.d.reduce(&c.r.sub(&one));
    let t3 = inv_mod_boxed(&c.p.mul(&c.q), &c.r).unwrap();
    let good = pkcs1_blob(1, &c, &c.d, &[(&c.r, &d3, &t3)], false);
    RsaPrivateKey::from_pkcs1_der(&good).expect("the honest blob parses");
    for (exponent, coefficient) in [(&two, &t3), (&d3, &two), (&two, &two)] {
        let garbage = pkcs1_blob(1, &c, &c.d, &[(&c.r, exponent, coefficient)], false);
        assert_eq!(
            RsaPrivateKey::from_pkcs1_der(&garbage).err(),
            Some(Error::InvalidKey(crate::rsa::KeyFault::CrtMismatch))
        );
    }
    // Right for `p` and `q`, so that only the check for `r` can refuse it.
    let d_of_two = c.d.reduce(&c.p.sub(&one).mul(&c.q.sub(&one)));
    assert!(
        [&c.p, &c.q]
            .iter()
            .all(|f| crt_exponent(&c.e, &d_of_two, f).is_ok())
    );
    assert!(crt_exponent(&c.e, &d_of_two, &c.r).is_err());

    use crate::der::Error::{Malformed, TrailingData, Truncated};
    let cases: [(&str, Vec<u8>, Error); 6] = [
        (
            "version 0 with otherPrimeInfos",
            pkcs1_blob(0, &c, &c.d, &[(&c.r, &d3, &t3)], false),
            Error::Der(TrailingData),
        ),
        (
            "version 1 without otherPrimeInfos",
            pkcs1_blob(1, &c, &c.d, &[], false),
            Error::Der(Truncated),
        ),
        (
            "version 1 with empty otherPrimeInfos",
            pkcs1_blob(1, &c, &c.d, &[], true),
            Error::Der(Malformed),
        ),
        (
            "r does not divide n",
            pkcs1_blob(1, &c, &c.d, &[(&c.r.add(&two), &d3, &t3)], false),
            Error::InvalidKey(crate::rsa::KeyFault::Product),
        ),
        (
            "d inconsistent mod r − 1",
            pkcs1_blob(1, &c, &d_of_two, &[(&c.r, &d3, &t3)], false),
            Error::InvalidKey(crate::rsa::KeyFault::Inverse),
        ),
        (
            "nine primes",
            pkcs1_blob(1, &c, &c.d, &[(&c.r, &d3, &t3); 7], false),
            Error::PrimeCount {
                observed: 9,
                max: 8,
            },
        ),
    ];
    for (why, blob, error) in cases {
        assert_eq!(
            RsaPrivateKey::from_pkcs1_der(&blob).err(),
            Some(error),
            "{why}"
        );
    }
    // A repeated prime: n = p·q·p presented with primes (p, q, p). The
    // product matches, so this is the pairwise-distinct check firing.
    let dup_n = c.p.mul(&c.q).mul(&c.p);
    let dup = ThreePrime {
        // `d` is folded below the bogus modulus (whether the honest `d`
        // is already below `p·q·p` depends on the draw), so `d` out of
        // range is not what fires: the component checks run on any blob
        // whose `d < n`.
        d: c.d.reduce(&dup_n),
        n: dup_n,
        e: c.e.clone(),
        p: c.p.clone(),
        q: c.q.clone(),
        r: c.p.clone(),
    };
    let blob = pkcs1_blob(1, &dup, &dup.d, &[(&dup.r, &d3, &t3)], false);
    assert_eq!(
        RsaPrivateKey::from_pkcs1_der(&blob).err(),
        Some(Error::InvalidKey(crate::rsa::KeyFault::RepeatedFactor))
    );
    assert!(dup.d.lt(&dup.n));
}

/// Boneh-DeMillo-Lipton on the multi-prime path: corrupt the third
/// prime's CRT exponent and the `m^e ≡ c` fault check must reject the
/// Garner result and fall back to the full-width path - the emitted
/// signature is still correct, and the factorable faulty value never
/// escapes.
#[test]
fn corrupted_third_prime_exponent_falls_back_to_correct_signature() {
    let c = three_prime_components(b"rsa-three-prime-fault");
    let mut key = c.key();
    let sig_good = key.sign_pkcs1v15::<Sha256>(b"fault me").unwrap();
    key.crt.others[0]
        .factor
        .power
        .corrupt(BoxedUint::from_u64(0x1337));
    let sig = key.sign_pkcs1v15::<Sha256>(b"fault me").unwrap();
    assert_eq!(sig, sig_good);
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"fault me", crate::signature::Signature(&sig))
        .unwrap();
    // The raw faulty CRT output really is wrong (so the check did work).
    let x = BoxedUint::from_u64(0xabcdef);
    let salt = straumr_base::wipe::Zeroizing::new([0u8; 16]);
    let pair = Blinder::draw(&key, 0, &salt, &x).unwrap();
    let faulty = crt_for_test(&key, &x, &pair);
    assert_ne!(faulty, key.public.mont.pow(&x, &c.d.clone().into_secret()));
    assert_eq!(
        raw_private_checked(&key, &x, &straumr_base::wipe::Zeroizing::new([0; 16])).unwrap(),
        key.public.mont.pow(&x, &c.d.clone().into_secret())
    );
}

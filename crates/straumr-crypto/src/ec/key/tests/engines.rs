use super::*;
use crate::ec::values::Multiplier;
use straumr_test_support::random::Stream;

fn rand_bytes(state: &mut Stream, len: usize) -> Vec<u8> {
    (0..len).map(|_| state.byte()).collect()
}

/// Hold the runtime API to unsigned windows, general addition, Fermat
/// inversion and an affine verification comparison.
#[test]
fn runtime_api_matches_reference() {
    let curve = CurveId::P256;
    let one = BoxedUint::from_u64(1);
    let n = hex(curve.params().n);
    let mut st = Stream::seeded(0x5eed_0000 ^ curve as u64);
    let mut scalars = vec![
        one.clone(),
        BoxedUint::from_u64(2),
        n.sub(&one),
        n.sub(&BoxedUint::from_u64(2)),
        n.shr_bits(1),
    ];
    while scalars.len() < 8 {
        let v = BoxedUint::from_be_bytes(&rand_bytes(&mut st, 32)).reduce(&n);
        if !v.is_zero() {
            scalars.push(v);
        }
    }
    let peer = EcdhPrivateKey::<P256>::from_bytes(&rand_bytes(&mut st, 32))
        .unwrap()
        .public_key();
    let PointOn::P256(peer_point) = &EcPublicKey::from(peer.clone()).0 else {
        unreachable!()
    };
    let bytes = |v: &BoxedUint| v.to_be_bytes(33).unwrap();
    // Number by number, and not with the `==` of signatures.
    let limbs = |sig: &Signature<P256Params, 4>| [sig.r(), sig.s()].map(|v| *v.value().as_limbs());
    let halves = |sig: &EcdsaSignature| {
        let SignatureOn::P256(raw) = &sig.0 else {
            unreachable!()
        };
        limbs(raw)
    };
    for d in &scalars {
        let sk = EcdsaPrivateKey::from_bytes(curve, &d.to_be_bytes(32).unwrap()).unwrap();
        let scalar =
            SecretScalar::<P256Params, 4>::from_be_bytes(&d.to_be_bytes(32).unwrap()).unwrap();
        let pk = sk.public_key();
        let multiply = |base| {
            P256_ENGINE
                .to_affine(&P256_ENGINE.reference_mul(Multiplier::bits(scalar.value()), &base))
                .unwrap()
        };
        let (x, y) = multiply(P256_ENGINE.generator());
        let point = Affine::<P256Params, 4>::checked(x, y);
        assert_eq!(pk.to_sec1(), point.to_sec1(), "public key");

        let dh = EcdhPrivateKey::<P256>::from_bytes(&sk.to_bytes()).unwrap();
        assert_eq!(
            dh.diffie_hellman(&peer)[..],
            widen(&multiply(P256_ENGINE.lift_affine(peer_point)).0)
                .to_be_bytes(32)
                .unwrap()[..],
            "ECDH"
        );

        for len in [0usize, 20, 33, 64] {
            let h = rand_bytes(&mut st, len);
            // Raw signature, two nonce hashes.
            let sig = sk.sign_digest_bytes::<Sha256>(&h).unwrap();
            let raw = ecdsa::tests::reference_sign::<Sha256>(&sk.to_bytes(), &h);
            assert_eq!(halves(&sig), raw, "sign len {len}");
            let sig512 = sk.sign_digest_bytes::<Sha512>(&h).unwrap();
            let raw = ecdsa::tests::reference_sign::<Sha512>(&sk.to_bytes(), &h);
            assert_eq!(halves(&sig512), raw, "sign/SHA-512 len {len}");
            // Verification verdicts.
            let r = BoxedUint::from_be_bytes(&sig.r_bytes());
            let s = BoxedUint::from_be_bytes(&sig.s_bytes());
            let made = |r: &BoxedUint, s: &BoxedUint| {
                EcdsaSignature::from_components(curve, &bytes(r), &bytes(s))
            };
            let neg_s = made(&r, &n.sub(&s)).unwrap();
            let mut cases = vec![
                (sig.clone(), h.clone()),
                (neg_s.clone(), h.clone()),
                (sig.clone(), Sha256::digest(&h).to_vec()),
            ];
            let zero = BoxedUint::zero(4);
            for (r, s) in [
                (&r.add(&one), &s),
                (&r, &s.add(&one)),
                (&zero, &s),
                (&r, &zero),
                (&n, &s),
                (&r, &n),
                (&n.sub(&one), &s),
                (&r.add(&n), &s),
            ] {
                let in_range = [r, s].iter().all(|v| !v.is_zero() && v.lt(&n));
                match made(r, s) {
                    Ok(candidate) => {
                        assert!(in_range);
                        cases.push((candidate, h.clone()));
                    }
                    Err(error) => {
                        assert!(!in_range);
                        assert_eq!(error, crate::ec::SignatureError::ComponentRange);
                    }
                }
            }
            for (i, (cand, msg)) in cases.iter().enumerate() {
                assert_eq!(
                    pk.verify_digest_bytes(msg, cand).is_ok(),
                    ecdsa::tests::verify_ct_reference(&pk, msg, cand),
                    "verify case {i} len {len}"
                );
            }
            assert!(pk.verify_digest_bytes(&h, &sig).is_ok());
            assert!(pk.verify_digest_bytes(&h, &neg_s).is_ok());
        }
    }
}

/// `ct_lt` against `lt`, and `reduce_once` against the long division of
/// `reduce`, for every curve's order and field prime, on the edges of the
/// `[0, 2n)` domain and a random sweep (including operands stored wider
/// than the modulus, as a 64-byte digest is).
#[test]
fn reduce_once_matches_long_division() {
    let mut st = Stream::seeded(0xd1ff);
    for_each_engine!(check, &mut st);

    fn check<C: CurveParams<L>, const L: usize>(curve: CurveId, _: &Engine<C, L>, st: &mut Stream) {
        let (p, n) = (widen(&C::P), widen(&C::N));
        // Both ECDSA x-coordinate reductions rely on this bound.
        assert!(p.lt(&n.add(&n)), "{curve:?}");
        for m in [n, p] {
            let one = BoxedUint::from_u64(1);
            let two_m = m.add(&m);
            let mut vals = vec![
                BoxedUint::zero(1),
                one.clone(),
                m.sub(&one),
                m.clone(),
                m.add(&one),
                two_m.sub(&one),
                BoxedUint::from_limbs(vec![0; m.limbs() + 3]),
            ];
            for _ in 0..64 {
                let bytes = rand_bytes(st, 8 * m.limbs() + 8);
                vals.push(BoxedUint::from_be_bytes(&bytes).reduce(&two_m));
            }
            for v in &vals {
                assert_eq!(bool::from(v.ct_lt(&m)), v.lt(&m), "{curve:?}");
                assert_eq!(bool::from(m.ct_lt(v)), m.lt(v), "{curve:?}");
                let r = v.reduce_once(&m);
                assert_eq!(r, v.reduce(&m), "{curve:?}");
                assert_eq!(r.limbs(), m.limbs());
                // The stack arithmetic only gets values that fit its width.
                if v.bit_len() <= 64 * L {
                    let reduced = narrow::<L>(v).reduce_once(&narrow(&m));
                    assert_eq!(widen(&reduced), r, "{curve:?}");
                }
            }
        }
    }
}

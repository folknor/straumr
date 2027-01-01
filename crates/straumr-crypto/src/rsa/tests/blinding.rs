use super::*;
use crate::rsa::private_op::{Blinder, blinding_pair, derive_blinder};
use core::sync::atomic::Ordering;

/// With small test factors, sampling a non-unit is frequent. The result
/// must agree with ordinary exponentiation for every salt, even when
/// another thread holds the cache or a third prime is involved.
#[test]
fn rsa_contract_blinding_retries_non_units() {
    let uint = BoxedUint::from_u64;
    for (n, d, extra) in [(35, 7, vec![]), (385, 43, vec![uint(11)])] {
        let key =
            RsaPrivateKey::test_key(uint(n), uint(7), uint(d), uint(5), uint(7), extra).unwrap();
        let c = uint(2);
        let expected = assert_crt(&key, &c);
        let before = key.blinding.counter.load(Ordering::Relaxed);
        without_a_fault(|| {
            key.blinding.cache.held_during(|| {
                for i in 0..32 {
                    assert_eq!(
                        raw_private_checked(&key, &c, &straumr_base::wipe::Zeroizing::new([i; 16]))
                            .unwrap(),
                        expected
                    );
                }
            });
            assert!(key.blinding.counter.load(Ordering::Relaxed) - before > 32);
            for i in 0..200 {
                assert_eq!(
                    raw_private_checked(&key, &c, &straumr_base::wipe::Zeroizing::new([i; 16]))
                        .unwrap(),
                    expected
                );
            }
        });
    }
}

/// A modulus length that is not a multiple of the HMAC output (2056
/// bits = 257 bytes → 9 tags = 288 bytes) must still derive a blinder
/// without the byte buffer reallocating mid-loop (the `debug_assert`
/// in `derive_blinder` checks the capacity; this test exercises
/// that path, which no 2048/3072/4096-bit key reaches).
#[test]
fn blinder_derivation_handles_non_multiple_of_32_modulus_length() {
    // An odd 2056-bit modulus (top bit set, low bit set); it need not be
    // an RSA modulus for the derivation itself.
    let k = 257;
    let mut nb = vec![0u8; k];
    let mut x = straumr_test_support::random::Stream::seeded(0x9e37_79b9_7f4a_7c15);
    for b in &mut nb {
        *b = x.byte();
    }
    nb[0] |= 0x80;
    nb[k - 1] |= 1;
    let n = BoxedUint::from_be_bytes(&nb);
    let mont = BoxedMontModulus::new(&n);
    let seed = [0x5au8; 32];
    let salt = straumr_base::wipe::Zeroizing::new([0x3cu8; 16]);
    let c = BoxedUint::from_u64(7);
    let r0 = derive_blinder(&mont, &seed, k, 0, &salt, &c);
    let r1 = derive_blinder(&mont, &seed, k, 1, &salt, &c);
    assert!(
        r0.arithmetic().lt(&n) && r1.arithmetic().lt(&n),
        "blinder must be reduced mod n"
    );
    assert!(!r0.arithmetic().is_zero() && *r0.arithmetic() != BoxedUint::from_u64(1));
    assert_ne!(r0.arithmetic(), r1.arithmetic());
}

#[test]
fn moving_a_key_preserves_its_seed_allocation() {
    let key = rsa_test_key_a();
    let address = key.blinding.seed.as_ptr();
    let moved = alloc::boxed::Box::new(key);
    assert_eq!(address, moved.blinding.seed.as_ptr());
    let cloned = (*moved).clone();
    assert_ne!(address, cloned.blinding.seed.as_ptr());
    assert!(*cloned.blinding.seed == *moved.blinding.seed);
}

#[test]
fn blinding_seed_differs_across_keys() {
    let a = rsa_test_key_a();
    let b = crate::test_util::rsa_test_key_b();
    assert!(
        *a.blinding.seed != *b.blinding.seed,
        "distinct private keys must derive distinct blinding seeds"
    );
}

/// The blinder must be fresh per operation: two calls with the same
/// ciphertext must not reproduce the same blinded computation. Checked at
/// the derivation, since the blinder never leaves the private path.
#[test]
fn blinder_differs_between_operations_on_the_same_ciphertext() {
    let sk = gen_small_key(b"rsa-blind-nonce");
    let c = BoxedUint::from_u64(0x1234_5678_9abc_def0);
    let salt = straumr_base::wipe::Zeroizing::new([0u8; 16]);
    let r0 = derive_blinder(
        &sk.public.mont,
        &sk.blinding.seed,
        sk.public.k,
        0,
        &salt,
        &c,
    );
    let r1 = derive_blinder(
        &sk.public.mont,
        &sk.blinding.seed,
        sk.public.k,
        1,
        &salt,
        &c,
    );
    assert_ne!(
        r0.arithmetic(),
        r1.arithmetic(),
        "blinder must depend on the operation counter"
    );
    // ...and on the random salt, which is what makes the sequence
    // unpredictable (the counter is public and replayable).
    let other_salt = straumr_base::wipe::Zeroizing::new([0xa5u8; 16]);
    let r0b = derive_blinder(
        &sk.public.mont,
        &sk.blinding.seed,
        sk.public.k,
        0,
        &other_salt,
        &c,
    );
    assert_ne!(
        r0.arithmetic(),
        r0b.arithmetic(),
        "blinder must depend on the random salt"
    );

    assert_eq!(
        sk.sign_pkcs1v15::<Sha256>(b"stable").unwrap(),
        sk.sign_pkcs1v15::<Sha256>(b"stable").unwrap()
    );
    // The counter advanced across those operations.
    assert!(sk.blinding.counter.load(Ordering::Relaxed) >= 2);
}

/// The cached-blinding CRT path through several refresh cycles: PKCS#1
/// v1.5 signatures are deterministic, so every one must equal the
/// first (whatever blinder it ran under), and the cache must actually
/// be in use (its counter moves) - then a busy cache must fall back to
/// a pair of the operation's own with the same result, and a clone must start
/// empty.
#[test]
fn cached_blinding_through_refreshes() {
    use crate::rsa::work::REFRESH_INTERVAL;
    let key = gen_small_key(b"blinding-cache");
    assert!(key.blinding.cache.is_empty());
    let pk = key.public_key();
    let sig0 = key.sign_pkcs1v15::<Sha256>(b"cache").unwrap();
    pk.verify_pkcs1v15::<Sha256>(b"cache", crate::signature::Signature(&sig0))
        .unwrap();
    assert_eq!(key.blinding.cache.uses_left(), REFRESH_INTERVAL - 1);
    for i in 0..2 * REFRESH_INTERVAL + 5 {
        let sig = without_a_fault(|| key.sign_pkcs1v15::<Sha256>(b"cache")).unwrap();
        assert_eq!(sig, sig0, "signature {i}");
        // The first of each walk leaves one less than the interval, the last none.
        let used = (i + 1) % REFRESH_INTERVAL;
        assert_eq!(key.blinding.cache.uses_left(), REFRESH_INTERVAL - 1 - used);
    }
    let left = key.blinding.cache.uses_left();

    let sign = || key.sign_pkcs1v15::<Sha256>(b"cache").unwrap();
    let busy = without_a_fault(|| key.blinding.cache.held_during(sign));
    assert_eq!(busy, sig0);
    assert_eq!(key.blinding.cache.uses_left(), left, "busy cache untouched");

    // A panic leaves no walk behind, not even the discarded one that was there, and
    // the cache goes on.
    let clone = key.clone();
    assert!(clone.blinding.cache.is_empty());
    assert_eq!(clone.sign_pkcs1v15::<Sha256>(b"cache").unwrap(), sig0);
    clone.blinding.cache.discard();
    assert!(!clone.blinding.cache.is_empty());
    let refresh = std::panic::catch_unwind(|| {
        blinding_pair(&clone, crate::bignum::Digit::low(0), || panic!("refresh")).is_ok()
    });
    assert!(refresh.is_err());
    assert!(clone.blinding.cache.is_empty());
    assert_eq!(clone.sign_pkcs1v15::<Sha256>(b"cache").unwrap(), sig0);
    assert_eq!(clone.blinding.cache.uses_left(), REFRESH_INTERVAL - 1);
}

/// A fault that is found while another operation makes a walk is about that walk too.
#[test]
fn a_discard_during_a_refresh_is_not_lost() {
    let key = gen_small_key(b"blinding-discard");
    let one = || Blinder {
        a: key.public.mont.to_mont(&BoxedUint::from_u64(1)),
        b: key.public.mont.to_mont(&BoxedUint::from_u64(1)),
    };
    blinding_pair(&key, crate::bignum::Digit::low(0), || {
        key.blinding.cache.discard();
        Ok(one())
    })
    .unwrap()
    .unwrap();
    assert_eq!(key.blinding.cache.uses_left(), 0);
    let mut refreshed = 0;
    for _ in 0..2 {
        blinding_pair(&key, crate::bignum::Digit::low(0), || {
            refreshed += 1;
            Ok(one())
        })
        .unwrap()
        .unwrap();
    }
    assert_eq!(refreshed, 1);
}

/// The failure of a refresh is the caller's to hear of. Neither the walk that was due nor
/// half of another stays behind, and the next refresh is like any other.
#[test]
fn a_refresh_that_fails_leaves_no_walk() {
    let key = gen_small_key(b"blinding-refresh-fails");
    let c = BoxedUint::from_u64(7);
    let sig = key.sign_pkcs1v15::<Sha256>(b"m").unwrap();
    key.blinding.cache.discard();
    let failure = || crate::rsa::SignError::BlindingExhausted;
    let result = blinding_pair(&key, crate::bignum::Digit::low(0), || Err(failure()));
    assert_eq!(result.err(), Some(failure()));
    assert!(key.blinding.cache.is_empty());

    let pair = blinding_pair(&key, crate::bignum::Digit::low(0), || {
        Blinder::draw(&key, 9, &straumr_base::wipe::Zeroizing::new([1; 16]), &c)
    });
    assert!(pair.unwrap().is_some());
    assert!(!key.blinding.cache.is_empty());
    assert_eq!(key.sign_pkcs1v15::<Sha256>(b"m").unwrap(), sig);
}

/// Each step squares the pair and multiplies in the power of the first one that the
/// index names, whichever of the sixteen it is.
#[test]
fn each_index_picks_its_multiplier() {
    let key = gen_small_key(b"blinding-walk");
    let mont = &key.public.mont;
    // Any two numbers will do.
    let first = [
        BoxedUint::from_u64(3),
        key.public.modulus().sub(&BoxedUint::from_u64(5)),
    ];
    let [a, b] = first.each_ref().map(|value| mont.to_mont(value));
    let begin = blinding_pair(&key, crate::bignum::Digit::low(7), || Ok(Blinder { a, b }))
        .unwrap()
        .unwrap();
    let mut expected = first.clone();
    assert!([mont.demont(&begin.a), mont.demont(&begin.b)] == expected);
    for t in (0..16).rev() {
        let Blinder { a, b } =
            blinding_pair(&key, crate::bignum::Digit::low(t), || panic!("not due"))
                .unwrap()
                .unwrap();
        for (value, base) in expected.iter_mut().zip(&first) {
            // Not by `pow`, which can pick from the same kind of table.
            let mut power = BoxedUint::from_u64(1);
            for _ in 0..t {
                power = mont
                    .mul_mod(&mont.reduce(&power), &mont.reduce(base))
                    .into_integer();
            }
            *value = mont
                .mul_mod(
                    &mont.mul_mod(&mont.reduce(value), &mont.reduce(value)),
                    &mont.reduce(&power),
                )
                .into_integer();
        }
        assert!([mont.demont(&a), mont.demont(&b)] == expected, "{t}");
    }
}

/// Every pair the cache hands out is a valid blinding pair:
/// `A = rᵉ`, `B = r⁻¹`, so `A·Bᵉ ≡ 1 (mod n)`, for every walk index and
/// across a refresh; and consecutive pairs differ.
#[test]
fn cached_blinding_pairs_are_consistent() {
    use crate::rsa::work::REFRESH_INTERVAL;
    let key = gen_small_key(b"blinding-pairs");
    let mont = &key.public.mont;
    let c = BoxedUint::from_u64(12345);
    let mut prev: Option<BoxedUint> = None;
    for i in 0..REFRESH_INTERVAL + 20 {
        let salt = straumr_base::wipe::Zeroizing::new([i.to_le_bytes()[0]; 16]);
        let Blinder { a, b } =
            blinding_pair(&key, crate::bignum::Digit::low((i % 16) as usize), || {
                Blinder::draw(&key, i, &salt, &c)
            })
            .unwrap()
            .unwrap();
        let (a, b) = (mont.demont(&a), mont.demont(&b));
        let check = mont
            .mul_mod(
                &mont.reduce(&a),
                &mont.reduce(&mont.pow_public(&b, PublicExponent(key.public.exponent()))),
            )
            .into_integer();
        assert!(
            check.ct_eq(&BoxedUint::from_u64(1)).declassify(),
            "pair {i}"
        );
        assert!(prev.as_ref() != Some(&a), "pair {i} repeats");
        prev = Some(a);
    }
}

/// A salt that the caller names is public. If the blinding came from there too,
/// two copies of a key would repeat each other.
#[test]
fn a_named_pss_salt_does_not_name_the_blinding() {
    let key = rsa_test_key_a();
    let mut rng = crate::test_util::drbg(b"named", b"n");
    let [first, second] =
        crate::rsa::private_op::blinding::observe::assert_fresh_blinding(&key, |key| {
            PssSpec::<Mgf1Scheme<Sha256>>::sign_with_salt(key, b"tbs", &[7; 32], &mut rng).unwrap()
        });
    assert_eq!(first, second);
    PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .verify(
            key.public_key(),
            b"tbs",
            crate::signature::Signature(&first),
        )
        .unwrap();
}

/// Concurrent signing with one key: threads race for the blinding
/// cache, whoever loses draws a pair of its own, and every signature is
/// still the deterministic PKCS#1 v1.5 one, made without a fault.
#[test]
fn concurrent_signing_with_shared_cache() {
    let key = std::sync::Arc::new(gen_small_key(b"blinding-threads"));
    let sig0 = key.sign_pkcs1v15::<Sha256>(b"threads").unwrap();
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let key = std::sync::Arc::<_>::clone(&key);
            let sig0 = sig0.clone();
            std::thread::spawn(move || {
                without_a_fault(|| {
                    for _ in 0..40 {
                        assert_eq!(key.sign_pkcs1v15::<Sha256>(b"threads").unwrap(), sig0);
                    }
                });
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn blinded_and_unblinded_raw_results_agree() {
    let key = rsa_test_key_a();
    let c = BoxedUint::from_be_bytes(b"some-message-bytes-for-the-rsa-private-op-1234567");
    let expected = assert_crt(&key, &c);
    let small = BoxedUint::from_u64(5);
    let of_small = assert_crt(&key, &small);
    without_a_fault(|| {
        for k in [&key, &key.clone()] {
            for salt in [[0; 16], [7; 16]].map(straumr_base::wipe::Zeroizing::new) {
                assert_eq!(raw_private_checked(k, &c, &salt).unwrap(), expected);
            }
        }
        // A number that is not below the modulus is reduced.
        let wide = key.public.modulus().add(&small);
        assert_eq!(
            raw_private_checked(&key, &wide, &straumr_base::wipe::Zeroizing::new([7; 16])).unwrap(),
            of_small
        );
    });
}

/// The operation counter alone starts at 0 on every parse, is copied by `Clone`, and is
/// inherited across `fork(2)`. So the system's randomness goes into the blinding too, though
/// the signature does not show it.
#[test]
fn signing_without_a_source_does_not_repeat_the_blinding() {
    let key = rsa_test_key_a();
    let [first, second] =
        crate::rsa::private_op::blinding::observe::assert_fresh_blinding(&key, |key| {
            key.sign_pkcs1v15::<Sha256>(b"m").unwrap()
        });
    assert_eq!(first, second);
}

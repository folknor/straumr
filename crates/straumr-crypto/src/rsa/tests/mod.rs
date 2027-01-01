mod blinding;
mod encoding;
mod key_construction;
mod multi_prime;
mod pkcs1;
mod sizes;

use super::key::{CheckedPublicParts, CrtInput, crt_exponent, validate_private_components};
use super::private_op::raw_private_checked;
use super::*;
use crate::bignum::{BoxedMontModulus, PublicExponent};
use crate::ct::ConstantTimeEq;
use alloc::vec::Vec;

use crate::bignum::test_support::inverse_oracle::inv_mod_boxed;
use crate::hash::{Sha1, Sha256};
use crate::rsa::fixtures::{
    assert_crt, key_with_primes, raw_input, raw_private, three_prime_components, without_a_fault,
};
use crate::rsa::{Mgf1Scheme, PssSalt, PssSpec, ShakeScheme};
use crate::test_util::rsa_test_key_a;

fn raw_public(key: &RsaPublicKey, input: &[u8]) -> Result<Vec<u8>, crate::rsa::SignError> {
    let m = raw_input(key.k, key.modulus(), input)?;
    let c = key.mont.pow_public(&m, PublicExponent(key.exponent()));
    c.to_be_bytes(key.k)
        .map_err(|_| crate::rsa::SignError::SelfCheck)
}

/// A finished key of which both the full-width exponent and a CRT one were changed.
fn wrong_on_both_paths() -> RsaPrivateKey {
    let mut key = rsa_test_key_a();
    key.d = key
        .d
        .arithmetic()
        .sub(&BoxedUint::from_u64(2))
        .into_secret();
    key.crt.p.power.corrupt(BoxedUint::from_u64(0x1337));
    key
}

/// Default and explicit MGF1 digests agree. A mixed pair binds both digests.
#[test]
fn mgf1_default_and_mixed_digests() {
    let (sk, pk) = test_key_pair();
    let drbg = || crate::test_util::drbg(b"boxed-mgf", b"nonce");

    let a = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .sign(&sk, b"m", &mut drbg())
        .unwrap();
    let b = PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Digest)
        .sign(&sk, b"m", &mut drbg())
        .unwrap();
    assert_eq!(a, b);
    let a = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
        .sign(&sk, b"m", &mut drbg())
        .unwrap();
    let b = PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Exact(20))
        .sign(&sk, b"m", &mut drbg())
        .unwrap();
    assert_eq!(a, b);
    PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Exact(20))
        .verify(&pk, b"m", crate::signature::Signature(&a))
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha256>>::verify_any_salt(
        &pk,
        b"m",
        crate::signature::Signature(&a),
    )
    .unwrap();

    let sig = PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
        .sign(&sk, b"m", &mut drbg())
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
        .verify(&pk, b"m", crate::signature::Signature(&sig))
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(32))
        .verify(&pk, b"m", crate::signature::Signature(&sig))
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha1>>::verify_any_salt(
        &pk,
        b"m",
        crate::signature::Signature(&sig),
    )
    .unwrap();
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(
            &pk,
            b"m",
            crate::signature::Signature(&sig)
        ),
        Err(crate::rsa::VerifyError::Verification)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha1>>::new(PssSalt::Digest).verify(
            &pk,
            b"m",
            crate::signature::Signature(&sig)
        ),
        Err(crate::rsa::VerifyError::Verification)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha1, Sha256>>::new(PssSalt::Digest).verify(
            &pk,
            b"m",
            crate::signature::Signature(&sig)
        ),
        Err(crate::rsa::VerifyError::Verification)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest).verify(
            &pk,
            b"other",
            crate::signature::Signature(&sig)
        ),
        Err(crate::rsa::VerifyError::Verification)
    );
}

/// The test key and its public half, made of its numbers.
fn test_key_pair() -> (crate::rsa::RsaPrivateKey, RsaPublicKey) {
    let key = rsa_test_key_a();
    let pk = key.public_key();
    let mut n = [0u8; 256];
    pk.modulus().write_be_bytes(&mut n).unwrap();
    let mut e = [0u8; 256];
    pk.exponent().write_be_bytes(&mut e).unwrap();
    let public =
        RsaPublicKey::try_new(BoxedUint::from_be_bytes(&n), BoxedUint::from_be_bytes(&e)).unwrap();
    (key, public)
}

#[test]
fn reconstructed_public_key_verifies_signatures() {
    let (key, public) = test_key_pair();
    let mut r = crate::test_util::drbg(b"boxed-rsa", b"nonce");

    let s1 = key.sign_pkcs1v15::<Sha256>(b"hello").unwrap();
    public
        .verify_pkcs1v15::<Sha256>(b"hello", crate::signature::Signature(&s1))
        .unwrap();
    assert!(
        public
            .verify_pkcs1v15::<Sha256>(b"other", crate::signature::Signature(&s1))
            .is_err()
    );

    let s2 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .sign(&key, b"hello", &mut r)
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .verify(&public, b"hello", crate::signature::Signature(&s2))
        .unwrap();
}

/// The `Debug` impl must never print secret key material: not the private
/// exponent, not the primes, not the CRT parameters, not the blinding
/// seed.
#[test]
fn private_key_debug_redacts_secrets() {
    let key = rsa_test_key_a();
    let s = alloc::format!("{key:?}");
    // The number that `private_exponent` hands out does not show itself either.
    let d = alloc::format!("{:?}", key.private_exponent());
    for (name, secret) in [
        ("d", key.d.arithmetic()),
        ("p", key.crt.p.value.arithmetic()),
        ("q", key.crt.q.value.arithmetic()),
    ] {
        assert!(
            !s.contains(&alloc::format!(" {name}: ")),
            "Debug output names `{name}`"
        );
        for limb in secret.as_limbs().iter().filter(|limb| **limb > 0xFFFF) {
            let limb = alloc::format!("{limb}");
            assert!(!s.contains(&limb), "Debug output leaks `{name}`");
            assert!(!d.contains(&limb), "Debug output leaks `{name}`");
        }
    }
    assert!(s.contains("RsaPrivateKey"));
    assert!(s.ends_with(".. }"), "expected finish_non_exhaustive: {s}");
}

/// Boneh-DeMillo-Lipton guard: corrupt one CRT half and the `m^e ≡ c`
/// fault check must reject it and fall back to the full-width path - the
/// emitted signature is still correct, and the factorable half-fault
/// never escapes.
#[test]
fn corrupted_crt_half_falls_back_to_correct_signature() {
    let mut key = rsa_test_key_a();
    let good = key.sign_pkcs1v15::<Sha256>(b"fault me").unwrap();
    assert!(key.blinding.cache.uses_left() > 0);
    key.crt.p.power.corrupt(BoxedUint::from_u64(0x1337));

    // The first time there is a cached blinding pair. The fault may be in there, so
    // none is left for the next operation.
    for _ in 0..2 {
        assert_eq!(key.sign_pkcs1v15::<Sha256>(b"fault me").unwrap(), good);
        assert_eq!(key.blinding.cache.uses_left(), 0);
    }
}

/// If both attempts fail verification, no signing API returns a signature.
#[test]
fn unverifiable_private_op_fails_closed() {
    let key = wrong_on_both_paths();
    let c = BoxedUint::from_u64(0x1234_5678);
    assert_eq!(
        raw_private_checked(&key, &c, &straumr_base::wipe::Zeroizing::new([0; 16])),
        Err(crate::rsa::SignError::SelfCheck)
    );
    let mut rng = crate::test_util::drbg(b"broken key", b"nonce");
    assert_eq!(
        key.sign_pkcs1v15::<Sha256>(b"broken key"),
        Err(crate::rsa::SignError::SelfCheck)
    );
    assert_eq!(
        key.sign_pkcs1v15_with_rng::<Sha256, _>(b"broken key", &mut rng),
        Err(crate::rsa::SignError::SelfCheck)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).sign(&key, b"broken key", &mut rng),
        Err(crate::rsa::SignError::SelfCheck)
    );
    // Sanity: with the correct `d` the same path still works.
    let key = rsa_test_key_a();
    let sig = key.sign_pkcs1v15::<Sha256>(b"broken key").unwrap();
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"broken key", crate::signature::Signature(&sig))
        .unwrap();
}

/// Helper: generates a small (1024-bit) RSA key. Faster than 2048 in
/// debug and exercises the same encoding path.
fn gen_small_key(seed: &[u8]) -> RsaPrivateKey {
    let mut rng = crate::test_util::drbg(seed, b"n");
    crate::rsa::fixtures::generate_fixture(1024, BoxedUint::from_u64(65537), &mut rng).unwrap()
}

// ---- raw private / public primitive ----

/// `raw_private` inverts `raw_public` (and vice versa), equals the
/// unblinded `c^d mod n`, pads short input, and rejects input `≥ n` or
/// wider than the modulus.
#[test]
fn raw_private_roundtrips_against_raw_public() {
    let key = rsa_test_key_a();
    let pk = key.public_key();
    let k = key.public.k;
    let mut m = vec![0u8; k];
    for (i, b) in m.iter_mut().enumerate() {
        *b = i.to_le_bytes()[0].wrapping_mul(37).wrapping_add(11);
    }
    m[0] = 0x01; // below n
    let c = raw_public(pk, &m).unwrap();
    assert_eq!(raw_private(&[0x5a; 16], &key, &c).unwrap(), m);
    // Raw "private encryption" (the signing primitive) the other way.
    let s = raw_private(&[0x5a; 16], &key, &m).unwrap();
    assert_eq!(s.len(), k);
    assert_eq!(raw_public(pk, &s).unwrap(), m);
    // Matches the plain full-width exponentiation.
    let expect = key
        .public
        .mont
        .pow(&BoxedUint::from_be_bytes(&m), &key.d)
        .to_be_bytes(k)
        .unwrap();
    assert_eq!(s, expect);
    // Repeated calls (fresh blinders) agree.
    assert_eq!(raw_private(&[0x5a; 16], &key, &m).unwrap(), s);

    // Short input is a left-padded integer; zero maps to zero.
    let short = raw_private(&[0x5a; 16], &key, &[0x02]).unwrap();
    let mut padded = vec![0u8; k];
    padded[k - 1] = 0x02;
    assert_eq!(short, raw_private(&[0x5a; 16], &key, &padded).unwrap());
    assert_eq!(raw_private(&[0x5a; 16], &key, &[]).unwrap(), vec![0u8; k]);
    assert_eq!(raw_public(pk, &[0, 0]).unwrap(), vec![0u8; k]);

    // Out of range: n itself, n − 1 is the largest accepted value.
    let n_be = key.public.modulus().to_be_bytes(k).unwrap();
    assert_eq!(
        raw_private(&[0x5a; 16], &key, &n_be),
        Err(crate::rsa::SignError::RawInputOutOfRange)
    );
    assert_eq!(
        raw_public(pk, &n_be),
        Err(crate::rsa::SignError::RawInputOutOfRange)
    );
    assert_eq!(
        raw_private(&[0x5a; 16], &key, &vec![0xff; k]),
        Err(crate::rsa::SignError::RawInputOutOfRange)
    );
    let n_minus_1 = key
        .public
        .modulus()
        .sub(&BoxedUint::from_u64(1))
        .to_be_bytes(k)
        .unwrap();
    let r = raw_private(&[0x5a; 16], &key, &n_minus_1).unwrap();
    assert_eq!(raw_public(pk, &r).unwrap(), n_minus_1);
    // Wider than the modulus, even with a leading zero.
    let mut wide = vec![0u8; k + 1];
    wide[k] = 1;
    assert_eq!(
        raw_private(&[0x5a; 16], &key, &wide),
        Err(crate::rsa::SignError::RawInputTooWide)
    );
    assert_eq!(
        raw_public(pk, &wide),
        Err(crate::rsa::SignError::RawInputTooWide)
    );
}

/// A key whose `d` fails the fault check on both paths reports
/// `SelfCheck` rather than releasing a value.
#[test]
fn raw_private_releases_nothing_on_a_fault() {
    let broken = wrong_on_both_paths();
    assert_eq!(
        raw_private(&[0x5a; 16], &broken, &[0x42; 64]),
        Err(crate::rsa::SignError::SelfCheck)
    );
}

/// The types say that a key can be shared, outlives a panic and wipes itself. Nothing here
/// looks at the memory of one that is gone.
#[test]
fn private_keys_have_the_traits_they_promise() {
    use std::panic::{RefUnwindSafe, UnwindSafe};
    fn holds<
        T: Send + Sync + Unpin + UnwindSafe + RefUnwindSafe + straumr_base::wipe::ZeroizeOnDrop,
    >() {
    }
    holds::<BoxedUint>();
    holds::<RsaPrivateKey>();
    holds::<crate::ec::EcdsaPrivateKey>();
    holds::<crate::ec::EcdhPrivateKey<crate::ec::P256>>();
    holds::<crate::ec::EcdhPrivateKey<crate::ec::P384>>();
    holds::<crate::ec::EcdhPrivateKey<crate::ec::P521>>();
    holds::<crate::SharedSecret<crate::ec::X25519PublicKey>>();
}

/// Raw private / public round trips (both directions) at modulus sizes
/// that land on and off the limb boundaries of the
/// exponentiation kernels, under the cached-blinding CRT path and without a fault in it.
#[test]
fn raw_round_trips_across_sizes() {
    for bits in [512u32, 768, 1024, 1031, 1536, 2048, 2049] {
        let mut rng = crate::test_util::drbg(b"sizes", &u64::from(bits).to_be_bytes());
        let key =
            crate::rsa::fixtures::generate_fixture(bits, BoxedUint::from_u64(65537), &mut rng)
                .unwrap();
        let pk = key.public_key();
        let k = key.public.k;
        for j in 0..3u8 {
            let mut msg = vec![0u8; k];
            for (i, b) in msg.iter_mut().enumerate().skip(1) {
                *b = i.to_le_bytes()[0].wrapping_mul(31).wrapping_add(j);
            }
            let c = raw_public(pk, &msg).unwrap();
            let back = without_a_fault(|| raw_private(&[0x5a; 16], &key, &c)).unwrap();
            assert_eq!(back, msg, "bits={bits} j={j}");
            let s = without_a_fault(|| raw_private(&[0x5a; 16], &key, &msg)).unwrap();
            assert_eq!(raw_public(pk, &s).unwrap(), msg, "bits={bits} j={j}");
        }
    }
}

/// The CRT by itself is `c^d mod n` whichever of its factors is the largest, with two of
/// them and with more, and also for a number that one of them, or all but one, divide.
#[test]
fn crt_matches_full_width_for_factors_of_any_size() {
    fn check<const N: usize>(bits: [usize; N]) {
        let key = key_with_primes(bits);
        assert_eq!(key.factor_count(), N);
        let n = key.public.modulus();
        for v in [0, 1, 2, u64::MAX] {
            assert_crt(&key, &BoxedUint::from_u64(v));
        }
        assert_crt(&key, &n.sub(&BoxedUint::from_u64(1)));
        for factor in key.factors().map(crate::bignum::SecretInt::arithmetic) {
            assert_crt(&key, factor);
            assert_crt(&key, &n.divrem(factor).0);
        }
    }
    check([128, 384]);
    check([384, 128]);
    check([200, 700]);
    check([700, 200]);
    // In as many limbs.
    check([96, 128]);
    // The third is larger than the product of the first two, and the fourth than the third.
    check([96, 64, 180, 300]);
    check([511, 40, 256, 130, 65]);
}

/// What a private operation makes with a wrong exponent stays inside. In every
/// padding.
#[test]
fn a_key_that_is_wrong_on_both_paths_signs_nothing() {
    use crate::hash::{Sha384, Sha512};
    let good = rsa_test_key_a();
    let wrong = wrong_on_both_paths();
    let mut rng = crate::test_util::drbg(b"wrong", b"n");
    macro_rules! pss {
        ($($hash:ty),+) => {$(
            let spec = PssSpec::<Mgf1Scheme<$hash>>::new(PssSalt::Digest);
            assert_eq!(spec.sign(&wrong, b"m", &mut rng), Err(crate::rsa::SignError::SelfCheck));
            spec.sign(&good, b"m", &mut rng).unwrap();
        )+};
    }
    pss!(Sha256, Sha384, Sha512);
    assert_eq!(
        wrong.sign_pkcs1v15_with_rng::<Sha256, _>(b"m", &mut rng),
        Err(crate::rsa::SignError::SelfCheck)
    );
    good.sign_pkcs1v15_with_rng::<Sha256, _>(b"m", &mut rng)
        .unwrap();
}

/// A reader does not test the factors for being prime. The key it lets through
/// has all its parts, and neither path makes a signature with them.
#[test]
fn a_composite_factor_signs_nothing() {
    let key = crate::test_util::rsa_key_with_a_composite_factor();
    assert_eq!(
        key.sign_pkcs1v15::<Sha256>(b"m"),
        Err(crate::rsa::SignError::SelfCheck)
    );
}

/// With 1025 bits the encoded message has one octet less than the modulus. What
/// the signature leaves in that octet has to be zero.
#[test]
fn pss_refuses_a_value_above_the_encoded_message() {
    let mut rng = crate::test_util::drbg(b"pss-1025", b"nonce");
    let key =
        crate::rsa::fixtures::generate_fixture(1025, BoxedUint::from_u64(65537), &mut rng).unwrap();
    let pk = key.public_key();
    let spec = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest);
    // At least one encoding in eight stays below the modulus with the bit added.
    let verdict = (0..256).find_map(|_| {
        let sig = spec.sign(&key, b"m", &mut rng).unwrap();
        spec.verify(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();
        // With 1025 bits even s + n fits in the 129-octet signature.
        let shifted = BoxedUint::from_be_bytes(&sig)
            .add(pk.modulus())
            .to_be_bytes(129)
            .unwrap();
        assert_ne!(shifted, sig);
        assert_eq!(
            spec.verify(pk, b"m", crate::signature::Signature(&shifted)),
            Err(crate::rsa::VerifyError::Verification)
        );
        let mut em = raw_public(pk, &sig).unwrap();
        assert_eq!((em.len(), em[0]), (129, 0));
        em[0] = 1;
        let sig = raw_private(&[0x5a; 16], &key, &em).ok()?;
        Some(spec.verify(pk, b"m", crate::signature::Signature(&sig)))
    });
    assert_eq!(verdict, Some(Err(crate::rsa::VerifyError::Verification)));
}

/// A signature that takes nothing from its source for itself still fails with it. The
/// source is asked once, for the blinding, and not at all if there is no room.
#[test]
fn no_signature_is_made_without_randomness() {
    use crate::rng::{CryptoRng, RngCore, RngError};
    struct Dry(usize);
    impl CryptoRng for Dry {}
    impl RngCore for Dry {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
            self.0 += 1;
            Err(RngError::Entropy(straumr_base::entropy::EntropyError::Os(
                5,
            )))
        }
    }
    type Pss = PssSpec<Mgf1Scheme<Sha256>>;
    let key = rsa_test_key_a();
    let failed = Err(crate::rsa::SignError::Entropy(RngError::Entropy(
        straumr_base::entropy::EntropyError::Os(5),
    )));
    let mut dry = Dry(0);
    let signed = Pss::sign_with_salt(&key, b"m", &[7; 300], &mut dry);
    assert_eq!(
        (signed, dry.0),
        (
            Err(crate::rsa::SignError::PssCapacity {
                available: 256,
                digest: 32,
                salt: 300
            }),
            0
        )
    );
    let signed = Pss::sign_with_salt(&key, b"m", &[7; 32], &mut dry);
    assert_eq!((signed, dry.0), (failed.clone(), 1));
    let signed = key.sign_pkcs1v15_with_rng::<Sha256, _>(b"m", &mut dry);
    assert_eq!((signed, dry.0), (failed, 2));
}

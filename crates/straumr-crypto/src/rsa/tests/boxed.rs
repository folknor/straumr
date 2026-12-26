use super::*;
use crate::algorithm_oid::RSA_ENCRYPTION;
use crate::bignum::SecretExponent;
use crate::bignum::prime::{TrialDivision, is_prime_boxed};
use crate::bignum::test_support::inverse_oracle::inv_mod_boxed;
use crate::hash::{Sha1, Sha256};
use crate::rsa::fixtures::{
    MIN_RSA_KEYGEN_BITS, crt_params, from_pkcs8_pem_encrypted, raw_input_be, raw_private,
};
use crate::rsa::private_op::{derive_blinder_boxed, fresh_blinding_base, raw_private_crt_blinded};
use crate::rsa::{Mgf1Scheme, PssSalt, PssSpec, ShakeScheme};
use crate::test_util::rsa_test_key_a;

fn raw_public(key: &BoxedRsaPublicKey, input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = raw_input_be(key.k, &key.n, input)?;
    key.raw_public_in_place(&mut buf);
    Ok(buf)
}

/// Builds a boxed private key from the test key's parts.
fn boxed_priv() -> BoxedRsaPrivateKey {
    let key = rsa_test_key_a();
    let mut nb = [0u8; 256];
    key.modulus().write_be_bytes(&mut nb);
    let mut eb = [0u8; 256];
    key.exponent().write_be_bytes(&mut eb);
    let mut db = [0u8; 256];
    key.private_exponent().write_be_bytes(&mut db);
    BoxedRsaPrivateKey::from_components(
        BoxedUint::from_be_bytes(&nb),
        BoxedUint::from_be_bytes(&eb),
        BoxedUint::from_be_bytes(&db),
    )
}

/// Default and explicit MGF1 digests agree. A mixed pair binds both digests.
#[test]
fn mgf1_default_and_mixed_digests() {
    let (_, pk) = boxed_pub();
    let sk = boxed_priv();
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
        .verify(&pk, b"m", &a)
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha256>>::verify_any_salt(&pk, b"m", &a).unwrap();

    let sig = PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
        .sign(&sk, b"m", &mut drbg())
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
        .verify(&pk, b"m", &sig)
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(32))
        .verify(&pk, b"m", &sig)
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256, Sha1>>::verify_any_salt(&pk, b"m", &sig).unwrap();
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
        Err(Error::Verification)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha1>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
        Err(Error::Verification)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha1, Sha256>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
        Err(Error::Verification)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest).verify(&pk, b"other", &sig),
        Err(Error::Verification)
    );
}

/// Builds a boxed public key from the test key.
fn boxed_pub() -> (crate::rsa::BoxedRsaPrivateKey, BoxedRsaPublicKey) {
    let key = rsa_test_key_a();
    let pk = key.public_key();
    let mut n = [0u8; 256];
    pk.modulus().write_be_bytes(&mut n);
    let mut e = [0u8; 256];
    pk.exponent().write_be_bytes(&mut e);
    let boxed =
        BoxedRsaPublicKey::try_new(BoxedUint::from_be_bytes(&n), BoxedUint::from_be_bytes(&e))
            .unwrap();
    (key, boxed)
}

#[test]
fn reconstructed_public_key_verifies_signatures() {
    let (key, boxed) = boxed_pub();
    let mut r = crate::test_util::drbg(b"boxed-rsa", b"nonce");

    let s1 = key.sign_pkcs1v15::<Sha256>(b"hello").unwrap();
    boxed.verify_pkcs1v15::<Sha256>(b"hello", &s1).unwrap();
    assert!(boxed.verify_pkcs1v15::<Sha256>(b"other", &s1).is_err());

    let s2 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .sign(&key, b"hello", &mut r)
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .verify(&boxed, b"hello", &s2)
        .unwrap();
}

#[test]
fn boxed_from_pkcs1_der() {
    let key = rsa_test_key_a();
    let der = key.public_key().to_pkcs1_der();
    let boxed = BoxedRsaPublicKey::from_pkcs1_der(&der).unwrap();
    assert_eq!(boxed.modulus().bit_len(), 2048);

    let sig = key.sign_pkcs1v15::<Sha256>(b"via der").unwrap();
    boxed.verify_pkcs1v15::<Sha256>(b"via der", &sig).unwrap();
}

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
    let parsed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let sig2 = parsed.sign_pkcs1v15::<Sha256>(b"via der").unwrap();
    pk.verify_pkcs1v15::<Sha256>(b"via der", &sig2).unwrap();
}

/// I-2: a 32768-bit SPKI/PKCS#1 modulus must be rejected at parse time so
/// `BoxedMontModulus::new` doesn't run a quadratic R² precomputation on
/// attacker-supplied huge keys.
#[test]
fn rsa_rejects_modulus_above_16384_bits() {
    use crate::der::{encode_integer, encode_sequence};
    // 32768-bit modulus = 4096 bytes. The leading byte must be < 0x80 so
    // the DER INTEGER is unambiguously positive without a leading zero.
    let mut n = alloc::vec![0xffu8; 4096];
    n[0] = 0x7f;
    let e = [0x01, 0x00, 0x01];
    let der = encode_sequence(&[encode_integer(&n), encode_integer(&e)].concat());
    assert!(BoxedRsaPublicKey::from_pkcs1_der(&der).is_err());
}

/// Big-endian bytes of a test-key component, for hand-built
/// PKCS#1 blobs.
fn be32(u: &BoxedUint) -> Vec<u8> {
    let mut b = vec![0u8; 256];
    u.write_be_bytes(&mut b);
    b
}

/// An SPKI whose public exponent is wider than 256 bits (here
/// 2000 bits, still `< n`) must be rejected on every parse path - the
/// public op would otherwise cost ~2000 squarings per verification.
#[test]
fn rejects_public_exponent_above_256_bits() {
    let (_, boxed) = boxed_pub();
    let n = boxed.modulus().clone();
    // 2000-bit odd e: 250 bytes, top bit set, low bit set.
    let mut e_bytes = vec![0u8; 250];
    e_bytes[0] = 0x80;
    e_bytes[249] = 0x01;
    let big_e = BoxedUint::from_be_bytes(&e_bytes);
    assert_eq!(big_e.bit_len(), 2000);
    assert!(big_e.lt(&n), "e must still be below n for this test");
    assert!(matches!(
        BoxedRsaPublicKey::try_new(n.clone(), big_e.clone()),
        Err(Error::Exponent)
    ));
    // Through the unchecked constructor + encoder, then back through
    // the SPKI and PKCS#1 parsers.
    let unchecked = BoxedRsaPublicKey::from_checked_components(n.clone(), big_e);
    assert!(
        crate::keys::AnyPublicKey::from_spki_der(
            &crate::keys::AnyPublicKey::Rsa(unchecked.clone()).to_spki_der()
        )
        .is_err()
    );
    assert!(BoxedRsaPublicKey::from_pkcs1_der(&unchecked.to_pkcs1_der()).is_err());
    // A 256-bit odd e is the boundary and still accepted.
    let mut e_bytes = vec![0u8; 32];
    e_bytes[0] = 0x80;
    e_bytes[31] = 0x01;
    let e256 = BoxedUint::from_be_bytes(&e_bytes);
    assert_eq!(e256.bit_len(), 256);
    let key = BoxedRsaPublicKey::try_new(n, e256).unwrap();
    let der = key.to_pkcs1_der();
    assert!(BoxedRsaPublicKey::from_pkcs1_der(&der).is_ok());
    let policy = RsaPolicy {
        max_exponent_bits: 255,
        ..RsaPolicy::DEFAULT
    };
    assert!(matches!(
        BoxedRsaPublicKey::from_pkcs1_der_with_policy(&der, &policy),
        Err(Error::Exponent)
    ));
}

/// The boxed PKCS#1 private-key parser must reject `d = 0` and
/// `d ≥ n`; the same blob with the genuine `d` parses.
#[test]
fn from_pkcs1_der_rejects_private_exponent_out_of_range() {
    use crate::der::{encode_integer, encode_sequence};
    let key = rsa_test_key_a();
    let (p, q) = key.primes().unwrap();
    let blob = |d: &[u8]| {
        encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be32(key.modulus())),
                encode_integer(&be32(key.exponent())),
                encode_integer(d),
                encode_integer(&be32(p)),
                encode_integer(&be32(q)),
                encode_integer(&[1]),
                encode_integer(&[1]),
                encode_integer(&[1]),
            ]
            .concat(),
        )
    };
    assert!(BoxedRsaPrivateKey::from_pkcs1_der(&blob(&be32(key.private_exponent()))).is_ok());
    assert!(
        BoxedRsaPrivateKey::from_pkcs1_der(&blob(&[0])).is_err(),
        "d = 0"
    );
    assert!(
        BoxedRsaPrivateKey::from_pkcs1_der(&blob(&be32(key.modulus()))).is_err(),
        "d = n"
    );
    // d = n + 1, encoded one byte wider.
    let np1 = BoxedUint::from_be_bytes(&be32(key.modulus()))
        .add(&BoxedUint::from_u64(1))
        .to_be_bytes(257);
    assert!(
        BoxedRsaPrivateKey::from_pkcs1_der(&blob(&np1)).is_err(),
        "d > n"
    );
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

/// The CRT fast path must be bit-for-bit identical to the plain
/// full-width `c^d mod n` path (PKCS#1 v1.5 signing is deterministic, so
/// signature equality is exactly result equality).
#[test]
fn crt_path_matches_full_width_result() {
    let fixed = rsa_test_key_a();
    let with_primes = fixed.clone();
    assert!(
        with_primes.crt.is_some(),
        "key with primes must enable the CRT path"
    );

    let mut nb = [0u8; 256];
    fixed.modulus().write_be_bytes(&mut nb);
    let mut eb = [0u8; 256];
    fixed.exponent().write_be_bytes(&mut eb);
    let mut db = [0u8; 256];
    fixed.private_exponent().write_be_bytes(&mut db);
    let no_primes = BoxedRsaPrivateKey::from_components(
        BoxedUint::from_be_bytes(&nb),
        BoxedUint::from_be_bytes(&eb),
        BoxedUint::from_be_bytes(&db),
    );
    assert!(no_primes.crt.is_none());

    for msg in [&b"crt-vs-full-1"[..], b"crt-vs-full-2", b""] {
        assert_eq!(
            with_primes.sign_pkcs1v15::<Sha256>(msg).unwrap(),
            no_primes.sign_pkcs1v15::<Sha256>(msg).unwrap(),
            "CRT and full-width paths diverged"
        );
    }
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
    for (name, secret) in [("d", &key.d), ("p", &key.p), ("q", &key.q)] {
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
    assert!(s.contains("BoxedRsaPrivateKey"));
    assert!(s.ends_with(".. }"), "expected finish_non_exhaustive: {s}");
}

/// Boneh-DeMillo-Lipton guard: corrupt one CRT half and the `m^e ≡ c`
/// fault check must reject it and fall back to the full-width path - the
/// emitted signature is still correct, and the factorable half-fault
/// never escapes.
#[test]
fn corrupted_crt_half_falls_back_to_correct_signature() {
    let mut key = rsa_test_key_a();
    let crt = key.crt.as_deref_mut().expect("CRT params present");
    crt.dp = BoxedUint::from_u64(0x1337);

    // The second time, no cached blinding pair is left from the first.
    for _ in 0..2 {
        let sig = key.sign_pkcs1v15::<Sha256>(b"fault me").unwrap();
        key.public_key()
            .verify_pkcs1v15::<Sha256>(b"fault me", &sig)
            .unwrap();
    }
}

/// With small test factors, sampling a non-unit is frequent. The result
/// must agree with ordinary exponentiation for every salt, even when
/// another thread holds the cache or a third prime is involved.
#[test]
fn rsa_contract_blinding_retries_non_units() {
    let uint = BoxedUint::from_u64;
    for (n, d, extra) in [(35, 7, vec![]), (385, 43, vec![uint(11)])] {
        let key = BoxedRsaPrivateKey::from_components_with_other_primes(
            uint(n),
            uint(7),
            uint(d),
            uint(5),
            uint(7),
            extra,
        );
        let c = uint(2);
        let expected = key.public.mont.pow(&c, SecretExponent(&key.d));
        let _guard = key.blind_cache.try_lock().unwrap();
        for i in 0..32 {
            assert_eq!(
                raw_private_checked_boxed(&key, &c, &[i; 16]).unwrap(),
                expected
            );
        }
        assert!(key.blind_counter.load(Ordering::Relaxed) > 32);
    }
}

#[test]
fn rsa_contract_signing_checks_the_full_width_result() {
    let mut key = boxed_priv();
    key.d = BoxedUint::from_u64(1);
    let mut rng = crate::test_util::drbg(b"invalid key", b"nonce");
    assert_eq!(key.sign_pkcs1v15::<Sha256>(b"m"), Err(Error::InvalidKey));
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).sign(&key, b"m", &mut rng),
        Err(Error::InvalidKey)
    );
}

/// If both attempts fail verification, no signing API returns a signature.
#[test]
fn unverifiable_private_op_fails_closed() {
    let good = rsa_test_key_a();
    // Same modulus and primes, but a `d` that inverts nothing.
    let mut key = BoxedRsaPrivateKey::from_components_with_primes(
        good.public.n.clone(),
        good.public.e.clone(),
        good.d.sub(&BoxedUint::from_u64(2)),
        good.p.clone(),
        good.q.clone(),
    );
    assert!(key.crt.is_some());
    let c = BoxedUint::from_u64(0x1234_5678);
    assert_eq!(
        raw_private_checked_boxed(&key, &c, &[0; 16]),
        Err(Error::InvalidKey)
    );
    let mut rng = crate::test_util::drbg(b"broken key", b"nonce");
    assert_eq!(
        key.sign_pkcs1v15::<Sha256>(b"broken key"),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        key.sign_pkcs1v15_with_rng::<Sha256, _>(b"broken key", &mut rng),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).sign(&key, b"broken key", &mut rng),
        Err(Error::InvalidKey)
    );
    // Sanity: with the correct `d` the same path still works.
    key = good;
    let sig = key.sign_pkcs1v15::<Sha256>(b"broken key").unwrap();
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"broken key", &sig)
        .unwrap();
}

/// A PKCS#1 blob whose `d` does not invert `e` in the prime fields is
/// rejected at parse time (RFC 8017 §3.2) rather than producing a key
/// whose CRT halves disagree at signing time.
#[test]
fn from_pkcs1_der_rejects_inconsistent_private_exponent() {
    use crate::der::{encode_integer, encode_sequence};
    let key = rsa_test_key_a();
    let be = |v: &BoxedUint| v.to_be_bytes(v.bit_len().div_ceil(8).max(1));
    let der = |d: &BoxedUint| {
        encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be(&key.public.n)),
                encode_integer(&be(&key.public.e)),
                encode_integer(&be(d)),
                encode_integer(&be(&key.p)),
                encode_integer(&be(&key.q)),
                encode_integer(&[0]),
                encode_integer(&[0]),
                encode_integer(&[0]),
            ]
            .concat(),
        )
    };
    // The honest key round-trips...
    BoxedRsaPrivateKey::from_pkcs1_der(&der(&key.d)).expect("valid key must parse");
    // ...a corrupted private exponent does not.
    assert!(BoxedRsaPrivateKey::from_pkcs1_der(&der(&key.d.sub(&BoxedUint::from_u64(2)))).is_err());
}

#[test]
fn boxed_private_key_signs() {
    // Reconstruct a boxed private key from the key's parts.
    let key = rsa_test_key_a();
    let mut nb = [0u8; 256];
    key.modulus().write_be_bytes(&mut nb);
    let mut eb = [0u8; 256];
    key.exponent().write_be_bytes(&mut eb);
    let mut db = [0u8; 256];
    key.private_exponent().write_be_bytes(&mut db);
    let boxed = BoxedRsaPrivateKey::from_components(
        BoxedUint::from_be_bytes(&nb),
        BoxedUint::from_be_bytes(&eb),
        BoxedUint::from_be_bytes(&db),
    );

    let sig = boxed.sign_pkcs1v15::<Sha256>(b"sign me").unwrap();
    // Verify with the public key.
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"sign me", &sig)
        .unwrap();
}

// ---- SPKI / PKCS#8 round-trip and reject tests ----

/// Helper: generates a small (1024-bit) RSA key. Faster than 2048 in
/// debug and exercises the same encoding path.
fn gen_small_key(seed: &[u8]) -> BoxedRsaPrivateKey {
    let mut rng = crate::test_util::drbg(seed, b"n");
    crate::rsa::fixtures::try_generate(1024, BoxedUint::from_u64(65537), &mut rng).unwrap()
}

#[test]
fn rsa_private_key_pkcs8_der_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-der");
    let der = sk.to_pkcs8_der();
    assert_eq!(der[0], 0x30);
    let parsed = BoxedRsaPrivateKey::from_pkcs8_der(&der).unwrap();
    // PKCS#1 export is byte-deterministic for a given key, so the
    // round-tripped key re-serializes to the same PKCS#1 bytes.
    assert_eq!(parsed.to_pkcs1_der(), sk.to_pkcs1_der());

    // Functional: the round-tripped key still signs.
    let sig = parsed.sign_pkcs1v15::<Sha256>(b"via pkcs8").unwrap();
    sk.public_key()
        .verify_pkcs1v15::<Sha256>(b"via pkcs8", &sig)
        .unwrap();
}

#[test]
fn rsa_private_key_pkcs8_pem_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-pem");
    let pem = sk.to_pkcs8_pem();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(pem.trim_end().ends_with("-----END PRIVATE KEY-----"));
    let parsed = BoxedRsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
    assert_eq!(parsed.to_pkcs1_der(), sk.to_pkcs1_der());
}

/// Full encrypted-PKCS#8 round trip on a real RSA key: encrypt to PEM
/// with PBES2 (AES-256-GCM + PBKDF2-HMAC-SHA256), parse back, and
/// verify the recovered key signs identically.
// PBES2 (the shrouded-key wrapper) lives in `kdf`.
#[test]
fn rsa_encrypted_pkcs8_pem_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-pem-enc");
    let mut rng = crate::test_util::drbg(b"pbes2-enc", b"nonce");
    let params = crate::der::pkcs8::pbes2::Pbes2Params {
        // Tests run with a tiny iteration count for speed.
        kdf: crate::der::pkcs8::pbes2::KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: crate::der::pkcs8::pbes2::CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let pem = sk
        .to_pkcs8_pem_encrypted(b"swordfish", &params, &mut rng)
        .unwrap();
    assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
    assert!(
        pem.trim_end()
            .ends_with("-----END ENCRYPTED PRIVATE KEY-----")
    );

    let parsed = from_pkcs8_pem_encrypted(&pem, b"swordfish").unwrap();
    // PKCS#1 export is byte-deterministic, so the re-serialized keys
    // must match exactly.
    assert_eq!(parsed.to_pkcs1_der(), sk.to_pkcs1_der());

    // Wrong password is rejected.
    assert!(from_pkcs8_pem_encrypted(&pem, b"wrong").is_err());

    // Functional: the round-tripped key still signs and verifies.
    let sig = parsed
        .sign_pkcs1v15::<Sha256>(b"via encrypted pkcs8")
        .unwrap();
    sk.public_key()
        .verify_pkcs1v15::<Sha256>(b"via encrypted pkcs8", &sig)
        .unwrap();
}

/// Same round trip via AES-256-CBC (PKCS#7 padded), the other PBES2
/// cipher we support.
#[test]
fn rsa_encrypted_pkcs8_der_roundtrip_cbc() {
    let sk = gen_small_key(b"rsa-pkcs8-der-cbc");
    let mut rng = crate::test_util::drbg(b"pbes2-cbc", b"nonce");
    let params = crate::der::pkcs8::pbes2::Pbes2Params {
        kdf: crate::der::pkcs8::pbes2::KdfChoice::Pbkdf2HmacSha512 { iterations: 10_000 },
        cipher: crate::der::pkcs8::pbes2::CipherChoice::Aes256Cbc,
        salt_len: 16,
    };
    let der = sk
        .to_pkcs8_der_encrypted(b"pass", &params, &mut rng)
        .unwrap();
    let parsed = BoxedRsaPrivateKey::from_pkcs8_der_encrypted(&der, b"pass").unwrap();
    assert_eq!(parsed.to_pkcs1_der(), sk.to_pkcs1_der());
    use crate::der::pkcs8::pbes2;
    assert_eq!(
        BoxedRsaPrivateKey::from_pkcs8_der_encrypted(&der, b"wrong").err(),
        Some(Error::Decryption(pbes2::Error::Decryption))
    );
    assert_eq!(
        BoxedRsaPrivateKey::from_pkcs8_der_encrypted(&sk.to_pkcs8_der(), b"pass").err(),
        Some(Error::Decryption(pbes2::Error::BadEncoding))
    );
}

/// RFC 5958 §2 requires the public key for v2.
#[test]
fn rsa_private_key_from_pkcs8_rejects_v2_without_public_key() {
    use crate::der::{
        encode_integer, encode_null, encode_octet_string, encode_oid, encode_sequence,
    };
    let sk = gen_small_key(b"rsa-pkcs8-v1");
    let algid = encode_sequence(&[encode_oid(RSA_ENCRYPTION), encode_null()].concat());
    let der = encode_sequence(
        &[
            encode_integer(&[1]), // version = 1, not 0
            algid,
            encode_octet_string(&sk.to_pkcs1_der()),
        ]
        .concat(),
    );
    assert!(BoxedRsaPrivateKey::from_pkcs8_der(&der).is_err());
}

/// RFC 8017 A.1.2: a PKCS#1 `RSAPrivateKey` whose `version` is not 0 is
/// not a two-prime key. The parser used to read and discard the field, so
/// a blob tagged `version = 1` (multi-prime) - or any other value - was
/// accepted as long as the remaining fields parsed. Both a wrong value
/// and a non-canonical encoding of 0 must be rejected.
#[test]
fn from_pkcs1_der_rejects_nonzero_version() {
    use crate::der::{Reader, encode_sequence, tag};
    let sk = gen_small_key(b"rsa-pkcs1-version");
    let der = sk.to_pkcs1_der();
    // The outer SEQUENCE body starts with the canonical `INTEGER 0`.
    let body = Reader::new(&der).read_tlv(tag::SEQUENCE).unwrap();
    assert_eq!(&body[..3], &[0x02, 0x01, 0x00], "version = 0 leads");
    // Sanity: the untouched blob still parses.
    assert!(BoxedRsaPrivateKey::from_pkcs1_der(&der).is_ok());
    for bad_version in [
        &[0x02u8, 0x01, 0x01][..], // version = 1 (multi-prime marker)
        &[0x02, 0x01, 0x02],       // undefined
        &[0x02, 0x02, 0x00, 0x00], // non-canonical encoding of 0
    ] {
        let patched = encode_sequence(&[bad_version, &body[3..]].concat());
        assert!(
            BoxedRsaPrivateKey::from_pkcs1_der(&patched).is_err(),
            "version {bad_version:02x?} must be rejected"
        );
    }
}

/// PKCS#8 carrying a non-RSA private-key algorithm OID is rejected.
#[test]
fn rsa_private_key_from_pkcs8_rejects_non_rsa_oid() {
    use crate::der::{encode_integer, encode_octet_string, encode_oid, encode_sequence};
    // Ed25519 PrivateKey OID `1.3.101.112`, no NULL (RFC 8410).
    let algid = encode_sequence(&encode_oid(crate::oid!(1, 3, 101, 112)));
    let dummy = [0u8; 34];
    let der = encode_sequence(&[encode_integer(&[0]), algid, encode_octet_string(&dummy)].concat());
    assert!(BoxedRsaPrivateKey::from_pkcs8_der(&der).is_err());
}

/// PKCS#8 SPKI with absent NULL parameters is rejected (strict-NULL
/// policy).
#[test]
fn rsa_private_key_from_pkcs8_rejects_missing_null_params() {
    use crate::der::{encode_integer, encode_octet_string, encode_oid, encode_sequence};
    let sk = gen_small_key(b"rsa-pkcs8-no-null");
    // AlgorithmIdentifier with no parameters at all.
    let algid = encode_sequence(&encode_oid(RSA_ENCRYPTION));
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            algid,
            encode_octet_string(&sk.to_pkcs1_der()),
        ]
        .concat(),
    );
    assert!(BoxedRsaPrivateKey::from_pkcs8_der(&der).is_err());
}

/// Exhaustive `try_new` exponent shape rejection: 0, 1, 2 (even), `n`, `n+1`
/// all fail, while a legitimate 65537 against a real modulus passes.
#[test]
fn try_new_rejects_degenerate_exponents() {
    let (_, boxed) = boxed_pub();
    let n = boxed.modulus().clone();
    let cases: [(BoxedUint, &'static str); 5] = [
        (BoxedUint::from_u64(0), "e=0"),
        (BoxedUint::from_u64(1), "e=1"),
        (BoxedUint::from_u64(2), "e=2 (even)"),
        (n.clone(), "e=n"),
        (n.add(&BoxedUint::from_u64(1)), "e=n+1"),
    ];
    for (e, why) in cases {
        assert!(
            matches!(
                BoxedRsaPublicKey::try_new(n.clone(), e),
                Err(Error::Exponent)
            ),
            "{why} should be rejected as an invalid exponent"
        );
    }
    // Sanity: 65537 against a real 2048-bit modulus is accepted.
    assert!(BoxedRsaPublicKey::try_new(n, BoxedUint::from_u64(65537)).is_ok());
}

/// DER and component import reject degenerate public exponents alike.
#[test]
fn from_pkcs1_der_rejects_even_exponent() {
    use crate::der::{encode_integer, encode_sequence};
    let (_, boxed) = boxed_pub();
    let n_bytes = boxed.modulus().to_be_bytes(256);
    // e = 4 (even, < 3 false but evenness gate fires).
    let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&[4])].concat());
    assert!(BoxedRsaPublicKey::from_pkcs1_der(&der).is_err());
}

/// An even (or zero) modulus must be rejected as an error, never reach
/// `BoxedMontModulus::new` (whose `assert!(n is odd)` would panic). This is
/// the HIGH-severity reachable-panic DoS: a crafted SPKI/cert with an even
/// modulus is attacker-controlled input on the X.509 verification path.
#[test]
fn from_pkcs1_der_rejects_even_modulus() {
    use crate::der::{encode_integer, encode_sequence};
    let (_, boxed) = boxed_pub();
    // Take the real 2048-bit modulus and clear bit 0 to make it even while
    // keeping its bit length (so the size gate still passes and the
    // odd-modulus gate is what must fire).
    let one = BoxedUint::from_u64(1);
    let mut n = boxed.modulus().clone();
    if n.is_odd() {
        n = n.sub(&one);
    }
    assert!(!n.is_odd(), "test modulus must be even");
    let n_bytes = n.to_be_bytes(256);
    let e_bytes = BoxedUint::from_u64(65537).to_be_bytes(3);
    let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&e_bytes)].concat());
    assert!(BoxedRsaPublicKey::from_pkcs1_der(&der).is_err());
}

/// PKCS#1 private-key DER whose modulus doesn't match `p · q` is rejected.
/// Forge a key by taking a real key and swapping in a foreign `n` (the
/// public key's modulus) while keeping the original primes - `p · q`
/// no longer equals the surface `n`. This is the file-corruption /
/// fault-injection signature that
/// [`validate_private_components`] catches.
#[test]
fn from_pkcs1_der_rejects_mismatched_modulus() {
    use crate::der::{encode_integer, encode_sequence};
    let sk_a = gen_small_key(b"rsa-pkcs1-pq-a");
    let sk_b = gen_small_key(b"rsa-pkcs1-pq-b");
    let be = |v: &BoxedUint| v.to_be_bytes(v.bit_len().div_ceil(8).max(1));
    // Take sk_a's everything but graft sk_b's modulus on top.
    let one = BoxedUint::from_u64(1);
    let dp = sk_a.d.reduce(&sk_a.p.sub(&one));
    let dq = sk_a.d.reduce(&sk_a.q.sub(&one));
    let qinv = inv_mod_boxed(&sk_a.q, &sk_a.p).unwrap();
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&be(sk_b.modulus())), // mismatched n
            encode_integer(&be(&sk_a.public.e)),
            encode_integer(&be(&sk_a.d)),
            encode_integer(&be(&sk_a.p)),
            encode_integer(&be(&sk_a.q)),
            encode_integer(&be(&dp)),
            encode_integer(&be(&dq)),
            encode_integer(&be(&qinv)),
        ]
        .concat(),
    );
    assert!(matches!(
        BoxedRsaPrivateKey::from_pkcs1_der(&der),
        Err(Error::InvalidKey)
    ));
}

/// Oversized "primes" are rejected before any multiplication: a crafted
/// PKCS#1 blob carrying megabyte-wide `p`/`q` (or extra primes) used to
/// run the schoolbook product quadratically (~12 s for 2 MB) before the
/// `prod == n` comparison failed.
#[test]
fn from_pkcs1_der_rejects_oversized_primes_before_multiplication() {
    use crate::der::{encode_integer, encode_sequence};
    let sk = gen_small_key(b"rsa-pkcs1-oversized");
    let be = |v: &BoxedUint| v.to_be_bytes(v.bit_len().div_ceil(8).max(1));
    // A 1 MiB odd integer: harmless to build, several seconds to square
    // with the schoolbook product.
    let mut huge = alloc::vec![0x5au8; 1024 * 1024];
    *huge.last_mut().unwrap() |= 1;
    let small = be(&BoxedUint::from_u64(3));
    let build = |p: &[u8], q: &[u8], d: &[u8]| {
        encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be(sk.modulus())),
                encode_integer(&be(&sk.public.e)),
                encode_integer(d),
                encode_integer(p),
                encode_integer(q),
                encode_integer(&small),
                encode_integer(&small),
                encode_integer(&small),
            ]
            .concat(),
        )
    };
    let before = crate::bignum::multiplications();
    for der in [
        build(&huge, &huge, &be(&sk.d)),
        build(&be(&sk.p), &huge, &be(&sk.d)),
        build(&be(&sk.p), &be(&sk.q), &huge),
    ] {
        assert!(matches!(
            BoxedRsaPrivateKey::from_pkcs1_der_with_policy(&der, &RsaPolicy::LEGACY),
            Err(Error::InvalidKey)
        ));
    }
    // The component-level guard (also reached via `from_crt_components`):
    // a prime wider than `n`, and primes each narrower than `n` whose bit
    // lengths cannot multiply to `n`.
    let n = sk.modulus();
    let wide = BoxedUint::from_be_bytes(&huge);
    assert!(validate_private_components(n, &[&wide, &sk.q]).is_err());
    let mut half = n.shr_bits(1);
    if !half.is_odd() {
        half = half.add(&BoxedUint::from_u64(1));
    }
    assert!(validate_private_components(n, &[&half, &half]).is_err());
    assert!(
        BoxedRsaPrivateKey::from_crt_components(
            n.clone(),
            sk.public.e.clone(),
            sk.d.clone(),
            wide.clone(),
            wide,
            BoxedUint::from_u64(3),
            BoxedUint::from_u64(3),
            BoxedUint::from_u64(3),
        )
        .is_err()
    );
    assert_eq!(crate::bignum::multiplications(), before);
    assert!(validate_private_components(n, &[&sk.p, &sk.q]).is_ok());
    assert!(crate::bignum::multiplications() > before);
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
        let n = t.mul(&sk.p);
        assert!(validate_private_components(&n, &[&t, &sk.p]).is_err());
        assert!(validate_private_components(&n, &[&sk.p, &t]).is_err());
    }
    let five = BoxedUint::from_u64(5);
    let n = five.mul(&sk.p);
    assert!(validate_private_components(&n, &[&five, &sk.p]).is_ok());
    // Multi-prime: a tiny extra prime is rejected too.
    let three = BoxedUint::from_u64(3);
    let n = sk.p.mul(&sk.q).mul(&three);
    assert!(validate_private_components(&n, &[&sk.p, &sk.q, &three]).is_err());
}

/// `p == q` is rejected - the resulting `n = p²` shares only one prime
/// factor and the CRT path collapses (qInv is undefined since
/// `gcd(q, p) = p ≠ 1`).
#[test]
fn from_pkcs1_der_rejects_equal_primes() {
    use crate::der::{encode_integer, encode_sequence};
    let sk = gen_small_key(b"rsa-pkcs1-eq-primes");
    let be = |v: &BoxedUint| v.to_be_bytes(v.bit_len().div_ceil(8).max(1));
    // Forge a key with p = q = sk.p. Then n = p² is the modulus we present.
    let p_sq = sk.p.mul(&sk.p);
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&be(&p_sq)),
            encode_integer(&be(&sk.public.e)),
            encode_integer(&be(&sk.d)),
            encode_integer(&be(&sk.p)),
            encode_integer(&be(&sk.p)), // q := p
            // Padding for the three CRT params - parser doesn't validate
            // them, so any nonzero value works.
            encode_integer(&[1]),
            encode_integer(&[1]),
            encode_integer(&[1]),
        ]
        .concat(),
    );
    assert!(matches!(
        BoxedRsaPrivateKey::from_pkcs1_der(&der),
        Err(Error::InvalidKey)
    ));
}

/// A modulus length that is not a multiple of the HMAC output (2056
/// bits = 257 bytes → 9 tags = 288 bytes) must still derive a blinder
/// without the byte buffer reallocating mid-loop (the `debug_assert`
/// in `derive_blinder_boxed` checks the capacity; this test exercises
/// that path, which no 2048/3072/4096-bit key reaches).
#[test]
fn blinder_derivation_handles_non_multiple_of_32_modulus_length() {
    // An odd 2056-bit modulus (top bit set, low bit set); it need not be
    // an RSA modulus for the derivation itself.
    let k = 257;
    let mut nb = vec![0u8; k];
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for b in &mut nb {
        *b = straumr_test_support::random::xorshift(&mut x) as u8;
    }
    nb[0] |= 0x80;
    nb[k - 1] |= 1;
    let n = BoxedUint::from_be_bytes(&nb);
    let mont = BoxedMontModulus::new(&n);
    let seed = [0x5au8; 32];
    let salt = [0x3cu8; 16];
    let c = BoxedUint::from_u64(7);
    let r0 = derive_blinder_boxed(&mont, &seed, k, 0, &salt, &c);
    let r1 = derive_blinder_boxed(&mont, &seed, k, 1, &salt, &c);
    assert!(r0.lt(&n) && r1.lt(&n), "blinder must be reduced mod n");
    assert!(!r0.is_zero() && r0 != BoxedUint::from_u64(1));
    assert_ne!(r0, r1);
}

#[test]
fn blinding_seed_differs_across_keys() {
    let a = rsa_test_key_a();
    let b = crate::test_util::rsa_test_key_b();
    assert!(
        a.blinding_seed != b.blinding_seed,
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
    let salt = [0u8; 16];
    let r0 = derive_blinder_boxed(
        &sk.public.mont,
        &sk.blinding_seed,
        sk.public.k,
        0,
        &salt,
        &c,
    );
    let r1 = derive_blinder_boxed(
        &sk.public.mont,
        &sk.blinding_seed,
        sk.public.k,
        1,
        &salt,
        &c,
    );
    assert_ne!(r0, r1, "blinder must depend on the operation counter");
    // ...and on the random salt, which is what makes the sequence
    // unpredictable (the counter is public and replayable).
    let other_salt = [0xa5u8; 16];
    let r0b = derive_blinder_boxed(
        &sk.public.mont,
        &sk.blinding_seed,
        sk.public.k,
        0,
        &other_salt,
        &c,
    );
    assert_ne!(r0, r0b, "blinder must depend on the random salt");

    assert_eq!(
        sk.sign_pkcs1v15::<Sha256>(b"stable").unwrap(),
        sk.sign_pkcs1v15::<Sha256>(b"stable").unwrap()
    );
    // The counter advanced across those operations.
    assert!(sk.blind_counter.load(Ordering::Relaxed) >= 2);
}

// ---- Multi-prime (RFC 8017 §3.2) ----

/// The components of a three-prime key: `n = p · q · r`, `e = 65537`,
/// `d = e⁻¹ mod φ(n)`.
struct ThreePrime {
    n: BoxedUint,
    e: BoxedUint,
    d: BoxedUint,
    p: BoxedUint,
    q: BoxedUint,
    r: BoxedUint,
}

/// Draws three 384-bit primes from a seeded DRBG (a 1152-bit modulus,
/// above the default parse floor so the DER parsers accept it) and
/// derives `d`.
fn three_prime_components(seed: &[u8]) -> ThreePrime {
    let mut rng = crate::test_util::drbg(seed, b"three-prime");
    let e = BoxedUint::from_u64(65537);
    let one = BoxedUint::from_u64(1);
    let table = TrialDivision::new();
    let mut draw = || crate::rsa::keygen::random_prime(&mut rng, 384, &table).unwrap();
    loop {
        let p = draw();
        let q = draw();
        let r = draw();
        let n = p.mul(&q).mul(&r);
        let phi = p.sub(&one).mul(&q.sub(&one)).mul(&r.sub(&one));
        if let Some(d) = inv_mod_boxed(&e, &phi) {
            return ThreePrime { n, e, d, p, q, r };
        }
    }
}

fn three_prime_key(c: &ThreePrime) -> BoxedRsaPrivateKey {
    BoxedRsaPrivateKey::from_components_with_other_primes(
        c.n.clone(),
        c.e.clone(),
        c.d.clone(),
        c.p.clone(),
        c.q.clone(),
        vec![c.r.clone()],
    )
}

/// Big-endian minimal encoding, as the DER encoder wants it.
fn be_min(v: &BoxedUint) -> Vec<u8> {
    v.to_be_bytes(v.bit_len().div_ceil(8).max(1))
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
/// deterministic PKCS#1 v1.5 signatures against a primes-less
/// `from_components` key, and through PKCS#1 v1.5 / PSS round
/// trips with the public key.
#[test]
fn three_prime_crt_matches_full_width_and_roundtrips() {
    let c = three_prime_components(b"rsa-three-prime-a");
    let key = three_prime_key(&c);
    assert_eq!(key.num_primes(), 3);
    let crt = key.crt.as_deref().expect("multi-prime CRT parameters");
    assert_eq!(crt.others.len(), 1);
    // The derived coefficient is the RFC 8017 §3.2 `t₃ = (p·q)⁻¹ mod r`
    // and the exponent `d₃ = d mod (r − 1)`.
    let pq_inv = inv_mod_boxed(&c.p.mul(&c.q), &c.r).unwrap();
    assert_eq!(crt.others[0].t, pq_inv);
    assert_eq!(
        crt.others[0].d,
        c.d.reduce(&c.r.sub(&BoxedUint::from_u64(1)))
    );

    // Raw private op: blinded multi-prime CRT == direct c^d mod n.
    for &v in &[2u64, 0x1234_5678_9abc_def0, u64::MAX] {
        let x = BoxedUint::from_u64(v);
        assert_eq!(
            raw_private_checked_boxed(&key, &x, &[0; 16]).unwrap(),
            key.public.mont.pow(&x, SecretExponent(&c.d)),
            "c = {v:#x}"
        );
    }
    let big = c.n.sub(&BoxedUint::from_u64(12345));
    assert_eq!(
        raw_private_checked_boxed(&key, &big, &[0; 16]).unwrap(),
        key.public.mont.pow(&big, SecretExponent(&c.d))
    );

    let plain = BoxedRsaPrivateKey::from_components(c.n.clone(), c.e.clone(), c.d.clone());
    assert_eq!(plain.num_primes(), 0);
    assert!(plain.crt.is_none());
    for msg in [&b"three primes"[..], b"", b"garner"] {
        assert_eq!(
            key.sign_pkcs1v15::<Sha256>(msg).unwrap(),
            plain.sign_pkcs1v15::<Sha256>(msg).unwrap(),
            "multi-prime CRT and full-width paths diverged"
        );
    }

    let pk = key.public_key();
    let mut rng = crate::test_util::drbg(b"rsa-three-prime-ops", b"n");
    let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .sign(&key, b"pss", &mut rng)
        .unwrap();
    PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .verify(pk, b"pss", &sig)
        .unwrap();
    let sig = PssSpec::<ShakeScheme<crate::hash::Shake128>>::new(PssSalt::Digest)
        .sign(&key, b"pss", &mut rng)
        .unwrap();
    PssSpec::<ShakeScheme<crate::hash::Shake128>>::new(PssSalt::Digest)
        .verify(pk, b"pss", &sig)
        .unwrap();

    // The blinded operation stays correct across repeated calls (fresh
    // blinder each time) and a clone.
    let sig = key.sign_pkcs1v15::<Sha256>(b"again").unwrap();
    assert_eq!(key.sign_pkcs1v15::<Sha256>(b"again").unwrap(), sig);
    assert_eq!(key.clone().sign_pkcs1v15::<Sha256>(b"again").unwrap(), sig);
}

/// A three-prime key serializes as `version = 1` with `otherPrimeInfos`
/// and parses back - through PKCS#1 and PKCS#8 - to a key that carries
/// the extra prime, re-encodes byte-identically and signs identically.
#[test]
fn three_prime_pkcs1_and_pkcs8_roundtrip() {
    use crate::der::{Reader, tag};
    let c = three_prime_components(b"rsa-three-prime-der");
    let key = three_prime_key(&c);
    let der = key.to_pkcs1_der();
    let body = Reader::new(&der).read_tlv(tag::SEQUENCE).unwrap();
    assert_eq!(&body[..3], &[0x02, 0x01, 0x01], "version = 1 leads");
    // The emitted blob is the hand-built one with the RFC's `t₃`.
    let one = BoxedUint::from_u64(1);
    let d3 = c.d.reduce(&c.r.sub(&one));
    let t3 = inv_mod_boxed(&c.p.mul(&c.q), &c.r).unwrap();
    assert_eq!(der, pkcs1_blob(1, &c, &c.d, &[(&c.r, &d3, &t3)], false));

    let parsed = BoxedRsaPrivateKey::from_pkcs1_der(&der).unwrap();
    assert_eq!(parsed.num_primes(), 3);
    assert!(
        parsed
            .crt
            .as_deref()
            .is_some_and(|crt| crt.others.len() == 1)
    );
    assert_eq!(parsed.other_primes, vec![c.r.clone()]);
    assert_eq!(parsed.to_pkcs1_der(), der);
    assert_eq!(
        parsed.sign_pkcs1v15::<Sha256>(b"via der").unwrap(),
        key.sign_pkcs1v15::<Sha256>(b"via der").unwrap()
    );

    let pkcs8 = key.to_pkcs8_der();
    let parsed = BoxedRsaPrivateKey::from_pkcs8_der(&pkcs8).unwrap();
    assert_eq!(parsed.num_primes(), 3);
    assert_eq!(parsed.to_pkcs8_der(), pkcs8);
    let parsed = BoxedRsaPrivateKey::from_pkcs8_pem(&key.to_pkcs8_pem()).unwrap();
    assert_eq!(parsed.to_pkcs1_der(), der);
    let parsed = BoxedRsaPrivateKey::from_pkcs1_pem(&key.to_pkcs1_pem()).unwrap();
    assert_eq!(parsed.to_pkcs1_der(), der);

    // A two-prime key still serializes as version 0 without the field.
    let two = gen_small_key(b"rsa-two-prime-still-v0");
    let der = two.to_pkcs1_der();
    let body = Reader::new(&der).read_tlv(tag::SEQUENCE).unwrap();
    assert_eq!(&body[..3], &[0x02, 0x01, 0x00]);
    assert_eq!(two.num_primes(), 2);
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
    BoxedRsaPrivateKey::from_pkcs1_der(&good).expect("the honest blob parses");
    // The blob's own d₃ / t₃ are recomputed, not trusted: garbage there
    // still parses to a correct key.
    let garbage = pkcs1_blob(1, &c, &c.d, &[(&c.r, &two, &two)], false);
    let k = BoxedRsaPrivateKey::from_pkcs1_der(&garbage).unwrap();
    assert_eq!(k.to_pkcs1_der(), good);

    let cases: [(&str, Vec<u8>); 6] = [
        (
            "version 0 with otherPrimeInfos",
            pkcs1_blob(0, &c, &c.d, &[(&c.r, &d3, &t3)], false),
        ),
        (
            "version 1 without otherPrimeInfos",
            pkcs1_blob(1, &c, &c.d, &[], false),
        ),
        (
            "version 1 with empty otherPrimeInfos",
            pkcs1_blob(1, &c, &c.d, &[], true),
        ),
        (
            "r does not divide n",
            pkcs1_blob(1, &c, &c.d, &[(&c.r.add(&two), &d3, &t3)], false),
        ),
        (
            "d inconsistent mod r − 1",
            pkcs1_blob(1, &c, &c.d.sub(&two), &[(&c.r, &d3, &t3)], false),
        ),
        (
            "nine primes",
            pkcs1_blob(1, &c, &c.d, &[(&c.r, &d3, &t3); 7], false),
        ),
    ];
    for (why, blob) in &cases {
        // The version / `otherPrimeInfos` disagreements surface as DER
        // structure errors, the semantic checks as `Malformed`.
        assert!(
            BoxedRsaPrivateKey::from_pkcs1_der(blob).is_err(),
            "{why} must be rejected"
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
    assert!(BoxedRsaPrivateKey::from_pkcs1_der(&blob).is_err());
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
    let mut key = three_prime_key(&c);
    let sig_good = key.sign_pkcs1v15::<Sha256>(b"fault me").unwrap();
    let crt = key.crt.as_deref_mut().expect("CRT params present");
    crt.others[0].d = BoxedUint::from_u64(0x1337);
    let sig = key.sign_pkcs1v15::<Sha256>(b"fault me").unwrap();
    assert_eq!(sig, sig_good);
    key.public_key()
        .verify_pkcs1v15::<Sha256>(b"fault me", &sig)
        .unwrap();
    // The raw faulty CRT output really is wrong (so the check did work).
    let x = BoxedUint::from_u64(0xabcdef);
    let salt = [0u8; 16];
    let faulty = raw_private_crt_blinded(&key, key.crt.as_deref().unwrap(), 0, &salt, &x).unwrap();
    assert_ne!(faulty, key.public.mont.pow(&x, SecretExponent(&c.d)));
    assert_eq!(
        raw_private_checked_boxed(&key, &x, &[0; 16]).unwrap(),
        key.public.mont.pow(&x, SecretExponent(&c.d))
    );
}

// ---- raw private / public primitive, any-size keygen, from_crt_components ----

/// The eight RFC 8017 components of a key, as `from_crt_components`
/// takes them.
fn crt_parts(key: &BoxedRsaPrivateKey) -> [BoxedUint; 8] {
    let (dp, dq, qinv) = crt_params(key).expect("CRT params present");
    let (p, q) = key.primes().expect("primes present");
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

fn from_parts(parts: [BoxedUint; 8]) -> Result<BoxedRsaPrivateKey, Error> {
    let [n, e, d, p, q, dp, dq, qinv] = parts;
    BoxedRsaPrivateKey::from_crt_components(n, e, d, p, q, dp, dq, qinv)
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
        let (p, q) = key.primes().unwrap();
        assert_eq!(p.bit_len(), bits.div_ceil(2), "p size at {bits}");
        assert_eq!(q.bit_len(), bits / 2, "q size at {bits}");
        assert!(is_prime_boxed(p, &mut rng, 20));
        assert!(is_prime_boxed(q, &mut rng, 20));

        let pk = key.public_key();
        let m = [0x5au8; 20];
        let c = raw_public(pk, &m).unwrap();
        assert_eq!(c.len(), bits.div_ceil(8));
        let back = raw_private(&key, &c).unwrap();
        assert_eq!(&back[back.len() - m.len()..], &m);
        assert!(back[..back.len() - m.len()].iter().all(|&b| b == 0));
        // SHA-256 DigestInfo is 51 octets, so PKCS#1 v1.5 needs k ≥ 62.
        if bits >= 512 {
            let sig = key.sign_pkcs1v15::<Sha256>(b"odd size").unwrap();
            pk.verify_pkcs1v15::<Sha256>(b"odd size", &sig).unwrap();
        }

        let rebuilt = from_parts(crt_parts(&key)).expect("own parts must rebuild");
        assert_eq!(raw_private(&rebuilt, &c).unwrap(), back);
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
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    m[0] = 0x01; // below n
    let c = raw_public(pk, &m).unwrap();
    assert_eq!(raw_private(&key, &c).unwrap(), m);
    // Raw "private encryption" (the signing primitive) the other way.
    let s = raw_private(&key, &m).unwrap();
    assert_eq!(s.len(), k);
    assert_eq!(raw_public(pk, &s).unwrap(), m);
    // Matches the plain full-width exponentiation.
    let expect = key
        .public
        .mont
        .pow(&BoxedUint::from_be_bytes(&m), SecretExponent(&key.d))
        .to_be_bytes(k);
    assert_eq!(s, expect);
    // Repeated calls (fresh blinders) agree.
    assert_eq!(raw_private(&key, &m).unwrap(), s);

    // Short input is a left-padded integer; zero maps to zero.
    let short = raw_private(&key, &[0x02]).unwrap();
    let mut padded = vec![0u8; k];
    padded[k - 1] = 0x02;
    assert_eq!(short, raw_private(&key, &padded).unwrap());
    assert_eq!(raw_private(&key, &[]).unwrap(), vec![0u8; k]);
    assert_eq!(raw_public(pk, &[0, 0]).unwrap(), vec![0u8; k]);

    // Out of range: n itself, n − 1 is the largest accepted value.
    let n_be = key.public.n.to_be_bytes(k);
    assert_eq!(raw_private(&key, &n_be), Err(Error::MessageTooLong));
    assert_eq!(raw_public(pk, &n_be), Err(Error::MessageTooLong));
    assert_eq!(
        raw_private(&key, &vec![0xff; k]),
        Err(Error::MessageTooLong)
    );
    let n_minus_1 = key.public.n.sub(&BoxedUint::from_u64(1)).to_be_bytes(k);
    let r = raw_private(&key, &n_minus_1).unwrap();
    assert_eq!(raw_public(pk, &r).unwrap(), n_minus_1);
    // Wider than the modulus, even with a leading zero.
    let mut wide = vec![0u8; k + 1];
    wide[k] = 1;
    assert_eq!(raw_private(&key, &wide), Err(Error::InvalidLength));
    assert_eq!(raw_public(pk, &wide), Err(Error::InvalidLength));
}

/// A key without primes still serves `raw_private` (plain ladder), and
/// a key whose `d` fails the fault check on both paths reports
/// `InvalidKey` rather than releasing a value.
#[test]
fn raw_private_without_primes_and_on_fault() {
    let good = rsa_test_key_a();
    let m = [0x42u8; 64];
    let s = raw_private(&good, &m).unwrap();
    assert_eq!(raw_private(&boxed_priv(), &m).unwrap(), s);

    let broken = BoxedRsaPrivateKey::from_components_with_primes(
        good.public.n.clone(),
        good.public.e.clone(),
        good.d.sub(&BoxedUint::from_u64(2)),
        good.p.clone(),
        good.q.clone(),
    );
    assert_eq!(raw_private(&broken, &m), Err(Error::InvalidKey));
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
        ("e ≥ n", with(1, n.add(&two)), Error::Exponent),
        // d
        ("d = 0", with(2, BoxedUint::zero(1)), Error::InvalidKey),
        ("d ≥ n", with(2, n.add(&one)), Error::InvalidKey),
        ("d not e⁻¹", with(2, d.sub(&two)), Error::InvalidKey),
        // p, q
        ("p = 1", with(3, one.clone()), Error::InvalidKey),
        ("p even", with(3, p.add(&one)), Error::InvalidKey),
        (
            "p from another key",
            with(3, other.p.clone()),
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
        raw_private(&k2, &[7; 32]).unwrap(),
        raw_private(&key, &[7; 32]).unwrap()
    );
    // The good parts themselves pass (so each case above failed for its
    // own reason).
    from_parts(good).unwrap();
}
/// A 512-bit key generated by OpenSSL 3.5 (`genpkey -algorithm RSA
/// -pkeyopt rsa_keygen_bits:512`) in its PKCS#8, PKCS#1 and SPKI forms.
const RSA512_PKCS8: &str = "-----BEGIN PRIVATE KEY-----
MIIBUwIBADANBgkqhkiG9w0BAQEFAASCAT0wggE5AgEAAkEAp5m74bV6vpYubUNe
51fjdq4rfqlSFvOy0cmuR6+ZqmxRwjXNbFgof/kLhUpFPv5OTg/VxVMfwaY64lB1
cAw/qwIDAQABAkBlzNQ5CaFPqCr1BQndHR41lR8oJTKObGG+WXE5a6i7wWm6QZPH
s/Uo3qNFUcW9eX1Winm34iD8NLmtnuoVQPoZAiEA1bdM7wI4qqlLHv+AzJWMHnqj
PmB76h0wEECUzMs3c0cCIQDIwq/toOkf4Dy5WebAXcVIikW9Z8l8j8mmAkPycf5a
fQIgcLGNceLb+rH2mMvmIPsivdexSO0bqmHlvEwxqqPmA3UCIH/+l9mBqH+5IB3v
8k0cu6XW+kWagPwYVDCx6w4MnWSlAiAUKvxa3NXxkGZa2bLgm93kKehpLx72n2H0
tpN+A9zZgw==
-----END PRIVATE KEY-----
";
const RSA512_PKCS1: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIBOQIBAAJBAKeZu+G1er6WLm1DXudX43auK36pUhbzstHJrkevmapsUcI1zWxY
KH/5C4VKRT7+Tk4P1cVTH8GmOuJQdXAMP6sCAwEAAQJAZczUOQmhT6gq9QUJ3R0e
NZUfKCUyjmxhvllxOWuou8FpukGTx7P1KN6jRVHFvXl9Vop5t+Ig/DS5rZ7qFUD6
GQIhANW3TO8COKqpSx7/gMyVjB56oz5ge+odMBBAlMzLN3NHAiEAyMKv7aDpH+A8
uVnmwF3FSIpFvWfJfI/JpgJD8nH+Wn0CIHCxjXHi2/qx9pjL5iD7Ir3XsUjtG6ph
5bxMMaqj5gN1AiB//pfZgah/uSAd7/JNHLul1vpFmoD8GFQwsesODJ1kpQIgFCr8
WtzV8ZBmWtmy4Jvd5CnoaS8e9p9h9LaTfgPc2YM=
-----END RSA PRIVATE KEY-----
";
const RSA512_SPKI: &str = "-----BEGIN PUBLIC KEY-----
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKeZu+G1er6WLm1DXudX43auK36pUhbz
stHJrkevmapsUcI1zWxYKH/5C4VKRT7+Tk4P1cVTH8GmOuJQdXAMP6sCAwEAAQ==
-----END PUBLIC KEY-----
";

/// The default parsers keep the 1024-bit floor; under
/// [`RsaPolicy::LEGACY`] they load the 512-bit OpenSSL key, and it
/// interoperates: OpenSSL's
/// `dgst -sha256 -sign` signature over `"hello"` verifies, and our
/// (deterministic) PKCS#1 v1.5 signature is byte-identical to it.
#[test]
fn insecure_parsers_accept_512_bit_openssl_key() {
    use crate::keys::AnyPublicKey;
    use straumr_test_support::from_hex_vec;
    let ossl_sig = from_hex_vec(
        "1ff21365a01c26137e0cc3c1299614ffa8a4aa1bbd77283e26f88be4cfae3764\
             81c57ea06e7009341eb603ea9d16abe59850fce9cdf1f8fa9d7087d82d92d86a",
    );

    assert_eq!(
        BoxedRsaPrivateKey::from_pkcs8_pem(RSA512_PKCS8).err(),
        Some(Error::ModulusBits {
            bits: 512,
            policy: RsaPolicy::DEFAULT
        })
    );
    assert_eq!(
        BoxedRsaPrivateKey::from_pkcs1_pem(RSA512_PKCS1).err(),
        Some(Error::ModulusBits {
            bits: 512,
            policy: RsaPolicy::DEFAULT
        })
    );
    assert!(AnyPublicKey::from_spki_pem(RSA512_SPKI).is_err());

    let legacy = &RsaPolicy::LEGACY;
    let sk8 = BoxedRsaPrivateKey::from_pkcs8_pem_with_policy(RSA512_PKCS8, legacy).unwrap();
    let sk1 = BoxedRsaPrivateKey::from_pkcs1_pem_with_policy(RSA512_PKCS1, legacy).unwrap();
    let any = AnyPublicKey::from_spki_pem_with_rsa_policy(RSA512_SPKI, legacy).unwrap();
    assert_eq!(any.to_spki_pem(), RSA512_SPKI);
    let AnyPublicKey::Rsa(pk) = any else {
        panic!("expected an rsaEncryption key");
    };
    assert_eq!(pk.modulus().bit_len(), 512);
    assert!(bool::from(sk8.modulus().ct_eq(pk.modulus())));
    assert!(bool::from(sk1.modulus().ct_eq(pk.modulus())));
    assert_eq!(sk1.to_pkcs1_pem(), RSA512_PKCS1);
    assert_eq!(sk8.to_pkcs8_pem(), RSA512_PKCS8);

    pk.verify_pkcs1v15::<Sha256>(b"hello", &ossl_sig).unwrap();
    assert_eq!(sk8.sign_pkcs1v15::<Sha256>(b"hello").unwrap(), ossl_sig);
    assert!(pk.verify_pkcs1v15::<Sha256>(b"hellO", &ossl_sig).is_err());

    // The DER entry points and the raw-component constructor agree.
    let pk2 = BoxedRsaPublicKey::from_pkcs1_der_with_policy(&pk.to_pkcs1_der(), legacy).unwrap();
    assert!(BoxedRsaPublicKey::from_pkcs1_der(&pk.to_pkcs1_der()).is_err());
    BoxedRsaPublicKey::from_pkcs1_der_with_policy(&pk.to_pkcs1_der(), legacy).unwrap();
    assert!(BoxedRsaPrivateKey::from_pkcs8_der(&sk8.to_pkcs8_der()).is_err());
    BoxedRsaPrivateKey::from_pkcs8_der_with_policy(&sk8.to_pkcs8_der(), legacy).unwrap();
    assert!(BoxedRsaPrivateKey::from_pkcs1_der(&sk8.to_pkcs1_der()).is_err());
    BoxedRsaPrivateKey::from_pkcs1_der_with_policy(&sk8.to_pkcs1_der(), legacy).unwrap();
    assert_eq!(
        BoxedRsaPublicKey::try_new(pk2.modulus().clone(), pk2.exponent().clone()).err(),
        Some(Error::ModulusBits {
            bits: 512,
            policy: RsaPolicy::DEFAULT
        })
    );
    BoxedRsaPublicKey::try_new_with_policy(pk2.modulus().clone(), pk2.exponent().clone(), legacy)
        .unwrap();
}

/// The policy bounds move together and nothing else: a 3-prime key
/// parses under the default but not under `max_primes = 2`, and an
/// exponent cap below 17 bits refuses `e = 65537`.
#[test]
fn policy_bounds_primes_and_exponent() {
    let tp = three_prime_components(b"policy-bounds");
    let der = BoxedRsaPrivateKey::from_components_with_other_primes(
        tp.n.clone(),
        tp.e.clone(),
        tp.d.clone(),
        tp.p.clone(),
        tp.q.clone(),
        alloc::vec![tp.r.clone()],
    )
    .to_pkcs1_der();
    BoxedRsaPrivateKey::from_pkcs1_der(&der).unwrap();
    let two = RsaPolicy {
        max_primes: 2,
        ..RsaPolicy::DEFAULT
    };
    assert!(BoxedRsaPrivateKey::from_pkcs1_der_with_policy(&der, &two).is_err());
    let pk = rsa_test_key_a().public_key().clone();
    let narrow = RsaPolicy {
        max_exponent_bits: 16,
        ..RsaPolicy::DEFAULT
    };
    assert!(BoxedRsaPublicKey::from_pkcs1_der_with_policy(&pk.to_pkcs1_der(), &narrow).is_err());
    assert!(matches!(
        BoxedRsaPrivateKey::from_pkcs1_der_with_policy(&der, &narrow),
        Err(Error::Exponent)
    ));
    BoxedRsaPublicKey::from_pkcs1_der(&pk.to_pkcs1_der()).unwrap();
}

/// The legacy floor is 256 bits (the floor of the fixtures): a generated
/// 256-bit key round-trips under [`RsaPolicy::LEGACY`], anything
/// shorter is refused, and the other public-key checks still apply.
#[test]
fn legacy_floor_is_256_bits() {
    use crate::keys::AnyPublicKey;
    let legacy = &RsaPolicy::LEGACY;
    let mut rng = crate::test_util::drbg(b"insecure-floor", b"nonce");
    let sk = crate::rsa::fixtures::try_generate(256, BoxedUint::from_u64(65537), &mut rng).unwrap();
    let back = BoxedRsaPrivateKey::from_pkcs1_der_with_policy(&sk.to_pkcs1_der(), legacy).unwrap();
    assert!(bool::from(back.modulus().ct_eq(sk.modulus())));
    let spki = AnyPublicKey::Rsa(sk.public_key().clone()).to_spki_der();
    AnyPublicKey::from_spki_der_with_rsa_policy(&spki, legacy).unwrap();
    assert_eq!(RsaPolicy::LEGACY.min_bits, MIN_RSA_KEYGEN_BITS);

    // A 255-bit odd modulus is below the floor.
    let mut nb = [0u8; 32];
    nb[0] = 0x40;
    nb[31] = 1;
    let n = BoxedUint::from_be_bytes(&nb);
    assert_eq!(n.bit_len(), 255);
    assert_eq!(
        BoxedRsaPublicKey::try_new_with_policy(n, BoxedUint::from_u64(65537), legacy).err(),
        Some(Error::ModulusBits {
            bits: 255,
            policy: *legacy
        })
    );
    // An even exponent is still refused.
    let pk = sk.public_key();
    assert_eq!(
        BoxedRsaPublicKey::try_new_with_policy(
            pk.modulus().clone(),
            BoxedUint::from_u64(4),
            legacy
        )
        .err(),
        Some(Error::Exponent)
    );
}

/// The cached-blinding CRT path through several refresh cycles: PKCS#1
/// v1.5 signatures are deterministic, so every one must equal the
/// first (whatever blinder it ran under), and the cache must actually
/// be in use (its counter moves) - then a busy cache must fall back to
/// the stateless path with the same result, and a clone must start
/// empty.
#[test]
fn cached_blinding_through_refreshes() {
    use crate::rsa::private_op::REFRESH_INTERVAL;
    let key = gen_small_key(b"blinding-cache");
    assert!(!key.blind_cache.allocated());
    let pk = key.public_key();
    let sig0 = key.sign_pkcs1v15::<Sha256>(b"cache").unwrap();
    pk.verify_pkcs1v15::<Sha256>(b"cache", &sig0).unwrap();
    assert!(key.blind_cache.allocated());
    assert_eq!(key.blind_cache.uses_left(), REFRESH_INTERVAL - 1);
    for i in 0..2 * REFRESH_INTERVAL + 5 {
        let sig = key.sign_pkcs1v15::<Sha256>(b"cache").unwrap();
        assert_eq!(sig, sig0, "signature {i}");
    }
    let left = key.blind_cache.uses_left();
    assert!(left > 0 && left < REFRESH_INTERVAL);

    let guard = key.blind_cache.try_lock().expect("cache available");
    assert_eq!(key.sign_pkcs1v15::<Sha256>(b"cache").unwrap(), sig0);
    assert_eq!(key.blind_cache.uses_left(), left, "busy cache untouched");
    drop(guard);

    let clone = key.clone();
    let refresh = std::panic::catch_unwind(|| {
        clone
            .blind_cache
            .take(&clone.public.mont, 0, || panic!("refresh"));
    });
    assert!(refresh.is_err());
    assert!(!clone.blind_cache.allocated());
    assert!(clone.blind_cache.try_lock().is_some());
    assert_eq!(clone.blind_cache.uses_left(), 0);
    assert_eq!(clone.sign_pkcs1v15::<Sha256>(b"cache").unwrap(), sig0);
}

/// Every pair the cache hands out is a valid blinding pair:
/// `A = rᵉ`, `B = r⁻¹`, so `A·Bᵉ ≡ 1 (mod n)`, for every walk index and
/// across a refresh; and consecutive pairs differ.
#[test]
fn cached_blinding_pairs_are_consistent() {
    use crate::rsa::private_op::REFRESH_INTERVAL;
    let key = gen_small_key(b"blinding-pairs");
    let crt = key.crt.as_deref().unwrap();
    let mont = &key.public.mont;
    let c = BoxedUint::from_u64(12345);
    let mut prev: Option<BoxedUint> = None;
    for i in 0..REFRESH_INTERVAL as usize + 20 {
        let salt = [i as u8; 16];
        let (a, b) = key
            .blind_cache
            .take(mont, i % 16, || {
                fresh_blinding_base(&key, crt, i as u32, &salt, &c)
            })
            .unwrap();
        let (a, b) = (mont.from_mont(&a), mont.from_mont(&b));
        let check = mont.mul_mod(&a, &mont.pow_public(&b, PublicExponent(&key.public.e)));
        assert!(
            check.ct_eq(&BoxedUint::from_u64(1)).declassify(),
            "pair {i}"
        );
        assert!(prev.as_ref() != Some(&a), "pair {i} repeats");
        prev = Some(a);
    }
}

/// Raw private / public round trips (both directions) at modulus sizes
/// that land on and off the limb and 52-bit-digit boundaries of the
/// exponentiation kernels, under the cached-blinding CRT path.
#[test]
fn raw_round_trips_across_sizes() {
    for bits in [512usize, 768, 1024, 1031, 1536, 2048, 2049] {
        let mut rng = crate::test_util::drbg(b"sizes", &bits.to_be_bytes());
        let key =
            crate::rsa::fixtures::try_generate(bits, BoxedUint::from_u64(65537), &mut rng).unwrap();
        let pk = key.public_key();
        let k = key.public.k;
        for j in 0..3u8 {
            let mut msg = vec![0u8; k];
            for (i, b) in msg.iter_mut().enumerate().skip(1) {
                *b = (i as u8).wrapping_mul(31).wrapping_add(j);
            }
            let c = raw_public(pk, &msg).unwrap();
            assert_eq!(raw_private(&key, &c).unwrap(), msg, "bits={bits} j={j}");
            let s = raw_private(&key, &msg).unwrap();
            assert_eq!(raw_public(pk, &s).unwrap(), msg, "bits={bits} j={j}");
        }
    }
}

/// A salt that the caller names is public. If the blinding came from there too,
/// two copies of a key would repeat each other.
#[test]
fn a_named_pss_salt_does_not_name_the_blinding() {
    let key = rsa_test_key_a();
    let [first, second] = crate::rsa::assert_fresh_blinding(&key, |key| {
        PssSpec::<Mgf1Scheme<Sha256>>::sign_with_salt(key, b"tbs", &[7; 32]).unwrap()
    });
    assert_eq!(first, second);
    PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
        .verify(key.public_key(), b"tbs", &first)
        .unwrap();
}

/// What a private operation makes with a wrong exponent stays inside, also
/// where there are no primes to blind or compute with. In every padding.
#[test]
fn a_key_without_primes_and_a_wrong_exponent_signs_nothing() {
    use crate::hash::{Sha384, Sha512};
    let good = rsa_test_key_a();
    let wrong = BoxedRsaPrivateKey::from_components(
        good.public.n.clone(),
        good.public.e.clone(),
        BoxedUint::from_u64(12345),
    );
    assert!(wrong.crt.is_none());
    let mut rng = crate::test_util::drbg(b"wrong", b"n");
    macro_rules! pss {
        ($($hash:ty),+) => {$(
            let spec = PssSpec::<Mgf1Scheme<$hash>>::new(PssSalt::Digest);
            assert_eq!(spec.sign(&wrong, b"m", &mut rng), Err(Error::InvalidKey));
            spec.sign(&good, b"m", &mut rng).unwrap();
        )+};
    }
    pss!(Sha256, Sha384, Sha512);
    assert_eq!(
        wrong.sign_pkcs1v15_with_rng::<Sha256, _>(b"m", &mut rng),
        Err(Error::InvalidKey)
    );
    good.sign_pkcs1v15_with_rng::<Sha256, _>(b"m", &mut rng)
        .unwrap();
}

/// A reader does not test the factors for being prime. The key it lets through
/// has all its parts, and neither path makes a signature with them.
#[test]
fn a_composite_factor_signs_nothing() {
    let key = crate::test_util::rsa_key_with_a_composite_factor();
    assert!(key.crt.is_some());
    assert_eq!(key.sign_pkcs1v15::<Sha256>(b"m"), Err(Error::InvalidKey));
    let plain = BoxedRsaPrivateKey::from_components(
        key.public.n.clone(),
        key.public.e.clone(),
        key.d.clone(),
    );
    assert_eq!(plain.sign_pkcs1v15::<Sha256>(b"m"), Err(Error::InvalidKey));
}

/// Primes that do not factor `n` undo the blinding wrongly on both paths.
#[test]
fn primes_of_another_modulus_sign_nothing() {
    let (good, other) = (rsa_test_key_a(), crate::test_util::rsa_test_key_b());
    let key = BoxedRsaPrivateKey::from_components_with_primes(
        good.public.n.clone(),
        good.public.e.clone(),
        good.d.clone(),
        other.p.clone(),
        other.q.clone(),
    );
    assert!(key.crt.is_some());
    assert_eq!(key.sign_pkcs1v15::<Sha256>(b"m"), Err(Error::InvalidKey));
}

/// With 1025 bits the encoded message has one octet less than the modulus. What
/// the signature leaves in that octet has to be zero.
#[test]
fn pss_refuses_a_value_above_the_encoded_message() {
    let mut rng = crate::test_util::drbg(b"pss-1025", b"nonce");
    let key =
        crate::rsa::fixtures::try_generate(1025, BoxedUint::from_u64(65537), &mut rng).unwrap();
    let pk = key.public_key();
    let spec = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest);
    // At least one encoding in eight stays below the modulus with the bit added.
    let verdict = (0..256).find_map(|_| {
        let sig = spec.sign(&key, b"m", &mut rng).unwrap();
        spec.verify(pk, b"m", &sig).unwrap();
        let mut em = raw_public(pk, &sig).unwrap();
        assert_eq!((em.len(), em[0]), (129, 0));
        em[0] = 1;
        let sig = raw_private(&key, &em).ok()?;
        Some(spec.verify(pk, b"m", &sig))
    });
    assert_eq!(verdict, Some(Err(Error::Verification)));
}

/// Concurrent signing with one key: threads race for the blinding
/// cache, the losers take the stateless path, and every signature is
/// still the deterministic PKCS#1 v1.5 one.
#[test]
fn concurrent_signing_with_shared_cache() {
    let key = std::sync::Arc::new(gen_small_key(b"blinding-threads"));
    let sig0 = key.sign_pkcs1v15::<Sha256>(b"threads").unwrap();
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let key = std::sync::Arc::<_>::clone(&key);
            let sig0 = sig0.clone();
            std::thread::spawn(move || {
                for _ in 0..40 {
                    assert_eq!(key.sign_pkcs1v15::<Sha256>(b"threads").unwrap(), sig0);
                }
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
    let plain = boxed_priv();
    let c = BoxedUint::from_be_bytes(b"some-message-bytes-for-the-rsa-private-op-1234567");
    let expected = raw_private_checked_boxed(&plain, &c, &[0; 16]).unwrap();
    for k in [&key, &key.clone()] {
        for salt in [[0; 16], [7; 16]] {
            assert_eq!(raw_private_checked_boxed(k, &c, &salt).unwrap(), expected);
        }
    }
    let small = BoxedUint::from_u64(5);
    assert_eq!(
        raw_private_checked_boxed(&key, &key.public.n.add(&small), &[7; 16]).unwrap(),
        raw_private_checked_boxed(&key, &small, &[7; 16]).unwrap()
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
    let m = BoxedUint::from_u64(0x0123_4567_89ab_cdef).to_be_bytes(256);
    let c = raw_public(key.public_key(), &m).unwrap();
    assert_ne!(c, m);
    assert_eq!(raw_private(&key, &c).unwrap(), m);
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

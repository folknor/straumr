use super::*;
#[test]
fn fixture_signs_and_exports() {
    let mut r = crate::test_util::drbg(b"boxed-keygen", b"nonce");
    let key =
        crate::rsa::fixtures::generate_fixture(1024, BoxedUint::from_u64(65537), &mut r).unwrap();
    assert_eq!(key.modulus().bit_len(), 1024);

    let sig = key.sign_pkcs1v15::<Sha256>(b"runtime keygen").unwrap();
    let pk = key.public_key();
    pk.verify_pkcs1v15::<Sha256>(b"runtime keygen", crate::signature::Signature(&sig))
        .unwrap();
    assert!(
        pk.verify_pkcs1v15::<Sha256>(b"other", crate::signature::Signature(&sig))
            .is_err()
    );

    // PKCS#1 export (with CRT params) round-trips through the parser.
    let parsed = RsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let sig2 = parsed.sign_pkcs1v15::<Sha256>(b"via der").unwrap();
    pk.verify_pkcs1v15::<Sha256>(b"via der", crate::signature::Signature(&sig2))
        .unwrap();
}

/// An even public exponent can never be coprime to φ(n), so
/// `generate_fixture` must refuse it up front instead of looping forever.
#[test]
fn fixture_generator_rejects_even_exponent() {
    let mut r = crate::test_util::drbg(b"boxed-keygen-bad-e", b"nonce");
    assert_eq!(
        crate::rsa::fixtures::generate_fixture(1024, BoxedUint::from_u64(2), &mut r).err(),
        Some(crate::rsa::GenerationError::InvalidExponent)
    );
}

/// `e = 1` gives `d = 1` (the identity map); refused.
#[test]
fn fixture_generator_rejects_unit_exponent() {
    let mut r = crate::test_util::drbg(b"boxed-keygen-bad-e", b"nonce");
    assert_eq!(
        crate::rsa::fixtures::generate_fixture(1024, BoxedUint::from_u64(1), &mut r).err(),
        Some(crate::rsa::GenerationError::InvalidExponent)
    );
}

/// `bits = 2` used to underflow inside the prime generator.
#[test]
fn fixture_generator_rejects_tiny_modulus() {
    let mut r = crate::test_util::drbg(b"boxed-keygen-bad-bits", b"nonce");
    assert_eq!(
        crate::rsa::fixtures::generate_fixture(2, BoxedUint::from_u64(65537), &mut r).err(),
        Some(crate::rsa::GenerationError::ModulusBits {
            bits: 2,
            allowed: ModulusSizes::SUPPORTED
        })
    );
}

/// Key generation at odd and sub-512-bit sizes: the modulus has exactly
/// the requested bit length, the primes split it as ⌈bits/2⌉ + ⌊bits/2⌋,
/// the key works (raw round trip and PKCS#1 v1.5 where it fits), and its
/// own parts rebuild it through the checked constructor.
#[test]
fn fixture_generator_accepts_odd_and_small_sizes() {
    for size in [256u32, 384, 511, 513, 1023, 1025] {
        let bits = size as usize;
        let mut rng = crate::test_util::drbg(b"rsa-odd-keygen", &bits.to_be_bytes());
        let key =
            crate::rsa::fixtures::generate_fixture(size, BoxedUint::from_u64(65537), &mut rng)
                .unwrap();
        assert_eq!(key.modulus().bit_len(), bits, "modulus size at {bits}");
        assert_eq!(key.public_key().modulus_bits(), size);
        let (p, q) = key.first_pair();
        let (p, q) = (p.arithmetic(), q.arithmetic());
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
            pk.verify_pkcs1v15::<Sha256>(b"odd size", crate::signature::Signature(&sig))
                .unwrap();
        }

        let rebuilt = from_parts(crt_parts(&key)).expect("own parts must rebuild");
        let encoded = key.to_pkcs1_der();
        let parsed =
            RsaPrivateKey::from_pkcs1_der_with_sizes(&encoded, ModulusSizes::SUPPORTED).unwrap();
        assert_eq!(parsed.modulus(), rebuilt.modulus());
        if bits < 1024 {
            assert!(RsaPrivateKey::from_pkcs1_der(&encoded).is_err());
        }
        assert_eq!(raw_private(&[0x5a; 16], &rebuilt, &c).unwrap(), back);
    }
}

/// Identical DRBG seeds reproduce the same fixture.
#[test]
fn fixture_generator_is_reproducible_and_rejects_out_of_range() {
    let e = BoxedUint::from_u64(65537);
    let mut r1 = crate::test_util::drbg(b"rsa-try-keygen", b"nonce");
    let mut r2 = crate::test_util::drbg(b"rsa-try-keygen", b"nonce");
    let a = crate::rsa::fixtures::generate_fixture(1024, e.clone(), &mut r1).unwrap();
    let b = crate::rsa::fixtures::generate_fixture(1024, e.clone(), &mut r2).unwrap();
    assert_eq!(a.modulus(), b.modulus());
    assert_eq!(
        a.private_exponent().arithmetic(),
        b.private_exponent().arithmetic()
    );

    let mut r = crate::test_util::drbg(b"rsa-try-keygen-bad", b"nonce");
    for bits in [0, 2, 255, ModulusSizes::SUPPORTED.max() + 1] {
        assert_eq!(
            crate::rsa::fixtures::generate_fixture(bits, e.clone(), &mut r).err(),
            Some(crate::rsa::GenerationError::ModulusBits {
                bits,
                allowed: ModulusSizes::SUPPORTED
            }),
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
            crate::rsa::fixtures::generate_fixture(bits, bad, &mut r).err(),
            Some(crate::rsa::GenerationError::InvalidExponent),
        );
    }
    // A 256-bit `e` is fine once the modulus is 257 bits or more.
    let key = crate::rsa::fixtures::generate_fixture(257, e_255, &mut r).unwrap();
    assert_eq!(key.modulus().bit_len(), 257);
}

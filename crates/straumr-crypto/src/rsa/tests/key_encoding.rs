use super::*;

#[test]
fn public_key_from_pkcs1_der() {
    let key = rsa_test_key_a();
    let der = key.public_key().to_pkcs1_der();
    let public = RsaPublicKey::from_pkcs1_der(&der).unwrap();
    assert_eq!(public.modulus().bit_len(), 2048);

    let sig = key.sign_pkcs1v15::<Sha256>(b"via der").unwrap();
    public
        .verify_pkcs1v15::<Sha256>(b"via der", crate::signature::Signature(&sig))
        .unwrap();
}

/// A 32768-bit SPKI/PKCS#1 modulus must be rejected at parse time so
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
    assert!(RsaPublicKey::from_pkcs1_der(&der).is_err());
}

/// Big-endian bytes of a test-key component, for hand-built
/// PKCS#1 blobs.
fn be32(u: &BoxedUint) -> Vec<u8> {
    let mut b = vec![0u8; 256];
    u.write_be_bytes(&mut b).unwrap();
    b
}

/// An SPKI whose public exponent is wider than 256 bits (here
/// 2000 bits, still `< n`) must be rejected on every parse path - the
/// public op would otherwise cost ~2000 squarings per verification.
#[test]
fn rejects_public_exponent_above_256_bits() {
    let (_, public) = test_key_pair();
    let n = public.modulus().clone();
    // 2000-bit odd e: 250 bytes, top bit set, low bit set.
    let mut e_bytes = vec![0u8; 250];
    e_bytes[0] = 0x80;
    e_bytes[249] = 0x01;
    let big_e = BoxedUint::from_be_bytes(&e_bytes);
    assert_eq!(big_e.bit_len(), 2000);
    assert!(big_e.lt(&n), "e must still be below n for this test");
    assert!(matches!(
        RsaPublicKey::try_new(n.clone(), big_e.clone()),
        Err(Error::ExponentBits {
            bits: 2000,
            max: 256
        })
    ));
    // No key has such an exponent, so both forms are written by hand. One bit too many is
    // refused too.
    let mut e257 = vec![0u8; 33];
    e257[0] = 1;
    e257[32] = 1;
    for (e, bits) in [(&e_bytes, 2000), (&e257, 257)] {
        use crate::der::{Parameters, algorithm_identifier, encode_bit_string, encode_integer};
        let refusal = Error::ExponentBits { bits, max: 256 };
        let n = n.minimal_be_bytes();
        let pkcs1 = crate::der::encode_sequence(&[encode_integer(&n), encode_integer(e)].concat());
        assert_eq!(RsaPublicKey::from_pkcs1_der(&pkcs1).err(), Some(refusal));
        let rsa = algorithm_identifier(crate::algorithm_oid::RSA_ENCRYPTION, Parameters::Null);
        let spki = crate::der::encode_sequence(&[rsa, encode_bit_string(&pkcs1)].concat());
        assert_eq!(
            crate::keys::AnyPublicKey::from_spki_der(&spki).err(),
            Some(refusal.into())
        );
        // It is the same for a private key, before its secret parts are read.
        let private = crate::der::encode_sequence(
            &[encode_integer(&[0]), encode_integer(&n), encode_integer(e)].concat(),
        );
        assert_eq!(RsaPrivateKey::from_pkcs1_der(&private).err(), Some(refusal));
    }
    // A 256-bit odd e is the boundary and still accepted.
    let mut e_bytes = vec![0u8; 32];
    e_bytes[0] = 0x80;
    e_bytes[31] = 0x01;
    let e256 = BoxedUint::from_be_bytes(&e_bytes);
    assert_eq!(e256.bit_len(), 256);
    let key = RsaPublicKey::try_new(n, e256).unwrap();
    let der = key.to_pkcs1_der();
    assert!(RsaPublicKey::from_pkcs1_der(&der).is_ok());
}

/// The PKCS#1 private-key parser must reject `d = 0` and
/// `d ≥ n`; the same blob with the genuine `d` parses.
#[test]
fn from_pkcs1_der_rejects_private_exponent_out_of_range() {
    use crate::der::{encode_integer, encode_sequence};
    let key = rsa_test_key_a();
    let (p, q) = key.first_pair();
    let (p, q) = (p.arithmetic(), q.arithmetic());
    let blob = |d: &[u8]| {
        encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be32(key.modulus())),
                encode_integer(&be32(key.exponent())),
                encode_integer(d),
                encode_integer(&be32(p)),
                encode_integer(&be32(q)),
                encode_integer(&be32(crate::rsa::fixtures::crt_params(&key).0)),
                encode_integer(&be32(crate::rsa::fixtures::crt_params(&key).1)),
                encode_integer(&be32(crate::rsa::fixtures::crt_params(&key).2)),
            ]
            .concat(),
        )
    };
    assert!(
        RsaPrivateKey::from_pkcs1_der(&blob(&be32(key.private_exponent().arithmetic()))).is_ok()
    );
    assert!(RsaPrivateKey::from_pkcs1_der(&blob(&[0])).is_err(), "d = 0");
    assert!(
        RsaPrivateKey::from_pkcs1_der(&blob(&be32(key.modulus()))).is_err(),
        "d = n"
    );
    // d = n + 1, encoded one byte wider.
    let np1 = BoxedUint::from_be_bytes(&be32(key.modulus()))
        .add(&BoxedUint::from_u64(1))
        .to_be_bytes(257)
        .unwrap();
    assert!(RsaPrivateKey::from_pkcs1_der(&blob(&np1)).is_err(), "d > n");
}

/// A PKCS#1 blob whose `d` does not invert `e` in the prime fields is
/// rejected at parse time (RFC 8017 §3.2) rather than producing a key
/// whose CRT halves disagree at signing time.
#[test]
fn from_pkcs1_der_rejects_inconsistent_private_exponent() {
    use crate::der::{encode_integer, encode_sequence};
    let key = rsa_test_key_a();
    let be = |v: &BoxedUint| v.minimal_be_bytes();
    let der = |d: &BoxedUint| {
        encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be(key.public.modulus())),
                encode_integer(&be(key.public.exponent())),
                encode_integer(&be(d)),
                encode_integer(&be(key.crt.p.value.arithmetic())),
                encode_integer(&be(key.crt.q.value.arithmetic())),
                encode_integer(&be(crate::rsa::fixtures::crt_params(&key).0)),
                encode_integer(&be(crate::rsa::fixtures::crt_params(&key).1)),
                encode_integer(&be(crate::rsa::fixtures::crt_params(&key).2)),
            ]
            .concat(),
        )
    };
    // The honest key round-trips...
    RsaPrivateKey::from_pkcs1_der(&der(key.d.arithmetic())).expect("valid key must parse");
    // ...a corrupted private exponent does not.
    assert!(
        RsaPrivateKey::from_pkcs1_der(&der(&key.d.arithmetic().sub(&BoxedUint::from_u64(2))))
            .is_err()
    );
}

// ---- SPKI / PKCS#8 round-trip and reject tests ----

#[test]
fn rsa_private_key_pkcs8_der_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-der");
    let der = sk.to_pkcs8_der();
    assert_eq!(der[0], 0x30);
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .read_der_as::<RsaPrivateKey>(&der)
        .unwrap();
    // PKCS#1 export is byte-deterministic for a given key, so the
    // round-tripped key re-serializes to the same PKCS#1 bytes.
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());

    // Functional: the round-tripped key still signs.
    let sig = parsed.sign_pkcs1v15::<Sha256>(b"via pkcs8").unwrap();
    sk.public_key()
        .verify_pkcs1v15::<Sha256>(b"via pkcs8", crate::signature::Signature(&sig))
        .unwrap();
}

#[test]
fn rsa_private_key_pkcs8_pem_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-pem");
    let pem = sk.to_pkcs8_pem();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(pem.trim_end().ends_with("-----END PRIVATE KEY-----"));
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .pem_format(crate::keys::PrivateFormat::Pkcs8)
        .read_pem_as::<RsaPrivateKey>(&pem)
        .unwrap();
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());
}

/// Full encrypted-PKCS#8 round trip on a real RSA key: encrypt to PEM
/// with PBES2 (AES-256-GCM + PBKDF2-HMAC-SHA256), parse back, and
/// verify the recovered key signs identically.
// PBES2 (the shrouded-key wrapper) lives in `kdf`.
#[test]
fn rsa_encrypted_pkcs8_pem_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-pem-enc");
    let mut rng = crate::test_util::drbg(b"pbes2-enc", b"nonce");
    let params = crate::keys::pbes2::Pbes2Params::new(
        crate::keys::pbes2::Prf::Sha256,
        10_000,
        crate::keys::pbes2::CipherChoice::Aes256Gcm,
        16,
    )
    .unwrap();
    let pem = sk
        .to_pkcs8_pem_encrypted(b"swordfish", &params, &mut rng)
        .unwrap();
    assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
    assert!(
        pem.trim_end()
            .ends_with("-----END ENCRYPTED PRIVATE KEY-----")
    );

    let parsed = crate::keys::PrivateKeyReadOptions::encrypted(b"swordfish")
        .read_pem_as::<RsaPrivateKey>(&pem)
        .unwrap();
    // PKCS#1 export is byte-deterministic, so the re-serialized keys
    // must match exactly.
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());

    assert!(matches!(
        crate::keys::PrivateKeyReadOptions::encrypted(b"wrong").read_pem_as::<RsaPrivateKey>(&pem),
        Err(crate::keys::PrivateKeyError::Decryption(
            crate::keys::pbes2::Error::Decryption
        ))
    ));

    // Functional: the round-tripped key still signs and verifies.
    let sig = parsed
        .sign_pkcs1v15::<Sha256>(b"via encrypted pkcs8")
        .unwrap();
    sk.public_key()
        .verify_pkcs1v15::<Sha256>(b"via encrypted pkcs8", crate::signature::Signature(&sig))
        .unwrap();
}

/// Same round trip via AES-256-CBC (PKCS#7 padded), the other PBES2
/// cipher we support.
#[test]
fn rsa_encrypted_pkcs8_der_roundtrip_cbc() {
    let sk = gen_small_key(b"rsa-pkcs8-der-cbc");
    let mut rng = crate::test_util::drbg(b"pbes2-cbc", b"nonce");
    let params = crate::keys::pbes2::Pbes2Params::new(
        crate::keys::pbes2::Prf::Sha512,
        10_000,
        crate::keys::pbes2::CipherChoice::Aes256Cbc,
        16,
    )
    .unwrap();
    let der = sk
        .to_pkcs8_der_encrypted(b"pass", &params, &mut rng)
        .unwrap();
    let parsed = crate::keys::PrivateKeyReadOptions::encrypted(b"pass")
        .read_der_as::<RsaPrivateKey>(&der)
        .unwrap();
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());
    use crate::keys::pbes2;
    assert_eq!(
        crate::keys::PrivateKeyReadOptions::encrypted(b"wrong")
            .read_der_as::<RsaPrivateKey>(&der)
            .err(),
        Some(crate::keys::PrivateKeyError::Decryption(
            pbes2::Error::Decryption
        ))
    );
    assert_eq!(
        crate::keys::PrivateKeyReadOptions::encrypted(b"pass")
            .read_der_as::<RsaPrivateKey>(&sk.to_pkcs8_der())
            .err(),
        Some(crate::keys::PrivateKeyError::EncryptionRequired)
    );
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
    assert!(RsaPrivateKey::from_pkcs1_der(&der).is_ok());
    for bad_version in [
        &[0x02u8, 0x01, 0x01][..], // version = 1 (multi-prime marker)
        &[0x02, 0x01, 0x02],       // undefined
        &[0x02, 0x02, 0x00, 0x00], // non-canonical encoding of 0
    ] {
        let patched = encode_sequence(&[bad_version, &body[3..]].concat());
        assert!(
            RsaPrivateKey::from_pkcs1_der(&patched).is_err(),
            "version {bad_version:02x?} must be rejected"
        );
    }
}

/// DER and component import reject degenerate public exponents alike.
#[test]
fn from_pkcs1_der_rejects_even_exponent() {
    use crate::der::{encode_integer, encode_sequence};
    let (_, public) = test_key_pair();
    let n_bytes = public.modulus().to_be_bytes(256).unwrap();
    // e = 4 (even, < 3 false but evenness gate fires).
    let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&[4])].concat());
    assert!(RsaPublicKey::from_pkcs1_der(&der).is_err());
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
    let be = |v: &BoxedUint| v.minimal_be_bytes();
    // Take sk_a's everything but graft sk_b's modulus on top.
    let one = BoxedUint::from_u64(1);
    let dp = sk_a
        .d
        .arithmetic()
        .reduce(&sk_a.crt.p.value.arithmetic().sub(&one));
    let dq = sk_a
        .d
        .arithmetic()
        .reduce(&sk_a.crt.q.value.arithmetic().sub(&one));
    let qinv = inv_mod_boxed(sk_a.crt.q.value.arithmetic(), sk_a.crt.p.value.arithmetic()).unwrap();
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&be(sk_b.modulus())), // mismatched n
            encode_integer(&be(sk_a.public.exponent())),
            encode_integer(&be(sk_a.d.arithmetic())),
            encode_integer(&be(sk_a.crt.p.value.arithmetic())),
            encode_integer(&be(sk_a.crt.q.value.arithmetic())),
            encode_integer(&be(&dp)),
            encode_integer(&be(&dq)),
            encode_integer(&be(&qinv)),
        ]
        .concat(),
    );
    assert!(matches!(
        RsaPrivateKey::from_pkcs1_der(&der),
        Err(Error::InvalidKey(crate::rsa::KeyFault::Product))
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
    let be = |v: &BoxedUint| v.minimal_be_bytes();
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
                encode_integer(&be(sk.public.exponent())),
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
        build(&huge, &huge, &be(sk.d.arithmetic())),
        build(
            &be(sk.crt.p.value.arithmetic()),
            &huge,
            &be(sk.d.arithmetic()),
        ),
        build(
            &be(sk.crt.p.value.arithmetic()),
            &be(sk.crt.q.value.arithmetic()),
            &huge,
        ),
    ] {
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der_with_sizes(&der, ModulusSizes::SUPPORTED),
            Err(Error::InvalidKey(crate::rsa::KeyFault::ComponentWidth))
        ));
    }
    // The component-level guard (also reached via `from_crt_components`):
    // a prime wider than `n`, and primes each narrower than `n` whose bit
    // lengths cannot multiply to `n`.
    let n = sk.modulus();
    let wide = BoxedUint::from_be_bytes(&huge);
    assert!(validate_private_components(n, &[&wide, sk.crt.q.value.arithmetic()]).is_err());
    let mut half = n.shr_bits(1);
    if !half.is_odd() {
        half = half.add(&BoxedUint::from_u64(1));
    }
    assert!(validate_private_components(n, &[&half, &half]).is_err());
    assert!(
        RsaPrivateKey::from_crt_components(
            PrivateComponents {
                n: n.clone(),
                e: sk.public.exponent().clone(),
                d: sk.d.clone(),
                factors: Factors {
                    p: wide.clone().into_secret(),
                    q: wide.into_secret(),
                    others: vec![]
                }
            },
            SuppliedCrt {
                dp: BoxedUint::from_u64(3).into_secret(),
                dq: BoxedUint::from_u64(3).into_secret(),
                qinv: BoxedUint::from_u64(3).into_secret(),
                others: vec![]
            },
            ModulusSizes::SUPPORTED
        )
        .is_err()
    );
    assert_eq!(crate::bignum::multiplications(), before);
    assert!(
        validate_private_components(
            n,
            &[sk.crt.p.value.arithmetic(), sk.crt.q.value.arithmetic()]
        )
        .is_ok()
    );
    assert!(crate::bignum::multiplications() > before);
}

/// `p == q` is rejected - the resulting `n = p²` shares only one prime
/// factor and the CRT path collapses (qInv is undefined since
/// `gcd(q, p) = p ≠ 1`).
#[test]
fn from_pkcs1_der_rejects_equal_primes() {
    use crate::der::{encode_integer, encode_sequence};
    let sk = gen_small_key(b"rsa-pkcs1-eq-primes");
    let be = |v: &BoxedUint| v.minimal_be_bytes();
    // Forge a key with p = q = sk.crt.p.value.arithmetic(). Then n = p² is the modulus we present.
    let p_sq = sk.crt.p.value.arithmetic().mul(sk.crt.p.value.arithmetic());
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&be(&p_sq)),
            encode_integer(&be(sk.public.exponent())),
            encode_integer(&be(sk.d.arithmetic())),
            encode_integer(&be(sk.crt.p.value.arithmetic())),
            encode_integer(&be(sk.crt.p.value.arithmetic())), // q := p
            // Equal factors are refused before the CRT comparison.
            encode_integer(&[1]),
            encode_integer(&[1]),
            encode_integer(&[1]),
        ]
        .concat(),
    );
    assert!(matches!(
        RsaPrivateKey::from_pkcs1_der(&der),
        Err(Error::InvalidKey(crate::rsa::KeyFault::RepeatedFactor))
    ));
}

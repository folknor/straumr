use super::*;
use crate::hash::Sha256;
use crate::rng::HmacDrbg;

/// Test RNG seeded deterministically so failures reproduce.
fn test_rng(seed: &[u8]) -> HmacDrbg<Sha256> {
    crate::test_util::drbg(seed, b"pbes2-test")
}

/// Fake PKCS#8 payload. `decrypt` goes by octets and does not parse the
/// plaintext, so any byte string round-trips.
fn synthetic_pkcs8() -> Vec<u8> {
    let mut v = Vec::new();
    // SEQUENCE { OCTET STRING "hello PKCS#8" }
    v.extend_from_slice(&[0x30, 0x0e, 0x04, 0x0c]);
    v.extend_from_slice(b"hello PKCS#8");
    v
}

#[test]
fn encrypt_reports_partial_entropy_failure() {
    struct FailsAfter(usize);
    impl CryptoRng for FailsAfter {}
    impl RngCore for FailsAfter {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            if self.0 == 0 {
                dest[0] = 1;
                return Err(RngError::Unavailable);
            }
            self.0 -= 1;
            dest.fill(42);
            Ok(())
        }
    }
    for cipher in [CipherChoice::Aes256Cbc, CipherChoice::Aes256Gcm] {
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher,
            salt_len: 16,
        };
        for successes in [0, 1] {
            assert_eq!(
                encrypt(
                    &synthetic_pkcs8(),
                    b"pass",
                    &params,
                    &mut FailsAfter(successes)
                ),
                Err(Error::Entropy(RngError::Unavailable))
            );
        }
    }
}

/// `encrypt` refuses a short salt and a zero iteration count as
/// `WeakKdfParameters` or `IterationsOutOfRange` and leaves the RNG untouched.
#[test]
fn encrypt_rejects_weak_parameters_without_drawing_randomness() {
    let inner = synthetic_pkcs8();
    let short_salt = Pbes2Params {
        salt_len: 7,
        ..Pbes2Params::default()
    };
    let mut rng = test_rng(b"seed");
    assert_eq!(
        encrypt(&inner, b"pass", &short_salt, &mut rng),
        Err(Error::WeakKdfParameters)
    );
    let (min, max) = (10_000, 10_000_000);
    // Also what may be read, and what OpenSSL would write.
    for iterations in [0, 1_000, 2_048, min - 1, max + 1] {
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha512 { iterations },
            ..Pbes2Params::default()
        };
        assert_eq!(
            encrypt(&inner, b"pass", &params, &mut rng),
            Err(Error::IterationsOutOfRange {
                iterations,
                min,
                max,
            })
        );
    }
    // The rejected calls left the RNG stream untouched.
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        ..Pbes2Params::default()
    };
    let after = encrypt(&inner, b"pass", &params, &mut rng).unwrap();
    let fresh = encrypt(&inner, b"pass", &params, &mut test_rng(b"seed")).unwrap();
    assert_eq!(after, fresh);
    assert_eq!(*decrypt(&after, b"pass").unwrap(), inner);
}

/// Whatever can be written can be read.
#[test]
fn the_reader_accepts_every_count_the_writer_does() {
    const {
        assert!(Pbes2Limits::DEFAULT.min_iterations <= Pbes2Params::MIN_ITERATIONS);
        assert!(Pbes2Params::MIN_ITERATIONS <= Pbes2Params::DEFAULT_ITERATIONS);
        assert!(Pbes2Params::DEFAULT_ITERATIONS <= Pbes2Limits::DEFAULT.max_iterations);
    }
}

#[test]
fn encrypt_rejects_oversized_salt() {
    let params = Pbes2Params {
        salt_len: Pbes2Params::MAX_SALT_LEN + 1,
        ..Pbes2Params::default()
    };
    assert_eq!(
        encrypt(&synthetic_pkcs8(), b"pass", &params, &mut test_rng(b"seed")),
        Err(Error::ExcessiveKdfParameters)
    );
}

#[test]
fn roundtrip_aes256_gcm() {
    let mut rng = test_rng(b"gcm-roundtrip");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let blob = encrypt(&inner, b"swordfish", &params, &mut rng).unwrap();
    let out = decrypt(&blob, b"swordfish").unwrap();
    assert_eq!(*out, inner);
}

#[test]
fn roundtrip_aes256_cbc() {
    let mut rng = test_rng(b"cbc-roundtrip");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Cbc,
        salt_len: 16,
    };
    let blob = encrypt(&inner, b"swordfish", &params, &mut rng).unwrap();
    let out = decrypt(&blob, b"swordfish").unwrap();
    assert_eq!(*out, inner);
}

#[test]
fn roundtrip_aes256_cbc_aligned_input() {
    // Plaintext is already a multiple of 16 - exercises the
    // "append a full pad block" branch.
    let mut rng = test_rng(b"cbc-aligned");
    let inner = alloc::vec![0xaau8; 32];
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha512 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Cbc,
        salt_len: 16,
    };
    let blob = encrypt(&inner, b"hunter2", &params, &mut rng).unwrap();
    let out = decrypt(&blob, b"hunter2").unwrap();
    assert_eq!(*out, inner);
}

#[test]
fn wrong_password_rejected_gcm() {
    let mut rng = test_rng(b"wrong-pw-gcm");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let blob = encrypt(&inner, b"correct", &params, &mut rng).unwrap();
    assert_eq!(decrypt(&blob, b"wrong").map(|_| ()), Err(Error::Decryption));
}

#[test]
fn invalid_padding_rejected_cbc() {
    let mut rng = test_rng(b"wrong-pw-cbc");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Cbc,
        salt_len: 16,
    };
    let blob = encrypt(&inner, b"correct", &params, &mut rng).unwrap();
    // This password yields garbled bytes with invalid padding. Not every wrong
    // one does.
    assert_eq!(decrypt(&blob, b"wrong").map(|_| ()), Err(Error::Decryption));
}

/// CBC has no tag, so about one wrong password in 256 finds padding that is valid.
/// Whoever wants a key and not octets has them parsed.
#[test]
fn a_wrong_password_can_open_a_cbc_envelope() {
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Cbc,
        salt_len: 16,
    };
    let mut rng = test_rng(b"false-friend");
    let blob = encrypt(&inner, b"correct", &params, &mut rng).unwrap();
    // Found by trying "0", "1" and so on.
    let wrong = b"254";
    let limits = Pbes2Limits::DEFAULT;
    let pem = pem_encode(PEM_LABEL, &blob);
    for opened in [
        decrypt(&blob, wrong),
        decrypt_with_limits(&blob, wrong, &limits),
        decrypt_pem(&pem, wrong),
    ] {
        assert_ne!(*opened.unwrap(), inner);
    }
    assert_eq!(
        decrypt_private_key(&blob, wrong, &limits).map(|_| ()),
        Err(Error::Decryption)
    );
}

/// That what comes out is a sound key does not say that it is the one that was encrypted.
#[test]
fn a_changed_cbc_envelope_can_hold_another_key() {
    use crate::ec::X25519PrivateKey;
    use crate::keys::{AnyPrivateKey, PrivateKeyReadOptions};
    let key = X25519PrivateKey::from_bytes(&[42; 32]);
    for cipher in [CipherChoice::Aes256Cbc, CipherChoice::Aes256Gcm] {
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher,
            salt_len: 16,
        };
        let mut rng = test_rng(b"another-key");
        let mut blob = key
            .to_pkcs8_der_encrypted(b"pass", &params, &mut rng)
            .unwrap();
        let read = |blob: &[u8]| {
            AnyPrivateKey::from_pkcs8_der(blob, PrivateKeyReadOptions::new().password(b"pass")).map(
                |key| match key {
                    AnyPrivateKey::X25519(key) => *key.as_bytes(),
                    other => panic!("{other:?}"),
                },
            )
        };
        assert_eq!(read(&blob), Ok([42; 32]));
        // The structure is in front of the key and as long as a block. The key has two and
        // the padding one. A change in the first block of the key garbles that and one bit
        // of the next, and the rest is as it was.
        let blocks = blob.len() - 64;
        blob[blocks + 16] ^= 1;
        let changed = read(&blob);
        if cipher == CipherChoice::Aes256Cbc {
            assert_ne!(changed.unwrap(), [42; 32]);
        } else {
            assert_eq!(
                changed,
                Err(crate::keys::PrivateKeyError::Decryption(Error::Decryption))
            );
        }
    }
}

#[test]
fn tampered_ciphertext_rejected_gcm() {
    let mut rng = test_rng(b"tamper-ct-gcm");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let mut blob = encrypt(&inner, b"pass", &params, &mut rng).unwrap();
    // Flip a byte in the OCTET STRING payload. The OCTET STRING is the
    // last TLV in the outer SEQUENCE; the final byte is part of the
    // GCM tag, so flipping it tests the auth check directly. Flip a
    // few bytes earlier to also exercise the ciphertext path.
    let n = blob.len();
    blob[n - 20] ^= 0x01;
    assert_eq!(decrypt(&blob, b"pass").map(|_| ()), Err(Error::Decryption));
}

#[test]
fn tampered_iv_rejected_gcm() {
    let mut rng = test_rng(b"tamper-iv-gcm");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let blob = encrypt(&inner, b"pass", &params, &mut rng).unwrap();
    // Re-decode the outer DER and flip a byte inside the GCM nonce
    // OCTET STRING. Easier: re-parse to locate it.
    // Quick-and-dirty: scan for the nonce OCTET STRING pattern (the
    // nonce is 12 bytes, so look for `04 0c`) inside the GCM params.
    let mut tampered = blob.clone();
    // The first `04 0c` after the AES-GCM OID identifies the nonce.
    // OID `aes256-GCM`'s last byte is 0x2e (46); search for it.
    let mut idx = 0;
    while idx + 1 < tampered.len() {
        if tampered[idx] == 0x04 && tampered[idx + 1] == 0x0c {
            // 12-byte OCTET STRING - flip the first content byte.
            tampered[idx + 2] ^= 0x01;
            break;
        }
        idx += 1;
    }
    assert_eq!(
        decrypt(&tampered, b"pass").map(|_| ()),
        Err(Error::Decryption)
    );
}

/// Handcraft an EncryptedPrivateKeyInfo with one PBKDF2 iteration too few
/// and verify the floor rejects it, reporting the count. At the floor it is
/// read, and a caller's lower floor admits the other too.
#[test]
fn the_iteration_floor_of_reading_is_exact() {
    let build = |iterations: u32| {
        let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&[0u8; 16]),
                encode_integer(&iterations.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
        envelope(&kdf_params, cipher_algid, &[0; 16])
    };
    assert_eq!(
        decrypt(&build(1_000), b"x").map(|_| ()),
        Err(Error::Decryption)
    );
    let blob = build(999);
    assert_eq!(
        decrypt(&blob, b"x").map(|_| ()),
        Err(Error::IterationsOutOfRange {
            iterations: 999,
            min: 1_000,
            max: 10_000_000
        })
    );
    let lenient = Pbes2Limits {
        min_iterations: 1,
        ..Pbes2Limits::DEFAULT
    };
    // Past the parameter checks, the garbage ciphertext fails instead.
    assert_eq!(
        decrypt_with_limits(&blob, b"x", &lenient).map(|_| ()),
        Err(Error::Decryption)
    );
    let gcm_only = Pbes2Limits {
        allow_cbc: false,
        ..lenient
    };
    assert_eq!(
        decrypt_with_limits(&blob, b"x", &gcm_only).map(|_| ()),
        Err(Error::UnsupportedAlgorithm)
    );
}

/// An envelope whose PBKDF2 salt is absent (a zero-length OCTET STRING)
/// makes the derived key a pure function of the password - one rainbow
/// table for every such file - so it must be rejected outright, with a
/// well-formed 16-byte salt otherwise identical envelope accepted.
#[test]
fn enforce_pbkdf2_salt_limits() {
    let build = |salt: &[u8]| {
        let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(salt),
                encode_integer(&20_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
        envelope(&kdf_params, cipher_algid, &[0; 16])
    };
    assert_eq!(
        decrypt(&build(&[]), b"x").map(|_| ()),
        Err(Error::WeakKdfParameters)
    );
    assert_eq!(
        decrypt(&build(&[0; 7]), b"x").map(|_| ()),
        Err(Error::WeakKdfParameters)
    );
    assert_eq!(
        decrypt(&build(&[0; Pbes2Params::MAX_SALT_LEN + 1]), b"x").map(|_| ()),
        Err(Error::ExcessiveKdfParameters)
    );
    let legacy = Pbes2Limits {
        min_salt_len: 7,
        ..Pbes2Limits::DEFAULT
    };
    assert_eq!(
        decrypt_with_limits(&build(&[0; 7]), b"x", &legacy).map(|_| ()),
        Err(Error::Decryption)
    );
    assert_eq!(
        decrypt(&build(&[7u8; 16]), b"x").map(|_| ()),
        Err(Error::Decryption)
    );
}

/// Handcraft an EncryptedPrivateKeyInfo with PBKDF2 iterations far
/// above the ceiling (a CPU-DoS payload) and verify it is rejected
/// before any key derivation happens.
#[test]
fn reject_pbkdf2_iterations_above_ceiling() {
    let salt = [0u8; 16];
    let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
    let kdf_params = encode_sequence(
        &[
            encode_octet_string(&salt),
            // ~2.1 billion iterations: minutes of PBKDF2 if accepted.
            encode_integer(&2_100_000_000u32.to_be_bytes()),
            prf,
        ]
        .concat(),
    );
    let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
    let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
    assert!(matches!(
        decrypt(&blob, b"x").map(|_| ()),
        Err(Error::IterationsOutOfRange {
            iterations: 2_100_000_000,
            ..
        })
    ));

    // The boundary itself is accepted by the KDF parser (the bogus
    // ciphertext then fails as Decryption, proving we got past the
    // parameter checks) - but running 10M iterations here would be
    // slow, so only assert the just-above-ceiling rejection.
    let kdf_params = encode_sequence(
        &[
            encode_octet_string(&salt),
            encode_integer(&(Pbes2Limits::DEFAULT.max_iterations + 1).to_be_bytes()),
            algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true),
        ]
        .concat(),
    );
    let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
    let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
    assert!(matches!(
        decrypt(&blob, b"x").map(|_| ()),
        Err(Error::IterationsOutOfRange { .. })
    ));
}

/// RFC 5084 §3.2: `GCMParameters.aes-ICVlen` has DEFAULT 12, so an
/// envelope that omits it (or says 12 explicitly) carries a 12-byte
/// tag we do not support. It must be refused as `UnsupportedAlgorithm`
/// up front, not split at a 16-byte tag boundary and then misreported
/// as a wrong-password `Decryption` failure. An explicit 16 is the
/// supported form and gets past the parameter checks.
#[test]
fn gcm_icvlen_default_is_12_and_unsupported() {
    let build = |icvlen: Option<u32>| {
        let salt = [0u8; 16];
        let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                encode_integer(&20_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let nonce = [0u8; 12];
        let mut gcm_params = encode_octet_string(&nonce);
        if let Some(icv) = icvlen {
            gcm_params.extend_from_slice(&encode_integer(&icv.to_be_bytes()));
        }
        let cipher_algid =
            algorithm_identifier_with(algorithm_oid::AES256_GCM, &encode_sequence(&gcm_params));
        envelope(&kdf_params, cipher_algid, &[0; 32])
    };
    assert_eq!(
        decrypt(&build(None), b"x").map(|_| ()),
        Err(Error::UnsupportedAlgorithm),
        "absent aes-ICVlen is DEFAULT 12"
    );
    assert_eq!(
        decrypt(&build(Some(12)), b"x").map(|_| ()),
        Err(Error::UnsupportedAlgorithm),
        "explicit 12-byte ICV"
    );
    // Explicit 16 passes the parameter checks; the garbage ciphertext
    // then fails authentication instead.
    assert_eq!(
        decrypt(&build(Some(16)), b"x").map(|_| ()),
        Err(Error::Decryption)
    );
}

/// Handcraft an EncryptedPrivateKeyInfo with HMAC-SHA-1 PRF - we
/// refuse it entirely. So we do one that nobody here knows, whatever parameters it has,
/// while those of a PRF that is known are held to its rules.
#[test]
fn reject_unsupported_prf() {
    let salt = [0u8; 16];
    // hmacWithSHA1 OID: 1.2.840.113549.2.7
    let hmac_sha1 = crate::oid!(1, 2, 840, 113549, 2, 7);
    let number = encode_integer(&[7]);
    let foreign = algorithm_identifier_with(crate::oid!(1, 2, 3, 4), &number);
    let odd = algorithm_identifier_with(algorithm_oid::HMAC_WITH_SHA256, &number);
    let wrong_tag = crate::der::Error::UnexpectedTag {
        expected: crate::der::tag::NULL,
        found: crate::der::tag::INTEGER,
    };
    for (prf, refused) in [
        (
            algorithm_identifier(hmac_sha1, true),
            Error::UnsupportedAlgorithm,
        ),
        (foreign, Error::UnsupportedAlgorithm),
        (odd, Error::Der(wrong_tag)),
    ] {
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                encode_integer(&100_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
        let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
        assert_eq!(decrypt(&blob, b"x").map(|_| ()), Err(refused));
    }
}

/// Outer algorithm OID != PBES2 -> UnsupportedAlgorithm.
#[test]
fn reject_pbes1_outer_oid() {
    // pbeWithMD5AndDES-CBC -> 1.2.840.113549.1.5.3 (PBES1)
    let pbes1 = crate::oid!(1, 2, 840, 113549, 1, 5, 3);
    let outer_algid = algorithm_identifier(pbes1, true);
    let ct = alloc::vec![0u8; 16];
    let blob = encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat());
    assert_eq!(
        decrypt(&blob, b"x").map(|_| ()),
        Err(Error::UnsupportedAlgorithm)
    );
}

/// Inner cipher AES-128-CBC -> UnsupportedAlgorithm.
#[test]
fn reject_unsupported_cipher() {
    let aes128_cbc = crate::oid!(2, 16, 840, 1, 101, 3, 4, 1, 2);
    let salt = [0u8; 16];
    let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
    let kdf_params = encode_sequence(
        &[
            encode_octet_string(&salt),
            encode_integer(&100_000u32.to_be_bytes()),
            prf,
        ]
        .concat(),
    );
    let iv = [0u8; 16];
    let cipher_algid = algorithm_identifier_with(aes128_cbc, &encode_octet_string(&iv));
    let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
    assert_eq!(
        decrypt(&blob, b"x").map(|_| ()),
        Err(Error::UnsupportedAlgorithm)
    );
}

#[test]
fn pem_roundtrip() {
    let mut rng = test_rng(b"pem-roundtrip");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
        cipher: CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let pem = encrypt_pem(&inner, b"pass", &params, &mut rng).unwrap();
    assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
    assert!(
        pem.trim_end()
            .ends_with("-----END ENCRYPTED PRIVATE KEY-----")
    );
    let out = decrypt_pem(&pem, b"pass").unwrap();
    assert_eq!(*out, inner);
}

#[test]
fn only_outer_decoding_errors_have_a_der_source() {
    use core::error::Error as _;
    let error = decrypt(&[0x30], b"x").err().unwrap();
    assert_eq!(
        error.source().unwrap().downcast_ref(),
        Some(&crate::der::Error::Truncated)
    );
    assert!(Error::BadEncoding.source().is_none());
    assert!(Error::Decryption.source().is_none());
}

#[test]
fn rejects_bad_pem() {
    use crate::der::PemError;
    // Not a PEM at all.
    assert_eq!(
        decrypt_pem("not pem", b"x").map(|_| ()),
        Err(Error::Der(PemError::NoBlock.into()))
    );
    // Wrong label.
    let pem = "-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n";
    let found = Some(PemLabel::PrivateKey);
    let other = PemError::OtherLabel { found };
    assert_eq!(
        decrypt_pem(pem, b"x").map(|_| ()),
        Err(Error::Der(other.into()))
    );
}

/// `integer_to_u32` accepts every valid DER non-negative INTEGER body
/// across the byte-length band boundaries - in particular the
/// leading-0x00-then-high-bit forms (`00 9C 40` = 40_000) that the old
/// sign check wrongly rejected - and still refuses negatives,
/// non-minimal padding, and values beyond `u32::MAX`.
#[test]
fn integer_to_u32_band_boundaries() {
    // 1-byte band.
    assert_eq!(integer_to_u32(&[0x00]), Ok(0));
    assert_eq!(integer_to_u32(&[0x7F]), Ok(127));
    // 128..=255: encoded with a leading 0x00 pad.
    assert_eq!(integer_to_u32(&[0x00, 0x80]), Ok(128));
    assert_eq!(integer_to_u32(&[0x00, 0xC8]), Ok(200));
    assert_eq!(integer_to_u32(&[0x00, 0xFF]), Ok(255));
    // 2-byte band.
    assert_eq!(integer_to_u32(&[0x01, 0x00]), Ok(256));
    assert_eq!(integer_to_u32(&[0x7F, 0xFF]), Ok(32_767));
    // 32_768..=65_535: leading 0x00 pad again.
    assert_eq!(integer_to_u32(&[0x00, 0x80, 0x00]), Ok(32_768));
    assert_eq!(integer_to_u32(&[0x00, 0x9C, 0x40]), Ok(40_000));
    assert_eq!(integer_to_u32(&[0x00, 0xFF, 0xFF]), Ok(65_535));
    // 3-byte band.
    assert_eq!(integer_to_u32(&[0x01, 0x00, 0x00]), Ok(65_536));
    assert_eq!(integer_to_u32(&[0x7F, 0xFF, 0xFF]), Ok(8_388_607));
    // 8_388_608..=16_777_215: leading 0x00 pad.
    assert_eq!(integer_to_u32(&[0x00, 0x80, 0x00, 0x00]), Ok(8_388_608));
    assert_eq!(integer_to_u32(&[0x00, 0xFF, 0xFF, 0xFF]), Ok(16_777_215));
    // 4-byte band.
    assert_eq!(integer_to_u32(&[0x01, 0x00, 0x00, 0x00]), Ok(16_777_216));
    assert_eq!(integer_to_u32(&[0x7F, 0xFF, 0xFF, 0xFF]), Ok(2_147_483_647));
    // >= 2^31 needs the pad byte to stay positive.
    assert_eq!(
        integer_to_u32(&[0x00, 0x80, 0x00, 0x00, 0x00]),
        Ok(2_147_483_648)
    );
    assert_eq!(
        integer_to_u32(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF]),
        Ok(u32::MAX)
    );

    // Negatives are rejected (high bit of the FIRST byte set).
    assert_eq!(
        integer_to_u32(&[0x80]),
        Err(Error::Der(crate::der::Error::Malformed))
    );
    assert_eq!(
        integer_to_u32(&[0xFF, 0x7F]),
        Err(Error::Der(crate::der::Error::Malformed))
    );
    // Non-minimal zero padding is rejected.
    assert_eq!(
        integer_to_u32(&[0x00, 0x00]),
        Err(Error::Der(crate::der::Error::Malformed))
    );
    assert_eq!(
        integer_to_u32(&[0x00, 0x7F]),
        Err(Error::Der(crate::der::Error::Malformed))
    );
    assert_eq!(
        integer_to_u32(&[0x00, 0x01, 0x00]),
        Err(Error::Der(crate::der::Error::Malformed))
    );
    // Empty body is rejected.
    assert_eq!(
        integer_to_u32(&[]),
        Err(Error::Der(crate::der::Error::Malformed))
    );
    // Beyond u32::MAX: a malformed field for keyLength/ICV, but an
    // iteration count is then too high, and not too low.
    assert_eq!(
        integer_to_u32(&[0x01, 0x00, 0x00, 0x00, 0x00]),
        Err(Error::BadEncoding)
    );
    assert_eq!(
        iteration_count_to_u32(&[0x01, 0x00, 0x00, 0x00, 0x00]),
        Err(Error::ExcessiveKdfParameters)
    );
    assert_eq!(iteration_count_to_u32(&[0x00, 0x9C, 0x40]), Ok(40_000));
    assert_eq!(
        iteration_count_to_u32(&[0x80]),
        Err(Error::Der(crate::der::Error::Malformed))
    );
}

/// An over-wide keyLength INTEGER is a malformed envelope, not a weak
/// KDF parameter: the error used to be `WeakKdfParameters` for every
/// over-long INTEGER regardless of which field carried it.
#[test]
fn overlong_key_length_is_bad_encoding() {
    let salt = [0u8; 16];
    let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
    let kdf_params = encode_sequence(
        &[
            encode_octet_string(&salt),
            encode_integer(&10_000u32.to_be_bytes()),
            // keyLength = 2^32 (five content bytes): does not fit u32.
            encode_integer(&[0x01, 0x00, 0x00, 0x00, 0x00]),
            prf,
        ]
        .concat(),
    );
    let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
    let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
    assert_eq!(decrypt(&blob, b"x").map(|_| ()), Err(Error::BadEncoding));
}

/// Round-trip with an iteration count whose minimal encoding carries a
/// leading 0x00 pad (`40_000` → `00 9C 40`). The old sign check rejected
/// this library's own output for any count in 32_768..=65_535.
#[test]
fn roundtrip_iterations_with_high_bit_encoding() {
    let mut rng = test_rng(b"high-bit-iter");
    let inner = synthetic_pkcs8();
    let params = Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 40_000 },
        cipher: CipherChoice::Aes256Gcm,
        salt_len: 16,
    };
    let blob = encrypt(&inner, b"swordfish", &params, &mut rng).unwrap();
    let out = decrypt(&blob, b"swordfish").unwrap();
    assert_eq!(*out, inner);
}

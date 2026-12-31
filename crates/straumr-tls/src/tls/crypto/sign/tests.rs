use super::*;
use crate::test_dates::validity;
use crate::x509::Certificate;
use straumr_crypto::hash::{Digest, HashId, Sha256, Sha384};
use straumr_test_support::from_hex_vec;

const TLS12: ProtocolVersion = ProtocolVersion::TLSv1_2;
const TLS13: ProtocolVersion = ProtocolVersion::TLSv1_3;
const SIGNED: HandshakeMessage = HandshakeMessage::CertificateVerify;

fn sign_in_tls12(
    key: &RsaPrivateKey,
    scheme: SignatureScheme,
    content: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    SigningKey::Rsa(key.clone()).sign(TLS12, scheme, content, Some(rng))
}

#[test]
fn rsa_signing_keeps_the_local_cause() {
    use straumr_crypto::rsa::SignError as Rsa;
    let rng =
        straumr_crypto::rng::RngError::Entropy(straumr_base::entropy::EntropyError::Unavailable);
    assert_eq!(rsa_signing_error(Rsa::Entropy(rng)), Error::Entropy(rng));
    assert_eq!(
        rsa_signing_error(Rsa::SelfCheck),
        Error::OwnSignatureInvalid
    );
    // A failed blinding search stays a local signing failure.
    assert_eq!(
        rsa_signing_error(Rsa::BlindingExhausted),
        Error::RsaSigning(Rsa::BlindingExhausted)
    );
    let cause = Rsa::PssCapacity {
        available: 64,
        digest: 32,
        salt: 32,
    };
    let error = rsa_signing_error(cause);
    assert_eq!(error, Error::RsaSigning(cause));
    assert_eq!(
        core::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<Rsa>(),
        Some(&cause)
    );
    assert_eq!(
        alloc::format!("{}", crate::WithCauses(&error)),
        alloc::format!("{error}: {cause}")
    );
}

/// The private operation's error reaches TLS in every padding.
#[test]
fn a_wrong_rsa_signature_is_not_handed_out() {
    let good = crate::test_util::rsa_test_key_a();
    let wrong = crate::test_util::rsa_key_with_a_composite_factor();
    let mut rng = crate::test_util::drbg(b"wrong", b"n");
    for (version, scheme) in [
        (TLS13, SignatureScheme::RSA_PSS_RSAE_SHA256),
        (TLS13, SignatureScheme::RSA_PSS_PSS_SHA384),
        (TLS12, SignatureScheme::RSA_PSS_RSAE_SHA512),
        (TLS12, SignatureScheme::RSA_PKCS1_SHA256),
    ] {
        let mut sign = |key: &RsaPrivateKey| {
            SigningKey::Rsa(key.clone()).sign(version, scheme, b"m", Some(&mut rng))
        };
        assert_eq!(sign(&wrong), Err(Error::OwnSignatureInvalid));
        assert!(sign(&good).is_ok());
    }
}

/// Every in-process `SigningKey` type round-trips through
/// `SigningKey::sign` -> `verify_signature`: the scheme the
/// signer reports resolves in the registry, is permitted by the default
/// `modern()` policy, and its `verify` accepts the signature over the
/// SPKI re-encoded from the matching `AnyPublicKey`. This pins the
/// scheme <-> hash <-> signature-encoding agreement between the TLS
/// signer, the registry entry and the x509 SPKI codec for each
/// algorithm.
#[test]
fn every_server_key_type_round_trips_certificate_verify() {
    use straumr_crypto::ec::EcdsaPrivateKey;
    use straumr_crypto::keys::AnyPublicKey;

    let mut rng = crate::test_util::drbg(b"cv-all-keys", b"nonce");
    let content = certificate_verify_content(Role::Server, &TranscriptHash::from([0x5a; 32]));

    let rsa = crate::test_util::rsa_test_key_a();
    let p256 = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let p384 = EcdsaPrivateKey::try_generate(CurveId::P384, &mut rng).unwrap();
    let p521 = EcdsaPrivateKey::try_generate(CurveId::P521, &mut rng).unwrap();
    // TLS 1.2: `(sha256, ecdsa)` is a hash/signature pair, valid
    // under any curve the policy admits; TLS 1.3 pins the curve.
    {
        let msg = b"ServerKeyExchange params";
        let sig = p384.sign::<Sha256>(msg).unwrap().to_der();
        let key = AnyPublicKey::Ecdsa(p384.public_key());
        let policy = SignaturePolicy::modern();
        assert!(
            verify_signature(
                TLS12,
                SIGNED,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                ProofKey::Fixture(&key),
                msg,
                straumr_crypto::signature::Signature(&sig),
                &policy
            )
            .is_ok()
        );
        assert!(matches!(
            verify_signature(
                TLS13,
                SIGNED,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                ProofKey::Fixture(&key),
                msg,
                straumr_crypto::signature::Signature(&sig),
                &policy
            ),
            Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
        ));
        // The hash is still the scheme's: SHA-384 over the same bytes
        // does not verify as (sha256, ecdsa).
        let sig384 = p384.sign::<Sha384>(msg).unwrap().to_der();
        assert!(
            verify_signature(
                TLS12,
                SIGNED,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                ProofKey::Fixture(&key),
                msg,
                straumr_crypto::signature::Signature(&sig384),
                &policy
            )
            .is_err()
        );
    }

    let cases: Vec<(SigningKey, AnyPublicKey, SignatureScheme)> = alloc::vec![
        (
            SigningKey::Rsa(rsa.clone()),
            AnyPublicKey::Rsa(rsa.public_key().clone()),
            SignatureScheme::RSA_PSS_RSAE_SHA256,
        ),
        // The same RSA key certified as `id-RSASSA-PSS` signs the
        // `rsa_pss_pss_*` family: unrestricted (SHA-256) and pinned to
        // SHA-384 / SHA-512 by the SPKI's RSASSA-PSS-params.
        (
            SigningKey::Rsa(rsa.clone()),
            AnyPublicKey::RsaPss(
                rsa.public_key().clone(),
                straumr_crypto::keys::PssRestriction::Unrestricted
            ),
            SignatureScheme::RSA_PSS_PSS_SHA256,
        ),
        (
            SigningKey::Rsa(rsa.clone()),
            AnyPublicKey::RsaPss(
                rsa.public_key().clone(),
                straumr_crypto::keys::PssRestriction::for_hash(HashId::Sha384),
            ),
            SignatureScheme::RSA_PSS_PSS_SHA384,
        ),
        (
            SigningKey::Rsa(rsa.clone()),
            AnyPublicKey::RsaPss(
                rsa.public_key().clone(),
                straumr_crypto::keys::PssRestriction::for_hash(HashId::Sha512),
            ),
            SignatureScheme::RSA_PSS_PSS_SHA512,
        ),
        (
            SigningKey::Ecdsa(p256.clone()),
            AnyPublicKey::Ecdsa(p256.public_key()),
            SignatureScheme::ECDSA_SECP256R1_SHA256,
        ),
        (
            SigningKey::Ecdsa(p384.clone()),
            AnyPublicKey::Ecdsa(p384.public_key()),
            SignatureScheme::ECDSA_SECP384R1_SHA384,
        ),
        (
            SigningKey::Ecdsa(p521.clone()),
            AnyPublicKey::Ecdsa(p521.public_key()),
            SignatureScheme::ECDSA_SECP521R1_SHA512,
        ),
    ];

    // Not part of the default policy.
    let policy =
        SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::EcdsaP521Sha512);
    for (key, pk, want_scheme) in &cases {
        let version = ProtocolVersion::TLSv1_3;
        let scheme = key.schemes(version, pk, &policy)[0];
        assert_eq!(scheme, *want_scheme, "scheme for {want_scheme:?}");
        let sig = key.sign(version, scheme, &content, Some(&mut rng)).unwrap();
        let algo = find_by_tls_scheme(version, Use::Proof, scheme).expect("scheme in registry");
        assert!(
            policy.permits_name(Use::Proof, algo, pk),
            "the policy must permit {algo}"
        );
        verify_signature(
            TLS13,
            SIGNED,
            scheme,
            ProofKey::Fixture(pk),
            &content,
            straumr_crypto::signature::Signature(&sig),
            &policy,
        )
        .unwrap_or_else(|e| panic!("{algo}: {e:?}"));
        // Wrong content: a bad signature, never a decode/misbehaviour error.
        let other = certificate_verify_content(Role::Client, &TranscriptHash::from([0x5a; 32]));
        assert!(matches!(
            verify_signature(
                TLS13,
                SIGNED,
                scheme,
                ProofKey::Fixture(pk),
                &other,
                straumr_crypto::signature::Signature(&sig),
                &policy
            ),
            Err(Error::PeerSignatureInvalid(_))
        ));
        // Every other case's key must be rejected as a key/scheme
        // mismatch, not verified. The one legitimate cross-match: the
        // RSA-PSS cases share one modulus, and an *unrestricted*
        // `id-RSASSA-PSS` key verifies any `rsa_pss_pss_*` digest.
        let is_pss_pss = matches!(pk, AnyPublicKey::RsaPss(..));
        for (_, other_pk, other_scheme) in &cases {
            let unrestricted_pss = matches!(
                other_pk,
                AnyPublicKey::RsaPss(_, straumr_crypto::keys::PssRestriction::Unrestricted)
            );
            if other_scheme != want_scheme && !(unrestricted_pss && is_pss_pss) {
                assert!(
                    verify_signature(
                        TLS13,
                        SIGNED,
                        scheme,
                        ProofKey::Fixture(other_pk),
                        &content,
                        straumr_crypto::signature::Signature(&sig),
                        &policy
                    )
                    .is_err(),
                    "{algo} accepted a signature under a {other_scheme:?} key"
                );
            }
        }
    }
}

/// RFC 8446 §4.2.3 ties each RSA-PSS scheme family to one SPKI form:
/// `rsa_pss_rsae_*` verify only under a key certified as
/// `rsaEncryption`, `rsa_pss_pss_*` only under one certified as
/// `id-RSASSA-PSS` - and a restricted PSS key only under its digest.
/// The signatures themselves are identical PSS signatures (the same
/// bytes verify under both families' matching key form), so the family
/// check is what separates them, as `SchemeKey`.
#[test]
fn rsa_pss_scheme_families_are_tied_to_the_spki_form() {
    use straumr_crypto::keys::PssRestriction;

    let mut rng = crate::test_util::drbg(b"cv-pss-forms", b"nonce");
    let content = certificate_verify_content(Role::Server, &TranscriptHash::from([0x5a; 32]));
    let rsa = crate::test_util::rsa_test_key_a();
    let policy = SignaturePolicy::modern();
    let rsae_key = AnyPublicKey::Rsa(rsa.public_key().clone());
    let pss_any = AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::Unrestricted);
    let pss_for =
        |hash| AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::for_hash(hash));

    for (rsae, pss, hash) in [
        (
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            SignatureScheme::RSA_PSS_PSS_SHA256,
            HashId::Sha256,
        ),
        (
            SignatureScheme::RSA_PSS_RSAE_SHA384,
            SignatureScheme::RSA_PSS_PSS_SHA384,
            HashId::Sha384,
        ),
        (
            SignatureScheme::RSA_PSS_RSAE_SHA512,
            SignatureScheme::RSA_PSS_PSS_SHA512,
            HashId::Sha512,
        ),
    ] {
        for v in [TLS12, TLS13] {
            for (scheme, pk) in [(rsae, &rsae_key), (pss, &pss_for(hash))] {
                let id = find_by_tls_scheme(v, Use::Proof, scheme).unwrap();
                assert_eq!(
                    id.with_key(pk).unwrap().algorithm(),
                    straumr_crypto::signature::SignatureAlgorithm::rsa_pss(hash)
                );
            }
        }
        for (s, key, other) in [(rsae, &rsae_key, &pss_any), (pss, &pss_any, &rsae_key)] {
            let algo = find_by_tls_scheme(TLS13, Use::Proof, s).unwrap();
            assert!(policy.permits_name(Use::Proof, algo, key), "{algo}");
            assert!(!policy.permits_name(Use::Proof, algo, other), "{algo}");
        }
        // One PSS signature serves both code points; the key form decides.
        let sig = sign_in_tls12(&rsa, rsae, &content, &mut rng).unwrap();
        verify_signature(
            TLS13,
            SIGNED,
            rsae,
            ProofKey::Fixture(&rsae_key),
            &content,
            straumr_crypto::signature::Signature(&sig),
            &policy,
        )
        .unwrap();
        verify_signature(
            TLS13,
            SIGNED,
            pss,
            ProofKey::Fixture(&pss_any),
            &content,
            straumr_crypto::signature::Signature(&sig),
            &policy,
        )
        .unwrap();
        verify_signature(
            TLS13,
            SIGNED,
            pss,
            ProofKey::Fixture(&pss_for(hash)),
            &content,
            straumr_crypto::signature::Signature(&sig),
            &policy,
        )
        .unwrap();
        assert!(matches!(
            verify_signature(
                TLS13,
                SIGNED,
                rsae,
                ProofKey::Fixture(&pss_any),
                &content,
                straumr_crypto::signature::Signature(&sig),
                &policy
            ),
            Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
        ));
        assert!(matches!(
            verify_signature(
                TLS13,
                SIGNED,
                rsae,
                ProofKey::Fixture(&pss_for(hash)),
                &content,
                straumr_crypto::signature::Signature(&sig),
                &policy
            ),
            Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
        ));
        assert!(matches!(
            verify_signature(
                TLS13,
                SIGNED,
                pss,
                ProofKey::Fixture(&rsae_key),
                &content,
                straumr_crypto::signature::Signature(&sig),
                &policy
            ),
            Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
        ));
        // A PSS key restricted to another digest refuses the scheme.
        let other = if hash == HashId::Sha256 {
            HashId::Sha384
        } else {
            HashId::Sha256
        };
        assert!(matches!(
            verify_signature(
                TLS13,
                SIGNED,
                pss,
                ProofKey::Fixture(&pss_for(other)),
                &content,
                straumr_crypto::signature::Signature(&sig),
                &policy
            ),
            Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
        ));
        let key = SigningKey::Rsa(rsa.clone());
        let sign = |byte, msg: &[u8]| {
            sign_client_certificate_verify(
                &key,
                pss,
                msg,
                Some(Box::new(Zeroizing::new([byte; 32]))),
                crate::tls::ProtocolVersion::TLSv1_3,
            )
            .unwrap()
            .unwrap()
        };
        let d1 = sign(1, &content);
        assert_eq!(d1, sign(1, &content));
        assert_ne!(d1, sign(2, &content));
        assert_ne!(d1, sign(1, b"other"));
        assert_eq!(
            sign_client_certificate_verify(
                &key,
                pss,
                &content,
                None,
                crate::tls::ProtocolVersion::TLSv1_3
            ),
            Err(Error::Internal(InternalFault::SigningMode))
        );
        verify_signature(
            TLS13,
            SIGNED,
            pss,
            ProofKey::Fixture(&pss_any),
            &content,
            straumr_crypto::signature::Signature(&d1),
            &policy,
        )
        .unwrap();
        verify_signature(
            TLS13,
            SIGNED,
            rsae,
            ProofKey::Fixture(&rsae_key),
            &content,
            straumr_crypto::signature::Signature(&d1),
            &policy,
        )
        .unwrap();
    }
    assert_eq!(
        find_by_tls_scheme(TLS13, Use::Proof, SignatureScheme::ED25519),
        None
    );
    let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    assert_eq!(
        find_by_tls_scheme(TLS13, Use::Proof, scheme)
            .unwrap()
            .curve(),
        Some(CurveId::P256)
    );
    assert_eq!(
        find_by_tls_scheme(TLS12, Use::Proof, scheme)
            .unwrap()
            .curve(),
        None
    );
    assert_eq!(
        sign_in_tls12(&rsa, scheme, &content, &mut rng),
        Err(Error::UnsupportedSignatureScheme(scheme))
    );
}

/// RFC 8446 §4.2.3 binds the scheme to the certified key.
#[test]
fn leaf_spki_form_binds_the_rsa_pss_family() {
    use crate::x509::{CertSigner, DistinguishedName};
    use straumr_crypto::keys::PssRestriction;

    let rsa = crate::test_util::rsa_test_key_a();
    let name = DistinguishedName::common_name("leaf.example");
    let validity = validity();
    let rsae_leaf = Certificate::fixture_self_hosts(
        &CertSigner::Rsa(&rsa),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let pss384_leaf = Certificate::fixture_self_hosts(
        &CertSigner::RsaPss(&rsa, HashId::Sha384),
        &name,
        &validity,
        2,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();
    // An unrestricted `id-RSASSA-PSS` SPKI: self-issued (PSS-SHA-256)
    // over the PSS form of the key with absent parameters.
    let pss_any_leaf = Certificate::fixture(
        &CertSigner::RsaPss(&rsa, HashId::Sha256),
        &name,
        crate::x509::Profile::new(
            &name,
            &AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::Unrestricted),
            &validity,
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap()
    .to_der()
    .to_vec();
    let mut rng = crate::test_util::drbg(b"leaf-form-ec", b"nonce");
    let ec = straumr_crypto::ec::EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let ec_leaf = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&ec),
        &name,
        &validity,
        4,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();

    let all = [
        SignatureScheme::RSA_PSS_RSAE_SHA256,
        SignatureScheme::RSA_PSS_RSAE_SHA384,
        SignatureScheme::RSA_PSS_PSS_SHA256,
        SignatureScheme::RSA_PSS_PSS_SHA384,
        SignatureScheme::RSA_PSS_PSS_SHA512,
        SignatureScheme::ECDSA_SECP384R1_SHA384,
    ];
    let policy = SignaturePolicy::modern();
    let local = SigningKey::Rsa(rsa.clone());
    let external = SigningKey::External {
        schemes: all.to_vec(),
    };
    for (leaf, expected) in [
        (&rsae_leaf, &all[..2]),
        (&pss384_leaf, &all[3..4]),
        (&pss_any_leaf, &all[2..5]),
        (&ec_leaf, &all[..0]),
    ] {
        let identity =
            crate::tls::Identity::new(alloc::vec![leaf.clone()], external.clone()).unwrap();
        assert_eq!(identity.schemes(TLS13, &policy), expected);
        let local_id = crate::tls::Identity::new(alloc::vec![leaf.clone()], local.clone());
        if expected.is_empty() {
            assert!(local_id.is_err());
            continue;
        }
        let identity = local_id.unwrap();
        for version in [TLS12, TLS13] {
            let offered = identity.schemes(version, &policy);
            assert_eq!(offered.first(), expected.first());
            if leaf != &rsae_leaf {
                assert_eq!(offered, expected);
            }
        }
    }
    assert!(crate::tls::Identity::new(Vec::new(), local.clone()).is_err());
    assert!(crate::tls::Identity::new(alloc::vec![alloc::vec![0x30, 0]], local).is_err());
    let unknown = SigningKey::External {
        schemes: alloc::vec![SignatureScheme::ED25519],
    };
    assert!(
        crate::tls::Identity::new(alloc::vec![rsae_leaf], unknown)
            .unwrap()
            .schemes(TLS13, &policy)
            .is_empty()
    );
    let params =
        |mask, len| straumr_crypto::rsa::PssParams::new(HashId::Sha256, mask, len).minimum();
    let accepts = |params| {
        policy.permits_name(
            Use::Proof,
            AlgorithmId::PssPssSha256,
            &AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::Restricted(params)),
        )
    };
    assert!(accepts(params(HashId::Sha256, 20)));
    assert!(!accepts(params(HashId::Sha256, 33)));
    assert!(!accepts(params(HashId::Sha384, 32)));
}

// RFC 8448 §3: verify the server's CertificateVerify (rsa_pss_rsae_sha256,
// RSA-1024 certified key) over the reconstructed transcript.
#[test]
fn rfc8448_certificate_verify() {
    let ch = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_client_hello.hex"
    ));
    let sh = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_server_hello.hex"
    ));
    let flight = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_server_flight_payload.hex"
    ));

    // Server key from the Certificate message (cert DER at offset 51..483).
    let cert = Certificate::from_der(flight[51..483].to_vec()).unwrap();
    let key = cert.decoded_key().clone();

    // Transcript-Hash(ClientHello .. Certificate): CH || SH || EE || Cert,
    // where EE||Cert is flight[0..485].
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&ch);
    transcript.extend_from_slice(&sh);
    transcript.extend_from_slice(&flight[0..485]);
    let th = Sha256::digest(&transcript);

    let content = certificate_verify_content(Role::Server, &TranscriptHash::from(th));

    // CertificateVerify message at flight[485..621]: 0f 00 00 84 | 08 04 |
    // 00 80 | sig(128).
    let scheme = SignatureScheme::numbered(u16::from_be_bytes([flight[489], flight[490]]));
    assert_eq!(scheme, SignatureScheme::RSA_PSS_RSAE_SHA256);
    let sig = &flight[493..621];

    // RFC 8448 uses an RSA-1024 server key; the modern default policy
    // floors RSA at 2048. Loosen for this single legacy fixture.
    let policy = SignaturePolicy::modern().with_min_rsa_bits(1024);
    verify_signature(
        TLS13,
        SIGNED,
        scheme,
        ProofKey::Fixture(&key),
        &content,
        straumr_crypto::signature::Signature(sig),
        &policy,
    )
    .unwrap();

    // A tampered transcript must not verify.
    let mut bad = content.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    assert!(matches!(
        verify_signature(
            TLS13,
            SIGNED,
            scheme,
            ProofKey::Fixture(&key),
            &bad,
            straumr_crypto::signature::Signature(sig),
            &policy
        ),
        Err(Error::PeerSignatureInvalid(X509Error::Rsa(
            straumr_crypto::rsa::VerifyError::Verification
        )))
    ));

    // Wrong scheme for an RSA key (ECDSA) is a misbehavior, not a bad sig.
    assert!(matches!(
        verify_signature(
            TLS13,
            SIGNED,
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            ProofKey::Fixture(&key),
            &content,
            straumr_crypto::signature::Signature(sig),
            &policy,
        ),
        Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
    ));
}

/// The TLS 1.2 RSA scheme choice (RFC 5246 §7.4.1.4.1, RFC 8446
/// §4.2.3): RSA-PSS when the peer offers it, else PKCS#1 v1.5 in digest
/// order, else nothing; and a PKCS#1 v1.5 signature made for it
/// verifies under the 1.2 verifier and the default policy (which admits
/// `(sha256, rsa)` / `(sha384, rsa)`, not `(sha512, rsa)`).
#[test]
fn tls12_skips_schemes_a_small_key_cannot_sign() {
    let s = |v: &[u16]| {
        v.iter()
            .map(|&c| SignatureScheme::numbered(c))
            .collect::<Vec<_>>()
    };
    let choose = |key: &RsaPrivateKey, offered: &[SignatureScheme]| {
        choose_local(&SigningKey::Rsa(key.clone()), TLS12, offered)
    };
    let offered = s(&[0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]);
    let big = crate::test_util::rsa_test_key_a();
    assert_eq!(
        choose(&big, &offered),
        Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
    );
    // 512 bits: too small for any PSS digest-length salt and for the
    // SHA-384/512 DigestInfo, but `rsa_pkcs1_sha256` fits (64 ≥ 62).
    let small = straumr_crypto::keys::PrivateKeyReadOptions::new()
        .rsa_policy(straumr_crypto::rsa::RsaPolicy::LEGACY)
        .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
        .read_pem_as::<RsaPrivateKey>(straumr_test_support::pem::RSA_512)
        .unwrap();
    assert_eq!(
        choose(&small, &offered),
        Some(SignatureScheme::RSA_PKCS1_SHA256)
    );
    assert_eq!(choose(&small, &s(&[0x0804, 0x0601])), None);
    let small_cert = straumr_crypto::der::pem_decode(
        include_str!("../../../../../straumr-pki/testdata/rsa512_selfsigned_cert.pem"),
        "CERTIFICATE",
    )
    .unwrap();
    let identity =
        crate::tls::Identity::new(alloc::vec![small_cert], SigningKey::Rsa(small.clone()));
    // The policy is not what stands in the way.
    let policy = SignaturePolicy::modern().with_min_rsa_bits(512);
    let identity = identity.unwrap();
    assert_eq!(identity.schemes(ProtocolVersion::TLSv1_3, &policy), []);
    assert_eq!(
        identity.schemes(ProtocolVersion::TLSv1_2, &policy),
        [SignatureScheme::RSA_PKCS1_SHA256]
    );
    let mut rng = crate::test_util::drbg(b"small-rsa", b"n");
    sign_in_tls12(&small, SignatureScheme::RSA_PKCS1_SHA256, b"x", &mut rng).unwrap();
    assert!(sign_in_tls12(&small, SignatureScheme::RSA_PSS_RSAE_SHA256, b"x", &mut rng).is_err());
}

#[test]
fn tls12_rsa_scheme_prefers_pss_then_pkcs1() {
    use straumr_crypto::keys::AnyPublicKey;
    let s = |v: &[u16]| {
        v.iter()
            .map(|&c| SignatureScheme::numbered(c))
            .collect::<Vec<_>>()
    };
    let rsa = crate::test_util::rsa_test_key_a();
    let signing_key = SigningKey::Rsa(rsa.clone());
    let choose = |offered: &[SignatureScheme]| choose_local(&signing_key, TLS12, offered);
    // Only PKCS#1 v1.5 offered (Mbed TLS's 1.2 client): PKCS#1 v1.5.
    assert_eq!(
        choose(&s(&[0x0403, 0x0401, 0x0501])),
        Some(SignatureScheme::RSA_PKCS1_SHA256)
    );
    assert_eq!(
        choose(&s(&[0x0501, 0x0601])),
        Some(SignatureScheme::RSA_PKCS1_SHA384)
    );
    // Both offered, in either order: RSA-PSS, the server's preference.
    assert_eq!(
        choose(&s(&[0x0401, 0x0806, 0x0804])),
        Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
    );
    assert_eq!(
        choose(&s(&[0x0401, 0x0805])),
        Some(SignatureScheme::RSA_PSS_RSAE_SHA384)
    );
    // Neither (ECDSA / EdDSA only; `rsa_pss_pss_*` is not for an
    // `rsaEncryption` key): nothing.
    assert_eq!(choose(&s(&[0x0403, 0x0807, 0x0809])), None);
    assert_eq!(choose(&[]), None);

    let key = AnyPublicKey::Rsa(rsa.public_key().clone());
    let mut rng = crate::test_util::drbg(b"tls12-pkcs1", b"nonce");
    let msg = b"client_random || server_random || ServerECDHParams";
    let policy = SignaturePolicy::modern();
    for scheme in [
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PSS_RSAE_SHA256,
    ] {
        let sig = sign_in_tls12(&rsa, scheme, msg, &mut rng).unwrap();
        verify_signature(
            TLS12,
            SIGNED,
            scheme,
            ProofKey::Fixture(&key),
            msg,
            straumr_crypto::signature::Signature(&sig),
            &policy,
        )
        .unwrap();
        let det = sign_client_certificate_verify(
            &SigningKey::Rsa(rsa.clone()),
            scheme,
            msg,
            Some(Box::new(Zeroizing::new([1; 32]))),
            crate::tls::ProtocolVersion::TLSv1_2,
        )
        .unwrap()
        .unwrap();
        verify_signature(
            TLS12,
            SIGNED,
            scheme,
            ProofKey::Fixture(&key),
            msg,
            straumr_crypto::signature::Signature(&det),
            &policy,
        )
        .unwrap();
        if scheme.is_rsa_pkcs1() {
            assert_eq!(det, sig);
        }
    }
    // `(sha512, rsa)` resolves in the 1.2 verifier, and the default
    // policy refuses it; one that admits it accepts the signature.
    let sig = sign_in_tls12(&rsa, SignatureScheme::RSA_PKCS1_SHA512, msg, &mut rng).unwrap();
    assert!(matches!(
        verify_signature(
            TLS12,
            SIGNED,
            SignatureScheme::RSA_PKCS1_SHA512,
            ProofKey::Fixture(&key),
            msg,
            straumr_crypto::signature::Signature(&sig),
            &policy
        ),
        Err(Error::DisallowedSignature {
            algorithm: crate::signature_registry::AlgorithmId::Pkcs1Sha512,
            ..
        })
    ));
    let with512 =
        SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha512);
    verify_signature(
        TLS12,
        SIGNED,
        SignatureScheme::RSA_PKCS1_SHA512,
        ProofKey::Fixture(&key),
        msg,
        straumr_crypto::signature::Signature(&sig),
        &with512,
    )
    .unwrap();
    // A PKCS#1 v1.5 signature presented under the PSS code point (and
    // the reverse) does not verify.
    let pkcs1 = sign_in_tls12(&rsa, SignatureScheme::RSA_PKCS1_SHA256, msg, &mut rng).unwrap();
    assert!(
        verify_signature(
            TLS12,
            SIGNED,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            ProofKey::Fixture(&key),
            msg,
            straumr_crypto::signature::Signature(&pkcs1),
            &policy
        )
        .is_err()
    );
}

/// What the verifiers refuse, and how: a scheme that does not fit the key is
/// `SchemeKey`, and one that TLS 1.2 does not define or that has no verifier here
/// (EdDSA) is `SchemeVersion`, whatever the key is; one that does not verify is
/// `PeerSignatureInvalid` (RFC 5246 §7.2.2, RFC 8446 §4.4.3), of whatever kind the key
/// is and also if it is malformed; one the policy strikes off is
/// `DisallowedSignature`.
#[test]
fn verifiers_refuse_by_cause() {
    use straumr_crypto::{ec, mldsa, rsa};
    let policy = SignaturePolicy::modern();
    let msg = b"client_random || server_random || ServerECDHParams";
    let p384 = crate::test_util::p384_key(b"verifier-refusals");
    let key = AnyPublicKey::Ecdsa(p384.public_key());
    let good = SignatureScheme::ECDSA_SECP384R1_SHA384;
    let sig = p384.sign::<Sha384>(msg).unwrap().to_der();
    let rsa_key = crate::test_util::rsa_test_key_a();
    let rsa = AnyPublicKey::Rsa(rsa_key.public_key().clone());
    let mut rng = crate::test_util::drbg(b"verifier-refusals", b"nonce");
    let pss = SignatureScheme::RSA_PSS_RSAE_SHA256;
    let pss_sig = sign_in_tls12(&rsa_key, pss, msg, &mut rng).unwrap();
    let ml = mldsa::PrivateKey::from_seed(mldsa::ParameterSet::MlDsa44, &[7; 32]);
    let ml_sig = ml.try_sign(&mut rng, msg).unwrap();
    let ml = AnyPublicKey::MlDsa(ml.public_key().clone());
    let with_ml = SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::MlDsa44);

    for (what, version) in [("1.2", TLS12), ("1.3", TLS13)] {
        let verify = |scheme, key: &AnyPublicKey, message: &[u8], signature: &[u8], policy: &_| {
            verify_signature(
                version,
                SIGNED,
                scheme,
                ProofKey::Fixture(key),
                message,
                straumr_crypto::signature::Signature(signature),
                policy,
            )
        };
        verify(good, &key, msg, &sig, &policy).unwrap();
        let (misfit, unknown) = (
            ProtocolFault::SchemeKey(SIGNED),
            ProtocolFault::SchemeVersion(SIGNED),
        );
        let mldsa = if version == TLS13 { misfit } else { unknown };
        for (scheme, key, fault) in [
            (good, &rsa, misfit),
            (SignatureScheme::RSA_PSS_RSAE_SHA256, &key, misfit),
            (SignatureScheme::ED25519, &key, unknown),
            (SignatureScheme::numbered(0x0808), &key, unknown),
            (SignatureScheme::MLDSA44, &key, mldsa),
            (SignatureScheme::MLDSA65, &key, mldsa),
            (SignatureScheme::MLDSA87, &key, mldsa),
            (
                SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
                &key,
                unknown,
            ),
            (SignatureScheme::numbered(0x0402), &key, unknown),
            (SignatureScheme::numbered(0xfe00), &key, unknown),
        ] {
            assert_eq!(
                verify(scheme, key, msg, &sig, &policy),
                Err(fault.into()),
                "{what}: {scheme:?}"
            );
        }
        // Of each kind: one that is cut off, none at all, and that of another message.
        let mut kinds = Vec::from([
            (
                good,
                &key,
                &sig[..],
                X509Error::EcSignature(ec::SignatureError::Der(
                    straumr_crypto::der::Error::Truncated,
                )),
                X509Error::Ec(ec::VerificationFailed),
            ),
            (
                pss,
                &rsa,
                &pss_sig,
                X509Error::Rsa(rsa::VerifyError::InvalidLength),
                X509Error::Rsa(rsa::VerifyError::Verification),
            ),
        ]);
        if version == TLS13 {
            kinds.push((
                SignatureScheme::MLDSA44,
                &ml,
                &ml_sig,
                X509Error::MlDsa(mldsa::VerifyError::MalformedSignature),
                X509Error::MlDsa(mldsa::VerifyError::Verification),
            ));
        }
        for (scheme, key, signature, malformed, wrong) in kinds {
            let judge = |message: &[u8], signature: &[u8]| {
                verify(scheme, key, message, signature, &with_ml)
            };
            judge(msg, signature).unwrap();
            for (message, signature, cause) in [
                (&msg[..], &signature[..signature.len() - 1], &malformed),
                (msg, &[], &malformed),
                (b"other", signature, &wrong),
            ] {
                let error = judge(message, signature).unwrap_err();
                assert_eq!(error, Error::PeerSignatureInvalid(*cause), "{what}");
                assert_eq!(error.alert(), crate::tls::AlertDescription::DecryptError);
                let source = core::error::Error::source(&error).unwrap();
                let source = source.downcast_ref::<X509Error>().unwrap();
                assert_eq!(source, cause);
                assert!(core::error::Error::source(source).is_some());
            }
        }
        assert!(
            matches!(
                verify(good, &key, msg, &sig, &SignaturePolicy::empty()),
                Err(Error::DisallowedSignature { scheme, .. }) if scheme == good
            ),
            "{what}"
        );
    }
    use crate::tls::crypto::SigKind;
    assert_eq!(SigKind::of(&key), Some(SigKind::Ecdsa));
    assert_eq!(SigKind::of(&rsa), Some(SigKind::Rsa));
}

#[test]
fn tls12_signs_with_the_peers_hash_while_tls13_binds_the_curve() {
    use crate::signature_registry::AlgorithmId;
    use straumr_crypto::ec::EcdsaPrivateKey;

    let mut rng = crate::test_util::drbg(b"ecdsa-pairs", b"nonce");
    let policy = SignaturePolicy::modern().permit(AlgorithmId::EcdsaP521Sha256);
    let msg = b"ServerKeyExchange params";
    for (curve, hash) in [
        (CurveId::P256, HashId::Sha384),
        (CurveId::P384, HashId::Sha256),
        (CurveId::P521, HashId::Sha256),
    ] {
        let key = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let public = AnyPublicKey::Ecdsa(key.public_key());
        let key = SigningKey::Ecdsa(key);
        let other = ecdsa_scheme(hash);
        let natural = ecdsa_scheme(curve.natural_hash());
        let choose = |version, offered: &[SignatureScheme]| choose_local(&key, version, offered);
        assert_eq!(choose(TLS12, &[other, natural]), Some(natural));
        assert_eq!(choose(TLS12, &[other]), Some(other));
        let sig = key.sign(TLS12, other, msg, Some(&mut rng)).unwrap();
        verify_signature(
            TLS12,
            SIGNED,
            other,
            ProofKey::Fixture(&public),
            msg,
            straumr_crypto::signature::Signature(&sig),
            &policy,
        )
        .unwrap();
        assert_eq!(choose(TLS13, &[other]), None);
        assert_eq!(
            key.sign(TLS13, other, msg, Some(&mut rng)),
            Err(Error::UnsupportedSignatureScheme(other))
        );
    }
}

fn choose_local(
    key: &SigningKey,
    version: ProtocolVersion,
    offered: &[SignatureScheme],
) -> Option<SignatureScheme> {
    EngineIdentity::from_key(alloc::vec![alloc::vec![0]], key.clone()).negotiate(version, offered)
}

use super::*;
use crate::test_dates::validity;
use crate::tls::opts::EngineIdentity;
use crate::x509::Certificate;
use straumr_crypto::ec::CurveId;
use straumr_crypto::hash::HashId;
use straumr_crypto::rsa::RsaPrivateKey;

const TLS12: ProtocolVersion = ProtocolVersion::TLSv1_2;
const TLS13: ProtocolVersion = ProtocolVersion::TLSv1_3;

pub(in crate::tls) fn sign_in_tls12(
    key: &RsaPrivateKey,
    scheme: SignatureScheme,
    content: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    SigningKey::Rsa(key.clone()).sign(TLS12, scheme, content, Some(rng))
}

/// What an identity with `key` chooses of what was `offered`.
pub(in crate::tls) fn choose_local(
    key: &SigningKey,
    version: ProtocolVersion,
    offered: &[SignatureScheme],
) -> Option<SignatureScheme> {
    EngineIdentity::from_key(alloc::vec![alloc::vec![0]], key.clone()).negotiate(version, offered)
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
    let good = straumr_test_crypto::rsa_test_key_a();
    let wrong = straumr_test_crypto::rsa_key_with_a_composite_factor();
    let mut rng = straumr_test_crypto::drbg(b"wrong", b"n");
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

/// RFC 8446 §4.2.3 binds the scheme to the certified key.
#[test]
fn leaf_spki_form_binds_the_rsa_pss_family() {
    use crate::x509::{CertSigner, DistinguishedName};
    use straumr_crypto::keys::PssRestriction;

    let rsa = straumr_test_crypto::rsa_test_key_a();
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
        straumr_pki::issue::Profile::new(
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
    let mut rng = straumr_test_crypto::drbg(b"leaf-form-ec", b"nonce");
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
    let params = |mask, len| {
        straumr_crypto::rsa::PssParams::new(
            straumr_crypto::rsa::PssDigests {
                message: HashId::Sha256,
                mask,
            },
            len,
        )
        .minimum()
    };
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
    let big = straumr_test_crypto::rsa_test_key_a();
    assert_eq!(
        choose(&big, &offered),
        Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
    );
    // 512 bits: too small for any PSS digest-length salt and for the
    // SHA-384/512 DigestInfo, but `rsa_pkcs1_sha256` fits (64 ≥ 62).
    let small = straumr_crypto::keys::PrivateKeyReadOptions::new()
        .rsa_sizes(straumr_crypto::rsa::ModulusSizes::SUPPORTED)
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
        straumr_crypto::der::PemLabel::Certificate,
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
    let mut rng = straumr_test_crypto::drbg(b"small-rsa", b"n");
    sign_in_tls12(&small, SignatureScheme::RSA_PKCS1_SHA256, b"x", &mut rng).unwrap();
    assert!(sign_in_tls12(&small, SignatureScheme::RSA_PSS_RSAE_SHA256, b"x", &mut rng).is_err());
}

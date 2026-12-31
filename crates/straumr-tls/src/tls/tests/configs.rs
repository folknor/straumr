//! What `build` makes of a policy, an identity and a choice of trust, and what it refuses.

use super::options::*;
use crate::signature_registry::SignatureScheme;
use crate::tls::NamedGroup::{Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519, X25519MlKem768};
use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};
use crate::tls::SupportedCipherSuite as Suite;
use crate::tls::pair::run;
use crate::tls::{
    AlertDescription, ClientAuth, ClientConfig, ClientConfigBuilder, ClientPolicy, ConfigError,
    Connection, Error, Identity, IssuerPolicy, Mismatch, PolicySetting, PrivateAuthentication,
    PrivateExchange, ProtocolVersion, RetryRequest, ServerConfig, ServerConfigBuilder,
    ServerIdentity, ServerPolicy, SigningKey, Trust,
};
use crate::x509::CertSigner;
use alloc::sync::Arc;
use alloc::{format, vec, vec::Vec};
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_crypto::rsa::RsaPrivateKey;

fn ecdsa(curve: CurveId) -> Identity {
    ecdsa_from(b"configs", curve)
}

fn ecdsa_from(seed: &[u8], curve: CurveId) -> Identity {
    let mut rng = crate::test_util::drbg(seed, b"n");
    let key = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
    let leaf = self_signed(&CertSigner::Ecdsa(&key), &validity());
    Identity::new(vec![leaf], SigningKey::Ecdsa(key)).unwrap()
}

/// With 2048 bits.
fn rsa() -> Identity {
    let key = crate::test_util::rsa_test_key_a().to_pkcs1_der();
    let key = RsaPrivateKey::from_pkcs1_der(&key).unwrap();
    let leaf = self_signed(&CertSigner::Rsa(&key), &validity());
    Identity::new(vec![leaf], SigningKey::Rsa(key)).unwrap()
}

/// The P-384 one, with its key elsewhere, which lists `schemes`.
fn listing(schemes: &[SignatureScheme]) -> Identity {
    let chain = ecdsa(CurveId::P384).chain().as_slice().to_vec();
    let schemes = schemes.to_vec();
    Identity::new(chain, SigningKey::External { schemes }).unwrap()
}

fn external() -> Identity {
    listing(&[
        SignatureScheme::ED25519,
        SignatureScheme::ECDSA_SECP384R1_SHA384,
    ])
}

#[test]
fn only_usable_external_schemes_are_retained() {
    let good = SignatureScheme::ECDSA_SECP384R1_SHA384;
    let identity = listing(&[good, SignatureScheme::ED25519, good].repeat(1024));
    let SigningKey::External { schemes } = identity.key().as_ref() else {
        unreachable!()
    };
    assert_eq!(schemes, &[good]);
    assert!(schemes.capacity() <= crate::signature_registry::SCHEMES.len());
}

/// An external key that has nothing for TLS 1.3 to use is refused in either role.
#[test]
fn an_external_key_needs_a_scheme_of_tls13() {
    use SignatureScheme as Scheme;
    for schemes in [
        &[][..],
        &[Scheme::numbered(0xffff)],
        // Of TLS 1.2 alone, and only a name.
        &[Scheme::RSA_PKCS1_SHA256],
        &[Scheme::ED25519],
        // Not of this key.
        &[Scheme::ECDSA_SECP256R1_SHA256, Scheme::RSA_PSS_RSAE_SHA256],
    ] {
        let identity = listing(schemes);
        let refused = Some(ConfigError::IdentityNotPermitted(
            crate::tls::IdentityRefusal::Both {
                tls12: crate::tls::IdentityExclusion::SigningMode,
                tls13: crate::tls::IdentityExclusion::NoScheme,
            },
        ));
        let client = ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
            .identity(identity.clone());
        assert_eq!(client.build().err(), refused, "{schemes:?}");
        let server = ServerConfig::builder(ServerPolicy::public(), identity);
        assert_eq!(server.build().err(), refused, "{schemes:?}");
    }
}

// Share the peer fixtures with the compiler's policy matrices.
#[path = "../config/identity_tests.rs"]
mod identity_tests;
use identity_tests::serves;

fn trusting(policy: ClientPolicy, identity: &Identity) -> crate::tls::ClientTargetBuilder {
    ClientConfig::builder(
        policy,
        Trust::roots(roots_of(identity.chain().leaf())).unwrap(),
    )
    .server_name(HOST)
    .verification_time(now())
}

const fn beyond(setting: PolicySetting) -> ConfigError {
    ConfigError::NotInProfile(setting)
}

#[test]
fn rsa_suites_still_allow_an_ecdsa_client() {
    let public = ClientPolicy::public;
    // A client that offers RSA suites alone signs with P-384 all the same.
    let policy = public()
        .versions(&[TLSv1_2])
        .cipher_suites(&[Suite::EcdheRsaAes128GcmSha256]);
    let (server, own) = (rsa(), ecdsa(CurveId::P384));
    let client = trusting(policy, &server).identity(own.clone());
    let asking = ServerConfig::builder(ServerPolicy::public(), server)
        .verification_time(now())
        .client_auth(
            ClientAuth::new(
                roots_of(own.chain().leaf()),
                crate::tls::ClientAuthMode::Required,
            )
            .unwrap(),
        );
    let mut server = Connection::server(&asking.build().unwrap());
    let mut client = Connection::client(&client.build().unwrap()).unwrap();
    let out = run(&mut client, &mut server);
    assert_eq!((out.client, out.server), (Ok(()), Ok(())));
    assert_eq!(
        server.peer_signature_scheme(),
        Some(SignatureScheme::ECDSA_SECP384R1_SHA384)
    );
}

/// The hello that is sent is what the configuration says, with whatever changes it.
#[test]
fn a_configuration_offers_what_it_says() {
    use crate::tls::codec::{ClientHello, ExtensionType, extension as ext};
    let public = ClientPolicy::public;
    for (policy, identity, issuers) in [
        (public(), None, None),
        (public(), Some(external()), None),
        (public().no_256_bit_authentication(), Some(external()), None),
        (public(), None, Some(IssuerPolicy::refuse_p256())),
        (
            public().tls13_only(),
            None,
            Some(IssuerPolicy::refuse_p256()),
        ),
        (public().versions(&[TLSv1_2]), Some(rsa()), None),
        (ClientPolicy::private(), Some(ecdsa(CurveId::P384)), None),
    ] {
        let mut client = ClientConfig::builder(policy, Trust::in_a_stranger()).server_name(HOST);
        if let Some(identity) = identity {
            client = client.identity(identity);
        }
        if let Some(issuers) = issuers {
            client = client.policy(|p| p.issuers(issuers));
        }
        let client = client.build().unwrap();
        let sent = Connection::client(&client).unwrap().pop();
        let hello = ClientHello::decode(&sent[9..]).unwrap();
        let schemes = |ty| {
            let list = crate::tls::HandshakeMessage::ClientHello.extension(ty);
            ext::find(&hello.extensions, ty)
                .map(|body| ext::parse_signature_algorithms(body, list).unwrap())
        };
        let offer = client.offer();
        assert_eq!(
            schemes(ExtensionType::SIGNATURE_ALGORITHMS).as_ref(),
            Some(&offer.signature_schemes)
        );
        assert_eq!(
            schemes(ExtensionType::SIGNATURE_ALGORITHMS_CERT).as_deref(),
            offer.certificate_schemes()
        );
        let suites: Vec<_> = hello.cipher_suites.iter().map(|s| s.codepoint()).collect();
        let expected: Vec<_> = offer.cipher_suites.iter().map(|s| s.codepoint()).collect();
        assert_eq!(suites, expected);
        let versions = ext::find(&hello.extensions, ExtensionType::SUPPORTED_VERSIONS);
        let versions = versions.map_or(1, |body| usize::from(body[0]) / 2);
        assert_eq!(versions, offer.versions().len());
    }
}

/// The policy stays as it was asked for. What one identity cannot use is there again for
/// the next.
#[test]
fn a_replaced_identity_starts_from_the_policy() {
    let policy = ServerPolicy::public().cipher_suites(&[
        Suite::EcdheRsaAes256GcmSha384,
        Suite::EcdheEcdsaAes256GcmSha384,
        Suite::EcdheRsaAes128GcmSha256,
        Suite::EcdheEcdsaAes128GcmSha256,
        Suite::Aes128GcmSha256,
    ]);
    let ca = CaFixture::new(b"configs-crl");
    let crl = ca.crl_der_revoking(1);
    let (leaf, _) = ca.issue(b"configs-leaf", HOST, 2, &validity());
    let response = ca.ocsp(&leaf, false);
    let stapling = |identity: ServerIdentity| {
        let own = identity.stapled_ocsp_response(response.clone()).unwrap();
        own.stapled_crl(crl.clone()).unwrap()
    };
    let mut server = ServerConfig::builder(policy.clone(), stapling(rsa().into()))
        .build()
        .unwrap();
    for (identity, suite) in [
        (rsa(), Suite::EcdheRsaAes256GcmSha384),
        (ecdsa(CurveId::P384), Suite::EcdheEcdsaAes256GcmSha384),
        (external(), Suite::Aes128GcmSha256),
        (rsa(), Suite::EcdheRsaAes256GcmSha384),
        (ecdsa(CurveId::P256), Suite::EcdheEcdsaAes256GcmSha384),
    ] {
        // What was stapled belonged to the one before.
        let staples = |server: &ServerConfig| {
            let own = server.identity();
            [own.ocsp_response().is_some(), own.crl().is_some()]
        };
        assert_eq!(staples(&server), [true; 2]);
        server = server
            .to_builder()
            .identity(identity.clone())
            .build()
            .unwrap();
        assert_eq!(staples(&server), [false; 2]);
        let own = server.identity().identity().clone();
        assert_eq!(own.chain(), identity.chain());
        assert_eq!(server.settings.policy, policy);
        let renewed = server.to_builder().identity(stapling(own.into()));
        server = renewed.build().unwrap();
        // Whatever else is changed leaves them alone.
        server = server.to_builder().alpn(vec![]).build().unwrap();
        assert_eq!(staples(&server), [true; 2]);

        let old = serves(&server).contains(&TLSv1_2);
        assert_eq!(old, !identity.is_external());
        if old {
            let client = unverifying_client(TLSv1_2, TLSv1_2).build().unwrap();
            let mut client = Connection::client(&client).unwrap();
            let out = run(&mut client, &mut Connection::server(&server));
            assert_eq!((out.client, out.server), (Ok(()), Ok(())));
            assert_eq!(client.negotiated_cipher_suite(), Some(suite));
        }
    }
    // A signer goes with the identity that it is for.
    let key = crate::test_util::p384_key(b"plugin");
    let leaf = self_signed(&CertSigner::Ecdsa(&key), &validity());
    let signer = Arc::new(crate::tls::LocalSigner::new(SigningKey::Ecdsa(key)).unwrap());
    let plugin = Identity::with_signer(vec![leaf], signer).unwrap();
    let server = server.to_builder().identity(plugin).build().unwrap();
    assert!(matches!(
        server.engines.broker,
        crate::tls::identity::Broker::Device(_)
    ));
    assert!(!server.identity().identity().is_external());
    assert_eq!(serves(&server), [TLSv1_3]);
    let server = server.to_builder().identity(rsa()).build().unwrap();
    assert!(matches!(
        server.engines.broker,
        crate::tls::identity::Broker::Inline
    ));
}

struct Anyone;
impl crate::tls::CertificateVerifier for Anyone {
    fn verify(
        &self,
        _: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        Ok(())
    }
    fn blocks(&self) -> bool {
        true
    }
}

/// Trust that cannot enforce the private profile is none for it.
#[test]
fn the_private_profile_has_no_exceptions() {
    let build = |change: fn(ClientConfigBuilder) -> ClientConfigBuilder| {
        let client = ClientConfig::builder(ClientPolicy::private(), Trust::in_a_stranger());
        change(client).build().err()
    };
    assert_eq!(build(|b| b), None);
    for (change, expected) in [
        (
            (|b| b.trust(Trust::dangerously_accept_invalid_certificates()))
                as fn(ClientConfigBuilder) -> ClientConfigBuilder,
            beyond(PolicySetting::UncheckedCertificates),
        ),
        (
            |b| b.trust(Trust::in_a_stranger().dangerously_accept_invalid_hostnames()),
            beyond(PolicySetting::UncheckedNames),
        ),
        (
            |b| {
                let trust = Trust::platform_verifier(Arc::new(Anyone));
                b.trust(trust.dangerously_accept_invalid_hostnames())
            },
            beyond(PolicySetting::UncheckedNames),
        ),
        (
            |b| b.require_extended_master_secret(false),
            beyond(PolicySetting::ExtendedMasterSecret),
        ),
        (
            |b| b.policy(|p| p.issuers(IssuerPolicy::accept_p256())),
            beyond(PolicySetting::Issuers),
        ),
        (
            |b| {
                let named = [crate::CertSha256::of_der(&[7; 32])];
                b.policy(|p| p.issuers(IssuerPolicy::only_private_p256(named)))
            },
            beyond(PolicySetting::Issuers),
        ),
        (
            |b| b.trust(Trust::platform_verifier(Arc::new(Anyone))),
            ConfigError::PlatformVerifierConflict(crate::tls::PlatformConflict::ChainSignatures),
        ),
        #[cfg(feature = "system-trust")]
        (
            |b| b.trust(Trust::delegate(native())),
            ConfigError::PlatformVerifierConflict(crate::tls::PlatformConflict::ChainSignatures),
        ),
    ] {
        assert_eq!(build(change), Some(expected));
    }
    let server = ServerConfig::builder(ServerPolicy::private(), ecdsa(CurveId::P384));
    let server = server.require_extended_master_secret(false).build();
    assert_eq!(
        server.err(),
        Some(beyond(PolicySetting::ExtendedMasterSecret))
    );
}

/// The verifier of a machine, which nobody asks here.
#[cfg(feature = "system-trust")]
fn native() -> crate::tls::trust::PlatformVerifier {
    crate::tls::trust::PlatformVerifier::System(Arc::new(straumr_pki::system::Machine::unasked()))
}

/// What a verifier in place of the built-in one can stand beside. It decides about the
/// signatures of a chain and is not told of a policy for them, so only the public one goes
/// with it. What a handshake permits is still up to us.
#[test]
fn a_platform_verifier_goes_with_public_chains_only() {
    use crate::tls::PlatformConflict;
    let public = ClientPolicy::public;
    let base = ClientConfig::builder(public(), Trust::platform_verifier(Arc::new(Anyone)));
    let lists = base
        .crls(CaFixture::new(b"trust conflicts").crl_revoking(1))
        .verification_time(now());
    assert_eq!(
        lists.check(),
        Err(ConfigError::PlatformVerifierConflict(
            PlatformConflict::Crls
        ))
    );
    let both = lists.certificate_verifier(Arc::new(Anyone));
    let first = ConfigError::PlatformVerifierConflict(PlatformConflict::AdditionalVerifier);
    assert_eq!(both.check(), Err(first.clone()));
    assert_eq!(both.build().err(), Some(first));
    let conflict = Some(ConfigError::PlatformVerifierConflict(
        crate::tls::PlatformConflict::ChainSignatures,
    ));
    #[cfg(feature = "system-trust")]
    let machine = || Some(native());
    #[cfg(not(feature = "system-trust"))]
    let machine = || None;
    let opaque = || crate::tls::trust::PlatformVerifier::Opaque(Arc::new(Anyone));
    for (policy, expected) in [
        (public(), None),
        (public().tls13_only(), None),
        (public().hybrid_only(), None),
        (public().no_256_bit_authentication(), conflict.clone()),
        (public().min_rsa_bits(2048), None),
        (public().min_rsa_bits(4096), conflict.clone()),
    ] {
        for verifier in [Some(opaque()), machine()].into_iter().flatten() {
            let client = ClientConfig::builder(policy.clone(), Trust::delegate(verifier));
            assert_eq!(client.build().err(), expected, "{policy:?}");
        }
    }
    // The path of the machine is known, so its issuers can be judged.
    let strict = public().issuers(IssuerPolicy::refuse_p256());
    let build = |v| {
        ClientConfig::builder(strict.clone(), Trust::delegate(v))
            .build()
            .err()
    };
    assert_eq!(
        build(opaque()),
        Some(ConfigError::PlatformVerifierConflict(
            crate::tls::PlatformConflict::IssuerPathUnavailable
        ))
    );
    assert_eq!(machine().and_then(build), None);
    // Nothing is checked, and what is asked of the leaf still holds.
    for policy in [
        public().min_rsa_bits(4096),
        public().no_256_bit_authentication(),
    ] {
        let client =
            ClientConfig::builder(policy, Trust::dangerously_accept_invalid_certificates());
        client.build().unwrap();
    }
}

/// Without verification the policy still decides about the leaf's key.
#[test]
fn unchecked_certificates_are_held_to_the_policy_all_the_same() {
    use crate::tls::refusal::expect::*;
    // It would not be shown to this client by a server that keeps to its offer. So this one
    // shows it and signs with a key that the client does take.
    let p256 = ecdsa(CurveId::P256).chain().as_slice().to_vec();
    let liar = SigningKey::Ecdsa(crate::test_util::p384_key(b"configs-liar"));
    let strict = ClientPolicy::public().no_256_bit_authentication();
    for (identity, policy) in [
        (Identity::unchecked(p256, liar), strict.tls13_only()),
        // The size cannot be said in the offer.
        (rsa(), ClientPolicy::public().min_rsa_bits(3072)),
        (
            rsa(),
            ClientPolicy::public()
                .min_rsa_bits(3072)
                .versions(&[TLSv1_2]),
        ),
    ] {
        let server = ServerConfig::builder(ServerPolicy::public(), identity);
        let server = server.build().unwrap();
        let client =
            ClientConfig::builder(policy, Trust::dangerously_accept_invalid_certificates())
                .server_name(HOST);
        let mut client = Connection::client(&client.build().unwrap()).unwrap();
        let out = run(&mut client, &mut Connection::server(&server));
        assert_eq!(
            why(out.client),
            Fault::positioned(Reason::DisallowedKey, crate::tls::ChainIndex(0))
        );
        assert_eq!(
            out.server.unwrap_err().peer_alert(),
            Some(AlertDescription::BadCertificate)
        );
        assert!(!client.is_handshake_complete());
    }
}

/// HTTP/2 has demands of its own on TLS 1.2, which are asked of what is offered in the end.
#[test]
fn h2_is_offered_only_where_it_can_be_spoken() {
    let public = ClientPolicy::public;
    let refused = Some(ConfigError::Http2Baseline(crate::tls::Http2Baseline::Curve));
    let suite = Some(ConfigError::Http2Baseline(crate::tls::Http2Baseline::Suite));
    let build = |policy: &ClientPolicy, protocols: &[&[u8]], identity: Option<Identity>| {
        let protocols = protocols.iter().map(|p| p.to_vec()).collect();
        let mut client =
            ClientConfig::builder(policy.clone(), Trust::in_a_stranger()).alpn(protocols);
        if let Some(identity) = identity {
            client = client.identity(identity);
        }
        client.build().err()
    };
    let only12 = public().versions(&[TLSv1_2]).key_exchange_groups(&[X25519]);
    let error = build(&only12, &[b"h2"], None).unwrap();
    assert_eq!(Some(error.clone()), refused);
    let report = format!("{error}");
    assert!(report.contains("P-256") && report.contains("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
    assert_eq!(
        build(&only12.tls13_only(), &[b"h2"], None),
        Some(ConfigError::NoUsableVersions)
    );
    let other_suite = public().cipher_suites(&[
        Suite::Aes128GcmSha256,
        Suite::EcdheRsaAes256GcmSha384,
        Suite::EcdheEcdsaAes128GcmSha256,
    ]);
    for (policy, expected) in [
        (public(), None),
        (public().no_256_bit_key_exchange(), None),
        (
            public().versions(&[TLSv1_2]).no_256_bit_key_exchange(),
            None,
        ),
        (public().no_256_bit_key_exchange().tls13_only(), None),
        (public().hybrid_only(), None),
        (other_suite.clone(), suite.clone()),
        // Without RSA its suites are gone.
        (public().min_rsa_bits(u32::MAX), suite),
        (ClientPolicy::private(), None),
    ] {
        assert_eq!(build(&policy, &[b"http/1.1", b"h2"], None), expected);
        assert_eq!(build(&policy, &[b"http/1.1"], None), None);
    }
    // An external key turns TLS 1.2 off, and with it the demands.
    assert_eq!(build(&other_suite, &[b"h2"], Some(external())), None);
}

/// A server does not choose `h2` in TLS 1.2. If it has nothing else for a client that asks,
/// it says so instead of going on without.
#[test]
fn a_server_speaks_h2_in_tls13_alone() {
    let connect = |version, ours: &[&[u8]], theirs: &[&[u8]]| {
        let list = |protocols: &[&[u8]]| protocols.iter().map(|p| p.to_vec()).collect();
        let server = ServerConfig::builder(ServerPolicy::public(), ecdsa(CurveId::P384));
        let server = server.alpn(list(ours)).build().unwrap();
        let client = unverifying_client(version, version).alpn(list(theirs));
        let mut client = Connection::client(&client.build().unwrap()).unwrap();
        let mut server = Connection::server(&server);
        let out = run(&mut client, &mut server);
        out.server
            .map(|()| server.alpn_selected().map(<[u8]>::to_vec))
    };
    let (h1, h2): (&[u8], &[u8]) = (b"http/1.1", b"h2");
    let chosen = |p: &[u8]| Ok(Some(p.to_vec()));
    let none = || Err(Error::NoApplicationProtocol);
    for (ours, theirs, old, new) in [
        (&[h2][..], &[h2, h1][..], none(), chosen(h2)),
        (&[h2, h1], &[h2, h1], chosen(h1), chosen(h2)),
        (&[h2, h1], &[h2], none(), chosen(h2)),
        (&[h2], &[], Ok(None), Ok(None)),
        (&[h2, h1], &[], Ok(None), Ok(None)),
        (&[], &[h2], Ok(None), Ok(None)),
    ] {
        assert_eq!(connect(TLSv1_2, ours, theirs), old, "{ours:?} {theirs:?}");
        assert_eq!(connect(TLSv1_3, ours, theirs), new, "{ours:?} {theirs:?}");
    }
}

#[test]
fn a_server_refuses_an_unsuccessful_or_damaged_ocsp_response() {
    use crate::x509::{OcspError, OcspErrorStatus};
    use core::error::Error as _;

    let own = ServerIdentity::new(ecdsa(CurveId::P384));
    let refused = |der| own.clone().stapled_ocsp_response(der).err().unwrap();
    let cause = OcspError::Unsuccessful(OcspErrorStatus::TryLater);
    let error = refused(vec![0x30, 3, 0x0a, 1, 3]);
    assert_eq!(error, ConfigError::StapledOcsp(cause.clone()));
    assert_eq!(
        error.source().unwrap().downcast_ref::<OcspError>(),
        Some(&cause)
    );

    for der in [vec![], vec![0x30, 3, 0x0a, 1]] {
        assert!(matches!(
            refused(der),
            ConfigError::StapledOcsp(OcspError::Invalid(_))
        ));
    }
}

/// The setter refuses what no version can send, before it reads it, and `build` what the
/// versions of the server cannot.
#[test]
fn an_ocsp_response_is_held_to_the_versions_that_send_it() {
    use crate::x509::{Certificate, ResponseData};
    use straumr_crypto::der::{encode_octet_string, encode_sequence};

    let own = ServerIdentity::new(ecdsa(CurveId::P384));
    let refused = |size| own.clone().stapled_ocsp_response(vec![0; size]).err();
    assert_eq!(
        refused((1 << 24) - 4),
        Some(ConfigError::StatusTooLarge {
            size: 1 << 24,
            maximum: (1 << 24) - 1
        })
    );
    assert!(matches!(
        refused((1 << 24) - 5),
        Some(ConfigError::StapledOcsp(_))
    ));

    let key = ecdsa_key(b"large-ocsp");
    let signer = CertSigner::Ecdsa(&key);
    let cert = Certificate::from_der(self_signed(&signer, &validity())).unwrap();
    let from = crate::x509::Time::utc(2030, 1, 1, 0, 0, 0);
    let response = ResponseData::good(&cert, &cert, from, None)
        .unwrap()
        .embed(encode_sequence(&encode_octet_string(&[0; 1 << 16])))
        .sign(&signer)
        .unwrap()
        .to_der()
        .to_vec();
    assert!(response.len() > 1 << 16);
    let size = response.len() + 8;
    let own = own.stapled_ocsp_response(response).unwrap();
    for (versions, expected) in [
        (&[TLSv1_2][..], None),
        (
            &[TLSv1_3],
            Some(ConfigError::StaplesTooLarge {
                size,
                maximum: 65535,
            }),
        ),
        (
            &[TLSv1_2, TLSv1_3],
            Some(ConfigError::StaplesTooLarge {
                size,
                maximum: 65535,
            }),
        ),
    ] {
        let policy = ServerPolicy::public().versions(versions);
        let server = ServerConfig::builder(policy, own.clone()).build();
        assert_eq!(server.err(), expected, "{versions:?}");
    }
}

/// The name may come later, and nothing else.
#[test]
fn what_cannot_be_used_is_no_configuration() {
    let public = || ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger());
    let nameless = public().build().unwrap();
    assert_eq!(
        nameless.unnamed().err(),
        Some(crate::tls::ConfigError::NameRequired)
    );
    let name = crate::tls::ReferenceName::parse(HOST).unwrap();
    Connection::client(&nameless.with_server_name(name)).unwrap();

    // An OCSP response has a message of its own in TLS 1.2, with 24 bits for the length.
    let staple = |versions: &[ProtocolVersion], size: usize| {
        let policy = ServerPolicy::public().versions(versions);
        let own = ServerIdentity::new(ecdsa(CurveId::P384));
        ServerConfig::builder(policy, own.with_ocsp_size(size))
            .build()
            .err()
    };
    let large = Some(ConfigError::StaplesTooLarge {
        size: (1 << 16) + 8,
        maximum: 65535,
    });
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        assert_eq!(staple(versions, 1), None);
        let old = versions == [TLSv1_2];
        assert_eq!(staple(versions, 1 << 16), large.clone().filter(|_| !old));
    }
    // The largest one that is accepted can be sent.
    let policy = ServerPolicy::public().versions(&[TLSv1_2]);
    let own = ServerIdentity::new(ecdsa(CurveId::P384)).with_ocsp_size((1 << 24) - 5);
    let server = ServerConfig::builder(policy, own).build().unwrap();
    let client = unverifying_client(TLSv1_2, TLSv1_2).build().unwrap();
    let mut client = Connection::client(&client).unwrap();
    let mut server = Connection::server(&server);
    server.feed(&client.pop()).unwrap();
    assert!(server.pop().len() > 1 << 24);
}

/// A verifier that waits says so in either role, so that a driver can take it off the
/// executor.
#[test]
fn a_blocking_verifier_is_announced_by_both_roles() {
    let server = || ServerConfig::builder(ServerPolicy::public(), ecdsa(CurveId::P384));
    let checked = || server().certificate_verifier(Arc::new(Anyone));
    assert_eq!(
        checked().build().err(),
        Some(ConfigError::ClientAuthRequired)
    );
    let lists = CaFixture::new(b"client checks").crl_revoking(1);
    assert_eq!(
        server().crls(lists).build().err(),
        Some(ConfigError::ClientAuthRequired)
    );
    for required in [false, true] {
        let auth = ClientAuth::new(
            crate::tls::trust::a_strangers_root(),
            if required {
                crate::tls::ClientAuthMode::Required
            } else {
                crate::tls::ClientAuthMode::Optional
            },
        )
        .unwrap();
        let cfg = checked().client_auth(auth).build().unwrap();
        let changed = cfg
            .client_auth()
            .unwrap()
            .clone()
            .with_roots(crate::tls::trust::a_strangers_root())
            .unwrap();
        assert_eq!(changed.required(), required);
        let cfg = cfg.to_builder().client_auth(changed).build().unwrap();
        assert!(Connection::server(&cfg).verifier_blocks());
        let off = cfg.to_builder().without_client_auth().build().unwrap();
        assert!(off.client_auth().is_none());
        assert!(!Connection::server(&off).verifier_blocks());
    }
    let client =
        ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger()).server_name(HOST);
    let client = client.certificate_verifier(Arc::new(Anyone)).build();
    let client = Connection::client(&client.unwrap()).unwrap();
    assert!(client.verifier_blocks());
}

/// The private profile end to end, with client certificates.
#[test]
fn private_ends_meet() {
    let server = ecdsa_from(b"private server", CurveId::P384);
    let client = ecdsa_from(b"private client", CurveId::P384);
    let serving = ServerConfig::builder(ServerPolicy::private(), server.clone())
        .verification_time(now())
        .client_auth(
            ClientAuth::new(
                roots_of(client.chain().leaf()),
                crate::tls::ClientAuthMode::Required,
            )
            .unwrap(),
        )
        .build()
        .unwrap();
    // Each trusts the other's certificate and not its own.
    let mistaken = trusting(ClientPolicy::private(), &client).identity(client.clone());
    let mut c = Connection::client(&mistaken.build().unwrap()).unwrap();
    let out = run(&mut c, &mut Connection::server(&serving));
    assert!(out.client.unwrap_err().certificate().is_some());
    let mistaken = trusting(ClientPolicy::private(), &server).identity(server.clone());
    let mut c = Connection::client(&mistaken.build().unwrap()).unwrap();
    let out = run(&mut c, &mut Connection::server(&serving));
    assert!(out.server.unwrap_err().certificate().is_some());

    let private = trusting(ClientPolicy::private(), &server).identity(client.clone());
    let mut c = Connection::client(&private.build().unwrap()).unwrap();
    let mut s = Connection::server(&serving);
    let out = run(&mut c, &mut s);
    assert_eq!((out.client, out.server), (Ok(()), Ok(())));
    for (end, peer) in [(&c, &server), (&s, &client)] {
        assert_eq!(end.peer_certificates(), Some(peer.chain()));
        let info = end.handshake_info().unwrap();
        assert_eq!(info.version(), TLSv1_3);
        assert_eq!((info.group(), info.retried()), (Secp384r1MlKem1024, false));
        assert_eq!(
            info.peer_signature_scheme(),
            Some(SignatureScheme::ECDSA_SECP384R1_SHA384)
        );
    }
    // One that would do worse is refused before anything is negotiated, and so is every profile
    // without this hybrid. The private one with the other hybrid has to be asked for.
    let public = ClientPolicy::public;
    let other = PrivateExchange::X25519MlKem768;
    for policy in [
        public().key_exchange_groups(&[Secp384r1, X25519]),
        public().key_exchange_groups(&[X25519MlKem768]),
        ClientPolicy::private_with(other, PrivateAuthentication::P384),
    ] {
        let theirs = trusting(policy, &server).build().unwrap();
        let mut c = Connection::client(&theirs).unwrap();
        let out = run(&mut c, &mut Connection::server(&serving));
        assert_eq!(out.server, Err(Error::NothingInCommon(Mismatch::Group)));
    }
}

/// With X25519MLKEM768 one end can be private while the other still has the public profile.
#[test]
fn a_private_end_with_the_public_hybrid_meets_a_public_one() {
    let server = ecdsa_from(b"private server", CurveId::P384);
    let (hybrid, p384) = (PrivateExchange::X25519MlKem768, PrivateAuthentication::P384);
    for (ours, theirs) in [
        (
            ClientPolicy::private_with(hybrid, p384),
            ServerPolicy::public(),
        ),
        (
            ClientPolicy::public(),
            ServerPolicy::private_with(hybrid, p384),
        ),
    ] {
        let theirs = ServerConfig::builder(theirs, server.clone()).build();
        let ours = trusting(ours, &server).build().unwrap();
        let mut c = Connection::client(&ours).unwrap();
        let mut s = Connection::server(&theirs.unwrap());
        let out = run(&mut c, &mut s);
        assert_eq!((out.client, out.server), (Ok(()), Ok(())));
        assert_eq!(c.handshake_info().unwrap().group(), X25519MlKem768);
    }
}

/// What a server says that has nothing in common with a client, and what is left of it at
/// the client: the alert, with what it had offered.
#[test]
fn a_refusal_of_the_offer_says_what_was_offered() {
    let p384 = ecdsa(CurveId::P384);
    let public = ClientPolicy::public;
    let serve = |policy: ServerPolicy, identity: &Identity| {
        ServerConfig::builder(policy, identity.clone())
            .build()
            .unwrap()
    };
    let public_server = || ServerPolicy::public();
    for (client, server, what) in [
        (
            public().key_exchange_groups(&[Secp256r1]),
            serve(public_server(), &p384),
            Mismatch::Group,
        ),
        // The curve of the certificate, in TLS 1.2, whatever else that leaves out.
        (
            public().versions(&[TLSv1_2]).key_exchange_groups(&[X25519]),
            serve(public_server(), &p384),
            Mismatch::Group,
        ),
        (
            public()
                .tls13_only()
                .cipher_suites(&[Suite::Aes128GcmSha256]),
            serve(
                public_server().cipher_suites(&[Suite::Aes256GcmSha384]),
                &p384,
            ),
            Mismatch::CipherSuite,
        ),
        (
            public()
                .versions(&[TLSv1_2])
                .cipher_suites(&[Suite::EcdheRsaAes128GcmSha256]),
            serve(public_server(), &rsa())
                .to_builder()
                .identity(p384.clone())
                .build()
                .unwrap(),
            Mismatch::SignatureScheme,
        ),
        (
            ClientPolicy::private_with(
                PrivateExchange::X25519MlKem768,
                PrivateAuthentication::P384,
            ),
            serve(public_server(), &rsa()),
            Mismatch::SignatureScheme,
        ),
        // The server has excluded the private hybrid.
        (
            ClientPolicy::private(),
            serve(
                public_server().key_exchange_groups(&[X25519MlKem768]),
                &p384,
            ),
            Mismatch::Group,
        ),
    ] {
        let config = trusting(client, &p384).build().unwrap();
        let mut client = Connection::client(&config).unwrap();
        let out = run(&mut client, &mut Connection::server(&server));
        let refused = Error::NothingInCommon(what);
        assert_eq!(refused.peer_alert(), None);
        assert_eq!(out.server, Err(refused));
        let error = out.client.unwrap_err();
        assert_eq!(error.peer_alert(), Some(AlertDescription::HandshakeFailure));
        let Error::OfferRefused(refusal) = &error else {
            panic!("{error:?}")
        };
        assert_eq!(refusal.offer(), config.offer());
        assert_eq!(refusal.after_retry(), None);
        let said = format!("{error:#}");
        assert!(said.contains("handshake_failure (40)"), "{said}");
        for version in config.offer().versions() {
            assert!(said.contains(&format!("{version}")), "{said}");
        }
        for group in &config.offer().groups {
            assert!(said.contains(group.name()), "{said}");
        }
        for suite in &config.offer().cipher_suites {
            assert!(said.contains(suite.name()), "{said}");
        }
        for scheme in &config.offer().signature_schemes {
            assert!(said.contains(&format!("{scheme}")), "{said}");
        }
    }
    // A TLS 1.3 server and a client without that version differ in the version.
    let old = trusting(public().versions(&[TLSv1_2]), &p384);
    let mut client = Connection::client(&old.build().unwrap()).unwrap();
    let mut server = Connection::server(&serve(public_server().tls13_only(), &p384));
    let out = run(&mut client, &mut server);
    assert_eq!(
        out.server,
        Err(crate::tls::VersionFault::NoTls13Offered.into())
    );
    assert_eq!(
        out.client.unwrap_err().peer_alert(),
        Some(AlertDescription::ProtocolVersion)
    );
}

/// Only an alert in place of the server's hello is about the offer. One that comes in the
/// same piece as the hello is not, and one after a retry says what was asked for.
#[test]
fn the_offer_is_blamed_only_before_the_servers_hello() {
    const ALERT: [u8; 7] = [21, 3, 3, 0, 2, 2, 40];
    let p384 = ecdsa(CurveId::P384);
    let server = |policy: ServerPolicy| {
        let server = ServerConfig::builder(policy, p384.clone());
        Connection::server(&server.build().unwrap())
    };
    let public = ClientPolicy::public;
    // One version each, and both.
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        let config = trusting(public().versions(versions), &p384);
        let config = config.build().unwrap();
        let start = || {
            let mut client = Connection::client(&config).unwrap();
            let hello = client.pop();
            (client, hello)
        };
        let (mut client, _) = start();
        let error = client.feed(&ALERT).unwrap_err();
        let Error::OfferRefused(refusal) = &error else {
            panic!("{error:?}")
        };
        assert_eq!(refusal.after_retry(), None);
        // The connection is as dead as after any alert.
        assert_eq!(client.feed(&ALERT), Err(Error::InappropriateState));

        for served in versions {
            let (mut client, hello) = start();
            let mut server = server(ServerPolicy::public().versions(&[*served]));
            server.feed(&hello).unwrap();
            let flight = server.pop();
            // All that it has to say, and the alert as it is protected then.
            server.abort_with_alert(AlertDescription::HandshakeFailure);
            let both = [flight, server.pop()].concat();
            assert_eq!(
                client.feed(&both),
                Err(Error::AlertReceived(AlertDescription::HandshakeFailure)),
                "{versions:?} {served:?}"
            );
        }

        if versions.contains(&TLSv1_3) {
            let (mut client, hello) = start();
            let policy = ServerPolicy::public().key_exchange_groups(&[Secp384r1MlKem1024]);
            let mut server = server(policy.tls13_only());
            server.feed(&hello).unwrap();
            let mut retry = server.pop();
            retry.extend(ALERT);
            let error = client.feed(&retry).unwrap_err();
            let Error::OfferRefused(refusal) = &error else {
                panic!("{error:?}")
            };
            assert_eq!(
                refusal.after_retry(),
                Some(RetryRequest::Group {
                    group: Secp384r1MlKem1024,
                    cookie: false
                })
            );
            // The first hello had no key for it.
            assert_eq!(refusal.offer().first_shares, [X25519MlKem768, Secp384r1]);
        }
    }
}

/// A common application protocol alone does not settle ALPN. The server must
/// be able to send the selection, in ServerHello or EncryptedExtensions.
#[test]
fn tls12_and_tls13_withhold_alpn_when_the_server_cannot_answer() {
    let protocols = || vec![b"http/1.1".to_vec()];
    let policy = ServerPolicy::public();
    let config = ServerConfig::builder(policy, ecdsa(CurveId::P384))
        .alpn(protocols())
        .build()
        .unwrap();
    for version in [TLSv1_2, TLSv1_3] {
        let offer = unverifying_client(version, version)
            .policy(|p| p.key_exchange_groups(&[X25519]))
            .alpn(protocols())
            .build()
            .unwrap();
        let mut client = Connection::client(&offer).unwrap();
        let mut server = Connection::server(&config);
        assert_eq!(
            server.feed(&client.pop()),
            Err(Error::NothingInCommon(Mismatch::Group))
        );
        assert_eq!(server.alpn_selected(), None, "{version:?}");
    }
}

#[test]
fn tls12_and_tls13_report_alpn_with_the_servers_answer() {
    let protocols = || vec![b"http/1.1".to_vec()];
    let chosen = Some(&b"http/1.1"[..]);
    let offer = unverifying_client(TLSv1_2, TLSv1_3)
        .alpn(protocols())
        .build()
        .unwrap();
    for version in [TLSv1_2, TLSv1_3] {
        let policy = ServerPolicy::public()
            .versions(&[version])
            .key_exchange_groups(&[Secp384r1MlKem1024, Secp384r1]);
        let config = ServerConfig::builder(policy, ecdsa(CurveId::P384))
            .alpn(protocols())
            .build()
            .unwrap();
        let mut server = Connection::server(&config);
        let mut client = Connection::client(&offer).unwrap();
        server.feed(&client.pop()).unwrap();
        if version == TLSv1_3 {
            assert!(server.hello_retry_request_used());
            assert_eq!(server.negotiated_version(), Some(TLSv1_3));
            assert_eq!(server.alpn_selected(), None);
            client.feed(&server.pop()).unwrap();
            assert_eq!(client.negotiated_version(), Some(TLSv1_3));
            server.feed(&client.pop()).unwrap();
        }
        assert_eq!(server.alpn_selected(), chosen);
        assert_eq!(client.alpn_selected(), None);
        client.feed(&server.pop()).unwrap();
        assert_eq!(client.alpn_selected(), chosen);
        let result = run(&mut client, &mut server);
        assert_eq!((result.client, result.server), (Ok(()), Ok(())));
    }
}

/// A live WebSocket can outlast several identity reloads. The established
/// engine must keep neither the key nor the chain alive on its own.
#[test]
fn an_established_server_releases_its_key_but_keeps_user_callbacks() {
    struct Sink;
    impl crate::tls::KeyLog for Sink {
        fn log(&self, _: crate::tls::KeyLogRecord<'_>) {}
    }
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        for &version in versions {
            let own = ecdsa(CurveId::P384);
            let key = Arc::downgrade(own.key());
            let client = trusting(ClientPolicy::public().versions(&[version]), &own)
                .build()
                .unwrap();
            let mut client = Connection::client(&client).unwrap();
            let sink = Arc::new(Sink);
            let callback = Arc::downgrade(&sink);
            let config = ServerConfig::builder(ServerPolicy::public().versions(versions), own)
                .key_log(sink)
                .build()
                .unwrap();
            let mut server = Connection::server(&config);
            drop(config);
            assert!(key.upgrade().is_some());
            let outcome = run(&mut client, &mut server);
            assert_eq!((outcome.client, outcome.server), (Ok(()), Ok(())));
            assert!(server.is_handshake_complete());
            assert!(key.upgrade().is_none());
            assert!(callback.upgrade().is_some());
            drop(server);
            assert!(callback.upgrade().is_none());
        }
    }
}

#[test]
fn binding_is_checked_again_when_trust_changes() {
    let target = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .build()
    .unwrap()
    .unnamed()
    .unwrap();
    let changed = target.to_builder().trust(Trust::in_a_stranger());
    assert_eq!(changed.check(), Err(ConfigError::NameRequired));
    assert_eq!(changed.build().err(), Some(ConfigError::NameRequired));
}

#[test]
fn settings_need_a_version_that_can_use_them() {
    let public = |version| {
        ClientConfig::builder(
            ClientPolicy::public().versions(&[version]),
            Trust::in_a_stranger(),
        )
    };
    let crl = public(TLSv1_2).request_stapled_crl(true);
    assert_eq!(crl.check(), Err(ConfigError::CrlWithoutTls13));
    assert_eq!(crl.build().err(), Some(ConfigError::CrlWithoutTls13));
    let legacy = public(TLSv1_3).require_extended_master_secret(false);
    assert_eq!(legacy.check(), Err(ConfigError::LegacyEmsWithoutTls12));
    assert_eq!(
        legacy.build().err(),
        Some(ConfigError::LegacyEmsWithoutTls12)
    );
    let server = ServerConfig::builder(ServerPolicy::public(), external())
        .require_extended_master_secret(false);
    assert_eq!(server.check(), Err(ConfigError::LegacyEmsWithoutTls12));
    assert_eq!(
        server.build().err(),
        Some(ConfigError::LegacyEmsWithoutTls12)
    );
}

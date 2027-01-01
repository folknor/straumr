//! What each end reports when a peer is refused, over the wire: the reason and
//! the certificate it is about at the end that refuses, the alert at the other.

use super::options::*;
use crate::signature_registry::{AlgorithmId, SignaturePolicy, SignatureScheme};
use crate::tls::connection::tests::pair::run;
use crate::tls::refusal::expect::*;
use crate::tls::{
    AlertDescription, CertificateError, CertificatePolicy, CertificateVerifier, ClientAuth,
    ClientConfig, ClientPolicy, ClientTargetBuilder, Connection, Error, Identity, NamedGroup,
    PeerCertificates, ProtocolVersion, ServerConfig, ServerConfigBuilder, ServerPolicy, SigningKey,
    Trust, VerifierError,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use alloc::{string::ToString, sync::Arc, vec, vec::Vec};
use core::error::Error as _;
use straumr_crypto::keys::AnyPublicKey;

const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3];

type Verdict = Result<(), Error>;

/// The verdict of the client and of the server.
fn connect(client: ClientTargetBuilder, server: ServerConfigBuilder) -> (Verdict, Verdict) {
    let client = client.build().unwrap();
    let server = server.build().unwrap();
    let out = run(
        &mut Connection::client(&client).unwrap(),
        &mut Connection::server(&server),
    );
    (out.client, out.server)
}

fn hears(code: u8) -> Verdict {
    Err(Error::AlertReceived(AlertDescription::from_u8(code)))
}

/// A server that shows `chain` whatever it is, and signs with `key`.
fn impostor(v: ProtocolVersion, chain: Vec<Vec<u8>>, key: SigningKey) -> ServerConfigBuilder {
    let policy = ServerPolicy::public().versions(&[v]);
    ServerConfig::builder(policy, Identity::unchecked(chain, key))
}

/// Both ends of one kind of connection, where either can be the one that
/// refuses.
struct Ends {
    ca: CaFixture,
    server: (Vec<u8>, SigningKey),
    client: (Vec<u8>, SigningKey),
}

impl Ends {
    fn new() -> Self {
        let ca = CaFixture::new(b"refusal-ca");
        Self {
            server: ca.issue(b"refusal-server", HOST, 2, &validity()),
            client: ca.issue(b"refusal-client", "client.example", 3, &validity()),
            ca,
        }
    }

    /// A server that asks for no certificate.
    fn server(&self, v: ProtocolVersion) -> ServerConfigBuilder {
        server_builder(v, v, vec![self.server.0.clone()], self.server.1.clone())
    }

    /// A server that insists on one.
    fn asking(&self, v: ProtocolVersion) -> ServerConfigBuilder {
        self.server(v)
            .client_auth(
                ClientAuth::new(self.ca.roots(), crate::tls::ClientAuthMode::Required).unwrap(),
            )
            .dated(now())
    }

    /// A client that has one, and takes any server.
    fn identified(&self, v: ProtocolVersion) -> ClientTargetBuilder {
        unverifying_client(v, v)
            .identity(Identity::new(vec![self.client.0.clone()], self.client.1.clone()).unwrap())
    }
}

/// A peer without the key its certificate names is told so, and nothing is said
/// against the certificate (RFC 8446 section 4.4.3, RFC 5246 section 7.4.8).
#[test]
fn a_peer_without_the_key_of_its_certificate_is_no_bad_certificate() {
    let ends = Ends::new();
    let stolen = SigningKey::Ecdsa(p256_key(b"refusal-other"));
    let wrong = Error::PeerSignatureInvalid(crate::x509::Error::Ec(
        straumr_crypto::ec::VerificationFailed,
    ));
    for v in VERSIONS {
        let client = verifying_client(v, v, ends.ca.roots());
        let server = impostor(v, vec![ends.server.0.clone()], stolen.clone());
        let expected = (Err(wrong.clone()), hears(51));
        assert_eq!(connect(client, server), expected, "{v:?}");

        let client = unverifying_client(v, v).identity(Identity::unchecked(
            vec![ends.client.0.clone()],
            stolen.clone(),
        ));
        let expected = (hears(51), Err(wrong.clone()));
        assert_eq!(connect(client, ends.asking(v)), expected, "{v:?}");
    }
}

/// TLS 1.2 and TLS 1.3 give one scheme number to two things: ECDSA with SHA-256 and
/// any curve, and with P-256. Whichever of the two a policy permits, a P-256 key
/// may sign in both versions, since that is what either says. The leaves are pinned, so
/// no signature in a chain comes first.
#[test]
fn a_policy_means_the_same_in_both_versions() {
    let ends = Ends::new();
    for id in [
        AlgorithmId::EcdsaP256Sha256,
        AlgorithmId::EcdsaSha256AnyCurve,
    ] {
        for v in VERSIONS {
            let policy = SignaturePolicy::empty().permit(id);
            // No P-384 among the groups, or a TLS 1.2 server could have such a key.
            let client = verifying_client(v, v, roots_of(&ends.server.0))
                .policy(|p| p.with_groups(&[NamedGroup::X25519, NamedGroup::Secp256r1]))
                .policy(|p| p.with_signatures(policy.clone()));
            let fine = (Ok(()), Ok(()));
            assert_eq!(
                connect(
                    client,
                    ends.server(v)
                        .policy(|p| p.with_groups(&[NamedGroup::X25519]))
                ),
                fine,
                "{id} {v:?}"
            );
            let server = ends.server(v);
            assert_eq!(asking_under(&ends, v, policy, server), fine, "{id} {v:?}");
        }
    }
}

/// `server`, which has clients authenticate by `policy` and does so itself, and a client with
/// a P-256 key.
fn asking_under(
    ends: &Ends,
    v: ProtocolVersion,
    policy: SignaturePolicy,
    server: ServerConfigBuilder,
) -> (Verdict, Verdict) {
    let server = server
        .client_auth(
            ClientAuth::new(
                roots_of(&ends.client.0),
                crate::tls::ClientAuthMode::Required,
            )
            .unwrap(),
        )
        .dated(now())
        .policy(|p| p.with_signatures(policy));
    connect(ends.identified(v), server)
}

/// A TLS 1.2 server has no words for the curves of clients. One that takes the offer
/// with another curve is refused, and the error names what would have to be permitted.
/// If nothing is with its key, the key is at fault.
#[test]
fn a_signature_outside_the_policy_names_the_algorithm() {
    let ends = Ends::new();
    let v = ProtocolVersion::TLSv1_2;
    // The server has an RSA key, so that it can sign under both policies.
    let rsa = straumr_test_crypto::rsa_test_key_a().to_pkcs1_der();
    let rsa = straumr_crypto::rsa::RsaPrivateKey::from_pkcs1_der(&rsa).unwrap();
    let leaf = self_signed(&CertSigner::Rsa(&rsa), &validity());
    let server = || server_builder(v, v, vec![leaf.clone()], SigningKey::Rsa(rsa.clone()));
    let p384 = SignaturePolicy::empty()
        .permit(AlgorithmId::PssRsaeSha256)
        .permit(AlgorithmId::EcdsaP384Sha256);
    let mixed = p384.clone().permit(AlgorithmId::EcdsaP256Sha384);
    let refused = Error::DisallowedSignature {
        scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        algorithm: AlgorithmId::EcdsaP256Sha256,
    };
    assert_eq!(
        asking_under(&ends, v, mixed, server()),
        (hears(51), Err(refused))
    );
    let (told, refused) = asking_under(&ends, v, p384, server());
    assert_eq!(
        refused,
        Err(Fault::positioned(Reason::DisallowedKey, crate::tls::ChainIndex(0)).into())
    );
    told.unwrap_err();
}

/// The certificates of a TLS 1.2 client are signed as the server asks, or it has none
/// for it. It keeps to itself who it is, and an optional request ends well. TLS 1.3
/// permits a fallback chain (RFC 9846 §4.5.1.2).
#[test]
fn a_client_sends_no_chain_that_the_server_cannot_take() {
    let ends = Ends::new();
    // The client's leaf is signed with SHA-256.
    let sha384 = SignaturePolicy::empty()
        .permit(AlgorithmId::EcdsaP256Sha384)
        .permit(AlgorithmId::EcdsaP384Sha384);
    let key = straumr_test_crypto::p384_key(b"unlisted client");
    let public = AnyPublicKey::Ecdsa(key.public_key());
    let leaf = ends.ca.certify(&public, "client.example", 9, &validity());
    let own = self_signed(&CertSigner::Ecdsa(&key), &validity());
    // An authority that says outside that it is signed with SHA-384, and inside that it is not.
    let mut torn = ends.ca.certify(&public, "torn.example", 10, &validity());
    let sha256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let outer = torn.windows(8).rposition(|w| w == sha256).unwrap();
    torn[outer + 7] = 0x03;
    // One whose algorithm is listed, and whose key cannot be read.
    let mut blurred = own.clone();
    let on_curve = straumr_crypto::der::encode_oid(straumr_crypto::algorithm_oid::SECP384R1);
    let curve = blurred
        .windows(on_curve.len())
        .position(|w| w == on_curve)
        .unwrap();
    blurred[curve + on_curve.len() - 1] ^= 0x40;
    for (chain, listed) in [
        (vec![leaf], false),
        (vec![own.clone(), blurred], false),
        (vec![own.clone(), torn], false),
        (vec![own.clone()], true),
    ] {
        for required in [false, true] {
            let v = ProtocolVersion::TLSv1_2;
            // `Identity::new` refuses the one that contradicts itself.
            let shown = Identity::unchecked(chain.clone(), SigningKey::Ecdsa(key.clone()));
            let client = unverifying_client(v, v).identity(shown);
            // It signs under the same policy.
            let server = server_builder(v, v, vec![own.clone()], SigningKey::Ecdsa(key.clone()))
                .client_auth(
                    ClientAuth::new(
                        roots_of(&chain[0]),
                        if required {
                            crate::tls::ClientAuthMode::Required
                        } else {
                            crate::tls::ClientAuthMode::Optional
                        },
                    )
                    .unwrap(),
                )
                .dated(now())
                .policy(|p| p.with_signatures(sha384.clone()));
            let mut server = Connection::server(&server.build().unwrap());
            let out = run(
                &mut Connection::client(&client.build().unwrap()).unwrap(),
                &mut server,
            );
            let expected = if listed || !required {
                Ok(())
            } else {
                Err(Error::CertificateRequired)
            };
            assert_eq!(out.server, expected, "{listed} {required}");
            let seen = server.peer_certificates().is_some();
            assert_eq!(seen, listed, "{listed} {required}");
        }
    }
}

/// The server lists only what the key can sign the handshake with, and pins the leaf. That
/// the leaf signed itself with something else keeps nobody from showing it, neither where the
/// key has a second hash nor where RSA has a second padding.
///
/// A server of ours holds a self-signed pin to its list as well. So what it says of the leaf is
/// the proof that it was shown.
#[test]
fn tls12_shows_a_self_signed_leaf_whatever_it_signed_itself_with() {
    let v = ProtocolVersion::TLSv1_2;
    let ends = Ends::new();
    let ecdsa = straumr_test_crypto::p384_key(b"self-signed client");
    let rsa = straumr_test_crypto::rsa_test_key_a().to_pkcs1_der();
    let rsa = straumr_crypto::rsa::RsaPrivateKey::from_pkcs1_der(&rsa).unwrap();
    let ec_leaf = self_signed(&CertSigner::Ecdsa(&ecdsa), &validity());
    let rsa_leaf = self_signed(&CertSigner::Rsa(&rsa), &validity());
    let server_side = SignaturePolicy::empty().permit(AlgorithmId::EcdsaP256Sha256);
    for (leaf, key, listed) in [
        (
            ec_leaf,
            SigningKey::Ecdsa(ecdsa),
            AlgorithmId::EcdsaP384Sha256,
        ),
        (rsa_leaf, SigningKey::Rsa(rsa), AlgorithmId::Pkcs1Sha384),
    ] {
        let identity = Identity::new(vec![leaf.clone()], key).unwrap();
        let client = unverifying_client(v, v).identity(identity).build().unwrap();
        for required in [false, true] {
            let server = ends
                .server(v)
                .client_auth(
                    ClientAuth::new(
                        roots_of(&leaf),
                        if required {
                            crate::tls::ClientAuthMode::Required
                        } else {
                            crate::tls::ClientAuthMode::Optional
                        },
                    )
                    .unwrap(),
                )
                .dated(now())
                .policy(|p| p.with_signatures(server_side.clone().permit(listed)))
                .build()
                .unwrap();
            let mut server = Connection::server(&server);
            let out = run(&mut Connection::client(&client).unwrap(), &mut server);
            let unlisted =
                Fault::positioned(Reason::DisallowedAlgorithm, crate::tls::ChainIndex(0)).into();
            assert_eq!(out.server, Err(unlisted), "{listed:?} {required}");
        }
    }
}

/// The only chain is signed with SHA-256. The server advertises SHA-384
/// alone but trusts the leaf directly, so its issuer signature is immaterial.
#[test]
fn tls13_sends_a_fallback_chain_when_the_leaf_can_sign() {
    let v = ProtocolVersion::TLSv1_3;
    let ends = Ends::new();
    let key = straumr_test_crypto::p384_key(b"fallback");
    let public = AnyPublicKey::Ecdsa(key.public_key());
    let leaf = ends.ca.certify(&public, "client.example", 9, &validity());
    let identity = Identity::new(vec![leaf.clone()], SigningKey::Ecdsa(key.clone())).unwrap();
    let client = unverifying_client(v, v).identity(identity);
    let own = self_signed(&CertSigner::Ecdsa(&key), &validity());
    let server = server_builder(v, v, vec![own], SigningKey::Ecdsa(key))
        .client_auth(
            ClientAuth::new(roots_of(&leaf), crate::tls::ClientAuthMode::Required).unwrap(),
        )
        .dated(now())
        .policy(|p| {
            p.with_signatures(SignaturePolicy::empty().permit(AlgorithmId::EcdsaP384Sha384))
        });
    assert_eq!(connect(client, server), (Ok(()), Ok(())));
}

#[test]
fn client_external_signing_with_disjoint_schemes_sends_no_certificate() {
    let v = ProtocolVersion::TLSv1_3;
    let (_, leaf) = super::ecdsa_identity(b"external client", "client.example");
    let identity = Identity::new(
        vec![leaf.clone()],
        SigningKey::External {
            schemes: vec![SignatureScheme::ECDSA_SECP256R1_SHA256],
        },
    )
    .unwrap();
    let key = straumr_test_crypto::p384_key(b"server");
    let own = self_signed(&CertSigner::Ecdsa(&key), &validity());
    for required in [false, true] {
        let client = unverifying_client(v, v).identity(identity.clone());
        let server = server_builder(v, v, vec![own.clone()], SigningKey::Ecdsa(key.clone()))
            .client_auth(
                ClientAuth::new(
                    roots_of(&leaf),
                    if required {
                        crate::tls::ClientAuthMode::Required
                    } else {
                        crate::tls::ClientAuthMode::Optional
                    },
                )
                .unwrap(),
            )
            .policy(|p| {
                p.with_signatures(SignaturePolicy::empty().permit(AlgorithmId::EcdsaP384Sha384))
            });
        let mut server = Connection::server(&server.build().unwrap());
        let mut client = Connection::client(&client.build().unwrap()).unwrap();
        let out = run(&mut client, &mut server);
        assert!(client.signature_request().is_none());
        assert!(server.peer_certificates().is_none());
        if required {
            assert_eq!(out.server, Err(Error::CertificateRequired));
        } else {
            assert_eq!((out.client, out.server), (Ok(()), Ok(())));
            assert!(client.is_handshake_complete() && server.is_handshake_complete());
        }
    }
}

/// A list of signature schemes cannot be empty (RFC 8446 section 4.2.3). Where the
/// policy leaves a version none, that version is off.
#[test]
fn a_version_without_permitted_signatures_is_off() {
    use crate::tls::ConfigError;
    let ends = Ends::new();
    let (v12, v13) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    let none = || Err(ConfigError::NoUsableSignatureSchemes);
    for (permitted, lowest, highest, expected) in [
        (None, v12, v13, none()),
        // Only in certificates, and SHA-1 not even there.
        (Some(AlgorithmId::PssShake128), v12, v13, none()),
        (Some(AlgorithmId::Pkcs1Sha1), v12, v13, none()),
        // TLS 1.3 has neither for handshakes.
        (Some(AlgorithmId::Pkcs1Sha256), v12, v13, Ok(vec![v12])),
        (Some(AlgorithmId::EcdsaP384Sha256), v12, v13, Ok(vec![v12])),
        (Some(AlgorithmId::Pkcs1Sha256), v13, v13, none()),
        (
            Some(AlgorithmId::PssRsaeSha256),
            v12,
            v13,
            Ok(vec![v13, v12]),
        ),
    ] {
        let mut policy = SignaturePolicy::empty();
        if let Some(id) = permitted {
            policy = policy.permit(id);
        }
        let client = verifying_client(lowest, highest, ends.ca.roots())
            .policy(|p| p.with_groups(&[NamedGroup::Secp384r1]))
            .policy(|p| p.with_signatures(policy.clone()))
            .build();
        let versions = client.map(|client| client.offer().versions().to_vec());
        assert_eq!(versions, expected, "{permitted:?}");
    }
}

/// TLS 1.2 has no inner content type to count in a record size limit (RFC 8449
/// section 4), so it has one less at most. A hello for both versions keeps it.
#[test]
fn a_record_size_limit_is_announced_as_its_version_has_it() {
    use crate::tls::codec::{ClientHello, ExtensionType, ServerHello, extension as ext};
    let ends = Ends::new();
    let (v12, v13) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    // A record header and a handshake header are before the message.
    let limit = |extensions: &[(ExtensionType, Vec<u8>)]| {
        let body = ext::find(extensions, ExtensionType::RECORD_SIZE_LIMIT).unwrap();
        u16::from_be_bytes(body.try_into().unwrap())
    };
    for (lowest, highest, most) in [(v12, v12, 16384), (v12, v13, 16385), (v13, v13, 16385)] {
        for (set, expected) in [(16385, most), (16384, 16384), (64, 64)] {
            let set = crate::tls::RecordSizeLimit::new(set).unwrap();
            let config = unverifying_client(lowest, highest)
                .record_size_limit(set)
                .build()
                .unwrap();
            let mut client = Connection::client(&config).unwrap();
            let hello = client.pop();
            let sent = ClientHello::decode(&hello[9..]).unwrap();
            assert_eq!(limit(&sent.extensions), expected);

            let server = ends.server(v12).record_size_limit(set).build().unwrap();
            let mut server = Connection::server(&server);
            if lowest == v12 {
                server.feed(&hello).unwrap();
                let flight = server.pop();
                let end = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
                let answer = ServerHello::decode(&flight[9..end]).unwrap();
                assert_eq!(limit(&answer.extensions), set.bytes().min(16384));
            }
        }
    }
}

/// `certificate_required` is an alert of TLS 1.3 alone. A TLS 1.2 server that
/// misses a certificate says `handshake_failure` (RFC 5246 section 7.4.6).
#[test]
fn a_missing_client_certificate_has_the_alert_of_its_version() {
    let ends = Ends::new();
    for (v, code) in VERSIONS.into_iter().zip([40, 116]) {
        let expected = (hears(code), Err(Error::CertificateRequired));
        assert_eq!(connect(unverifying_client(v, v), ends.asking(v)), expected);
    }
}

/// Gives the same answer to every question.
struct Answers(VerifierError);
impl CertificateVerifier for Answers {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        Err(self.0.clone())
    }
}

/// `internal_error` means that the verifier could not check, however it is
/// spelled. A closure code goes out as the same alert, since it could not end a
/// handshake, and is a refusal all the same. So in either role, and for a
/// verifier in place of the built-in one as for one beside it.
#[test]
fn a_verifier_that_cannot_check_is_told_from_one_that_refuses() {
    use AlertDescription as A;
    let ends = Ends::new();
    let alert = |alert: A| VerifierError::from(alert);
    let reasoned = CertificateError::new(Reason::Purpose).with_alert(A::InternalError);
    // What the verifier says, the alert that goes out, and whether it could
    // check.
    for (answer, code, checked) in [
        (alert(A::InternalError), 80, false),
        (alert(A::from_u8(80)), 80, false),
        (reasoned.into(), 80, false),
        (VerifierError::unavailable("broken"), 80, false),
        (alert(A::CloseNotify), 80, true),
        (alert(A::from_u8(0)), 80, true),
        (alert(A::UserCanceled), 80, true),
        (alert(A::from_u8(90)), 80, true),
        (alert(A::from_u8(48)), 48, true),
        (alert(A::AccessDenied), 49, true),
        // Its own choice, in TLS 1.2 too.
        (alert(A::CertificateRequired), 116, true),
    ] {
        let verifier = || Arc::new(Answers(answer.clone()));
        let judge = |result: Verdict| {
            let error = result.unwrap_err();
            if checked {
                let VerifierError::Refused(refusal) = &answer else {
                    panic!("the answer is no refusal")
                };
                assert_eq!(error, Error::Certificate(refusal.clone()));
            } else {
                assert!(matches!(error, Error::VerifierUnavailable(_)), "{error:?}");
                assert_eq!(error.certificate(), None);
                let Error::VerifierUnavailable(unavailable) = &error else {
                    panic!("the verifier was there")
                };
                // What it said stays to be had, but nothing in the chain of
                // causes claims that the certificate was refused.
                match &answer {
                    VerifierError::Refused(refusal) => {
                        assert_eq!(unavailable.answer(), Some(refusal));
                        assert!(error.source().is_none());
                        let said = error.to_string();
                        assert!(said.ends_with("it answered internal_error"), "{said}");
                    }
                    VerifierError::Unavailable(_) => {
                        assert_eq!(unavailable.answer(), None);
                        assert_eq!(error.source().unwrap().to_string(), "broken");
                    }
                }
            }
        };
        for v in VERSIONS {
            let platform =
                ClientConfig::builder(ClientPolicy::public(), Trust::platform_verifier(verifier()))
                    .policy(|p| p.versions(&[v]))
                    .server_name(HOST);
            for client in [
                verifying_client(v, v, ends.ca.roots()).certificate_verifier(verifier()),
                unverifying_client(v, v).certificate_verifier(verifier()),
                platform,
            ] {
                let (client, server) = connect(client, ends.server(v));
                judge(client);
                assert_eq!(server, hears(code), "{v:?} {answer:?}");
            }
            let (client, server) = connect(
                ends.identified(v),
                ends.asking(v).certificate_verifier(verifier()),
            );
            judge(server);
            assert_eq!(client, hears(code), "{v:?} {answer:?}");
        }
    }
}

/// Without a time nothing can be judged, whoever would do it, and nobody's
/// certificate is to blame.
#[test]
fn without_a_clock_no_certificate_is_blamed() {
    let ends = Ends::new();
    let borrows = || Delegate::new(CertificatePolicy::new(ends.ca.roots()));
    for v in VERSIONS {
        let client = || {
            ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
                .policy(|p| p.versions(&[v]))
                .server_name(HOST)
                .clock(straumr_test_support::HandClock::undated())
        };
        let (result, server) = connect(
            client().trust(Trust::roots(ends.ca.roots()).unwrap()),
            ends.server(v),
        );
        assert_eq!(
            (result, server),
            (Err(Error::NoVerificationTime), hears(80))
        );
        // Only the verifier misses it, and `?` in it says what it missed.
        for client in [
            client()
                .trust(Trust::dangerously_accept_invalid_certificates())
                .certificate_verifier(borrows()),
            client().trust(Trust::platform_verifier(borrows())),
        ] {
            let (result, server) = connect(client, ends.server(v));
            let error = result.unwrap_err();
            assert!(matches!(error, Error::VerifierUnavailable(_)), "{error:?}");
            let cause = error.source().unwrap().downcast_ref::<Error>();
            assert_eq!(cause, Some(&Error::NoVerificationTime));
            assert_eq!(server, hears(80));
        }

        let server = ends
            .server(v)
            .client_auth(
                ClientAuth::new(ends.ca.roots(), crate::tls::ClientAuthMode::Required).unwrap(),
            )
            .clock(straumr_test_support::HandClock::undated());
        let expected = (hears(80), Err(Error::NoVerificationTime));
        assert_eq!(connect(ends.identified(v), server), expected);
    }
}

/// A platform says that an issuer is unknown, and only a look at the leaf tells
/// that there is none to know. Any closer answer stands as it is, and so does
/// one about another certificate.
#[test]
fn an_unknown_issuer_of_a_platform_is_made_out_as_self_signed() {
    use AlertDescription as A;
    let ends = Ends::new();
    let own_key = p256_key(b"refusal-own");
    let own = (
        self_signed(&CertSigner::Ecdsa(&own_key), &validity()),
        SigningKey::Ecdsa(own_key),
    );
    // Its own issuer by name alone, as after a change of keys.
    let renamed = {
        let key = p256_key(b"refusal-renamed");
        let name = DistinguishedName::common_name(HOST);
        let der = Certificate::fixture(
            &CertSigner::Ecdsa(&ends.ca.ca_key),
            &name,
            straumr_pki::issue::Profile::new(
                &name,
                &AnyPublicKey::Ecdsa(key.public_key()),
                &validity(),
                6,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&[HOST]),
        )
        .unwrap()
        .to_der()
        .to_vec();
        (der, SigningKey::Ecdsa(key))
    };
    let with = |reason: Reason| CertificateError::new(reason);
    let coded = Reason::Verifier {
        code: Some(crate::PlatformCode::Windows(7)),
    };
    for (answer, refined) in [
        (VerifierError::from(A::UnknownCa), true),
        (A::from_u8(48).into(), true),
        (Reason::UnknownIssuer.into(), true),
        (
            with(Reason::UnknownIssuer)
                .at(crate::tls::ChainIndex(0))
                .into(),
            true,
        ),
        (
            with(Reason::UnknownIssuer)
                .at(crate::tls::ChainIndex(1))
                .into(),
            false,
        ),
        (
            with(Reason::UnknownIssuer)
                .with_alert(A::AccessDenied)
                .into(),
            false,
        ),
        (with(coded).with_alert(A::UnknownCa).into(), false),
        (with(Reason::Expired).with_alert(A::UnknownCa).into(), false),
        (A::BadCertificate.into(), false),
    ] {
        let VerifierError::Refused(said) = &answer else {
            panic!("the answer is no refusal")
        };
        for v in VERSIONS {
            for (identity, self_signed) in [(&own, true), (&renamed, false), (&ends.server, false)]
            {
                let client = ClientConfig::builder(
                    ClientPolicy::public(),
                    Trust::platform_verifier(Arc::new(Answers(answer.clone()))),
                )
                .policy(|p| p.versions(&[v]))
                .server_name(HOST);
                let server = server_builder(v, v, vec![identity.0.clone()], identity.1.clone());
                let expected = if refined && self_signed {
                    refused(Reason::SelfSigned)
                } else {
                    Error::Certificate(said.clone())
                };
                let heard = hears(said.alert().as_u8());
                assert_eq!(connect(client, server), (Err(expected), heard), "{said:?}");
            }
        }
    }
}

/// A leaf whose key cannot sign, or is of no kind this crate knows, is refused
/// for its key, and one whose key cannot exist as malformed. The signature on
/// the leaf is in order, and whether the chain is verified makes no difference.
#[test]
fn a_leaf_with_a_key_that_is_no_use_is_refused_for_the_key() {
    use straumr_crypto::der::{encode_bit_string, encode_oid, encode_sequence};
    let ends = Ends::new();
    let agreement = AnyPublicKey::X25519(straumr_crypto::ec::X25519PublicKey::from_bytes([9; 32]));
    let unknown = encode_sequence(
        &[
            encode_sequence(&encode_oid(straumr_crypto::oid!(1, 2, 3, 4))),
            encode_bit_string(&[9; 32]),
        ]
        .concat(),
    );
    let mut off_curve = vec![4];
    off_curve.resize(65, 0);
    let p256 = [
        encode_oid(straumr_crypto::algorithm_oid::EC_PUBLIC_KEY),
        encode_oid(straumr_crypto::algorithm_oid::PRIME256V1),
    ]
    .concat();
    let impossible =
        encode_sequence(&[encode_sequence(&p256), encode_bit_string(&off_curve)].concat());
    let no_point = crate::x509::Error::EcKey(straumr_crypto::ec::Error::InvalidPoint);
    let signer = CertSigner::Ecdsa(&ends.ca.ca_key);
    let algorithm = signer.algorithm_identifier();
    for (spki, reason) in [
        (agreement.to_spki_der(), Reason::DisallowedKey),
        (unknown, Reason::DisallowedKey),
        (impossible, Reason::Malformed(Some(no_point))),
    ] {
        let tbs = straumr_pki::issue::fixtures::build_tbs_raw(
            5,
            &ends.ca.ca_name.to_der(),
            &DistinguishedName::common_name(HOST).to_der(),
            &validity(),
            &spki,
            &algorithm,
            &straumr_pki::issue::fixtures::legacy_extensions(false, &[HOST]),
        )
        .unwrap();
        let signature = signer.sign(&tbs).unwrap();
        let der =
            encode_sequence(&[tbs, algorithm.clone(), encode_bit_string(&signature)].concat());
        for v in VERSIONS {
            for client in [
                verifying_client(v, v, ends.ca.roots()),
                unverifying_client(v, v),
            ] {
                let server = impostor(v, vec![der.clone()], ends.server.1.clone());
                let expected = (Err(refused(reason.clone())), hears(42));
                assert_eq!(connect(client, server), expected, "{v:?}");
            }
        }
    }
}

/// The refusal names the certificate to look at, and what is wrong with it is
/// one step down the chain of causes. The leaf is fine.
#[test]
fn an_expired_intermediate_is_named() {
    let root = CaFixture::new(b"refusal-root");
    let key = p256_key(b"refusal-middle");
    let name = DistinguishedName::common_name("refusal-middle");
    let middle = |validity: &Validity| {
        Certificate::fixture(
            &CertSigner::Ecdsa(&root.ca_key),
            &root.ca_name,
            straumr_pki::issue::Profile::new(
                &name,
                &AnyPublicKey::Ecdsa(key.public_key()),
                validity,
                2,
                crate::x509::DeclaredRole::Ca { path_len: None },
            )
            .fixture_names(&[]),
        )
        .unwrap()
        .to_der()
        .to_vec()
    };
    let old = middle(
        &Validity::new(
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2021, 1, 1, 0, 0, 0),
        )
        .unwrap(),
    );
    let leaf_key = p256_key(b"refusal-below");
    let leaf = Certificate::fixture(
        &CertSigner::Ecdsa(&key),
        &name,
        straumr_pki::issue::Profile::new(
            &DistinguishedName::common_name(HOST),
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[HOST]),
    )
    .unwrap()
    .to_der()
    .to_vec();
    for v in VERSIONS {
        let connect = |middle: &[u8]| {
            let chain = vec![leaf.clone(), middle.to_vec()];
            let server = server_builder(v, v, chain, SigningKey::Ecdsa(leaf_key.clone()));
            connect(verifying_client(v, v, root.roots()), server)
        };
        assert_eq!(connect(&middle(&validity())), (Ok(()), Ok(())));
        let (client, server) = connect(&old);
        let error = client.unwrap_err();
        assert_eq!(server, hears(42));
        assert_eq!(
            why_err(&error),
            Fault::positioned(
                Reason::RejectedIssuerCandidate(Reason::Expired.into()),
                crate::tls::ChainIndex(1)
            )
        );
        let cause = error.source().unwrap().downcast_ref::<Reason>();
        assert_eq!(cause, Some(&Reason::Expired));
    }
}

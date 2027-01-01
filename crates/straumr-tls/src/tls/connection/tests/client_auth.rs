use super::*;
use crate::tls::refusal::expect::*;
use crate::tls::trust::a_strangers_root;

/// mTLS with an **external client** key: the client's `CertificateVerify`
/// is produced out-of-band via the suspend/resume API, and the server (which
/// requires and verifies client auth) completes the handshake - proving the
/// externally-produced client signature verified.
#[test]
fn client_mtls_external_signing_round_trips() {
    const ECDSA_SECP256R1_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (server_key, server_leaf) = ecdsa_identity(b"mtls-server", "srv.example");
    let (client_key, client_leaf) = ecdsa_identity(b"mtls-client", "cli.example");

    // Server: inline identity; requires + verifies client auth against the
    // client's self-signed cert as trust anchor.
    let mut roots = crate::tls::RootCertStore::new();
    roots.add_der(client_leaf.clone()).unwrap();
    let server_cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(
            alloc::vec![server_leaf],
            crate::tls::SigningKey::Ecdsa(server_key),
        )
        .unwrap(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .client_auth(crate::tls::ClientAuth::new(roots, crate::tls::ClientAuthMode::Required).unwrap())
    .build()
    .unwrap();

    // Client: external identity; does not verify the server here.
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .server_name("srv.example")
    .identity(
        Identity::new(
            alloc::vec![client_leaf],
            crate::tls::SigningKey::External {
                schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
            },
        )
        .unwrap(),
    )
    .build()
    .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut signed = false;
    // The client suspends to sign its own CertificateVerify.
    let drive = |client: &mut Connection| {
        if let Some(req) = client.signature_request() {
            assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
            let sig = client_key.sign::<Sha256>(&req.message).unwrap().to_der();
            client.provide_signature(sig).unwrap();
            signed = true;
        }
        client.drive()
    };
    let conn = &mut client;
    drive_pair(&mut Driven { conn, drive }, &mut server);
    assert!(
        signed,
        "the client must have requested an external signature"
    );
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "external-signed client mTLS handshake must complete and verify"
    );
}

/// A server that asks for a certificate and trusts `trusted`, and a client that has `own`.
fn asked(
    version: ProtocolVersion,
    trusted: RootCertStore,
    mode: ClientAuthMode,
    own: Option<(Vec<u8>, SigningKey)>,
) -> (Peer, Peer) {
    ends_with(
        version,
        |client| match own {
            Some((der, key)) => client.identity(Identity::new(alloc::vec![der], key).unwrap()),
            None => client,
        },
        |server| server.client_auth(ClientAuth::new(trusted, mode).unwrap()),
    )
}

/// A client with a certificate that the server trusts.
fn known(version: ProtocolVersion, mode: ClientAuthMode, own: (Vec<u8>, SigningKey)) {
    let (mut client, mut server) = asked(version, roots_of(&own.0), mode, Some(own));
    drive_pair(&mut client, &mut server);
    assert_eq!(server.peer_certificates().unwrap().as_slice().len(), 1);
    exchange(&mut client, &mut server);
}

/// RSA client certificates of both forms, and their key. The second one is for PSS with one
/// digest.
fn rsa_clients(digest: straumr_crypto::hash::HashId) -> [(Vec<u8>, SigningKey); 2] {
    let key = straumr_test_crypto::rsa_test_key_b();
    let name = DistinguishedName::common_name("mtls-rsa-client");
    [CertSigner::Rsa(&key), CertSigner::RsaPss(&key, digest)].map(|signer| {
        let role = crate::x509::DeclaredRole::EndEntity;
        let cert = Certificate::fixture_self_hosts(&signer, &name, &validity(), 1, role, &[]);
        (
            cert.unwrap().to_der().to_vec(),
            SigningKey::Rsa(key.clone()),
        )
    })
}

/// mTLS with RSA client certificates: the client signs its
/// `CertificateVerify` with `rsa_pss_rsae_sha256` when its leaf carries
/// an `rsaEncryption` SPKI and with `rsa_pss_pss_*` (over the pinned
/// digest) when it carries `id-RSASSA-PSS`, using the signing entropy
/// reserved when the client connection was created. The
/// server verifies each under the matching key form.
#[test]
fn rsa_client_certificates_under_mtls() {
    for own in rsa_clients(straumr_crypto::hash::HashId::Sha384) {
        known(V13, ClientAuthMode::Required, own);
    }
}

/// mTLS happy path: server requires a client cert, client presents a
/// P-384 one that the server trusts (self-signed, so it is its own root), both sides
/// complete and exchange app data.
#[test]
fn mtls_required_round_trip() {
    let own = p384_identity(b"mtls-client-key", "mtls-client");
    known(V13, ClientAuthMode::Required, own);
}

/// mTLS rejection: server requires a client cert from a SPECIFIC root,
/// client presents a self-signed one → server rejects with
/// `CertificateReason::SelfSigned`.
#[test]
fn mtls_rejects_untrusted_client() {
    let (trusted, _) = p384_identity(b"mtls-trusted-root", "trusted-root");
    let own = p384_identity(b"mtls-untrusted", "untrusted");
    let required = ClientAuthMode::Required;
    let (mut client, mut server) = asked(V13, roots_of(&trusted), required, Some(own));
    let error =
        pair::run(&mut client, &mut server).refused_by(End::Server, AlertDescription::UnknownCa);
    assert_eq!(
        why_err(error),
        Fault::positioned(Reason::SelfSigned, crate::tls::ChainIndex(0))
    );
}

/// A client without a certificate sends an empty `Certificate` and no `CertificateVerify`, and
/// the handshake completes where the server does not insist.
fn nobody(version: ProtocolVersion) {
    let optional = ClientAuthMode::Optional;
    let (mut client, mut server) = asked(version, a_strangers_root(), optional, None);
    drive_pair(&mut client, &mut server);
    assert!(server.peer_certificates().is_none());
}

/// mTLS optional: server's policy allows an empty client Certificate
/// (no CertificateVerify required), the handshake still completes.
#[test]
fn mtls_optional_no_cert() {
    nobody(V13);
}

/// Full mTLS round-trip: server demands a client cert (`required = true`),
/// client presents one, the handshake completes and app data flows both
/// ways.
#[test]
fn tls12_mtls_required_roundtrip() {
    let own = p384_identity(b"mtls12-client-key", "mtls12-client");
    known(V12, ClientAuthMode::Required, own);
}

/// Under mTLS, a TLS 1.2 server whose `CertificateRequest` lists no
/// RSA-PSS scheme (its policy admits RSA only as PKCS#1 v1.5) gets the
/// RSA client's `CertificateVerify` under `rsa_pkcs1_sha256`, and
/// verifies it; the client used to answer with RSA-PSS, which such a
/// server does not accept.
#[test]
fn tls12_rsa_client_certificate_verify_falls_back_to_pkcs1() {
    use crate::signature_registry::{AlgorithmId as Id, SignaturePolicy};
    let no_pss = [
        Id::Pkcs1Sha256,
        Id::Pkcs1Sha384,
        Id::EcdsaSha256AnyCurve,
        Id::EcdsaP256Sha256,
    ]
    .into_iter()
    .fold(SignaturePolicy::empty(), SignaturePolicy::permit);
    let (config, server_cert) = p256_server(V12);
    let [(client_cert, key), _] = rsa_clients(straumr_crypto::hash::HashId::Sha256);
    let config = config
        .client_auth(asking(&client_cert, ClientAuthMode::Required))
        .policy(|p| p.with_signatures(no_pss));
    let own = Identity::new(alloc::vec![client_cert], key).unwrap();
    let mut client = Peer::client(client_of(V12, roots_of(&server_cert)).identity(own));
    let mut server = Peer::server(config);
    drive_pair(&mut client, &mut server);
    assert_eq!(
        server.peer_signature_scheme(),
        Some(SignatureScheme::RSA_PKCS1_SHA256)
    );
    assert_eq!(server.peer_certificates().unwrap().as_slice().len(), 1);
}

/// mTLS with `required = false`: client has a cert and presents it - same
/// path as the required case, both sides finish.
#[test]
fn tls12_mtls_optional_with_cert() {
    let own = p384_identity(b"mtls12-opt-c-key", "mtls12-opt");
    known(V12, ClientAuthMode::Optional, own);
}

/// mTLS with `required = false` and a client that has no cert: the client
/// sends an empty Certificate, skips CertVerify, and the handshake still
/// completes.
#[test]
fn tls12_mtls_optional_without_cert() {
    nobody(V12);
}

/// mTLS with `required = true`: client has no cert, sends an empty
/// Certificate, server rejects with `CertificateRequired`.
#[test]
fn tls12_mtls_required_no_cert_rejected() {
    let required = ClientAuthMode::Required;
    let (mut client, mut server) = asked(V12, a_strangers_root(), required, None);
    // TLS 1.2 has no `certificate_required`.
    assert_eq!(
        pair::run(&mut client, &mut server)
            .refused_by(End::Server, AlertDescription::HandshakeFailure),
        Error::CertificateRequired
    );
}

/// What a server says to a `CertificateVerify` of `scheme` that holds `signature`, where the
/// client would have sent its own.
fn proof(own: (Vec<u8>, SigningKey), scheme: u16, signature: &[u8]) -> Error {
    let required = ClientAuthMode::Required;
    let (mut client, mut server) = asked(V13, roots_of(&own.0), required, Some(own));
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    let mut flight = client.sent();
    let is =
        |sent: &super::peer::Sent| sent.protected && sent.content[0] == hs_type::CERTIFICATE_VERIFY;
    let proof = flight.iter().position(is).expect("a proof");
    let mut body = scheme.to_be_bytes().to_vec();
    body.extend_from_slice(&u16::try_from(signature.len()).unwrap().to_be_bytes());
    body.extend_from_slice(signature);
    flight[proof].content = message(hs_type::CERTIFICATE_VERIFY, &body);
    for sent in &flight[..proof] {
        client.forward(sent);
    }
    server.feed(&client.pop()).unwrap();
    client.forward(&flight[proof]);
    server.feed(&client.pop()).unwrap_err()
}

/// RFC 8446 §4.4.3: a client `CertificateVerify` MUST use a scheme the
/// server offered in its `CertificateRequest`. The server used to run
/// straight into signature verification for any scheme, so an unoffered
/// one must be refused with `illegal_parameter` before any verification
/// work. The forgery names `ecdsa_sha1` (0x0203): well-formed, never
/// offered, and outside the `rsa_pkcs1_*` family that a separate gate
/// refuses - every scheme the registry can verify is now in the default
/// offer, so an offered-list gap cannot be staged with a registered
/// scheme.
#[test]
fn server_rejects_client_cert_verify_scheme_it_did_not_offer() {
    const ECDSA_SHA1: u16 = 0x0203;
    let own = p384_identity(b"cv-scheme", "audit-client");
    // The signature would never verify either. The scheme comes first.
    assert_eq!(
        proof(own, ECDSA_SHA1, &[0x5a; 64]),
        ProtocolFault::UnofferedScheme(Message::CertificateVerify).into()
    );
}

/// RFC 8446 §4.2.3 ties `rsa_pss_rsae_*` to an `rsaEncryption` SPKI and
/// `rsa_pss_pss_*` to an `id-RSASSA-PSS` one. Both families are offered
/// in the CertificateRequest, so a client `CertificateVerify` under the
/// wrong family for its leaf passes the offered-scheme gate and must be
/// refused as a key/scheme mismatch (`SchemeKey`) before any
/// signature is checked - in both directions.
#[test]
fn server_rejects_client_cert_verify_under_the_wrong_rsa_pss_family() {
    let wrong = [
        SignatureScheme::RSA_PSS_PSS_SHA256,
        SignatureScheme::RSA_PSS_RSAE_SHA256,
    ];
    let clients = rsa_clients(straumr_crypto::hash::HashId::Sha256);
    for (own, scheme) in clients.into_iter().zip(wrong) {
        let misfit = ProtocolFault::SchemeKey(Message::CertificateVerify);
        let error = proof(own, scheme.codepoint(), &[0x5a; 256]);
        assert_eq!(error, misfit.into(), "{scheme:?}");
    }
}

/// RFC 8446 §4.3.2 / §4.4.3: `CertificateRequest.signature_algorithms`
/// is mandatory and the client's CertificateVerify MUST use one of the
/// schemes it lists. The client used to ignore the list and sign with
/// its key's own scheme; a key that cannot sign under an offered scheme
/// must instead yield an empty Certificate.
#[test]
fn client_honours_certificate_request_signature_algorithms() {
    use crate::signature_registry::{AlgorithmId as Id, SignaturePolicy};
    use SignatureScheme as Scheme;
    let base = [Id::EcdsaP256Sha256, Id::EcdsaSha256AnyCurve];
    let policy = |more: &[Id]| {
        let all = base.iter().chain(more).copied();
        all.fold(SignaturePolicy::empty(), SignaturePolicy::permit)
    };
    let p384 = || p384_identity(b"cr-own", "client");
    let rsa = || {
        let [(der, _), _] = rsa_clients(straumr_crypto::hash::HashId::Sha256);
        let schemes = alloc::vec![Scheme::RSA_PSS_RSAE_SHA512, Scheme::RSA_PSS_RSAE_SHA256];
        (der, SigningKey::External { schemes })
    };
    let chain = [Id::EcdsaP384Sha384, Id::EcdsaSha384AnyCurve];
    for (own, policy, expected) in [
        // The scheme of the key is offered: it is what the client signs with.
        (p384(), policy(&chain), Some(Scheme::ECDSA_SECP384R1_SHA384)),
        // Not offered: no usable scheme, so the Certificate is empty.
        (p384(), policy(&[]), None),
        // A key that is elsewhere gets the first of its schemes that the server also offered.
        (
            rsa(),
            policy(&[Id::Pkcs1Sha256, Id::PssRsaeSha256]),
            Some(Scheme::RSA_PSS_RSAE_SHA256),
        ),
    ] {
        let (config, der) = p256_server(V13);
        let auth = asking(&own.0, ClientAuthMode::Optional);
        let config = config.client_auth(auth);
        let config = config.policy(|p| p.with_signatures(policy));
        let own = Identity::new(alloc::vec![own.0], own.1).unwrap();
        let mut client = Peer::client(client_of(V13, roots_of(&der)).identity(own));
        let mut server = Peer::server(config);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        if let Some(request) = client.signature_request() {
            assert_eq!(Some(request.scheme), expected);
            let key = SigningKey::Rsa(straumr_test_crypto::rsa_test_key_b());
            let mut rng = straumr_test_crypto::drbg(b"cr-rsa", b"nonce");
            let signature = key.sign(V13, request.scheme, &request.message, Some(&mut rng));
            client.provide_signature(signature.unwrap()).unwrap();
        }
        server.feed(&client.pop()).unwrap();
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(server.peer_signature_scheme(), expected);
        assert_eq!(server.peer_certificates().is_some(), expected.is_some());
    }
}

/// There is one request at most, behind the EncryptedExtensions and with the schemes in it.
/// That holds for a client that has nothing to answer it with as well.
#[test]
fn a_certificate_request_comes_once_and_names_its_schemes() {
    use crate::tls::Due;
    let request = |extensions: &[codec::RawExtension]| {
        let body = [&[0][..], &extension_block(extensions)].concat();
        message(hs_type::CERTIFICATE_REQUEST, &body)
    };
    let schemes = ext::signature_algorithms_list(&[SignatureScheme::ECDSA_SECP256R1_SHA256]);
    let whole = request(&[schemes]);
    let finished = message(hs_type::FINISHED, &[]);
    let early = |due| ProtocolFault::OutOfTurn(Message::Finished, due);
    for (first, next, expected) in [
        (None, &finished, early(Due::CertificateOrRequest)),
        (Some(&whole), &finished, early(Due::Certificate)),
        (
            Some(&whole),
            &whole,
            ProtocolFault::Repeated(Message::CertificateRequest),
        ),
        (
            None,
            &request(&[]),
            ProtocolFault::Extension(
                Message::CertificateRequest,
                ExtensionType::SIGNATURE_ALGORITHMS,
                ExtensionRule::Missing,
            ),
        ),
    ] {
        let (server, der) = rsa_server(V13);
        let mut ends = answered(client_of(V13, roots_of(&der)), server);
        ends.hear_through(hs_type::ENCRYPTED_EXTENSIONS).unwrap();
        if let Some(first) = first {
            ends.say(first).unwrap();
        }
        assert_eq!(ends.say(next), Err(expected.into()));
    }
}

/// A server that asked for a certificate, and trusts these, hears of this chain. The client is
/// one that would not show it itself.
pub(super) fn shown(
    version: ProtocolVersion,
    trusted: RootCertStore,
    chain: &[&[u8]],
) -> (Peer, Peer, Result<(), Error>) {
    let required = ClientAuthMode::Required;
    let (mut client, mut server) = asked(version, trusted, required, None);
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    client.sent();
    if version == V13 {
        client.enter_handshake();
    }
    client.forge(ContentType::Handshake, &certificates(version, chain));
    let heard = server.feed(&client.pop());
    (client, server, heard)
}

/// A server enforces the `notBefore`/`notAfter` of a client certificate. (It is self-signed, so
/// it is also its own trust anchor.)
fn refuses_an_expired_client(version: ProtocolVersion) {
    use crate::x509::{Time, Validity};
    let key = straumr_test_crypto::p384_key(b"expired-client");
    let over = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2020, 12, 31, 23, 59, 59),
    );
    let cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("expired-client"),
        &over.unwrap(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["expired-client"],
    );
    let cert = cert.unwrap();
    let (_, _, heard) = shown(version, roots_of(cert.to_der()), &[cert.to_der()]);
    assert_eq!(
        why(heard),
        Fault::positioned(Reason::Expired, crate::tls::ChainIndex(0))
    );
}

#[test]
fn tls13_mtls_rejects_expired_client_cert() {
    refuses_an_expired_client(V13);
}

#[test]
fn tls12_mtls_rejects_expired_client_cert() {
    refuses_an_expired_client(V12);
}

/// One whose time has come is judged and accepted, and its key has yet to be proved. Until then
/// nobody hears of it.
fn accepts_a_client_that_has_to_prove_itself(version: ProtocolVersion) {
    use crate::tls::Due;
    let (der, _) = p384_identity(b"valid-client", "valid-client");
    let (mut client, mut server, heard) = shown(version, roots_of(&der), &[&der]);
    heard.unwrap();
    assert!(server.peer_certificates().is_none() && !server.is_handshake_complete());
    client.forge(ContentType::Handshake, &message(hs_type::FINISHED, &[]));
    let due = if version == V13 {
        Due::CertificateVerify
    } else {
        Due::ClientKeyExchange
    };
    let early = ProtocolFault::OutOfTurn(Message::Finished, due);
    assert_eq!(server.feed(&client.pop()), Err(early.into()));
}

#[test]
fn tls13_mtls_accepts_valid_client_cert() {
    accepts_a_client_that_has_to_prove_itself(V13);
}

#[test]
fn tls12_mtls_accepts_valid_client_cert() {
    accepts_a_client_that_has_to_prove_itself(V12);
}

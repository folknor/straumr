use super::*;
use crate::test_dates::validity;
use crate::tls::refusal::expect::*;
use crate::tls::{OcspIndex, ServerIdentity, SoleVerifier};
use crate::x509::{SerialNumber, Time};
use straumr_crypto::hash::HashId;
use straumr_pki::issue::fixtures::{CrlFixture, ResponseData};

/// A `LocalSigner` around an RSA key advertises both RSA-PSS families,
/// and the server engine narrows them to the one the leaf's SPKI form
/// permits (RFC 8446 §4.2.3): installed with an `id-RSASSA-PSS` leaf
/// pinned to SHA-384 the server signs `rsa_pss_pss_sha384`, with an
/// `rsaEncryption` leaf the client can select any PSS digest. It verifies the
/// CertificateVerify under the leaf key - which refuses the other
/// family - so a completed handshake pins the choice.
#[test]
fn local_signer_rsa_follows_the_leaf_spki_form() {
    use crate::tls::signer::{HandshakeSigner, LocalSigner};
    use crate::x509::{CertSigner, Certificate, DistinguishedName};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct CountingEntropy(AtomicUsize);
    impl EntropySource for CountingEntropy {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            straumr_base::entropy::OsRng.try_fill(dest)
        }
    }

    let key = straumr_test_crypto::rsa_test_key_a();
    let boxed = key.clone();
    let name = DistinguishedName::common_name("ext.example");
    let validity = validity();
    let pss_leaf = Certificate::fixture_self_hosts(
        &CertSigner::RsaPss(&boxed, straumr_crypto::hash::HashId::Sha384),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let rsae_leaf = Certificate::fixture_self_hosts(
        &CertSigner::Rsa(&boxed),
        &name,
        &validity,
        2,
        crate::x509::DeclaredRole::EndEntity,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let signer: Arc<dyn HandshakeSigner> =
        Arc::new(LocalSigner::new(crate::tls::SigningKey::Rsa(boxed)).unwrap());
    assert_eq!(
        signer.schemes(),
        [0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B].map(SignatureScheme::numbered)
    );

    use crate::signature_registry::SignaturePolicy;
    for (leaf, policy, expected) in [
        (pss_leaf, SignaturePolicy::modern(), 0x080a),
        (rsae_leaf.clone(), SignaturePolicy::modern(), 0x0804),
        (
            rsae_leaf.clone(),
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::PssRsaeSha384),
            0x0805,
        ),
        (
            rsae_leaf,
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::PssRsaeSha512),
            0x0806,
        ),
    ] {
        let entropy = Arc::new(CountingEntropy(AtomicUsize::new(0)));
        let source = Arc::clone(&entropy);
        let server_cfg = ServerConfig::builder(
            ServerPolicy::public(),
            Identity::with_signer(alloc::vec![leaf], Arc::clone(&signer)).unwrap(),
        )
        .rng(straumr_base::entropy::SharedEntropy::from_arc(source))
        .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
        .build()
        .unwrap();
        let client_cfg = ClientConfig::builder(
            ClientPolicy::public(),
            Trust::dangerously_accept_invalid_certificates(),
        )
        .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
        .policy(|p| p.with_signatures(policy))
        .server_name("ext.example")
        .build()
        .unwrap();
        let mut server = Connection::server(&server_cfg);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut observed_signature = false;
        let drive = |server: &mut Connection| {
            let signing = server.signature_request().is_some();
            let before = entropy.0.load(Ordering::Relaxed);
            let step = server.drive();
            if signing {
                observed_signature = true;
                assert!(entropy.0.load(Ordering::Relaxed) > before);
            }
            assert!(
                !matches!(step, Ok(Step::WantSigner(_))),
                "LocalSigner never yields WantSigner"
            );
            step
        };
        let conn = &mut server;
        drive_pair(&mut client, &mut Driven { conn, drive });
        assert!(observed_signature);
        assert_eq!(
            client.peer_signature_scheme(),
            Some(SignatureScheme::numbered(expected))
        );
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }
}

/// A platform verifier needs a name to compare, and compares it.
#[test]
fn platform_verifier_requires_a_name() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let server = if version == ProtocolVersion::TLSv1_2 {
            tls12_server_cfg()
        } else {
            tls13_server_cfg()
        };
        let cfg = |ok| {
            ClientConfig::builder(
                ClientPolicy::public(),
                Trust::platform_verifier(Arc::new(TestPlatform(ok))),
            )
            .policy(|p| p.versions(&[version]))
        };
        assert!(matches!(
            cfg(true).build().unwrap().unnamed(),
            Err(crate::tls::ConfigError::NameRequired)
        ));
        assert!(matches!(
            cfg(true).server_name("").build(),
            Err(crate::tls::ConfigError::InvalidServerName(_))
        ));
        for (name, ok) in [
            ("tls.example", true),
            ("TLS.Example.", true),
            ("other.example", true),
            ("tls.example", false),
        ] {
            let mut client =
                Connection::client(&cfg(ok).server_name(name).build().unwrap()).unwrap();
            let mut peer = Connection::server(&server);
            if ok && matches!(name, "tls.example" | "TLS.Example.") {
                drive_pair(&mut client, &mut peer);
                assert_eq!(
                    peer.peer_server_name().map(crate::tls::OfferedName::as_str),
                    Some("tls.example")
                );
            } else {
                let expected = if ok {
                    refused(Reason::NameMismatch)
                } else {
                    by_alert(AlertDescription::BadCertificate)
                };
                let error = pair::run(&mut client, &mut peer)
                    .refused_by(End::Client, AlertDescription::BadCertificate);
                assert_eq!(error, expected);
            }
        }
    }
}

/// Under the hostname exemption a platform verifier decides without the name
/// comparison. Choosing the verifier again brings the comparison back. The name is
/// sent all the same, with its underscore.
#[test]
fn platform_verifier_hostname_exemption() {
    struct Exempt(Result<(), AlertDescription>);
    impl crate::tls::CertificateVerifier for Exempt {
        fn verify(
            &self,
            peer: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            assert!(peer.name_exempt() && peer.kind() == crate::tls::PeerKind::Server);
            assert_eq!(
                peer.verification(),
                crate::tls::CertificateVerification::Unchecked
            );
            assert_eq!(
                peer.server_name(),
                crate::tls::ReferenceName::parse("mail_internal.example")
                    .ok()
                    .as_ref()
            );
            Ok(self.0?)
        }
    }
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let server = if version == ProtocolVersion::TLSv1_2 {
            tls12_server_cfg()
        } else {
            tls13_server_cfg()
        };
        let connect = |builder: crate::tls::ClientTargetBuilder| {
            let config = builder.build().unwrap();
            let mut client = Connection::client(&config).unwrap();
            let mut peer = Connection::server(&server);
            let result = pair::run(&mut client, &mut peer).client.err();
            (
                result,
                peer.peer_server_name()
                    .map(|s| alloc::string::String::from(s.as_str())),
            )
        };
        let exempt = |verdict| {
            ClientConfig::builder(
                ClientPolicy::public(),
                Trust::platform_verifier(Arc::new(Exempt(verdict)))
                    .dangerously_accept_invalid_hostnames(),
            )
            .policy(|p| p.versions(&[version]))
            .server_name("mail_internal.example")
        };
        assert_eq!(
            connect(exempt(Ok(()))),
            (None, Some("mail_internal.example".into()))
        );
        for alert in [
            AlertDescription::BadCertificate,
            AlertDescription::UnknownCa,
        ] {
            assert!(connect(exempt(Err(alert))).0.is_some());
        }
        assert_eq!(
            why_err(
                connect(exempt(Ok(())).trust(Trust::platform_verifier(Arc::new(Exempt(Ok(()))))))
                    .0
                    .unwrap()
            ),
            Fault::positioned(Reason::NameMismatch, crate::tls::ChainIndex(0))
        );
    }
}

/// RFC 8446 §4.2.3: a server whose leaf carries an `id-RSASSA-PSS` SPKI
/// signs its `CertificateVerify` under `rsa_pss_pss_*` - the digest the
/// SPKI's RSASSA-PSS-params pin, SHA-256 when unrestricted - which the
/// client offers by default and verifies only under a PSS-form key;
/// the same RSA key certified as `rsaEncryption` keeps signing
/// `rsa_pss_rsae_sha256`. The chain signature (`id-RSASSA-PSS` with
/// explicit parameters, or `sha256WithRSAEncryption`) rides the
/// registry too.
#[test]
fn rsa_pss_spki_server_negotiates_rsa_pss_pss_schemes() {
    let pss = |hash| rsa_pss_server(V13, hash);
    for ((config, der), want) in [
        (rsa_server(V13), SignatureScheme::RSA_PSS_RSAE_SHA256),
        (pss(None), SignatureScheme::RSA_PSS_PSS_SHA256),
        (
            pss(Some(HashId::Sha256)),
            SignatureScheme::RSA_PSS_PSS_SHA256,
        ),
        (
            pss(Some(HashId::Sha384)),
            SignatureScheme::RSA_PSS_PSS_SHA384,
        ),
        (
            pss(Some(HashId::Sha512)),
            SignatureScheme::RSA_PSS_PSS_SHA512,
        ),
    ] {
        let mut client = Peer::client(client_of(V13, roots_of(&der)));
        let mut server = Peer::server(config);
        drive_pair(&mut client, &mut server);
        assert_eq!(client.peer_signature_scheme(), Some(want));
        exchange(&mut client, &mut server);
    }
}

/// RFC 8446 §4.2.3 defines the `rsa_pss_pss_*` code points for TLS 1.2
/// as well: a TLS 1.2 server whose leaf carries an `id-RSASSA-PSS` SPKI
/// (pinned to SHA-384 here) signs its `ServerKeyExchange` under
/// `rsa_pss_pss_sha384`, which the client offers and verifies under the
/// PSS-form key - an `rsa_pss_rsae_*` signature would be refused there.
#[test]
fn rsa_pss_spki_server12_signs_rsa_pss_pss() {
    let (config, der) = rsa_pss_server(V12, Some(HashId::Sha384));
    let mut client = Peer::client(client_of(V12, roots_of(&der)));
    let mut server = Peer::server(config);
    drive_pair(&mut client, &mut server);
    assert_eq!(
        client.peer_signature_scheme(),
        Some(SignatureScheme::RSA_PSS_PSS_SHA384)
    );
    exchange(&mut client, &mut server);
}

/// An RSA server whose leaf certifies the key as `id-RSASSA-PSS`
/// (RFC 4055): pinned to `hash` when `Some`, unrestricted when `None`.
pub(super) fn rsa_pss_server(version: ProtocolVersion, hash: Option<HashId>) -> Served {
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
    let key = straumr_test_crypto::rsa_test_key_a();
    let role = crate::x509::DeclaredRole::EndEntity;
    let der = match hash {
        Some(hash) => self_issued(&CertSigner::RsaPss(&key, hash), LOOPBACK, role),
        // Absent RSASSA-PSS-params: self-issued (PSS-SHA-256, since a
        // PSS-form anchor key refuses PKCS#1 v1.5) over the unrestricted
        // PSS form of the key.
        None => {
            let name = DistinguishedName::common_name(LOOPBACK);
            let spki = AnyPublicKey::RsaPss(key.public_key().clone(), PssRestriction::Unrestricted);
            let validity = validity();
            let profile = straumr_pki::issue::Profile::new(&name, &spki, &validity, 1, role);
            let signer = CertSigner::RsaPss(&key, HashId::Sha256);
            let profile = profile.fixture_names(&[LOOPBACK]);
            let cert = Certificate::fixture(&signer, &name, profile).unwrap();
            cert.to_der().to_vec()
        }
    };
    let key = SigningKey::Rsa(key);
    (serving(version, alloc::vec![der.clone()], key), der)
}

/// The client refuses the server's certificate with `alert`, and says why.
fn refusal(client: ClientTargetBuilder, server: ServerConfigBuilder, alert: u8) -> Fault {
    let (mut client, mut server) = (Peer::client(client), Peer::server(server));
    let out = pair::run(&mut client, &mut server);
    why_err(out.refused_by(End::Client, AlertDescription::from_u8(alert)))
}

const BAD_CERTIFICATE: u8 = 42;

const REVOKED: u8 = 44;

const EXPIRED: u8 = 45;

const BAD_STATUS: u8 = 113;

#[test]
fn rejects_wrong_hostname() {
    // The server cert is for the loopback name; connect to a different name.
    let (config, der) = rsa_server(V13);
    let client = ClientConfig::builder(
        ClientPolicy::public().versions(&[V13]),
        Trust::over(roots_of(&der)),
    );
    let client = client.server_name("other.example").dated(fixture_time());
    assert_eq!(
        refusal(client, config, BAD_CERTIFICATE),
        Fault::positioned(Reason::NameMismatch, crate::tls::ChainIndex(0))
    );
}

#[test]
fn rejects_not_yet_valid_certificate() {
    // Verify as if it were before the certificate begins.
    let (config, der) = rsa_server(V13);
    let client = client_of(V13, roots_of(&der)).dated(Time::utc(2020, 1, 1, 0, 0, 0));
    assert_eq!(
        refusal(client, config, EXPIRED),
        Fault::positioned(Reason::NotYetValid, crate::tls::ChainIndex(0))
    );
}

/// A P-384 leaf with the serial number 7, and the RSA root that issued it, which the client
/// trusts. So there is an issuer to recover for what the server staples.
struct Issued {
    root: Certificate,
    leaf: Certificate,
}

const ISSUER: &str = "Stapling Test CA";

impl Issued {
    fn new() -> Self {
        let ca_key = straumr_test_crypto::rsa_test_key_a();
        let (signer, ca) = (
            CertSigner::Rsa(&ca_key),
            DistinguishedName::common_name(ISSUER),
        );
        let validity = validity();
        let role = crate::x509::DeclaredRole::Ca { path_len: None };
        let root = Certificate::fixture_self_hosts(&signer, &ca, &validity, 1, role, &[]);
        let key = straumr_crypto::keys::AnyPublicKey::Ecdsa(Self::key().public_key());
        let name = DistinguishedName::common_name(LOOPBACK);
        let role = crate::x509::DeclaredRole::EndEntity;
        let profile = straumr_pki::issue::Profile::new(&name, &key, &validity, 7, role);
        let leaf = Certificate::fixture(&signer, &ca, profile.fixture_names(&[LOOPBACK]));
        Self {
            root: root.unwrap(),
            leaf: leaf.unwrap(),
        }
    }

    fn key() -> EcdsaPrivateKey {
        straumr_test_crypto::p384_key(b"stapling-leaf")
    }

    fn roots(&self) -> RootCertStore {
        roots_of(self.root.to_der())
    }

    /// A server with this chain and what `staple` adds to it.
    fn server(
        &self,
        version: ProtocolVersion,
        staple: impl FnOnce(ServerIdentity) -> ServerIdentity,
    ) -> ServerConfigBuilder {
        let chain = alloc::vec![self.leaf.to_der().to_vec(), self.root.to_der().to_vec()];
        let own = Identity::new(chain, SigningKey::Ecdsa(Self::key())).unwrap();
        let policy = ServerPolicy::public().versions(&[version]);
        ServerConfig::builder(policy, staple(ServerIdentity::new(own))).dated(fixture_time())
    }

    /// A response of the root about the leaf, which ends at `end`, and began three years before
    /// that at most.
    fn says(&self, good: bool, begin: Time, end: Time) -> Vec<u8> {
        let (leaf, root) = (&self.leaf, &self.root);
        let data = if good {
            ResponseData::good(leaf, root, begin, Some(end))
        } else {
            let revoked = Time::utc(2026, 3, 15, 0, 0, 0);
            ResponseData::revoked(leaf, root, begin, Some(end), revoked, None)
        };
        let key = straumr_test_crypto::rsa_test_key_a();
        let signed = data.unwrap().sign(&CertSigner::Rsa(&key)).unwrap();
        signed.to_der().to_vec()
    }

    /// One that holds at [`fixture_time`].
    fn says_now(&self, good: bool) -> Vec<u8> {
        let (begin, end) = (
            Time::utc(2026, 4, 1, 0, 0, 0),
            Time::utc(2026, 6, 1, 0, 0, 0),
        );
        self.says(good, begin, end)
    }
}

/// A list of the root for a long time, which has the leaf on it or nobody.
fn crl(revokes: bool) -> Vec<u8> {
    let mut list = CrlFixture::new(
        &DistinguishedName::common_name(ISSUER),
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    if revokes {
        let since = Time::utc(2026, 1, 2, 0, 0, 0);
        list.revoke(SerialNumber::from_magnitude(&[7]), since, None);
    }
    let key = straumr_test_crypto::rsa_test_key_a();
    let signed = list.sign(&CertSigner::Rsa(&key)).unwrap();
    signed.to_der().to_vec()
}

/// What a verifier that refuses nobody was shown.
#[derive(Default)]
struct Seen {
    shown: std::sync::Mutex<Vec<Shown>>,
    /// What it refuses everybody with, if it does.
    refuses: Option<AlertDescription>,
}

#[derive(Clone, Debug, PartialEq)]
struct Shown {
    time: Option<Time>,
    ocsp: Option<Vec<u8>>,
    crl: Option<Vec<u8>>,
}

impl crate::tls::CertificateVerifier for Seen {
    #[expect(
        clippy::unwrap_in_result,
        reason = "A poisoned fixture lock must fail the test"
    )]
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        self.shown.lock().unwrap().push(Shown {
            time: peer.verification_time().copied(),
            ocsp: peer.ocsp_response(OcspIndex(0)).map(<[u8]>::to_vec),
            crl: peer.stapled_crl().map(<[u8]>::to_vec),
        });
        match self.refuses {
            Some(alert) => Err(alert.into()),
            None => Ok(()),
        }
    }
}

impl Seen {
    #[track_caller]
    fn once(&self) -> Shown {
        let all = self.shown.lock().unwrap();
        assert_eq!(all.len(), 1);
        all[0].clone()
    }
}

/// Server staples a CRL that does NOT revoke the leaf → handshake
/// completes (the CRL is consulted but contains_serial returns false).
#[test]
fn stapled_crl_no_revocation() {
    let issued = Issued::new();
    let list = crl(false);
    let server = issued.server(V13, |own| own.stapled_crl(list.clone()).unwrap());
    let seen = Arc::new(Seen::default());
    let client = client_of(V13, issued.roots())
        .request_stapled_crl(true)
        .certificate_verifier(Arc::<Seen>::clone(&seen));
    drive_pair(&mut Peer::client(client), &mut Peer::server(server));
    assert_eq!(seen.once().crl, Some(list));
}

/// Server staples a CRL that DOES revoke the leaf → client rejects
/// the handshake.
#[test]
fn stapled_crl_revokes_leaf() {
    let issued = Issued::new();
    let server = issued.server(V13, |own| own.stapled_crl(crl(true)).unwrap());
    let client = client_of(V13, issued.roots()).request_stapled_crl(true);
    assert_eq!(
        refusal(client, server, REVOKED),
        Fault::positioned(Reason::Revoked, crate::tls::ChainIndex(0))
    );
}

/// Without `stapled_crl` the server emits no extension and the
/// handshake is identical to a non-CRL setup (regression guard).
#[test]
fn no_staple_handshake_unchanged() {
    let issued = Issued::new();
    let seen = Arc::new(Seen::default());
    let client = client_of(V13, issued.roots())
        .request_stapled_crl(true)
        .certificate_verifier(Arc::<Seen>::clone(&seen));
    let server = issued.server(V13, |own| own);
    drive_pair(&mut Peer::client(client), &mut Peer::server(server));
    assert_eq!((seen.once().crl, seen.once().ocsp), (None, None));
}

/// With verification off nobody here reads the stapled CRL. Even when it would revoke the leaf,
/// the handshake completes if the sole verifier has no objection.
#[test]
fn stapled_crl_skipped_when_verification_disabled() {
    let list = crl(true);
    let server = Issued::new().server(V13, |own| own.stapled_crl(list.clone()).unwrap());
    let anyone = Arc::new(Seen::default());
    let sole = SoleVerifier::dangerously_trust(Arc::<Seen>::clone(&anyone));
    let client = client_of(V13, RootCertStore::new()).trust(sole.request_stapled_crl(true));
    drive_pair(&mut Peer::client(client), &mut Peer::server(server));
    // It did arrive.
    assert_eq!(anyone.once().crl, Some(list));
}

/// The request for a CRL is empty. Under a private code point anything else
/// may be another program's extension, which a server with nothing to staple
/// leaves alone.
#[test]
fn a_crl_request_with_a_body_is_refused_only_by_a_stapling_server() {
    let not_empty = Message::ClientHello
        .extension(ExtensionType::STAPLED_CRL)
        .breaks(FormRule::NotEmpty);
    for (staples, expected) in [(true, Err(not_empty)), (false, Ok(()))] {
        let issued = Issued::new();
        let server = issued.server(V13, |own| match staples {
            true => own.stapled_crl(crl(false)).unwrap(),
            false => own,
        });
        let client = client_of(V13, issued.roots()).request_stapled_crl(true);
        let hello = rewrite_hello(&Peer::client(client).pop(), |hello| {
            extension(hello, ExtensionType::STAPLED_CRL).push(1);
        });
        assert_eq!(Peer::server(server).feed(&hello), expected);
    }
}

/// Server staples a `good` OCSP response for the leaf's serial → handshake
/// completes, the verifier was shown it, and the client surfaces it with the certificates.
fn good(version: ProtocolVersion) {
    let issued = Issued::new();
    let der = issued.says_now(true);
    let server = issued.server(version, |own| {
        own.stapled_ocsp_response(der.clone()).unwrap()
    });
    let seen = Arc::new(Seen::default());
    let client = client_of(version, issued.roots());
    let client = client.certificate_verifier(Arc::<Seen>::clone(&seen));
    let mut client = Peer::client(client);
    drive_pair(&mut client, &mut Peer::server(server));
    assert_eq!(seen.once().ocsp.as_ref(), Some(&der));
    let chain = client.peer_certificates().unwrap();
    assert_eq!(chain.ocsp_response(OcspIndex(0)), Some(der.as_slice()));
}

/// The client refuses the leaf over the response to it.
fn stapled_refusal(version: ProtocolVersion, response: Vec<u8>, alert: u8, reason: Reason) {
    let issued = Issued::new();
    let server = issued.server(version, |own| own.stapled_ocsp_response(response).unwrap());
    let client = client_of(version, issued.roots());
    assert_eq!(
        refusal(client, server, alert),
        why_err(stapled(reason, crate::tls::ChainIndex(0), OcspIndex(0)))
    );
}

#[test]
fn stapled_ocsp_good() {
    good(V13);
}

/// Server staples a `revoked` OCSP response → client rejects with
/// `CertificateRevoked`.
#[test]
fn stapled_ocsp_revoked() {
    let response = Issued::new().says_now(false);
    stapled_refusal(V13, response, REVOKED, Reason::Revoked);
}

/// Server staples an OCSP response whose `nextUpdate` is in the past →
/// client rejects with `CertificateReason::OcspResponse`.
#[test]
fn stapled_ocsp_expired_rejected() {
    let (begin, end) = (
        Time::utc(2025, 1, 1, 0, 0, 0),
        Time::utc(2025, 2, 1, 0, 0, 0),
    );
    let response = Issued::new().says(true, begin, end);
    let stale = Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::Stale));
    stapled_refusal(V13, response, BAD_STATUS, stale);
}

/// The verifier runs after CertificateStatus here, so it sees the staple.
#[test]
fn tls12_stapled_ocsp_good() {
    good(V12);
}

#[test]
fn tls12_stapled_ocsp_revoked() {
    let response = Issued::new().says_now(false);
    stapled_refusal(V12, response, REVOKED, Reason::Revoked);
}

use straumr_base::time::UnixSecond;

/// A wall clock that reads the scripted seconds in turn, then the last one
/// for ever.
struct ScriptedClock(std::sync::Mutex<(Vec<Option<UnixSecond>>, usize)>);

impl ScriptedClock {
    fn new(readings: &[Option<UnixSecond>]) -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new((readings.to_vec(), 0))))
    }

    fn script(&self, readings: &[Option<UnixSecond>]) {
        *self.0.lock().unwrap() = (readings.to_vec(), 0);
    }

    fn times_read(&self) -> usize {
        self.0.lock().unwrap().1
    }
}

// own clock: each reading is one of a list.
impl crate::tls::WallClock for ScriptedClock {
    fn unix(&self) -> Option<straumr_base::time::UnixTime> {
        let mut script = self.0.lock().unwrap();
        let at = script.1.min(script.0.len() - 1);
        script.1 += 1;
        script.0[at].map(Into::into)
    }
}

/// How a TLS 1.2 server that may staple goes about it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Staple12 {
    Unannounced,
    /// `status_request` echoed, but the `CertificateStatus` never arrives.
    LeftOut,
    Sent,
}

/// A TLS 1.2 client on `clock`, and the server's flight to it as records:
/// ServerHello, Certificate, CertificateStatus if sent, ServerKeyExchange, ServerHelloDone. The
/// staple outlives the leaf.
fn client12_before_the_flight(
    staple: Staple12,
    clock: &Arc<ScriptedClock>,
    verifier: &Arc<Seen>,
) -> (Peer, Vec<Vec<u8>>) {
    let issued = Issued::new();
    let server = issued.server(V12, |own| {
        if staple == Staple12::Unannounced {
            return own;
        }
        let (begin, end) = (
            Time::utc(2026, 4, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        );
        own.stapled_ocsp_response(issued.says(true, begin, end))
            .unwrap()
    });
    let client = client_of(V12, issued.roots())
        .clock(Arc::<ScriptedClock>::clone(clock))
        .certificate_verifier(Arc::<Seen>::clone(verifier));
    let (mut client, mut server) = (Peer::client(client), Peer::server(server));
    server.feed(&client.pop()).unwrap();
    let wire = server.pop();
    let records = super::peer::records(&wire);
    let mut records: Vec<_> = records.into_iter().map(<[u8]>::to_vec).collect();
    if staple == Staple12::LeftOut {
        records.remove(2);
    }
    assert_eq!(records.len(), if staple == Staple12::Sent { 5 } else { 4 });
    (client, records)
}

const STAPLES: [Staple12; 3] = [Staple12::Unannounced, Staple12::LeftOut, Staple12::Sent];

fn valid() -> UnixSecond {
    fixture_time().unix_second()
}

/// Chain, staple and verifier are judged at one reading of the clock, so
/// there is a moment at which all of them hold.
#[test]
fn tls12_chain_staple_and_verifier_share_one_reading() {
    for staple in STAPLES {
        let clock = ScriptedClock::new(&[Some(valid())]);
        let verifier = Arc::new(Seen::default());
        let (mut client, records) = client12_before_the_flight(staple, &clock, &verifier);
        // The clock goes back, then fails.
        clock.script(&[Some(valid()), valid().checked_sub(86_400), None]);
        client.feed(&records.concat()).unwrap();
        assert!(client.pending_output() > 0, "{staple:?}: no answer");
        let time = Some(Time::from_unix(valid()));
        assert_eq!(verifier.once().time, time, "{staple:?}");
        assert_eq!(clock.times_read(), 1, "{staple:?}");
    }
}

/// The verifier has the last word, also where a staple was announced and then left out.
#[test]
fn tls12_verifier_that_refuses_ends_the_handshake() {
    for staple in STAPLES {
        let clock = ScriptedClock::new(&[Some(valid())]);
        let verifier = Seen {
            refuses: Some(AlertDescription::AccessDenied),
            ..Seen::default()
        };
        let verifier = Arc::new(verifier);
        let (mut client, records) = client12_before_the_flight(staple, &clock, &verifier);
        assert_eq!(
            client.feed(&records.concat()),
            Err(by_alert(AlertDescription::AccessDenied)),
            "{staple:?}"
        );
        verifier.once();
        assert!(client.ended() && !client.is_handshake_complete());
    }
}

/// The chain is judged when the rest of the evidence is in, not when it
/// arrived: one that expires in between is refused, and the verifier is not
/// asked about it.
#[test]
fn tls12_chain_that_expires_before_the_judgement_is_refused() {
    for staple in STAPLES {
        let clock = ScriptedClock::new(&[Some(valid())]);
        let verifier = Arc::new(Seen::default());
        let (mut client, records) = client12_before_the_flight(staple, &clock, &verifier);
        client.feed(&records[..2].concat()).unwrap();
        let expired = crate::test_dates::expired();
        clock.script(&[Some(expired.unix_second())]);
        assert_eq!(
            why(client.feed(&records[2..].concat())),
            Fault::positioned(Reason::Expired, crate::tls::ChainIndex(0)),
            "{staple:?}"
        );
        assert!(verifier.shown.lock().unwrap().is_empty(), "{staple:?}");
    }
}

/// The judgement comes with ServerKeyExchange, neither earlier nor later: up
/// to there neither the clock nor the verifier is asked, and from there on
/// the server has proved itself. The client answers only after ServerHelloDone.
#[test]
fn tls12_server_is_judged_with_its_key_exchange() {
    for staple in STAPLES {
        let clock = ScriptedClock::new(&[Some(valid())]);
        let verifier = Arc::new(Seen::default());
        let (mut client, records) = client12_before_the_flight(staple, &clock, &verifier);
        clock.script(&[Some(valid())]);
        let key_exchange = records.len() - 2;
        for (at, record) in records.iter().enumerate() {
            client.feed(record).unwrap();
            let judged = usize::from(at >= key_exchange);
            let asked = verifier.shown.lock().unwrap().len();
            assert_eq!(
                (asked, clock.times_read()),
                (judged, judged),
                "{staple:?} {at}"
            );
            assert_eq!(client.negotiated_group().is_some(), judged == 1);
            assert_eq!(client.peer_signature_scheme().is_some(), judged == 1);
            let answers = client.pending_output() > 0;
            assert_eq!(answers, at > key_exchange, "{staple:?} {at}");
        }
    }
}

/// A trusted certificate whose key the negotiated suite cannot use is refused
/// before the verifier is asked about it.
#[test]
fn tls12_key_that_does_not_fit_the_suite_never_reaches_the_verifier() {
    let clock = ScriptedClock::new(&[Some(valid())]);
    let verifier = Arc::new(Seen::default());
    let (mut client, mut records) =
        client12_before_the_flight(Staple12::Unannounced, &clock, &verifier);
    let mut hello = server_hello(&records[0]);
    hello.cipher_suite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    records[0] = said(&hello.encode());
    assert_eq!(
        client.feed(&records.concat()),
        Err(ProtocolFault::CertificateSuite.into())
    );
    assert!(verifier.shown.lock().unwrap().is_empty());
}

/// A client whose clock has no reading and with no configured
/// `verification_time` used to validate the server chain with no
/// reference time at all - every notBefore / notAfter check skipped. It
/// is now `NoVerificationTime`, before any other check of the certificate and with an error
/// that does not blame the peer; a configured time or a clock reading admits it.
#[test]
fn chain_verification_without_a_clock_fails_closed() {
    use straumr_test_support::HandClock;
    for version in [V12, V13] {
        for pinned in [true, false] {
            for reading in [true, false] {
                let (server, der) = rsa_server(version);
                let mut trusted = crate::tls::RootTrust::new(roots_of(&der)).unwrap();
                if pinned {
                    trusted = trusted.verification_time(Time::utc(2025, 6, 1, 0, 0, 0));
                }
                let mut client = client_of(version, RootCertStore::new()).trust(trusted);
                if !reading {
                    client = client.clock(HandClock::undated());
                }
                let out = pair::run(&mut Peer::client(client), &mut Peer::server(server));
                if pinned || reading {
                    out.completed();
                } else {
                    let error = out.refused_by(End::Client, AlertDescription::InternalError);
                    assert_eq!(error, Error::NoVerificationTime);
                }
            }
        }
    }
}

/// The vector of the signature belongs to the message, and what is in it does not. A scheme that
/// cannot be one of the key of the leaf is refused before either.
#[test]
fn tls13_tells_a_broken_message_from_a_broken_signature() {
    const VERIFY: Message = Message::CertificateVerify;
    let length = straumr_crypto::rsa::VerifyError::InvalidLength;
    let invalid = Error::PeerSignatureInvalid(crate::x509::Error::Rsa(length));
    let form = |field, rule| VERIFY.field(field).breaks(rule);
    let misfit = [&[4, 3, 1, 0][..], &[0; 256]].concat();
    for (body, expected, alert) in [
        (&misfit[..], ProtocolFault::SchemeKey(VERIFY).into(), 47),
        (&[8, 4, 0, 0], invalid.clone(), 51),
        (&[8, 4, 0, 1, 0], invalid, 51),
        (&[8, 4, 0, 1], form(Field::Signature, FormRule::Short), 50),
        (&[8, 4, 0, 0, 1], form(Field::Body, FormRule::Trailing), 50),
    ] {
        let (server, der) = rsa_server(V13);
        let mut ends = answered(client_of(V13, roots_of(&der)), server);
        ends.hear_through(hs_type::CERTIFICATE).unwrap();
        let verify = message(hs_type::CERTIFICATE_VERIFY, body);
        let error = ends.say(&verify).unwrap_err();
        assert_eq!(error, expected, "{body:?}");
        assert_eq!(error.alert().as_u8(), alert);
    }
}

/// Ed25519 authenticates no server and no client, with its key in the leaf or
/// in the issuer. OpenSSL issued these four, and the root is trusted.
#[test]
fn ed25519_is_refused_from_either_role() {
    let der = |pem: &str| {
        straumr_crypto::der::pem_decode(pem, straumr_crypto::der::PemLabel::Certificate).unwrap()
    };
    let root = der(include_str!(
        "../../../../testdata/ed25519_refusal_root.pem"
    ));
    let leaf = der(include_str!("../../../../testdata/ed25519_leaf.pem"));
    let intermediate = der(include_str!(
        "../../../../testdata/ed25519_intermediate.pem"
    ));
    let issued = der(include_str!("../../../../testdata/ed25519_issued_leaf.pem"));
    for (chain, expected) in [
        (
            &[&leaf[..]][..],
            Fault::positioned(Reason::DisallowedKey, crate::tls::ChainIndex(0)),
        ),
        (
            &[&issued, &intermediate],
            Fault::positioned(
                Reason::RejectedIssuerCandidate(Reason::DisallowedKey.into()),
                crate::tls::ChainIndex(1),
            ),
        ),
    ] {
        let mut ends = answered(client_of(V13, roots_of(&root)), rsa_server(V13).0);
        ends.hear_through(hs_type::ENCRYPTED_EXTENSIONS).unwrap();
        ends.say(&certificates(V13, chain)).unwrap();
        // The chain is judged before the signature.
        let verify = message(hs_type::CERTIFICATE_VERIFY, &[8, 4, 0, 1, 0]);
        assert_eq!(why(ends.say(&verify)), expected);

        for version in [V12, V13] {
            let (_, _, heard) = super::client_auth::shown(version, roots_of(&root), chain);
            assert_eq!(why(heard), expected);
        }
    }
}

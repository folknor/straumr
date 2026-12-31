use super::*;

/// A client whose built-in verification rejects the server
/// certificate sends the alert OpenSSL / rustls would - `unknown_ca`,
/// `certificate_expired`, `certificate_revoked`, `bad_certificate` - and
/// the server reports exactly that alert instead of an unexpected EOF.
#[test]
fn client_verification_failures_send_matching_alerts() {
    let ca = CaFixture::new(b"alert-ca");
    let other_ca = CaFixture::new(b"alert-other-ca");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let not_yet = Validity::new(
        Time::utc(2031, 1, 1, 0, 0, 0),
        Time::utc(2040, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let (good, good_key) = ca.issue(b"alert-leaf", HOST, 77, &validity());
    let (old, old_key) = ca.issue(b"alert-leaf-old", HOST, 78, &expired);
    let (young, young_key) = ca.issue(b"alert-leaf-young", HOST, 79, &not_yet);
    let (wrong_name, wrong_key) = ca.issue(b"alert-leaf-name", "other.example", 80, &validity());
    let self_signed_leaf = self_signed(&CertSigner::Ecdsa(&ecdsa_key(b"alert-ss")), &validity());

    struct Case {
        what: &'static str,
        chain: Vec<Vec<u8>>,
        key: SigningKey,
        roots: RootCertStore,
        crls: Option<crate::tls::CrlStore>,
        local: Error,
        alert: AlertDescription,
    }
    let cases = [
        Case {
            what: "issuer not trusted",
            chain: vec![good.clone()],
            key: good_key.clone(),
            roots: other_ca.roots(),
            crls: None,
            local: refused(Reason::UnknownIssuer),
            alert: AlertDescription::UnknownCa,
        },
        Case {
            what: "untrusted self-signed leaf",
            chain: vec![self_signed_leaf],
            key: SigningKey::Ecdsa(ecdsa_key(b"alert-ss")),
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::SelfSigned),
            alert: AlertDescription::UnknownCa,
        },
        Case {
            what: "expired",
            chain: vec![old],
            key: old_key,
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::Expired),
            alert: AlertDescription::CertificateExpired,
        },
        Case {
            what: "not yet valid",
            chain: vec![young],
            key: young_key,
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::NotYetValid),
            alert: AlertDescription::CertificateExpired,
        },
        Case {
            what: "revoked by CRL",
            chain: vec![good.clone()],
            key: good_key.clone(),
            roots: ca.roots(),
            crls: Some(ca.crl_revoking(77)),
            local: refused(Reason::Revoked),
            alert: AlertDescription::CertificateRevoked,
        },
        Case {
            what: "host name mismatch",
            chain: vec![wrong_name],
            key: wrong_key,
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::NameMismatch),
            alert: AlertDescription::BadCertificate,
        },
    ];
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        for case in &cases {
            let server_cfg = server_builder(v, v, case.chain.clone(), case.key.clone())
                .build()
                .unwrap();
            let mut b = verifying_client(v, v, case.roots.clone());
            if let Some(crls) = &case.crls {
                b = b.crls(crls.clone());
            }
            let client_cfg = b.build().unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg);
            let out = run(&mut client, &mut server);
            assert_eq!(out.client, Err(case.local.clone()), "{v:?} {}", case.what);
            assert_eq!(case.local.certificate().unwrap().alert(), case.alert);
            assert_eq!(
                out.server,
                Err(Error::AlertReceived(case.alert)),
                "{v:?} {}",
                case.what
            );
        }
        // Control: the good chain under the right roots completes.
        let server_cfg = server_builder(v, v, vec![good.clone()], good_key.clone())
            .build()
            .unwrap();
        let client_cfg = verifying_client(v, v, ca.roots()).build().unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        out.client.unwrap();
        out.server.unwrap();
    }
}

/// The hostname exemption drops the name comparison and nothing else: with
/// the built-in verification a certificate for another name passes, and one
/// that has any other fault as well is refused for that fault.
#[test]
fn hostname_exemption_forgives_the_name_alone() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    const OTHER: &str = "other.example";
    let ca = CaFixture::new(b"exempt-ca");
    let stranger = CaFixture::new(b"exempt-stranger");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let (leaf, key) = ca.issue(b"exempt-leaf", OTHER, 90, &validity());
    let (old, old_key) = ca.issue(b"exempt-old", OTHER, 91, &expired);
    let staple = |revoked: bool| ca.ocsp(&leaf, revoked);
    // The versions of the client and the server. The last pair downgrades.
    for (min, max, server_max) in [
        (TLSv1_2, TLSv1_2, TLSv1_2),
        (TLSv1_3, TLSv1_3, TLSv1_3),
        (TLSv1_2, TLSv1_3, TLSv1_2),
    ] {
        let connect = |client: ClientTargetBuilder, chain: &[u8], key: &SigningKey, staple| {
            let mut server = server_builder(TLSv1_2, server_max, vec![chain.to_vec()], key.clone());
            if let Some(staple) = staple {
                server = server.staple(|own| own.stapled_ocsp_response(staple));
            }
            let mut client = Connection::client(&client.build().unwrap()).unwrap();
            let mut server = Connection::server(&server.build().unwrap());
            let result = run(&mut client, &mut server).client;
            (
                result,
                server
                    .peer_server_name()
                    .map(|s| alloc::string::String::from(s.as_str())),
            )
        };
        let strict = |roots| verifying_client(min, max, roots);
        let exempt = |roots| {
            let trust = Trust::roots(roots).unwrap();
            unverifying_client(min, max)
                .trust(trust.dangerously_accept_invalid_hostnames())
                .verification_time(now())
        };

        for good in [None, Some(staple(false))] {
            assert_eq!(
                why(connect(strict(ca.roots()), &leaf, &key, good.clone()).0),
                Fault::positioned(Reason::NameMismatch, crate::tls::ChainIndex(0))
            );
            let (result, sni) = connect(exempt(ca.roots()), &leaf, &key, good);
            assert_eq!(result, Ok(()));
            assert_eq!(sni.as_deref(), Some(HOST));
        }
        for (client, chain, key, staple, fault) in [
            (
                exempt(stranger.roots()),
                &leaf,
                &key,
                None,
                refused(Reason::UnknownIssuer),
            ),
            (
                exempt(ca.roots()),
                &old,
                &old_key,
                None,
                refused(Reason::Expired),
            ),
            (
                exempt(ca.roots()).crls(ca.crl_revoking(90)),
                &leaf,
                &key,
                None,
                refused(Reason::Revoked),
            ),
            (
                exempt(ca.roots()),
                &leaf,
                &key,
                Some(staple(true)),
                stapled(
                    Reason::Revoked,
                    crate::tls::ChainIndex(0),
                    crate::tls::OcspIndex(0),
                ),
            ),
        ] {
            assert_eq!(connect(client, chain, key, staple).0, Err(fault));
        }

        // A second verifier is told that no name was compared.
        struct Told;
        impl crate::tls::CertificateVerifier for Told {
            fn verify(
                &self,
                peer: &crate::tls::PeerCertificates<'_>,
            ) -> Result<(), crate::tls::VerifierError> {
                assert_eq!(peer.verification(), CertificateVerification::Chain);
                assert_eq!(
                    peer.server_name(),
                    crate::tls::ReferenceName::parse(HOST).ok().as_ref()
                );
                assert!(peer.name_exempt());
                Err(AlertDescription::AccessDenied.into())
            }
        }
        let told = exempt(ca.roots()).certificate_verifier(alloc::sync::Arc::new(Told));
        assert_eq!(
            connect(told, &leaf, &key, None).0,
            Err(by_alert(AlertDescription::AccessDenied))
        );

        // A copy of a strict configuration does not turn lax with its source.
        let base = strict(ca.roots()).build().unwrap();
        let lax = base.trust().clone().dangerously_accept_invalid_hostnames();
        let lax = base.to_builder().trust(lax);
        assert_eq!(connect(lax, &leaf, &key, None).0, Ok(()));
        assert_eq!(
            why(connect(base.to_builder(), &leaf, &key, None).0),
            Fault::positioned(Reason::NameMismatch, crate::tls::ChainIndex(0))
        );
    }
    assert!(matches!(
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::roots(ca.roots())
                .unwrap()
                .dangerously_accept_invalid_hostnames()
        )
        .build()
        .unwrap()
        .unnamed(),
        Err(crate::tls::ConfigError::NameRequired)
    ));
}

/// The same mapping on the server side of mTLS: an untrusted or expired
/// client certificate is answered with `unknown_ca` / `certificate_expired`.
#[test]
fn server_client_auth_failures_send_matching_alerts() {
    let ca = CaFixture::new(b"mtls-alert-ca");
    let other_ca = CaFixture::new(b"mtls-alert-other");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let (server_leaf, server_key) = ca.issue(b"mtls-alert-server", HOST, 2, &validity());
    let (client_leaf, client_key) =
        ca.issue(b"mtls-alert-client", "client.example", 3, &validity());
    let (old_leaf, old_key) = ca.issue(b"mtls-alert-old", "client.example", 4, &expired);
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        for (what, roots, chain, key, local, alert) in [
            (
                "untrusted",
                other_ca.roots(),
                client_leaf.clone(),
                client_key.clone(),
                refused(Reason::UnknownIssuer),
                AlertDescription::UnknownCa,
            ),
            (
                "expired",
                ca.roots(),
                old_leaf.clone(),
                old_key.clone(),
                refused(Reason::Expired),
                AlertDescription::CertificateExpired,
            ),
        ] {
            let server_cfg = server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
                .client_auth(
                    crate::tls::ClientAuth::new(roots, crate::tls::ClientAuthMode::Required)
                        .unwrap(),
                )
                .verification_time(now())
                .build()
                .unwrap();
            let client_cfg = unverifying_client(v, v)
                .identity(Identity::new(vec![chain], key).unwrap())
                .build()
                .unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg);
            let out = run(&mut client, &mut server);
            assert_eq!(out.server, Err(local), "{v:?} {what}");
            assert_eq!(out.client, Err(Error::AlertReceived(alert)), "{v:?} {what}");
        }
    }
}

/// What [`Recorder`] keeps of one call: chain, server name, `verification`,
/// `PeerKind`.
type Seen = (
    Vec<Vec<u8>>,
    Option<crate::tls::ReferenceName>,
    CertificateVerification,
    bool,
);

/// A [`CertificateVerifier`](crate::tls::CertificateVerifier) that records
/// what it was shown and answers with a fixed verdict.
struct Recorder {
    verdict: Result<(), AlertDescription>,
    seen: std::sync::Mutex<Vec<Seen>>,
}

impl Recorder {
    fn new(verdict: Result<(), AlertDescription>) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Recorder {
            verdict,
            seen: std::sync::Mutex::new(Vec::new()),
        })
    }
    fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl crate::tls::CertificateVerifier for Recorder {
    #[expect(
        clippy::unwrap_in_result,
        reason = "A poisoned fixture lock must fail the test independently of certificate verification"
    )]
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        self.seen.lock().unwrap().push((
            peer.chain.as_slice().to_vec(),
            peer.server_name().cloned(),
            peer.verification(),
            peer.kind() == crate::tls::PeerKind::Server,
        ));
        Ok(self.verdict?)
    }
}

#[test]
fn client_name_is_required_for_verification_and_optional_otherwise() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let (chain, key) = ecdsa_identity();
    for (min, max) in [(TLSv1_2, TLSv1_2), (TLSv1_3, TLSv1_3), (TLSv1_2, TLSv1_3)] {
        let base = ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
            .policy(|p| p.between(min, max))
            .build()
            .unwrap();
        assert!(matches!(
            base.unnamed(),
            Err(crate::tls::ConfigError::NameRequired)
        ));
        let verifier = Recorder::new(Ok(()));
        let unchecked = base
            .to_builder()
            .trust(Trust::dangerously_accept_invalid_certificates())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&verifier))
            .build()
            .unwrap();
        let server = server_builder(min, min, chain.clone(), key.clone())
            .build()
            .unwrap();
        let mut client = Connection::client(&unchecked.unnamed().unwrap()).unwrap();
        let mut peer = Connection::server(&server);
        let out = run(&mut client, &mut peer);
        out.client.unwrap();
        out.server.unwrap();
        assert_eq!(peer.peer_server_name(), None);
        assert_eq!(verifier.seen.lock().unwrap()[0].1, None);
        for name in ["", "[::1]", "010.0.0.1", "bad.example.."] {
            assert!(matches!(
                base.to_builder().server_name(name).build(),
                Err(crate::tls::ConfigError::InvalidServerName(_))
            ));
        }
    }
}

/// A custom verifier on the client picks the alert: with the built-in
/// verification off it is the whole decision, with it on it runs after
/// (and only if) the built-in checks pass.
#[test]
fn client_certificate_verifier_chooses_the_alert() {
    let ca = CaFixture::new(b"verifier-ca");
    let (leaf, key) = ca.issue(b"verifier-leaf", HOST, 9, &validity());
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let server_cfg = server_builder(v, v, vec![leaf.clone()], key.clone())
            .build()
            .unwrap();

        // Verification off: the verifier alone rejects, with its alert.
        let rejecter = Recorder::new(Err(AlertDescription::UnknownCa));
        let client_cfg = unverifying_client(v, v)
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&rejecter))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(
            out.client,
            Err(by_alert(AlertDescription::UnknownCa)),
            "{v:?}"
        );
        assert_eq!(
            out.server,
            Err(Error::AlertReceived(AlertDescription::UnknownCa)),
            "{v:?}"
        );
        assert!(!client.is_handshake_complete() && !server.is_handshake_complete());
        let seen = rejecter.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0],
            (
                vec![leaf.clone()],
                crate::tls::ReferenceName::parse(HOST).ok(),
                CertificateVerification::Unchecked,
                true
            )
        );
        drop(seen);

        // Verification on and passing: the verifier sees what was checked
        // and its approval lets the handshake complete.
        let approver = Recorder::new(Ok(()));
        let client_cfg = verifying_client(v, v, ca.roots())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&approver))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        out.client.unwrap();
        out.server.unwrap();
        assert_eq!(
            approver.seen.lock().unwrap()[0].2,
            CertificateVerification::ChainAndName
        );

        // Verification on and failing: the built-in alert wins and the
        // verifier is never consulted (it cannot override a rejection).
        let bystander = Recorder::new(Ok(()));
        let client_cfg = verifying_client(v, v, crate::tls::trust::a_strangers_root())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&bystander))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(
            why(out.client.clone()),
            Fault::positioned(Reason::UnknownIssuer, crate::tls::ChainIndex(0))
        );
        assert_eq!(bystander.calls(), 0);
    }
}

/// A server-side verifier refuses a client certificate the client-auth
/// roots accepted, with `access_denied`.
#[test]
fn server_certificate_verifier_chooses_the_alert() {
    let ca = CaFixture::new(b"srv-verifier-ca");
    let (server_leaf, server_key) = ca.issue(b"srv-verifier-server", HOST, 2, &validity());
    let (client_leaf, client_key) =
        ca.issue(b"srv-verifier-client", "client.example", 3, &validity());
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let optional = Recorder::new(Ok(()));
        let asking = server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
            .client_auth(
                crate::tls::ClientAuth::new(ca.roots(), crate::tls::ClientAuthMode::Optional)
                    .unwrap(),
            )
            .verification_time(now())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&optional))
            .build()
            .unwrap();
        let rebuilt = asking.to_builder().build().unwrap();
        let anonymous = unverifying_client(v, v).build().unwrap();
        let mut anon = Connection::client(&anonymous).unwrap();
        run(&mut anon, &mut Connection::server(&rebuilt))
            .server
            .unwrap();
        assert_eq!(optional.calls(), 0);
        let verifier = Recorder::new(Err(AlertDescription::AccessDenied));
        let server_cfg = server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
            .client_auth(
                crate::tls::ClientAuth::new(ca.roots(), crate::tls::ClientAuthMode::Required)
                    .unwrap(),
            )
            .verification_time(now())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&verifier))
            .build()
            .unwrap();
        let client_cfg = unverifying_client(v, v)
            .identity(Identity::new(vec![client_leaf.clone()], client_key.clone()).unwrap())
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        run(&mut client, &mut Connection::server(&rebuilt))
            .server
            .unwrap();
        assert_eq!(optional.calls(), 1);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(verifier.calls(), 1);
        assert_eq!(
            out.server,
            Err(by_alert(AlertDescription::AccessDenied)),
            "{v:?}"
        );
        assert_eq!(
            out.client,
            Err(Error::AlertReceived(AlertDescription::AccessDenied)),
            "{v:?}"
        );
        let seen = verifier.seen.lock().unwrap();
        assert_eq!(
            seen[0],
            (
                vec![client_leaf.clone()],
                None,
                CertificateVerification::Chain,
                false
            )
        );
    }
}

#[test]
fn closure_codes_cannot_turn_an_abort_into_eof_or_continuation() {
    use AlertDescription::{CloseNotify, InternalError, UserCanceled};
    let v = ProtocolVersion::TLSv1_3;
    let (chain, key) = ecdsa_identity();
    let server_cfg = server_builder(v, v, chain, key).build().unwrap();
    for code in [
        CloseNotify,
        AlertDescription::from_u8(0),
        UserCanceled,
        AlertDescription::from_u8(90),
    ] {
        let client_cfg = unverifying_client(v, v).build().unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(out.client, Ok(()));
        assert_eq!(out.server, Ok(()));
        client.abort_with_alert(code);
        assert_eq!(
            server.feed(&client.pop()),
            Err(Error::AlertReceived(InternalError))
        );

        let client_cfg = unverifying_client(v, v)
            .certificate_verifier(Recorder::new(Err(code)))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(out.client, Err(by_alert(code)));
        assert_eq!(out.server, Err(Error::AlertReceived(InternalError)));
    }
}

/// `abort_with_alert` once the client has answered: the caller refuses the
/// connection for a reason of its own. The alert is queued behind the
/// client's final flight, protected, and the server reports it.
#[test]
fn abort_with_alert_after_handshake_reaches_the_peer() {
    let (chain, key) = ecdsa_identity();
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let server_cfg = server_builder(v, v, chain.clone(), key.clone())
            .build()
            .unwrap();
        let client_cfg = unverifying_client(v, v).build().unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);

        // Run until the client has the server's certificate.
        client.drive().unwrap();
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        // TLS 1.3: the client is done; TLS 1.2: it awaits the server's
        // Finished, and reports no certificate yet. Either way its last
        // flight is queued but not yet sent.
        let done = v == ProtocolVersion::TLSv1_3;
        assert_eq!(client.is_handshake_complete(), done);
        assert_eq!(
            client
                .peer_certificates()
                .map(crate::tls::CertChain::as_slice),
            done.then_some(&chain[..])
        );
        client.abort_with_alert(AlertDescription::UnknownCa);
        // Idempotent; the connection refuses further use.
        client.abort_with_alert(AlertDescription::BadCertificate);
        assert!(matches!(client.drive(), Ok(crate::tls::Step::WantWrite)));
        let out = client.pop();
        assert!(matches!(client.drive(), Err(Error::InappropriateState)));
        assert!(matches!(client.feed(&[]), Err(Error::InappropriateState)));
        assert!(matches!(client.send(b"x"), Err(Error::InappropriateState)));

        assert_eq!(
            server.feed(&out),
            Err(Error::AlertReceived(AlertDescription::UnknownCa)),
            "{v:?}"
        );
    }
}

/// An end that takes each record by itself and is asked after each, also after the one that it
/// refuses and those behind it, what its peer presented.
struct Reporting<'a> {
    conn: Connection,
    /// The leaf and the staple of the peer.
    presented: (&'a [u8], Option<&'a [u8]>),
    case: (ProtocolVersion, &'static str),
}

impl Endpoint for Reporting<'_> {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.conn.outgoing()
    }
    fn drain(&mut self) -> Vec<u8> {
        self.conn.drain()
    }
    fn incoming(&mut self, mut wire: &[u8]) -> Result<(), Error> {
        let (case, mut first) = (self.case, Ok(()));
        while !wire.is_empty() {
            let Ok(Some(record)) = crate::tls::codec::read_record(wire) else {
                panic!("a flight is whole records");
            };
            let (record, rest) = wire.split_at(record.len);
            wire = rest;
            let fed = self.conn.feed(record).map(drop);
            if first.is_ok() {
                first = fed;
            } else {
                assert_eq!(fed, Err(Error::InappropriateState), "{case:?}");
            }
            let done = self.conn.is_handshake_complete();
            let (leaf, staple) = self.presented;
            assert_eq!(
                self.conn
                    .peer_certificates()
                    .map(crate::tls::CertChain::leaf),
                done.then_some(leaf),
                "{case:?}"
            );
            let response = self.conn.peer_ocsp_response(crate::tls::OcspIndex(0));
            assert_eq!(response, staple.filter(|_| done), "{case:?}");
            // Not even its engine tells of one before.
            let report = self.conn.session.seen().negotiated();
            assert_eq!(report.peer_certificates.is_some(), done, "{case:?}");
        }
        first
    }
    fn complete(&self) -> bool {
        self.conn.complete()
    }
}

/// What a peer presented, certificates and staple, is reported once the
/// handshake has completed and not at any record before that, in either role.
/// After a refusal it never is, whoever refused and however late.
#[test]
fn what_a_peer_presented_is_reported_only_after_completion() {
    use AlertDescription::{AccessDenied, BadRecordMac, UnknownCa};
    let denied = || by_alert(AlertDescription::AccessDenied);
    let ca = CaFixture::new(b"report-ca");
    let (server_leaf, server_key) = ca.issue(b"report-server", HOST, 2, &validity());
    let (client_leaf, client_key) = ca.issue(b"report-client", "client.example", 3, &validity());
    let staple = crate::x509::ResponseData::good(
        &Certificate::from_der(server_leaf.clone()).unwrap(),
        &Certificate::from_der(ca.ca_der.clone()).unwrap(),
        now(),
        None,
    )
    .unwrap()
    .sign(&CertSigner::Ecdsa(&ca.ca_key))
    .unwrap()
    .to_der()
    .to_vec();
    let refusal = || Recorder::new(Err(AlertDescription::AccessDenied));
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        // The end that refuses first, if any, and what the other one hears.
        for (case, refused) in [
            ("accepted", None),
            (
                "unknown issuer",
                Some((End::Client, refused(Reason::UnknownIssuer), UnknownCa)),
            ),
            (
                "client verifier",
                Some((End::Client, denied(), AccessDenied)),
            ),
            (
                "server verifier",
                Some((End::Server, denied(), AccessDenied)),
            ),
            (
                "client's last record",
                Some((End::Server, Error::BadRecordMac, BadRecordMac)),
            ),
        ] {
            let mut server_cfg =
                server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
                    .client_auth(
                        crate::tls::ClientAuth::new(
                            ca.roots(),
                            crate::tls::ClientAuthMode::Required,
                        )
                        .unwrap(),
                    )
                    .staple(|own| own.stapled_ocsp_response(staple.clone()))
                    .verification_time(now());
            if case == "server verifier" {
                server_cfg = server_cfg.certificate_verifier(refusal());
            }
            let roots = if case == "unknown issuer" {
                CaFixture::new(b"report-other-ca").roots()
            } else {
                ca.roots()
            };
            let mut client_cfg = verifying_client(v, v, roots)
                .identity(Identity::new(vec![client_leaf.clone()], client_key.clone()).unwrap());
            if case == "client verifier" {
                client_cfg = client_cfg.certificate_verifier(refusal());
            }
            let mut client = Reporting {
                conn: Connection::client(&client_cfg.build().unwrap()).unwrap(),
                presented: (&server_leaf, Some(&staple)),
                case: (v, case),
            };
            let mut server = Reporting {
                conn: Connection::server(&server_cfg.build().unwrap()),
                presented: (&client_leaf, None),
                case: (v, case),
            };
            let mut from_client = 0;
            let out = pair::run_watched(&mut client, &mut server, |from, flight| {
                from_client += usize::from(from == End::Client);
                if case == "client's last record" && (from, from_client) == (End::Client, 2) {
                    *flight.last_mut().unwrap() ^= 1;
                }
            });
            match &refused {
                None => out.completed(),
                Some((end, error, alert)) => {
                    assert_eq!(out.refused_by(*end, *alert), *error, "{v:?}: {case}");
                }
            }
            // Only a TLS 1.3 client is done before the server judges it.
            let server_refused = refused.is_some_and(|(end, ..)| end == End::Server);
            assert_eq!(
                [client.complete(), server.complete()],
                [
                    case == "accepted" || (server_refused && v == ProtocolVersion::TLSv1_3),
                    case == "accepted"
                ],
                "{v:?}: {case}"
            );
        }
    }
}

/// `abort_with_alert` before any key exists goes out as a plaintext
/// alert record - from a client that has not seen the ServerHello yet, and
/// from a version-spanning server that has not seen a ClientHello.
/// A failed feed leaves the connection drain-only: its fatal alert can be
/// popped, and nothing else - no close_notify, no second alert, no
/// application data, no KeyUpdate, no signature - is accepted or queued.
#[test]
fn failed_connection_only_drains_its_alert() {
    let v = ProtocolVersion::TLSv1_3;
    let mut client = Connection::client(&unverifying_client(v, v).build().unwrap()).unwrap();
    client.drive().unwrap();
    let _ch = client.pop();
    // A ServerHello with an empty body: a decode error.
    assert!(client.feed(&[22, 3, 3, 0, 4, 2, 0, 0, 0]).is_err());
    assert!(matches!(client.drive(), Ok(crate::tls::Step::WantWrite)));
    assert!(!client.pop().is_empty(), "the fatal alert drains");
    client.close().unwrap();
    client.abort_with_alert(AlertDescription::HandshakeFailure);
    assert!(client.pop().is_empty(), "nothing follows the alert");
    assert_eq!(client.feed(&[22]), Err(Error::InappropriateState));
    assert_eq!(client.send(b"x"), Err(Error::InappropriateState));
    assert_eq!(client.request_key_update(), Err(Error::InappropriateState));
    assert!(client.signature_request().is_none());
    assert_eq!(
        client.provide_signature(alloc::vec![0; 64]),
        Err(Error::InappropriateState)
    );
    assert!(matches!(client.drive(), Err(Error::InappropriateState)));
}

#[test]
fn abort_with_alert_before_keys_is_a_plaintext_record() {
    let (chain, key) = ecdsa_identity();
    // TLS 1.2 client, server flight not processed yet.
    let v = ProtocolVersion::TLSv1_2;
    let server_cfg = server_builder(v, v, chain.clone(), key.clone())
        .build()
        .unwrap();
    let mut client = Connection::client(&unverifying_client(v, v).build().unwrap()).unwrap();
    let mut server = Connection::server(&server_cfg);
    client.drive().unwrap();
    server.feed(&client.pop()).unwrap();
    let _flight = server.pop();
    client.abort_with_alert(AlertDescription::HandshakeFailure);
    let alert = client.pop();
    assert_eq!(alert, [21, 3, 3, 0, 2, 2, 40]);
    assert_eq!(
        server.feed(&alert),
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );

    // Version-spanning server, nothing received.
    let auto_cfg = server_builder(
        ProtocolVersion::TLSv1_2,
        ProtocolVersion::TLSv1_3,
        chain,
        key,
    )
    .build()
    .unwrap();
    let mut server = Connection::server(&auto_cfg);
    server.abort_with_alert(AlertDescription::UnknownCa);
    assert!(matches!(server.drive(), Ok(crate::tls::Step::WantWrite)));
    let alert = server.pop();
    assert_eq!(alert, [21, 3, 3, 0, 2, 2, 48]);
    assert!(matches!(server.feed(&[22]), Err(Error::InappropriateState)));
    let mut client = Connection::client(
        &unverifying_client(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .build()
            .unwrap(),
    )
    .unwrap();
    client.drive().unwrap();
    let _ch = client.pop();
    let error = client.feed(&alert).unwrap_err();
    assert_eq!(error.peer_alert(), Some(AlertDescription::UnknownCa));
}

/// Every alert code the new error variants map to round-trips through the
/// wire encoding.
#[test]
fn certificate_alert_codes() {
    assert_eq!(AlertDescription::UnknownCa.as_u8(), 48);
    assert_eq!(AlertDescription::CertificateRevoked.as_u8(), 44);
    assert_eq!(AlertDescription::AccessDenied.as_u8(), 49);
    assert_eq!(AlertDescription::CertificateExpired.as_u8(), 45);
    for a in [
        AlertDescription::UnknownCa,
        AlertDescription::CertificateRevoked,
        AlertDescription::AccessDenied,
    ] {
        assert_eq!(AlertDescription::from_u8(a.as_u8()), a);
    }
}

//! What the diagnostics say about a peer: that it was refused once and in the words of the
//! error, and the details by the numbers of their judgement and search.
use super::options::*;
use crate::model::TlsRole;
use crate::telemetry::Event as TlsEvent;
use crate::tls::CertificateRejection as Cause;
use crate::tls::connection::tests::pair::run;
use crate::tls::refusal::expect::*;
use crate::tls::{
    AlertDescription, CertificateError, CertificatePolicy, CertificateVerifier, ClientAuth,
    ClientConfig, ClientPolicy, ClientTargetBuilder, Connection, CrlStore, Error, Identity,
    PeerCertificates, ProtocolVersion, RootCertStore, ServerConfig, SigningKey, Trust,
    VerifierError,
};
use crate::x509::CertSigner;
use alloc::{sync::Arc, vec, vec::Vec};
use straumr_pki::model::{CrlRejection, PkiCrl};
use straumr_pki::telemetry::Event;
use straumr_test_support::{observed, observed_as};

const V12: ProtocolVersion = ProtocolVersion::TLSv1_2;
const V13: ProtocolVersion = ProtocolVersion::TLSv1_3;

/// The end of a judgement that refused: what it told last, in the words of `error`, and
/// nothing of any other judgement. The details before it are returned.
#[track_caller]
fn refused_once(events: &[straumr_diagnostics::Event], role: TlsRole, error: &Error) -> Vec<Event> {
    let refusal = error.certificate().unwrap();
    let number = refusal.judgement().expect("somebody listens");
    let (last, details) = events.split_last().expect("nothing was told");
    let expected = TlsEvent::TlsPeerRefused {
        judgement: number,
        role,
        cause: refusal.reason().diagnostic(),
        alert: refusal.alert(),
        index: refusal.position(),
        ocsp_index: refusal.ocsp_position(),
    };
    assert_eq!(last, &expected, "{error:?}");
    let details = details
        .iter()
        .map(|event| {
            event
                .get::<Event>()
                .expect("only PKI details before the verdict")
        })
        .collect::<Vec<_>>();
    for detail in &details {
        assert_eq!(judgement_of(detail), number, "{detail:?}");
    }
    details
}

#[track_caller]
fn judgement_of(event: &Event) -> straumr_base::ids::JudgementId {
    match *event {
        Event::PkiCertificateRejected { judgement, .. }
        | Event::PkiCrlSkipped { judgement, .. }
        | Event::PkiDetailOmitted { judgement, .. }
        | Event::PkiPathRejected { judgement, .. }
        | Event::PkiStapleSkipped { judgement, .. }
        | Event::PkiSystemVerdict { judgement, .. } => judgement,
        other => panic!("{other:?}"),
    }
}

/// Answers the same to everybody.
struct Says(Result<(), VerifierError>);
impl CertificateVerifier for Says {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        self.0.clone()
    }
}

fn says(answer: impl Into<VerifierError>) -> Arc<dyn CertificateVerifier> {
    Arc::new(Says(Err(answer.into())))
}

/// Whatever refuses the server, before the platform verifier, in it, in the search and after
/// it, is told once.
#[test]
fn each_kind_of_refusal_of_a_server_is_told_once() {
    let ca = CaFixture::new(b"told-ca");
    let stranger = || CaFixture::new(b"told-stranger").roots();
    let (leaf, key) = ca.issue(b"told", HOST, 70, &validity());
    let [small, _] = small_rsa_keys();
    let small_leaf = self_signed(&CertSigner::Rsa(&small), &validity());
    let platform = |v, answer| {
        ClientConfig::builder(ClientPolicy::public(), Trust::platform_verifier(answer))
            .policy(|p| p.versions(&[v]))
            .server_name(HOST)
    };
    for v in [V12, V13] {
        let ordinary = server_builder(v, v, vec![leaf.clone()], key.clone());
        let plain = ordinary.build().unwrap();
        let revoked = plain
            .to_builder()
            .staple(|own| own.stapled_ocsp_response(ca.ocsp(&leaf, true)))
            .build()
            .unwrap();
        let weak = server_builder(
            v,
            v,
            vec![small_leaf.clone()],
            SigningKey::Rsa(small.clone()),
        )
        .policy(|p| p.with_rsa_from(1024))
        .build()
        .unwrap();
        let good = || verifying_client(v, v, ca.roots());
        let cases: [(&str, ClientTargetBuilder, &ServerConfig, Cause); 10] = [
            (
                "search",
                verifying_client(v, v, stranger()),
                &plain,
                Cause::UnknownIssuer,
            ),
            (
                "time",
                good().dated(crate::test_dates::expired()),
                &plain,
                Cause::Expired,
            ),
            ("OCSP", good(), &revoked, Cause::Revoked),
            (
                "CRL",
                good().crls(ca.crl_revoking(70)),
                &plain,
                Cause::Revoked,
            ),
            (
                "name",
                good().server_name("other.example"),
                &plain,
                Cause::NameMismatch,
            ),
            (
                "verifier",
                good().certificate_verifier(says(AlertDescription::AccessDenied)),
                &plain,
                Cause::Verifier,
            ),
            (
                "no verification",
                unverifying_client(v, v),
                &weak,
                Cause::DisallowedKey,
            ),
            (
                "own policy",
                unverifying_client(v, v)
                    .dated(now())
                    .certificate_verifier(Delegate::new(CertificatePolicy::new(stranger()))),
                &plain,
                Cause::UnknownIssuer,
            ),
            (
                "before the platform",
                platform(v, Arc::new(Says(Ok(())))).server_name("other.example"),
                &plain,
                Cause::NameMismatch,
            ),
            (
                "platform",
                platform(v, says(Reason::Distrusted)),
                &plain,
                Cause::Distrusted,
            ),
        ];
        for (what, client, server, expected) in cases {
            let ((result, _), events) = observed(|| connect(client, server));
            let error = result.unwrap_err();
            refused_once(&events, TlsRole::Client, &error);
            let Some(TlsEvent::TlsPeerRefused { cause, .. }) =
                events.last().and_then(straumr_diagnostics::Event::get)
            else {
                panic!("the refusal was not the last event");
            };
            assert_eq!(cause, expected, "{v:?} {what}");
        }
        // What is no verdict on the peer is told as none.
        let accepted = good();
        let asked = good().certificate_verifier(says(VerifierError::unavailable("broken")));
        let internal = good().certificate_verifier(says(AlertDescription::InternalError));
        for (client, fails) in [(accepted, false), (asked, true), (internal, true)] {
            let ((result, _), events) = observed(|| connect(client, &plain));
            assert_eq!(result.is_err(), fails);
            assert!(events.is_empty());
        }
    }
}

/// The list alone is refused before there is anything to look at, by either side and in either
/// version. An empty one is a refusal only where TLS 1.2 lets a server send it: in TLS 1.3 it is
/// a fault of the message, and a client may have nothing to show.
#[test]
fn a_list_that_is_refused_unread_is_told_once() {
    use straumr_pki::MAX_CERTIFICATE_ENTRIES;
    let ca = CaFixture::new(b"told-list-ca");
    let (leaf, key) = ca.issue(b"told-list", HOST, 2, &validity());
    let long = Identity::unchecked(vec![leaf.clone(); MAX_CERTIFICATE_ENTRIES + 1], key.clone());
    let own = Identity::new(vec![leaf.clone()], key.clone()).unwrap();
    for v in [V12, V13] {
        for refuses in [TlsRole::Client, TlsRole::Server] {
            let client_refuses = refuses == TlsRole::Client;
            let sent = |by_server| {
                if by_server == client_refuses {
                    &long
                } else {
                    &own
                }
            };
            let server = server_builder(v, v, vec![leaf.clone()], key.clone())
                .identity(sent(true).clone())
                .client_auth(
                    ClientAuth::new(ca.roots(), crate::tls::ClientAuthMode::Required).unwrap(),
                )
                .dated(now())
                .build()
                .unwrap();
            let client = unverifying_client(v, v)
                .identity(sent(false).clone())
                .build()
                .unwrap();
            let (out, events) = observed(|| {
                let mut client = Connection::client(&client).unwrap();
                run(&mut client, &mut Connection::server(&server))
            });
            let error = if client_refuses {
                out.client.unwrap_err()
            } else {
                out.server.unwrap_err()
            };
            assert_eq!(refused_once(&events, refuses, &error), []);
            let refusal = error.certificate().unwrap();
            assert_eq!(
                refusal.reason().diagnostic(),
                Cause::Limit(crate::tls::PathLimit::CertificateCount)
            );
        }
    }
}

/// No server of this crate can be made to send that.
#[test]
fn a_tls12_server_without_a_certificate_is_told() {
    use crate::tls::conn::peer::ServerCertificates;
    let (result, events) = observed(|| ServerCertificates::tls12(&[0, 0, 0]));
    let error = result.err().unwrap();
    assert_eq!(refused_once(&events, TlsRole::Client, &error), []);
    let refusal = error.certificate().unwrap();
    assert_eq!(refusal.reason().diagnostic(), Cause::Missing);
    // What is no list is no certificate that was refused either.
    let (result, events) = observed(|| ServerCertificates::tls12(&[0, 0]));
    assert!(result.err().unwrap().certificate().is_none());
    assert!(events.is_empty());
}

/// Decided after the search, and only TLS 1.3 has it.
#[test]
fn an_unreadable_stapled_crl_is_told() {
    let s = Stapling::new(b"told-crl-ca");
    let server = s.server(Some(vec![0x30, 0]));
    let ((result, _), events) = observed(|| connect(s.client(), &server));
    refused_once(&events, TlsRole::Client, &result.unwrap_err());
    let Some(TlsEvent::TlsPeerRefused { cause, index, .. }) =
        events.last().and_then(straumr_diagnostics::Event::get)
    else {
        panic!("the refusal was not the last event");
    };
    assert_eq!((cause, index), (Cause::StapledCrl, None));
}

#[test]
fn a_refused_client_is_told_by_the_server() {
    let ca = CaFixture::new(b"told-client-ca");
    let (leaf, key) = ca.issue(b"told-server", HOST, 2, &validity());
    let stranger = CaFixture::new(b"told-client-stranger");
    let (theirs, their_key) = stranger.issue(b"told-client", "client.example", 3, &validity());
    for v in [V12, V13] {
        let server = server_builder(v, v, vec![leaf.clone()], key.clone())
            .client_auth(ClientAuth::new(ca.roots(), crate::tls::ClientAuthMode::Required).unwrap())
            .dated(now())
            .build()
            .unwrap();
        let client = unverifying_client(v, v)
            .identity(Identity::new(vec![theirs.clone()], their_key.clone()).unwrap())
            .build()
            .unwrap();
        let (out, events) = observed(|| {
            let mut client = Connection::client(&client).unwrap();
            run(&mut client, &mut Connection::server(&server))
        });
        let error = out.server.unwrap_err();
        assert_eq!(
            why_err(&error),
            Fault::positioned(Reason::UnknownIssuer, crate::tls::ChainIndex(0))
        );
        refused_once(&events, TlsRole::Server, &error);
    }
}

/// A verifier can have the refusal of an earlier connection. It says the same and counts for
/// the later one.
#[test]
fn a_refusal_that_is_used_again_has_the_number_of_its_last_judgement() {
    let ca = CaFixture::new(b"told-again-ca");
    let (leaf, key) = ca.issue(b"told-again", HOST, 2, &validity());
    let server = server_builder(V13, V13, vec![leaf], key).build().unwrap();
    let connect_to = |verifier| {
        let client = verifying_client(V13, V13, ca.roots()).certificate_verifier(verifier);
        let ((result, _), events) = observed(|| connect(client, &server));
        let error = result.unwrap_err();
        refused_once(&events, TlsRole::Client, &error);
        error.certificate().unwrap().clone()
    };
    let first = connect_to(says(
        CertificateError::new(Reason::Distrusted).at(crate::tls::ChainIndex(0)),
    ));
    let second = connect_to(says(first.clone()));
    assert_eq!(first, second);
    assert!(first.judgement() < second.judgement());
    // Kept by itself it is the outcome of none.
    let held = crate::tls::VerifierUnavailable::answered(second);
    assert_eq!(held.answer().unwrap().judgement(), None);
}

/// Accepts whom either policy accepts.
struct Either([CertificatePolicy; 2]);
impl CertificateVerifier for Either {
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        let [first, second] = &self.0;
        let check = |policy| peer.verify_with(policy);
        let refused = check(first).expect_err("only the second accepts");
        assert!(
            matches!(refused,crate::tls::PeerCheckError::Certificate(error) if error.judgement().is_some())
        );
        check(second)?;
        Ok(())
    }
}

/// A check that was refused on the way does not refuse the peer. The searches of one judgement
/// have a number each, since a list has its place in the store of one of them.
#[test]
fn a_judgement_with_several_searches_keeps_them_apart() {
    let s = Stapling::new(b"told-twice-ca");
    let (leaf, key) = s.ca.issue(b"told-twice", HOST, 2, &validity());
    let old = store_of(s.expired_crl());
    let policy = |crls: CrlStore| CertificatePolicy::new(s.ca.roots()).with_crls(crls);
    let mut both = old.clone();
    both.add_der(s.crl(9)).unwrap();
    let either = || Arc::new(Either([policy(old.clone()), policy(both.clone())]));

    let server = server_builder(V13, V13, vec![leaf.clone()], key.clone());
    let mutual = server
        .client_auth(ClientAuth::new(s.ca.roots(), crate::tls::ClientAuthMode::Required).unwrap())
        .dated(now())
        .build()
        .unwrap();
    let judging = mutual.to_builder().certificate_verifier(either());
    let own = Identity::new(vec![leaf], key).unwrap();
    let client = || verifying_client(V13, V13, s.ca.roots()).identity(own.clone());
    for (client, server) in [
        (client().certificate_verifier(either()), mutual),
        (client(), judging.build().unwrap()),
    ] {
        let client = client.build().unwrap();
        let (out, events) = observed_as::<Event, _>(|| {
            let mut client = Connection::client(&client).unwrap();
            run(&mut client, &mut Connection::server(&server))
        });
        assert_eq!((out.client, out.server), (Ok(()), Ok(())));
        let [skipped, path, skipped_again] = events[..] else {
            panic!("{events:?}");
        };
        let list = |event| match event {
            Event::PkiCrlSkipped {
                judgement,
                search,
                list: PkiCrl::Configured(straumr_pki::model::CrlIndex(0)),
                child_index: Some(crate::model::ChainIndex(0)),
                issuer: straumr_pki::model::IssuerOrdinal(0),
                cause: CrlRejection::OutsideValidity,
            } => (judgement, search),
            other => panic!("{other:?}"),
        };
        let ((judgement, first), (same, second)) = (list(skipped), list(skipped_again));
        assert_eq!(judgement, same);
        assert!(first < second);
        // No other list was there for the first.
        let expected = Event::PkiPathRejected {
            judgement,
            search: first,
            child_index: crate::model::ChainIndex(0),
            anchor: true,
            issuer: straumr_pki::model::IssuerOrdinal(0),
            cause: Cause::RevocationUndetermined,
        };
        assert_eq!(path, expected);
    }
}

/// A list is named by its place among those of the application, or as the server's, whatever
/// else is there.
#[test]
fn a_skipped_list_can_be_found() {
    let s = Stapling::new(b"told-lists-ca");
    let mut store = store_of(s.expired_crl());
    for crl in [s.crl(9), s.undated_crl(8), s.crl(9)] {
        store.add_der(crl).unwrap();
    }
    let ders = |store: &CrlStore| -> Vec<Vec<u8>> {
        store.iter().map(|crl| crl.to_der().to_vec()).collect()
    };
    assert_eq!(ders(&store), [s.expired_crl(), s.crl(9), s.undated_crl(8)]);
    let skipped = |store: CrlStore, stapled| {
        let client = s.client().crls(store);
        let server = s.server(Some(stapled));
        let ((result, _), events) = observed(|| connect(client, &server));
        let events = events
            .into_iter()
            .filter_map(|event| match event.get::<Event>() {
                Some(Event::PkiCrlSkipped { list, cause, .. }) => Some((list, cause)),
                _ => None,
            });
        (result.is_ok(), events.collect::<Vec<_>>())
    };
    let expired = CrlRejection::OutsideValidity;
    let undated = CrlRejection::MissingNextUpdate;
    let own = [
        (PkiCrl::Configured(straumr_pki::model::CrlIndex(0)), expired),
        (PkiCrl::Configured(straumr_pki::model::CrlIndex(2)), undated),
    ];
    let all = [own[0], own[1], (PkiCrl::Stapled, undated)];
    assert_eq!(
        skipped(store.clone(), s.undated_crl(7)),
        (true, all.to_vec())
    );
    // The same list as one of the application's.
    assert_eq!(
        skipped(store.clone(), s.undated_crl(8)),
        (true, own.to_vec())
    );
    assert_eq!(
        skipped(CrlStore::new(), s.undated_crl(8)),
        (false, vec![(PkiCrl::Stapled, undated)])
    );
    store.retain(|crl| crl.to_der() != s.expired_crl());
    assert_eq!(ders(&store), [s.crl(9), s.undated_crl(8)]);
    assert_eq!(
        skipped(store, s.crl(9)),
        (
            true,
            vec![(PkiCrl::Configured(straumr_pki::model::CrlIndex(1)), undated)]
        )
    );
}

/// The peer chooses how much there is to tell. The end is told all the same, and a policy that
/// is asked by itself tells the end by its result.
#[test]
fn a_long_chain_of_junk_does_not_hide_the_end() {
    const JUNK: usize = 40;
    let ca = CaFixture::new(b"told-junk-ca");
    let (leaf, key) = ca.issue(b"told-junk", HOST, 2, &validity());
    let mut chain = vec![leaf];
    // Repeated certificates share a search entry. Exercise distinct truncated inputs.
    chain.extend((0..JUNK).map(|n| vec![0x30, 2, u8::try_from(n).unwrap()]));
    let stranger: fn() -> RootCertStore = || CaFixture::new(b"told-junk-stranger").roots();
    let server = server_builder(V13, V13, vec![chain[0].clone()], key.clone())
        .identity(Identity::unchecked(chain.clone(), key))
        .build()
        .unwrap();
    let ((result, _), events) =
        observed(|| connect(verifying_client(V13, V13, stranger()), &server));
    let details = refused_once(&events, TlsRole::Client, &result.unwrap_err());
    let (last, junk) = details.split_last().unwrap();
    assert!(matches!(last, Event::PkiDetailOmitted { .. }), "{last:?}");
    assert_eq!(junk.len(), 32, "the documents name the number");
    for (at, event) in junk.iter().enumerate() {
        let Event::PkiCertificateRejected { index, cause, .. } = *event else {
            panic!("{event:?}");
        };
        let rule = Some(straumr_pki::x509::ReportedError::Der(
            straumr_crypto::der::Error::Truncated,
        ));
        assert_eq!(
            (index, cause),
            (crate::tls::ChainIndex(at + 1), Cause::Malformed(rule))
        );
    }

    let name = crate::tls::ReferenceName::parse(HOST).unwrap();
    for (roots, holds) in [(ca.roots(), true), (stranger(), false)] {
        let policy = CertificatePolicy::new(roots);
        let ask = || policy.verify_server_chain(&chain, &name, &now());
        let (result, events) = observed_as::<Event, _>(ask);
        assert_eq!(events.len(), details.len());
        let number = judgement_of(&events[0]);
        assert!(events.iter().all(|event| judgement_of(event) == number));
        match result {
            Ok(_) => assert!(holds),
            Err(error) => {
                assert!(!holds);
                assert_eq!(error.judgement(), Some(number));
            }
        }
    }
}

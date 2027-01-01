//! What is set on the trust of an end, what a change of the rest leaves of it, and whose time
//! counts.
use super::options::*;
use crate::tls::connection::tests::pair::run;
use crate::tls::refusal::expect::*;
use crate::tls::{
    AlertDescription, CertificatePolicy, CertificateVerifier, ClientAuth, ClientAuthMode,
    ClientConfig, ClientPolicy, ClientTargetBuilder, Connection, DistrustList, Error, Identity,
    PeerCertificates,
    ProtocolVersion::{self, TLSv1_2, TLSv1_3},
    RootCertStore, RootTrust, ServerConfigBuilder, SoleVerifier, Trust, VerifierError, WallClock,
};
use crate::x509::{CertSigner, Certificate, DeclaredRole, Time, extension};
use alloc::{sync::Arc, vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use straumr_pki::issue::Profile;
use straumr_test_support::HandClock;

fn stranger() -> RootCertStore {
    CaFixture::new(b"settings-stranger").roots()
}

/// Refuses everybody.
struct Nobody;
impl CertificateVerifier for Nobody {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        Err(AlertDescription::AccessDenied.into())
    }
}

/// Counts its readings, which are all [`now`].
#[derive(Default)]
struct Counting(AtomicUsize);
// own clock: it says whether anybody asked it.
impl WallClock for Counting {
    fn unix(&self) -> Option<straumr_base::time::UnixTime> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Some(now().unix_second().into())
    }
}

fn client(v: ProtocolVersion, trust: impl Into<Trust>) -> ClientTargetBuilder {
    ClientConfig::builder(ClientPolicy::public(), trust)
        .policy(|p| p.versions(&[v]))
        .server_name(HOST)
}

/// The verdict of the client and that of the server.
fn both(
    client: ClientTargetBuilder,
    server: ServerConfigBuilder,
) -> (Result<(), Error>, Result<(), Error>) {
    let mut client = Connection::client(&client.build().unwrap()).unwrap();
    let out = run(
        &mut client,
        &mut Connection::server(&server.build().unwrap()),
    );
    (out.client, out.server)
}

/// Exchanging the roots of a client is no way to lose what else it demands, and exchanging all
/// of its trust is.
#[test]
fn other_roots_keep_the_rest_of_the_trust() {
    let s = Stapling::new(b"settings-roots");
    let server = s.server(Some(s.crl(70)));
    let denied = || Err(by_alert(AlertDescription::AccessDenied));
    let base = || RootTrust::new(stranger()).unwrap();
    let roots = || s.ca.roots();
    let old = Time::utc(2020, 1, 1, 0, 0, 0);
    for (what, trust, expected) in [
        ("nothing", base(), Ok(())),
        (
            "verifier",
            base().certificate_verifier(Arc::new(Nobody)),
            denied(),
        ),
        (
            "verifier removed",
            base()
                .certificate_verifier(Arc::new(Nobody))
                .without_certificate_verifier(),
            Ok(()),
        ),
        (
            "CRLs",
            base().crls(s.ca.crl_revoking(70)),
            Err(refused(Reason::Revoked)),
        ),
        (
            "request",
            base().request_stapled_crl(true),
            Err(refused(Reason::Revoked)),
        ),
        (
            "time",
            base().verification_time(old),
            Err(refused(Reason::NotYetValid)),
        ),
        (
            "time removed",
            base().verification_time(old).at_current_time(),
            Ok(()),
        ),
    ] {
        let config = client(TLSv1_3, trust).dated(now()).build().unwrap();
        let kept = config.trust().as_roots().unwrap().clone();
        assert_eq!(kept.fixed_time().is_some(), what == "time");
        let next = config.to_builder().trust(kept.with_roots(roots()).unwrap());
        assert_eq!(both(next, server.to_builder()).0, expected, "{what}");
        let whole = config.to_builder().trust(Trust::roots(roots()).unwrap());
        assert_eq!(both(whole, server.to_builder()).0, Ok(()), "{what}");
    }
    // Nor is the exemption lost, on the way out or back.
    let lax = Trust::from(base()).dangerously_accept_invalid_hostnames();
    let lax = lax.as_roots().unwrap().clone().with_roots(roots()).unwrap();
    let elsewhere = client(TLSv1_3, lax)
        .dated(now())
        .server_name("other.example");
    assert_eq!(both(elsewhere, server.to_builder()).0, Ok(()));
}

/// The same for whom a server takes. Without a request for certificates there is nothing to set.
#[test]
fn other_roots_keep_the_rest_of_the_demands_on_clients() {
    let ca = CaFixture::new(b"settings-clients");
    let (leaf, key) = ca.issue(b"settings-client", HOST, 70, &validity());
    let own = || Identity::new(vec![leaf.clone()], key.clone()).unwrap();
    let base = || ClientAuth::new(stranger(), ClientAuthMode::Optional).unwrap();
    for v in [TLSv1_2, TLSv1_3] {
        let plain = server_builder(v, v, vec![leaf.clone()], key.clone())
            .dated(now())
            .build()
            .unwrap();
        for (what, auth, expected) in [
            ("nothing", base(), Ok(())),
            (
                "verifier",
                base().certificate_verifier(Arc::new(Nobody)),
                Err(by_alert(AlertDescription::AccessDenied)),
            ),
            (
                "CRLs",
                base().crls(ca.crl_revoking(70)),
                Err(refused(Reason::Revoked)),
            ),
            (
                "time",
                base().verification_time(crate::test_dates::expired()),
                Err(refused(Reason::Expired)),
            ),
        ] {
            let config = plain.to_builder().client_auth(auth).build().unwrap();
            let kept = config.client_auth().unwrap().clone();
            let next = kept.with_roots(ca.roots()).unwrap();
            assert!(!next.required());
            let next = config.to_builder().client_auth(next);
            let shows = || unverifying_client(v, v).identity(own());
            assert_eq!(both(shows(), next).1, expected, "{v:?} {what}");
            // Whoever stops asking and asks again starts anew.
            let fresh = ClientAuth::new(ca.roots(), ClientAuthMode::Optional).unwrap();
            let next = config.to_builder().without_client_auth().client_auth(fresh);
            assert_eq!(both(shows(), next).1, Ok(()), "{v:?} {what}");
        }
    }
}

/// Roots that are loaded again bring no distrusted issuer back, neither in handshakes nor in the
/// policy that a configuration gives away. The entry matches nothing until they come.
#[test]
fn other_roots_keep_what_is_distrusted() {
    let (old, new) = (stranger(), CaFixture::new(b"settings-new"));
    let middle = CaFixture::new(b"settings-middle");
    let public = CertSigner::Ecdsa(&middle.ca_key).public_key();
    let role = extension::basic_constraints(DeclaredRole::Ca { path_len: None });
    let between = Certificate::fixture(
        &CertSigner::Ecdsa(&new.ca_key),
        &new.ca_name,
        Ok(Profile::from_extensions(
            &middle.ca_name,
            &public,
            &validity(),
            2,
            &[role],
        )),
    )
    .unwrap();
    let (leaf, key) = middle.issue(b"settings-below", HOST, 70, &validity());
    let chain = vec![leaf, between.to_der().to_vec()];
    let name = crate::tls::ReferenceName::parse(HOST).unwrap();
    let shown = || Identity::new(chain.clone(), key.clone()).unwrap();
    let mut by_key = DistrustList::new();
    by_key.add_spki_sha256(between.spki_der().fingerprint());
    let mut by_cert = DistrustList::new();
    by_cert.add_cert_sha256(between.fingerprint());
    let distrusted = || Reason::RejectedIssuerCandidate(Reason::Distrusted.into());

    for v in [TLSv1_2, TLSv1_3] {
        let server = server_builder(v, v, chain.clone(), key.clone()).dated(now());
        let server = server.build().unwrap();
        let of_server = |trust: &RootTrust| {
            let config = client(v, trust.clone()).dated(now());
            let policy = config.build().unwrap().server_policy().unwrap();
            let offline = policy.verify_server_chain(&chain, &name, &now()).err();
            let live = both(client(v, trust.clone()).dated(now()), server.to_builder()).0;
            let live = live.is_err().then(|| why(live));
            assert_eq!(live, offline);
            live.map(|refusal| refusal.reason().clone())
        };
        let of_client = |auth: &ClientAuth| {
            let config = server.to_builder().client_auth(auth.clone());
            let policy = config.build().unwrap().client_policy().unwrap();
            let offline = policy.verify_client_chain(&chain, &now()).err();
            let config = server.to_builder().client_auth(auth.clone());
            let live = both(unverifying_client(v, v).identity(shown()), config).1;
            let live = live.is_err().then(|| why(live));
            assert_eq!(live, offline);
            live.map(|refusal| refusal.reason().clone())
        };
        for list in [&by_key, &by_cert] {
            let trust = RootTrust::new(old.clone()).unwrap();
            assert_eq!(of_server(&trust), Some(Reason::UnknownIssuer));
            let trust = trust.distrust(list.clone());
            let trust = trust.with_roots(new.roots()).unwrap();
            assert_eq!(of_server(&trust), Some(distrusted()));
            assert!(trust.distrusted().is_distrusted(&chain[1]).unwrap());
            // Another list takes the place of this one.
            let trust = trust.distrust(DistrustList::new());
            assert_eq!(of_server(&trust), None);
            let trust = trust.with_roots(old.clone()).unwrap();
            assert_eq!(of_server(&trust), Some(Reason::UnknownIssuer));

            let auth = ClientAuth::new(old.clone(), ClientAuthMode::Required).unwrap();
            assert_eq!(of_client(&auth), Some(Reason::UnknownIssuer));
            let auth = auth.distrust(list.clone());
            let auth = auth.with_roots(new.roots()).unwrap();
            assert_eq!(of_client(&auth), Some(distrusted()));
            assert!(auth.distrusted().is_distrusted(&chain[1]).unwrap());
            let auth = auth.distrust(DistrustList::new());
            assert_eq!(of_client(&auth), None);
            let auth = auth.with_roots(old.clone()).unwrap();
            assert_eq!(of_client(&auth), Some(Reason::UnknownIssuer));
        }
    }
}

/// A time that the trust fixes is the one, whatever a clock says and whoever brings it, and a
/// clock is asked by nobody who has no use for it.
#[test]
fn a_fixed_time_is_not_the_business_of_a_clock() {
    let ca = CaFixture::new(b"settings-time");
    let (leaf, key) = ca.issue(b"settings-time", HOST, 70, &validity());
    // Before the times that a clock can tell.
    let ancient = Time::utc(1965, 1, 1, 0, 0, 0);
    let delegate = || Delegate::new(CertificatePolicy::new(ca.roots()));
    let roots = || RootTrust::new(ca.roots()).unwrap();
    let sole = || SoleVerifier::dangerously_trust(delegate());
    let early = || Err(refused(Reason::NotYetValid));
    for v in [TLSv1_2, TLSv1_3] {
        for (trust, readings, expected) in [
            (Trust::from(roots()), 1, Ok(())),
            (roots().verification_time(now()).into(), 0, Ok(())),
            (roots().verification_time(ancient).into(), 0, early()),
            (sole().into(), 1, Ok(())),
            (sole().verification_time(now()).into(), 0, Ok(())),
            (sole().verification_time(ancient).into(), 0, early()),
            (Trust::platform_verifier(delegate()), 1, Ok(())),
            (Trust::dangerously_accept_invalid_certificates(), 0, Ok(())),
        ] {
            let clock = Arc::new(Counting::default());
            // As a driver does with the configuration of a factory.
            let made = client(v, trust.clone())
                .clock(HandClock::undated())
                .build()
                .unwrap();
            let imposed = Arc::<Counting>::clone(&clock);
            let made = made
                .with_runtime(None, None, Some(straumr_base::Shared::new(imposed)))
                .unwrap();
            let server = server_builder(v, v, vec![leaf.clone()], key.clone());
            assert_eq!(both(made.to_builder(), server).0, expected, "{trust:?}");
            assert_eq!(clock.0.load(Ordering::Relaxed), readings, "{trust:?}");
        }
    }
}

/// An exemption from the name reaches a verifier that has another check beside it, and not one
/// that is the only check.
#[test]
fn a_sole_verifier_is_told_of_no_exemption() {
    let ca = CaFixture::new(b"settings-names");
    let (leaf, key) = ca.issue(b"settings-names", "other.example", 70, &validity());
    let delegate = || Delegate::new(CertificatePolicy::new(ca.roots()));
    let beside = RootTrust::new(ca.roots()).unwrap();
    for (trust, expected) in [
        (Trust::from(beside.certificate_verifier(delegate())), Ok(())),
        (Trust::platform_verifier(delegate()), Ok(())),
        (
            SoleVerifier::dangerously_trust(delegate()).into(),
            Err(refused(Reason::NameMismatch)),
        ),
    ] {
        let sole = trust.as_roots().is_none() && !trust.auth().requires_name();
        let trust = trust.dangerously_accept_invalid_hostnames();
        let server = || server_builder(TLSv1_3, TLSv1_3, vec![leaf.clone()], key.clone());
        let named = client(TLSv1_3, trust.clone()).dated(now());
        assert_eq!(both(named, server()).0, expected);

        // Only such a one is asked about a server without a name, which it has to miss itself.
        let unnamed = client(TLSv1_3, trust).dated(now()).build().unwrap();
        let unnamed = unnamed.unnamed();
        assert_eq!(unnamed.is_ok(), sole);
        let Ok(unnamed) = unnamed else { continue };
        let error = both(unnamed.to_builder(), server()).0.unwrap_err();
        assert!(matches!(error, Error::VerifierUnavailable(_)));
        let cause = core::error::Error::source(&error).unwrap();
        assert_eq!(cause.downcast_ref(), Some(&Error::MissingServerName));
    }
}

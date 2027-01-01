#[cfg(feature = "webpki-roots")]
#[path = "pki/visit.rs"]
mod visit;
#[cfg(feature = "webpki-roots")]
use std::fs;
use straumr_pki::{
    CertificatePolicy, ReferenceName, RootCertStore,
    x509::{Certificate, Time},
};
#[cfg(feature = "webpki-roots")]
use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
use straumr_tls::tls::{Identity, ServerConfig, ServerPolicy};

use straumr_test_tls::validity;

fn now() -> Time {
    Time::from_unix(straumr_test_support::UnixValidity::CHECK_AT)
}
#[test]
fn pki_names_and_loopback() {
    let (cert, k) = Certificate::loopback_server(
        &validity(),
        &["::1", "localhost", "sæhrimnir.test", "saehrimnir.test"]
            .map(|name| ReferenceName::parse(name).unwrap()),
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&cert.to_pem()).unwrap();
    let chain = [cert.to_der().to_vec()];
    let policy = CertificatePolicy::new(roots);
    for host in [
        "127.0.0.1",
        "::1",
        "0:0::1",
        "localhost",
        "SÆHRIMNIR.test.",
        "saehrimnir.test",
    ] {
        let verified = policy
            .verify_server_chain(&chain, &ReferenceName::parse(host).unwrap(), &now())
            .unwrap();
        assert_eq!(verified.anchor(), cert.fingerprint());
        assert_eq!(verified.crl_checked(), 0);
    }
    for host in [
        "127.1",
        "127.0.0.1.",
        "127.0.0.01",
        "１２７。０。０。１",
        "::1:",
        "127.0.0.1::",
        "localhost..",
        "localhost\0",
        "*.test",
    ] {
        assert!(ReferenceName::parse(host).is_err(), "{host}");
    }
    let attacker = ReferenceName::parse("saehrimnir.test.attacker").unwrap();
    assert!(
        policy
            .verify_server_chain(&chain, &attacker, &now())
            .is_err()
    );
    let key = straumr_tls::tls::SigningKey::Ecdsa(k);
    let identity = Identity::new(chain.to_vec(), key).unwrap();
    // What is generated is fit for both profiles.
    for policy in [ServerPolicy::public(), ServerPolicy::private()] {
        let server = ServerConfig::builder(policy, identity.clone());
        server.build().unwrap();
    }
    assert!(policy.verify_client_chain(&chain, &now()).is_err());
}

/// Live handshakes with public servers. Each refusal happens in the handshake,
/// so every server here must complete a modern one. The CA/Browser Forum has
/// CAs keep a site with an expired certificate online.
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet"]
fn pki_public_hosts() {
    use std::sync::{Arc, Mutex};
    use straumr_pki::CertificateReason;
    use straumr_tls::tls::{
        CertificateError, CertificateVerification, CertificateVerifier, Connection, Error,
        PeerCertificates, VerifierError,
    };

    /// Judges again what the handshake accepted, and keeps the time it was
    /// judged at.
    struct Again(CertificatePolicy, Mutex<Vec<Option<Time>>>);
    impl CertificateVerifier for Again {
        fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            assert_eq!(peer.verification(), CertificateVerification::ChainAndName);
            peer.verify_with(&self.0)?;
            // A time that is not kept fails the count below.
            if let Ok(mut times) = self.1.lock() {
                times.push(peer.verification_time().copied());
            }
            Ok(())
        }
    }

    let mozilla = RootCertStore::mozilla;
    let (stranger, _) = Certificate::loopback_server(&validity(), &[]).unwrap();
    let mut strangers = RootCertStore::new();
    strangers.add_der(stranger.to_der()).unwrap();
    let expired = Some(CertificateReason::Expired);
    for (index, (host, override_name, roots, expected)) in [
        ("example.com", None, mozilla(), None),
        ("www.rust-lang.org", None, mozilla(), None),
        ("login.microsoftonline.com", None, mozilla(), None),
        ("github.com", None, mozilla(), None),
        (
            "global-root-g2-expired.chain-demos.digicert.com",
            None,
            mozilla(),
            expired.clone(),
        ),
        (
            "digicert-tls-ecc-p384-root-g5-expired.chain-demos.digicert.com",
            None,
            mozilla(),
            expired,
        ),
        // Answers a name it does not serve with its own certificate.
        (
            "github.com",
            Some("github.invalid"),
            mozilla(),
            Some(CertificateReason::NameMismatch),
        ),
        (
            "github.com",
            None,
            strangers,
            Some(CertificateReason::UnknownIssuer),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let name = override_name.unwrap_or(host);
        let cfg = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
            .server_name(name)
            .build()
            .unwrap();
        let trust = cfg.trust().as_roots().unwrap().clone();
        let again = Arc::new(Again(cfg.server_policy().unwrap(), Mutex::default()));
        let cfg = cfg
            .to_builder()
            .trust(trust.certificate_verifier(Arc::<Again>::clone(&again)))
            .build()
            .unwrap();
        let connection = Connection::client(&cfg).unwrap();
        let handshake = visit::Target::https(host).handshake(connection);
        eprintln!(
            "{}",
            visit::report(
                index + 1,
                Some(host),
                handshake.as_ref().map(|_| "verified")
            )
        );
        let times = again.1.lock().unwrap();
        if let Some(expected) = expected {
            let e = handshake.expect_err(host);
            let error = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
            let reason = error
                .and_then(Error::certificate)
                .map(CertificateError::reason);
            assert_eq!(reason, Some(&expected), "{host} as {name}: {e:?}");
            assert!(times.is_empty(), "{host} as {name}");
            continue;
        }
        let tls = handshake.unwrap_or_else(|e| panic!("{host}: {e:?}"));
        let [Some(time)] = &times[..] else {
            panic!("{host}: judged at {times:?}");
        };
        // The same chain on its own, at the time the handshake judged it.
        let chain = tls.connection().peer_certificates().unwrap();
        let leaf = Certificate::from_der((chain.leaf()).to_vec()).unwrap();
        let past = leaf
            .validity()
            .not_after()
            .unix_second()
            .checked_add(1)
            .unwrap();
        let check = |policy: &CertificatePolicy, name, time: &Time| {
            let name = ReferenceName::parse(name).unwrap();
            policy
                .verify_server_chain(chain.as_slice(), &name, time)
                .map(drop)
                .map_err(|e| Some(e.reason().clone()))
        };
        assert_eq!(check(&again.0, host, time), Ok(()), "{host}");
        assert_eq!(
            check(&again.0, "github.invalid", time),
            Err(Some(CertificateReason::NameMismatch)),
            "{host}"
        );
        assert_eq!(
            check(&again.0, host, &Time::from_unix(past)),
            Err(Some(CertificateReason::Expired)),
            "{host}"
        );
        // Which reason depends on what else the server sent, an unusable copy
        // of its root for one.
        let nobody = CertificatePolicy::new(RootCertStore::new());
        assert!(check(&nobody, host, time).is_err(), "{host}");
    }
}

/// One handshake with every server of the list in STRAUMR_SURVEY_HOSTS, one after the other
/// and a second apart, under `policy`, with `trust` and what `configure` changes. It prints
/// what comes of them and judges nothing, but that the list can be read. A line of
/// the list is `host:port`, with `/smtp` behind it for STARTTLS.
#[cfg(feature = "webpki-roots")]
fn survey(
    policy: &ClientPolicy,
    trust: &Trust,
    configure: impl Fn(straumr_tls::tls::ClientTargetBuilder) -> straumr_tls::tls::ClientTargetBuilder,
) {
    use std::io;
    use straumr_tls::tls::Connection;

    let file = fs::File::open(straumr_test_support::survey_hosts()).expect("survey file");
    let targets = visit::list(file).expect("survey input");
    let cases = targets
        .into_iter()
        .enumerate()
        .map(|(index, target)| {
            let config = configure(
                ClientConfig::builder(policy.clone(), trust.clone()).server_name(&target.host),
            )
            .build()
            .unwrap_or_else(|_| panic!("invalid survey configuration for case {}", index + 1));
            (target, config)
        })
        .collect();
    let ask =
        |target: visit::Target, config: straumr_tls::tls::ClientTarget| -> io::Result<String> {
            let connection = Connection::client(&config).map_err(io::Error::other)?;
            let mut tls = target.handshake(connection)?;
            let info = tls.connection().handshake_info().unwrap();
            let said = format!(
                "{:?} {} {} {} {:#06x}{}",
                info.version(),
                info.group().name(),
                if info.retried() { "retried" } else { "direct" },
                info.cipher_suite().name(),
                info.peer_signature_scheme().unwrap().codepoint(),
                match tls.connection().extended_master_secret() {
                    Some(false) => " without EMS",
                    _ => "",
                },
            );
            // The answer is known. How the server says goodbye does not matter.
            drop(tls.close());
            Ok(said)
        };
    // real-time: pace live visits separately from their deadlines.
    visit::paced(cases, std::thread::sleep, |id, (target, config)| {
        eprintln!(
            "{}",
            visit::report(id, None, ask(target, config).as_deref())
        );
    });
}

/// How servers fare without P-256 issuers.
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet and a list of servers in STRAUMR_SURVEY_HOSTS"]
fn survey_of_p256_issuers() {
    use straumr_pki::IssuerPolicy;
    let policy = ClientPolicy::public().issuers(IssuerPolicy::refuse_p256());
    let trust = Trust::roots(RootCertStore::mozilla()).unwrap();
    survey(&policy, &trust, |config| config);
}

/// Which group, cipher suite and signature servers choose: from our default offer,
/// or with no other groups than those named in STRAUMR_SURVEY_GROUPS, separated by commas. Certificates are
/// not checked, since nothing is sent and an unknown root would hide the answer.
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet and a list of servers in STRAUMR_SURVEY_HOSTS"]
fn survey_of_key_exchange() {
    let policy = match straumr_test_support::survey_groups() {
        Some(names) => {
            let groups = visit::groups(&names).expect("unknown group in STRAUMR_SURVEY_GROUPS");
            ClientPolicy::public().key_exchange_groups(&groups)
        }
        None => ClientPolicy::public(),
    };
    let trust = Trust::dangerously_accept_invalid_certificates();
    survey(&policy, &trust, |config| {
        config.require_extended_master_secret(false)
    });
}

//! `web-verify`: a server's certificates as on the public web, with or without
//! a stapled OCSP response.
//!
//! Only a handshake hands out what the server stapled, so there is one in
//! memory, before the window. Its certificate verifier is this instrument, and
//! the window is inside the verifier's call: N times
//! `PeerCertificates::verify_with`, which judges path, name and staple as
//! the built-in verification does, and remembers nothing from one call to the
//! next. The built-in one has judged the same certificates just before.

use super::{Manifest, key_name, load_key};
use crate::common::{Args, Failure, Report};
use crate::tls_fixture::{FixturePolicy, WEB};
use std::hint::black_box;
use std::sync::{Arc, Mutex, PoisonError};
use straumr_bench::figure::field;
use straumr_pki::x509::{Certificate, Time};
use straumr_pki::{CertificatePolicy, CertificateReason, OcspIndex, RootCertStore};
use straumr_tls::tls::{
    CertificateError, CertificateVerifier, ClientConfig, Connection, Error, Identity,
    PeerCertificates, RootTrust, ServerConfig, ServerIdentity, VerifierError,
};

pub fn verify(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let root = straumr_bench::fixture::Fixture::Object.read(&args.path("root")?)?;
    let intermediate = straumr_bench::fixture::Fixture::Object.read(&args.path("intermediate")?)?;
    let leaf = straumr_bench::fixture::Fixture::Object.read(&args.path("leaf")?)?;
    let key = load_key(&args.path("key")?)?;
    let Manifest::Web {
        kind,
        issuer_key: expected_issuer,
        subject_key,
        verification_time,
        hostname,
        names_few,
        names_many,
    } = Manifest::read(&args.path("manifest")?)?
    else {
        return Err(crate::common::Class::Fixture.error("expected web-v2"));
    };
    if kind != args.string("kind")? {
        return Err(crate::common::Class::Fixture.error("wrong web fixture"));
    }
    let expected_names = match args.string("names")?.as_str() {
        "few" => names_few,
        "many" => names_many,
        _ => return Err("unknown names".into()),
    };
    let staple_name = args.string("staple")?;
    let staple = match staple_name.as_str() {
        "none" => None,
        "issuer" | "delegated" => {
            Some(straumr_bench::fixture::Fixture::Object.read(&args.path("ocsp")?)?)
        }
        _ => return Err("unknown staple".into()),
    };
    let revoked = straumr_bench::fixture::Fixture::Object.read(&args.path("revoked")?)?;
    let count = args.u64("count")?;
    args.finish()?;

    let issuer =
        Certificate::from_der(intermediate.clone()).map_err(|e| format!("issuer: {e:?}"))?;
    let issuer_key = issuer.decoded_key().clone();
    let certificate = Certificate::from_der(leaf.clone()).map_err(|e| format!("leaf: {e:?}"))?;
    if key_name(&issuer_key) != expected_issuer
        || key_name(certificate.decoded_key()) != subject_key
    {
        return Err(crate::common::Class::Fixture.error("web key mismatch"));
    }
    let names = certificate.subject_alt_names().len();
    if names != expected_names {
        return Err(crate::common::Class::Fixture.error(format!("unexpected name count {names}")));
    }
    let staple_bytes = staple.as_ref().map_or(0, Vec::len);
    let chain_bytes = leaf.len() + intermediate.len();

    let mut roots = RootCertStore::new();
    roots.add_der(root).map_err(|e| format!("root: {e:?}"))?;
    let key = crate::tls_fixture::signer(key)?;
    let server = Server {
        identity: Identity::new(vec![leaf, intermediate], key)
            .map_err(|e| format!("identity: {e:?}"))?,
        roots,
        hostname,
        time: crate::manifest::instant(&verification_time)?,
    };

    // The other verdict first: a staple is judged, and says what it should.
    match server.handshake(Some(revoked), None)? {
        Err(e) if reason(&e) == Some(&CertificateReason::Revoked) => {}
        other => return Err(format!("a revoked leaf ended {other:?}").into()),
    }

    let window = Arc::new(Window {
        policy: WEB.verify(CertificatePolicy::new(server.roots.clone())),
        staple: staple.clone(),
        count,
        state: Mutex::new(State::Ready(setup)),
    });
    let verifier: Arc<dyn CertificateVerifier> = Arc::<Window>::clone(&window);
    server
        .handshake(staple, Some(verifier))?
        .map_err(|e| format!("expected verified, got {e:?}"))?;
    let finished = match window.replace(State::Running) {
        State::Closed(phases) => phases.finish(report),
        _ => return Err("the handshake never asked the verifier".to_owned().into()),
    };
    report.measure(field::COUNT, count);
    report.describe(field::OUTCOME, "verified");
    report.describe(field::STAPLE, staple_name);
    report.measure(field::STAPLE_BYTES, staple_bytes);
    report.measure(field::DNS_NAMES, names);
    report.measure(field::CHAIN_BYTES, chain_bytes);
    report.describe(field::ISSUER_KEY, key_name(&issuer_key));
    Ok(finished)
}

fn reason(error: &Error) -> Option<&CertificateReason> {
    error.certificate().map(CertificateError::reason)
}

/// Where the phases are. The verifier may use them once.
enum State {
    Ready(straumr_bench::window::Setup),
    Running,
    Closed(straumr_bench::window::Closed),
}

struct Window {
    policy: CertificatePolicy,
    staple: Option<Vec<u8>>,
    count: u64,
    state: Mutex<State>,
}

impl Window {
    fn replace(&self, state: State) -> State {
        let mut held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut held, state)
    }
}

impl CertificateVerifier for Window {
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        let wrong = |what: &str| VerifierError::unavailable(std::io::Error::other(what.to_owned()));
        if peer.ocsp_response(OcspIndex(0)) != self.staple.as_deref()
            || peer.ocsp_response(OcspIndex(1)).is_some()
        {
            return Err(wrong(
                "the handshake has other staples than the server sent",
            ));
        }
        let State::Ready(setup) = self.replace(State::Running) else {
            return Err(wrong("the verifier was asked twice"));
        };
        let measuring = setup.open();
        for _ in 0..self.count {
            black_box(peer).verify_with(&self.policy)?;
        }
        let measured = measuring.close();
        self.replace(State::Closed(measured));
        Ok(())
    }
}

struct Server {
    identity: Identity,
    roots: RootCertStore,
    hostname: String,
    time: Time,
}

impl Server {
    /// A handshake with this server. The outer error is the instrument's.
    fn handshake(
        &self,
        staple: Option<Vec<u8>>,
        verifier: Option<Arc<dyn CertificateVerifier>>,
    ) -> Result<Result<(), Error>, Failure> {
        let mut own = ServerIdentity::new(self.identity.clone());
        if let Some(staple) = staple {
            let stapled = own.stapled_ocsp_response(staple);
            own = stapled.map_err(|e| format!("staple: {e:?}"))?;
        }
        let server = ServerConfig::builder(WEB.server_policy(), own);
        let server = server.build().map_err(|e| format!("server: {e:?}"))?;
        let mut trust = RootTrust::new(self.roots.clone())
            .map_err(|e| format!("roots: {e:?}"))?
            .verification_time(self.time);
        if let Some(verifier) = verifier {
            trust = trust.certificate_verifier(verifier);
        }
        let client = ClientConfig::builder(WEB.client_policy(), trust).server_name(&self.hostname);
        let client = client.build().map_err(|e| format!("client: {e:?}"))?;
        let mut client = Connection::client(&client).map_err(|e| format!("client: {e:?}"))?;
        let mut server = Connection::server(&server);
        let exchange =
            crate::tls_fixture::Exchange::run(&mut client, &mut server, &mut Vec::new())?;
        if matches!(
            exchange.server,
            Some(Error::AlertReceived(
                straumr_tls::tls::AlertDescription::CertificateRevoked
            ))
        ) && exchange.client.as_ref().and_then(reason) == Some(&CertificateReason::Revoked)
            && let Some(error) = exchange.client
        {
            return Ok(Err(error));
        }
        exchange.complete(&client, &server)?;
        Ok(Ok(()))
    }
}

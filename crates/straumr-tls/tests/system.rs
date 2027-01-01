//! SystemTrust in real handshakes. The same tests run on every platform.
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use straumr_pki::{
    CertificateReason, SystemTrust,
    x509::{Certificate, Time, Validity},
};
use straumr_test_host::Peer;
use straumr_test_support::on_test_machine;
use straumr_test_wait::patience;
use straumr_tls::{
    TlsStream,
    tls::ProtocolVersion::*,
    tls::{
        AlertDescription, ClientConfig, ClientPolicy, Connection, Error, Identity, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    },
};

fn system_limit() -> Duration {
    6 * patience()
}

/// A server for one connection, with a fresh self-signed certificate.
fn serve() -> (u16, Vec<u8>, thread::JoinHandle<()>) {
    serve_on("127.0.0.1")
}
fn serve_on(address: &str) -> (u16, Vec<u8>, thread::JoinHandle<()>) {
    // Short-lived and marked for servers, or macOS finds more wrong with it
    // than the root and the name.
    let dates = straumr_test_support::recent_validity();
    let valid = Validity::new(
        Time::from_unix(dates.from()),
        Time::from_unix(dates.until()),
    )
    .unwrap();
    let (cert, key) = Certificate::loopback_server(
        &valid,
        &[straumr_pki::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let key = SigningKey::Ecdsa(key);
    let der = cert.to_der().to_vec();
    let config = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![der.clone()], key).unwrap(),
    )
    .build()
    .unwrap();
    let listener = TcpListener::bind((address, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let socket = Peer::accept_within(&listener, system_limit());
        // The client may refuse.
        let Ok(mut tls) = TlsStream::new(socket, Connection::server(&config)) else {
            return;
        };
        if !straumr_test_host::head_so_far(&mut tls).ends_with(b"\r\n\r\n") {
            return;
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
        tls.close().unwrap();
    });
    (port, der, peer)
}
fn reason(e: &io::Error) -> &Error {
    e.get_ref()
        .and_then(|e| e.downcast_ref())
        .unwrap_or_else(|| panic!("{e:?}"))
}

#[test]
fn system_handshakes() {
    on_test_machine("system_handshakes", |machine| {
        for version in [TLSv1_2, TLSv1_3] {
            for (known, name, exempt, refusal) in [
                (true, "localhost", false, None),
                (false, "localhost", false, Some(AlertDescription::UnknownCa)),
                (
                    true,
                    "other.example",
                    false,
                    Some(AlertDescription::BadCertificate),
                ),
                (true, "other.example", true, None),
                (
                    false,
                    "other.example",
                    true,
                    Some(AlertDescription::UnknownCa),
                ),
            ] {
                let (port, der, peer) = serve();
                let mut trust = Trust::system(&straumr_test_tls::test_trust!(
                    machine,
                    known.then_some(der)
                ));
                if exempt {
                    trust = trust.dangerously_accept_invalid_hostnames();
                }
                let policy = ClientPolicy::public().versions(&[version]);
                let config = ClientConfig::builder(policy, trust);
                let config = config.server_name(name).build().unwrap();
                let address = ([127, 0, 0, 1], port).into();
                let limit = system_limit();
                let socket = Peer::new(TcpStream::connect_timeout(&address, limit).unwrap(), limit);
                match TlsStream::new(socket, Connection::client(&config).unwrap()) {
                    Ok(mut tls) => {
                        assert_eq!(refusal, None);
                        tls.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
                        let mut reply = String::new();
                        tls.read_to_string(&mut reply).unwrap();
                        assert!(reply.ends_with("hello"));
                    }
                    Err(e) => {
                        let refused = reason(&e).certificate().unwrap_or_else(|| panic!("{e:?}"));
                        assert_eq!(Some(refused.alert()), refusal, "{e:?}");
                        let expected = if known {
                            CertificateReason::NameMismatch
                        } else {
                            CertificateReason::SelfSigned
                        };
                        assert_eq!(refused.reason(), &expected);
                        assert_eq!(refused.position().map(|i| i.0), Some(0));
                    }
                }
                straumr_test_wait::joined("the peer", patience(), peer);
            }
        }
    });
}

#[cfg(feature = "ureq")]
mod http {
    use super::*;
    use std::sync::Arc;
    use straumr_tls::{
        TlsConnector, UreqFailure,
        tls::{CertificateVerifier, ClientConfigBuilder, PeerCertificates, VerifierError},
    };
    use ureq::Agent;
    fn trusting(trust: &SystemTrust) -> ClientConfigBuilder {
        ClientConfig::builder(ClientPolicy::public(), Trust::system(trust))
    }
    fn connector(config: ClientConfigBuilder) -> TlsConnector {
        TlsConnector::new(&config.build().unwrap()).unwrap()
    }
    fn get(connector: TlsConnector, url: &str) -> Result<String, ureq::Error> {
        let config = Agent::config_builder()
            .ip_family(ureq::config::IpFamily::Ipv4Only)
            .timeout_global(Some(system_limit()));
        connector
            .agent(straumr_tls::UreqRouting::Direct, config)?
            .get(url)
            .call()?
            .body_mut()
            .read_to_string()
    }
    fn refusal(result: Result<String, ureq::Error>) -> Error {
        let error = result.unwrap_err();
        match UreqFailure::of(&error) {
            Some(UreqFailure::Peer(e) | UreqFailure::Local(e)) => e.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn system_ureq() {
        on_test_machine("http::system_ureq", |machine| {
            let (port, der, peer) = serve();
            let trust = straumr_test_tls::test_trust!(machine, [der]);
            let url = format!("https://localhost:{port}/");
            let body = get(connector(trusting(&trust)), &url);
            assert_eq!(body.unwrap(), "hello");
            straumr_test_wait::joined("the peer", patience(), peer);

            let (port, _, peer) = serve();
            let trust = straumr_test_tls::test_trust!(machine, []);
            let url = format!("https://localhost:{port}/");
            let error = refusal(get(connector(trusting(&trust)), &url));
            assert_eq!(
                error
                    .certificate()
                    .map(straumr_tls::tls::CertificateError::alert),
                Some(AlertDescription::UnknownCa)
            );
            straumr_test_wait::joined("the peer", patience(), peer);
        });
    }

    /// The certificate names `localhost` and 127.0.0.1, so 127.0.0.2 is
    /// another name for the same server.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_ureq_hostname_exemption() {
        on_test_machine("http::system_ureq_hostname_exemption", |machine| {
            // The two keep their own answers, whichever is asked first.
            for lax_first in [true, false] {
                let (port, der, peer) = serve_on("127.0.0.2");
                let (second, der2, peer2) = serve_on("127.0.0.2");
                let trust = straumr_test_tls::test_trust!(machine, [der, der2]);
                let strict = connector(trusting(&trust));
                let lax = Trust::system(&trust).dangerously_accept_invalid_hostnames();
                let lax = connector(trusting(&trust).trust(lax));
                assert!(format!("{lax:?}").contains("any_hostname: true"));
                assert!(format!("{strict:?}").contains("any_hostname: false"));
                let ask = |connector: &TlsConnector, port| {
                    get(connector.clone(), &format!("https://127.0.0.2:{port}/"))
                };
                let (accepted, refused) = if lax_first {
                    let accepted = ask(&lax, port);
                    (accepted, ask(&strict, second))
                } else {
                    let refused = ask(&strict, second);
                    (ask(&lax, port), refused)
                };
                assert_eq!(accepted.unwrap(), "hello");
                assert_eq!(
                    refusal(refused).certificate().unwrap().reason(),
                    &CertificateReason::NameMismatch
                );
                straumr_test_wait::joined("the peer", patience(), peer);
                straumr_test_wait::joined("the peer", patience(), peer2);
            }
        });
    }

    /// A verifier that could not check is not a verdict on the certificate.
    #[test]
    fn system_failure_is_not_a_rejection() {
        struct Broken;
        impl CertificateVerifier for Broken {
            fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
                Err(AlertDescription::InternalError.into())
            }
        }
        let (port, _, peer) = serve();
        let url = format!("https://localhost:{port}/");
        let broken = Trust::platform_verifier(Arc::new(Broken));
        let broken = connector(ClientConfig::builder(ClientPolicy::public(), broken));
        let error = refusal(get(broken, &url));
        assert!(matches!(error, Error::VerifierUnavailable(_)), "{error:?}");
        assert_eq!(error.certificate(), None);
        straumr_test_wait::joined("the peer", patience(), peer);
    }

    #[test]
    #[ignore = "requires public internet"]
    fn system_public_hosts() {
        let trust = SystemTrust::new().unwrap(); // machine trust
        for host in ["example.com", "www.rust-lang.org"] {
            let config = Agent::config_builder().timeout_global(Some(system_limit()));
            let body = connector(trusting(&trust))
                .agent(straumr_tls::UreqRouting::Direct, config)
                .unwrap()
                .get(format!("https://{host}/"))
                .call()
                .and_then(|mut response| response.body_mut().read_to_string());
            assert!(body.unwrap().contains('<'), "{host}");
        }
    }
}

//! SystemTrust in real handshakes. The same tests run on every platform.
#![cfg(feature = "system-trust")]
#[cfg(feature = "ureq")]
#[path = "ureq_projects/loopback.rs"]
mod loopback;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use straumr_test_support::{Peer, on_test_machine, patience};
use straumr_tls::{
    SystemTrust, TlsStream,
    tls::{
        AlertDescription, CertificateReason, ClientConfig, ClientPolicy, Connection, Error,
        Identity, ProtocolVersion::*, ServerConfig, ServerPolicy, SigningKey, Trust,
    },
    x509::{Certificate, Time, Validity},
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
    );
    let (cert, key) = Certificate::loopback_server(&valid, &["localhost"]).unwrap();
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
        if !straumr_test_support::head_so_far(&mut tls).ends_with(b"\r\n\r\n") {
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
    on_test_machine("system_handshakes", || {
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
                let mut trust =
                    Trust::system(&straumr_test_support::test_trust!(known.then_some(der)));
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
                        assert_eq!(refused.position(), Some(0));
                    }
                }
                peer.join().unwrap();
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
    use ureq::{
        Agent,
        unversioned::{
            resolver::{DefaultResolver, Resolver},
            transport::{Connector, TcpConnector},
        },
    };

    fn trusting(trust: &SystemTrust) -> ClientConfigBuilder {
        ClientConfig::builder(ClientPolicy::public(), Trust::system(trust))
    }
    fn connector(config: ClientConfigBuilder) -> TlsConnector {
        TlsConnector::new(&config.build().unwrap()).unwrap()
    }
    fn get(connector: TlsConnector, url: &str) -> Result<String, ureq::Error> {
        get_with(connector, url, loopback::Loopback)
    }
    fn get_with(
        connector: TlsConnector,
        url: &str,
        resolver: impl Resolver,
    ) -> Result<String, ureq::Error> {
        let config = Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(system_limit()))
            .build();
        let chain = ().chain(TcpConnector::default()).chain(connector);
        Agent::with_parts(config, chain, resolver)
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
        on_test_machine("http::system_ureq", || {
            let (port, der, peer) = serve();
            let trust = straumr_test_support::test_trust!([der]);
            let url = format!("https://localhost:{port}/");
            let body = get(connector(trusting(&trust)), &url);
            assert_eq!(body.unwrap(), "hello");
            peer.join().unwrap();

            let (port, _, peer) = serve();
            let trust = straumr_test_support::test_trust!([]);
            let url = format!("https://localhost:{port}/");
            let error = refusal(get(connector(trusting(&trust)), &url));
            assert_eq!(
                error
                    .certificate()
                    .map(straumr_tls::tls::CertificateError::alert),
                Some(AlertDescription::UnknownCa)
            );
            peer.join().unwrap();
        });
    }

    /// The certificate names `localhost` and 127.0.0.1, so 127.0.0.2 is
    /// another name for the same server.
    #[cfg(target_os = "linux")]
    #[test]
    fn system_ureq_hostname_exemption() {
        on_test_machine("http::system_ureq_hostname_exemption", || {
            // The two keep their own answers, whichever is asked first.
            for lax_first in [true, false] {
                let (port, der, peer) = serve_on("127.0.0.2");
                let (second, der2, peer2) = serve_on("127.0.0.2");
                let trust = straumr_test_support::test_trust!([der, der2]);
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
                peer.join().unwrap();
                peer2.join().unwrap();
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
        peer.join().unwrap();
    }

    #[test]
    #[ignore = "requires public internet"]
    fn system_public_hosts() {
        let trust = SystemTrust::new().unwrap(); // machine trust
        for host in ["example.com", "www.rust-lang.org"] {
            let body = get_with(
                connector(trusting(&trust)),
                &format!("https://{host}/"),
                DefaultResolver::default(),
            );
            assert!(body.unwrap().contains('<'), "{host}");
        }
    }
}

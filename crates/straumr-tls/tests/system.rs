//! SystemTrust in real handshakes. The same tests run on every platform.
#![cfg(feature = "system-trust")]
mod support;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use straumr_tls::{
    SystemTrust, TlsStream,
    tls::{AlertDescription, Config, Connection, Error, ProtocolVersion::*},
};

/// A server for one connection, with a fresh self-signed certificate.
fn serve() -> (u16, Vec<u8>, thread::JoinHandle<()>) {
    let (key, cert, _, _) = support::identity("p256");
    let der = cert.to_der().to_vec();
    let config = Config::builder()
        .os_rng()
        .identity(vec![der.clone()], key)
        .build()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let socket = timed(listener.accept().unwrap().0);
        // The client may refuse.
        let Ok(mut tls) = TlsStream::new(socket, Connection::server(&config).unwrap()) else {
            return;
        };
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            if tls.read_exact(&mut byte).is_err() {
                return;
            }
            request.push(byte[0]);
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
        tls.close().unwrap();
    });
    (port, der, peer)
}
fn timed(socket: TcpStream) -> TcpStream {
    let limit = Some(Duration::from_secs(60));
    socket.set_read_timeout(limit).unwrap();
    socket.set_write_timeout(limit).unwrap();
    socket
}
fn reason(e: &io::Error) -> &Error {
    e.get_ref()
        .and_then(|e| e.downcast_ref())
        .unwrap_or_else(|| panic!("{e:?}"))
}

#[test]
fn system_handshakes() {
    for version in [TLSv1_2, TLSv1_3] {
        for (known, name, refusal) in [
            (true, "localhost", None),
            (false, "localhost", Some(AlertDescription::UNKNOWN_CA)),
            (
                true,
                "other.example",
                Some(AlertDescription::BadCertificate),
            ),
        ] {
            let (port, der, peer) = serve();
            let trust = SystemTrust::with_extra_roots(known.then_some(der)).unwrap();
            let config = Config::builder()
                .os_rng()
                .versions(version, version)
                .server_name(name)
                .system_trust(&trust)
                .build()
                .unwrap();
            let socket = timed(TcpStream::connect(("127.0.0.1", port)).unwrap());
            match TlsStream::new(socket, Connection::client(&config).unwrap()) {
                Ok(mut tls) => {
                    assert_eq!(refusal, None);
                    tls.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
                    let mut reply = String::new();
                    tls.read_to_string(&mut reply).unwrap();
                    assert!(reply.ends_with("hello"));
                }
                Err(e) => {
                    assert_eq!(reason(&e).certificate_rejection(), refusal, "{e:?}");
                    assert!(refusal.is_some());
                }
            }
            peer.join().unwrap();
        }
    }
}

#[cfg(feature = "ureq")]
mod http {
    use super::*;
    use std::sync::Arc;
    use straumr_tls::{
        TlsConnector,
        tls::{CertificateVerifier, PeerCertificates},
    };
    use ureq::{
        Agent,
        unversioned::{
            resolver::DefaultResolver,
            transport::{Connector, TcpConnector},
        },
    };

    fn get(connector: TlsConnector, url: &str) -> Result<String, ureq::Error> {
        let config = Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(60)))
            .build();
        let chain = ().chain(TcpConnector::default()).chain(connector);
        Agent::with_parts(config, chain, DefaultResolver::default())
            .get(url)
            .call()?
            .body_mut()
            .read_to_string()
    }
    fn refusal(result: Result<String, ureq::Error>) -> Error {
        match result {
            Err(ureq::Error::Io(e)) => reason(&e).clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn system_ureq() {
        let (port, der, peer) = serve();
        let trust = SystemTrust::with_extra_roots([der]).unwrap();
        let url = format!("https://localhost:{port}/");
        let body = get(TlsConnector::with_system_trust(&trust), &url);
        assert_eq!(body.unwrap(), "hello");
        peer.join().unwrap();

        let (port, _, peer) = serve();
        let trust = SystemTrust::new().unwrap();
        let url = format!("https://localhost:{port}/");
        let error = refusal(get(TlsConnector::with_system_trust(&trust), &url));
        assert_eq!(
            error.certificate_rejection(),
            Some(AlertDescription::UNKNOWN_CA)
        );
        peer.join().unwrap();
    }

    /// A verifier that could not check is not a verdict on the certificate.
    #[test]
    fn system_failure_is_not_a_rejection() {
        struct Broken;
        impl CertificateVerifier for Broken {
            fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), AlertDescription> {
                Err(AlertDescription::InternalError)
            }
        }
        let (port, _, peer) = serve();
        let url = format!("https://localhost:{port}/");
        let connector = TlsConnector::with_platform_verifier(Arc::new(Broken));
        let error = refusal(get(connector, &url));
        assert_eq!(
            error,
            Error::CertificateRejected(AlertDescription::InternalError)
        );
        assert!(!error.is_certificate_error());
        peer.join().unwrap();
    }

    #[test]
    #[ignore = "requires public internet"]
    fn system_public_hosts() {
        let trust = SystemTrust::new().unwrap();
        for host in ["example.com", "www.rust-lang.org"] {
            let body = get(
                TlsConnector::with_system_trust(&trust),
                &format!("https://{host}/"),
            );
            assert!(body.unwrap().contains('<'), "{host}");
        }
    }
}
